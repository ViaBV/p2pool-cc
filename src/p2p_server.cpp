#include "p2pool/p2p_server.hpp"
#include "p2pool/crypto.hpp"
#include "p2pool/p2p_log.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/share_verify.hpp"
#include "p2pool/socket_win.h"
#ifndef _WIN32
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#endif
#include <cstring>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <numeric>
#include <thread>
#include <random>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <cerrno>
#include <cctype>
#include <set>
#include <iomanip>

namespace p2pool {

namespace {

/** Wire little-endian (p2pool/jtoomim p2protocol: IntType LE, length field LE). */
static void appendLE32(std::vector<uint8_t>& o, uint32_t v) {
    o.push_back(static_cast<uint8_t>(v & 0xff));
    o.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    o.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    o.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}
static void appendLE64(std::vector<uint8_t>& o, uint64_t v) {
    for (int i = 0; i < 8; ++i) o.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}
/** Bitcoin / p2pool address_type port: IntType(16, 'big'). */
static void appendBE16(std::vector<uint8_t>& o, uint16_t v) {
    o.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    o.push_back(static_cast<uint8_t>(v & 0xff));
}
static void putLE32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xff);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xff);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xff);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xff);
}
static uint32_t readLE32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
static uint64_t readLE64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

/** Max P2P payload (after header); oversize declared lengths are rejected before vector resize (bad_alloc / DoS). */
static constexpr uint32_t kMaxP2pPayloadBytes = 32u * 1024u * 1024u;
/** Packed "shares" / sharereply list: varint count can be hostile; cap reserve and loop iterations. */
static constexpr uint64_t kMaxPackedShareListItems = 65536u;
/** Single packed share wire slice upper bound (cont_len). */
static constexpr uint64_t kMaxSinglePackedShareBytes = 4u * 1024u * 1024u;

static bool env_flag_nonempty(const char* s) {
    return s && s[0] && std::strcmp(s, "0") != 0;
}

static bool sub_version_suggests_python_p2pool(const std::string& sub) {
    if (sub.find("p2pool-cc") != std::string::npos) return false;
    if (sub.find("Twisted") != std::string::npos) return true;
    std::string lower = sub;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return lower.find("p2pool") != std::string::npos;
}

static std::string peer_tag_strip(const std::string& disp) {
    const size_t br = disp.find(" [");
    if (br != std::string::npos) return disp.substr(0, br);
    return disp;
}

static void log_wire_compare_stderr(const char* a_label, const uint8_t* a, size_t la, const uint8_t* b, size_t lb) {
    std::cerr << "[WIRE_COMPARE] Share wire format:\n";
    std::cerr << "  " << (a_label ? a_label : "A") << " wire size: " << la << ", other wire size: " << lb << '\n';
    size_t i = 0;
    const size_t m = std::min(la, lb);
    for (; i < m; ++i) {
        if (a[i] != b[i]) break;
    }
    if (i == la && i == lb) {
        std::cerr << "  (identical bytes)\n";
        return;
    }
    std::cerr << "  First diff at byte offset: " << i << '\n';
    if (i < la && i < lb)
        std::cerr << "  Our byte: 0x" << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<unsigned>(a[i]) << " other byte: 0x" << std::setw(2)
                  << static_cast<unsigned>(b[i]) << std::dec << '\n';
    else if (i < la)
        std::cerr << "  Our byte: 0x" << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<unsigned>(a[i]) << std::dec << " (other EOF)\n";
    else
        std::cerr << "  Other byte: 0x" << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<unsigned>(b[i]) << std::dec << " (our EOF)\n";
    std::string hint = "prefix/payload boundary";
    if (i == 0) hint = "share_type varint (packed share start)";
    else if (i < 8) hint = "varint share_type / varstr length";
    std::cerr << "  Field name: " << hint << " (heuristic; see p2pool share wire)\n";
}

static void p2p_hex_dump(const char* direction, const std::string& cmd, const uint8_t* data, size_t len, size_t max_bytes = 768) {
    if (!p2pool_p2p_hex_legacy_enabled() || !data) return;
    std::ostringstream line;
    line << "P2P_HEX " << direction << " cmd=" << cmd << " payload_len=" << len;
    const size_t n = std::min(len, max_bytes);
    line << std::hex << std::setfill('0');
    for (size_t i = 0; i < n; ++i)
        line << ((i % 32 == 0) ? "\n  " : " ") << std::setw(2) << static_cast<unsigned>(data[i]);
    if (len > n) line << "\n  ... (" << std::dec << (len - n) << " more bytes)";
    line << std::dec << std::endl;
    P2pCerrLockGuard lk;
    std::cerr << line.str();
}

static void p2p_hex_dump_full_wire(const char* direction, const uint8_t* packet, size_t packet_len, size_t max_bytes = 256) {
    if (!p2pool_p2p_hex_legacy_enabled() || !packet || packet_len < 28) return;
    std::ostringstream out;
    out << "P2P_HEX " << direction << " wire_total=" << packet_len << " (prefix+cmd+len4+ck4+payload)\n";
    const size_t n = std::min(packet_len, max_bytes);
    out << std::hex << std::setfill('0');
    for (size_t i = 0; i < n; ++i) {
        if (i % 32 == 0) out << "  ";
        out << std::setw(2) << static_cast<unsigned>(packet[i]) << (i + 1 < n ? " " : "");
        if (i % 32 == 31) out << '\n';
    }
    if (packet_len > n) out << "  ...\n";
    out << std::dec;
    P2pCerrLockGuard lk;
    std::cerr << out.str();
}


/** True if addr is loopback, zero, or one of this host's interface addresses (skip bootstrap self-connect). */
static bool is_local_ipv4(const struct in_addr& addr) {
#ifndef _WIN32
    uint32_t h = ntohl(addr.s_addr);
    if ((h >> 24) == 0x7f || h == 0) return true;
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0) return false;
    bool match = false;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        auto* sa = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
        if (sa->sin_addr.s_addr == addr.s_addr) {
            match = true;
            break;
        }
    }
    freeifaddrs(ifaddr);
    return match;
#else
    uint32_t h = ntohl(addr.s_addr);
    return (h >> 24) == 0x7f || h == 0;
#endif
}

static bool skip_bootstrap_dest_addr(const struct in_addr& addr) {
    if (is_local_ipv4(addr)) return true;
    // Do not skip by P2POOL_PUBLIC_IP here: on many deployments this value
    // matches remote bootstrap hosts and prevents any outbound connectivity.
    // Self-connections are already rejected later by nonce check.
    return false;
}

/** On failure, if partial_out != nullptr, *partial_out = bytes already placed in buf. */
static bool readExactly(int fd, void* buf, size_t len, size_t* partial_out) {
    auto* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (len) {
        p2pool_ssize_t n = recv(fd, reinterpret_cast<char*>(p), static_cast<int>(len), 0);
        if (n <= 0) {
            if (partial_out) *partial_out = got;
            return false;
        }
        const size_t chunk = static_cast<size_t>(n);
        got += chunk;
        p += chunk;
        len -= chunk;
    }
    if (partial_out) *partial_out = got;
    return true;
}

bool writeExactly(int fd, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    while (len) {
        p2pool_ssize_t n = send(fd, reinterpret_cast<const char*>(p), static_cast<int>(len), 0);
        if (n <= 0) return false;
        p += n;
        len -= n;
    }
    return true;
}

static void appendVarintLocal(std::vector<uint8_t>& out, uint64_t v) {
    if (v < 0xfd) {
        out.push_back(static_cast<uint8_t>(v));
        return;
    }
    if (v <= 0xffff) {
        out.push_back(0xfd);
        out.push_back(static_cast<uint8_t>(v & 0xff));
        out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
        return;
    }
    if (v <= 0xffffffffu) {
        out.push_back(0xfe);
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
        return;
    }
    out.push_back(0xff);
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

static void appendVarStrLocal(std::vector<uint8_t>& out, const std::string& s) {
    appendVarintLocal(out, s.size());
    out.insert(out.end(), s.begin(), s.end());
}

/** addr_from in version: P2POOL_PUBLIC_IP, else bound socket IP, else first non-loopback IPv4. */
static std::string p2p_addr_from_my_ipv4(int fd) {
    const char* env = std::getenv("P2POOL_PUBLIC_IP");
    if (env && env[0]) return std::string(env);
#ifndef _WIN32
    sockaddr_storage ss{};
    socklen_t sl = sizeof(ss);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &sl) == 0 && ss.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        const uint32_t h = ntohl(sin->sin_addr.s_addr);
        if (h != 0 && (h >> 24) != 0x7f) {
            char buf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)))
                return std::string(buf);
        }
    }
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0) {
        static bool once = false;
        if (!once) {
            once = true;
            std::cerr << "P2P: getifaddrs failed; set P2POOL_PUBLIC_IP for a correct addr_from\n";
        }
        return "127.0.0.1";
    }
    std::string rfc1918_fallback;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        const auto* a = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
        const uint32_t ip = ntohl(a->sin_addr.s_addr);
        if (ip == 0 || (ip >> 24) == 0x7f) continue;
        char buf[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf))) continue;
        const bool rfc1918 = (ip >> 24) == 10 || ((ip >> 22) == 0x2b8) || ((ip >> 16) == 0xc0a8);
        if (!rfc1918) {
            std::string out(buf);
            freeifaddrs(ifaddr);
            return out;
        }
        if (rfc1918_fallback.empty()) rfc1918_fallback = buf;
    }
    freeifaddrs(ifaddr);
    if (!rfc1918_fallback.empty()) return rfc1918_fallback;
#endif
    static bool warned = false;
    if (!warned) {
        warned = true;
        std::cerr << "P2P: version addr_from is 127.0.0.1 — peers often disconnect; set P2POOL_PUBLIC_IP=<WAN IPv4>\n";
    }
    return "127.0.0.1";
}

static bool readVarintLocal(const uint8_t* data, size_t len, size_t& pos, uint64_t& out) {
    if (pos >= len) return false;
    uint8_t b = data[pos++];
    if (b < 0xfd) { out = b; return true; }
    if (b == 0xfd) {
        if (pos + 2 > len) return false;
        out = static_cast<uint64_t>(data[pos]) | (static_cast<uint64_t>(data[pos + 1]) << 8);
        pos += 2;
        return true;
    }
    if (b == 0xfe) {
        if (pos + 4 > len) return false;
        out = static_cast<uint64_t>(data[pos]) | (static_cast<uint64_t>(data[pos + 1]) << 8) |
              (static_cast<uint64_t>(data[pos + 2]) << 16) | (static_cast<uint64_t>(data[pos + 3]) << 24);
        pos += 4;
        return true;
    }
    if (pos + 8 > len) return false;
    out = 0;
    for (int i = 0; i < 8; ++i) out |= static_cast<uint64_t>(data[pos + i]) << (8 * i);
    pos += 8;
    return true;
}

/** 64 байта подряд hex — удобно копировать в compare_share_wire_hex.py */
static std::string hex_prefix64_compact(const uint8_t* p, size_t len) {
    const size_t n = std::min(len, size_t(64));
    std::ostringstream o;
    o << std::hex << std::setfill('0');
    for (size_t i = 0; i < n; ++i)
        o << std::setw(2) << static_cast<unsigned>(p[i]);
    o << std::dec;
    return o.str();
}

static bool p2pool_block_log_enabled() {
    const char* e = std::getenv("P2POOL_BLOCK_LOG");
    return e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ');
}

static std::string compact_bits_hex(uint32_t bits) {
    std::ostringstream o;
    o << "0x" << std::hex << std::setw(8) << std::setfill('0') << static_cast<unsigned long>(bits) << std::dec;
    return o.str();
}

/** Packed share (varint type + varint len + contents): лог для сравнения с Python p2pool-bch. */
static void log_p2p_out_shares_one(const NetConfig* net, ShareTracker* tracker, const std::vector<uint8_t>& wire) {
    if (!p2pool_p2p_share_wire_diag_enabled()) return;
    ShareChainMeta pm{};
    const bool pm_ok = share_wire_parse_meta(wire.data(), wire.size(), pm, net->p2pool_segwit_activation_version);
    auto h_canon = share_header_hash_from_wire(wire.data(), wire.size(), net->identifier.data(), net->p2pool_segwit_activation_version);
    uint256_t key{};
    if (h_canon.size() == 32)
        memcpy(key.data(), h_canon.data(), 32);
    else {
        uint256_t rawh = sha256d(wire.data(), wire.size());
        memcpy(key.data(), rawh.data(), 32);
    }
    uint32_t bits_compact = 0;
    auto hb = share_header_80_and_bits_from_wire(wire.data(), wire.size(), net->identifier.data(), net->p2pool_segwit_activation_version);
    if (hb) bits_compact = hb->second;
    ShareWireExplorerInfo mh{};
    const bool mh_ok = share_wire_extract_min_header_info(wire.data(), wire.size(), mh);
    size_t height = tracker ? tracker->chain_depth(key) : 0;
    uint64_t share_type_wire = 0;
    {
        size_t z = 0;
        auto rv = [&](const uint8_t* d, size_t dl, size_t& p) -> uint64_t {
            if (p >= dl) return 0;
            uint8_t b = d[p++];
            if (b < 0xfd) return b;
            if (b == 0xfd && p + 2 <= dl) {
                uint16_t v;
                memcpy(&v, d + p, 2);
                p += 2;
                return v;
            }
            if (b == 0xfe && p + 4 <= dl) {
                uint32_t v;
                memcpy(&v, d + p, 4);
                p += 4;
                return v;
            }
            if (p + 8 <= dl) {
                uint64_t v;
                memcpy(&v, d + p, 8);
                p += 8;
                return v;
            }
            return 0;
        };
        share_type_wire = rv(wire.data(), wire.size(), z);
    }
    std::cerr << "[P2P OUT] shares message:\n";
    std::cerr << "  - share_hash: " << uint256_hex_be(key) << '\n';
    std::cerr << "  - prev_share_hash: " << uint256_hex_be(pm.previous_share_hash) << '\n';
    std::cerr << "  - share_height: " << height << '\n';
    std::cerr << "  - share_bits: " << compact_bits_hex(bits_compact) << '\n';
    std::cerr << "  - share_type_wire: " << share_type_wire;
    if (mh_ok) std::cerr << " min_header_version: " << mh.version;
    std::cerr << '\n';
    std::cerr << "  - meta_parse: " << (pm_ok ? "OK" : "FAIL") << " canonical_header_hash: " << (h_canon.size() == 32 ? "OK" : "FAIL")
              << '\n';
    std::cerr << "  - wire_size: " << wire.size() << " bytes\n";
    std::cerr << "  - first 64 bytes: " << hex_prefix64_compact(wire.data(), wire.size()) << '\n';
}

} // namespace

P2pServer::P2pServer(const NetConfig* net, ShareTracker* tracker, uint16_t listen_port)
    : port_(listen_port != 0 ? listen_port : net->p2p_port), tracker_(tracker), net_(net) {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    my_nonce_ = gen();
}

P2pServer::~P2pServer() { stop(); }

void P2pServer::stop() {
    running_ = false;
    outbound_running_ = false;
    int fd = listener_fd_.exchange(-1);
    if (fd >= 0) p2pool_close_socket(fd);
    std::lock_guard<std::mutex> lock(peers_mutex_);
    for (int p : peer_fds_) p2pool_close_socket(p);
    peer_fds_.clear();
    peer_fds_in_.clear();
    peer_fds_out_.clear();
}

uint32_t P2pServer::peerCount() const {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    std::set<std::string> uniq;
    for (int fd : peer_fds_) {
        auto it = peer_addr_by_fd_.find(fd);
        if (it != peer_addr_by_fd_.end() && !it->second.empty()) uniq.insert(it->second);
    }
    return static_cast<uint32_t>(uniq.size());
}

uint32_t P2pServer::peerCountIn() const {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    std::set<std::string> uniq;
    for (int fd : peer_fds_in_) {
        auto it = peer_addr_by_fd_.find(fd);
        if (it != peer_addr_by_fd_.end() && !it->second.empty()) uniq.insert(it->second);
    }
    return static_cast<uint32_t>(uniq.size());
}

uint32_t P2pServer::peerCountOut() const {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    std::set<std::string> uniq;
    for (int fd : peer_fds_out_) {
        auto it = peer_addr_by_fd_.find(fd);
        if (it != peer_addr_by_fd_.end() && !it->second.empty()) uniq.insert(it->second);
    }
    return static_cast<uint32_t>(uniq.size());
}

uint32_t P2pServer::peerSocketCountIn() const {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    return static_cast<uint32_t>(peer_fds_in_.size());
}

uint32_t P2pServer::peerSocketCountOut() const {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    return static_cast<uint32_t>(peer_fds_out_.size());
}

std::string P2pServer::peerAddressesSpaceSeparated() const {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    std::set<std::string> uniq;
    for (const auto& kv : peer_addr_by_fd_) {
        if (!kv.second.empty()) uniq.insert(kv.second);
    }
    std::string out;
    for (const auto& s : uniq) {
        if (!out.empty()) out += ' ';
        out += s;
    }
    return out;
}

/** Адрес для UI / peer_addresses (как Python: порт только если не стандартный P2P). */
static std::string peer_display_label(bool incoming, const std::string& peer_addr, uint16_t peer_port, uint16_t listen_p2p) {
    if (peer_addr.empty()) return {};
    std::string disp = peer_addr;
    if (incoming)
        disp += ":" + std::to_string(peer_port);
    else if (peer_port != 0 && peer_port != listen_p2p)
        disp += ":" + std::to_string(peer_port);
    return disp;
}

static std::string ipv4_key_from_peer_display(std::string stored) {
    const size_t tag = stored.find(" [");
    if (tag != std::string::npos) stored = stored.substr(0, tag);
    const size_t c = stored.rfind(':');
    if (c == std::string::npos) return stored;
    const std::string tail = stored.substr(c + 1);
    bool all_digit = !tail.empty();
    for (char ch : tail) {
        if (ch < '0' || ch > '9') {
            all_digit = false;
            break;
        }
    }
    if (all_digit) return stored.substr(0, c);
    return stored;
}

void P2pServer::run() {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "P2P: socket failed" << std::endl;
        return;
    }
    int opt = 1;
    P2POOL_SETSOCKOPT(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port_);
    if (bind(fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "P2P: bind failed on port " << port_ << std::endl;
        p2pool_close_socket(fd);
        return;
    }
    listen(fd, 128);
    listener_fd_ = fd;
    std::cout << "P2P listening on port " << port_ << std::endl;
    std::cerr << "[P2P] Listening for incoming P2P connections on 0.0.0.0:" << port_ << '\n';
    std::thread(&P2pServer::pingLoop, this).detach();
    acceptLoop();
    p2pool_close_socket(fd);
    listener_fd_ = -1;
}

void P2pServer::acceptLoop() {
    while (running_) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listener_fd_, &rfds);
        timeval tv{1, 0};
        if (select(listener_fd_ + 1, &rfds, nullptr, nullptr, &tv) > 0 && FD_ISSET(listener_fd_, &rfds)) {
            sockaddr_in peer_addr{};
            socklen_t len = sizeof(peer_addr);
            int client = accept(listener_fd_, (sockaddr*)&peer_addr, &len);
            if (client >= 0) {
                std::string addr = inet_ntoa(peer_addr.sin_addr);
                uint16_t port = ntohs(peer_addr.sin_port);
                std::cout << "P2P: connection from " << addr << ":" << port << std::endl;
                if (p2pool_p2p_peer_diag_enabled())
                    std::cerr << "[P2P] Incoming TCP from " << addr << ":" << port << '\n';
                std::thread(&P2pServer::handleConnection, this, client, true, addr, port).detach();
            }
        }
    }
}

void P2pServer::handleConnection(int fd, bool incoming, const std::string& peer_addr, uint16_t peer_port) {
    if (p2pool_p2p_trace_enabled()) {
        std::cerr << "[P2P] Connected to peer: " << peer_addr << ":" << peer_port
                  << (incoming ? " (incoming)" : " (outgoing)") << "\n";
    }
#ifndef _WIN32
    {
        int one = 1;
        if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 && p2pool_p2p_peer_diag_enabled())
            std::cerr << "P2P: TCP_NODELAY failed: " << std::strerror(errno) << '\n';
    }
#endif
    if (!sendVersion(fd, peer_addr, peer_port, my_nonce_)) {
        std::cerr << "P2P: send version failed (fd closed or peer reset before handshake)" << std::endl;
        p2pool_close_socket(fd);
        return;
    }
    {
        std::lock_guard<std::mutex> lk(peers_mutex_);
        const std::string d = peer_display_label(incoming, peer_addr, peer_port, port_);
        if (!d.empty()) peer_addr_by_fd_[fd] = d + " [handshake]";
    }
    bool got_version = false;
    while (running_) {
        std::string cmd;
        std::vector<uint8_t> payload;
        int read_err = 0;
        if (!readMessage(fd, cmd, payload, read_err)) {
            std::cout << "P2P: read failed (reason=" << read_err << ") closing " << (incoming ? peer_addr : "") << std::endl;
            if (p2pool_p2p_peer_diag_enabled() && !got_version) {
                if (read_err == 2)
                    std::cerr << "[P2P] Handshake failed reason: bad PREFIX or wrong port (not p2pool P2P)\n";
                else if (read_err == 5)
                    std::cerr << "[P2P] Handshake failed reason: checksum mismatch\n";
                else if (read_err == 1)
                    std::cerr << "[P2P] Handshake failed reason: timeout or peer closed TCP before version\n";
            }
            if (!got_version && read_err == 1) {
                static std::atomic<int> hint_left{2};
                if (hint_left.load() > 0 && hint_left.fetch_sub(1) > 0) {
                    std::cerr << "P2P: hint: peer closed TCP before a full p2pool message (wrong service on port, PREFIX, "
                                 "or checksum/version rejected). BCH expects jtoomim p2pool on TCP 9349 — "
                                 "https://github.com/jtoomim/p2pool/blob/1mb_segwit/p2pool/networks/bitcoincash.py\n";
                }
            }
            break;
        }
        if (cmd == "version") {
            if (got_version) break;
            uint32_t ver = 0;
            uint64_t peer_nonce = 0;
            std::string sub;
            uint256_t peer_best{};
            if (!parseVersion(payload, ver, peer_nonce, sub, &peer_best)) {
                std::cout << "P2P: version parse failed (payload len=" << payload.size() << ")" << std::endl;
                if (p2pool_p2p_peer_diag_enabled())
                    std::cerr << "[P2P] Handshake failed reason: version payload parse error\n";
                break;
            }
            {
                std::lock_guard<std::mutex> lk_sub(peers_mutex_);
                peer_sub_version_by_fd_[fd] = sub;
            }
            uint64_t their_services = 0;
            if (payload.size() >= 4 + 8) memcpy(&their_services, payload.data() + 4, 8);
            if (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_msglog_enabled()) {
                std::cerr << "[P2P] Received version from " << peer_addr << ":" << peer_port << ": protocol=" << ver
                          << " services=" << their_services << " user_agent=\"" << sub << "\"\n";
            }
            {
                const bool compat = (ver >= net_->min_protocol_version);
                if (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_msglog_enabled()) {
                    std::cerr << "[P2P] Version check: our_protocol=" << net_->protocol_version << " their_protocol=" << ver
                              << " min_required=" << net_->min_protocol_version << " compatible=" << (compat ? "YES" : "NO") << '\n';
                }
            }
            if (p2pool_p2p_msglog_enabled() || p2pool_p2p_trace_enabled())
                std::cerr << "[P2P] IN version: peer_best_share_hash=" << uint256_hex_be(peer_best) << '\n';
            {
                std::lock_guard<std::mutex> lock(peers_mutex_);
                if (peer_nonce == my_nonce_) {
                    std::cout << "P2P: rejecting self-connection (nonce match)" << std::endl;
                    if (p2pool_p2p_peer_diag_enabled())
                        std::cerr << "[P2P] Handshake failed reason: self-connection (nonce match)\n";
                    break;
                }
            }
            if (ver < net_->min_protocol_version) {
                std::cout << "P2P: version too old " << ver << " < " << net_->min_protocol_version << std::endl;
                if (p2pool_p2p_peer_diag_enabled())
                    std::cerr << "[P2P] Handshake failed reason: protocol too old\n";
                break;
            }
            got_version = true;
            if (p2pool_p2p_peer_diag_enabled())
                std::cerr << "[P2P] Peer " << peer_addr << ":" << peer_port << " handshake complete, protocol_version=" << ver
                          << '\n';
            {
                std::lock_guard<std::mutex> lock(peers_mutex_);
                peer_fds_.insert(fd);
                if (incoming) peer_fds_in_.insert(fd); else peer_fds_out_.insert(fd);
                const std::string disp = peer_display_label(incoming, peer_addr, peer_port, port_);
                if (!disp.empty()) peer_addr_by_fd_[fd] = disp;
                peer_score_by_fd_[fd] = 0;
                peer_empty_reply_streak_by_fd_[fd] = 0;
                peer_ban_until_by_fd_.erase(fd);
            }
            std::cout << "P2P: peer added (" << (incoming ? "in" : "out") << ") ver=" << ver << " "
                      << peer_display_label(incoming, peer_addr, peer_port, port_) << std::endl;
            if (p2pool_p2p_trace_enabled()) {
                std::cerr << "[P2P] SENT verack: (n/a — p2pool peer wire has no Bitcoin verack; continuing with sharereq/shares)\n";
                std::cerr << "[P2P] RECV verack: (n/a)\n";
            }
            // Ask for sharechain right after version handshake so UI is populated
            // even immediately after daemon restart.
            std::array<uint8_t, 32> req_best = peer_best;
            bool req_nonzero = false;
            for (int bi = 0; bi < 32; ++bi) if (req_best[bi] != 0) { req_nonzero = true; break; }
            if (!req_nonzero && tracker_) {
                auto best = tracker_->best_share_hash();
                if (best) {
                    for (int bi = 0; bi < 32; ++bi) req_best[bi] = (*best)[static_cast<size_t>(bi)];
                }
            }
            std::vector<uint8_t> req;
            uint8_t req_id[32];
            for (int i = 0; i < 32; ++i) req_id[i] = static_cast<uint8_t>(std::rand() & 0xff);
            req.insert(req.end(), req_id, req_id + 32);
            // hashes: list length = 1 (peer-advertised best or local best as fallback)
            req.push_back(1);
            req.insert(req.end(), req_best.data(), req_best.data() + 32);
            // Request deeper history at startup to populate sharechain faster.
            req.push_back(128);
            // stops: empty list
            req.push_back(0);
            if (p2pool_p2p_msglog_enabled() || p2pool_p2p_trace_enabled()) {
                uint256_t rid{};
                memcpy(rid.data(), req_id, 32);
                uint256_t tip{};
                memcpy(tip.data(), req_best.data(), 32);
                bool peer_best_nonzero = false;
                for (int bi = 0; bi < 32; ++bi)
                    if (peer_best[(size_t)bi] != 0) {
                        peer_best_nonzero = true;
                        break;
                    }
                const int tip_vs_peer = memcmp(peer_best.data(), req_best.data(), 32);
                std::cerr << "[P2P] OUT sharereq: req_id=" << uint256_hex_be(rid) << " n_hashes=1 requested_tip=" << uint256_hex_be(tip)
                          << " parents=128 n_stops=0\n";
                std::cerr << "[P2P] sharereq vs version: peer_best_share_hash=" << uint256_hex_be(peer_best)
                          << " requested_tip=" << uint256_hex_be(tip);
                if (tip_vs_peer == 0)
                    std::cerr << " (MATCH)\n";
                else if (!peer_best_nonzero)
                    std::cerr << " (peer best was zero; requested_tip is local fallback)\n";
                else
                    std::cerr << " (MISMATCH)\n";
                std::cerr << "[P2P] OUT sharereq payload (" << req.size() << " bytes):\n";
                p2pool_hex_dump_lines(std::cerr, req.data(), req.size(), req.size());
            }
            if (!sendPacket(fd, "sharereq", req.data(), req.size())) break;
            backfillBestChain(1024, 64, 256);
            processScheduledRequests(10, 3, 128);
            // Python p2pool sends addrme so the network knows our listen port; without it many peers close after sharereply.
            if (!sendAddrMe(fd, port_)) break;
            if (!sendPing(fd)) break;
        } else if (cmd == "ping") {
            // Python p2pool message_ping has empty payload and no required response.
        } else if (cmd == "addrme") {
            if (!peer_addr.empty() && payload.size() >= 2) {
                uint16_t p = static_cast<uint16_t>(payload[0] | (payload[1] << 8));
                sendAddrs(fd, {{peer_addr, p}});
                if (incoming) {
                    // Treat inbound peer with advertised listening port as bidirectional.
                    // Many peers reject secondary TCP connect-back quickly; this keeps
                    // topology accounting aligned with actual two-way protocol exchange.
                    std::lock_guard<std::mutex> lock(peers_mutex_);
                    peer_fds_out_.insert(fd);
                }
                // Connect back to inbound peers that advertise their listening port.
                // This helps move from in-only to in+out topology.
                if (incoming && p > 0) {
                    const auto now = std::chrono::steady_clock::now();
                    const std::string key = peer_addr + ":" + std::to_string(p);
                    bool should_try = false;
                    {
                        std::lock_guard<std::mutex> lock(peers_mutex_);
                        auto it = recent_connect_back_.find(key);
                        if (it == recent_connect_back_.end() ||
                            (now - it->second) > std::chrono::seconds(180)) {
                            recent_connect_back_[key] = now;
                            should_try = true;
                        }
                    }
                    if (should_try) {
                        int ofd = socket(AF_INET, SOCK_STREAM, 0);
                        if (ofd >= 0) {
                            sockaddr_in sa{};
                            sa.sin_family = AF_INET;
                            sa.sin_port = htons(p);
                            if (inet_pton(AF_INET, peer_addr.c_str(), &sa.sin_addr) == 1) {
                                timeval tv_connect{8, 0};
                                P2POOL_SETSOCKOPT(ofd, SOL_SOCKET, SO_RCVTIMEO, &tv_connect, sizeof(tv_connect));
                                P2POOL_SETSOCKOPT(ofd, SOL_SOCKET, SO_SNDTIMEO, &tv_connect, sizeof(tv_connect));
                                if (connect(ofd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
                                    timeval tv_read{180, 0};
                                    P2POOL_SETSOCKOPT(ofd, SOL_SOCKET, SO_RCVTIMEO, &tv_read, sizeof(tv_read));
                                    std::cout << "P2P: connect-back outbound to " << peer_addr << ":" << p << std::endl;
                                    std::thread(&P2pServer::handleConnection, this, ofd, false, peer_addr, p).detach();
                                } else {
                                    p2pool_close_socket(ofd);
                                }
                            } else {
                                p2pool_close_socket(ofd);
                            }
                        }
                    }
                }
            }
        } else if (cmd == "getaddrs") {
            std::vector<std::pair<std::string, uint16_t>> addrs;
            for (const auto& a : bootstrap_peers_) addrs.push_back(a);
            if (addrs.size() > 16) addrs.resize(16);
            sendAddrs(fd, addrs);
        } else if (cmd == "addrs") {
            // accepted (no-op for now)
        } else if (cmd == "have_tx") {
            size_t pos = 0;
            uint64_t n = 0;
            if (!readVarintLocal(payload.data(), payload.size(), pos, n)) continue;
            for (uint64_t i = 0; i < n && pos + 32 <= payload.size(); ++i) {
                uint256_t h{};
                memcpy(h.data(), payload.data() + pos, 32);
                pos += 32;
                remote_tx_hashes_.insert(h);
            }
        } else if (cmd == "losing_tx") {
            size_t pos = 0;
            uint64_t n = 0;
            if (!readVarintLocal(payload.data(), payload.size(), pos, n)) continue;
            for (uint64_t i = 0; i < n && pos + 32 <= payload.size(); ++i) {
                uint256_t h{};
                memcpy(h.data(), payload.data() + pos, 32);
                pos += 32;
                remote_tx_hashes_.erase(h);
            }
        } else if (cmd == "remember_tx") {
            // List<Int256> + List<tx_type>; currently accept as valid and keep connection.
            // Full tx hydration can be added when mining_txs/known_txs are wired into this node.
        } else if (cmd == "forget_tx") {
            size_t pos = 0;
            uint64_t n = 0;
            if (!readVarintLocal(payload.data(), payload.size(), pos, n)) continue;
            for (uint64_t i = 0; i < n && pos + 32 <= payload.size(); ++i) {
                uint256_t h{};
                memcpy(h.data(), payload.data() + pos, 32);
                pos += 32;
                remote_tx_hashes_.erase(h);
            }
        } else if (cmd == "sharereq") {
            if (p2pool_p2p_msglog_enabled())
                std::cerr << "[P2P] IN sharereq: payload_bytes=" << payload.size() << '\n';
            if (payload.size() >= 32) {
                uint8_t id[32];
                memcpy(id, payload.data(), 32);
                std::vector<std::vector<uint8_t>> reply_shares;
                if (tracker_) {
                    size_t pos = 32;
                    auto readVarint = [&]() -> uint64_t {
                        if (pos >= payload.size()) return 0;
                        uint8_t b = payload[pos++];
                        if (b < 0xfd) return b;
                        if (b == 0xfd && pos + 2 <= payload.size()) { uint16_t v; memcpy(&v, payload.data() + pos, 2); pos += 2; return v; }
                        if (b == 0xfe && pos + 4 <= payload.size()) { uint32_t v; memcpy(&v, payload.data() + pos, 4); pos += 4; return v; }
                        if (pos + 8 <= payload.size()) { uint64_t v; memcpy(&v, payload.data() + pos, 8); pos += 8; return v; }
                        return 0;
                    };
                    uint64_t n_hashes = readVarint();
                    std::set<uint256_t> stops;
                    std::vector<uint256_t> hashes;
                    for (uint64_t i = 0; i < n_hashes && pos + 32 <= payload.size(); ++i) {
                        uint256_t h;
                        memcpy(h.data(), payload.data() + pos, 32);
                        hashes.push_back(h);
                        pos += 32;
                    }
                    uint64_t parents = readVarint();
                    uint64_t n_stops = readVarint();
                    for (uint64_t i = 0; i < n_stops && pos + 32 <= payload.size(); ++i) {
                        uint256_t s;
                        memcpy(s.data(), payload.data() + pos, 32);
                        stops.insert(s);
                        pos += 32;
                    }
                    size_t max_count = (n_hashes > 0 && parents < 1000) ? (size_t)(parents + 1) : 1000;
                    for (const auto& hash : hashes) {
                        auto chain = tracker_->get_chain(hash, max_count, stops);
                        for (auto& sh : chain) reply_shares.push_back(std::move(sh));
                    }
                }
                sendShareReply(fd, id, 0, reply_shares.empty() ? nullptr : &reply_shares);
                if (p2pool_p2p_msglog_enabled())
                    std::cerr << "[P2P] OUT sharereply: shares_packed=" << reply_shares.size() << '\n';
                if (p2pool_p2p_trace_enabled()) {
                    std::cerr << "[SHARE] RECV getdata (p2pool: sharereq), SENT share data: " << reply_shares.size()
                              << " share(s) in sharereply\n";
                }
            }
        } else if (cmd == "sharereply" && tracker_) {
            if (p2pool_p2p_msglog_enabled())
                std::cerr << "[P2P] IN sharereply: payload_bytes=" << payload.size() << '\n';
            if (payload.size() >= 33) {
                size_t pos = 32;
                auto readVarint = [&]() -> uint64_t {
                    if (pos >= payload.size()) return 0;
                    uint8_t b = payload[pos++];
                    if (b < 0xfd) return b;
                    if (b == 0xfd && pos + 2 <= payload.size()) { uint16_t v; memcpy(&v, payload.data() + pos, 2); pos += 2; return v; }
                    if (b == 0xfe && pos + 4 <= payload.size()) { uint32_t v; memcpy(&v, payload.data() + pos, 4); pos += 4; return v; }
                    if (pos + 8 <= payload.size()) { uint64_t v; memcpy(&v, payload.data() + pos, 8); pos += 8; return v; }
                    return 0;
                };
                uint64_t result = readVarint();
                uint64_t n = (result == 0) ? readVarint() : 0;
                std::cout << "P2P: sharereply result=" << result << " n=" << n << std::endl;
                if (result == 0 && n > 0)
                    backfill_requests_success_.fetch_add(1, std::memory_order_relaxed);
                {
                    std::lock_guard<std::mutex> lk(peers_mutex_);
                    if (result == 0 && n > 0) {
                        peer_score_by_fd_[fd] += 2;
                        peer_empty_reply_streak_by_fd_[fd] = 0;
                        peer_ban_until_by_fd_.erase(fd);
                    } else {
                        peer_score_by_fd_[fd] -= 1;
                        const int streak = ++peer_empty_reply_streak_by_fd_[fd];
                        if (streak >= 5) {
                            peer_ban_until_by_fd_[fd] = std::chrono::steady_clock::now() + std::chrono::seconds(120);
                            peer_empty_reply_streak_by_fd_[fd] = 0;
                            std::cerr << "[PEER] Temporary backoff: fd=" << fd
                                      << " empty_sharereply_streak reached; ban=120s\n";
                        }
                    }
                }
                ingestPackedShareList(payload.data(), payload.size(), pos, n, fd);
            }
        } else if (cmd == "shares" && tracker_) {
            if (p2pool_p2p_msglog_enabled())
                std::cerr << "[P2P] IN shares: payload_bytes=" << payload.size() << '\n';
            if (!payload.empty()) {
                size_t pos = 0;
                auto readVarint = [&]() -> uint64_t {
                    if (pos >= payload.size()) return 0;
                    uint8_t b = payload[pos++];
                    if (b < 0xfd) return b;
                    if (b == 0xfd && pos + 2 <= payload.size()) { uint16_t v; memcpy(&v, payload.data() + pos, 2); pos += 2; return v; }
                    if (b == 0xfe && pos + 4 <= payload.size()) { uint32_t v; memcpy(&v, payload.data() + pos, 4); pos += 4; return v; }
                    if (pos + 8 <= payload.size()) { uint64_t v; memcpy(&v, payload.data() + pos, 8); pos += 8; return v; }
                    return 0;
                };
                uint64_t n = readVarint();
                std::cout << "P2P: shares n=" << n << std::endl;
                ingestPackedShareList(payload.data(), payload.size(), pos, n, fd);
            }
        } else {
            // Unknown command - keep connection, just skip (ping/sharereq/sharereply handled above)
        }
    }
    {
        std::lock_guard<std::mutex> lock(peers_mutex_);
        peer_fds_.erase(fd);
        peer_fds_in_.erase(fd);
        peer_fds_out_.erase(fd);
        peer_addr_by_fd_.erase(fd);
        peer_sub_version_by_fd_.erase(fd);
        peer_score_by_fd_.erase(fd);
        peer_empty_reply_streak_by_fd_.erase(fd);
        peer_ban_until_by_fd_.erase(fd);
    }
    p2pool_close_socket(fd);
}

bool P2pServer::readMessage(int fd, std::string& command, std::vector<uint8_t>& payload, int& out_err) {
    out_err = 0;
    uint8_t buf[8 + 12 + 4 + 4];
    size_t got_hdr = 0;
    if (!readExactly(fd, buf, sizeof(buf), &got_hdr)) {
        out_err = 1;  // 1=recv / EOF before full header
        if (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_msglog_enabled() || env_flag_nonempty(std::getenv("P2POOL_P2P_HANDSHAKE_HEX"))) {
            P2pCerrLockGuard loglk;
            if (got_hdr == 0)
                std::cerr << "[P2P] handshake recv: peer closed TCP before any header byte (0/28); our version may have been rejected or peer sent nothing\n";
            else {
                std::cerr << "[P2P] partial header recv_bytes=" << got_hdr << " compact_hex=" << hex_prefix64_compact(buf, got_hdr) << '\n';
                p2pool_hex_dump_lines(std::cerr, buf, got_hdr, 96);
            }
        }
        return false;
    }
    if (memcmp(buf, net_->p2p_prefix.data(), 8) != 0) {
        out_err = 2;  // 2=prefix
        if (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_msglog_enabled() || env_flag_nonempty(std::getenv("P2POOL_P2P_HANDSHAKE_HEX"))) {
            P2pCerrLockGuard loglk;
            std::cerr << "[P2P] bad PREFIX (expected " << hex_prefix64_compact(net_->p2p_prefix.data(), 8) << ") got first 8 bytes "
                      << hex_prefix64_compact(buf, 8) << " first28=" << hex_prefix64_compact(buf, sizeof(buf)) << '\n';
            p2pool_hex_dump_lines(std::cerr, buf, sizeof(buf), sizeof(buf));
        }
        return false;
    }
    command.assign(reinterpret_cast<char*>(buf + 8), 12);
    size_t nul = command.find('\0');
    if (nul != std::string::npos) command.resize(nul);
    const uint32_t len = readLE32(buf + 20);
    if (len > kMaxP2pPayloadBytes) {
        out_err = 3;  // 3=length
        return false;
    }
    payload.resize(len);
    size_t got_pl = 0;
    if (len && !readExactly(fd, payload.data(), len, &got_pl)) {
        out_err = 4;  // 4=payload read
        if (got_pl > 0 && (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_msglog_enabled() || env_flag_nonempty(std::getenv("P2POOL_P2P_HANDSHAKE_HEX")))) {
            P2pCerrLockGuard loglk;
            std::cerr << "[P2P] partial payload cmd=\"" << command << "\" declared_len=" << len << " recv_bytes=" << got_pl << '\n';
            p2pool_hex_dump_lines(std::cerr, payload.data(), got_pl, 128);
        }
        return false;
    }
    uint8_t checksum[4];
    memcpy(checksum, buf + 24, 4);
    auto hash = sha256d(payload.data(), payload.size());
    if (memcmp(hash.data(), checksum, 4) != 0) {
        out_err = 5;  // 5=checksum
        if (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_msglog_enabled() || env_flag_nonempty(std::getenv("P2POOL_P2P_HANDSHAKE_HEX"))) {
            P2pCerrLockGuard loglk;
            std::cerr << "[P2P] checksum mismatch cmd=\"" << command << "\" payload_len=" << payload.size() << " wire_checksum=" << hex_prefix64_compact(checksum, 4)
                      << " computed=" << hex_prefix64_compact(hash.data(), 4) << '\n';
            if (!payload.empty()) p2pool_hex_dump_lines(std::cerr, payload.data(), std::min(payload.size(), size_t(160)), 160);
        }
        return false;
    }
    if (p2pool_p2p_msglog_enabled()) {
        std::vector<uint8_t> frame(28 + payload.size());
        memcpy(frame.data(), buf, 28);
        if (!payload.empty()) memcpy(frame.data() + 28, payload.data(), payload.size());
        p2pool_log_p2p_frame(std::cerr, "IN", command.c_str(), frame.data(), frame.size());
    }
    if ((p2pool_p2p_msglog_enabled() || p2pool_p2p_trace_enabled()) && command == "version" && payload.size() >= 72) {
        const uint32_t pv = readLE32(payload.data());
        const uint64_t psvc = readLE64(payload.data() + 4);
        uint16_t peer_adv_p2p = 0;
        if (payload.size() >= 64) {
            peer_adv_p2p = static_cast<uint16_t>((static_cast<uint16_t>(payload[62]) << 8) | static_cast<uint16_t>(payload[63]));
        }
        const uint64_t nonce_le = readLE64(payload.data() + 64);
        size_t vpos = 72;
        uint64_t slen = 0;
        std::string psub = "(parse err)";
        if (readVarintLocal(payload.data(), payload.size(), vpos, slen) && vpos + slen <= payload.size() && slen <= 4096)
            psub.assign(reinterpret_cast<const char*>(payload.data() + vpos), static_cast<size_t>(slen));
        std::cerr << "[P2P] IN version: protocol=" << pv << " services=" << psvc << " nonce=" << nonce_le
                  << " peer_addr_from_advertised_port=" << peer_adv_p2p << " sub_version=\"" << psub << "\"\n";
    }
    if (p2pool_p2p_trace_enabled() && command == "version") {
        std::vector<uint8_t> full(28 + payload.size());
        memcpy(full.data(), buf, 28);
        if (!payload.empty()) memcpy(full.data() + 28, payload.data(), payload.size());
        P2pCerrLockGuard loglk;
        std::cerr << "[P2P] RECV version:\n";
        p2pool_hex_dump_lines(std::cerr, full.data(), full.size(), 64);
    }
    p2p_hex_dump("in", command, payload.data(), payload.size());
    return true;
}

bool P2pServer::sendVersion(int fd, const std::string& peer_addr, uint16_t peer_port, uint64_t nonce_override) {
    /*
     * Это НЕ Bitcoin Core «version» (нет network time, relay, start_height).
     * Формат как в jtoomim/p2pool p2p.py message_version: uint32 protocol LE, uint64 services LE,
     * addr_to/addr_from по 26 байт (8 services + 16 IPv4-mapped + 2 port big-endian),
     * uint64 nonce LE, VarStr sub_version (длина varint + байты без завершающего '\\0'),
     * uint32 mode LE (=1), 32 байта best_share_hash (нули если нет).
     */
    auto push_ipv4_mapped = [](std::vector<uint8_t>& o, const std::string& ip) {
        for (int i = 0; i < 10; ++i) o.push_back(0);
        o.push_back(0xff);
        o.push_back(0xff);
        in_addr a{};
        if (inet_pton(AF_INET, ip.c_str(), &a) == 1) {
            uint32_t v = ntohl(a.s_addr);
            o.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
            o.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
            o.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
            o.push_back(static_cast<uint8_t>(v & 0xff));
        } else {
            o.push_back(0);
            o.push_back(0);
            o.push_back(0);
            o.push_back(0);
        }
    };

    std::vector<uint8_t> pl;
    const uint32_t v = net_->protocol_version;
    appendLE32(pl, v);
    const uint64_t services = 0;
    appendLE64(pl, services);

    // addr_to
    appendLE64(pl, services);
    push_ipv4_mapped(pl, peer_addr);
    appendBE16(pl, peer_port);

    // addr_from (must not be 127.0.0.1 for most public peers — match Python getHost().host)
    const std::string my_ip = p2p_addr_from_my_ipv4(fd);
    appendLE64(pl, services);
    push_ipv4_mapped(pl, my_ip);
    appendBE16(pl, port_);
    const uint64_t nonce = (nonce_override != 0) ? nonce_override : my_nonce_;
    appendLE64(pl, nonce);
    // VarStr like Python p2pool.__version__ (VarInt length + bytes). Логи пиров: client version.
    const char* sv = std::getenv("P2POOL_SUB_VERSION");
    std::string sub = (sv && sv[0]) ? std::string(sv) : (std::string("p2pool-cc/0.1.0 ") + net_->name);
    if (sub.size() > 512) sub.resize(512);
    appendVarStrLocal(pl, sub);
    appendLE32(pl, 1u);  // mode = 1 (legacy compatibility, jtoomim p2p.py)
    // best_share_hash: advertise current best if available, else None (32 zero bytes).
    // P2POOL_P2P_VERSION_NO_BEST=1 — не слать best в первом кадре (обход старых/кастомных пиров, где разбор хвоста ломает handshake).
    bool pushed_best = false;
    const bool omit_best = env_flag_nonempty(std::getenv("P2POOL_P2P_VERSION_NO_BEST"));
    if (!omit_best && tracker_) {
        auto best = tracker_->best_share_hash();
        if (best.has_value()) {
            pl.insert(pl.end(), best->begin(), best->end());
            pushed_best = true;
        }
    }
    if (!pushed_best) {
        for (int i = 0; i < 32; ++i) pl.push_back(0);
    }
    if (p2pool_p2p_msglog_enabled() || p2pool_p2p_trace_enabled()) {
        uint256_t best_log{};
        if (pushed_best && tracker_) {
            auto b = tracker_->best_share_hash();
            if (b) best_log = *b;
        }
        std::cerr << "[P2P] OUT version: best_share_hash=" << uint256_hex_be(best_log)
                  << (pushed_best ? "" : " (genesis / empty chain)") << '\n';
    }
    if (p2pool_p2p_msglog_enabled() || p2pool_p2p_trace_enabled()) {
        std::cerr << "[P2P] OUT version: protocol=" << v << " services=0"
                  << " addr_to_tcp_port=" << peer_port << " (peer's TCP endpoint)"
                  << " addr_from=" << my_ip << ":" << port_ << " (our P2P listen port, must match " << port_ << ")"
                  << " sub_version=\"" << sub << "\" omit_best=" << (omit_best ? "1" : "0") << "\n";
    }
    return sendPacket(fd, "version", pl.data(), pl.size());
}

bool P2pServer::sendPacket(int fd, const std::string& command, const uint8_t* payload, size_t payload_len) {
    if (payload_len > kMaxP2pPayloadBytes) return false;
    uint8_t header[28];
    memcpy(header, net_->p2p_prefix.data(), 8);
    memset(header + 8, 0, 12);
    memcpy(header + 8, command.c_str(), std::min(command.size(), size_t(12)));
    putLE32(header + 20, static_cast<uint32_t>(payload_len));
    uint256_t h;
    if (payload_len > 0) {
        h = sha256d(payload, payload_len);
    } else {
        static const uint8_t empty[1] = {0};
        h = sha256d(empty, 0);
    }
    memcpy(header + 24, h.data(), 4);
    std::vector<uint8_t> packet;
    packet.reserve(28 + payload_len);
    packet.insert(packet.end(), header, header + 28);
    if (payload_len > 0) packet.insert(packet.end(), payload, payload + payload_len);
    if (p2pool_p2p_msglog_enabled())
        p2pool_log_p2p_frame(std::cerr, "OUT", command.c_str(), packet.data(), packet.size());
    if (p2pool_p2p_trace_enabled() && command == "version") {
        P2pCerrLockGuard loglk;
        std::cerr << "[P2P] SENT version:\n";
        p2pool_hex_dump_lines(std::cerr, packet.data(), packet.size(), 64);
    }
    p2p_hex_dump("out", command, payload, payload_len);
    p2p_hex_dump_full_wire("out", packet.data(), packet.size());
    return writeExactly(fd, packet.data(), packet.size());
}

static void appendVarint(std::vector<uint8_t>& out, uint64_t v) {
    if (v < 0xfd) { out.push_back((uint8_t)v); return; }
    if (v <= 0xffff) { out.push_back(0xfd); out.push_back(v & 0xff); out.push_back((v >> 8) & 0xff); return; }
    out.push_back(0xfe);
    for (int i = 0; i < 4; ++i) out.push_back((v >> (i*8)) & 0xff);
}

void P2pServer::sendShareReply(int fd, const uint8_t id[32], uint8_t result,
                              const std::vector<std::vector<uint8_t>>* shares) {
    std::vector<uint8_t> payload;
    payload.insert(payload.end(), id, id + 32);
    payload.push_back(result);
    if (shares && !shares->empty()) {
        appendVarint(payload, shares->size());
        for (const auto& sh : *shares)
            payload.insert(payload.end(), sh.begin(), sh.end());
    } else {
        appendVarint(payload, 0);
    }
    sendPacket(fd, "sharereply", payload.data(), payload.size());
}

void P2pServer::ingestPackedShareList(const uint8_t* payload, size_t len, size_t& pos, uint64_t n, int fd) {
    std::string peer_plain;
    std::string sub_ver;
    if (fd >= 0) {
        std::lock_guard<std::mutex> lk_info(peers_mutex_);
        auto it = peer_addr_by_fd_.find(fd);
        if (it != peer_addr_by_fd_.end()) peer_plain = peer_tag_strip(it->second);
        auto iv = peer_sub_version_by_fd_.find(fd);
        if (iv != peer_sub_version_by_fd_.end()) sub_ver = iv->second;
    }
    const bool peer_is_python = sub_version_suggests_python_p2pool(sub_ver);
    const size_t payload_remain = (len > pos) ? (len - pos) : 0;
    uint64_t n_loop = n;
    const uint64_t max_items_from_wire = static_cast<uint64_t>(payload_remain / 3u);  // min type varint + len varint + 1 byte body
    if (n_loop > max_items_from_wire) n_loop = max_items_from_wire;
    if (n_loop > kMaxPackedShareListItems) n_loop = kMaxPackedShareListItems;
    if (n_loop != n && (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_share_wire_diag_enabled())) {
        std::cerr << "[P2P] ingestPackedShareList: clamped declared count=" << n << " to " << n_loop
                  << " (payload_remain=" << payload_remain << " peer=" << (peer_plain.empty() ? "?" : peer_plain) << ")\n";
    }
    if (n_loop > 0 && p2pool_p2p_peer_diag_enabled() && fd >= 0)
        std::cerr << "[P2P] Received shares from " << (peer_plain.empty() ? "?" : peer_plain) << ", count=" << n_loop << '\n';
    size_t added = 0;
    std::map<uint256_t, int> best_lineage_dist;
    if (tracker_) {
        auto best = tracker_->best_share_hash();
        if (best.has_value()) {
            uint256_t cur = *best;
            best_lineage_dist[cur] = 0;
            for (size_t i = 0; i < 1024; ++i) {
                uint256_t p{};
                if (!tracker_->get_parent(cur, p) || uint256_is_zero(p)) break;
                if (best_lineage_dist.find(p) != best_lineage_dist.end()) break;
                best_lineage_dist[p] = static_cast<int>(i) + 1;
                cur = p;
            }
        }
    }
    struct InboundPackedShare {
        uint64_t type_val = 0;
        std::vector<uint8_t> wire;
        int distance = 1000000;  // lower is better
    };
    std::vector<InboundPackedShare> inbound_items;
    if (n_loop > 0) inbound_items.reserve(static_cast<size_t>(n_loop));
    auto readVarint = [&]() -> uint64_t {
        if (pos >= len) return 0;
        uint8_t b = payload[pos++];
        if (b < 0xfd) return b;
        if (b == 0xfd && pos + 2 <= len) { uint16_t v; memcpy(&v, payload + pos, 2); pos += 2; return v; }
        if (b == 0xfe && pos + 4 <= len) { uint32_t v; memcpy(&v, payload + pos, 4); pos += 4; return v; }
        if (pos + 8 <= len) { uint64_t v; memcpy(&v, payload + pos, 8); pos += 8; return v; }
        return 0;
    };
    size_t rejected = 0;
    for (uint64_t i = 0; i < n_loop && pos < len; ++i) {
        if (pos >= len) break;
        size_t item_start = pos;
        uint64_t type_val = readVarint();
        uint64_t cont_len = readVarint();
        if (cont_len > kMaxSinglePackedShareBytes) {
            if (p2pool_p2p_peer_diag_enabled() || p2pool_p2p_share_wire_diag_enabled()) {
                std::cerr << "[P2P] ingestPackedShareList: absurd cont_len=" << cont_len << " from peer="
                          << (peer_plain.empty() ? "?" : peer_plain) << " (drop rest)\n";
            }
            break;
        }
        if (pos + cont_len > len) {
            if (p2pool_p2p_share_wire_diag_enabled()) {
                std::string pl;
                if (fd >= 0) {
                    std::lock_guard<std::mutex> lk(peers_mutex_);
                    auto it = peer_addr_by_fd_.find(fd);
                    if (it != peer_addr_by_fd_.end() && !it->second.empty()) pl = it->second;
                }
                const size_t br = pl.find(" [");
                if (br != std::string::npos) pl.resize(br);
                std::cerr << "[P2P IN] shares from " << (pl.empty() ? "?" : pl) << ": (truncated payload; cont_len=" << cont_len
                          << " pos=" << pos << " len=" << len << ")\n";
            }
            break;
        }
        size_t item_end = pos + static_cast<size_t>(cont_len);
        std::vector<uint8_t> wire(payload + item_start, payload + item_end);
        pos += cont_len;
        if (wire.empty()) {
            ++rejected;
            if (rejected <= 3)
                std::cout << "P2P: reject share (empty wire) type=" << type_val << " payload_len=" << cont_len << std::endl;
            if (p2pool_p2p_share_wire_diag_enabled()) {
                std::string pl;
                if (fd >= 0) {
                    std::lock_guard<std::mutex> lk(peers_mutex_);
                    auto it = peer_addr_by_fd_.find(fd);
                    if (it != peer_addr_by_fd_.end() && !it->second.empty()) pl = it->second;
                }
                const size_t br = pl.find(" [");
                if (br != std::string::npos) pl.resize(br);
                std::cerr << "[P2P IN] shares from " << (pl.empty() ? "?" : pl) << ":\n";
                std::cerr << "  - share_hash: n/a\n";
                std::cerr << "  - validation_result: FAIL (empty packed share)\n";
                std::cerr << "  - added_to_tracker: NO\n";
            }
            continue;
        }
        InboundPackedShare item;
        item.type_val = type_val;
        item.wire = std::move(wire);
        ShareChainMeta pm_pre{};
        if (share_wire_parse_meta(item.wire.data(), item.wire.size(), pm_pre, net_->p2pool_segwit_activation_version) &&
            !uint256_is_zero(pm_pre.previous_share_hash)) {
            auto it = best_lineage_dist.find(pm_pre.previous_share_hash);
            if (it != best_lineage_dist.end()) item.distance = it->second + 1;
        }
        inbound_items.push_back(std::move(item));
    }
    std::stable_sort(inbound_items.begin(), inbound_items.end(),
                     [](const InboundPackedShare& a, const InboundPackedShare& b) { return a.distance < b.distance; });
    if (!inbound_items.empty()) {
        size_t best_lineage_count = 0;
        for (const auto& it : inbound_items) if (it.distance < 1000000) ++best_lineage_count;
        const size_t orphan_count = inbound_items.size() - best_lineage_count;
        if (best_lineage_count > 0) {
            std::cerr << "[INGEST] Buffer size: " << inbound_items.size() << ", best-lineage: " << best_lineage_count
                      << ", orphan: " << orphan_count << '\n';
        }
    }
    for (const auto& inbound : inbound_items) {
        uint64_t type_val = inbound.type_val;
        const std::vector<uint8_t>& wire = inbound.wire;
        ShareChainMeta pm;
        const bool pm_ok = share_wire_parse_meta(wire.data(), wire.size(), pm, net_->p2pool_segwit_activation_version);
        auto h_canon = share_header_hash_from_wire(wire.data(), wire.size(), net_->identifier.data(),
                                                   net_->p2pool_segwit_activation_version);
        const bool canonical = (h_canon.size() == 32);
        uint256_t key{};
        if (canonical)
            memcpy(key.data(), h_canon.data(), 32);
        else {
            uint256_t rawh = sha256d(wire.data(), wire.size());
            memcpy(key.data(), rawh.data(), 32);
        }
        bool prev_all_zero = true;
        for (int j = 0; j < 32; ++j)
            if (pm.previous_share_hash[(size_t)j] != 0) {
                prev_all_zero = false;
                break;
            }
        StoredShare parent_wire;
        const bool parent_known = prev_all_zero || tracker_->get(pm.previous_share_hash, parent_wire);
        auto header_bits = share_header_80_and_bits_from_wire(wire.data(), wire.size(), net_->identifier.data(),
                                                               net_->p2pool_segwit_activation_version);
        bool pow_ok = false;
        if (header_bits && header_bits->first.size() == 80) {
            if (net_->name == "digibyte") {
                auto ph_s = pow_hash(PowAlgo::SHA256D, header_bits->first.data());
                auto ph_c = pow_hash(PowAlgo::SCRYPT, header_bits->first.data());
                pow_ok = hash_meets_target(ph_s, header_bits->second) || hash_meets_target(ph_c, header_bits->second);
            } else {
                uint256_t ph = pow_hash(net_->pow_algo, header_bits->first.data());
                pow_ok = hash_meets_target(ph, header_bits->second);
            }
        }
        uint32_t sh_ts = 0;
        const bool ts_parse = share_wire_extract_min_header_timestamp(wire.data(), wire.size(), &sh_ts);
        ShareWireExplorerInfo mh_in{};
        const bool mh_in_ok = share_wire_extract_min_header_info(wire.data(), wire.size(), mh_in);
        std::string fail_reasons;
        if (!pm_ok) fail_reasons += "meta_parse;";
        if (!canonical) fail_reasons += "no_header_hash;";
        if (!pow_ok) fail_reasons += "pow;";
        if (!prev_all_zero && !parent_known) fail_reasons += "unknown_parent;";
        if (!ts_parse) fail_reasons += "min_header_ts;";
        const bool strict_ok =
            pm_ok && canonical && pow_ok && (prev_all_zero || parent_known) && ts_parse;
        if (!strict_ok && fail_reasons.empty()) fail_reasons = "other;";
        if (peer_is_python && std::getenv("P2POOL_WIRE_COMPARE") && std::getenv("P2POOL_WIRE_COMPARE")[0] != '0') {
            std::vector<uint8_t> local_copy;
            {
                std::lock_guard<std::mutex> lk_d(diag_mutex_);
                local_copy = last_broadcast_share_wire_;
            }
            if (!local_copy.empty()) {
                std::cerr << "[WIRE_COMPARE] (last local broadcast vs this inbound Python share)\n";
                log_wire_compare_stderr("local", local_copy.data(), local_copy.size(), wire.data(), wire.size());
            }
        }
        const bool want_py_validate_log =
            peer_is_python && (p2pool_validate_python_share_log_enabled() || p2pool_p2p_share_wire_diag_enabled() ||
                                p2pool_p2p_peer_diag_enabled());
        if (want_py_validate_log) {
            std::cerr << "[VALIDATE] Share from Python peer " << (peer_plain.empty() ? "?" : peer_plain) << ":\n";
            std::cerr << "  share_type: " << type_val << " (expected " << static_cast<unsigned>(net_->p2pool_share_type_version) << " NewShare)\n";
            std::cerr << "  share_version (min_header): " << (mh_in_ok ? std::to_string(mh_in.version) : std::string("(n/a)")) << '\n';
            std::cerr << "  timestamp: " << (ts_parse ? std::to_string(static_cast<unsigned long>(sh_ts)) : std::string("(n/a)")) << '\n';
            std::cerr << "  previous_share_hash: " << uint256_hex_be(pm.previous_share_hash) << '\n';
            std::cerr << "  bits: " << (header_bits ? compact_bits_hex(header_bits->second) : std::string("(n/a)")) << '\n';
            std::cerr << "  PoW check: " << (pow_ok ? "OK" : "FAIL") << (pow_ok ? "" : " (header hash vs bits)") << '\n';
            std::cerr << "  Parent share exists: " << ((prev_all_zero || parent_known) ? "YES" : "NO") << '\n';
            std::cerr << "  Timestamp valid: " << (ts_parse ? "YES" : "NO") << '\n';
            std::cerr << "  Coinbase valid: not_checked (full coinbase not re-run on P2P ingest path)\n";
        }
        if (pm_ok && !prev_all_zero && !parent_known) {
            if (p2pool_p2p_peer_diag_enabled()) {
                std::cerr << "[TRACKER] Parent missing: hash=" << uint256_hex_be(pm.previous_share_hash)
                          << ", requesting from peers\n";
            }
            enqueueShareRequest(pm.previous_share_hash, 1);
        }
        const bool was_requested = [this, &key]() {
            std::lock_guard<std::mutex> lk(peers_mutex_);
            return recent_share_requests_.find(key) != recent_share_requests_.end();
        }();
        if (!tracker_->add(wire)) {
            ++rejected;
            if (was_requested) {
                std::cerr << "[P2P] Received requested share: hash=" << uint256_hex_be(key) << ", added=NO\n";
            }
            if (p2pool_p2p_share_wire_diag_enabled()) {
                std::string pl;
                if (fd >= 0) {
                    std::lock_guard<std::mutex> lk(peers_mutex_);
                    auto it = peer_addr_by_fd_.find(fd);
                    if (it != peer_addr_by_fd_.end() && !it->second.empty()) pl = it->second;
                }
                const size_t br = pl.find(" [");
                if (br != std::string::npos) pl.resize(br);
                std::cerr << "[P2P IN] shares from " << (pl.empty() ? "?" : pl) << ":\n";
                std::cerr << "  - share_hash: " << uint256_hex_be(key) << '\n';
                std::cerr << "  - prev_share_hash: " << uint256_hex_be(pm.previous_share_hash) << '\n';
                std::cerr << "  - share_bits: "
                          << (header_bits ? compact_bits_hex(header_bits->second) : std::string("(n/a)")) << '\n';
                if (mh_in_ok) std::cerr << "  - min_header_version: " << mh_in.version << " timestamp: " << mh_in.timestamp << '\n';
                std::cerr << "  - validation_result: FAIL (tracker_add_rejected)\n";
                std::cerr << "  - added_to_tracker: NO\n";
                std::cerr << "  - wire_size: " << wire.size() << " bytes\n";
                std::cerr << "  - first 64 bytes: " << hex_prefix64_compact(wire.data(), wire.size()) << '\n';
            }
            if (want_py_validate_log)
                std::cerr << "  Overall: REJECTED (tracker did not accept)\n";
            continue;
        }
        if (was_requested) {
            std::cerr << "[P2P] Received requested share: hash=" << uint256_hex_be(key) << ", added=YES\n";
        }
        const size_t depth = tracker_->chain_depth(key);
        if (p2pool_p2p_share_wire_diag_enabled()) {
            std::string pl;
            if (fd >= 0) {
                std::lock_guard<std::mutex> lk(peers_mutex_);
                auto it = peer_addr_by_fd_.find(fd);
                if (it != peer_addr_by_fd_.end() && !it->second.empty()) pl = it->second;
            }
            const size_t br = pl.find(" [");
            if (br != std::string::npos) pl.resize(br);
            std::cerr << "[P2P IN] shares from " << (pl.empty() ? "?" : pl) << ":\n";
            std::cerr << "  - share_hash: " << uint256_hex_be(key) << '\n';
            std::cerr << "  - prev_share_hash: " << uint256_hex_be(pm.previous_share_hash) << '\n';
            std::cerr << "  - share_height: " << depth << '\n';
            std::cerr << "  - share_bits: " << (header_bits ? compact_bits_hex(header_bits->second) : std::string("(n/a)")) << '\n';
            if (mh_in_ok)
                std::cerr << "  - min_header_version: " << mh_in.version << " timestamp: " << mh_in.timestamp << '\n';
            std::cerr << "  - validation_result: " << (strict_ok ? "OK" : "FAIL") << " (" << (strict_ok ? "strict checks" : fail_reasons) << ")\n";
            std::cerr << "  - added_to_tracker: YES\n";
            std::cerr << "  - wire_size: " << wire.size() << " bytes\n";
            std::cerr << "  - first 64 bytes: " << hex_prefix64_compact(wire.data(), wire.size()) << '\n';
        }
        if (want_py_validate_log)
            std::cerr << "  Overall: " << (strict_ok ? "ACCEPTED (strict checks)" : "STORED (non-strict path; see fail flags)")
                      << '\n';
        if (p2pool_p2p_msglog_enabled() || p2pool_p2p_trace_enabled()) {
            std::string peer_disp;
            if (fd >= 0) {
                std::lock_guard<std::mutex> lk(peers_mutex_);
                auto it = peer_addr_by_fd_.find(fd);
                if (it != peer_addr_by_fd_.end() && !it->second.empty()) peer_disp = it->second;
            }
            std::cerr << "[SHARE] Received share hash=" << uint256_hex_be(key) << " prev=" << uint256_hex_be(pm.previous_share_hash)
                      << " height=" << depth;
            if (!peer_disp.empty()) std::cerr << " peer=" << peer_disp;
            std::cerr << "\n";
            std::cerr << "[SHARE] Validation: PoW=" << (pow_ok ? "OK" : "FAIL") << " prev_known_before_add=" << (parent_known ? "OK" : "FAIL")
                      << " meta_parse=" << (pm_ok ? "OK" : "FAIL") << " canonical_header=" << (canonical ? "OK" : "FAIL")
                      << " min_header_ts=" << (ts_parse ? "OK" : "FAIL");
            if (ts_parse) std::cerr << " ts=" << sh_ts;
            std::cerr << "\n";
        }
        ++added;
        std::string hex = uint256_hex_be(key);
        if (on_share_added_) on_share_added_(hex);
        if (on_share_observed_) on_share_observed_(hex, wire);
        /* Block detection must run even when canonical header hash failed (fallback tracker key):
         * header+bits often still parse; skipping hid network blocks from "Blocks found in last day". */
        if (header_bits && header_bits->first.size() == 80 && on_block_found_) {
            bool is_block = false;
            uint256_t block_hash;
            if (net_->name == "digibyte") {
                auto ph_s = pow_hash(PowAlgo::SHA256D, header_bits->first.data());
                auto ph_c = pow_hash(PowAlgo::SCRYPT, header_bits->first.data());
                if (hash_meets_target(ph_s, header_bits->second)) { is_block = true; block_hash = ph_s; }
                else if (hash_meets_target(ph_c, header_bits->second)) { is_block = true; block_hash = ph_c; }
            } else {
                block_hash = pow_hash(net_->pow_algo, header_bits->first.data());
                is_block = hash_meets_target(block_hash, header_bits->second);
            }
            if (is_block) {
                std::string block_hex;
                for (int j = 31; j >= 0; --j) {
                    char buf[4];
                    snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned char>(block_hash.data()[j]));
                    block_hex += buf;
                }
                if (p2pool_block_log_enabled()) {
                    std::cerr << "[BLOCK] Block found in P2P share! hash=" << block_hex << " height=" << depth
                              << " block_target=0x" << std::hex << header_bits->second << std::dec
                              << " share_key=" << hex << " canonical=" << (canonical ? "yes" : "no") << '\n';
                }
                on_block_found_(block_hex);
            }
        }
    }
    if (n > 0) std::cout << "P2P: ingest shares added=" << added << "/" << n
                         << " rejected=" << rejected << std::endl;
}

void P2pServer::broadcastShares(const std::vector<std::vector<uint8_t>>& wires) {
    if (wires.empty() || !running_) return;
    const size_t max_chunk = 900000;
    size_t start = 0;
    while (start < wires.size()) {
        size_t end = start;
        size_t sz = 9;
        while (end < wires.size() && sz + wires[end].size() <= max_chunk) {
            sz += wires[end].size();
            ++end;
        }
        if (end == start) end = start + 1;
        std::vector<uint8_t> payload;
        appendVarint(payload, end - start);
        for (size_t k = start; k < end; ++k)
            payload.insert(payload.end(), wires[k].begin(), wires[k].end());
        std::vector<int> fds;
        std::vector<std::string> peer_labels;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            fds.assign(peer_fds_.begin(), peer_fds_.end());
            peer_labels.reserve(fds.size());
            for (int pfd : fds) {
                auto it = peer_addr_by_fd_.find(pfd);
                peer_labels.push_back((it != peer_addr_by_fd_.end() && !it->second.empty()) ? it->second : std::string("?"));
            }
        }
        std::cout << "[DIAG] Broadcasting share to " << fds.size() << " peers" << std::endl;
        for (const auto& p : peer_labels)
            std::cout << "[DIAG] Sending to peer: " << p << std::endl;
        if (p2pool_p2p_trace_enabled() && tracker_ && start < wires.size()) {
            const auto& w0 = wires[start];
            auto hb = share_header_hash_from_wire(w0.data(), w0.size(), net_->identifier.data(),
                                                  net_->p2pool_segwit_activation_version);
            uint256_t bkey{};
            if (hb.size() == 32)
                memcpy(bkey.data(), hb.data(), 32);
            else {
                uint256_t rw = sha256d(w0.data(), w0.size());
                memcpy(bkey.data(), rw.data(), 32);
            }
            const size_t dep = tracker_->chain_depth(bkey);
            std::cerr << "[SHARE] Broadcasting new share: hash=" << uint256_hex_be(bkey) << ", height=" << dep << "\n";
            std::cerr << "[SHARE] SENT inv to " << fds.size() << " peers (p2pool wire: message name is \"shares\", not inv)\n";
            std::cerr << "[SHARE] RECV getdata, SENT share data: (n/a for this push — peers fetch via sharereq / sharereply)\n";
        }
        if (p2pool_p2p_share_wire_diag_enabled()) {
            for (size_t k = start; k < end; ++k)
                log_p2p_out_shares_one(net_, tracker_, wires[k]);
        }
        std::string shh_diag = "(n/a)";
        if (start < wires.size()) {
            {
                std::lock_guard<std::mutex> lk_d(diag_mutex_);
                last_broadcast_share_wire_ = wires[start];
            }
            auto hb = share_header_hash_from_wire(wires[start].data(), wires[start].size(), net_->identifier.data(),
                                                  net_->p2pool_segwit_activation_version);
            if (hb.size() == 32) {
                uint256_t bkey{};
                memcpy(bkey.data(), hb.data(), 32);
                shh_diag = uint256_hex_be(bkey);
            }
        }
        for (size_t fi = 0; fi < fds.size(); ++fi) {
            const int pfd = fds[fi];
            const std::string& raw_lbl = fi < peer_labels.size() ? peer_labels[fi] : std::string("?");
            const std::string pl = peer_tag_strip(raw_lbl);
            const bool ok = sendPacket(pfd, "shares", payload.data(), payload.size());
            if (p2pool_p2p_peer_diag_enabled()) {
                std::cerr << "[P2P] Sending share to " << (pl.empty() ? "?" : pl) << ", share_hash=" << shh_diag << '\n';
                std::cerr << (ok ? "[P2P] Share sent successfully to " : "[P2P] Share send failed to ")
                          << (pl.empty() ? "?" : pl) << '\n';
            }
        }
        start = end;
    }
}

void P2pServer::requestShare(const uint256_t& share_hash, uint64_t parents) {
    if (uint256_is_zero(share_hash)) return;
    std::vector<int> fds;
    {
        std::lock_guard<std::mutex> lock(peers_mutex_);
        const auto now = std::chrono::steady_clock::now();
        auto it = recent_share_requests_.find(share_hash);
        if (it != recent_share_requests_.end() && (now - it->second) < std::chrono::seconds(15)) return;
        recent_share_requests_[share_hash] = now;
        for (int pfd : peer_fds_) {
            auto bi = peer_ban_until_by_fd_.find(pfd);
            if (bi != peer_ban_until_by_fd_.end() && now < bi->second) continue;
            fds.push_back(pfd);
        }
        std::stable_sort(fds.begin(), fds.end(), [this](int a, int b) {
            const int sa = (peer_score_by_fd_.count(a) ? peer_score_by_fd_.at(a) : 0);
            const int sb = (peer_score_by_fd_.count(b) ? peer_score_by_fd_.at(b) : 0);
            return sa > sb;
        });
    }
    if (!fds.empty())
        backfill_requests_sent_.fetch_add(1, std::memory_order_relaxed);
    std::cerr << "[P2P] Requesting share from peers: hash=" << uint256_hex_be(share_hash) << " peers=" << fds.size()
              << " parents=" << parents << '\n';
    for (int fd : fds) {
        std::vector<uint8_t> req;
        uint8_t req_id[32];
        for (int i = 0; i < 32; ++i) req_id[i] = static_cast<uint8_t>(std::rand() & 0xff);
        req.insert(req.end(), req_id, req_id + 32);
        req.push_back(1);
        req.insert(req.end(), share_hash.begin(), share_hash.end());
        appendVarint(req, parents);
        req.push_back(0);
        sendPacket(fd, "sharereq", req.data(), req.size());
    }
}

void P2pServer::requestBackfillFromBest(size_t max_depth, size_t max_requests, uint64_t parents) {
    backfillBestChain(max_depth, max_requests, parents);
}

P2pServer::SchedulerStats P2pServer::getSchedulerStats() const {
    SchedulerStats s{};
    {
        std::lock_guard<std::mutex> lock(peers_mutex_);
        s.queue_depth = static_cast<uint64_t>(request_queue_.size());
        s.pending_requests = static_cast<uint64_t>(request_pending_.size());
    }
    s.backfill_sent = backfill_requests_sent_.load(std::memory_order_relaxed);
    s.backfill_success = backfill_requests_success_.load(std::memory_order_relaxed);
    return s;
}

P2pServer::PeerScoreHistogram P2pServer::getPeerScoreHistogram() const {
    PeerScoreHistogram h{};
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(peers_mutex_);
    for (int fd : peer_fds_) {
        ++h.total;
        auto bi = peer_ban_until_by_fd_.find(fd);
        if (bi == peer_ban_until_by_fd_.end() || now >= bi->second) ++h.active;
        const int raw = (peer_score_by_fd_.count(fd) ? peer_score_by_fd_.at(fd) : 0);
        const int quality = std::max(0, std::min(100, 50 + raw * 10));
        if (quality < 25) ++h.buckets[0];
        else if (quality < 50) ++h.buckets[1];
        else if (quality < 75) ++h.buckets[2];
        else ++h.buckets[3];
    }
    return h;
}

void P2pServer::enqueueShareRequest(const uint256_t& hash, int priority) {
    if (uint256_is_zero(hash)) return;
    if (priority < 0) priority = 0;
    if (priority > 2) priority = 2;
    std::lock_guard<std::mutex> lock(peers_mutex_);
    if (request_pending_.find(hash) != request_pending_.end()) return;
    ShareRequest r;
    r.share_hash = hash;
    r.priority = priority;
    r.created = std::chrono::steady_clock::now();
    r.retry_count = 0;
    r.seq = ++request_seq_;
    request_queue_.push(r);
    request_pending_.insert(hash);
    std::cerr << "[SCHEDULER] Enqueued: hash=" << uint256_hex_be(hash) << ", priority=" << priority
              << ", queue_size=" << request_queue_.size() << '\n';
}

std::vector<uint256_t> P2pServer::schedulerNextBatch(int max_count, int max_per_peer) {
    std::vector<uint256_t> out;
    if (max_count <= 0 || max_per_peer <= 0) return out;
    std::lock_guard<std::mutex> lock(peers_mutex_);
    peer_request_counts_.clear();
    for (int fd : peer_fds_) peer_request_counts_[fd] = 0;
    const int peer_cap = static_cast<int>(peer_fds_.empty() ? 0 : peer_fds_.size() * max_per_peer);
    const int limit = std::min(max_count, peer_cap);
    while (!request_queue_.empty() && static_cast<int>(out.size()) < limit) {
        ShareRequest r = request_queue_.top();
        request_queue_.pop();
        out.push_back(r.share_hash);
    }
    return out;
}

void P2pServer::schedulerMarkComplete(const uint256_t& hash) {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    request_pending_.erase(hash);
}

void P2pServer::schedulerMarkFailed(const uint256_t& hash) {
    std::lock_guard<std::mutex> lock(peers_mutex_);
    request_pending_.erase(hash);
}

void P2pServer::processScheduledRequests(int max_count, int max_per_peer, uint64_t parents) {
    const auto batch = schedulerNextBatch(max_count, max_per_peer);
    for (const auto& h : batch) {
        requestShare(h, parents);
        schedulerMarkComplete(h);
    }
    if (!batch.empty()) {
        std::lock_guard<std::mutex> lock(peers_mutex_);
        std::cerr << "[SCHEDULER] Batch sent: count=" << batch.size()
                  << ", pending=" << request_pending_.size() << '\n';
    }
}

void P2pServer::backfillBestChain(size_t max_depth, size_t max_requests, uint64_t parents) {
    if (!tracker_) return;
    const auto best = tracker_->best_share_hash();
    if (!best.has_value()) return;
    std::cerr << "[BACKFILL] Starting backfill from best: hash=" << uint256_hex_be(*best)
              << " max_depth=" << max_depth << '\n';
    const auto missing = tracker_->collect_missing_parents_from_best(max_depth, max_requests);
    size_t requested = 0;
    for (const auto& h : missing) {
        enqueueShareRequest(h, 0);
        ++requested;
    }
    processScheduledRequests(10, 3, parents);
    std::cerr << "[BACKFILL] Backfill complete: depth_scan=" << max_depth << " requested=" << requested << '\n';
}

bool P2pServer::sendPing(int fd) {
    // Python p2pool message_ping = empty composed type.
    return sendPacket(fd, "ping", nullptr, 0);
}

bool P2pServer::sendAddrMe(int fd, uint16_t port) {
    uint8_t p[2];
    p[0] = static_cast<uint8_t>(port & 0xff);
    p[1] = static_cast<uint8_t>((port >> 8) & 0xff);
    return sendPacket(fd, "addrme", p, 2);
}

void P2pServer::sendGetAddrs(int fd, uint32_t count) {
    uint8_t p[4];
    p[0] = static_cast<uint8_t>(count & 0xff);
    p[1] = static_cast<uint8_t>((count >> 8) & 0xff);
    p[2] = static_cast<uint8_t>((count >> 16) & 0xff);
    p[3] = static_cast<uint8_t>((count >> 24) & 0xff);
    sendPacket(fd, "getaddrs", p, 4);
}

void P2pServer::sendAddrs(int fd, const std::vector<std::pair<std::string, uint16_t>>& addrs) {
    auto append_addr_type = [](std::vector<uint8_t>& o, const std::string& ip, uint16_t port) {
        uint64_t services = 0;
        o.insert(o.end(), reinterpret_cast<uint8_t*>(&services), reinterpret_cast<uint8_t*>(&services) + 8);
        for (int i = 0; i < 10; ++i) o.push_back(0);
        o.push_back(0xff);
        o.push_back(0xff);
        in_addr a{};
        if (inet_pton(AF_INET, ip.c_str(), &a) == 1) {
            uint32_t v = ntohl(a.s_addr);
            o.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
            o.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
            o.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
            o.push_back(static_cast<uint8_t>(v & 0xff));
        } else {
            o.insert(o.end(), {0, 0, 0, 0});
        }
        uint16_t be = htons(port);
        o.push_back(static_cast<uint8_t>((be >> 8) & 0xff));
        o.push_back(static_cast<uint8_t>(be & 0xff));
    };

    std::vector<uint8_t> payload;
    appendVarintLocal(payload, addrs.size());
    uint64_t ts = static_cast<uint64_t>(std::time(nullptr));
    for (const auto& a : addrs) {
        payload.insert(payload.end(), reinterpret_cast<uint8_t*>(&ts), reinterpret_cast<uint8_t*>(&ts) + 8);
        append_addr_type(payload, a.first, a.second);
    }
    sendPacket(fd, "addrs", payload.data(), payload.size());
}

void P2pServer::sendHaveTx(int fd, const std::vector<uint256_t>& tx_hashes) {
    std::vector<uint8_t> payload;
    appendVarintLocal(payload, tx_hashes.size());
    for (const auto& h : tx_hashes) payload.insert(payload.end(), h.begin(), h.end());
    sendPacket(fd, "have_tx", payload.data(), payload.size());
}

void P2pServer::sendLosingTx(int fd, const std::vector<uint256_t>& tx_hashes) {
    std::vector<uint8_t> payload;
    appendVarintLocal(payload, tx_hashes.size());
    for (const auto& h : tx_hashes) payload.insert(payload.end(), h.begin(), h.end());
    sendPacket(fd, "losing_tx", payload.data(), payload.size());
}

void P2pServer::sendRememberTx(int fd, const std::vector<uint256_t>& tx_hashes, const std::vector<std::vector<uint8_t>>& txs) {
    std::vector<uint8_t> payload;
    appendVarintLocal(payload, tx_hashes.size());
    for (const auto& h : tx_hashes) payload.insert(payload.end(), h.begin(), h.end());
    appendVarintLocal(payload, txs.size());
    for (const auto& tx : txs) payload.insert(payload.end(), tx.begin(), tx.end());
    sendPacket(fd, "remember_tx", payload.data(), payload.size());
}

void P2pServer::sendForgetTx(int fd, const std::vector<uint256_t>& tx_hashes) {
    std::vector<uint8_t> payload;
    appendVarintLocal(payload, tx_hashes.size());
    for (const auto& h : tx_hashes) payload.insert(payload.end(), h.begin(), h.end());
    sendPacket(fd, "forget_tx", payload.data(), payload.size());
}

void P2pServer::pingLoop() {
    auto last_backfill = std::chrono::steady_clock::now() - std::chrono::seconds(120);
    while (running_) {
        std::this_thread::sleep_for(std::chrono::seconds(45));
        if (!running_) break;
        const auto now = std::chrono::steady_clock::now();
        if ((now - last_backfill) >= std::chrono::seconds(60)) {
            backfillBestChain(1024, 64, 256);
            last_backfill = now;
        }
        processScheduledRequests(10, 3, 128);
        std::vector<int> fds;
        {
            std::lock_guard<std::mutex> lock(peers_mutex_);
            fds.assign(peer_fds_.begin(), peer_fds_.end());
        }
        for (int fd : fds) {
            if (!running_) break;
            sendPing(fd);
        }
    }
}

void P2pServer::startOutbound(const std::vector<std::pair<std::string, uint16_t>>& bootstrap_peers) {
    if (bootstrap_peers.empty()) return;
    bootstrap_peers_ = bootstrap_peers;
    std::cerr << "[BOOTSTRAP] Trying to connect to:";
    for (const auto& pr : bootstrap_peers) std::cerr << ' ' << pr.first << ':' << pr.second;
    std::cerr << " | this node P2P listen: 0.0.0.0:" << port_ << " (addr_from in version uses this port)\n";
    outbound_running_ = true;
    std::thread(&P2pServer::outboundLoop, this, bootstrap_peers).detach();
}

void P2pServer::outboundLoop(const std::vector<std::pair<std::string, uint16_t>>& bootstrap_peers) {
    std::random_device rd;
    std::mt19937 gen(rd());
    while (running_ && outbound_running_) {
        struct addrinfo hints = {};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        // Пробуем все bootstrap за цикл (в случайном порядке), а не один случайный — иначе кластер из 2–3 узлов долго не находится.
        // Сначала p2p-spb.xyz, затем 79.120.66.81 (классический UI на :9338/static), потом остальные — внутри групп shuffle.
        std::vector<size_t> order(bootstrap_peers.size());
        std::iota(order.begin(), order.end(), 0);
        const auto spbFirst = [&bootstrap_peers](size_t i) {
            return bootstrap_peers[i].first.find("p2p-spb.xyz") != std::string::npos;
        };
        const auto cust81 = [&bootstrap_peers](size_t i) {
            return bootstrap_peers[i].first == "79.120.66.81";
        };
        const auto it_spb = std::partition(order.begin(), order.end(), spbFirst);
        const auto it_81 = std::partition(it_spb, order.end(), cust81);
        std::shuffle(order.begin(), it_spb, gen);
        std::shuffle(it_spb, it_81, gen);
        std::shuffle(it_81, order.end(), gen);
        unsigned new_sessions = 0;
        unsigned skipped_local = 0;
        unsigned dns_fail = 0;
        unsigned connect_fail = 0;
        constexpr unsigned kMaxNewOutboundPerCycle = 8;
        for (size_t k : order) {
            if (new_sessions >= kMaxNewOutboundPerCycle) break;
            const auto& peer = bootstrap_peers[k];
            const std::string& host = peer.first;
            uint16_t port = peer.second;
            const bool diag_peer_79 = (host == "79.120.66.81");
            struct addrinfo* res = nullptr;
            const int gai = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
            if (gai != 0 || !res) {
                if (diag_peer_79) {
                    std::cout << "[DIAG] bootstrap peer 79.120.66.81 skipped: DNS/resolve failed: " << gai_strerror(gai) << std::endl;
                }
                ++dns_fail;
                static std::mutex log_mu;
                static std::map<std::string, std::chrono::steady_clock::time_point> last_dns_log;
                const auto now = std::chrono::steady_clock::now();
                {
                    std::lock_guard<std::mutex> lk(log_mu);
                    auto& t = last_dns_log[host];
                    if (t.time_since_epoch().count() == 0 || (now - t) > std::chrono::minutes(5)) {
                        t = now;
                        std::cerr << "P2P: getaddrinfo(" << host << ":" << port << "): " << gai_strerror(gai) << std::endl;
                    }
                }
                if (res) freeaddrinfo(res);
                continue;
            }
            for (struct addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
                if (rp->ai_family != AF_INET || !rp->ai_addr) continue;
                auto* sin = reinterpret_cast<struct sockaddr_in*>(rp->ai_addr);
                if (skip_bootstrap_dest_addr(sin->sin_addr)) {
                    if (diag_peer_79) {
                        std::cout << "[DIAG] bootstrap peer 79.120.66.81 filtered by skip_bootstrap_dest_addr (local/self address)"
                                  << std::endl;
                    }
                    ++skipped_local;
                    continue;
                }
                char ipbuf[INET_ADDRSTRLEN]{};
                if (!inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf))) continue;
                const std::string ip_str(ipbuf);
                {
                    std::lock_guard<std::mutex> plock(peers_mutex_);
                    bool already = false;
                    for (const auto& kv : peer_addr_by_fd_) {
                        if (ipv4_key_from_peer_display(kv.second) == ip_str) {
                            already = true;
                            break;
                        }
                    }
                    if (already) {
                        if (diag_peer_79) {
                            std::cout << "[DIAG] bootstrap peer 79.120.66.81 skipped: already connected (by IP match)"
                                      << std::endl;
                        }
                        continue;
                    }
                }
                int cfd = socket(AF_INET, SOCK_STREAM, 0);
                if (cfd < 0) continue;
                timeval tv_connect{10, 0};
                P2POOL_SETSOCKOPT(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv_connect, sizeof(tv_connect));
                P2POOL_SETSOCKOPT(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv_connect, sizeof(tv_connect));
                if (p2pool_p2p_peer_diag_enabled())
                    std::cerr << "[P2P] Attempting to connect to peer: " << ip_str << ":" << port << '\n';
                if (connect(cfd, rp->ai_addr, static_cast<int>(rp->ai_addrlen)) != 0) {
                    if (diag_peer_79) {
                        std::cout << "[DIAG] bootstrap peer 79.120.66.81 connect failed: " << std::strerror(errno) << std::endl;
                    }
                    ++connect_fail;
                    const int conn_err = errno;
                    static std::mutex log_mu;
                    static std::map<std::string, std::chrono::steady_clock::time_point> last_conn_log;
                    const auto now = std::chrono::steady_clock::now();
                    const std::string key = ip_str + ":" + std::to_string(static_cast<unsigned>(port));
                    {
                        std::lock_guard<std::mutex> lk(log_mu);
                        auto& t = last_conn_log[key];
                        if (t.time_since_epoch().count() == 0 || (now - t) > std::chrono::minutes(3)) {
                            t = now;
                            std::cerr << "P2P: connect " << key << " failed: " << std::strerror(conn_err) << std::endl;
                        }
                    }
                    p2pool_close_socket(cfd);
                    continue;
                }
                timeval tv_read{180, 0};
                P2POOL_SETSOCKOPT(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv_read, sizeof(tv_read));
                std::cout << "P2P: outbound to " << host << ":" << port << " (" << ip_str << ")" << std::endl;
                if (diag_peer_79) {
                    std::cout << "[DIAG] bootstrap peer 79.120.66.81 connect success: " << ip_str << ":" << port << std::endl;
                }
                std::thread(&P2pServer::handleConnection, this, cfd, false, ip_str, port).detach();
                ++new_sessions;
                break;
            }
            freeaddrinfo(res);
        }
        if (new_sessions == 0 && skipped_local > 0 && dns_fail == 0 && connect_fail == 0) {
            static std::chrono::steady_clock::time_point last_hint;
            const auto now = std::chrono::steady_clock::now();
            if (last_hint.time_since_epoch().count() == 0 || (now - last_hint) > std::chrono::minutes(10)) {
                last_hint = now;
                std::cerr << "P2P: outbound cycle skipped all bootstrap targets as local interface IPs (hairpin/self). "
                             "Peers must reach you on P2P port; set P2POOL_PUBLIC_IP to WAN IPv4 if behind NAT.\n";
            }
        } else if (new_sessions == 0 && (dns_fail > 0 || connect_fail > 0)) {
            static std::chrono::steady_clock::time_point last_sum;
            const auto now2 = std::chrono::steady_clock::now();
            if (last_sum.time_since_epoch().count() == 0 || (now2 - last_sum) > std::chrono::minutes(5)) {
                last_sum = now2;
                std::cerr << "P2P: outbound cycle summary: new_tcp=" << new_sessions << " dns_fail_hosts=" << dns_fail
                          << " connect_fail=" << connect_fail << " skipped_local_addrs=" << skipped_local << std::endl;
            }
        }
        std::this_thread::sleep_for(std::chrono::seconds(20));
    }
}

bool P2pServer::parseVersion(const std::vector<uint8_t>& payload, uint32_t& version_out, uint64_t& nonce_out, std::string& sub_version_out, uint256_t* best_share_hash_out) {
    const size_t min_fixed = 4 + 8 + 26 + 26 + 8;  // 72: version, services, addr_to, addr_from, nonce
    if (payload.size() < min_fixed) return false;
    version_out = readLE32(payload.data());
    nonce_out = readLE64(payload.data() + 64);
    size_t pos = min_fixed;
    uint64_t sub_len = 0;
    if (!readVarintLocal(payload.data(), payload.size(), pos, sub_len)) return false;
    if (sub_len > 4096 || pos + sub_len > payload.size()) return false;
    sub_version_out.assign(payload.begin() + pos, payload.begin() + pos + static_cast<size_t>(sub_len));
    pos += static_cast<size_t>(sub_len);
    /* mode (uint32 LE) + best_share_hash (IntType(256) LE / PossiblyNone); tolerate missing tail or extra trailing bytes (jtoomim ignore_trailing_payload-style). */
    if (best_share_hash_out) {
        memset(best_share_hash_out->data(), 0, 32);
        if (pos + 4 <= payload.size()) {
            pos += 4;  // mode (ignored; expected 1)
            if (pos + 32 <= payload.size())
                memcpy(best_share_hash_out->data(), payload.data() + pos, 32);
        }
    }
    return true;
}

} // namespace p2pool
