/**
 * Ручная проверка p2pool P2P (не Stratum): TCP + кадр PREFIX|cmd12|len4|checksum4|payload.
 *
 * Важно: у BCH Stratum часто :9338, а P2pool P2P — :9349 (см. jtoomim networks/bitcoincash.py).
 * Пример: ./p2pool-p2p-probe p2p-spb.xyz 9349
 *
 * Между пирами p2pool нет Bitcoin verack/getblocks — после version идут sharereq/shares/ping и т.д.
 */

#include <openssl/sha.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <netdb.h>
#include <string>
#include <unistd.h>
#include <vector>

static bool read_exact(int fd, void* buf, size_t len) {
    auto* p = static_cast<uint8_t*>(buf);
    while (len) {
        ssize_t n = ::recv(fd, p, len, 0);
        if (n < 0) {
            std::cerr << "recv: " << std::strerror(errno) << '\n';
            return false;
        }
        if (n == 0) {
            std::cerr << "recv: peer closed (EOF)\n";
            return false;
        }
        p += static_cast<size_t>(n);
        len -= static_cast<size_t>(n);
    }
    return true;
}

static bool write_exact(int fd, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    while (len) {
        ssize_t n = ::send(fd, p, len, 0);
        if (n <= 0) return false;
        p += static_cast<size_t>(n);
        len -= static_cast<size_t>(n);
    }
    return true;
}

static void sha256d(const uint8_t* data, size_t len, uint8_t out[32]) {
    uint8_t h1[32];
    SHA256(data, len, h1);
    SHA256(h1, sizeof(h1), out);
}

static void append_varint(std::vector<uint8_t>& o, uint64_t v) {
    if (v < 0xfd) {
        o.push_back(static_cast<uint8_t>(v));
        return;
    }
    if (v <= 0xffff) {
        o.push_back(0xfd);
        o.push_back(static_cast<uint8_t>(v & 0xff));
        o.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
        return;
    }
    o.push_back(0xfe);
    for (int i = 0; i < 4; ++i) o.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

static void append_varstr(std::vector<uint8_t>& o, const std::string& s) {
    append_varint(o, s.size());
    o.insert(o.end(), s.begin(), s.end());
}

static void push_ipv4_mapped(std::vector<uint8_t>& o, const std::string& ip) {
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
        o.insert(o.end(), 4, 0);
    }
}

static std::vector<uint8_t> build_p2pool_version_payload(uint32_t protocol, uint64_t services, const std::string& peer_ip,
                                                         uint16_t peer_port, const std::string& my_ip, uint16_t my_p2p_listen_port,
                                                         uint64_t nonce, const std::string& user_agent) {
    std::vector<uint8_t> pl;
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&protocol), reinterpret_cast<const uint8_t*>(&protocol) + 4);
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&services), reinterpret_cast<const uint8_t*>(&services) + 8);
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&services), reinterpret_cast<const uint8_t*>(&services) + 8);
    push_ipv4_mapped(pl, peer_ip);
    uint16_t pbe = htons(peer_port);
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&pbe), reinterpret_cast<const uint8_t*>(&pbe) + 2);
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&services), reinterpret_cast<const uint8_t*>(&services) + 8);
    push_ipv4_mapped(pl, my_ip);
    uint16_t mybe = htons(my_p2p_listen_port);
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&mybe), reinterpret_cast<const uint8_t*>(&mybe) + 2);
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&nonce), reinterpret_cast<const uint8_t*>(&nonce) + 8);
    append_varstr(pl, user_agent);
    uint32_t mode = 1;
    pl.insert(pl.end(), reinterpret_cast<const uint8_t*>(&mode), reinterpret_cast<const uint8_t*>(&mode) + 4);
    pl.resize(pl.size() + 32, 0);
    return pl;
}

static void put_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xff);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xff);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xff);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xff);
}

static std::vector<uint8_t> build_frame(const uint8_t prefix[8], const char* cmd12, const std::vector<uint8_t>& payload) {
    uint8_t header[28]{};
    memcpy(header, prefix, 8);
    memset(header + 8, 0, 12);
    size_t clen = std::strlen(cmd12);
    memcpy(header + 8, cmd12, std::min(clen, size_t(12)));
    put_le32(header + 20, static_cast<uint32_t>(payload.size()));
    uint8_t ck[32];
    if (payload.empty()) {
        static const uint8_t z[1] = {0};
        sha256d(z, 0, ck);
    } else {
        sha256d(payload.data(), payload.size(), ck);
    }
    memcpy(header + 24, ck, 4);
    std::vector<uint8_t> out(header, header + 28);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

static void hex_dump(const uint8_t* p, size_t n, size_t maxn = 200) {
    const size_t m = std::min(n, maxn);
    for (size_t i = 0; i < m; ++i) {
        char buf[4];
        std::snprintf(buf, sizeof(buf), "%02x", p[i]);
        std::cerr << buf << ((i + 1) % 16 == 0 ? "\n" : " ");
    }
    if (m < n) std::cerr << "... (truncated)\n";
    else if (m % 16 != 0) std::cerr << '\n';
}

static bool read_varint(const uint8_t* d, size_t len, size_t& pos, uint64_t& out) {
    if (pos >= len) return false;
    uint8_t b = d[pos++];
    if (b < 0xfd) {
        out = b;
        return true;
    }
    if (b == 0xfd) {
        if (pos + 2 > len) return false;
        uint16_t v;
        memcpy(&v, d + pos, 2);
        pos += 2;
        out = v;
        return true;
    }
    if (b == 0xfe) {
        if (pos + 4 > len) return false;
        uint32_t v;
        memcpy(&v, d + pos, 4);
        pos += 4;
        out = v;
        return true;
    }
    if (pos + 8 > len) return false;
    memcpy(&out, d + pos, 8);
    pos += 8;
    return true;
}

static void try_print_version_payload(const std::vector<uint8_t>& pl) {
    constexpr size_t min_fixed = 4 + 8 + 26 + 26 + 8;
    if (pl.size() < min_fixed) {
        std::cerr << "version payload too short: " << pl.size() << '\n';
        return;
    }
    uint32_t ver;
    uint64_t svc_to, svc_from, nonce;
    memcpy(&ver, pl.data(), 4);
    memcpy(&svc_to, pl.data() + 4, 8);
    memcpy(&svc_from, pl.data() + 4 + 8 + 26, 8);
    memcpy(&nonce, pl.data() + 4 + 8 + 26 + 26, 8);
    size_t pos = min_fixed;
    uint64_t slen = 0;
    if (!read_varint(pl.data(), pl.size(), pos, slen) || pos + slen > pl.size() || slen > 4096) {
        std::cerr << "version: bad sub_version varstr\n";
        return;
    }
    std::string sub(reinterpret_cast<const char*>(pl.data() + pos), static_cast<size_t>(slen));
    pos += static_cast<size_t>(slen);
    if (pos + 4 + 32 > pl.size()) {
        std::cerr << "version: missing mode/best_share tail\n";
        return;
    }
    uint32_t mode = 0;
    memcpy(&mode, pl.data() + pos, 4);
    pos += 4;
    std::cerr << "  decoded version: protocol=" << ver << " services(addr_to)=" << svc_to << " services(addr_from)=" << svc_from
              << " nonce=" << nonce << '\n';
    std::cerr << "  sub_version (" << sub.size() << " bytes, VarStr, no NUL): " << sub << '\n';
    std::cerr << "  mode=" << mode << " best_share_hash: ";
    hex_dump(pl.data() + pos, 32, 32);
}

static bool read_one_message(int fd, const uint8_t expect_prefix[8], std::string& cmd, std::vector<uint8_t>& payload) {
    uint8_t hdr[28];
    if (!read_exact(fd, hdr, sizeof(hdr))) return false;
    if (memcmp(hdr, expect_prefix, 8) != 0) {
        std::cerr << "bad PREFIX (first 8 bytes):\n";
        hex_dump(hdr, 8);
        return false;
    }
    cmd.assign(reinterpret_cast<char*>(hdr + 8), 12);
    const size_t z = cmd.find('\0');
    if (z != std::string::npos) cmd.resize(z);
    uint32_t len = 0;
    memcpy(&len, hdr + 20, 4);
    if (len > 8000000) return false;
    payload.resize(len);
    if (len && !read_exact(fd, payload.data(), len)) return false;
    uint8_t ck[32];
    if (payload.empty()) {
        static const uint8_t z[1] = {0};
        sha256d(z, 0, ck);
    } else {
        sha256d(payload.data(), payload.size(), ck);
    }
    if (memcmp(ck, hdr + 24, 4) != 0) {
        std::cerr << "checksum mismatch cmd=" << cmd << '\n';
        return false;
    }
    return true;
}

int main(int argc, char** argv) {
    const char* host = argc > 1 ? argv[1] : "p2p-spb.xyz";
    const char* port_str = argc > 2 ? argv[2] : "9349";
    uint32_t protocol = argc > 3 ? static_cast<uint32_t>(std::strtoul(argv[3], nullptr, 10)) : 3502;
    uint64_t services = (argc > 4) ? std::strtoull(argv[4], nullptr, 10) : 0;

    static const uint8_t kBchPrefix[8] = {0xac, 0x9a, 0x8f, 0xda, 0x9a, 0x91, 0x1b, 0xce};
    const uint8_t* prefix = kBchPrefix;

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        std::cerr << "getaddrinfo: " << gai_strerror(gai) << '\n';
        return 1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        return 1;
    }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        std::cerr << "connect: " << std::strerror(errno) << '\n';
        close(fd);
        freeaddrinfo(res);
        return 1;
    }
    freeaddrinfo(res);

    char peer_ip[INET_ADDRSTRLEN]{};
    sockaddr_in peer{};
    socklen_t plen = sizeof(peer);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &plen) == 0 &&
        inet_ntop(AF_INET, &peer.sin_addr, peer_ip, sizeof(peer_ip)))
        std::cerr << "connected to " << peer_ip << ':' << ntohs(peer.sin_port) << '\n';
    else
        std::cerr << "connected (getpeername failed)\n";

    /* addr_from 127.0.0.1 часто приводит к немедленному RST от публичных пиров (как в Python p2pool). */
    std::string my_ip = "1.1.1.1";
    const char* pub = std::getenv("P2POOL_PUBLIC_IP");
    if (pub && pub[0]) my_ip = pub;

    const uint16_t my_listen = 9349;
    const uint64_t nonce = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count() ^ (static_cast<uint64_t>(getpid()) << 32));
    const std::string ua = "/p2pool-cc-probe:0.1.0/";

    const std::string peer_for_version = (peer_ip[0] != '\0') ? std::string(peer_ip) : std::string(host);
    auto vpl = build_p2pool_version_payload(protocol, services, peer_for_version,
                                            static_cast<uint16_t>(std::atoi(port_str)), my_ip, my_listen, nonce, ua);
    auto frame = build_frame(prefix, "version", vpl);
    std::cerr << "sending p2pool version frame, payload_bytes=" << vpl.size() << " protocol=" << protocol << " services=" << services
              << '\n';
    if (!write_exact(fd, frame.data(), frame.size())) {
        std::cerr << "send failed\n";
        close(fd);
        return 1;
    }

    std::string cmd;
    std::vector<uint8_t> payload;
    if (!read_one_message(fd, prefix, cmd, payload)) {
        std::cerr << "first message read failed (not p2pool on this port? try 9349 for BCH P2P, not 9338 Stratum)\n";
        close(fd);
        return 1;
    }
    std::cerr << "first message cmd=\"" << cmd << "\" payload_len=" << payload.size() << '\n';
    hex_dump(payload.data(), payload.size(), 200);
    if (cmd == "version") try_print_version_payload(payload);

    for (int i = 0; i < 5; ++i) {
        cmd.clear();
        payload.clear();
        if (!read_one_message(fd, prefix, cmd, payload)) {
            std::cerr << "(no more messages or read error after #" << i << ")\n";
            break;
        }
        std::cerr << "--- message #" << (i + 2) << " cmd=\"" << cmd << "\" payload_len=" << payload.size() << '\n';
        hex_dump(payload.data(), payload.size(), 200);
    }

    std::cerr << "\nNote: p2pool peer wire has no Bitcoin 'verack'. Expect sharereq/sharereply/shares/ping.\n";
    close(fd);
    return 0;
}
