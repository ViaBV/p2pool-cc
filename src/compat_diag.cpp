#include "p2pool/compat_diag.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/p2p_log.hpp"
#include "p2pool/share_tracker.hpp"

#include <sstream>
#include <iostream>
#include <iomanip>
#include <cstdlib>
#include <cstring>

#ifndef _WIN32
#include <ifaddrs.h>
#include <arpa/inet.h>
#endif

namespace p2pool {

static std::string bytes_to_hex_lower(const uint8_t* p, size_t n) {
    std::ostringstream o;
    o << std::hex << std::setfill('0');
    for (size_t i = 0; i < n; ++i)
        o << std::setw(2) << static_cast<unsigned>(p[i]);
    return o.str();
}

std::string advertised_ipv4_hint_for_banner() {
    const char* env = std::getenv("P2POOL_PUBLIC_IP");
    if (env && env[0]) return std::string(env);
#ifndef _WIN32
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0)
        return "127.0.0.1";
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
    return "127.0.0.1";
}

void print_network_startup_banner(const NetConfig& net, uint16_t p2p_listen_port, uint16_t stratum_port) {
    const std::string ext = advertised_ipv4_hint_for_banner();
    std::cerr << "[NETWORK] Network: " << net.name << '\n';
    std::cerr << "[NETWORK] PREFIX: " << bytes_to_hex_lower(net.p2p_prefix.data(), net.p2p_prefix.size()) << '\n';
    std::cerr << "[NETWORK] IDENTIFIER: " << bytes_to_hex_lower(net.identifier.data(), net.identifier.size()) << '\n';
    std::cerr << "[NETWORK] PROTOCOL_VERSION: " << net.protocol_version << '\n';
    std::cerr << "[NETWORK] MIN_PROTOCOL_VERSION: " << net.min_protocol_version << '\n';
    std::cerr << "[NETWORK] P2P listening on: 0.0.0.0:" << p2p_listen_port << '\n';
    std::cerr << "[NETWORK] Stratum+Web port: " << stratum_port << '\n';
    std::cerr << "[NETWORK] External IP: " << ext
              << " (from P2POOL_PUBLIC_IP or detected; used in P2P version addr_from)\n";
    std::cerr << "[NETWORK] SHARE_PERIOD: " << net.p2pool.share_period_sec << " (Python bitcoincash: 60)\n";
    std::cerr << "[NETWORK] TARGET_LOOKBEHIND: " << net.p2pool.target_lookbehind << " (Python: 200)\n";
    std::cerr << "[NETWORK] SPREAD: " << net.p2pool.spread << " (Python: 3)\n";
    std::cerr << "[NETWORK] SEGWIT_ACTIVATION_VERSION: " << net.p2pool_segwit_activation_version << " (Python BCH: 0)\n";
    std::cerr << "[NETWORK] P2POOL_SHARE_TYPE_VERSION: " << net.p2pool_share_type_version << " (Python NewShare: 33)\n";
}

std::string build_debug_sharechain_json(const ShareTracker& tracker, const NetConfig& net) {
    const auto best = tracker.best_share_hash();
    const size_t n_shares = tracker.size();
    size_t best_height = 0;
    if (best.has_value())
        best_height = tracker.chain_depth(*best);

    std::ostringstream o;
    o << '{';
    o << "\"best_share_hash\":";
    if (best.has_value())
        o << '"' << uint256_hex_be(*best) << '"';
    else
        o << "null";
    o << ",\"best_share_height\":" << best_height;
    o << ",\"shares_count\":" << n_shares;
    o << ",\"last_10_shares\":[";
    if (best.has_value()) {
        uint256_t cur = *best;
        for (int i = 0; i < 10; ++i) {
            if (i) o << ',';
            o << '"' << uint256_hex_be(cur) << '"';
            uint256_t parent{};
            if (!tracker.get_parent(cur, parent)) break;
            bool zero = true;
            for (int j = 0; j < 32; ++j)
                if (parent[(size_t)j] != 0) {
                    zero = false;
                    break;
                }
            if (zero) break;
            cur = parent;
        }
    }
    o << "]";
    o << ",\"network_identifier\":\"" << bytes_to_hex_lower(net.identifier.data(), net.identifier.size()) << '"';
    o << ",\"protocol_version\":" << net.protocol_version;
    o << '}';
    return o.str();
}

std::string build_debug_config_json(const NetConfig& net, uint16_t p2p_port, uint16_t stratum_port) {
    std::ostringstream o;
    o << '{';
    o << "\"version\":\"0.1.0\"";
    o << ",\"network\":\"" << net.name << '"';
    o << ",\"p2p_port\":" << p2p_port;
    o << ",\"stratum_port\":" << stratum_port;
    o << ",\"prefix\":\"" << bytes_to_hex_lower(net.p2p_prefix.data(), net.p2p_prefix.size()) << '"';
    o << ",\"identifier\":\"" << bytes_to_hex_lower(net.identifier.data(), net.identifier.size()) << '"';
    o << ",\"protocol_version\":" << net.protocol_version;
    o << ",\"min_protocol_version\":" << net.min_protocol_version;
    o << ",\"share_period\":" << net.p2pool.share_period_sec;
    o << ",\"target_lookbehind\":" << net.p2pool.target_lookbehind;
    o << ",\"spread\":" << net.p2pool.spread;
    o << ",\"p2pool_share_type_version\":" << net.p2pool_share_type_version;
    o << ",\"p2pool_segwit_activation_version\":" << net.p2pool_segwit_activation_version;
    o << '}';
    return o.str();
}

} // namespace p2pool
