#pragma once

#include <cstdint>
#include <string>

namespace p2pool {

struct NetConfig;
class ShareTracker;

/** JSON for GET /debug/sharechain (local tracker + network id). */
std::string build_debug_sharechain_json(const ShareTracker& tracker, const NetConfig& net);

/** JSON for GET /debug/payouts (PPLNS window, Σ difficulty, subsidy, weighted payouts). */
std::string build_debug_payouts_json(const ShareTracker& tracker, const NetConfig& net, uint32_t chain_bits_compact,
                                     int64_t subsidy_sats, uint8_t node_fee_pct, int pplns_window_shares);

/** JSON for GET /debug/config (static network parameters). */
std::string build_debug_config_json(const NetConfig& net, uint16_t p2p_port, uint16_t stratum_port, uint16_t web_port);

/** Startup lines: PREFIX, IDENTIFIER, protocol, BCH params vs Python reference. */
void print_network_startup_banner(const NetConfig& net, uint16_t p2p_listen_port, uint16_t stratum_port, uint16_t web_port);

/** Same logic as P2P version addr_from hint (env, then first public IPv4). */
std::string advertised_ipv4_hint_for_banner();

} // namespace p2pool
