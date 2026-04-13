#pragma once

#include "types.hpp"
#include "stratum_server.hpp"
#include "network_config.hpp"
#include <optional>
#include <string>
#include <vector>

namespace p2pool {

class ShareTracker;
class WorkBuilder;

/**
 * Build p2pool share wire (type + varstr contents) from an accepted Stratum submit.
 * Must match Python share.as_share() / share_type packing for interoperability.
 *
 * Note: a valid share requires a p2pool-style gentx/coinbase (donation + ref outputs, etc.)
 * matching the merkle root the miner solved. Until WorkBuilder emits that template,
 * this may return nullopt (pool still validates PoW for payouts; P2P sharechain needs full gentx).
 */
std::optional<std::vector<uint8_t>> build_share_wire_from_stratum_submit(
    const NetConfig* net,
    ShareTracker& tracker,
    WorkBuilder& work_builder,
    const BlockHeader& header,
    const StratumJob& job,
    const std::string& worker,
    const std::string& extranonce1_bin,
    const std::string& extranonce2,
    bool meets_block_target);

} // namespace p2pool
