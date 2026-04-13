#include "p2pool/share_stratum.hpp"
#include "p2pool/share_tracker.hpp"
#include "p2pool/work.hpp"
#include "p2pool/p2pool_share.hpp"
#include "p2pool/types.hpp"
#include <cstdlib>
#include <iomanip>
#include <iostream>

namespace p2pool {

namespace {

static bool stratum_msg_env() {
    const char* e = std::getenv("P2POOL_STRATUM_MSG");
    return e && e[0] == '1' && (e[1] == '\0' || e[1] == ' ');
}

} // namespace

std::optional<std::vector<uint8_t>> build_share_wire_from_stratum_submit(
    const NetConfig* net,
    ShareTracker& tracker,
    WorkBuilder& work_builder,
    const BlockHeader& header,
    const StratumJob& job,
    const std::string& worker,
    const std::string& extranonce1_bin,
    const std::string& extranonce2,
    bool meets_block_target) {
    (void)tracker;
    (void)work_builder;
    (void)worker;
    (void)meets_block_target;
    if (job.p2pool.has_value()) {
        if (stratum_msg_env()) {
            const auto& pj = *job.p2pool;
            std::cerr << "[STRATUM] Building p2pool share: prev_share=" << uint256_to_hex(pj.previous_share_hash)
                      << " share_bits=0x" << std::hex << pj.share_bits_compact << " header_bits=0x" << header.bits
                      << std::dec << " timestamp=" << header.timestamp << std::endl;
        }
        auto w = build_p2pool_share_wire(net, job, header, extranonce1_bin, extranonce2);
        if (!w) {
            std::cout << "[DIAG] share wire build failed: build_p2pool_share_wire returned nullopt"
                      << " (extranonce2_hex_len=" << extranonce2.size()
                      << ", extranonce1_bytes=" << extranonce1_bin.size() << ")" << std::endl;
        }
        return w;
    }
    std::cout << "[DIAG] share wire build failed: job has no p2pool context (job_id=" << job.job_id << ")" << std::endl;
    return std::nullopt;
}

} // namespace p2pool
