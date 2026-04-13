#pragma once

#include "rpc_client.hpp"
#include "stratum_server.hpp"
#include "share_verify.hpp"
#include "network_config.hpp"
#include "types.hpp"
#include <optional>
#include <string>
#include <vector>

namespace p2pool {

class ShareTracker;

struct WorkConfig {
    std::string payout_address;         // optional; if empty, use default for net
    std::string payout_pubkey_hash_hex; // 40 hex chars; overrides payout_address if set
    std::string fallback_address;       // when address invalid (typo/non-existent), use this
    /** Как в Python p2pool --donation-percentage (0–100), в долях donation=perfect_round(65535*pct/100). */
    double donation_percentage = 1.0;
};

class WorkBuilder {
public:
    explicit WorkBuilder(RpcClient& rpc, const NetConfig* net, const WorkConfig& config = {});

    void setShareTracker(ShareTracker* tracker) { share_tracker_ = tracker; }
    
    std::optional<StratumJob> fetchJob();
    /** Последний замер: только RPC getblocktemplate (мс), или -1. */
    double lastRpcGetBlockTemplateMs() const { return last_rpc_gbt_ms_; }
    /** stratum_difficulty — как в mining.set_difficulty (обычно 1). out_meets_block — PoW по nbits блока. */
    bool validateSubmit(const BlockHeader& header, uint32_t expected_bits,
                       std::optional<PowAlgo> algo_override = std::nullopt,
                       double stratum_difficulty = 1.0,
                       bool* out_meets_block_target = nullptr,
                       bool* out_meets_share_target = nullptr,
                       std::string* out_pow_hash_hex = nullptr,
                       double* out_actual_diff = nullptr);

private:
    std::string buildCoinbase(const BlockTemplateWork& tmpl, const std::string& extranonce);
    std::vector<std::string> computeMerkleBranch(const uint256_t& coinbase_hash,
                                                 const std::vector<std::string>& tx_hashes_hex);
    std::string hexEncode(const uint8_t* data, size_t len);

private:
    RpcClient& rpc_;
    const NetConfig* net_;
    WorkConfig config_;
    ShareTracker* share_tracker_ = nullptr;
    double last_rpc_gbt_ms_ = -1;
};

} // namespace p2pool
