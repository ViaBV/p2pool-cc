#pragma once

#include "work.hpp"
#include "network_config.hpp"
#include "types.hpp"
#include "rpc_client.hpp"
#include <map>
#include <optional>
#include <vector>
#include <cstdint>

namespace p2pool {

class ShareTracker;

/**
 * Build Stratum job using Python p2pool generate_transaction (gentx + merkle).
 * Requires ShareTracker and valid payout pubkey in WorkConfig.
 */
std::optional<StratumJob> fetch_job_p2pool(RpcClient& rpc, const NetConfig* net, const WorkConfig& wc,
                                           ShareTracker& tracker, double* out_rpc_ms);

/**
 * On-chain operator fee for gentx (env P2POOL_OPERATOR_FEE_PCT). 0 if unset.
 * All nodes on the same p2pool sharechain must use the same value and operator address logic.
 */
int operator_fee_percent_for_stats();
int developer_fee_percent_for_stats();

/**
 * Build share wire (as_share) from submit + cached P2PoolJobContext.
 * extranonce1_bin (4) + hex-decoded extranonce2 (4) = 8 bytes at end of stripped gentx before locktime.
 */
std::optional<std::vector<uint8_t>> build_p2pool_share_wire(const NetConfig* net, const StratumJob& job,
                                                            const BlockHeader& header,
                                                            const std::string& extranonce1_bin,
                                                            const std::string& extranonce2_hex);

/**
 * Ожидаемые выплаты при найденном блоке сейчас (как Python get_current_txouts / get_expected_payouts):
 * ключ — адрес/script label, значение — сумма в монетах (subsidy * weight // total_weight, остаток на donation script).
 */
/**
 * Ожидаемые выплаты при блоке сейчас (Python get_expected_payouts).
 * @param max_shares_cap если >= 0 — верхняя граница числа шар от best (ещё ограничивается real_chain_length и высотой);
 *                        если -1 — как раньше: min(высота, real_chain_length).
 */
std::map<std::string, double> get_current_payouts_coins(const ShareTracker& tracker,
                                                        const std::optional<uint256_t>& best_share_hash,
                                                        uint32_t chain_bits_compact, int64_t subsidy_sats,
                                                        const NetConfig* net, int max_shares_cap = -1);

/** Сумма «bitcoin difficulty» по последним до N шарам (успешный extract bits); для /debug/payouts. */
double sharechain_sum_bitcoin_difficulty_last_n(const ShareTracker& tracker, const NetConfig* net,
                                                const std::optional<uint256_t>& best_opt, int max_shares);

/** Как Python get_global_stats: оценка хешрейта всей sharechain (Σ diff·2³² / Δt), поправка на stale, DOA. */
struct SharechainGlobalPoolEstimate {
    double pool_hashrate_hs = -1.0; /**< <0 если мало данных (как height&lt;10 в Python). */
    double doa_hashrate_hs = 0.0;
    /** Доля DOA в pool_hashrate_hs (0..1), для «DOA … / x%». */
    double doa_frac_of_pool = 0.0;
};
SharechainGlobalPoolEstimate estimate_sharechain_global_pool(const ShareTracker& tracker,
                                                             const std::optional<uint256_t>& best_share_hash,
                                                             const NetConfig* net);

/** Агрегация по локальному sharechain (как Python global miner list): pubkey из share → адрес, Σ(diff·2³²)/Δt за окна. */
struct SharechainMinerHashrateRow {
    std::string address; /**< Полный адрес выплат из share_data (как current_payouts). */
    std::string address_short; /**< Первые 6 + «…» + последние 6 символов для таблицы. */
    double hashrate_15m_hs = 0.0;
    double hashrate_1h_hs = 0.0;
    double hashrate_24h_hs = 0.0;
    uint64_t shares_seen_24h = 0; /**< Число шар этого адреса в окне 24h (не DOA). */
};

std::vector<SharechainMinerHashrateRow> estimate_sharechain_miner_hashrates(const ShareTracker& tracker,
                                                                              const std::optional<uint256_t>& best_share_hash,
                                                                              const NetConfig* net);

} // namespace p2pool
