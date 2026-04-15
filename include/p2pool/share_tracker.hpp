#pragma once

#include "p2pool/network_config.hpp"
#include "types.hpp"
#include <vector>
#include <map>
#include <set>
#include <mutex>
#include <string>
#include <optional>
#include <utility>
#include <array>
#include <deque>
#include <chrono>
#include <functional>

namespace p2pool {

/** Строка выплаты при блоке (монеты). */
struct PayoutInfo {
    std::string address;
    double amount_coins = 0.0;
};

/** Глобальные оценки по sharechain (как estimate_sharechain_miner_hashrates, дублирует поля для API ShareTracker). */
struct MinerStats {
    std::string address;
    double hashrate_15m = 0.0;
    double hashrate_1h = 0.0;
    double hashrate_24h = 0.0;
    uint64_t shares_count = 0;
};

/** Opaque stored share: wire format (type varint + contents varstr). */
using StoredShare = std::vector<uint8_t>;

/** Computes share header hash from wire (type, contents). identifier must be 8 bytes. Returns empty on parse error. */
std::vector<uint8_t> share_header_hash_from_wire(const uint8_t* data, size_t len, const uint8_t* identifier,
                                                  uint32_t p2pool_segwit_activation_version);

/** Same as above but also returns bits (block target). For use when checking if share is a block. */
std::optional<std::pair<std::vector<uint8_t>, uint32_t>> share_header_hash_and_bits_from_wire(
    const uint8_t* data, size_t len, const uint8_t* identifier, uint32_t p2pool_segwit_activation_version);

/** Returns 80-byte block header and bits from share wire. For checking if share is a block with correct PoW (scrypt/x11/sha256d). */
std::optional<std::pair<std::vector<uint8_t>, uint32_t>> share_header_80_and_bits_from_wire(
    const uint8_t* data, size_t len, const uint8_t* identifier, uint32_t p2pool_segwit_activation_version);

/** Optional metadata extracted from share wire (p2pool sharechain). */
struct ShareChainMeta {
    uint256_t previous_share_hash{}; /**< 32 zero bytes = no parent (genesis side). */
    uint8_t abswork[16]{};
    uint8_t stale_info = 0; /**< 0 = on-time; 253 orphan; 254 doa (Python enum). */
    bool has_abswork = false;
};

/** Разбор share_info для логов/диагностики (без записи в ShareTracker). */
bool share_wire_parse_meta(const uint8_t* wire, size_t wire_len, ShareChainMeta& out,
                           uint32_t p2pool_segwit_activation_version);

/** Tracker: store shares by header hash, answer get_chain. */
class ShareTracker {
public:
    /**
     * identifier: 8 bytes for ref_hash (from NetConfig). Must outlive ShareTracker.
     * segwit_activation: NetConfig::p2pool_segwit_activation_version — if 0, share_info has no segwit_data (e.g. BCH).
     */
    explicit ShareTracker(const uint8_t* identifier, uint32_t segwit_activation_version = 33);
    /** Add a share (wire format: type + contents). Returns true if hash was computed and stored. */
    bool add(const uint8_t* wire, size_t wire_len);
    bool add(const std::vector<uint8_t>& wire) { return add(wire.data(), wire.size()); }

    /** Get chain: from share_hash go back toward parents via previous_share_hash (p2pool), not Bitcoin prev_block. */
    std::vector<StoredShare> get_chain(const uint256_t& share_hash, size_t max_count,
                                       const std::set<uint256_t>& stops) const;

    /** Lookup single share by hash. */
    bool get(const uint256_t& hash, StoredShare& out) const;
    /** Snapshot of all known shares: (share_hash -> wire). */
    std::vector<std::pair<uint256_t, StoredShare>> snapshot() const;

    size_t size() const;

    /**
     * Best share: среди «кончиков» (шар, на которые никто не ссылается как на родителя), выбирается та,
     * у которой максимальная длина непрерывной цепи родителей в трекере; при равной глубине — больший abswork.
     * (Раньше: только max(abswork), что давало «голову» без родителей и depth=1.)
     */
    std::optional<uint256_t> best_share_hash() const;

    /** Подавить дорогой пересчёт best при массовой загрузке (снапшот); при выключении — один полный пересчёт. */
    void setSuppressTipRecompute(bool on);

    /** Parent in sharechain (previous_share_hash); false if unknown or genesis. */
    bool get_parent(const uint256_t& share_hash, uint256_t& out_parent) const;

    /** Число известных предков по parent_share_ до нулевого родителя (глубина в локальной цепочке). */
    size_t chain_depth(const uint256_t& share_hash) const;

    /** Collect missing parent hashes walking backward from best share (for targeted P2P backfill). */
    std::vector<uint256_t> collect_missing_parents_from_best(size_t max_depth, size_t max_missing = 128) const;

    /** True if stale_info indicates dead-on-arrival (Python: 254). */
    bool is_doa(const uint256_t& share_hash) const;
    double getOrphanRatio() const;
    size_t getBestDepth() const;
    double getDepthGrowthRate() const;

    /** Last extracted metadata for a share (for debugging / UI). */
    bool get_meta(const uint256_t& share_hash, ShareChainMeta& out) const;

    /**
     * PPLNS-окно от best_share: веса как в get_current_payouts_coins (до min(height, pplns_window_shares, real_chain_length)).
     */
    std::vector<PayoutInfo> calculatePayouts(const NetConfig* net, uint32_t chain_bits_compact, int64_t subsidy_sats,
                                               int pplns_window_shares = 8640) const;

    /** Окна 15m / 1h / 24h по timestamp шар на sharechain (как estimate_sharechain_miner_hashrates). */
    std::vector<MinerStats> getGlobalMinerStats(const NetConfig* net) const;

    /** Вызывается без удержания mutex трекера (для P2P backfill / sync). Только при смене best_share по abswork. */
    void setOnBestShareChanged(std::function<void()> cb);

private:
    /** Like chain_depth() but caller must hold mutex_. */
    size_t chain_depth_unlocked_(const uint256_t& share_hash) const;

    /** Пересчитать best_share_hash_ / best_abswork_ по длине цепи (mutex уже удержан). Возвращает, сменился ли best. */
    bool recomputeBestShareLocked();

    const uint8_t* identifier_;
    uint32_t segwit_activation_version_{};
    mutable std::mutex mutex_;
    mutable std::mutex best_changed_cb_mutex_;
    std::function<void()> on_best_share_changed_;
    std::map<uint256_t, StoredShare> by_hash_;
    std::map<uint256_t, uint256_t> parent_share_; /**< share header hash -> previous_share_hash */
    std::map<uint256_t, ShareChainMeta> meta_;
    std::optional<uint256_t> best_share_hash_;
    uint8_t best_abswork_[16]{};
    uint64_t parent_ref_total_{0};
    uint64_t parent_ref_missing_{0};
    std::deque<std::pair<std::chrono::steady_clock::time_point, size_t>> best_depth_history_;
    bool suppress_tip_recompute_{false};
};

/**
 * Для generate_transaction (веса): compact bits из share_info['bits'], donation (uint16 LE),
 * pubkey_hash из share_data (20 байт). Возвращает false при ошибке разбора.
 */
bool share_wire_extract_weights_for_generation(const uint8_t* wire, size_t wire_len,
                                               uint32_t* out_share_bits_compact, uint16_t* out_donation,
                                               std::array<uint8_t, 20>* out_pubkey_hash,
                                               uint32_t p2pool_segwit_activation_version);

/** Timestamp из min_header (LE uint32). */
bool share_wire_extract_min_header_timestamp(const uint8_t* wire, size_t wire_len, uint32_t* out_ts);

/** max_bits (floating bits) из share_info — для pre_target2 / clip как previous_share.max_target. */
bool share_wire_extract_max_bits_compact(const uint8_t* wire, size_t wire_len, uint32_t* out_max_bits_compact,
                                         uint32_t p2pool_segwit_activation_version);

/** new_transaction_hashes из share_info (как в Python). */
bool share_wire_extract_new_transaction_hashes(const uint8_t* wire, size_t wire_len, std::vector<uint256_t>& out,
                                               uint32_t p2pool_segwit_activation_version);

/** Поля min_header + вычисленный merkle root (для classic share.html). */
struct ShareWireExplorerInfo {
    uint32_t version = 0;
    uint32_t timestamp = 0;
    uint32_t bits_compact = 0;
    uint32_t header_nonce = 0;
    std::string prev_block_hex;
    std::string merkle_root_hex;
    /** Сложность блока по nBits в стиле Bitcoin (не stratum diff). */
    double network_difficulty = 0;
};

bool share_wire_fill_explorer_info(const uint8_t* wire, size_t wire_len, const uint8_t* identifier, ShareWireExplorerInfo& out,
                                   uint32_t p2pool_segwit_activation_version);
/** Lightweight fallback: extract only min_header fields without full share parsing. */
bool share_wire_extract_min_header_info(const uint8_t* wire, size_t wire_len, ShareWireExplorerInfo& out);

/** JSON bodies compatible with classic d3.json('../../web/...') (Python p2pool subset). */
std::string share_tracker_web_best_share_hash_json(const ShareTracker& tr);
std::string share_tracker_web_heads_json(const ShareTracker& tr);
std::string share_tracker_web_verified_heads_json(const ShareTracker& tr);
std::string share_tracker_web_tails_json(const ShareTracker& tr);
std::string share_tracker_web_verified_tails_json(const ShareTracker& tr);

} // namespace p2pool
