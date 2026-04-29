#pragma once

#include "types.hpp"
#include "network_config.hpp"
#include "p2pool_job.hpp"
#include <string>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <atomic>
#include <mutex>
#include <cstdint>
#include <vector>
#include <deque>
#include <optional>
#include <chrono>

namespace p2pool {

struct StratumJob {
    std::string job_id;
    std::optional<PowAlgo> pow_algo_override;  // for DigiByte multi-algo
    std::string prev_hash_be;
    std::string coinb1;
    std::string coinb2;
    std::vector<std::string> merkle_branch;
    uint32_t version;
    uint32_t nbits;
    uint32_t ntime;
    std::vector<std::string> tx_hex_list;  // for block submission
    /** Сатоши в coinbase (из GBT) — для оценки выплаты в UI */
    int64_t coinbase_value_sats = 0;
    /** Если задано — джоб собран как в Python p2pool (gentx + merkle); иначе legacy coinbase. */
    std::optional<P2PoolJobContext> p2pool;
};

/** Строка таблицы майнеров (визуализация). */
struct StratumWorkerUiRow {
    std::string full_user;
    std::string address_base;
    std::string worker_label;
    double hashrate_hs = 0;
    /** Оценка "мертвого" хешрейта по доле rejected submit у воркера. */
    double doa_hashrate_hs = 0;
    /** Доля rejected среди submit (0..1). */
    double doa_frac = 0;
    /** true если hashrate_hs оценён по интервалу между submit (в т.ч. reject), а не по accepted shares */
    bool hashrate_is_submit_estimate = false;
    double share_difficulty = 1;
    double time_to_share_sec = 0;
    /** Доля coinbase этого узла при найденном блоке (0..1), без учёта глобального p2pool sharechain */
    double predicted_payout_frac = 0;
};

using SubmitHandler = std::function<bool(const BlockHeader& header, const std::string& worker,
                                        const StratumJob& job, const std::string& extranonce1_bin,
                                        const std::string& extranonce2,
                                        const std::string& block_hex, double session_share_difficulty)>;

class StratumServer {
public:
    /** share_difficulty — стартовое mining.set_difficulty и нижняя ориентир для vardiff (см. env). */
    StratumServer(uint16_t port, SubmitHandler handler, double share_difficulty = 1.0);
    void run();
    void stop();

    void setJob(const StratumJob& job);
    /** Открытые TCP-сессии на stratum (с момента accept до закрытия сокета). */
    uint32_t connectionCount() const { return connection_count_.load(); }
    /** Сессии, дошедшие до mining.authorize (≤ connectionCount; одна сессия = один fd). */
    uint32_t authorizedSessionCount() const;
    /** List of worker addresses (from mining.authorize) currently connected. */
    std::vector<std::string> getWorkers() const;

    /** Оценка суммарного хешрейта по всем сессиям (H/s), для UI. */
    double getPoolHashrateEstimateHs() const;
    std::vector<StratumWorkerUiRow> getWorkerUiRows() const;
    bool vardiffEnabled() const { return vardiff_enabled_; }
    double vardiffTargetIntervalSec() const { return vardiff_target_interval_sec_; }
    /** Последний шаблон блока (сатоши в coinbase) — для оценки выплаты в UI */
    int64_t getLastCoinbaseValueSats() const;
    /** nBits последнего mining.notify (для current_payouts / get_expected_payouts). 0 если джоба ещё нет. */
    uint32_t getLastTemplateBitsCompact() const;

    /** Принятые Stratum-submit (с момента запуска процесса); не то же самое, что шары в P2P sharechain. */
    uint64_t getStratumAcceptedSharesTotal() const { return stratum_accepted_shares_total_.load(std::memory_order_relaxed); }
    /** Отклонённые submit в handleSubmit (с момента запуска). */
    uint64_t getStratumRejectedSharesTotal() const { return stratum_rejected_shares_total_.load(std::memory_order_relaxed); }

    /** Размер extranonce2 (байты) в mining.subscribe; сейчас всегда 4 (см. work.cpp / p2pool share wire). */
    unsigned extranonce2SubscribeBytes() const { return extranonce2_bytes_; }

    /** Handle one connection (for combined stratum+web listener). Caller closes fd after return. */
    void handleOneConnection(int client_fd);

    /** Max simultaneous Stratum TCP sessions (0 = unlimited). Set via P2POOL_STRATUM_MAX_CLIENTS. */
    uint32_t maxStratumClients() const { return max_stratum_clients_; }

private:
    void handleClient(int client_fd);
    std::string processRequest(int client_fd, const std::string& line);
    std::string handleSubscribe(int client_fd);
    std::string buildMiningNotifyForDifficulty(double difficulty);
    void broadcastNotifyToSubscribers();
    bool handleSubmit(int client_fd, const std::string& worker, const std::string& job_id,
                      const std::string& extranonce2, const std::string& ntime,
                      const std::string& nonce);
    void recordAcceptedShare(int client_fd, const std::string& worker, double diff_used);
    /** Обновляет EMA интервала между submit (после анти-дубликата) для оценки хешрейта в UI без accepted shares. */
    void recordSubmitAttemptForUi(int client_fd);
    void maybeAdjustVardiff(int client_fd);
    void sendDifficultyToFd(int client_fd, double difficulty);
    std::string buildBlockHex(const StratumJob& job, const std::string& extranonce1_bin,
                              const std::string& extranonce2, const BlockHeader& header);
    void cleanupSession(int client_fd);
    double clampDifficultyForCompatibility(double difficulty) const;

    /** Нижняя граница интервала между шарами для EMA и UI (защита от «фантомных» PH/s). */
    double emaIntervalFloorSec() const;

    uint16_t port_;
    double share_difficulty_;
    bool vardiff_enabled_ = true;
    double vardiff_target_interval_sec_ = 15.0;
    double vardiff_min_diff_ = 0.0;
    double vardiff_max_diff_ = 500000.0;
    double vardiff_max_for_mrr_ = 4000000.0;
    double vardiff_force_start_diff_ = 0.0;
    /** extranonce2 в subscribe / submit (hex = 2× байты); только 4 поддержано для p2pool share wire. */
    unsigned extranonce2_bytes_ = 4;

    SubmitHandler submit_handler_;
    std::atomic<bool> running_{true};
    std::atomic<int> listener_fd_{-1};
    StratumJob current_job_;
    mutable std::mutex job_mutex_;
    std::unordered_map<std::string, StratumJob> job_map_;
    std::atomic<uint32_t> connection_count_{0};
    std::atomic<uint64_t> stratum_accepted_shares_total_{0};
    std::atomic<uint64_t> stratum_rejected_shares_total_{0};
    mutable std::mutex session_mutex_;  // const stats methods
    std::unordered_map<int, std::string> fd_to_worker_;
    std::unordered_set<int> subscribed_fds_;
    /** 4 байта extranonce1 на соединение (бинарно). */
    std::unordered_map<int, std::string> fd_extranonce1_;
    std::unordered_map<int, double> fd_difficulty_;
    std::unordered_map<int, bool> fd_fixed_diff_;
    struct FdStat {
        double ema_interval_sec = 0;
        std::deque<double> recent_share_times_sec;
        std::chrono::steady_clock::time_point last_share_time{};
        bool has_last_share = false;
        double last_difficulty = 1.0;
        /** EMA интервала между любыми валидными submit (после анти-дубликата) — для UI при нуле accepted. */
        double submit_any_ema_interval_sec = 0;
        std::chrono::steady_clock::time_point last_submit_any_time{};
        bool has_last_submit_any = false;
        uint64_t accepted_submit_count = 0;
        uint64_t rejected_submit_count = 0;
    };
    std::unordered_map<int, FdStat> fd_stat_;
    /** Простая защита от duplicate share submit (job_id+extranonce2+ntime+nonce+worker). */
    std::unordered_set<std::string> recent_submit_keys_;
    uint32_t max_stratum_clients_ = 0;
};

} // namespace p2pool
