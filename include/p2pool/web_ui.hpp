#pragma once

#include <map>
#include <string>
#include <vector>
#include <cstdint>
#include <atomic>
#include <functional>
#include <thread>
#include <mutex>
#include <chrono>

#include "p2pool/stratum_server.hpp"
#include "p2pool/p2pool_share.hpp"

namespace p2pool {

class MetricsHistory;

struct RecentBlock {
    int height = 0;
    std::string hash_hex;
    std::string when;  // "Xm ago" or "Xd Xh ago"
};

struct RecentShare {
    std::string hash_hex;
    std::string when;
};

struct WebUiStats {
    std::string network_name;   // "bitcoin" | "litecoin"
    std::string pow_algo;       // "sha256" | "scrypt"
    uint16_t stratum_port = 0;
    uint32_t protocol_version = 3301;
    int block_height = 0;
    std::string job_id;
    uint32_t stratum_connections = 0;
    /** Сессии с выполненным mining.authorize (в таблице майнеров — уникальные адреса). */
    uint32_t stratum_authorized_sessions = 0;
    /** TCP без authorize (подписка/сторонний клиент/сканер). */
    uint32_t stratum_pending_sessions = 0;
    uint32_t p2p_peers = 0;
    uint32_t p2p_peers_in = 0;
    uint32_t p2p_peers_out = 0;
    uint32_t p2p_peer_sockets_in = 0;
    uint32_t p2p_peer_sockets_out = 0;
    /** Нода (bitcoind и т.д.) завершила IBD — зелёный статус в UI */
    bool daemon_synced = false;
    std::string daemon_sync_hint;  // кратко: "синхронизация..." или "OK"
    std::vector<std::string> stratum_workers;  // worker addresses (wallets) from mining.authorize
    double uptime_sec = 0;
    uint8_t node_fee_pct = 0;    // on-chain operator fee % (P2POOL_OPERATOR_FEE_PCT); UI / predicted payout
    uint8_t node_dev_fee_pct = 0; // optional developer fee % (P2POOL_DEV_FEE_PCT)
    uint8_t node_donation_pct = 0; // donation %
    /** Стартовая сложность из config (`stratum_difficulty`); при vardiff сессии меняют difficulty динамически. */
    double stratum_share_difficulty = 1.0;
    bool vardiff_enabled = true;
    double vardiff_target_sec = 15.0;
    /** extranonce2 size (bytes) announced in mining.subscribe (for UI / JSON). */
    unsigned stratum_extranonce2_bytes = 4;
    /** Оценка суммарного хешрейта по принятым шарам (H/s), по узлу */
    double pool_hashrate_hs_est = 0;
    /** getnetworkhashps от full node (H/s); &lt; 0 если не удалось получить */
    double chain_network_hashrate_hs = -1;
    /** Оценка глобального p2pool sharechain (как Python global_stats.pool_hash_rate); &lt;0 если нет цепочки. */
    double sharechain_global_pool_hashrate_hs = -1.0;
    double sharechain_global_doa_hashrate_hs = 0.0;
    double sharechain_global_doa_frac = 0.0;
    int64_t coinbase_value_sats = 0;
    /** Как Python /current_payouts: адрес → ожидаемая доля при блоке сейчас (монеты, не саты). */
    std::map<std::string, double> current_payouts;
    /** Адрес выплат из конфига (для GET /payout_addr как в Python wb). */
    std::string pool_payout_address;
    std::vector<StratumWorkerUiRow> miner_rows;
    /** Агрегация по локальному P2P sharechain (адреса из шар, окна 15m/1h/24h). */
    std::vector<SharechainMinerHashrateRow> sharechain_miner_rows;
    std::vector<RecentBlock> recent_blocks;  // до 7 дней (см. RecentData)
    std::vector<RecentShare> recent_shares;  // до 7 дней, P2P
    /** Stratum: принято/отклонено submit с запуска процесса (для сетей без записи в P2P sharechain в UI). */
    uint64_t stratum_accepted_shares_total = 0;
    uint64_t stratum_rejected_shares_total = 0;
    uint64_t scheduler_queue_depth = 0;
    uint64_t scheduler_pending_requests = 0;
    uint64_t scheduler_backfill_sent = 0;
    uint64_t scheduler_backfill_success = 0;
    uint64_t scheduler_ingest_queue_depth = 0;
    uint32_t peers_active = 0;
    uint32_t peer_score_0_25 = 0;
    uint32_t peer_score_25_50 = 0;
    uint32_t peer_score_50_75 = 0;
    uint32_t peer_score_75_100 = 0;
    double sharechain_orphan_ratio = 0.0;
    uint64_t sharechain_best_depth = 0;
    double sharechain_depth_growth_rate = 0.0;
};

class WebUi {
public:
    explicit WebUi(uint16_t port);
    ~WebUi();
    void setStats(std::function<WebUiStats()> getter);
    /** Optional: classic graphs (/classic/graphs.html) read time-series from here. */
    void setMetricsHistory(MetricsHistory* metrics);
    /** Optional: share details JSON for classic /share.html page. */
    void setShareJson(std::function<std::string(const std::string&)> getter);
    /** Optional: Python-style GET /web/* JSON (path after P2POOL_HTTP_ROOT, e.g. /web/heads). */
    void setWebExplorerJson(std::function<std::string(const std::string&)> getter);
    /** Optional: GET /peer_addresses — JSON-строка, адреса пиров через пробел (как jtoomim p2pool). */
    void setPeerAddressesJson(std::function<std::string()> getter);
    /** Optional: GET /debug/sharechain — JSON локального трекера и идентификатора сети. */
    void setDebugSharechainJson(std::function<std::string()> getter);
    /** Optional: GET /debug/config — JSON параметров сети/портов. */
    void setDebugConfigJson(std::function<std::string()> getter);
    /** Optional: GET /debug/payouts?pplns_window=8640 — JSON для сверки с эталонным Python p2pool. */
    void setDebugPayoutsJson(std::function<std::string(int pplns_window_shares)> getter);
    void run();
    void stop();
    std::string getStatsJson();
    void warmupStatsCache();
    /** Handle one HTTP connection (for combined stratum+web listener). Caller closes fd after return. */
    void handleOneConnection(int fd);

private:
    void handleClient(int fd);
    std::string buildHtml(const WebUiStats& s, const std::string& host);
    std::string buildRecentHtml(const WebUiStats& s, const std::string& host);
    std::string buildJson(const WebUiStats& s);
    static int64_t parseGraphWindowSec(const std::string& query);

    uint16_t port_;
    std::function<WebUiStats()> get_stats_;
    std::function<std::string(const std::string&)> get_share_json_;
    std::function<std::string(const std::string&)> get_web_explorer_json_;
    std::function<std::string()> get_peer_addresses_;
    std::function<std::string()> get_debug_sharechain_;
    std::function<std::string()> get_debug_config_;
    std::function<std::string(int)> get_debug_payouts_;
    MetricsHistory* metrics_history_ = nullptr;
    std::string cached_stats_json_;
    std::chrono::steady_clock::time_point cached_stats_timestamp_{};
    std::mutex stats_cache_mutex_;
    std::atomic<bool> stats_refresh_running_{false};
    std::atomic<bool> running_{true};
    std::atomic<int> listener_fd_{-1};
};

} // namespace p2pool
