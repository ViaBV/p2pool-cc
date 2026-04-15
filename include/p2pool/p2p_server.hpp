#pragma once

#include "types.hpp"
#include "network_config.hpp"
#include <cstdint>
#include <string>
#include <vector>
#include <atomic>
#include <mutex>
#include <unordered_set>
#include <functional>
#include <set>
#include <map>
#include <chrono>
#include <unordered_map>
#include <queue>
#include <array>
#include <thread>
#include <condition_variable>

namespace p2pool {

class ShareTracker;

/** p2pool P2P wire: prefix 8, command 12, length 4 LE, checksum 4, payload. */
class P2pServer {
public:
    struct SchedulerStats {
        uint64_t queue_depth = 0;
        uint64_t pending_requests = 0;
        uint64_t backfill_sent = 0;
        uint64_t backfill_success = 0;
    };
    struct PeerScoreHistogram {
        uint32_t total = 0;
        uint32_t active = 0;
        std::array<uint32_t, 4> buckets{{0, 0, 0, 0}};  // 0-25, 25-50, 50-75, 75-100
    };
    /** listen_port: 0 = use net->p2p_port (иначе override, напр. LTC 9339 при BCH на 9338). */
    explicit P2pServer(const NetConfig* net, ShareTracker* tracker = nullptr, uint16_t listen_port = 0);
    ~P2pServer();
    void run();
    void stop();
    uint32_t peerCount() const;
    uint32_t peerCountIn() const;
    uint32_t peerCountOut() const;
    /** Открытые TCP к пирам (до уникального disp-адреса); для UI когда peerCount* ещё 0 во время handshake. */
    uint32_t peerSocketCountIn() const;
    uint32_t peerSocketCountOut() const;
    /** Как Python /peer_addresses: уникальные адреса через пробел (JSON-строка в WebInterface). */
    std::string peerAddressesSpaceSeparated() const;
    /** Start outbound connector thread (connects to bootstrap_peers). */
    void startOutbound(const std::vector<std::pair<std::string, uint16_t>>& bootstrap_peers);
    /** Callback when share added (hash_hex). */
    void setOnShareAdded(std::function<void(std::string)> cb) { on_share_added_ = std::move(cb); }
    /** Callback for every observed share wire (hash_hex, raw wire). */
    void setOnShareObserved(std::function<void(const std::string&, const std::vector<uint8_t>&)> cb) { on_share_observed_ = std::move(cb); }
    /** Callback when a share from P2P is a block (hash_hex). Enables "Recent blocks" from pool network. */
    void setOnBlockFound(std::function<void(std::string)> cb) { on_block_found_ = std::move(cb); }
    /** Broadcast shares to all peers (Python send_shares / message_shares: varint count + packed shares). */
    void broadcastShares(const std::vector<std::vector<uint8_t>>& wires);
    /** Request missing share (and its recent parents) from connected peers. */
    void requestShare(const uint256_t& share_hash, uint64_t parents = 128);
    /** Запрос недостающих родителей вдоль текущего best (как после handshake / периодический tick). */
    void requestBackfillFromBest(size_t max_depth = 1024, size_t max_requests = 64, uint64_t parents = 256);
    SchedulerStats getSchedulerStats() const;
    PeerScoreHistogram getPeerScoreHistogram() const;
    size_t getIngestQueueSize() const;

private:
    void acceptLoop();
    void handleConnection(int fd, bool incoming, const std::string& peer_addr = "", uint16_t peer_port = 0);
    bool readMessage(int fd, std::string& command, std::vector<uint8_t>& payload, int& out_err);
    bool sendPacket(int fd, const std::string& command, const uint8_t* payload, size_t payload_len);
    bool sendVersion(int fd, const std::string& peer_addr, uint16_t peer_port, uint64_t nonce_override = 0);
    bool sendPing(int fd);
    bool sendAddrMe(int fd, uint16_t port);
    void sendGetAddrs(int fd, uint32_t count);
    void sendAddrs(int fd, const std::vector<std::pair<std::string, uint16_t>>& addrs);
    void sendHaveTx(int fd, const std::vector<uint256_t>& tx_hashes);
    void sendLosingTx(int fd, const std::vector<uint256_t>& tx_hashes);
    void sendRememberTx(int fd, const std::vector<uint256_t>& tx_hashes, const std::vector<std::vector<uint8_t>>& txs);
    void sendForgetTx(int fd, const std::vector<uint256_t>& tx_hashes);
    void sendShareReply(int fd, const uint8_t id[32], uint8_t result,
                       const std::vector<std::vector<uint8_t>>* shares = nullptr);
    /** Parse n packed shares (share_type wire each) from payload[pos..]. */
    void ingestPackedShareList(const uint8_t* payload, size_t len, size_t& pos, uint64_t n, int source_fd);
    struct ShareRequest {
        uint256_t share_hash{};
        int priority = 2;  // 0=best-lineage, 1=orphan-parent, 2=bulk
        std::chrono::steady_clock::time_point created{};
        int retry_count = 0;
        uint64_t seq = 0;
    };
    struct ShareRequestCompare {
        bool operator()(const ShareRequest& a, const ShareRequest& b) const {
            if (a.priority != b.priority) return a.priority > b.priority;
            return a.seq > b.seq;
        }
    };
    void enqueueShareRequest(const uint256_t& hash, int priority);
    std::vector<uint256_t> schedulerNextBatch(int max_count, int max_per_peer);
    void schedulerMarkComplete(const uint256_t& hash);
    void schedulerMarkFailed(const uint256_t& hash);
    void processScheduledRequests(int max_count = 10, int max_per_peer = 3, uint64_t parents = 128);
    void backfillBestChain(size_t max_depth = 512, size_t max_requests = 64, uint64_t parents = 256);
    void startIngestWorkers();
    void stopIngestWorkers();
    void ingestWorkerLoop();
    void enqueueShareForIngest(std::vector<uint8_t>&& wire);
    bool parseVersion(const std::vector<uint8_t>& payload, uint32_t& version_out, uint64_t& nonce_out, std::string& sub_version_out, uint256_t* best_share_hash_out);
    void outboundLoop(const std::vector<std::pair<std::string, uint16_t>>& bootstrap_peers);
    void pingLoop();

    uint16_t port_;
    std::atomic<bool> running_{true};
    std::atomic<int> listener_fd_{-1};
    mutable std::mutex peers_mutex_;
    std::unordered_set<int> peer_fds_;
    std::unordered_set<int> peer_fds_in_;
    std::unordered_set<int> peer_fds_out_;
    std::unordered_map<int, std::string> peer_addr_by_fd_;
    /** mining.subscribe-style UA не бывает; sub_version из p2pool version (для [VALIDATE] Python vs cc). */
    std::unordered_map<int, std::string> peer_sub_version_by_fd_;
    /** Последняя локально сгенерированная шара (для P2POOL_WIRE_COMPARE=1 vs входящий Python wire). */
    mutable std::mutex diag_mutex_;
    std::vector<uint8_t> last_broadcast_share_wire_;
    std::vector<std::pair<std::string, uint16_t>> bootstrap_peers_;
    std::atomic<bool> outbound_running_{false};
    ShareTracker* tracker_ = nullptr;
    const NetConfig* net_;
    std::function<void(std::string)> on_share_added_;
    std::function<void(const std::string&, const std::vector<uint8_t>&)> on_share_observed_;
    std::function<void(std::string)> on_block_found_;
    uint64_t my_nonce_{0};  // for outbound (self-connect check)
    std::set<uint256_t> remote_tx_hashes_;
    std::map<std::string, std::chrono::steady_clock::time_point> recent_connect_back_;
    std::map<uint256_t, std::chrono::steady_clock::time_point> recent_share_requests_;
    std::priority_queue<ShareRequest, std::vector<ShareRequest>, ShareRequestCompare> request_queue_;
    std::set<uint256_t> request_pending_;
    std::unordered_map<int, int> peer_request_counts_;
    uint64_t request_seq_{0};
    std::unordered_map<int, int> peer_score_by_fd_;
    std::unordered_map<int, int> peer_empty_reply_streak_by_fd_;
    std::unordered_map<int, std::chrono::steady_clock::time_point> peer_ban_until_by_fd_;
    struct LastOutCmd {
        std::string cmd;
        size_t payload_len = 0;
        std::chrono::steady_clock::time_point at{};
    };
    struct PeerBackoffState {
        int fails = 0;
        std::chrono::steady_clock::time_point last_fail{};
        std::chrono::steady_clock::time_point backoff_until{};
    };
    std::unordered_map<int, LastOutCmd> last_out_cmd_by_fd_;
    std::unordered_map<std::string, PeerBackoffState> peer_backoff_by_ip_;
    std::vector<std::thread> ingest_workers_;
    std::queue<std::vector<uint8_t>> ingest_queue_;
    mutable std::mutex ingest_queue_mutex_;
    std::condition_variable ingest_queue_cv_;
    std::atomic<bool> ingest_workers_running_{false};
    std::atomic<uint64_t> backfill_requests_sent_{0};
    std::atomic<uint64_t> backfill_requests_success_{0};
};

} // namespace p2pool
