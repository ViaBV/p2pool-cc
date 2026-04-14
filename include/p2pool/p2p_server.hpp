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

namespace p2pool {

class ShareTracker;

/** p2pool P2P wire: prefix 8, command 12, length 4 LE, checksum 4, payload. */
class P2pServer {
public:
    /** listen_port: 0 = use net->p2p_port (иначе override, напр. LTC 9339 при BCH на 9338). */
    explicit P2pServer(const NetConfig* net, ShareTracker* tracker = nullptr, uint16_t listen_port = 0);
    ~P2pServer();
    void run();
    void stop();
    uint32_t peerCount() const;
    uint32_t peerCountIn() const;
    uint32_t peerCountOut() const;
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
    void backfillBestChain(size_t max_depth = 512, size_t max_requests = 64, uint64_t parents = 256);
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
};

} // namespace p2pool
