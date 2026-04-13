#pragma once

#include "web_ui.hpp"
#include <mutex>
#include <chrono>

namespace p2pool {

/** Thread-safe storage: blocks for 7d, P2P shares for 1h. */
class RecentData {
public:
    void addBlock(int height, const std::string& hash_hex);
    void addShare(const std::string& hash_hex);
    /** Stratum shares accepted into the local sharechain (like Python wb.my_share_hashes). */
    void addMySubmittedShare(const std::string& hash_hex);
    void get(WebUiStats& s) const;
    bool hasShare(const std::string& hash_hex) const;
    /** JSON array of up to max_count hex hashes, newest first (for GET /web/my_share_hashes50). */
    std::string mySubmittedSharesJson(size_t max_count) const;

private:
    static std::string formatWhen(double sec_ago);
    mutable std::mutex mutex_;
    using TimePoint = std::chrono::system_clock::time_point;
    std::vector<std::tuple<int, std::string, TimePoint>> blocks_raw_;
    std::vector<std::pair<std::string, TimePoint>> shares_raw_;
    std::vector<std::string> my_submitted_shares_;
    static constexpr size_t MAX_BLOCKS = 3000;   // enough for ~1 week on fast chains
    static constexpr size_t MAX_SHARES = 20000;  // enough for active P2P share traffic
    static constexpr size_t MAX_MY_SHARES = 500;
    static constexpr double BLOCKS_WINDOW_SEC = 7.0 * 24 * 3600;
    static constexpr double SHARES_WINDOW_SEC = 3600.0;
};

} // namespace p2pool
