#include "p2pool/recent_data.hpp"
#include <algorithm>
#include <tuple>
#include <string>

namespace p2pool {

std::string RecentData::formatWhen(double sec_ago) {
    if (sec_ago < 60) return std::to_string(static_cast<int>(sec_ago)) + " с назад";
    int m = static_cast<int>(sec_ago / 60);
    if (m < 60) return std::to_string(m) + " мин назад";
    int h = m / 60; m %= 60;
    if (h < 24) return std::to_string(h) + " ч " + std::to_string(m) + " мин назад";
    int d = h / 24; h %= 24;
    return std::to_string(d) + " д " + std::to_string(h) + " ч назад";
}

void RecentData::addBlock(int height, const std::string& hash_hex) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& b : blocks_raw_) {
        if (std::get<1>(b) == hash_hex) return;
    }
    auto now = std::chrono::system_clock::now();
    blocks_raw_.insert(blocks_raw_.begin(), std::make_tuple(height, hash_hex, now));
    if (blocks_raw_.size() > MAX_BLOCKS) blocks_raw_.resize(MAX_BLOCKS);
}

void RecentData::addShare(const std::string& hash_hex) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& sh : shares_raw_) {
        if (sh.first == hash_hex) return;
    }
    auto now = std::chrono::system_clock::now();
    shares_raw_.insert(shares_raw_.begin(), {hash_hex, now});
    if (shares_raw_.size() > MAX_SHARES) shares_raw_.resize(MAX_SHARES);
}

void RecentData::addMySubmittedShare(const std::string& hash_hex) {
    if (hash_hex.size() != 64) return;
    std::lock_guard<std::mutex> lock(mutex_);
    my_submitted_shares_.erase(std::remove(my_submitted_shares_.begin(), my_submitted_shares_.end(), hash_hex),
                             my_submitted_shares_.end());
    my_submitted_shares_.insert(my_submitted_shares_.begin(), hash_hex);
    if (my_submitted_shares_.size() > MAX_MY_SHARES) my_submitted_shares_.resize(MAX_MY_SHARES);
}

std::string RecentData::mySubmittedSharesJson(size_t max_count) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::string out = "[";
    bool first = true;
    const size_t n = std::min(max_count, my_submitted_shares_.size());
    for (size_t i = 0; i < n; ++i) {
        if (!first) out += ',';
        first = false;
        out += '\"';
        out += my_submitted_shares_[i];
        out += '\"';
    }
    out += ']';
    return out;
}

void RecentData::get(WebUiStats& s) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto now = std::chrono::system_clock::now();
    s.recent_blocks.clear();
    s.recent_shares.clear();
    for (const auto& b : blocks_raw_) {
        double sec = std::chrono::duration<double>(now - std::get<2>(b)).count();
        if (sec > BLOCKS_WINDOW_SEC) continue;
        RecentBlock rb;
        rb.height = std::get<0>(b);
        rb.hash_hex = std::get<1>(b);
        rb.when = formatWhen(sec);
        s.recent_blocks.push_back(rb);
    }
    for (const auto& sh : shares_raw_) {
        double sec = std::chrono::duration<double>(now - sh.second).count();
        if (sec > SHARES_WINDOW_SEC) continue;
        RecentShare rs;
        rs.hash_hex = sh.first;
        rs.when = formatWhen(sec);
        s.recent_shares.push_back(rs);
    }
}

bool RecentData::hasShare(const std::string& hash_hex) const {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& sh : shares_raw_) {
        if (sh.first == hash_hex) return true;
    }
    return false;
}

} // namespace p2pool
