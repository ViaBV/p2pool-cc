#include "p2pool/metrics_history.hpp"
#include <chrono>
#include <cstdint>
#include <sstream>
#include <iomanip>

#ifndef _WIN32
#include <unistd.h>
#endif
#if defined(__linux__)
#include <fstream>
#endif

namespace p2pool {

void MetricsHistory::record(const Sample& s) {
    std::lock_guard<std::mutex> lock(mtx_);
    samples_.push_back(s);
    while (samples_.size() > kMaxSamples)
        samples_.pop_front();
}

std::string MetricsHistory::toJson(int64_t window_sec) const {
    const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const int64_t cutoff = now - (window_sec > 0 ? window_sec : 86400);

    std::lock_guard<std::mutex> lock(mtx_);
    std::ostringstream o;
    o << std::fixed << std::setprecision(3);
    o << "{\"interval_hint_sec\":15,\"window_sec\":" << window_sec
      << ",\"samples\":[";
    bool first = true;
    for (const auto& s : samples_) {
        if (s.unix_time < cutoff) continue;
        if (!first) o << ',';
        first = false;
        o << "{\"t\":" << s.unix_time
          << ",\"rpc_gbt_ms\":" << s.rpc_gbt_ms
          << ",\"gbt_ms\":" << s.gbt_ms
          << ",\"rss_mb\":" << s.rss_mb
          << ",\"p2p\":" << s.p2p_total
          << ",\"stratum_auth\":" << s.stratum_authorized << '}';
    }
    o << "]}";
    return o.str();
}

double currentRssMb() {
#if defined(__linux__)
    long pagesize = sysconf(_SC_PAGESIZE);
    if (pagesize <= 0) pagesize = 4096;
    std::ifstream f("/proc/self/statm");
    if (!f) return 0;
    long size_pages = 0, resident_pages = 0;
    f >> size_pages >> resident_pages;
    (void)size_pages;
    if (resident_pages <= 0) return 0;
    return static_cast<double>(static_cast<int64_t>(resident_pages) * pagesize) / (1024.0 * 1024.0);
#else
    (void)0;
    return 0;
#endif
}

} // namespace p2pool
