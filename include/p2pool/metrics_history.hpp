#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>

namespace p2pool {

/** Ring buffer of samples for classic-style graphs (GBT latency, RSS, peers). Thread-safe. */
class MetricsHistory {
public:
    struct Sample {
        int64_t unix_time = 0;   // seconds since epoch
        double rpc_gbt_ms = -1; // только HTTP RPC getblocktemplate → coind
        double gbt_ms = 0;      // полный fetchJob (RPC + разбор + coinbase + merkle)
        double rss_mb = 0;     // process resident set (best-effort)
        uint32_t p2p_total = 0;
        uint32_t stratum_authorized = 0;
    };

    void record(const Sample& s);

    /** JSON: { "interval_hint_sec": 15, "samples": [ {...}, ... ] } filtered to last window_sec. */
    std::string toJson(int64_t window_sec) const;

private:
    mutable std::mutex mtx_;
    std::deque<Sample> samples_;
    static constexpr size_t kMaxSamples = 25000;
};

/** Resident memory of current process in MiB (Linux /proc); 0 if unknown. */
double currentRssMb();

} // namespace p2pool
