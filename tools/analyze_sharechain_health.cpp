#include "p2pool/share_tracker.hpp"
#include "p2pool/network_config.hpp"
#include "p2pool/p2pool_share.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

using namespace p2pool;

static size_t readShareSnapshot(const std::string& path, ShareTracker& tracker) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return 0;
    char magic[8]{};
    f.read(magic, sizeof(magic));
    if (!f || std::memcmp(magic, "P2SNAP1\0", sizeof(magic)) != 0) return 0;
    uint32_t n = 0;
    f.read(reinterpret_cast<char*>(&n), sizeof(n));
    if (!f) return 0;
    size_t loaded = 0;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t len = 0;
        f.read(reinterpret_cast<char*>(&len), sizeof(len));
        if (!f || len == 0 || len > (32u << 20)) break;
        std::vector<uint8_t> wire(len);
        f.read(reinterpret_cast<char*>(wire.data()), len);
        if (!f) break;
        if (tracker.add(wire)) ++loaded;
    }
    return loaded;
}

static std::string detectNetworkNameFromPath(const std::string& p) {
    if (p.find("bitcoincash") != std::string::npos || p.find("bch") != std::string::npos) return "bitcoincash";
    if (p.find("litecoin") != std::string::npos || p.find("ltc") != std::string::npos) return "litecoin";
    if (p.find("bitcoin") != std::string::npos || p.find("btc") != std::string::npos) return "bitcoin";
    return "bitcoincash";
}

int main(int argc, char** argv) {
    const std::string snapshot_path = (argc > 1) ? argv[1] : "bch_sharechain_from_python.snap";
    const std::string net_name = (argc > 2) ? argv[2] : detectNetworkNameFromPath(snapshot_path);
    const NetConfig* net = getNetConfig(net_name);
    if (!net) net = getNetConfig("bitcoincash");
    if (!net) {
        std::cerr << "failed to resolve network config\n";
        return 1;
    }

    ShareTracker tracker(net->identifier.data(), net->p2pool_segwit_activation_version);
    std::ofstream devnull("/dev/null");
    std::streambuf* old_cerr = std::cerr.rdbuf(devnull.rdbuf());
    tracker.setSuppressTipRecompute(true);
    const size_t loaded = readShareSnapshot(snapshot_path, tracker);
    tracker.setSuppressTipRecompute(false);
    std::cerr.rdbuf(old_cerr);
    if (loaded == 0) {
        std::cerr << "failed to load snapshot: " << snapshot_path << "\n";
        return 1;
    }

    const auto snap = tracker.snapshot();
    const size_t total = snap.size();
    size_t orphans = 0;
    std::map<int64_t, uint64_t> hour_buckets_utc;
    uint32_t ts_min = 0;
    uint32_t ts_max = 0;
    uint64_t ts_present = 0;

    for (const auto& kv : snap) {
        uint256_t parent{};
        if (tracker.get_parent(kv.first, parent) && !uint256_is_zero(parent)) {
            StoredShare tmp;
            if (!tracker.get(parent, tmp)) ++orphans;
        }
        uint32_t ts = 0;
        if (share_wire_extract_min_header_timestamp(kv.second.data(), kv.second.size(), &ts) && ts > 0) {
            if (ts_present == 0) {
                ts_min = ts;
                ts_max = ts;
            } else {
                ts_min = std::min(ts_min, ts);
                ts_max = std::max(ts_max, ts);
            }
            ++ts_present;
            const int64_t h = static_cast<int64_t>(ts / 3600u);
            hour_buckets_utc[h] += 1;
        }
    }

    nlohmann::json j;
    j["snapshot_path"] = snapshot_path;
    j["network"] = net->name;
    j["shares_total"] = total;
    j["shares_loaded"] = loaded;
    j["best_depth_continuous"] = tracker.getBestDepth();
    j["orphans"] = orphans;
    j["orphans_ratio"] = (total > 0) ? (static_cast<double>(orphans) / static_cast<double>(total)) : 0.0;
    j["timestamps_present"] = ts_present;
    if (ts_present > 0) {
        j["timestamp_min"] = ts_min;
        j["timestamp_max"] = ts_max;
        j["timestamp_span_sec"] = (ts_max >= ts_min) ? static_cast<uint64_t>(ts_max - ts_min) : 0u;
    } else {
        j["timestamp_min"] = nullptr;
        j["timestamp_max"] = nullptr;
        j["timestamp_span_sec"] = 0;
    }
    nlohmann::json hist = nlohmann::json::array();
    for (const auto& b : hour_buckets_utc) {
        hist.push_back({{"hour_epoch_utc", b.first}, {"shares", b.second}});
    }
    j["distribution_by_hour"] = hist;

    std::cout << j.dump(2) << "\n";
    return 0;
}
