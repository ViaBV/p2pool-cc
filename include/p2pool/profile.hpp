#pragma once

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <string>
#include <unordered_map>

namespace p2pool {

struct ProfileEntry {
    uint64_t calls = 0;
    uint64_t total_ms = 0;
};

inline bool profileEnabled() {
    static const bool enabled = []() {
        const char* e = std::getenv("P2POOL_PROFILE");
        return e && e[0] == '1';
    }();
    return enabled;
}

inline std::mutex& profileMutex() {
    static std::mutex m;
    return m;
}

inline std::unordered_map<std::string, ProfileEntry>& profileStats() {
    static std::unordered_map<std::string, ProfileEntry> s;
    return s;
}

class ProfileScope {
public:
    explicit ProfileScope(const char* name) : name_(name), start_(std::chrono::steady_clock::now()) {}

    ~ProfileScope() {
        if (!profileEnabled()) return;
        const auto end = std::chrono::steady_clock::now();
        const uint64_t elapsed_ms =
            static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(end - start_).count());
        uint64_t calls = 0;
        uint64_t avg_ms = 0;
        {
            std::lock_guard<std::mutex> lk(profileMutex());
            auto& e = profileStats()[name_];
            e.calls += 1;
            e.total_ms += elapsed_ms;
            calls = e.calls;
            avg_ms = (e.calls > 0) ? (e.total_ms / e.calls) : 0;
        }
        std::cerr << "[PROFILE] " << name_ << ": " << elapsed_ms << " ms (called " << calls << " times, avg " << avg_ms
                  << " ms)\n";
    }

private:
    const char* name_;
    std::chrono::steady_clock::time_point start_;
};

}  // namespace p2pool

#define PROFILE_SCOPE(name) ::p2pool::ProfileScope profile_scope_guard_##__LINE__(name)
