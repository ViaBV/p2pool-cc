/**
 * Unit tests for p2pool::ThreadPool (Stratum I/O pool in main.cpp).
 * Run: ctest -R thread_pool --output-on-failure  OR  ./p2pool-test-thread-pool
 */
#include "p2pool/thread_pool.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "FAIL: %s\n", msg);
    return 1;
}

int test_counter_drained_by_destructor() {
    std::atomic<int> n{0};
    {
        p2pool::ThreadPool pool(4, 0);
        for (int i = 0; i < 200; ++i) {
            if (!pool.tryPost([&n]() { n.fetch_add(1, std::memory_order_relaxed); }))
                return fail("tryPost unexpectedly failed");
        }
    }
    if (n.load() != 200) return fail("not all tasks ran before pool destruction");
    return 0;
}

int test_bounded_queue_rejects_when_full() {
    {
        p2pool::ThreadPool pool(1, 4);
        if (!pool.tryPost([]() { std::this_thread::sleep_for(std::chrono::milliseconds(400)); }))
            return fail("first slow post failed");
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        for (int i = 0; i < 4; ++i) {
            if (!pool.tryPost([]() {})) return fail("fill-queue post failed unexpectedly");
        }
        if (pool.tryPost([]() {})) return fail("tryPost should fail when queue is full");
    }
    return 0;
}

int test_shutdown_stops_accepting() {
    p2pool::ThreadPool pool(2, 8);
    pool.shutdown();
    if (pool.tryPost([]() { std::fprintf(stderr, "ran after shutdown\n"); std::abort(); }))
        return fail("tryPost after shutdown should return false");
    return 0;
}

} // namespace

int main() {
    if (int e = test_counter_drained_by_destructor()) return e;
    if (int e = test_bounded_queue_rejects_when_full()) return e;
    if (int e = test_shutdown_stops_accepting()) return e;
    std::fprintf(stderr, "OK: thread_pool tests passed\n");
    return 0;
}
