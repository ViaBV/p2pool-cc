#pragma once

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace p2pool {

/**
 * Fixed-size worker pool for Stratum (and similar) connection handlers.
 * Replaces std::thread(...).detach() per accept to cap OS threads and stack RAM.
 *
 * Env integration (caller): e.g. P2POOL_STRATUM_IO_THREADS for worker count.
 */
class ThreadPool {
public:
    explicit ThreadPool(size_t num_threads, size_t max_pending_tasks = 0)
        : max_pending_(max_pending_tasks) {
        const size_t n = std::max<size_t>(1, num_threads);
        workers_.reserve(n);
        for (size_t i = 0; i < n; ++i)
            workers_.emplace_back([this]() { workerLoop(); });
    }

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    ~ThreadPool() { shutdown(); }

    /** Enqueue task; returns false if max_pending exceeded (task not stored). */
    bool tryPost(std::function<void()> task) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!accepting_.load(std::memory_order_relaxed))
                return false;
            if (max_pending_ > 0 && tasks_.size() >= max_pending_)
                return false;
            tasks_.push_back(std::move(task));
        }
        cv_.notify_one();
        return true;
    }

    /** Blocks until the task is queued (respects max_pending like tryPost). */
    bool post(std::function<void()> task) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_space_.wait(lk, [this]() {
            return !accepting_.load(std::memory_order_relaxed) ||
                   max_pending_ == 0 || tasks_.size() < max_pending_;
        });
        if (!accepting_.load(std::memory_order_relaxed))
            return false;
        if (max_pending_ > 0 && tasks_.size() >= max_pending_)
            return false;
        tasks_.push_back(std::move(task));
        lk.unlock();
        cv_.notify_one();
        return true;
    }

    void shutdown() {
        accepting_.store(false, std::memory_order_relaxed);
        cv_.notify_all();
        cv_space_.notify_all();
        for (std::thread& t : workers_) {
            if (t.joinable())
                t.join();
        }
        workers_.clear();
        std::lock_guard<std::mutex> lk(mu_);
        tasks_.clear();
    }

    size_t pendingTasks() const {
        std::lock_guard<std::mutex> lk(mu_);
        return tasks_.size();
    }

private:
    void workerLoop() {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this]() {
                    return !tasks_.empty() ||
                           !accepting_.load(std::memory_order_relaxed);
                });
                if (tasks_.empty()) {
                    if (!accepting_.load(std::memory_order_relaxed))
                        break;
                    continue;
                }
                job = std::move(tasks_.front());
                tasks_.pop_front();
            }
            cv_space_.notify_all();
            if (job)
                job();
        }
    }

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable cv_space_;
    std::deque<std::function<void()>> tasks_;
    std::vector<std::thread> workers_;
    const size_t max_pending_;
    std::atomic<bool> accepting_{true};
};

} // namespace p2pool
