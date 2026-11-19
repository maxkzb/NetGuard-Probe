#pragma once
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <utility>

template<class T> class SafeQueue {
    const size_t capacity_;
    std::deque<T> queue_;
    mutable std::mutex mutex_;
    std::condition_variable ready_;
    bool closed_ = false;
    std::atomic<uint64_t> dropped_count_{0};
public:
    explicit SafeQueue(size_t capacity) : capacity_(capacity) {}
    bool try_push(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_ || queue_.size() >= capacity_) { ++dropped_count_; return false; }
        queue_.push_back(std::move(item));
        ready_.notify_one();
        return true;
    }
    bool pop(T& item) {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return closed_ || !queue_.empty(); });
        if (queue_.empty()) return false;
        item = std::move(queue_.front()); queue_.pop_front();
        return true;
    }
    void close() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true; ready_.notify_all();
    }
    uint64_t dropped_count() const { return dropped_count_.load(); }
};
