// core/progress_bar.hpp - progress bar thread-safe berbasis std::atomic.
#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>

namespace ctflabs::core {

class ProgressBar {
public:
    explicit ProgressBar(std::size_t total, int width = 30)
        : total_(total), width_(width), start_(std::chrono::steady_clock::now()) {}

    // Dipanggil dari banyak thread sekaligus: counter_ adalah atomic, dan
    // pencetakan ke layar dikunci lewat mutex internal agar baris tidak rusak.
    void set_current(std::size_t value) {
        counter_.store(value, std::memory_order_relaxed);
        render();
    }

    void increment(std::size_t delta = 1) {
        counter_.fetch_add(delta, std::memory_order_relaxed);
        render();
    }

    std::size_t current() const { return counter_.load(std::memory_order_relaxed); }

    double elapsed_seconds() const {
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();
    }

    void finish();

private:
    void render();

    std::size_t total_;
    int width_;
    std::atomic<std::size_t> counter_{0};
    std::chrono::steady_clock::time_point start_;
    std::mutex render_mutex_;
};

}  // namespace ctflabs::core
