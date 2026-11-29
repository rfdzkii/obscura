#include "core/progress_bar.hpp"

#include <algorithm>
#include <cstdio>
#include <iostream>

#include "core/terminal.hpp"

namespace ctflabs::core {

void ProgressBar::render() {
    std::lock_guard<std::mutex> lock(render_mutex_);

    const std::size_t cur = std::min(counter_.load(std::memory_order_relaxed), total_);
    const double ratio = total_ == 0 ? 1.0 : static_cast<double>(cur) / static_cast<double>(total_);
    const int filled = static_cast<int>(ratio * width_);

    std::string bar;
    bar.reserve(static_cast<std::size_t>(width_) + 2);
    bar.push_back('[');
    for (int i = 0; i < width_; ++i) bar.push_back(i < filled ? '#' : '-');
    bar.push_back(']');

    char line[160];
    std::snprintf(line, sizeof(line), "\r%s %5.1f%%  (%zu/%zu)  %.1fs",
                  bar.c_str(), ratio * 100.0, cur, total_, elapsed_seconds());

    std::lock_guard<std::mutex> cout_lock(term::cout_mutex());
    std::cout << term::color::cyan << line << term::color::reset << std::flush;
}

void ProgressBar::finish() {
    set_current(total_);
    std::lock_guard<std::mutex> cout_lock(term::cout_mutex());
    std::cout << "\n";
}

}  // namespace ctflabs::core
