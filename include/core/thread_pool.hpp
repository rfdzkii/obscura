// core/thread_pool.hpp
// Bukan thread pool klasik dengan task queue, tapi "parallel range splitter":
// sebuah rentang [0, total) dibagi rata ke N worker, dipakai ulang oleh
// XORScope (256 kunci) dan HashScope (baris wordlist).
#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <functional>
#include <thread>
#include <vector>

namespace ctflabs::core {

// Jumlah worker default: hardware_concurrency(), minimal 1, dan tidak lebih
// banyak dari pekerjaan yang ada (hindari membuat thread untuk kerja kecil).
inline unsigned recommended_workers(std::size_t total_items, unsigned requested = 0) {
    unsigned hw = requested != 0 ? requested : std::thread::hardware_concurrency();
    if (hw == 0) hw = 2;  // fallback jika hardware_concurrency() tidak diketahui
    if (total_items == 0) return 1;
    return static_cast<unsigned>(std::min<std::size_t>(hw, total_items));
}

// Menjalankan `worker(begin, end, worker_index)` pada beberapa thread,
// masing-masing mendapat sepotong rentang [0, total). Fungsi ini blocking:
// semua thread di-join sebelum parallel_for kembali (tidak ada thread yang
// "bocor" setelah pemanggil lanjut).
template <typename WorkerFn>
void parallel_for(std::size_t total, unsigned requested_workers, WorkerFn&& worker) {
    if (total == 0) return;

    const unsigned workers = recommended_workers(total, requested_workers);

    // Kerja terlalu kecil untuk dibagi ke banyak thread -> jalankan langsung
    // di thread pemanggil, tanpa overhead pembuatan thread.
    if (workers <= 1 || total < workers * 4) {
        worker(std::size_t{0}, total, 0u);
        return;
    }

    std::vector<std::thread> threads;
    threads.reserve(workers);

    const std::size_t chunk = total / workers;
    std::size_t begin = 0;
    for (unsigned i = 0; i < workers; ++i) {
        const std::size_t end = (i + 1 == workers) ? total : begin + chunk;
        threads.emplace_back(worker, begin, end, i);
        begin = end;
    }
    for (auto& t : threads) t.join();
}

}  // namespace ctflabs::core
