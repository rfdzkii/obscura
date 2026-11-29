// env_check.cpp
// Program kecil untuk memastikan lingkungan build siap sebelum menulis kode utama.
// Yang diperiksa:
//   1. Compiler benar-benar memakai C++17
//   2. std::thread + std::atomic + std::mutex bekerja (thread model MinGW harus "posix")
//   3. OpenSSL ter-link dan SHA-256 menghasilkan nilai yang benar
//   4. Terminal mendukung warna ANSI dan karakter box drawing (UTF-8)
// Exit code 0 = semua lolos, 1 = ada yang gagal.

#include <atomic>
#include <cstddef>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <openssl/evp.h>
#include <openssl/opensslv.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#endif

namespace {

// Kode warna ANSI: "\x1b[" adalah awal escape sequence, "m" menutupnya.
namespace ansi {
constexpr const char* reset = "\x1b[0m";
constexpr const char* cyan  = "\x1b[36m";
constexpr const char* green = "\x1b[32m";
constexpr const char* red   = "\x1b[31m";
constexpr const char* white = "\x1b[97m";
}  // namespace ansi

struct CheckResult {
    std::string name;
    bool        passed;
    std::string detail;
};

// Windows: aktifkan pemrosesan ANSI dan set output ke UTF-8.
// Linux/macOS: terminal biasanya sudah mendukung, jadi tidak perlu apa-apa.
bool enable_ansi_and_utf8() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (handle == INVALID_HANDLE_VALUE) return false;
    DWORD mode = 0;
    if (!GetConsoleMode(handle, &mode)) return false;  // gagal jika output di-redirect ke file
    return SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
#else
    return true;
#endif
}

CheckResult check_cpp_standard() {
    const bool ok = __cplusplus >= 201703L;
    return {"C++17", ok, "__cplusplus = " + std::to_string(__cplusplus)};
}

CheckResult check_threads() {
    constexpr int kWorkers = 4;
    constexpr int kIncrementsPerWorker = 100000;

    std::atomic<long long>      counter{0};  // dibagi antar thread tanpa mutex
    std::mutex                  ids_mutex;   // melindungi vector di bawah
    std::vector<std::thread::id> ids;

    try {
        std::vector<std::thread> workers;
        for (int i = 0; i < kWorkers; ++i) {
            workers.emplace_back([&]() {
                for (int j = 0; j < kIncrementsPerWorker; ++j) {
                    counter.fetch_add(1, std::memory_order_relaxed);
                }
                std::lock_guard<std::mutex> lock(ids_mutex);
                ids.push_back(std::this_thread::get_id());
            });
        }
        for (auto& worker : workers) worker.join();  // tunggu semua selesai
    } catch (const std::exception& e) {
        return {"std::thread", false, std::string("exception: ") + e.what()};
    }

    const long long expected = static_cast<long long>(kWorkers) * kIncrementsPerWorker;
    const bool ok = counter.load() == expected && ids.size() == static_cast<std::size_t>(kWorkers);
    const unsigned hw = std::thread::hardware_concurrency();
    return {"std::thread + atomic + mutex", ok,
            "counter = " + std::to_string(counter.load()) + "/" + std::to_string(expected) +
                ", hardware_concurrency = " + std::to_string(hw)};
}

// RAII: unique_ptr dengan deleter khusus agar EVP_MD_CTX selalu dibebaskan,
// bahkan jika terjadi exception di tengah jalan.
using DigestContext = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

std::string sha256_hex(const std::string& data) {
    DigestContext ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new gagal");
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
        throw std::runtime_error("EVP_DigestInit_ex gagal");
    if (EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1)
        throw std::runtime_error("EVP_DigestUpdate gagal");

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int  length = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest, &length) != 1)
        throw std::runtime_error("EVP_DigestFinal_ex gagal");

    static const char* hex_chars = "0123456789abcdef";
    std::string hex;
    hex.reserve(length * 2);
    for (unsigned int i = 0; i < length; ++i) {
        hex.push_back(hex_chars[digest[i] >> 4]);
        hex.push_back(hex_chars[digest[i] & 0x0F]);
    }
    return hex;
}

CheckResult check_openssl() {
    // Vektor uji standar NIST: SHA-256("abc")
    const std::string expected =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    try {
        const std::string actual = sha256_hex("abc");
        return {"OpenSSL SHA-256", actual == expected,
                std::string(OPENSSL_VERSION_TEXT) + (actual == expected ? "" : " | hasil salah: " + actual)};
    } catch (const std::exception& e) {
        return {"OpenSSL SHA-256", false, std::string("exception: ") + e.what()};
    }
}

void print_banner(bool ansi_ok) {
    const char* c = ansi_ok ? ansi::cyan : "";
    const char* w = ansi_ok ? ansi::white : "";
    const char* r = ansi_ok ? ansi::reset : "";
    std::cout << c << "╔════════════════════════════════════════════╗\n"
              << "║" << w << "         CTF LABS - ENVIRONMENT CHECK       " << c << "║\n"
              << "╚════════════════════════════════════════════╝" << r << "\n\n";
}

}  // namespace

int main() {
    const bool ansi_ok = enable_ansi_and_utf8();
    print_banner(ansi_ok);

    std::cout << "Compiler : " << __VERSION__ << "\n\n";

    const std::vector<CheckResult> results = {
        check_cpp_standard(),
        check_threads(),
        check_openssl(),
    };

    bool all_passed = true;
    for (const auto& r : results) {
        const char* color = ansi_ok ? (r.passed ? ansi::green : ansi::red) : "";
        const char* reset = ansi_ok ? ansi::reset : "";
        std::cout << color << (r.passed ? "[ OK ] " : "[FAIL] ") << reset << r.name
                  << "  -  " << r.detail << "\n";
        all_passed = all_passed && r.passed;
    }

    std::cout << "\nTerminal : ANSI/UTF-8 " << (ansi_ok ? "aktif" : "tidak terdeteksi (output mungkin di-redirect)")
              << "\n";
    std::cout << (all_passed ? "\nSemua pemeriksaan lolos.\n" : "\nAda pemeriksaan yang gagal.\n");
    return all_passed ? 0 : 1;
}
