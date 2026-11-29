#include "crypto/hash_engine.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>

#include <openssl/evp.h>

#include "core/thread_pool.hpp"

namespace ctflabs::crypto {

namespace {

using DigestContext = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

std::string bytes_to_hex(const unsigned char* data, unsigned int len) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (unsigned int i = 0; i < len; ++i) {
        out.push_back(hex[data[i] >> 4]);
        out.push_back(hex[data[i] & 0x0F]);
    }
    return out;
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

}  // namespace

std::string sha256_string(const std::string& data) {
    DigestContext ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new gagal");
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1)
        throw std::runtime_error("SHA-256 gagal diinisialisasi");

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest, &len) != 1)
        throw std::runtime_error("SHA-256 finalize gagal");
    return bytes_to_hex(digest, len);
}

std::string sha256_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Tidak bisa membuka file: " + path);

    DigestContext ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
        throw std::runtime_error("SHA-256 gagal diinisialisasi");

    constexpr std::size_t kChunkSize = 1 << 16;  // 64 KB per baca
    std::vector<char> buffer(kChunkSize);
    while (file) {
        file.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        std::streamsize got = file.gcount();
        if (got > 0) {
            if (EVP_DigestUpdate(ctx.get(), buffer.data(), static_cast<std::size_t>(got)) != 1)
                throw std::runtime_error("SHA-256 update gagal");
        }
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest, &len) != 1)
        throw std::runtime_error("SHA-256 finalize gagal");
    return bytes_to_hex(digest, len);
}

std::string identify_hash_format(const std::string& hash) {
    switch (hash.size()) {
        case 32: return "MD5 (128-bit)";
        case 40: return "SHA-1 (160-bit)";
        case 56: return "SHA-224 (224-bit)";
        case 64: return "SHA-256 (256-bit)";
        case 96: return "SHA-384 (384-bit)";
        case 128: return "SHA-512 (512-bit)";
        default: return "Tidak dikenali (panjang " + std::to_string(hash.size()) + " karakter)";
    }
}

CrackResult HashCracker::crack_wordlist(const std::string& target_hash_hex,
                                         const std::string& wordlist_path,
                                         std::atomic<bool>& cancel_flag,
                                         std::atomic<std::size_t>* progress_counter) {
    std::ifstream file(wordlist_path);
    if (!file) throw std::runtime_error("Tidak bisa membuka wordlist: " + wordlist_path);

    std::vector<std::string> lines;
    std::string line;
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();  // CRLF dari Windows
        if (!line.empty()) lines.push_back(std::move(line));
    }

    const std::string target = lower(target_hash_hex);
    const auto start = std::chrono::steady_clock::now();

    std::mutex result_mutex;
    CrackResult result;
    result.lines_tried = lines.size();

    core::parallel_for(lines.size(), workers_, [&](std::size_t begin, std::size_t end, unsigned) {
        for (std::size_t i = begin; i < end; ++i) {
            if (cancel_flag.load(std::memory_order_relaxed)) return;  // berhenti aman

            if (sha256_string(lines[i]) == target) {
                std::lock_guard<std::mutex> lock(result_mutex);
                if (!result.found) {
                    result.found = true;
                    result.candidate = lines[i];
                }
                cancel_flag.store(true, std::memory_order_relaxed);  // beri tahu thread lain
                return;
            }
            if (progress_counter) progress_counter->fetch_add(1, std::memory_order_relaxed);
        }
    });

    result.elapsed_seconds =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    return result;
}

}  // namespace ctflabs::crypto
