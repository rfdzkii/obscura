// crypto/hash_engine.hpp - MODULE B: SHA-256 file hashing + wordlist cracking.
#pragma once

#include <atomic>
#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace ctflabs::crypto {

// Menghitung SHA-256 sebuah file (dibaca per-chunk, tidak dimuat seluruhnya
// ke memori) dan sebuah string, keduanya lewat OpenSSL EVP API.
std::string sha256_file(const std::string& path);
std::string sha256_string(const std::string& data);

// Menebak format hash dari panjangnya (heuristik; MD5/SHA1/SHA256/SHA512
// punya panjang hex yang berbeda).
std::string identify_hash_format(const std::string& hash);

struct CrackResult {
    bool found = false;
    std::string candidate;      // baris wordlist yang cocok
    std::size_t lines_tried = 0;
    double elapsed_seconds = 0.0;
};

class HashCracker {
public:
    explicit HashCracker(unsigned workers = 0) : workers_(workers) {}

    // Membandingkan target_hash_hex dengan SHA-256 tiap baris di wordlist.
    // cancel_flag diperiksa berkala oleh setiap thread agar proses bisa
    // dihentikan dengan aman (tanpa thread "menggantung").
    CrackResult crack_wordlist(const std::string& target_hash_hex,
                                const std::string& wordlist_path,
                                std::atomic<bool>& cancel_flag,
                                std::atomic<std::size_t>* progress_counter = nullptr);

private:
    unsigned workers_;
};

}  // namespace ctflabs::crypto
