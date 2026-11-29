// crypto/xor_engine.hpp - MODULE A: single-byte XOR brute force analyzer.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ctflabs::crypto {

struct XorCandidate {
    std::uint8_t key;
    double score;
    std::string decoded;    // hasil decode (karakter non-printable diganti '.')
    std::string hex_preview;
};

class XorEngine {
public:
    explicit XorEngine(std::vector<std::uint8_t> ciphertext, unsigned workers = 0);

    // Mencoba semua 256 kemungkinan key, multithreaded, lalu mengurutkan
    // dari skor tertinggi (kandidat paling mirip teks biasa).
    std::vector<XorCandidate> analyze();

    static double score_text(const std::string& s);
    static std::string decode(const std::vector<std::uint8_t>& data, std::uint8_t key);
    static std::string to_hex(const std::vector<std::uint8_t>& data, std::size_t max_bytes = 64);

    static std::vector<std::uint8_t> read_file(const std::string& path);
    static void export_results(const std::string& path,
                                const std::vector<XorCandidate>& candidates,
                                std::size_t top_n = 10);

private:
    std::vector<std::uint8_t> ciphertext_;
    unsigned workers_;
};

}  // namespace ctflabs::crypto
