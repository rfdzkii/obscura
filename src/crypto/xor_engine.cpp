#include "crypto/xor_engine.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <stdexcept>

#include "core/thread_pool.hpp"

namespace ctflabs::crypto {

XorEngine::XorEngine(std::vector<std::uint8_t> ciphertext, unsigned workers)
    : ciphertext_(std::move(ciphertext)), workers_(workers) {}

std::vector<std::uint8_t> XorEngine::read_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Tidak bisa membuka file: " + path);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(file),
                                      std::istreambuf_iterator<char>());
}

std::string XorEngine::decode(const std::vector<std::uint8_t>& data, std::uint8_t key) {
    std::string out;
    out.reserve(data.size());
    for (std::uint8_t b : data) {
        unsigned char c = static_cast<unsigned char>(b ^ key);
        out.push_back(std::isprint(c) ? static_cast<char>(c) : '.');
    }
    return out;
}

std::string XorEngine::to_hex(const std::vector<std::uint8_t>& data, std::size_t max_bytes) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    const std::size_t n = std::min(data.size(), max_bytes);
    out.reserve(n * 3);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back(hex[data[i] >> 4]);
        out.push_back(hex[data[i] & 0x0F]);
        out.push_back(' ');
    }
    if (data.size() > max_bytes) out += "...";
    return out;
}

// Skor sederhana: proporsi karakter printable + bonus untuk spasi dan huruf
// kecil yang umum muncul di bahasa Inggris/Indonesia (heuristik ringan,
// cukup untuk membedakan plaintext asli dari hasil XOR acak).
double XorEngine::score_text(const std::string& s) {
    if (s.empty()) return 0.0;
    static const std::string common = "etaoinshrdluETAOINSHRDLU ";
    double score = 0.0;
    for (unsigned char c : s) {
        if (c == ' ') score += 2.0;
        else if (std::isalpha(c)) score += 1.0;
        else if (std::isprint(c)) score += 0.3;
        else score -= 1.5;  // karakter non-printable = indikasi bukan teks
        if (common.find(static_cast<char>(c)) != std::string::npos) score += 0.5;
    }
    return score / static_cast<double>(s.size());
}

std::vector<XorCandidate> XorEngine::analyze() {
    std::vector<XorCandidate> results(256);

    // 256 key dibagi ke beberapa worker lewat parallel_for. Setiap thread
    // hanya menulis ke indeks results[key] miliknya sendiri -> tidak ada
    // data race walau tanpa mutex, karena tidak ada irisan penulisan.
    core::parallel_for(256, workers_, [&](std::size_t begin, std::size_t end, unsigned) {
        for (std::size_t k = begin; k < end; ++k) {
            const std::uint8_t key = static_cast<std::uint8_t>(k);
            std::string decoded = decode(ciphertext_, key);
            results[k] = XorCandidate{key, score_text(decoded), std::move(decoded),
                                       ""};
        }
    });

    for (auto& r : results) {
        std::vector<std::uint8_t> preview_bytes(ciphertext_.begin(),
                                                  ciphertext_.begin() +
                                                      std::min<std::size_t>(ciphertext_.size(), 32));
        r.hex_preview = to_hex(preview_bytes);
    }

    std::sort(results.begin(), results.end(),
              [](const XorCandidate& a, const XorCandidate& b) { return a.score > b.score; });
    return results;
}

void XorEngine::export_results(const std::string& path,
                                const std::vector<XorCandidate>& candidates,
                                std::size_t top_n) {
    std::ofstream out(path);
    if (!out) throw std::runtime_error("Tidak bisa menulis file: " + path);

    out << "CTF LABS - XORScope Export\n";
    out << "==========================\n\n";
    const std::size_t n = std::min(top_n, candidates.size());
    for (std::size_t i = 0; i < n; ++i) {
        const auto& c = candidates[i];
        char key_hex[8];
        std::snprintf(key_hex, sizeof(key_hex), "0x%02X", c.key);
        out << "#" << (i + 1) << "  key=" << key_hex << "  score=" << c.score << "\n";
        out << "decoded: " << c.decoded << "\n\n";
    }
}

}  // namespace ctflabs::crypto
