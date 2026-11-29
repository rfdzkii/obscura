// forensics/scanner.hpp - baca file biner, hex preview, deteksi format/kerusakan.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ctflabs::forensics {

struct ScanResult {
    std::string file_path;
    std::size_t file_size = 0;
    std::string detected_format;   // "" jika tidak dikenali
    std::string expected_extension;
    bool extension_matches = false; // apakah ekstensi file cocok dengan isi
    bool header_ok = false;         // header sesuai signature yang diharapkan
    std::string hex_preview;
};

// Hex dump gaya hex editor: offset | hex bytes | representasi ASCII.
std::string hex_dump(const std::vector<std::uint8_t>& data, std::size_t max_bytes = 256);

std::vector<std::uint8_t> read_binary_file(const std::string& path);

// Membaca file, mendeteksi format dari magic bytes, dan membandingkan
// dengan ekstensi file untuk menduga header rusak / di-rename.
ScanResult scan_file(const std::string& path);

}  // namespace ctflabs::forensics
