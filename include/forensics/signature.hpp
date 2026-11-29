// forensics/signature.hpp - database magic bytes untuk deteksi format file.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ctflabs::forensics {

struct FileSignature {
    std::string format;              // nama format, mis. "PNG"
    std::string extension;           // ekstensi umum, mis. ".png"
    std::vector<std::uint8_t> magic; // byte-byte yang wajib ada di awal file
};

// Daftar signature yang didukung: PNG, JPEG, PDF, ZIP, GIF, BMP, ELF, dll.
const std::vector<FileSignature>& known_signatures();

// Mencari signature paling cocok dengan header file (nullptr jika tidak ada).
const FileSignature* match_signature(const std::vector<std::uint8_t>& header);

// Mengambil signature berdasarkan nama format (untuk proses recovery).
const FileSignature* find_signature(const std::string& format);

}  // namespace ctflabs::forensics
