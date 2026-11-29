#include "forensics/signature.hpp"

#include <algorithm>

namespace ctflabs::forensics {

const std::vector<FileSignature>& known_signatures() {
    static const std::vector<FileSignature> db = {
        {"PNG",  ".png",  {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}},
        {"JPEG", ".jpg",  {0xFF, 0xD8, 0xFF}},
        {"PDF",  ".pdf",  {0x25, 0x50, 0x44, 0x46, 0x2D}},                 // "%PDF-"
        {"ZIP",  ".zip",  {0x50, 0x4B, 0x03, 0x04}},
        {"GIF",  ".gif",  {0x47, 0x49, 0x46, 0x38}},                       // "GIF8"
        {"BMP",  ".bmp",  {0x42, 0x4D}},
        {"ELF",  ".elf",  {0x7F, 0x45, 0x4C, 0x46}},
        {"GZIP", ".gz",   {0x1F, 0x8B}},
        {"RAR",  ".rar",  {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}},
        {"7Z",   ".7z",   {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}},
    };
    return db;
}

const FileSignature* match_signature(const std::vector<std::uint8_t>& header) {
    for (const auto& sig : known_signatures()) {
        if (header.size() < sig.magic.size()) continue;
        if (std::equal(sig.magic.begin(), sig.magic.end(), header.begin())) return &sig;
    }
    return nullptr;
}

const FileSignature* find_signature(const std::string& format) {
    for (const auto& sig : known_signatures()) {
        if (sig.format == format) return &sig;
    }
    return nullptr;
}

}  // namespace ctflabs::forensics
