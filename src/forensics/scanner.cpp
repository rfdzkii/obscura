#include "forensics/scanner.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <stdexcept>

#include "forensics/signature.hpp"

namespace ctflabs::forensics {

std::vector<std::uint8_t> read_binary_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Tidak bisa membuka file: " + path);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(file),
                                      std::istreambuf_iterator<char>());
}

std::string hex_dump(const std::vector<std::uint8_t>& data, std::size_t max_bytes) {
    std::ostringstream out;
    const std::size_t n = std::min(data.size(), max_bytes);
    char line[128];

    for (std::size_t offset = 0; offset < n; offset += 16) {
        std::size_t row_end = std::min(offset + 16, n);
        std::string hex_part, ascii_part;
        for (std::size_t i = offset; i < row_end; ++i) {
            char buf[4];
            std::snprintf(buf, sizeof(buf), "%02X ", data[i]);
            hex_part += buf;
            unsigned char c = data[i];
            ascii_part.push_back(std::isprint(c) ? static_cast<char>(c) : '.');
        }
        hex_part.resize(16 * 3, ' ');  // ratakan kolom walau baris terakhir pendek
        std::snprintf(line, sizeof(line), "%08zx  %s |%s|\n", offset, hex_part.c_str(),
                      ascii_part.c_str());
        out << line;
    }
    if (data.size() > max_bytes) out << "... (" << (data.size() - max_bytes) << " byte lagi)\n";
    return out.str();
}

namespace {
std::string extension_of(const std::string& path) {
    auto pos = path.find_last_of('.');
    if (pos == std::string::npos) return "";
    std::string ext = path.substr(pos);
    std::transform(ext.begin(), ext.end(), ext.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext;
}
}  // namespace

ScanResult scan_file(const std::string& path) {
    ScanResult result;
    result.file_path = path;

    std::vector<std::uint8_t> data = read_binary_file(path);
    result.file_size = data.size();
    result.hex_preview = hex_dump(data, 256);

    const FileSignature* sig = match_signature(data);
    if (sig) {
        result.detected_format = sig->format;
        result.expected_extension = sig->extension;
        result.header_ok = true;
    } else {
        result.header_ok = false;
    }

    const std::string actual_ext = extension_of(path);
    result.extension_matches = sig && (actual_ext == sig->extension);

    return result;
}

}  // namespace ctflabs::forensics
