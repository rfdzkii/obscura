#include "forensics/recovery.hpp"

#include <algorithm>
#include <fstream>
#include <stdexcept>

#include "forensics/signature.hpp"

namespace ctflabs::forensics {

bool recover_header(const std::string& src_path, const std::string& dst_path,
                     const std::string& format_name) {
    const FileSignature* sig = find_signature(format_name);
    if (!sig) return false;

    // 1) Baca file asli hanya untuk DIBACA (ios::binary, bukan ios::out).
    std::vector<std::uint8_t> data = read_binary_file(src_path);
    if (data.size() < sig->magic.size()) data.resize(sig->magic.size(), 0x00);

    // 2) Timpa byte awal pada BUFFER DI MEMORI, bukan pada file asli.
    std::copy(sig->magic.begin(), sig->magic.end(), data.begin());

    // 3) Tulis hasilnya sebagai file BARU (salinan). src_path tidak disentuh.
    std::ofstream out(dst_path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("Tidak bisa menulis salinan: " + dst_path);
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(out);
}

void write_forensic_report(const std::string& report_path, const ScanResult& result) {
    std::ofstream out(report_path);
    if (!out) throw std::runtime_error("Tidak bisa menulis laporan: " + report_path);

    out << "CTF LABS - Forensic Report\n";
    out << "===========================\n\n";
    out << "File        : " << result.file_path << "\n";
    out << "Ukuran      : " << result.file_size << " byte\n";
    out << "Format      : " << (result.detected_format.empty() ? "Tidak dikenali"
                                                                : result.detected_format)
        << "\n";
    out << "Header valid: " << (result.header_ok ? "Ya" : "Tidak") << "\n";
    out << "Ekstensi cocok dengan isi file: " << (result.extension_matches ? "Ya" : "Tidak")
        << "\n\n";
    out << "Hex Preview:\n" << result.hex_preview;
}

}  // namespace ctflabs::forensics
