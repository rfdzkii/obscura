// forensics/recovery.hpp - perbaikan header dilakukan HANYA pada salinan file.
#pragma once

#include <string>

#include "forensics/scanner.hpp"

namespace ctflabs::forensics {

// Membuat salinan `src_path` di `dst_path`, lalu menimpa byte-byte awalnya
// dengan magic bytes format yang benar. File asli (src_path) tidak pernah
// dibuka dalam mode tulis.
bool recover_header(const std::string& src_path, const std::string& dst_path,
                     const std::string& format_name);

void write_forensic_report(const std::string& report_path, const ScanResult& result);

}  // namespace ctflabs::forensics
