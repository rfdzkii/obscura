// CTF LABS - entry point. Menu interaktif untuk 3 modul.
#include <atomic>
#include <chrono>
#include <iostream>
#include <limits>
#include <string>

#include "core/progress_bar.hpp"
#include "core/terminal.hpp"
#include "crypto/hash_engine.hpp"
#include "crypto/xor_engine.hpp"
#include "forensics/recovery.hpp"
#include "forensics/scanner.hpp"

namespace {

using namespace ctflabs;

std::string prompt(const std::string& label) {
    std::cout << term::color::yellow << label << term::color::reset;
    std::string value;
    if (!std::getline(std::cin, value)) {
        // Input habis (EOF/stream error, mis. stdin ditutup atau di-pipe
        // kosong). Tanpa pengecekan ini, loop menu akan berjalan selamanya
        // karena choice tetap string kosong, bukan "0".
        return "__EOF__";
    }
    return value;
}

void pause_for_user() {
    std::cout << term::color::white << "\nTekan ENTER untuk kembali ke menu..." << term::color::reset;
    std::string dummy;
    std::getline(std::cin, dummy);
}

void run_xorscope() {
    term::print_divider();
    std::cout << term::color::cyan << "XORSCOPE - Single-byte XOR Analyzer\n" << term::color::reset;
    const std::string path = prompt("Path ciphertext file: ");

    try {
        auto data = crypto::XorEngine::read_file(path);
        crypto::XorEngine engine(data);

        std::cout << "Menganalisis " << data.size() << " byte dengan 256 kandidat key...\n";
        const auto start = std::chrono::steady_clock::now();
        auto results = engine.analyze();
        const double elapsed =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();

        std::cout << term::color::green << "Selesai dalam " << elapsed << " detik.\n"
                   << term::color::reset;
        std::cout << "\nTop 5 kandidat:\n";
        for (std::size_t i = 0; i < std::min<std::size_t>(5, results.size()); ++i) {
            const auto& r = results[i];
            std::cout << "  #" << (i + 1) << " key=0x" << std::hex << static_cast<int>(r.key)
                       << std::dec << "  score=" << r.score << "\n     " << r.decoded.substr(0, 80)
                       << "\n";
        }

        const std::string export_path = prompt("\nSimpan hasil ke file (kosongkan untuk skip): ");
        if (!export_path.empty()) {
            crypto::XorEngine::export_results(export_path, results);
            std::cout << term::color::green << "Tersimpan di " << export_path << "\n"
                       << term::color::reset;
        }
    } catch (const std::exception& e) {
        std::cout << term::color::red << "Error: " << e.what() << term::color::reset << "\n";
    }
    pause_for_user();
}

void run_hashscope() {
    term::print_divider();
    std::cout << term::color::cyan << "HASHSCOPE - Hash Analysis Lab\n" << term::color::reset;
    std::cout << "[1] Hitung SHA-256 file\n[2] Crack hash dengan wordlist\n";
    const std::string choice = prompt("Pilih: ");

    try {
        if (choice == "1") {
            const std::string path = prompt("Path file: ");
            std::cout << "Menghitung SHA-256...\n";
            std::string hash = crypto::sha256_file(path);
            std::cout << term::color::green << "SHA-256: " << hash << term::color::reset << "\n";
        } else if (choice == "2") {
            const std::string target = prompt("Target hash (hex): ");
            std::cout << "Format terdeteksi: " << crypto::identify_hash_format(target) << "\n";
            const std::string wordlist = prompt("Path wordlist: ");

            crypto::HashCracker cracker;
            std::atomic<bool> cancel{false};
            std::atomic<std::size_t> progress{0};

            std::cout << "Mencoba kandidat dari wordlist (Ctrl+C untuk batalkan)...\n";
            auto result = cracker.crack_wordlist(target, wordlist, cancel, &progress);

            if (result.found) {
                std::cout << term::color::green << "DITEMUKAN: \"" << result.candidate << "\""
                           << term::color::reset << "\n";
            } else {
                std::cout << term::color::red << "Tidak ditemukan di wordlist.\n" << term::color::reset;
            }
            std::cout << "Baris dicoba: " << result.lines_tried << "  Waktu: " << result.elapsed_seconds
                       << "s\n";
        } else {
            std::cout << term::color::red << "Pilihan tidak valid.\n" << term::color::reset;
        }
    } catch (const std::exception& e) {
        std::cout << term::color::red << "Error: " << e.what() << term::color::reset << "\n";
    }
    pause_for_user();
}

void run_hexrescue() {
    term::print_divider();
    std::cout << term::color::cyan << "HEXRESCUE - File Forensics\n" << term::color::reset;
    const std::string path = prompt("Path file untuk dianalisis: ");

    try {
        auto result = forensics::scan_file(path);
        std::cout << "\n" << result.hex_preview << "\n";
        std::cout << "Ukuran file : " << result.file_size << " byte\n";
        std::cout << "Format      : "
                   << (result.detected_format.empty() ? "Tidak dikenali" : result.detected_format)
                   << "\n";
        std::cout << "Header valid: "
                   << (result.header_ok ? term::color::green : term::color::red)
                   << (result.header_ok ? "Ya" : "Tidak") << term::color::reset << "\n";

        const std::string report_path = prompt("\nSimpan forensic report ke (kosongkan untuk skip): ");
        if (!report_path.empty()) {
            forensics::write_forensic_report(report_path, result);
            std::cout << term::color::green << "Laporan tersimpan di " << report_path << "\n"
                       << term::color::reset;
        }

        if (!result.header_ok) {
            const std::string fix = prompt("Header tidak valid. Coba pulihkan ke salinan? (format/kosongkan): ");
            if (!fix.empty()) {
                const std::string dst = path + ".recovered";
                if (forensics::recover_header(path, dst, fix)) {
                    std::cout << term::color::green << "Salinan hasil pemulihan: " << dst << "\n"
                               << term::color::reset << "(File asli tidak diubah.)\n";
                } else {
                    std::cout << term::color::red << "Format \"" << fix << "\" tidak dikenali.\n"
                               << term::color::reset;
                }
            }
        }
    } catch (const std::exception& e) {
        std::cout << term::color::red << "Error: " << e.what() << term::color::reset << "\n";
    }
    pause_for_user();
}

}  // namespace

int main(int argc, char** argv) {
    term::enable_ansi();

    if (argc > 1) {
        const std::string arg = argv[1];
        if (arg == "--version") {
            std::cout << "Obscura v" << CTFLABS_VERSION << "\n";
            return 0;
        }
        if (arg == "--help") {
            std::cout << "Obscura - Cryptography & Forensics Toolkit\n"
                       << "Usage: ctf-labs [--version|--help]\n"
                       << "Jalankan tanpa argumen untuk masuk ke menu interaktif.\n";
            return 0;
        }
    }

    bool running = true;
    while (running) {
        std::cout << "\n";
        term::print_logo();
        term::print_main_menu();
        const std::string choice = prompt("\nPilih menu: ");

        if (choice == "1") run_xorscope();
        else if (choice == "2") run_hashscope();
        else if (choice == "3") run_hexrescue();
        else if (choice == "4") {
            std::cout << "Settings: belum diimplementasikan (Phase 6).\n";
            pause_for_user();
        } else if (choice == "0" || choice == "__EOF__") {
            running = false;
        } else {
            std::cout << term::color::red << "Pilihan tidak dikenal.\n" << term::color::reset;
        }
    }

    std::cout << "Sampai jumpa!\n";
    return 0;
}
