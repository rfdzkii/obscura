#include "core/terminal.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#endif

namespace ctflabs::term {

bool enable_ansi() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (handle == INVALID_HANDLE_VALUE) return false;
    DWORD mode = 0;
    if (!GetConsoleMode(handle, &mode)) return false;
    return SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
#else
    return true;
#endif
}

void safe_print(const std::string& text) {
    std::lock_guard<std::mutex> lock(cout_mutex());
    std::cout << text;
}

std::string box_line(const std::string& content, int width) {
    // Panjang visual (bukan byte UTF-8) hanya dihitung kasar untuk garis box.
    int pad = width - static_cast<int>(content.size());
    if (pad < 0) pad = 0;
    return "║ " + content + std::string(static_cast<std::size_t>(pad), ' ') + " ║\n";
}

void print_logo() {
    std::cout << color::cyan
               << "╔════════════════════════════════════════════════╗\n"
               << color::white << box_line("")
               << box_line("   C T F   L A B S", 44)
               << box_line("CRYPTOGRAPHY & FORENSICS TOOLKIT", 44)
               << box_line("")
               << color::cyan
               << "╚═══════════════════════════════════════════════╝"
               << color::reset << "\n";
}

void print_main_menu() {
    std::cout << color::cyan << "+--------------------------------------------+\n"
               << color::white
               << "| [1] XORScope   - XOR Analyzer               |\n"
               << "| [2] HashScope  - Hash Analysis Lab           |\n"
               << "| [3] HexRescue  - File Forensics              |\n"
               << "| [4] Settings                                 |\n"
               << "| [0] Exit                                     |\n"
               << color::cyan << "+--------------------------------------------+\n"
               << color::reset;
}

void print_divider() {
    std::cout << color::cyan << std::string(48, '-') << color::reset << "\n";
}

}  // namespace ctflabs::term
