// core/terminal.hpp - ANSI colors, banner, menu, thread-safe console output.
#pragma once

#include <iostream>
#include <mutex>
#include <string>

namespace ctflabs::term {

namespace color {
constexpr const char* reset  = "\x1b[0m";
constexpr const char* cyan   = "\x1b[36m";
constexpr const char* green  = "\x1b[32m";
constexpr const char* red    = "\x1b[31m";
constexpr const char* yellow = "\x1b[33m";
constexpr const char* white  = "\x1b[97m";
constexpr const char* bold   = "\x1b[1m";
}  // namespace color

// Mengaktifkan ANSI escape codes + UTF-8 di Windows (no-op di Linux/macOS).
bool enable_ansi();

// Semua output ke stdout lewat sini supaya thread tidak saling menimpa baris.
void safe_print(const std::string& text);

inline std::mutex& cout_mutex() {
    static std::mutex m;
    return m;
}

void print_logo();
void print_main_menu();
void print_divider();
std::string box_line(const std::string& content, int width = 46);

}  // namespace ctflabs::term
