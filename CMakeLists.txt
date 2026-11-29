cmake_minimum_required(VERSION 3.16)

project(CTFLabs
    VERSION 0.1.0
    DESCRIPTION "C++17 multithreaded cryptography and digital forensics toolkit for CTF learning"
    LANGUAGES CXX)

# ---------------------------------------------------------------------------
# Standar bahasa: C++17 wajib, tanpa ekstensi compiler (-std=c++17, bukan gnu++17)
# ---------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Default ke Release supaya benchmark nanti jujur (bukan build Debug yang lambat)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# ---------------------------------------------------------------------------
# Opsi build
# ---------------------------------------------------------------------------
option(CTFLABS_BUILD_TESTS        "Build test / environment-check executables" ON)
option(CTFLABS_WARNINGS_AS_ERRORS "Treat compiler warnings as errors"          OFF)
option(CTFLABS_STATIC_RUNTIME     "MinGW: link libgcc/libstdc++ statically"    OFF)

# ---------------------------------------------------------------------------
# Dependency: Threads (std::thread) dan OpenSSL
# ---------------------------------------------------------------------------
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

find_package(OpenSSL 1.1.1 QUIET)
if(NOT OPENSSL_FOUND)
    message(FATAL_ERROR
        "\nOpenSSL (>= 1.1.1) tidak ditemukan.\n"
        "Windows + MSYS2 (UCRT64 shell):\n"
        "    pacman -S mingw-w64-ucrt-x86_64-openssl\n"
        "Lalu jalankan ulang cmake dari shell MSYS2 yang sama.\n"
        "Jika OpenSSL ada di folder lain, tambahkan:\n"
        "    -DOPENSSL_ROOT_DIR=<folder instalasi OpenSSL>\n")
endif()

# ---------------------------------------------------------------------------
# Target INTERFACE berisi opsi compiler bersama (dipakai semua target)
# ---------------------------------------------------------------------------
add_library(ctflabs_options INTERFACE)
target_compile_features(ctflabs_options INTERFACE cxx_std_17)
target_compile_definitions(ctflabs_options INTERFACE CTFLABS_VERSION="${PROJECT_VERSION}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(ctflabs_options INTERFACE -Wall -Wextra -Wpedantic)
    if(CTFLABS_WARNINGS_AS_ERRORS)
        target_compile_options(ctflabs_options INTERFACE -Werror)
    endif()
elseif(MSVC)
    target_compile_options(ctflabs_options INTERFACE /W4 /utf-8)
    if(CTFLABS_WARNINGS_AS_ERRORS)
        target_compile_options(ctflabs_options INTERFACE /WX)
    endif()
endif()

if(MINGW AND CTFLABS_STATIC_RUNTIME)
    target_link_options(ctflabs_options INTERFACE -static-libgcc -static-libstdc++)
endif()

target_link_libraries(ctflabs_options INTERFACE Threads::Threads OpenSSL::Crypto)

# ---------------------------------------------------------------------------
# Aplikasi utama
# ---------------------------------------------------------------------------
add_executable(ctf-labs
    src/main.cpp
    src/core/terminal.cpp
    src/core/progress_bar.cpp
    src/crypto/xor_engine.cpp
    src/crypto/hash_engine.cpp
    src/forensics/signature.cpp
    src/forensics/scanner.cpp
    src/forensics/recovery.cpp
)
target_include_directories(ctf-labs PRIVATE include)
target_link_libraries(ctf-labs PRIVATE ctflabs_options)

# ---------------------------------------------------------------------------
# Test / environment check
# ---------------------------------------------------------------------------
if(CTFLABS_BUILD_TESTS)
    add_executable(env_check tests/env_check.cpp)
    target_include_directories(env_check PRIVATE include)
    target_link_libraries(env_check PRIVATE ctflabs_options)
endif()

# ---------------------------------------------------------------------------
# Ringkasan konfigurasi
# ---------------------------------------------------------------------------
message(STATUS "CTF LABS ${PROJECT_VERSION}")
message(STATUS "  Compiler     : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  Build type   : ${CMAKE_BUILD_TYPE}")
message(STATUS "  OpenSSL      : ${OPENSSL_VERSION} (${OPENSSL_CRYPTO_LIBRARY})")
