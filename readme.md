# CTF LABS

**Toolkit Cryptography & Digital Forensics Multithreaded berbasis C++17**

Toolkit terminal untuk latihan challenge CTF kategori Cryptography dan Digital Forensics, dibangun dengan C++17 modern, multithreading sungguhan (`std::thread`/`std::atomic`/`std::mutex`), dan OpenSSL.

> Alat edukasi. Gunakan hanya pada file challenge lokal atau data yang memang diizinkan untuk dianalisis.

---

## Gambaran Umum

CTF LABS menggabungkan tiga modul independen di balik satu menu terminal interaktif:

| Modul | Kategori | Fungsi |
|---|---|---|
| **XORScope** | Cryptography | Brute force XOR satu byte (semua 256 kandidat key), memberi skor berdasarkan kemiripan teks, export hasil |
| **HashScope** | Cryptography | Menghitung SHA-256 file, mengidentifikasi format hash dari panjangnya, crack hash dengan wordlist |
| **HexRescue** | Digital Forensics | Hex dump file biner, deteksi signature file (magic bytes), mendeteksi header rusak/tidak cocok, memulihkan header pada **salinan** (tidak pernah mengubah file asli), dan membuat forensic report |

Semua pekerjaan berat CPU (pencarian key XOR, hashing wordlist) dibagi ke beberapa thread lewat helper pembagi-rentang yang reusable, bukan dikerjakan satu per satu secara berurutan.

## Fitur

- Menu interaktif dengan UI terminal ber-ANSI color, konsep dark cybersecurity
- **XORScope**: analisis XOR satu byte (key `0x00`–`0xFF`), scoring heuristik teks printable, preview hex + hasil decode, export TXT untuk kandidat terbaik
- **HashScope**: SHA-256 streaming (baca per 64 KB, tidak memuat seluruh file ke memori), identifikasi format hash (MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512 berdasarkan panjang), crack wordlist multithreaded dengan pembatalan yang aman
- **HexRescue**: preview gaya hex editor, database magic bytes (PNG, JPEG, PDF, ZIP, GIF, BMP, ELF, GZIP, RAR, 7Z), deteksi ekstensi tidak cocok dengan isi file, pemulihan header yang hanya menulis ke **file baru**, forensic report dalam TXT
- Flag CLI `--version` dan `--help`
- Core yang reusable dan thread-safe: pembagi rentang `parallel_for`, progress bar berbasis atomic, output konsol yang dikunci mutex

## Screenshot

> _Tambahkan screenshot/GIF terminal di sini setelah diambil di komputer Anda._

```
./docs/screenshot-menu.png
./docs/screenshot-xorscope.png
./docs/screenshot-hashscope.png
./docs/screenshot-hexrescue.png
```

## Arsitektur

```
CTF-LABS/
├── include/
│   ├── core/        # terminal.hpp, progress_bar.hpp, thread_pool.hpp (dipakai ulang semua modul)
│   ├── crypto/       # xor_engine.hpp, hash_engine.hpp
│   └── forensics/    # signature.hpp, scanner.hpp, recovery.hpp
├── src/
│   ├── main.cpp      # menu interaktif, flag CLI
│   ├── core/
│   ├── crypto/
│   └── forensics/
├── tests/
│   └── env_check.cpp # diagnosa environment (C++17, thread, OpenSSL, ANSI/UTF-8)
├── samples/           # data uji lokal
├── reports/           # hasil export/report TXT tersimpan di sini
└── docs/
```

**Model multithreading**: alih-alih thread pool klasik dengan antrian task yang hidup terus, core menyediakan `core::parallel_for(total, workers, fn)` — pembagi rentang sekali pakai. Rentang `[0, total)` dibagi ke beberapa worker sesuai `hardware_concurrency()` (bisa dikonfigurasi), langsung dikerjakan di thread pemanggil kalau pekerjaannya terlalu kecil untuk dibagi, dan menunggu semua thread `join()` sebelum selesai. XORScope (256 key) dan HashScope (baris wordlist) sama-sama memakai primitive ini, bukan masing-masing menulis kode threading sendiri.

**Thread safety**: counter bersama memakai `std::atomic`; apa pun yang butuh akses eksklusif (output konsol, container hasil bersama) memakai `std::mutex` + `std::lock_guard`, jadi tidak ada `lock()`/`unlock()` manual yang berisiko lupa dilepas kalau terjadi exception.

## Requirements

- **OS**: Windows 10/11 (target utama); juga bisa dibuild dan dijalankan di Linux/macOS dengan toolchain yang sama
- **Compiler**: mendukung C++17, disarankan MinGW-w64 (GCC dengan **`Thread model: posix`** — cek dengan `g++ -v`; thread model `win32` tidak mendukung `std::thread`)
- **CMake**: 3.16+
- **Build tool**: Ninja (disarankan) atau Make
- **OpenSSL**: 1.1.1 atau lebih baru (header + library development)

### Setup di Windows (MSYS2)

1. Pasang [MSYS2](https://www.msys2.org/)
2. Buka shell **MSYS2 UCRT64** (bukan MSYS biasa, bukan MINGW32/64)
3. Update paket, lalu pasang toolchain:
   ```bash
   pacman -Syuu
   pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake \
             mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-openssl
   ```
4. Verifikasi thread model:
   ```bash
   g++ -v 2>&1 | grep "Thread model"   # harus mencetak: posix
   ```

## Instruksi Build

```bash
cmake -S . -B build -G Ninja
cmake --build build
```

CMake akan langsung gagal dengan pesan jelas (plus petunjuk install MSYS2) kalau OpenSSL tidak ditemukan. Untuk menunjuk ke instalasi OpenSSL kustom:

```bash
cmake -S . -B build -G Ninja -DOPENSSL_ROOT_DIR=<path-ke-openssl>
```

Opsi build:

| Opsi | Default | Fungsi |
|---|---|---|
| `CTFLABS_BUILD_TESTS` | `ON` | Build executable diagnosa `env_check` |
| `CTFLABS_WARNINGS_AS_ERRORS` | `OFF` | Perlakukan warning compiler sebagai error |
| `CTFLABS_STATIC_RUNTIME` | `OFF` | MinGW: link statis libgcc/libstdc++ |

## Penggunaan

Jalankan dulu pemeriksaan environment (disarankan setelah setup baru):

```bash
./build/env_check
```

Jalankan aplikasi:

```bash
./build/ctf-labs            # menu interaktif
./build/ctf-labs --version
./build/ctf-labs --help
```

Contoh sesi (XORScope):

```
Pilih menu: 1
Path ciphertext file: samples/xor_sample.bin
Menganalisis 41 byte dengan 256 kandidat key...
Selesai dalam 0.0005 detik.

Top 5 kandidat:
  #1 key=0x42  score=1.317
     the flag is CTF{xor_analysis_works_great}
  ...
Simpan hasil ke file (kosongkan untuk skip): reports/xor_result.txt
```

Contoh sesi (HexRescue — memulihkan header yang rusak):

```
Pilih menu: 3
Path file untuk dianalisis: samples/corrupted.png
...
Format      : Tidak dikenali
Header valid: Tidak
Header tidak valid. Coba pulihkan ke salinan? (format/kosongkan): PNG
Salinan hasil pemulihan: samples/corrupted.png.recovered
(File asli tidak diubah.)
```

## Catatan Implementasi Teknis

- **OpenSSL lewat EVP**: hashing memakai `EVP_MD_CTX` (bukan fungsi `SHA256_*` lama yang sudah deprecated/dihapus di build OpenSSL 3.x terbaru), dibungkus `std::unique_ptr` dengan custom deleter (`EVP_MD_CTX_free`) untuk RAII — context tetap dibebaskan walau terjadi exception.
- **Hashing streaming**: `sha256_file()` membaca per-chunk 64 KB, bukan memuat seluruh file ke memori sekaligus.
- **Pembatalan yang aman**: `HashCracker::crack_wordlist` menerima `std::atomic<bool>&` sebagai cancel flag bersama yang diperiksa tiap thread worker, sehingga kalau satu thread menemukan kecocokan, thread lain ikut berhenti tanpa `terminate()` atau thread yang "menggantung".
- **Jaminan file asli tidak pernah berubah**: `forensics::recover_header` membuka file sumber hanya untuk dibaca, memodifikasi byte header di buffer memori saja, lalu menulis hasilnya ke path tujuan yang berbeda.

## Keterbatasan

- Belum diverifikasi build di Windows/MinGW asli (dikembangkan dan diuji di Linux/GCC dengan target toolchain yang sama); verifikasi dengan `env_check` setelah build pertama Anda.
- Progress bar (`core::ProgressBar`) sudah diimplementasikan tapi belum dihubungkan ke output live XORScope/HashScope — saat ini hanya elapsed time yang ditampilkan setelah selesai.
- Belum ada demo mode atau benchmark mode single-thread vs multithread (direncanakan).
- Scoring XOR masih heuristik sederhana berbasis karakter printable/huruf umum; pada ciphertext yang sangat pendek, key yang salah bisa mendapat skor berdekatan dengan key yang benar.
- Deteksi format file terbatas pada signature di `forensics::known_signatures()` (PNG, JPEG, PDF, ZIP, GIF, BMP, ELF, GZIP, RAR, 7Z).
- Identifikasi format hash hanya berdasarkan panjang string (bukan validasi struktur); cracking wordlist saat ini mendukung target SHA-256.

## Lisensi

MIT License — lihat [LICENSE](LICENSE).