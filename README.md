# inspect-file

Aplikasi desktop ringan untuk melihat isi, metadata, dan potensi bahaya sebuah file **sebelum** dibuka. Dibuat dengan Rust.

> **Status:** versi awal (0.1.0) sudah bisa dipakai di Windows. Lihat [Status pengerjaan](#status-pengerjaan).

## Masalah yang diselesaikan

Orang sering menerima file dari chat, email, atau internet tanpa tahu apa isinya. Untuk mengeceknya, biasanya perlu beberapa alat teknis yang hasilnya sulit dibaca. inspect-file menjawab tiga pertanyaan di satu layar:

1. Ini sebenarnya file apa?
2. Apakah ada tanda bahaya?
3. Informasi apa saja yang tersimpan di dalamnya?

## Cara pakai

1. Seret file ke jendela aplikasi, atau klik **Pilih file**.
2. Baca kesimpulannya di bagian atas, lalu **Asal-usul**: siapa pembuatnya, kapan, di mana, dan dengan apa.
3. Klik **Lihat: Isi arsip**, **Lihat: Pratinjau isi**, dan sejenisnya untuk membuka isi filenya di panel samping. Jendelanya melebar dua kali lipat, lalu kembali seperti semula saat panelnya ditutup.
4. Gulir ke bawah untuk melihat semua informasi yang tersimpan, lalu salin laporannya kalau perlu.

Ukuran tulisan bisa diubah dengan `Ctrl` `+` dan `Ctrl` `-`.

Untuk memeriksa pintasan (`.lnk`), seret filenya. Jendela pilih file Windows selalu membuka tujuan pintasan, bukan pintasannya.

Versi terminal:

```text
inspect-file-cli faktur.pdf.exe
```

Contoh hasil (dipersingkat):

```text
KEMUNGKINAN BERBAHAYA
Jangan dibuka, kecuali kamu benar-benar tahu asal dan fungsinya.

File    : faktur.pdf.exe
Jenis   : Program Windows
Ukuran  : 1,2 MB

== Asal-usul ==
Pembuat       : Tidak tercatat di dalam file
Waktu dibuat  : 1 Mei 2024, 10.20
Lokasi dibuat : Tidak tercatat di dalam file
Dibuat dengan : Tidak tercatat di dalam file

== Temuan ==
[Bahaya]  Nama file menyamar sebagai PDF
[Waspada] Program tanpa tanda tangan digital
```

Kode keluar `inspect-file-cli` bisa dipakai di skrip:

| Kode | Arti |
|---|---|
| 0 | Tidak ada tanda bahaya |
| 1 | Perlu waspada, atau isinya belum bisa dipastikan |
| 2 | Kemungkinan berbahaya |
| 3 | Ada file yang gagal dibaca |

## Membangun dari kode sumber

Perlu [Rust](https://rustup.rs) 1.95 atau lebih baru.

```text
cargo build --release
```

Hasilnya `target/release/inspect-file.exe` (desktop) dan `target/release/inspect-file-cli.exe` (terminal). Untuk versi terminal saja, yang kompilasinya jauh lebih cepat:

```text
cargo build --release --no-default-features
```

Menjalankan pengujian:

```text
cargo test --no-default-features
```

Kode sumber dan pengujiannya memuat potongan pola yang dipakai file jahat, karena itulah yang dicari. Antivirus kadang salah menandainya.

## Prinsip

- **File tidak pernah dijalankan.** Aplikasi hanya membaca byte-nya.
- **Semua diproses di komputer sendiri.** File tidak diunggah ke mana pun.
- **Jujur soal batasan.** Bagian yang tidak bisa diperiksa selalu ditulis di laporan.
- **Bahasa sederhana.** Setiap temuan menjelaskan artinya dan menampilkan buktinya.

## Tingkat temuan

| Tingkat | Arti | Contoh |
|---|---|---|
| Bahaya | Pola yang umum dipakai file jahat | Skrip yang mengunduh lalu menjalankan program |
| Waspada | Bisa wajar, tapi perlu dipastikan | Dokumen Office berisi makro |
| Privasi | Tidak merusak, tapi membocorkan data | Lokasi GPS di foto |
| Info | Keterangan biasa | File diunduh dari internet |

Kesimpulan akhir ditentukan oleh Bahaya dan Waspada. Temuan Privasi tidak membuat file dianggap berbahaya. Kalau tidak ada keduanya tetapi isi utamanya memang tidak terbaca (misalnya arsip 7z atau dokumen bersandi), kesimpulannya **Isinya belum bisa dipastikan**, bukan "tidak ada tanda bahaya".

## Yang diperiksa

### Semua file

- Nama, folder, ukuran, atribut, dan SHA-256
- Waktu dibuat, diubah, dan terakhir dibuka menurut Windows
- Akun pemilik, disk tempatnya disimpan, dan data tersembunyi yang menempel (NTFS)
- Jenis asli berdasarkan isi, lalu dibandingkan dengan ekstensinya
- Nama jebakan: ekstensi ganda, karakter tersembunyi, atau teks yang dibalik
- Asal unduhan, kalau Windows mencatatnya

### Per jenis file

| Jenis | Metadata | Tanda bahaya |
|---|---|---|
| Program (EXE, DLL, MSI, ELF, Mach-O) | Pembuat, versi, arsitektur, waktu dan sertifikat tanda tangan, folder tempat dikompilasi | Tanpa tanda tangan, isi dipadatkan, kemampuan menyusup ke program lain |
| Skrip (PowerShell, Batch, VBS, JS, HTA, Python, shell, PHP) | Jumlah baris dan kata, pengodean, pratinjau isi | Mengunduh dan menjalankan, kode disamarkan, mematikan antivirus |
| Office (DOCX, XLSX, PPTX, OpenDocument, RTF, dan format lama) | Penulis, penyunting terakhir, perusahaan, tanggal, riwayat revisi, folder asal, isian khusus | Makro, templat dari internet, objek tertanam |
| PDF | Penulis, tanggal, aplikasi pembuat, ukuran halaman, huruf, semua isian Info dan XMP | JavaScript, aksi otomatis, lampiran |
| Gambar | Kamera, setelan, tanggal, pembuat, GPS, semua isian EXIF, IPTC, dan XMP | Data tambahan di akhir file, skrip di dalam SVG |
| Audio dan video | Judul, artis, durasi, perangkat, waktu perekaman, lokasi, semua isian tag | Jenis file tidak sesuai nama |
| Arsip (ZIP, JAR, APK, TAR, GZIP) | Daftar isi dengan tanggalnya, ukuran asli, izin aplikasi Android | Program tersembunyi, bom ZIP, isi terkunci sandi |
| Pintasan (LNK, URL) | Tujuan dan argumennya, nama komputer pembuat | Menjalankan perintah tersembunyi |
| Halaman web dan email (HTML, EML, MSG) | Pengirim, semua kepala email, keterangan halaman, tautan, lampiran | Formulir sandi, file yang disisipkan di halaman |
| Format lain | Info dasar dan alamat internet di dalamnya | Hanya pemeriksaan umum |

## Asal-usul file

Tidak semua file menyimpan pembuat, waktu, atau lokasinya. Yang tidak ada ditulis **Tidak tercatat di dalam file**, bukan ditebak.

- **Waktu dibuat** diambil dari isi file. Waktu "Dibuat di folder ini" dari Windows berubah saat file disalin atau diunduh, jadi ditampilkan terpisah.
- **Lokasi dibuat** berisi titik GPS, nama tempat, atau folder di komputer pembuatnya, tergantung yang tercatat. WhatsApp dan media sosial biasanya sudah menghapus GPS dari foto.
- Semua keterangan ini bisa diubah siapa saja, jadi bukan bukti. Pengecualiannya waktu dari tanda tangan digital yang sah.
- Tautan peta hanya membuka Google Maps, dan mengirim titiknya, kalau kamu mengekliknya.

## Batasan

- Hasil "tidak ada tanda bahaya" **bukan jaminan aman**. Teknik baru atau penyamaran yang rapi bisa lolos.
- File yang sah bisa ikut ditandai, misalnya skrip admin atau program buatan sendiri.
- Isi arsip bersandi tidak bisa diperiksa. RAR, 7z, dan citra disk (ISO) baru dikenali jenisnya.
- Arsip di dalam arsip, kode Java/Android, dan langkah penginstal MSI tidak dibongkar.
- Untuk file di atas 128 MB, hanya bagian awalnya yang diperiksa rinci. SHA-256 tetap dari seluruh file.
- Tanda tangan digital hanya diperiksa di Windows. Pencabutan sertifikat tidak dicek, karena itu perlu internet.
- Metadata video FLV dan MPEG belum dibaca.
- Catatan pabrik kamera (MakerNote) hanya disebut ukurannya, karena susunannya berbeda di tiap merek.
- Aplikasi ini melengkapi antivirus, bukan menggantikannya.

## Rancangan teknis

```text
File → Pengenal jenis → Pemeriksa sesuai jenis → Laporan → Tampilan / terminal
```

| Bagian | Tugas |
|---|---|
| `src/report.rs` | Bentuk laporan, tingkat temuan, dan kesimpulan |
| `src/detect.rs` | Mengenali jenis file dan nama jebakan |
| `src/analyze/` | Satu pemeriksa untuk tiap kelompok file |
| `src/analyze/system.rs` | Catatan Windows: waktu, pemilik, disk, asal unduhan |
| `src/analyze/xmp.rs` | Keterangan XMP dan IPTC, dipakai beberapa pemeriksa |
| `src/util.rs` | Pembacaan aman, pembersih teks, dan format angka |
| `src/main.rs` | Tampilan desktop |
| `src/bin/inspect-file-cli.rs` | Versi terminal |
| `tests/periksa.rs` | Uji menyeluruh dengan file di disk |

Pustaka utama:

| Pustaka | Kegunaan |
|---|---|
| `eframe` | Tampilan desktop |
| `rfd` | Jendela pilih file |
| `goblin` | Membaca program |
| `zip`, `flate2`, `cfb` | Membaca arsip dan dokumen Office |
| `kamadak-exif`, `imagesize` | Metadata gambar |
| `lofty` | Metadata audio |
| `sha2` | Sidik jari file |
| `memchr` | Pencarian pola yang cepat |
| `windows-sys` | Tanda tangan digital, pemilik file, disk, dan zona waktu |

File yang diperiksa harus dianggap tidak tepercaya. Karena itu:

- Ukuran data yang dibaca dan diekstrak dibatasi.
- Pemeriksaan berjalan di latar belakang supaya tampilan tidak macet.
- Kegagalan satu pemeriksa tidak boleh menutup aplikasi.
- Teks dari file dibersihkan sebelum ditampilkan.

## Status pengerjaan

- [x] Kode bentuk laporan dan kesimpulan
- [x] Kode pengenal jenis file dan nama jebakan
- [x] Menyiapkan pustaka Rust dan kompilasi pertama
- [x] Pemeriksa skrip dan program
- [x] Pemeriksa Office, PDF, dan arsip
- [x] Pemeriksa gambar, audio, dan video
- [x] Pemeriksa pintasan, halaman web, dan email
- [x] Tampilan seret-dan-lihat
- [x] Pengujian dengan berbagai jenis file
- [x] Build `.exe` yang ringan
- [x] Asal-usul file dan semua metadata mentah

## Ide lanjutan

- Tombol untuk mencari SHA-256 di VirusTotal. Hanya sidik jarinya yang dikirim, bukan filenya.
- Menu klik kanan "Periksa file" di Windows Explorer
- Membuat salinan file tanpa metadata pribadi
- Mendeteksi teks yang masih terbaca di balik kotak hitam PDF
- Membaca isi RAR dan 7z
