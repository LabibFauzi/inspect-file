//! Pemeriksa arsip: ZIP, JAR, APK, TAR, dan GZIP. Isinya dibaca di memori, tidak ditulis ke disk.

use std::io::{self, BufReader, Read, Seek};

use flate2::read::MultiGzDecoder;
use zip::ZipArchive;

use super::office::read_entry;
use super::{Input, MAX_ENTRY, NO_EVIDENCE, Outcome, embedded};
use crate::detect::{Family, Kind, detect, ext_family, extension};
use crate::report::{Level, Report};
use crate::util::{clean, fmt_date, fmt_size, fmt_unix, latin_or_utf8, thousands, u16le, u32le, utf16le};

/// Banyaknya entri yang isinya ikut diperiksa.
const MAX_ENTRIES: usize = 5000;
/// Total data yang boleh diekstrak dari satu arsip.
const MAX_TOTAL: u64 = 256 * 1024 * 1024;
/// Potongan awal yang cukup untuk mengenali jenis file.
const HEAD: u64 = 64 * 1024;
const PLACE: &str = "di dalam arsip";

/// Catatan selama menelusuri isi arsip apa pun.
#[derive(Default)]
struct Walker {
    lines: Vec<String>,
    count: u64,
    total: u64,
    /// Data yang sudah diekstrak.
    used: u64,
    locked: u64,
    unreadable: u64,
    skipped: u64,
    /// Tanggal tertua dan terbaru: nilai pengurut dan tulisannya.
    dates: Option<[(u64, String); 2]>,
    owners: Vec<String>,
}

impl Walker {
    fn date(&mut self, order: u64, text: String) {
        let [old, new] = self.dates.get_or_insert_with(|| [(order, text.clone()), (order, text.clone())]);
        if order < old.0 {
            *old = (order, text);
        } else if order > new.0 {
            *new = (order, text);
        }
    }

    /// Catat satu entri dan periksa namanya.
    fn list(&mut self, report: &mut Report, name: &str, size: u64, note: &str) {
        self.count += 1;
        self.total = self.total.saturating_add(size);
        if self.lines.len() < 1000 {
            self.lines.push(format!("{} ({}){note}", clean(name, 150), fmt_size(size)));
        }
        let path = name.replace('\\', "/");
        let drive = path.as_bytes().get(1) == Some(&b':');
        if path.starts_with('/') || drive || path.split('/').any(|p| p == "..") {
            report.add(
                Level::Danger,
                "Isi arsip mencoba keluar dari foldernya",
                "Saat diekstrak, file ini bisa menimpa file lain di luar folder tujuan.",
                [name],
            );
        }
        if path.eq_ignore_ascii_case("autorun.inf") {
            report.add(
                Level::Warning,
                "Ada autorun.inf",
                "File ini dulu dipakai untuk menjalankan program otomatis dari CD atau USB.",
                [name],
            );
        }
    }

    /// Baca isi satu entri: potongan awal dulu, sisanya hanya kalau pemeriksanya perlu.
    fn look(&mut self, report: &mut Report, name: &str, size: u64, mut reader: impl Read) {
        if self.used >= MAX_TOTAL || self.count > MAX_ENTRIES as u64 {
            self.skipped += 1;
            crate::detect::check_name(report, name, PLACE);
            return;
        }
        let mut data = Vec::new();
        let mut failed = reader.by_ref().take(HEAD).read_to_end(&mut data).is_err();
        let kind = detect(&data, name);
        let whole = matches!(
            kind.family(),
            Some(Family::Script | Family::Document | Family::Pdf | Family::Shortcut | Family::Web)
        ) || kind == Kind::Svg;
        if whole && !failed && size <= MAX_ENTRY {
            let room = MAX_ENTRY.min(MAX_TOTAL - self.used).saturating_sub(data.len() as u64);
            failed = reader.take(room).read_to_end(&mut data).is_err();
        }
        self.used += data.len() as u64;
        if failed {
            self.unreadable += 1;
        }
        let complete = !failed && data.len() as u64 >= size;
        embedded(report, name, &data, complete, PLACE);
    }

    fn finish(self, report: &mut Report) {
        report.meta("Jumlah isi", format!("{} file", thousands(self.count)));
        report.meta("Ukuran asli", fmt_size(self.total));
        if let Some([old, new]) = &self.dates {
            report.meta("Isi tertua", &old.1);
            report.meta("Isi terbaru", &new.1);
        }
        report.meta("Pemilik isi", self.owners.join(", "));
        if self.locked > 0 {
            report.add(
                Level::Warning,
                "Isi arsip terkunci sandi",
                "Kalau sandinya dikirim di pesan yang sama, waspadalah: cara ini sering dipakai \
                 untuk menghindari pemeriksaan antivirus.",
                [format!("{} dari {} file terkunci", self.locked, self.count)],
            );
            report.limit_main("Isi yang terkunci sandi tidak bisa diperiksa, hanya namanya yang terlihat.");
        }
        if self.unreadable > 0 {
            report.limit_main(format!(
                "{} file di dalam arsip rusak atau memakai pemadatan yang belum didukung.",
                self.unreadable
            ));
        }
        if self.skipped > 0 {
            report.limit(format!(
                "Arsipnya sangat besar, jadi {} file hanya diperiksa namanya.",
                thousands(self.skipped)
            ));
        }
        if report.findings.iter().any(|f| f.title == format!("Ada program ({PLACE})")) {
            report.limit("Tanda tangan digital program di dalam arsip tidak diperiksa.");
        }
        let hidden = self.count - self.lines.len() as u64;
        let mut text = self.lines.join("\n");
        if hidden > 0 {
            text.push_str(&format!("\n… dan {} file lain", thousands(hidden)));
        }
        report.block("Isi arsip", &text, 1010);
    }
}

fn bomb_check(report: &mut Report, packed: u64, original: u64) {
    let ratio = original / packed.max(1);
    let level = if ratio >= 100 && original >= 1 << 30 {
        Level::Danger
    } else if ratio >= 200 && original >= 100 << 20 {
        Level::Warning
    } else {
        return;
    };
    report.add(
        level,
        "Kemungkinan bom ZIP",
        "Arsip kecil ini mengembang menjadi sangat besar dan bisa memenuhi penyimpanan atau \
         membuat komputer macet.",
        [format!("{} menjadi {} ({} kali lipat)", fmt_size(packed), fmt_size(original), thousands(ratio))],
    );
}

pub fn zip(report: &mut Report, input: &Input, kind: Kind) -> Outcome {
    let mut zip = ZipArchive::new(input.open()?).map_err(|e| format!("arsipnya rusak ({e})"))?;
    match kind {
        Kind::Apk => apk(report, &mut zip),
        Kind::Jar => jar(report, &mut zip),
        _ => {}
    }
    if kind == Kind::Zip && extension(input.name) == "jar" {
        jar(report, &mut zip);
    }
    let comment = latin_or_utf8(zip.comment());
    report.meta("Komentar arsip", comment);

    let mut walker = Walker::default();
    for i in 0..zip.len() {
        let Ok(entry) = zip.by_index_data(i) else {
            walker.unreadable += 1;
            continue;
        };
        let name = match entry.name() {
            Ok(n) => n.into_owned(),
            Err(_) => latin_or_utf8(entry.name_raw()),
        };
        let (size, locked, folder, link) =
            (entry.size(), entry.encrypted(), entry.is_dir(), entry.is_symlink());
        if folder {
            continue;
        }
        let lock = if locked { " [terkunci]" } else { "" };
        // Tahun 1980 adalah nilai kosong di ZIP.
        let date = entry.last_modified().filter(|d| d.is_valid() && d.year() > 1980);
        let note = date.map_or(lock.to_string(), |d| {
            let text = fmt_date(
                d.year().into(), d.month().into(), d.day().into(), d.hour().into(), d.minute().into(), "",
            );
            walker.date(u64::from(d.datepart()) << 16 | u64::from(d.timepart()), text.clone());
            format!(" {text}{lock}")
        });
        drop(entry);
        walker.list(report, &name, size, &note);
        if locked {
            walker.locked += 1;
            crate::detect::check_name(report, &name, PLACE);
            if crate::detect::is_runnable_ext(&extension(&name)) {
                report.add(
                    Level::Warning,
                    format!("Ada program ({PLACE})"),
                    "Program atau skrip ini baru berjalan kalau kamu membukanya. Pastikan memang \
                     kamu butuhkan.",
                    [&name],
                );
            }
        } else if !link {
            match zip.by_index(i) {
                Ok(reader) => walker.look(report, &name, size, reader),
                Err(_) => {
                    walker.unreadable += 1;
                    crate::detect::check_name(report, &name, PLACE);
                }
            }
        }
    }
    bomb_check(report, input.size, walker.total);
    walker.finish(report);
    Ok(())
}

fn jar<R: Read + Seek>(report: &mut Report, zip: &mut ZipArchive<R>) {
    let manifest = read_entry(zip, "META-INF/MANIFEST.MF").unwrap_or_default();
    let manifest = String::from_utf8_lossy(&manifest).into_owned();
    let get = |key: &str| {
        manifest
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim().to_string())
    };
    let rows = manifest
        .lines()
        .take(300)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()));
    report.group("Data program Java (MANIFEST.MF)", rows);
    report.meta_opt("Aplikasi pembuat", get("Created-By"));
    report.meta_opt("Produk", get("Implementation-Title"));
    report.meta_opt("Versi", get("Implementation-Version"));
    report.meta_opt("Pembuat", get("Implementation-Vendor"));
    if let Some(main) = get("Main-Class") {
        report.meta("Kelas utama", &main);
        report.add(
            Level::Warning,
            "Program Java yang bisa langsung berjalan",
            "Kalau Java terpasang, klik dua kali akan menjalankannya. Pembuatnya tidak bisa \
             dipastikan.",
            [format!("Kelas utama: {main}")],
        );
    }
    report.limit("Kode Java di dalamnya tidak dibongkar.");
}

pub fn tar(report: &mut Report, reader: impl Read) -> Outcome {
    let mut walker = Walker::default();
    tar_entries(report, &mut walker, reader)?;
    walker.finish(report);
    Ok(())
}

fn tar_entries(report: &mut Report, walker: &mut Walker, mut reader: impl Read) -> Outcome {
    let mut long_name: Option<String> = None;
    loop {
        let mut h = [0u8; 512];
        if reader.read_exact(&mut h).is_err() || h.iter().all(|&b| b == 0) {
            break;
        }
        // Jumlah kendali: semua byte header dijumlah dengan kolomnya sendiri dianggap spasi.
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u64::from(b) })
            .sum();
        if octal(&h[148..156]) != Some(sum) {
            if walker.count == 0 {
                return Err("arsipnya rusak".into());
            }
            report.limit_main("Bagian akhir arsip rusak dan tidak bisa dibaca.");
            break;
        }
        let size = octal(&h[124..136]).unwrap_or(0);
        let padded = size.checked_next_multiple_of(512).ok_or("ukuran entrinya tidak wajar")?;
        let mut body = reader.by_ref().take(padded);
        match h[156] {
            b'L' | b'x' => {
                let mut raw = Vec::new();
                let _ = body.by_ref().take(size.min(1 << 20)).read_to_end(&mut raw);
                let text = latin_or_utf8(&raw);
                long_name = if h[156] == b'L' {
                    Some(text.trim_end_matches('\0').to_string())
                } else {
                    text.lines().find_map(|l| l.split_once(" path=")).map(|(_, v)| v.to_string())
                };
            }
            b'0' | 0 | b'7' => {
                let short = |r: &[u8]| latin_or_utf8(r.split(|&b| b == 0).next().unwrap_or_default());
                let name = long_name.take().unwrap_or_else(|| {
                    let prefix = if &h[257..263] == b"ustar\0" { short(&h[345..500]) } else { String::new() };
                    let name = short(&h[..100]);
                    if prefix.is_empty() { name } else { format!("{prefix}/{name}") }
                });
                if !name.ends_with('/') {
                    let time = octal(&h[136..148]).filter(|&t| t > 0);
                    let text = time.and_then(|t| fmt_unix(i64::try_from(t).ok()?));
                    let note = text.as_ref().map_or(String::new(), |t| format!(" {t}"));
                    if let (Some(time), Some(text)) = (time, text) {
                        walker.date(time, text);
                    }
                    let owner = if &h[257..262] == b"ustar" { short(&h[265..297]) } else { String::new() };
                    if !owner.is_empty() && walker.owners.len() < 10 && !walker.owners.contains(&owner) {
                        walker.owners.push(owner);
                    }
                    walker.list(report, &name, size, &note);
                    walker.look(report, &name, size, body.by_ref().take(size));
                }
            }
            b'g' => {}
            _ => long_name = None,
        }
        // Lewati sisa isi supaya posisi tepat di header berikutnya.
        if io::copy(&mut body, &mut io::sink()).is_err() || body.limit() > 0 {
            report.limit_main("Arsipnya terpotong atau terlalu besar, jadi sebagian isinya tidak diperiksa.");
            break;
        }
    }
    Ok(())
}

/// Angka oktal TAR, atau biner untuk file yang sangat besar.
fn octal(field: &[u8]) -> Option<u64> {
    if field.first()? & 0x80 != 0 {
        let tail = &field[field.len() - 8..];
        return Some(u64::from_be_bytes(tail.try_into().ok()?));
    }
    let text = std::str::from_utf8(field).ok()?.trim_matches(['\0', ' ']);
    if text.is_empty() { Some(0) } else { u64::from_str_radix(text, 8).ok() }
}

pub fn gzip(report: &mut Report, input: &Input) -> Outcome {
    let limit = MAX_TOTAL * 2;
    let mut counter = Counter { inner: MultiGzDecoder::new(input.open()?).take(limit), read: 0 };
    gzip_header(report, input.data);
    let mut head = Vec::new();
    counter
        .by_ref()
        .take(HEAD)
        .read_to_end(&mut head)
        .map_err(|e| format!("arsipnya rusak ({e})"))?;
    if head.get(257..262) == Some(b"ustar") {
        report.kind = "Arsip TAR.GZ".to_string();
        let mut walker = Walker::default();
        tar_entries(report, &mut walker, BufReader::new(io::Cursor::new(head).chain(&mut counter)))?;
        bomb_check(report, input.size, counter.read);
        walker.finish(report);
        return Ok(());
    }
    // Bukan TAR: hanya ada satu file di dalamnya.
    let stem = input.name.rsplit_once('.').map_or(input.name, |(s, _)| s);
    let mut data = head;
    let _ = counter.by_ref().take(MAX_ENTRY - HEAD).read_to_end(&mut data);
    let complete = (data.len() as u64) < MAX_ENTRY;
    embedded(report, stem, &data, complete, PLACE);
    let _ = io::copy(&mut counter, &mut io::sink());
    let more = if counter.read >= limit { "lebih dari " } else { "" };
    report.meta("Ukuran asli", format!("{more}{}", fmt_size(counter.read)));
    bomb_check(report, input.size, counter.read);
    Ok(())
}

/// Nama asli dan waktu yang dicatat di awal berkas GZIP.
fn gzip_header(report: &mut Report, d: &[u8]) {
    let (Some(&flags), Some(time)) = (d.get(3), u32le(d, 4)) else { return };
    if time > 0 {
        report.meta_opt("Dipadatkan pada", fmt_unix(time.into()));
    }
    let mut pos = 10;
    if flags & 4 != 0 {
        pos += 2 + u16le(d, pos).unwrap_or(0) as usize;
    }
    if flags & 8 != 0
        && let Some(rest) = d.get(pos..)
        && let Some(len) = rest.iter().take(1024).position(|&b| b == 0)
    {
        report.meta("Nama asli", latin_or_utf8(&rest[..len]));
    }
}

struct Counter<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for Counter<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------
// Aplikasi Android

/// Izin yang berdampak pada privasi atau uang, dengan arti sehari-harinya.
const PERMISSIONS: [(&str, &str); 20] = [
    ("READ_SMS", "membaca SMS, termasuk kode OTP"),
    ("RECEIVE_SMS", "menerima SMS, termasuk kode OTP"),
    ("SEND_SMS", "mengirim SMS"),
    ("READ_CONTACTS", "membaca kontak"),
    ("READ_CALL_LOG", "membaca riwayat telepon"),
    ("CALL_PHONE", "menelepon"),
    ("CAMERA", "memakai kamera"),
    ("RECORD_AUDIO", "merekam suara"),
    ("ACCESS_FINE_LOCATION", "melihat lokasi tepat"),
    ("ACCESS_BACKGROUND_LOCATION", "melihat lokasi terus-menerus"),
    ("READ_MEDIA_IMAGES", "membaca foto"),
    ("READ_EXTERNAL_STORAGE", "membaca penyimpanan"),
    ("MANAGE_EXTERNAL_STORAGE", "mengelola semua file"),
    ("SYSTEM_ALERT_WINDOW", "tampil di atas aplikasi lain"),
    ("REQUEST_INSTALL_PACKAGES", "memasang aplikasi lain"),
    ("QUERY_ALL_PACKAGES", "melihat semua aplikasi terpasang"),
    ("RECEIVE_BOOT_COMPLETED", "berjalan sejak ponsel menyala"),
    ("GET_ACCOUNTS", "melihat daftar akun"),
    ("PACKAGE_USAGE_STATS", "memantau pemakaian aplikasi"),
    ("INTERNET", "memakai internet"),
];

fn apk<R: Read + Seek>(report: &mut Report, zip: &mut ZipArchive<R>) {
    report.add(
        Level::Warning,
        "Aplikasi Android dari luar toko resmi",
        "File APK memasang aplikasi langsung tanpa pemeriksaan Play Store. Undangan, resi, atau \
         surat tilang tidak pernah berbentuk APK.",
        NO_EVIDENCE,
    );
    let raw = read_entry(zip, "AndroidManifest.xml").unwrap_or_default();
    let Some(elements) = binary_xml(&raw) else {
        report.limit_main("Daftar izin aplikasi tidak bisa dibaca.");
        return;
    };
    let mut permissions: Vec<String> = Vec::new();
    let mut services = Vec::new();
    for (tag, attrs) in &elements {
        let get = |key: &str| attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        match tag.as_str() {
            "manifest" => {
                report.meta_opt("Nama paket", get("package"));
                report.meta_opt("Versi", get("versionName"));
                let rows = attrs.iter().filter(|(_, v)| !v.is_empty()).cloned();
                report.group("Data aplikasi Android", rows);
            }
            "uses-sdk" => report.meta_opt("Android minimal (API)", get("minSdkVersion")),
            "uses-permission" | "uses-permission-sdk-23" => {
                if let Some(name) = get("name") {
                    permissions.push(name.rsplit('.').next().unwrap_or(name).to_string());
                }
            }
            "service" | "receiver" => match get("permission").and_then(|p| p.rsplit('.').next()) {
                Some("BIND_ACCESSIBILITY_SERVICE") => {
                    services.push("mengendalikan dan membaca layar (aksesibilitas)")
                }
                Some("BIND_DEVICE_ADMIN") => services.push("menjadi administrator perangkat"),
                Some("BIND_NOTIFICATION_LISTENER_SERVICE") => {
                    services.push("membaca semua notifikasi")
                }
                _ => {}
            },
            _ => {}
        }
    }
    permissions.sort();
    permissions.dedup();
    let has = |p: &str| permissions.iter().any(|x| x == p);
    let sms = has("READ_SMS") || has("RECEIVE_SMS");
    if sms && has("INTERNET") {
        report.add(
            Level::Danger,
            "Bisa membaca SMS dan mengirimkannya",
            "Gabungan izin ini umum dipakai untuk mencuri kode OTP dan membobol rekening. Hanya \
             wajar untuk aplikasi pesan yang memang kamu kenal.",
            ["Izin SMS bersama izin internet"],
        );
    }
    if !services.is_empty() {
        report.add(
            Level::Warning,
            "Meminta kendali khusus atas ponsel",
            "Kemampuan ini sangat kuat dan sering disalahgunakan.",
            &services,
        );
    }
    let notable: Vec<String> = PERMISSIONS
        .iter()
        .filter(|(p, _)| *p != "INTERNET" && has(p))
        .map(|(p, meaning)| format!("{meaning} ({p})"))
        .collect();
    if !notable.is_empty() {
        report.add(
            Level::Privacy,
            "Meminta izin yang peka",
            "Bandingkan dengan fungsi aplikasinya. Izin yang tidak nyambung patut dicurigai.",
            notable,
        );
    }
    report.block("Semua izin aplikasi", &permissions.join("\n"), 200);
    report.limit("Tanda tangan dan kode aplikasi Android tidak diperiksa.");
}

type Element = (String, Vec<(String, String)>);

/// Urai XML biner Android menjadi daftar tag beserta atributnya.
fn binary_xml(d: &[u8]) -> Option<Vec<Element>> {
    if u16le(d, 0)? != 3 {
        return None;
    }
    let mut strings: Vec<String> = Vec::new();
    let mut resources: Vec<u32> = Vec::new();
    let mut out = Vec::new();
    let mut pos = u16le(d, 2)? as usize;
    while let (Some(kind), Some(size)) = (u16le(d, pos), u32le(d, pos + 4)) {
        if size < 8 {
            break;
        }
        let end = pos.saturating_add(size as usize).min(d.len());
        let chunk = &d[pos..end];
        match kind {
            0x0001 => strings = string_pool(chunk)?,
            0x0180 => resources = chunk[8..].chunks_exact(4).filter_map(|c| u32le(c, 0)).collect(),
            0x0102 => {
                let text = |i: u32| strings.get(i as usize).cloned().unwrap_or_default();
                let tag = text(u32le(chunk, 20)?);
                let first = 16 + u16le(chunk, 24)? as usize;
                let step = (u16le(chunk, 26)? as usize).max(20);
                let count = u16le(chunk, 28)? as usize;
                let mut attrs = Vec::new();
                for i in 0..count {
                    let at = first + i * step;
                    let Some(value) = u32le(chunk, at + 16) else { break };
                    let key = u32le(chunk, at + 4)?;
                    // Pengacak nama sering mengosongkan teksnya, tapi nomornya tetap.
                    let key = match resources.get(key as usize) {
                        Some(0x0101_0003) => "name".into(),
                        Some(0x0101_0006) => "permission".into(),
                        Some(0x0101_020C) => "minSdkVersion".into(),
                        Some(0x0101_021C) => "versionName".into(),
                        _ => text(key),
                    };
                    let value = match chunk.get(at + 15) {
                        Some(3) => text(value),
                        Some(0x10) => value.to_string(),
                        _ => continue,
                    };
                    attrs.push((key, value));
                }
                out.push((tag, attrs));
            }
            _ => {}
        }
        pos = end;
    }
    (!out.is_empty()).then_some(out)
}

fn string_pool(chunk: &[u8]) -> Option<Vec<String>> {
    let count = (u32le(chunk, 8)? as usize).min(chunk.len() / 4);
    let utf8 = u32le(chunk, 16)? & 0x100 != 0;
    let start = u32le(chunk, 20)? as usize;
    let header = u16le(chunk, 2)? as usize;
    let read = |i: usize| -> Option<String> {
        let mut at = start.checked_add(u32le(chunk, header + i * 4)? as usize)?;
        if utf8 {
            // Dua panjang: dalam huruf lalu dalam byte, masing-masing satu atau dua byte.
            at += if chunk.get(at)? & 0x80 != 0 { 2 } else { 1 };
            let b = *chunk.get(at)? as usize;
            let (len, skip) =
                if b & 0x80 != 0 { ((b & 0x7F) << 8 | *chunk.get(at + 1)? as usize, 2) } else { (b, 1) };
            Some(String::from_utf8_lossy(chunk.get(at + skip..at + skip + len)?).into_owned())
        } else {
            let n = u16le(chunk, at)? as usize;
            let (len, skip) = if n & 0x8000 != 0 {
                ((n & 0x7FFF) << 16 | u16le(chunk, at + 2)? as usize, 4)
            } else {
                (n, 2)
            };
            Some(utf16le(chunk.get(at + skip..(at + skip).checked_add(len * 2)?)?))
        }
    };
    Some((0..count).map(|i| read(i).unwrap_or_default()).collect())
}

/// Dipakai pemeriksa lain untuk menilai apakah sebuah nama menunjuk arsip.
pub(crate) fn is_archive_name(name: &str) -> bool {
    matches!(ext_family(&extension(name)), Some(Family::Zip | Family::Archive))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_file(name: &str, body: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut out = h.to_vec();
        out.extend(body);
        out.resize(out.len().next_multiple_of(512), 0);
        out
    }

    #[test]
    fn tar_contents_are_inspected() {
        let data = [
            tar_file("catatan.txt", b"halo"),
            tar_file("foto.jpg.vbs", b"MsgBox 1"),
            tar_file("../../keluar.txt", b"x"),
            vec![0; 1024],
        ]
        .concat();
        let mut r = Report::new("x", 1);
        tar(&mut r, data.as_slice()).unwrap();
        assert!(r.meta.contains(&("Jumlah isi".into(), "3 file".into())));
        let titles: Vec<_> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("menyamar")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("keluar dari foldernya")));
        assert!(tar(&mut r, [7u8; 512].as_slice()).is_err());
    }

    #[test]
    fn bombs() {
        let level = |packed, original| {
            let mut r = Report::new("x", 1);
            bomb_check(&mut r, packed, original);
            r.findings.first().map(|f| f.level)
        };
        assert_eq!(level(1 << 20, 10 << 30), Some(Level::Danger));
        assert_eq!(level(500 << 10, 200 << 20), Some(Level::Warning));
        assert_eq!(level(100 << 20, 1 << 30), None);
        assert_eq!(level(0, 0), None);
    }

    #[test]
    fn damaged_android_manifest() {
        for len in 0..64 {
            let mut d = vec![1u8; len];
            if len > 4 {
                d[..4].copy_from_slice(&[3, 0, 8, 0]);
            }
            binary_xml(&d);
        }
    }
}
