//! Mengatur jalannya pemeriksaan: baca file, kenali jenis, lalu panggil pemeriksanya.

mod archive;
mod email;
mod image;
mod media;
mod office;
mod pdf;
mod program;
mod script;
mod shortcut;
#[cfg(windows)]
mod signature;
mod system;
mod web;
mod xmp;

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::detect::{self, Kind, Lang};
use crate::report::{Level, Report};
use crate::util::{decode_text, fmt_size, thousands, urls_in_bytes, urls_in_text};

/// Banyaknya data yang dimuat ke memori. Sidik jari tetap dihitung dari seluruh file.
const MAX_DATA: u64 = 128 * 1024 * 1024;
/// Batas teks yang dicocokkan dengan pola.
const MAX_TEXT: usize = 8 * 1024 * 1024;
/// Banyaknya data yang boleh diekstrak dari satu entri arsip atau dokumen.
pub(crate) const MAX_ENTRY: u64 = 32 * 1024 * 1024;

pub(crate) const NO_EVIDENCE: [&str; 0] = [];

/// Hasil pemeriksa. `Err` berisi alasan kenapa isinya tidak bisa dibaca.
pub(crate) type Outcome = Result<(), String>;

/// File utama yang sedang diperiksa.
pub(crate) struct Input<'a> {
    pub path: &'a Path,
    pub name: &'a str,
    /// Isi file, paling banyak [`MAX_DATA`].
    pub data: &'a [u8],
    pub size: u64,
}

impl Input<'_> {
    /// Buka ulang filenya untuk pemeriksa yang perlu melompat-lompat.
    pub fn open(&self) -> Result<BufReader<File>, String> {
        File::open(self.path).map(BufReader::new).map_err(|e| e.to_string())
    }
}

/// Periksa satu file. Aman dipanggil dari utas mana pun; butuh waktu untuk file besar.
///
/// Pesan galatnya sudah berupa kalimat yang bisa langsung ditampilkan.
pub fn inspect(path: &Path) -> Result<Report, String> {
    inspect_in_thread(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => "file tidak ditemukan".to_string(),
        io::ErrorKind::PermissionDenied => "kamu tidak punya izin membacanya".to_string(),
        // 32: file dikunci program lain. 225: dibaca pun ditolak oleh antivirus.
        _ if cfg!(windows) && e.raw_os_error() == Some(32) => {
            "sedang dipakai program lain".to_string()
        }
        _ if cfg!(windows) && e.raw_os_error() == Some(225) => {
            "antivirus memblokir file ini karena dianggap berbahaya".to_string()
        }
        _ => e.to_string(),
    })
}

fn inspect_in_thread(path: &Path) -> io::Result<Report> {
    let path = std::path::absolute(path)?;
    // Beberapa pustaka memanggil dirinya berulang, jadi tumpukannya dilebihkan.
    std::thread::Builder::new()
        .name("pemeriksa".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || inspect_here(&path))?
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("pemeriksaan berhenti mendadak")))
}

fn inspect_here(path: &Path) -> io::Result<Report> {
    let info = std::fs::metadata(path)?;
    if info.is_dir() {
        return Err(io::Error::other("ini folder, bukan file"));
    }
    if !info.is_file() {
        return Err(io::Error::other("ini bukan file biasa"));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let (data, size, hash) = load(path)?;
    let kind = detect::detect(&data, &name);

    let mut report = Report::new(&name, size);
    report.kind = kind.label();
    system::describe(&mut report, path, &info, &hash);
    if size > data.len() as u64 {
        report.limit(format!("Hanya {} pertama yang diperiksa rinci.", fmt_size(MAX_DATA)));
    }
    detect::check_name(&mut report, &name, "");
    detect::check_mismatch(&mut report, &name, kind, "");

    let input = Input { path, name: &name, data: &data, size };
    guarded(&mut report, |r| run(r, &input, kind));
    report.sort();
    Ok(report)
}

/// Jalankan satu pemeriksa. Kegagalannya dicatat, tidak menutup aplikasi.
fn guarded(report: &mut Report, check: impl FnOnce(&mut Report) -> Outcome) {
    match catch_unwind(AssertUnwindSafe(|| check(report))) {
        Ok(Ok(())) => {}
        Ok(Err(reason)) => {
            report.limit_main(format!("Isi file tidak bisa dibaca sepenuhnya: {reason}"));
        }
        Err(_) => {
            report.limit_main("Pemeriksaan isi berhenti karena susunan file ini tidak wajar.");
        }
    }
}

fn run(report: &mut Report, input: &Input, kind: Kind) -> Outcome {
    match kind {
        Kind::Empty => {
            report.add(Level::Info, "File ini kosong", "Tidak ada isi sama sekali.", NO_EVIDENCE);
            Ok(())
        }
        Kind::Pe => program::pe(report, input),
        Kind::Elf => program::elf(report, input.data),
        Kind::MachO => program::macho(report, input.data),
        Kind::Msi => {
            program::msi_signature(report, input);
            office::ole(report, input.open()?, kind)
        }
        Kind::Script(lang) => {
            let text = text_of(report, input.data)?;
            text_info(report, input.data, &text);
            script::analyze(report, &text, lang);
            Ok(())
        }
        Kind::Ooxml | Kind::Odf => office::zipped(report, input.open()?, kind, ""),
        Kind::Ole => office::ole(report, input.open()?, kind),
        Kind::Rtf => {
            office::rtf(report, input.data);
            Ok(())
        }
        Kind::Msg => email::msg(report, input.open()?),
        Kind::Eml => {
            email::eml(report, input.data);
            Ok(())
        }
        Kind::Pdf => {
            pdf::analyze(report, input.data, "");
            Ok(())
        }
        Kind::Image(format) => {
            image::analyze(report, input, format);
            Ok(())
        }
        Kind::Svg => {
            let text = text_of(report, input.data)?;
            image::svg_info(report, &text);
            image::svg(report, &text, "");
            Ok(())
        }
        Kind::Audio(_) => media::audio(report, input),
        Kind::Mp4 => media::mp4(report, input),
        Kind::Mkv => media::mkv(report, input.data),
        Kind::Video(format) => media::other_video(report, input, format),
        Kind::Zip | Kind::Jar | Kind::Apk => archive::zip(report, input, kind),
        Kind::Tar => archive::tar(report, input.open()?),
        Kind::Gzip => archive::gzip(report, input),
        Kind::Packed(format) => {
            report.limit_main(format!("{format} baru dikenali jenisnya. Isinya tidak dibuka."));
            Ok(())
        }
        Kind::Lnk => shortcut::lnk(report, input.data, ""),
        Kind::UrlFile => {
            let text = text_of(report, input.data)?;
            shortcut::url_file(report, &text, "");
            Ok(())
        }
        Kind::Html => {
            let text = text_of(report, input.data)?;
            report.meta_opt("Judul halaman", crate::util::tag_text(&text, "title"));
            web::html_info(report, &text);
            web::html(report, &text, "");
            report.block("Pratinjau isi", &text, 200);
            Ok(())
        }
        Kind::Other(_) | Kind::Text | Kind::Unknown => {
            general(report, input.data, kind);
            Ok(())
        }
    }
}

fn text_of(report: &mut Report, data: &[u8]) -> Result<String, String> {
    if data.len() > MAX_TEXT {
        report.limit(format!("Hanya {} pertama dari teksnya yang diperiksa.", fmt_size(MAX_TEXT as u64)));
    }
    decode_text(&data[..data.len().min(MAX_TEXT)]).ok_or_else(|| "bukan teks yang dikenali".into())
}

/// Pemeriksaan umum untuk format tanpa pemeriksa khusus.
fn general(report: &mut Report, data: &[u8], kind: Kind) {
    let text = decode_text(&data[..data.len().min(MAX_TEXT)]);
    let urls = match &text {
        Some(t) => urls_in_text(t, 30),
        None => urls_in_bytes(data, 30),
    };
    if !urls.is_empty() {
        report.add(
            Level::Info,
            "Berisi alamat internet",
            "Alamat yang ditemukan di dalam file.",
            &urls,
        );
    }
    match text {
        Some(t) => {
            text_info(report, data, &t);
            report.block("Pratinjau isi", &t, 200);
            if kind != Kind::Text {
                report.limit("Jenis ini hanya diperiksa secara umum.");
            }
        }
        None => {
            // Berkas Photoshop, Illustrator, dan lainnya menyimpan XMP dalam bentuk teks.
            xmp::describe(report, data);
            report.limit_main("Jenis ini hanya diperiksa secara umum. Isinya tidak diurai.");
        }
    }
}

/// Catat folder di komputer pembuatnya, yang kadang ikut tersimpan beserta nama penggunanya.
pub(crate) fn origin_folder(report: &mut Report, path: &str) {
    let folder = match path.rfind(['\\', '/']) {
        Some(p) if p > 0 => &path[..p],
        _ => return,
    };
    report.meta_new("Folder asal", Some(folder));
    let lower = folder.to_lowercase();
    if ["\\users\\", "/users/", "/home/", "\\documents and settings\\"].iter().any(|p| lower.contains(p)) {
        report.add(
            Level::Privacy,
            "Menyimpan folder di komputer pembuatnya",
            "Nama foldernya sering memuat nama pengguna komputer itu.",
            [folder],
        );
    }
}

/// Keterangan yang bisa dihitung dari teks apa pun.
fn text_info(report: &mut Report, data: &[u8], text: &str) {
    report.meta("Jumlah baris", thousands(text.lines().count() as u64));
    report.meta("Jumlah kata", thousands(text.split_whitespace().count() as u64));
    report.meta("Jumlah huruf", thousands(text.chars().count() as u64));
    report.meta("Pengodean teks", match data {
        [0xEF, 0xBB, 0xBF, ..] => "UTF-8 dengan penanda (BOM)",
        [0xFF, 0xFE, ..] => "UTF-16 LE",
        [0xFE, 0xFF, ..] => "UTF-16 BE",
        d if d.is_ascii() => "ASCII",
        d if std::str::from_utf8(&d[..d.len().min(MAX_TEXT)]).is_ok() => "UTF-8",
        d if d.contains(&0) => "UTF-16",
        _ => "Bukan UTF-8 (kemungkinan ANSI)",
    });
    let windows = text.matches("\r\n").count();
    let all = text.matches('\n').count();
    if all > 0 {
        report.meta("Akhir baris", match windows {
            0 => "Gaya Linux/macOS (LF)",
            n if n == all => "Gaya Windows (CRLF)",
            _ => "Campuran Windows dan Linux",
        });
    }
}

fn load(path: &Path) -> io::Result<(Vec<u8>, u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut data = Vec::new();
    let mut size = 0u64;
    let mut chunk = vec![0u8; 1024 * 1024];
    loop {
        let n = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&chunk[..n]);
        size += n as u64;
        let room = (MAX_DATA as usize).saturating_sub(data.len());
        data.extend_from_slice(&chunk[..n.min(room)]);
    }
    let hash = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((data, size, hash))
}

/// Periksa file yang berada di dalam file lain, seperti isi arsip atau lampiran email.
///
/// `complete` bernilai salah kalau `data` hanya potongan awalnya.
pub(crate) fn embedded(report: &mut Report, name: &str, data: &[u8], complete: bool, place: &str) {
    detect::check_name(report, name, place);
    let kind = detect::detect(data, name);
    detect::check_mismatch(report, name, kind, place);
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let place_of_item = format!("{place}: {base}");
    let place_of_item = place_of_item.as_str();
    let ext = detect::extension(name);
    let runs = matches!(kind, Kind::Pe | Kind::Msi | Kind::Lnk | Kind::Jar | Kind::Apk)
        || matches!(
            kind,
            Kind::Script(Lang::Batch | Lang::Vbs | Lang::PowerShell | Lang::Hta)
        );
    // Pustaka DLL selalu menyertai program, jadi cukup programnya yang disebut.
    if runs && !matches!(ext.as_str(), "dll" | "pyd" | "node" | "mui") {
        report.add(
            Level::Warning,
            format!("Ada program ({place})"),
            "Program atau skrip ini baru berjalan kalau kamu membukanya. Pastikan memang kamu \
             butuhkan.",
            [format!("{name} ({})", kind.label())],
        );
    }
    let text = || decode_text(&data[..data.len().min(MAX_TEXT)]);
    match kind {
        Kind::Script(Lang::Js) => {
            // Pustaka JavaScript biasa terlalu beragam; yang dicari hanya skrip Windows.
            if let Some(t) = text().filter(|t| t.contains("ActiveXObject") || t.contains("WScript.")) {
                script::scan(report, &t, Lang::Js, place_of_item);
            }
        }
        Kind::Script(lang) => {
            if let Some(t) = text() {
                script::scan(report, &t, lang, place_of_item);
            }
        }
        Kind::Html => {
            if let Some(t) = text() {
                web::html(report, &t, place_of_item);
            }
        }
        Kind::Svg => {
            if let Some(t) = text() {
                image::svg(report, &t, place_of_item);
            }
        }
        Kind::Lnk if complete => {
            let _ = shortcut::lnk(report, data, place_of_item);
        }
        Kind::UrlFile => {
            if let Some(t) = text() {
                shortcut::url_file(report, &t, place_of_item);
            }
        }
        Kind::Pdf if complete => pdf::analyze(report, data, place_of_item),
        Kind::Ooxml | Kind::Odf if complete => {
            let _ = office::zipped(report, io::Cursor::new(data), kind, place_of_item);
        }
        Kind::Zip | Kind::Tar | Kind::Gzip | Kind::Packed(_) => {
            report.limit(format!("Arsip di dalam arsip tidak dibuka: {name}"));
        }
        _ => {}
    }
}
