//! Mengenali jenis file dari isinya dan mendeteksi nama jebakan.

use crate::report::{Level, Report};
use crate::util::{contains, decode_text, is_invisible, u16le, u32le};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    PowerShell,
    Batch,
    Vbs,
    Js,
    Hta,
    Python,
    Shell,
    Php,
}

impl Lang {
    pub fn label(self) -> &'static str {
        match self {
            Lang::PowerShell => "Skrip PowerShell",
            Lang::Batch => "Skrip Batch Windows",
            Lang::Vbs => "Skrip VBScript",
            Lang::Js => "Skrip JavaScript",
            Lang::Hta => "Aplikasi HTA (halaman web yang berjalan sebagai program)",
            Lang::Python => "Skrip Python",
            Lang::Shell => "Skrip shell",
            Lang::Php => "Skrip PHP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Empty,
    Pe,
    Elf,
    MachO,
    Script(Lang),
    /// Dokumen Office modern berbasis ZIP.
    Ooxml,
    /// Dokumen OpenDocument (LibreOffice).
    Odf,
    /// Berkas OLE: Office lama, atau dokumen modern yang disandikan.
    Ole,
    Msi,
    Msg,
    Rtf,
    Pdf,
    Image(&'static str),
    Svg,
    Audio(&'static str),
    /// Video keluarga MP4/MOV.
    Mp4,
    /// Video Matroska/WebM.
    Mkv,
    Video(&'static str),
    Zip,
    Jar,
    Apk,
    Tar,
    Gzip,
    /// Arsip atau citra disk yang baru dikenali jenisnya.
    Packed(&'static str),
    Lnk,
    UrlFile,
    Html,
    Eml,
    /// Jenis lain yang dikenali tetapi tidak punya pemeriksa khusus.
    Other(&'static str),
    Text,
    Unknown,
}

/// Kelompok besar, dipakai untuk membandingkan isi dengan ekstensi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Program,
    Script,
    Document,
    Pdf,
    Image,
    Media,
    Zip,
    Archive,
    Shortcut,
    Web,
    Email,
    Text,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Family::Program => "program",
            Family::Script => "skrip",
            Family::Document => "dokumen Office",
            Family::Pdf => "PDF",
            Family::Image => "gambar",
            Family::Media => "audio atau video",
            Family::Zip | Family::Archive => "arsip",
            Family::Shortcut => "pintasan",
            Family::Web => "halaman web",
            Family::Email => "email",
            Family::Text => "teks",
        }
    }
}

impl Kind {
    pub fn label(self) -> String {
        match self {
            Kind::Empty => "File kosong",
            Kind::Pe => "Program Windows",
            Kind::Elf => "Program Linux (ELF)",
            Kind::MachO => "Program macOS (Mach-O)",
            Kind::Script(lang) => lang.label(),
            Kind::Ooxml => "Dokumen Office",
            Kind::Odf => "Dokumen OpenDocument",
            Kind::Ole => "Dokumen Office format lama",
            Kind::Msi => "Penginstal Windows (MSI)",
            Kind::Msg => "Email Outlook (MSG)",
            Kind::Rtf => "Dokumen RTF",
            Kind::Pdf => "Dokumen PDF",
            Kind::Image(f) => return format!("Gambar {f}"),
            Kind::Svg => "Gambar SVG",
            Kind::Audio(f) => return format!("Audio {f}"),
            Kind::Mp4 => "Video MP4/MOV",
            Kind::Mkv => "Video Matroska/WebM",
            Kind::Video(f) => return format!("Video {f}"),
            Kind::Zip => "Arsip ZIP",
            Kind::Jar => "Program Java (JAR)",
            Kind::Apk => "Aplikasi Android (APK)",
            Kind::Tar => "Arsip TAR",
            Kind::Gzip => "Arsip GZIP",
            Kind::Packed(f) => f,
            Kind::Lnk => "Pintasan Windows (LNK)",
            Kind::UrlFile => "Pintasan internet (URL)",
            Kind::Html => "Halaman web (HTML)",
            Kind::Eml => "Email (EML)",
            Kind::Other(f) => f,
            Kind::Text => "Teks biasa",
            Kind::Unknown => "Tidak dikenali",
        }
        .to_string()
    }

    pub fn family(self) -> Option<Family> {
        Some(match self {
            Kind::Pe | Kind::Elf | Kind::MachO | Kind::Msi | Kind::Jar | Kind::Apk => {
                Family::Program
            }
            Kind::Script(_) => Family::Script,
            Kind::Ooxml | Kind::Odf | Kind::Ole | Kind::Rtf => Family::Document,
            Kind::Pdf => Family::Pdf,
            Kind::Image(_) | Kind::Svg => Family::Image,
            Kind::Audio(_) | Kind::Mp4 | Kind::Mkv | Kind::Video(_) => Family::Media,
            Kind::Zip => Family::Zip,
            Kind::Tar | Kind::Gzip | Kind::Packed(_) => Family::Archive,
            Kind::Lnk | Kind::UrlFile => Family::Shortcut,
            Kind::Html => Family::Web,
            Kind::Eml | Kind::Msg => Family::Email,
            Kind::Text => Family::Text,
            Kind::Empty | Kind::Other(_) | Kind::Unknown => return None,
        })
    }

    /// Apakah membuka file ini berarti menjalankan sesuatu.
    pub fn runs_when_opened(self) -> bool {
        matches!(self.family(), Some(Family::Program | Family::Script | Family::Shortcut))
    }
}

/// Ekstensi huruf kecil, dengan spasi dan titik di ujung diabaikan seperti di Windows.
pub fn extension(name: &str) -> String {
    let name = name.trim_end_matches([' ', '.']);
    match name.rsplit_once('.') {
        Some((_, ext)) if !ext.contains(['/', '\\']) => ext.trim().to_lowercase(),
        _ => String::new(),
    }
}

/// Kelompok yang dijanjikan oleh sebuah ekstensi. `None` untuk ekstensi yang tidak dikenal.
pub fn ext_family(ext: &str) -> Option<Family> {
    Some(match ext {
        "exe" | "scr" | "com" | "pif" | "dll" | "sys" | "cpl" | "ocx" | "msi" | "msp" | "jar"
        | "apk" | "drv" | "efi" => Family::Program,
        "ps1" | "psm1" | "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta"
        | "py" | "pyw" | "sh" | "bash" | "php" | "phtml" => Family::Script,
        "doc" | "docx" | "docm" | "dot" | "dotx" | "dotm" | "xls" | "xlsx" | "xlsm" | "xlsb"
        | "xlt" | "xltx" | "xltm" | "xlam" | "ppt" | "pptx" | "pptm" | "pps" | "ppsx" | "ppsm"
        | "potx" | "odt" | "ods" | "odp" | "rtf" => Family::Document,
        "pdf" => Family::Pdf,
        "jpg" | "jpeg" | "jfif" | "png" | "gif" | "bmp" | "webp" | "tif" | "tiff" | "heic"
        | "heif" | "avif" | "ico" | "svg" => Family::Image,
        "mp3" | "wav" | "flac" | "ogg" | "oga" | "opus" | "m4a" | "aac" | "aiff" | "wma"
        | "mp4" | "m4v" | "mov" | "mkv" | "webm" | "avi" | "wmv" | "flv" | "3gp" | "mpg"
        | "mpeg" => Family::Media,
        "zip" => Family::Zip,
        "rar" | "7z" | "tar" | "gz" | "tgz" | "xz" | "bz2" | "zst" | "cab" | "iso" => {
            Family::Archive
        }
        "lnk" | "url" => Family::Shortcut,
        "html" | "htm" | "xhtml" | "mht" | "mhtml" => Family::Web,
        "eml" | "msg" => Family::Email,
        "txt" | "csv" | "log" | "md" | "ini" | "json" | "xml" | "yaml" | "yml" => Family::Text,
        _ => return None,
    })
}

/// Ekstensi yang menjalankan sesuatu saat diklik dua kali di Windows.
pub fn is_runnable_ext(ext: &str) -> bool {
    matches!(ext_family(ext), Some(Family::Program | Family::Script | Family::Shortcut))
        && !matches!(ext, "dll" | "sys" | "ocx" | "drv" | "efi" | "py" | "sh" | "bash" | "php"
            | "phtml" | "psm1")
        || matches!(ext, "msix" | "appx" | "reg" | "chm" | "scf" | "gadget" | "application"
            | "appref-ms" | "settingcontent-ms" | "library-ms" | "search-ms" | "msc" | "jnlp"
            | "vhd" | "vhdx" | "one" | "xll")
}

fn script_lang(ext: &str) -> Option<Lang> {
    Some(match ext {
        "ps1" | "psm1" | "psd1" => Lang::PowerShell,
        "bat" | "cmd" => Lang::Batch,
        "vbs" | "vbe" | "wsf" | "wsh" | "bas" | "vba" => Lang::Vbs,
        "js" | "jse" | "mjs" | "cjs" => Lang::Js,
        "hta" => Lang::Hta,
        "py" | "pyw" => Lang::Python,
        "sh" | "bash" | "zsh" | "command" => Lang::Shell,
        "php" | "phtml" | "php5" => Lang::Php,
        _ => return None,
    })
}

/// Kenali jenis dari byte awal. Nama hanya dipakai untuk file teks,
/// karena skrip memang tidak punya penanda khusus di isinya.
pub fn detect(data: &[u8], name: &str) -> Kind {
    if data.is_empty() {
        return Kind::Empty;
    }
    if let Some(kind) = detect_binary(data) {
        // Direktori OLE bisa berada di luar potongan yang dimuat kalau filenya sangat besar.
        if kind == Kind::Ole && extension(name) == "msi" && ole_root(data).is_none() {
            return Kind::Msi;
        }
        return kind;
    }
    let ext = extension(name);
    // Header PDF boleh didahului sedikit data lain.
    if contains(&data[..data.len().min(1024)], b"%PDF-") {
        return Kind::Pdf;
    }
    match decode_text(&data[..data.len().min(256 * 1024)]) {
        Some(text) => detect_text(&text, &ext),
        None => Kind::Unknown,
    }
}

fn detect_binary(d: &[u8]) -> Option<Kind> {
    let at = |off: usize, magic: &[u8]| d.get(off..).is_some_and(|s| s.starts_with(magic));
    if at(0, b"MZ") {
        let pe = u32le(d, 0x3C).is_some_and(|off| at(off as usize, b"PE\0\0"));
        // Program DOS lama tidak punya header PE, tapi "MZ" saja bisa berarti teks biasa.
        if pe || decode_text(&d[..d.len().min(512)]).is_none() {
            return Some(Kind::Pe);
        }
    }
    if at(0, b"\x7FELF") {
        return Some(Kind::Elf);
    }
    if let Some(magic) = u32le(d, 0) {
        let swapped = magic.swap_bytes();
        if matches!(magic, 0xFEED_FACE | 0xFEED_FACF) || matches!(swapped, 0xFEED_FACE | 0xFEED_FACF)
        {
            return Some(Kind::MachO);
        }
        if swapped == 0xCAFE_BABE {
            // Berkas .class Java memakai penanda yang sama; versinya selalu 45 ke atas.
            let count = u32le(d, 4).map_or(0, u32::swap_bytes);
            return Some(if count < 40 { Kind::MachO } else { Kind::Other("Kelas Java") });
        }
    }
    if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") {
        return Some(detect_zip(d));
    }
    if at(0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return Some(detect_ole(d));
    }
    if at(0, b"RIFF") {
        return Some(match d.get(8..12) {
            Some(b"WEBP") => Kind::Image("WebP"),
            Some(b"WAVE") => Kind::Audio("WAV"),
            Some(b"AVI ") => Kind::Video("AVI"),
            _ => Kind::Other("Berkas RIFF"),
        });
    }
    if at(4, b"ftyp") {
        return Some(match d.get(8..12) {
            Some(b"heic" | b"heix" | b"mif1" | b"msf1" | b"heim" | b"heis") => Kind::Image("HEIC"),
            Some(b"avif" | b"avis") => Kind::Image("AVIF"),
            Some(b"M4A " | b"M4B ") => Kind::Audio("M4A"),
            _ => Kind::Mp4,
        });
    }
    if at(4, b"moov") || at(4, b"mdat") || at(4, b"wide") {
        return Some(Kind::Mp4);
    }
    if at(0, b"OggS") {
        let head = &d[..d.len().min(128)];
        return Some(if contains(head, b"theora") { Kind::Video("OGG") } else { Kind::Audio("OGG") });
    }
    if at(0, b"BM") && d.len() > 26 && matches!(u32le(d, 14), Some(12 | 40 | 52 | 56 | 64 | 108 | 124))
    {
        return Some(Kind::Image("BMP"));
    }
    if at(257, b"ustar") {
        return Some(Kind::Tar);
    }
    if at(0x8001, b"CD001") {
        return Some(Kind::Packed("Citra disk ISO"));
    }
    if at(0, b"\0\0\x01\0") && matches!(u16le(d, 4), Some(1..=64)) && d.get(9) == Some(&0) {
        return Some(Kind::Image("ICO"));
    }
    const MAGIC: &[(&[u8], Kind)] = &[
        (b"%PDF-", Kind::Pdf),
        (b"{\\rt", Kind::Rtf),
        (b"\xFF\xD8\xFF", Kind::Image("JPEG")),
        (b"\x89PNG\r\n\x1a\n", Kind::Image("PNG")),
        (b"GIF87a", Kind::Image("GIF")),
        (b"GIF89a", Kind::Image("GIF")),
        (b"II*\0", Kind::Image("TIFF")),
        (b"MM\0*", Kind::Image("TIFF")),
        (b"8BPS", Kind::Other("Dokumen Photoshop")),
        (b"ID3", Kind::Audio("MP3")),
        (b"fLaC", Kind::Audio("FLAC")),
        (b"FORM", Kind::Audio("AIFF")),
        (b"\x1A\x45\xDF\xA3", Kind::Mkv),
        (b"FLV\x01", Kind::Video("FLV")),
        (b"\x00\x00\x01\xBA", Kind::Video("MPEG")),
        (b"\x00\x00\x01\xB3", Kind::Video("MPEG")),
        (b"\x30\x26\xB2\x75\x8E\x66\xCF\x11", Kind::Video("Windows Media")),
        (b"\x1F\x8B\x08", Kind::Gzip),
        (b"Rar!\x1A\x07", Kind::Packed("Arsip RAR")),
        (b"7z\xBC\xAF\x27\x1C", Kind::Packed("Arsip 7z")),
        (b"\xFD7zXZ\0", Kind::Packed("Arsip XZ")),
        (b"BZh", Kind::Packed("Arsip BZIP2")),
        (b"\x28\xB5\x2F\xFD", Kind::Packed("Arsip Zstandard")),
        (b"MSCF\0\0\0\0", Kind::Packed("Arsip CAB")),
        (b"vhdxfile", Kind::Packed("Citra disk VHDX")),
        (b"conectix", Kind::Packed("Citra disk VHD")),
        (b"L\0\0\0\x01\x14\x02\0", Kind::Lnk),
        (b"ITSF", Kind::Other("Bantuan Windows (CHM), bisa berisi skrip")),
        (b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D", Kind::Other("Catatan OneNote, bisa berisi lampiran")),
        (b"SQLite format 3\0", Kind::Other("Basis data SQLite")),
        (b"wOFF", Kind::Other("Font web")),
        (b"wOF2", Kind::Other("Font web")),
        (b"OTTO", Kind::Other("Font OpenType")),
        (b"\0\x01\0\0\0", Kind::Other("Font TrueType")),
        (b"\0asm", Kind::Other("Modul WebAssembly")),
        (b"!<arch>\n", Kind::Other("Paket atau pustaka arsip Unix")),
    ];
    if let Some((_, kind)) = MAGIC.iter().find(|(m, _)| d.starts_with(m)) {
        return Some(*kind);
    }
    // MP3/AAC tanpa ID3: dua bingkai beruntun supaya tidak salah tebak.
    if d.len() > 4 && d[0] == 0xFF && d[1] & 0xE0 == 0xE0 {
        if d[1] & 0xF6 == 0xF0 {
            return Some(Kind::Audio("AAC"));
        }
        if d[1] & 0x06 == 0x02 && d[2] & 0xF0 != 0xF0 && d[2] & 0x0C != 0x0C {
            return Some(Kind::Audio("MP3"));
        }
    }
    None
}

/// Tebakan awal dari nama entri yang terlihat. Pemeriksa arsip membaca daftar isi lengkapnya.
fn detect_zip(d: &[u8]) -> Kind {
    if d.get(30..38) == Some(b"mimetype")
        && contains(&d[..d.len().min(200)], b"application/vnd.oasis.opendocument")
    {
        return Kind::Odf;
    }
    let names = zip_names(d);
    let has = |p: &str| names.iter().any(|n| n == p);
    let starts = |p: &str| names.iter().any(|n| n.starts_with(p));
    if has("[Content_Types].xml") && (starts("word/") || starts("xl/") || starts("ppt/")) {
        Kind::Ooxml
    } else if has("AndroidManifest.xml") && (has("classes.dex") || has("resources.arsc")) {
        Kind::Apk
    } else if has("META-INF/MANIFEST.MF") && names.iter().any(|n| n.ends_with(".class")) {
        Kind::Jar
    } else {
        Kind::Zip
    }
}

/// Nama dari direktori pusat ZIP kalau terlihat, kalau tidak dari header tiap entri.
fn zip_names(d: &[u8]) -> Vec<String> {
    let collect = |sig: &[u8], len_at: usize, name_at: usize| {
        let mut names = Vec::new();
        let mut pos = 0;
        while let Some(p) = crate::util::find_from(d, sig, pos) {
            if let Some(name) = u16le(d, p + len_at)
                .and_then(|n| d.get(p + name_at..p + name_at + usize::from(n)))
            {
                names.push(String::from_utf8_lossy(name).into_owned());
            }
            pos = p + 4;
            if names.len() >= 20_000 {
                break;
            }
        }
        names
    };
    let central = collect(b"PK\x01\x02", 28, 46);
    if central.is_empty() { collect(b"PK\x03\x04", 26, 30) } else { central }
}

/// Penanda jenis (CLSID) di entri akar direktori OLE.
fn ole_root(d: &[u8]) -> Option<&[u8]> {
    let sector = 1usize.checked_shl(u16le(d, 30)?.into())?;
    let start = (u32le(d, 48)? as usize).checked_add(1)?.checked_mul(sector)?;
    let at = start.checked_add(80)?;
    d.get(at..at.checked_add(16)?)
}

fn detect_ole(d: &[u8]) -> Kind {
    // Nama aliran di direktori OLE disimpan sebagai UTF-16.
    let has = |name: &str| {
        let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        contains(d, &wide)
    };
    const MSI_CLSID: &[u8] = b"\x84\x10\x0C\0\0\0\0\0\xC0\0\0\0\0\0\0\x46";
    if ole_root(d).is_some_and(|r| r == MSI_CLSID) {
        Kind::Msi
    } else if has("__properties_version1.0") {
        Kind::Msg
    } else {
        Kind::Ole
    }
}

fn detect_text(text: &str, ext: &str) -> Kind {
    let head: String = text.trim_start().chars().take(4096).collect::<String>().to_lowercase();
    if let Some(line) = head.strip_prefix("#!").and_then(|h| h.lines().next()) {
        return if line.contains("python") {
            Kind::Script(Lang::Python)
        } else if line.contains("node") || line.contains("deno") || line.contains("bun") {
            Kind::Script(Lang::Js)
        } else if line.contains("php") {
            Kind::Script(Lang::Php)
        } else if line.contains("pwsh") {
            Kind::Script(Lang::PowerShell)
        } else {
            Kind::Script(Lang::Shell)
        };
    }
    if let Some(lang) = script_lang(ext) {
        return Kind::Script(lang);
    }
    if head.starts_with("<?php") {
        return Kind::Script(Lang::Php);
    }
    if head.starts_with("@echo off") {
        return Kind::Script(Lang::Batch);
    }
    if head.starts_with("#@~^") {
        return Kind::Script(Lang::Vbs);
    }
    if head.contains("<hta:application") {
        return Kind::Script(Lang::Hta);
    }
    if head.starts_with("[internetshortcut") || ext == "url" && head.contains("[internetshortcut") {
        return Kind::UrlFile;
    }
    if head.contains("<svg") && (ext == "svg" || head.starts_with("<svg") || head.starts_with("<?xml"))
    {
        return Kind::Svg;
    }
    let html_start = ["<!doctype html", "<html", "<head", "<body", "<script"];
    if html_start.iter().any(|p| head.starts_with(p))
        || ext_family(ext) == Some(Family::Web) && head.contains('<') && !looks_like_mail(&head)
        || head.starts_with("<!--") && head.contains("<html")
    {
        return Kind::Html;
    }
    if looks_like_mail(&head) {
        return Kind::Eml;
    }
    match ext {
        "reg" => return Kind::Other("Berkas registri Windows"),
        "json" => return Kind::Other("Data JSON"),
        "csv" => return Kind::Other("Tabel CSV"),
        _ => {}
    }
    if head.starts_with("<?xml") { Kind::Other("Dokumen XML") } else { Kind::Text }
}

fn looks_like_mail(head: &str) -> bool {
    let mut known = 0;
    for line in head.lines().take(80) {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let Some((name, _)) = line.split_once(':') else { return false };
        if name.contains(' ') {
            return false;
        }
        known += usize::from(matches!(name, "from" | "to" | "subject" | "date" | "received"
            | "return-path" | "message-id" | "mime-version" | "delivered-to" | "content-type"));
    }
    known >= 3
}

/// Periksa nama file: ekstensi ganda, spasi panjang, karakter tersembunyi, teks dibalik.
///
/// `place` kosong untuk file utama, atau misalnya "di dalam arsip" untuk isinya.
pub fn check_name(report: &mut Report, name: &str, place: &str) {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let suffix = if place.is_empty() { String::new() } else { format!(" ({place})") };
    let ext = extension(name);
    let runnable = is_runnable_ext(&ext);

    if name.contains(['\u{202E}', '\u{202D}']) {
        report.add(
            Level::Danger,
            format!("Nama file memakai teks yang dibalik{suffix}"),
            "Ada karakter khusus yang membalik urutan huruf, sehingga ekstensi aslinya tampak \
             seperti jenis lain.",
            [format!("Nama sebenarnya: {name}"), format!("Ekstensi sebenarnya: .{ext}")],
        );
    } else {
        // Penyambung emoji dan aksara non-Latin wajar, jadi hanya dicurigai di nama ASCII.
        let visible_ascii = name.chars().filter(|c| !is_invisible(*c)).all(|c| c.is_ascii());
        let hidden = name.chars().any(|c| {
            is_invisible(c)
                && !matches!(c, '\u{200E}' | '\u{200F}')
                && (visible_ascii || !matches!(c, '\u{200C}' | '\u{200D}' | '\u{E0000}'..))
        });
        if hidden {
            report.add(
                Level::Warning,
                format!("Nama file berisi karakter tersembunyi{suffix}"),
                "Karakter yang tidak terlihat bisa dipakai untuk mengelabui mata atau pemeriksa \
                 nama file.",
                [name],
            );
        }
    }

    if runnable {
        let stem = name.trim_end_matches([' ', '.']);
        let stem = &stem[..stem.len() - ext.len().min(stem.len())];
        let inner = extension(stem);
        let poses = match ext_family(&inner) {
            Some(f @ (Family::Document | Family::Pdf | Family::Image | Family::Media)) => Some(f),
            // Nama pustaka seperti "format.yaml.jar" itu wajar; umpannya selalu .txt atau .csv.
            Some(f @ Family::Text) if matches!(inner.as_str(), "txt" | "csv") => Some(f),
            _ => None,
        };
        if let Some(family) = poses {
            report.add(
                Level::Danger,
                format!("Nama file menyamar sebagai {}{suffix}", family.label()),
                format!(
                    "Windows sering menyembunyikan ekstensi terakhir, jadi file ini bisa tampak \
                     seperti .{inner} padahal akan dijalankan sebagai .{ext}."
                ),
                [name],
            );
        }
        if name.contains("     ") {
            report.add(
                Level::Danger,
                format!("Ekstensi asli didorong keluar layar dengan spasi{suffix}"),
                format!("Deretan spasi panjang menyembunyikan akhiran .{ext} dari pandangan."),
                [name],
            );
        }
    }
    if !ext.is_empty() && ext.len() <= 12 && ext.chars().any(|c| c.is_alphabetic() && !c.is_ascii()) {
        report.add(
            Level::Warning,
            format!("Ekstensi memakai huruf yang mirip huruf Latin{suffix}"),
            "Huruf dari aksara lain bisa tampak sama persis dengan huruf biasa.",
            [name],
        );
    }
}

/// Bandingkan jenis asli dengan ekstensi di nama file.
pub fn check_mismatch(report: &mut Report, name: &str, kind: Kind, place: &str) {
    let suffix = if place.is_empty() { String::new() } else { format!(" ({place})") };
    let ext = extension(name);
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if kind == Kind::Empty {
        return;
    }
    let evidence = [format!("{base}: isinya {}", kind.label())];
    let Some(expected) = ext_family(&ext) else {
        if matches!(kind, Kind::Pe | Kind::Lnk) && !is_runnable_ext(&ext) && !matches!(ext.as_str(),
            "pyd" | "node" | "ax" | "tsp" | "mui" | "acm" | "winmd" | "fon" | "lib" | "xll" | "rll")
        {
            report.add(
                Level::Warning,
                format!("Program dengan ekstensi yang tidak biasa{suffix}"),
                "Isinya program Windows, tetapi namanya tidak menunjukkan itu.",
                evidence,
            );
        }
        return;
    };
    let Some(actual) = kind.family() else {
        // Ekstensi menjanjikan format biner yang punya penanda jelas, tapi penandanya tidak ada.
        let clear = matches!(expected, Family::Pdf | Family::Program | Family::Zip | Family::Document)
            || matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "gif" | "webp" | "mp4" | "rar" | "7z");
        if clear && !matches!(ext.as_str(), "com") {
            report.add(
                Level::Warning,
                format!("Isi tidak cocok dengan ekstensi{suffix}"),
                format!("File .{ext} seharusnya punya penanda khusus, tetapi di sini tidak ada. \
                         Bisa jadi rusak, terenkripsi, atau diganti namanya."),
                evidence,
            );
        }
        return;
    };
    let same = expected == actual
        || matches!((expected, actual),
            (Family::Archive | Family::Zip, Family::Archive | Family::Zip)
            // MHT disimpan dalam format email.
            | (Family::Web, Family::Email)
            // JAR tanpa kelas dan APK yang tidak lengkap tetap berupa ZIP.
            | (Family::Text, Family::Script | Family::Web | Family::Email))
        || matches!(ext.as_str(), "jar" | "apk") && actual == Family::Zip
        || matches!(ext.as_str(), "com" | "sys" | "drv") && actual == Family::Text;
    if same {
        if let (Family::Image, Kind::Image(format)) = (expected, kind) {
            let normal = match format {
                "JPEG" => matches!(ext.as_str(), "jpg" | "jpeg" | "jfif"),
                "TIFF" => matches!(ext.as_str(), "tif" | "tiff"),
                "HEIC" => matches!(ext.as_str(), "heic" | "heif"),
                other => ext == other.to_lowercase(),
            };
            if !normal && place.is_empty() {
                report.add(
                    Level::Info,
                    format!("Format gambar berbeda dari ekstensinya{suffix}"),
                    "Ini sering terjadi pada gambar dari web dan biasanya tidak berbahaya.",
                    evidence,
                );
            }
        }
        return;
    }
    if kind.runs_when_opened() {
        report.add(
            Level::Danger,
            format!("Isi sebenarnya {}, bukan {}{suffix}",
                actual.label(), expected.label()),
            format!("Namanya berakhiran .{ext}, tetapi isinya bisa menjalankan perintah."),
            evidence,
        );
    } else {
        report.add(
            Level::Warning,
            format!("Jenis file tidak sesuai nama{suffix}"),
            format!("Namanya berakhiran .{ext}, tetapi isinya jenis lain."),
            evidence,
        );
    }
}

/// Posisi awal program Windows yang utuh di dalam data, untuk mencari file yang ditempelkan.
pub fn embedded_pe(data: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(p) = crate::util::find_from(data, b"MZ", from) {
        if let Some(off) = u32le(data, p + 0x3C)
            && (0x40..0x1000).contains(&off)
            && data.get(p + off as usize..).is_some_and(|s| s.starts_with(b"PE\0\0"))
        {
            return Some(p);
        }
        from = p + 2;
    }
    None
}

/// Apakah data diawali file lain yang bisa berdiri sendiri. Byte kosong di depannya dilewati.
pub fn hidden_file(data: &[u8]) -> Option<Kind> {
    let start = data.iter().take(4096).position(|b| !matches!(b, 0 | b'\r' | b'\n' | b' '))?;
    let data = &data[start..];
    if embedded_pe(&data[..data.len().min(8192)]) == Some(0) {
        return Some(Kind::Pe);
    }
    match detect_binary(data)? {
        k @ (Kind::Elf | Kind::Zip | Kind::Jar | Kind::Apk | Kind::Ooxml | Kind::Ole | Kind::Msi
        | Kind::Lnk | Kind::Pdf | Kind::Gzip) => Some(k),
        k @ Kind::Packed(name) if name != "Arsip BZIP2" => Some(k),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_report(name: &str) -> Report {
        let mut r = Report::new(name, 1);
        check_name(&mut r, name, "");
        r
    }

    fn pe_stub() -> Vec<u8> {
        let mut d = vec![0u8; 0x100];
        d[..2].copy_from_slice(b"MZ");
        d[0x3C] = 0x80;
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d
    }

    #[test]
    fn trap_names_are_dangerous() {
        for name in [
            "faktur.pdf.exe",
            "foto.jpg          .scr",
            "undangan\u{202E}fdp.exe",
            "laporan.docx.lnk",
            "catatan.txt.vbs",
            "tagihan.pdf.exe. ",
        ] {
            assert!(name_report(name).has(Level::Danger), "{name}");
        }
    }

    #[test]
    fn ordinary_names_are_quiet() {
        for name in [
            "setup-1.2.3.exe", "laporan.v2.pdf", "arsip.tar.gz", "tanpa-ekstensi",
            "\u{200E}WhatsApp Image.jpeg", "keluarga 👨\u{200D}👩\u{200D}👧.jpg", "app.min.js", "format.yaml.jar", "",
        ] {
            assert!(name_report(name).findings.is_empty(), "{name}");
        }
    }

    #[test]
    fn hidden_characters_and_lookalikes() {
        assert!(name_report("la\u{200B}poran.pdf").has(Level::Warning));
        assert!(name_report("file.\u{0435}xe").has(Level::Warning));
    }

    #[test]
    fn detects_by_content() {
        assert_eq!(detect(&pe_stub(), "foto.jpg"), Kind::Pe);
        assert_eq!(detect(b"%PDF-1.7\n", "a.exe"), Kind::Pdf);
        assert_eq!(detect(b"\xFF\xD8\xFF\xE0", "x"), Kind::Image("JPEG"));
        assert_eq!(detect(b"MZ itu hanya teks biasa saja\n", "a.txt"), Kind::Text);
        assert_eq!(detect(b"#!/usr/bin/env python3\n", "x"), Kind::Script(Lang::Python));
        assert_eq!(detect(b"echo halo\n", "x.bat"), Kind::Script(Lang::Batch));
        assert_eq!(detect(b"<!DOCTYPE html><p>", "x.txt"), Kind::Html);
        assert_eq!(detect(b"", "x"), Kind::Empty);
        assert_eq!(detect(b"\x01\x02\x03\x04\x00", "x"), Kind::Unknown);
        assert_eq!(
            detect(b"From: a@b.c\nTo: d@e.f\nSubject: hai\n\nisi", "x"),
            Kind::Eml
        );
    }

    #[test]
    fn mismatch_levels() {
        let run = |name: &str, kind| {
            let mut r = Report::new(name, 1);
            check_mismatch(&mut r, name, kind, "");
            r.findings.first().map(|f| f.level)
        };
        assert_eq!(run("a.jpg", Kind::Pe), Some(Level::Danger));
        assert_eq!(run("a.pdf", Kind::Html), Some(Level::Warning));
        assert_eq!(run("a.jpg", Kind::Image("PNG")), Some(Level::Info));
        assert_eq!(run("a.pdf", Kind::Unknown), Some(Level::Warning));
        assert_eq!(run("a.exe", Kind::Pe), None);
        assert_eq!(run("a.docx", Kind::Ooxml), None);
        assert_eq!(run("a.whl", Kind::Zip), None);
        assert_eq!(run("a.txt", Kind::Script(Lang::Shell)), None);
    }

    #[test]
    fn finds_file_glued_to_the_end() {
        assert_eq!(hidden_file(&pe_stub()), Some(Kind::Pe));
        assert_eq!(hidden_file(b"\0\0PK\x03\x04aaaa"), Some(Kind::Zip));
        assert_eq!(hidden_file(b"Rar!\x1A\x07\x01\0"), Some(Kind::Packed("Arsip RAR")));
        assert_eq!(hidden_file(b"halo"), None);
    }
}
