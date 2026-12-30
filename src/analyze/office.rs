//! Pemeriksa dokumen Office: format modern (ZIP), format lama (OLE), OpenDocument, dan RTF.

use std::io::{Read, Seek};

use cfb::CompoundFile;
use zip::ZipArchive;

use super::{MAX_ENTRY, Outcome, script};
use crate::detect::{Kind, Lang};
use crate::report::{Level, Report, Row};
use crate::util::{
    clean, find_from, fmt_date, fmt_filetime, fmt_iso, unescape, latin_or_utf8, tag_text, tags, u16le, u32le, u64le,
    utf16le,
};

/// Nama makro yang dipanggil Office tanpa diminta.
const AUTO_MACROS: [&str; 14] = [
    "autoopen", "auto_open", "autoexec", "autonew", "autoclose", "auto_close", "document_open",
    "document_new", "document_close", "workbook_open", "workbook_activate",
    "workbook_beforeclose", "documentopen", "documentchange",
];

/// Baca satu entri ZIP sebagai data mentah, dengan batas ukuran.
pub(crate) fn read_entry<R: Read + Seek>(zip: &mut ZipArchive<R>, name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    zip.by_name(name).ok()?.take(MAX_ENTRY).read_to_end(&mut out).ok()?;
    Some(out)
}

fn read_text<R: Read + Seek>(zip: &mut ZipArchive<R>, name: &str) -> Option<String> {
    read_entry(zip, name).map(|d| String::from_utf8_lossy(&d).into_owned())
}

/// Judul temuan dengan keterangan tempat kalau dokumennya ada di dalam file lain.
fn at(title: &str, place: &str) -> String {
    if place.is_empty() { title.to_string() } else { format!("{title} ({place})") }
}

pub fn zipped<R: Read + Seek>(report: &mut Report, reader: R, kind: Kind, place: &str) -> Outcome {
    let mut zip = ZipArchive::new(reader).map_err(|e| format!("dokumennya rusak ({e})"))?;
    let names: Vec<String> = zip.file_names().take(20_000).filter_map(|n| Some(n.ok()?.into_owned())).collect();
    if kind == Kind::Odf {
        open_document(report, &mut zip, &names, place);
    } else {
        open_xml(report, &mut zip, &names, place);
    }
    Ok(())
}

fn open_xml<R: Read + Seek>(
    report: &mut Report,
    zip: &mut ZipArchive<R>,
    names: &[String],
    place: &str,
) {
    if place.is_empty() {
        let app = if names.iter().any(|n| n.starts_with("word/")) {
            "Dokumen Word"
        } else if names.iter().any(|n| n.starts_with("xl/")) {
            "Lembar kerja Excel"
        } else {
            "Presentasi PowerPoint"
        };
        report.kind = app.to_string();
        let core = read_text(zip, "docProps/core.xml").unwrap_or_default();
        let app = read_text(zip, "docProps/app.xml").unwrap_or_default();
        report.meta_opt("Judul", tag_text(&core, "dc:title"));
        let author = tag_text(&core, "dc:creator");
        let editor = tag_text(&core, "cp:lastmodifiedby");
        let company = tag_text(&app, "company");
        report.meta_opt("Dibuat (menurut dokumen)", tag_text(&core, "dcterms:created").map(|d| fmt_iso(&d)));
        report.meta_opt("Diubah (menurut dokumen)", tag_text(&core, "dcterms:modified").map(|d| fmt_iso(&d)));
        report.meta_opt("Jumlah revisi", tag_text(&core, "cp:revision"));
        report.meta_opt("Lama penyuntingan", tag_text(&app, "totaltime").map(|m| format!("{m} menit")));
        report.meta_opt("Jumlah halaman", tag_text(&app, "pages"));
        report.meta_opt("Jumlah salindia", tag_text(&app, "slides"));
        report.meta_opt("Aplikasi pembuat", tag_text(&app, "application"));
        report.meta_opt("Versi aplikasi", tag_text(&app, "appversion"));
        report.meta_opt("Templat", tag_text(&app, "template"));
        report.meta_opt("Subjek", tag_text(&core, "dc:subject"));
        report.meta_opt("Keterangan", tag_text(&core, "dc:description"));
        report.meta_opt("Kata kunci", tag_text(&core, "cp:keywords"));
        report.meta_opt("Kategori", tag_text(&core, "cp:category"));
        report.meta_opt("Terakhir dicetak", tag_text(&core, "cp:lastprinted").map(|d| fmt_iso(&d)));
        report.meta_opt("Jumlah kata", tag_text(&app, "words"));
        report.meta_opt("Manajer", tag_text(&app, "manager"));
        personal(report, author, editor, company);
        workbook(report, zip);
        edit_history(report, zip, names);
        report.group("Data dokumen (core.xml)", xml_rows(&core));
        report.group("Data aplikasi (app.xml)", xml_rows(&app));
        let custom = read_text(zip, "docProps/custom.xml").unwrap_or_default();
        report.group("Isian khusus (custom.xml)", custom_rows(&custom));
    }

    for name in names.iter().filter(|n| n.to_lowercase().ends_with("vbaproject.bin")) {
        let code = read_entry(zip, name)
            .and_then(|d| CompoundFile::open(std::io::Cursor::new(d)).ok())
            .map(|mut c| vba_code(&mut c))
            .unwrap_or_default();
        macros(report, &code, name, place);
    }
    let sheets: Vec<&String> =
        names.iter().filter(|n| n.starts_with("xl/macrosheets/") && n.ends_with(".xml")).collect();
    if !sheets.is_empty() {
        excel4(report, sheets, place);
    }
    let controls: Vec<&String> =
        names.iter().filter(|n| n.contains("/activeX/") && n.ends_with(".bin")).collect();
    if !controls.is_empty() {
        report.add(
            Level::Warning,
            at("Berisi kontrol ActiveX", place),
            "ActiveX adalah komponen aktif yang bisa menjalankan kode di dalam dokumen.",
            controls,
        );
    }

    // Lembar Excel yang ditempel untuk grafik itu biasa; paket .bin bisa berisi file apa saja.
    for name in names.iter().filter(|n| n.contains("/embeddings/")) {
        let data = read_entry(zip, name).unwrap_or_default();
        if name.ends_with(".bin") {
            embedded_object(report, &data, name, place);
        } else if place.is_empty() {
            report.add(
                Level::Info,
                "Ada dokumen lain di dalamnya",
                "Biasanya sumber data untuk grafik atau tabel.",
                [name],
            );
        }
    }

    for name in names.iter().filter(|n| n.ends_with(".rels")) {
        if let Some(xml) = read_text(zip, name) {
            relations(report, &xml, place);
        }
    }

    let fields: Vec<&String> = names
        .iter()
        .filter(|n| n.starts_with("word/") && n.ends_with(".xml") && !n.contains("/theme/"))
        .take(40)
        .collect();
    for name in fields {
        let Some(xml) = read_text(zip, name) else { continue };
        let codes: String = tags(&xml)
            .filter(|t| t.name == "w:instrtext" || t.name == "w:fldsimple")
            .map(|t| t.attr("w:instr").unwrap_or(t.text).to_string())
            .collect();
        dde(report, &codes, place);
    }
}

/// Setiap tag yang berisi teks, dengan arti untuk nama yang umum.
fn xml_rows(xml: &str) -> Vec<Row> {
    const NAMES: [(&str, &str); 34] = [
        ("dc:title", "Judul"),
        ("dc:subject", "Subjek"),
        ("dc:creator", "Penulis"),
        ("dc:description", "Keterangan"),
        ("dc:language", "Bahasa"),
        ("cp:keywords", "Kata kunci"),
        ("cp:category", "Kategori"),
        ("cp:contentstatus", "Status"),
        ("cp:version", "Versi"),
        ("cp:lastmodifiedby", "Terakhir diubah oleh"),
        ("cp:lastprinted", "Terakhir dicetak"),
        ("cp:revision", "Nomor revisi"),
        ("dcterms:created", "Waktu dibuat"),
        ("dcterms:modified", "Waktu diubah"),
        ("template", "Templat"),
        ("totaltime", "Lama penyuntingan (menit)"),
        ("pages", "Halaman"),
        ("words", "Kata"),
        ("characters", "Huruf tanpa spasi"),
        ("characterswithspaces", "Huruf dengan spasi"),
        ("lines", "Baris"),
        ("paragraphs", "Paragraf"),
        ("slides", "Salindia"),
        ("hiddenslides", "Salindia tersembunyi"),
        ("notes", "Catatan"),
        ("presentationformat", "Bentuk layar"),
        ("application", "Aplikasi"),
        ("appversion", "Versi aplikasi"),
        ("company", "Perusahaan"),
        ("manager", "Manajer"),
        ("hyperlinkbase", "Alamat dasar tautan"),
        ("docsecurity", "Tingkat perlindungan"),
        ("vt:lpstr", "Bagian"),
        ("vt:i4", "Jumlah bagian"),
    ];
    tags(xml)
        .take(5000)
        .filter(|t| !t.text.trim().is_empty())
        .map(|t| {
            let name = NAMES.iter().find(|(n, _)| *n == t.name).map(|(_, l)| l.to_string());
            (name.unwrap_or_else(|| t.name.clone()), unescape(t.text))
        })
        .collect()
}

/// `<property name="Nomor"><vt:lpwstr>12</vt:lpwstr></property>`
fn custom_rows(xml: &str) -> Vec<Row> {
    let mut out = Vec::new();
    let mut name = String::new();
    for t in tags(xml).take(5000) {
        if t.name == "property" {
            name = t.attr("name").unwrap_or_default().to_string();
        } else if t.name.starts_with("vt:") && !name.is_empty() {
            out.push((name.clone(), unescape(t.text)));
        }
    }
    out
}

/// Nama lembar kerja dan folder tempat buku kerja terakhir disimpan.
fn workbook<R: Read + Seek>(report: &mut Report, zip: &mut ZipArchive<R>) {
    let Some(xml) = read_text(zip, "xl/workbook.xml") else { return };
    let mut sheets = Vec::new();
    for t in tags(&xml) {
        if t.name == "sheet" {
            sheets.extend(t.attr("name").map(String::from));
        } else if t.name.ends_with(":abspath") {
            super::origin_folder(report, t.attr("url").unwrap_or_default());
        }
    }
    report.meta("Lembar kerja", sheets.join(", "));
}

fn dde(report: &mut Report, codes: &str, place: &str) {
    let upper = codes.to_uppercase();
    if upper.split_whitespace().any(|w| w == "DDEAUTO" || w == "DDE") {
        report.add(
            Level::Danger,
            at("Dokumen memanggil program lain (DDE)", place),
            "Fitur lama ini bisa menjalankan perintah tanpa makro begitu dokumen dibuka.",
            [codes],
        );
    }
}

fn personal(
    report: &mut Report,
    author: Option<String>,
    editor: Option<String>,
    company: Option<String>,
) {
    const GENERIC: [&str; 8] = [
        "python-docx", "openpyxl", "microsoft office user", "user", "admin", "administrator",
        "windows user", "apache poi",
    ];
    let mut evidence = Vec::new();
    for (label, value) in
        [("Penulis", author), ("Terakhir diubah oleh", editor), ("Perusahaan", company)]
    {
        let Some(value) = value.filter(|v| !v.trim().is_empty()) else { continue };
        report.meta(label, &value);
        if !GENERIC.contains(&value.to_lowercase().as_str()) {
            evidence.push(format!("{label}: {value}"));
        }
    }
    if !evidence.is_empty() {
        report.add(
            Level::Privacy,
            "Menyimpan nama pembuatnya",
            "Nama ini ikut terkirim kalau dokumennya dibagikan.",
            evidence,
        );
    }
}

fn edit_history<R: Read + Seek>(report: &mut Report, zip: &mut ZipArchive<R>, names: &[String]) {
    let mut evidence = Vec::new();
    if let Some(xml) = read_text(zip, "word/document.xml") {
        let mut people: Vec<String> = Vec::new();
        let mut changes = 0;
        for t in tags(&xml).filter(|t| t.name == "w:ins" || t.name == "w:del") {
            changes += 1;
            if let Some(who) = t.attr("w:author").filter(|w| !people.iter().any(|p| p == w)) {
                people.push(who.to_string());
            }
        }
        if changes > 0 {
            evidence.push(format!("{changes} perubahan terlacak oleh {}", people.join(", ")));
        }
    }
    let comments = names.iter().any(|n| n == "word/comments.xml")
        || names.iter().any(|n| n.starts_with("xl/comments") || n.starts_with("ppt/comments/"));
    if comments {
        evidence.push("Ada komentar".to_string());
    }
    if !evidence.is_empty() {
        report.add(
            Level::Privacy,
            "Riwayat perubahan masih tersimpan",
            "Teks yang sudah dihapus atau komentar internal bisa dibaca penerima.",
            evidence,
        );
    }
    if let Some(xml) = read_text(zip, "xl/workbook.xml") {
        let hidden: Vec<String> = tags(&xml)
            .filter(|t| t.name == "sheet")
            .filter(|t| matches!(t.attr("state"), Some("hidden" | "veryHidden")))
            .filter_map(|t| t.attr("name").map(String::from))
            .collect();
        if !hidden.is_empty() {
            report.add(
                Level::Privacy,
                "Ada lembar kerja tersembunyi",
                "Lembar ini tidak terlihat, tetapi isinya tetap ikut terkirim.",
                hidden,
            );
        }
    }
}

fn macros(report: &mut Report, code: &str, source: &str, place: &str) {
    report.add(
        Level::Warning,
        at("Dokumen berisi makro", place),
        "Makro adalah program kecil di dalam dokumen. Jangan tekan \"Aktifkan Konten\" kecuali \
         kamu memercayai pengirimnya.",
        [source],
    );
    if code.is_empty() {
        report.limit("Kode makronya tidak bisa dibaca.");
        return;
    }
    let where_ = if place.is_empty() { "di dalam makro" } else { place };
    script::scan(report, code, Lang::Vbs, where_);
    let lower = code.to_lowercase();
    let auto: Vec<&str> = AUTO_MACROS
        .into_iter()
        .filter(|m| lower.lines().any(|l| l.contains("sub ") && l.contains(m)))
        .collect();
    let active: Vec<&str> = [
        "shell", "createobject", "getobject", "urldownloadtofile", "callbyname", "createthread",
        "virtualalloc", "environ",
    ]
    .into_iter()
    .filter(|w| lower.contains(w))
    .collect();
    if !auto.is_empty() && !active.is_empty() {
        report.add(
            Level::Danger,
            at("Makro berjalan otomatis dan bisa menjalankan program", place),
            "Begitu makro diizinkan, perintahnya langsung bekerja tanpa bertanya lagi.",
            [
                format!("Berjalan sendiri lewat: {}", auto.join(", ")),
                format!("Memakai: {}", active.join(", ")),
            ],
        );
    } else if !auto.is_empty() {
        report.add(
            Level::Warning,
            at("Makro berjalan otomatis", place),
            "Makro ini bekerja sendiri begitu dokumen dibuka dan makro diizinkan.",
            auto,
        );
    }
    if place.is_empty() {
        report.block("Kode makro", code, 80);
    }
}

fn excel4<S: AsRef<str>>(report: &mut Report, evidence: Vec<S>, place: &str) {
    report.add(
        Level::Danger,
        at("Berisi makro Excel 4.0", place),
        "Jenis makro lama ini hampir tidak dipakai lagi secara wajar, tetapi disukai pembuat \
         virus karena sulit dideteksi.",
        evidence,
    );
}

/// Tautan keluar yang dibuka Office sendiri saat dokumen dimuat.
fn relations(report: &mut Report, xml: &str, place: &str) {
    for t in tags(xml).filter(|t| t.name == "relationship") {
        if !t.attr("targetmode").is_some_and(|m| m.eq_ignore_ascii_case("external")) {
            continue;
        }
        let target = t.attr("target").unwrap_or_default();
        let kind = t.attr("type").unwrap_or_default().rsplit('/').next().unwrap_or_default();
        let lower = target.to_lowercase();
        let remote = lower.contains("://") && !lower.starts_with("file:///")
            || lower.starts_with("\\\\") || lower.starts_with("mhtml:");
        match kind {
            "attachedTemplate" if remote => report.add(
                Level::Danger,
                at("Memuat templat dari internet", place),
                "Dokumen mengambil templat dari alamat lain saat dibuka. Templat itu bisa membawa \
                 makro yang tidak terlihat di sini.",
                [target],
            ),
            "oleObject" | "frame" | "subDocument" if remote => report.add(
                Level::Danger,
                at("Memuat objek dari internet", place),
                "Dokumen mengambil objek aktif dari alamat lain saat dibuka.",
                [target],
            ),
            "image" if remote => report.add(
                Level::Privacy,
                at("Memuat gambar dari internet", place),
                "Pemilik alamat itu bisa tahu kapan dan dari mana dokumen dibuka.",
                [target],
            ),
            "externalLinkPath" | "attachedTemplate" => report.add(
                Level::Info,
                at("Terhubung ke file lain", place),
                "Dokumen merujuk file di luar dirinya.",
                [target],
            ),
            "hyperlink" if place.is_empty() && lower.starts_with("http") => report.add(
                Level::Info,
                "Berisi tautan",
                "Tautan hanya dibuka kalau diklik.",
                [target],
            ),
            _ => {}
        }
    }
}

/// Objek OLE yang ditempel. Paket (Ole10Native) menyimpan file utuh beserta namanya.
fn embedded_object(report: &mut Report, data: &[u8], source: &str, place: &str) {
    let mut shown = source.to_string();
    if let Ok(mut cfb) = CompoundFile::open(std::io::Cursor::new(data)) {
        for path in stream_paths(&cfb) {
            if !path.ends_with("Ole10Native") {
                continue;
            }
            let raw = read_stream(&mut cfb, &path);
            if let Some((name, body)) = ole_package(&raw) {
                super::embedded(report, &name, body, true, "di dalam dokumen");
                shown = format!("File: {name}");
            }
        }
    }
    report.add(
        Level::Warning,
        at("Ada objek tertanam", place),
        "Objek ini bisa berisi file lain. Jangan klik dua kali kalau tidak yakin.",
        [shown],
    );
}

/// Susunan: ukuran, penanda, nama, jalur asal, 8 byte lain, jalur sementara, ukuran, isi.
fn ole_package(raw: &[u8]) -> Option<(String, &[u8])> {
    let text = |from: usize| {
        let len = raw.get(from..)?.iter().take(1024).position(|&b| b == 0)?;
        Some((latin_or_utf8(&raw[from..from + len]), from + len + 1))
    };
    let (name, pos) = text(6)?;
    let (_, pos) = text(pos)?;
    let temp_len = u32le(raw, pos + 4)? as usize;
    let pos = (pos + 8).checked_add(temp_len)?;
    let size = u32le(raw, pos)? as usize;
    let body = raw.get(pos + 4..)?;
    (!name.is_empty()).then(|| (name, &body[..size.min(body.len())]))
}

fn open_document<R: Read + Seek>(
    report: &mut Report,
    zip: &mut ZipArchive<R>,
    names: &[String],
    place: &str,
) {
    if place.is_empty()
        && let Some(meta) = read_text(zip, "meta.xml")
    {
        report.meta_opt("Judul", tag_text(&meta, "dc:title"));
        report.meta_opt("Dibuat (menurut dokumen)", tag_text(&meta, "meta:creation-date").map(|d| fmt_iso(&d)));
        report.meta_opt("Diubah (menurut dokumen)", tag_text(&meta, "dc:date").map(|d| fmt_iso(&d)));
        report.meta_opt("Jumlah revisi", tag_text(&meta, "meta:editing-cycles"));
        report.meta_opt("Aplikasi pembuat", tag_text(&meta, "meta:generator"));
        report.meta_opt("Subjek", tag_text(&meta, "dc:subject"));
        report.meta_opt("Keterangan", tag_text(&meta, "dc:description"));
        report.meta_opt("Kata kunci", tag_text(&meta, "meta:keyword"));
        report.meta_opt("Terakhir dicetak", tag_text(&meta, "meta:print-date").map(|d| fmt_iso(&d)));
        report.meta_opt("Dicetak oleh", tag_text(&meta, "meta:printed-by"));
        let mut rows = xml_rows(&meta);
        for t in tags(&meta).filter(|t| t.name == "meta:document-statistic") {
            rows.extend(t.attrs);
        }
        report.group("Data dokumen (meta.xml)", rows);
        personal(report, tag_text(&meta, "meta:initial-creator"), tag_text(&meta, "dc:creator"), None);
    }
    let modules: Vec<&String> = names
        .iter()
        .filter(|n| (n.starts_with("Basic/") || n.starts_with("Scripts/")) && !n.ends_with('/'))
        .filter(|n| !n.ends_with("script-lc.xml") && !n.ends_with("script-lb.xml"))
        .collect();
    for name in modules {
        let code = read_text(zip, name).map(|c| crate::util::unescape(&c)).unwrap_or_default();
        macros(report, &code, name, place);
    }
}

// ---------------------------------------------------------------------------------------------
// Format lama (OLE)

fn stream_paths<F: Read + Seek>(cfb: &CompoundFile<F>) -> Vec<String> {
    cfb.walk()
        .filter(|e| e.is_stream())
        .take(5000)
        .map(|e| e.path().to_string_lossy().replace('\\', "/"))
        .collect()
}

pub(crate) fn read_stream<F: Read + Seek>(cfb: &mut CompoundFile<F>, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(stream) = cfb.open_stream(path) {
        let _ = stream.take(MAX_ENTRY).read_to_end(&mut out);
    }
    out
}

pub fn ole<F: Read + Seek>(report: &mut Report, reader: F, kind: Kind) -> Outcome {
    let mut cfb = CompoundFile::open(reader).map_err(|e| format!("dokumennya rusak ({e})"))?;
    let paths = stream_paths(&cfb);
    let has = |name: &str| paths.iter().any(|p| p.trim_start_matches('/') == name);

    if has("EncryptedPackage") {
        report.kind = "Dokumen Office terkunci sandi".to_string();
        report.add(
            Level::Info,
            "Dokumen dikunci dengan sandi",
            "Kalau sandinya dikirim di pesan yang sama, waspadalah: cara ini sering dipakai untuk \
             menghindari pemeriksaan antivirus.",
            super::NO_EVIDENCE,
        );
        report.limit_main("Isi dokumen bersandi tidak bisa diperiksa.");
        return Ok(());
    }
    if kind == Kind::Ole {
        report.kind = if has("WordDocument") {
            "Dokumen Word format lama"
        } else if has("Workbook") || has("Book") {
            "Lembar kerja Excel format lama"
        } else if has("PowerPoint Document") {
            "Presentasi PowerPoint format lama"
        } else {
            report.limit_main("Berkas OLE ini bukan jenis dokumen yang dikenali.");
            "Berkas OLE"
        }
        .to_string();
    }

    let summary = properties(&read_stream(&mut cfb, "/\u{5}SummaryInformation"));
    let extra = properties(&read_stream(&mut cfb, "/\u{5}DocumentSummaryInformation"));
    let raw = summary.iter().map(|p| (p, &SUMMARY[..])).chain(extra.iter().map(|p| (p, &DETAILS[..])));
    report.group("Data dokumen", raw.map(|((id, value), names)| {
        let name = names.iter().find(|(i, _)| i == id).map(|(_, n)| n.to_string());
        (name.unwrap_or(format!("Isian nomor {id}")), value.clone())
    }));
    let get = |set: &[(u32, String)], id: u32| {
        set.iter().find(|(i, _)| *i == id).map(|(_, v)| v.clone())
    };
    if kind == Kind::Msi {
        report.meta_opt("Produk", get(&summary, 3));
        report.meta_opt("Pembuat", get(&summary, 4));
        report.meta_opt("Keterangan", get(&summary, 6));
        report.meta_opt("Dibuat (menurut penginstal)", get(&summary, 12));
        report.meta_opt("Aplikasi pembuat", get(&summary, 18));
        return Ok(());
    }
    report.meta_opt("Judul", get(&summary, 2));
    report.meta_opt("Dibuat (menurut dokumen)", get(&summary, 12));
    report.meta_opt("Diubah (menurut dokumen)", get(&summary, 13));
    report.meta_opt("Jumlah revisi", get(&summary, 9));
    report.meta_opt("Jumlah halaman", get(&summary, 14).filter(|p| p != "0"));
    report.meta_opt("Aplikasi pembuat", get(&summary, 18));
    report.meta_opt("Subjek", get(&summary, 3));
    report.meta_opt("Kata kunci", get(&summary, 5));
    report.meta_opt("Komentar", get(&summary, 6));
    report.meta_opt("Templat", get(&summary, 7));
    report.meta_opt("Lama penyuntingan", get(&summary, 10));
    report.meta_opt("Terakhir dicetak", get(&summary, 11));
    report.meta_opt("Jumlah kata", get(&summary, 15).filter(|p| p != "0"));
    report.meta_opt("Kategori", get(&extra, 2));
    report.meta_opt("Manajer", get(&extra, 14));
    personal(report, get(&summary, 4), get(&summary, 8), get(&extra, 15));

    if paths.iter().any(|p| p.to_uppercase().contains("/VBA/") || p.contains("_VBA_PROJECT")) {
        let code = vba_code(&mut cfb);
        macros(report, &code, "Proyek VBA", "");
    }
    for name in ["/Workbook", "/Book"] {
        if has(&name[1..]) {
            let sheets = excel4_sheets(&read_stream(&mut cfb, name));
            if !sheets.is_empty() {
                excel4(report, sheets, "");
            }
        }
    }
    for path in paths.iter().filter(|p| p.ends_with("Ole10Native")) {
        let raw = read_stream(&mut cfb, path);
        let mut shown = clean(path, 100);
        if let Some((name, body)) = ole_package(&raw) {
            super::embedded(report, &name, body, true, "di dalam dokumen");
            shown = format!("File: {name}");
        }
        report.add(
            Level::Warning,
            "Ada objek tertanam",
            "Objek ini bisa berisi file lain. Jangan klik dua kali kalau tidak yakin.",
            [shown],
        );
    }
    Ok(())
}

/// Nama lembar makro 4.0 dari catatan BOUNDSHEET (0x85) di buku kerja biner.
fn excel4_sheets(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let (Some(id), Some(len)) = (u16le(data, pos), u16le(data, pos + 2)) {
        let body = data.get(pos + 4..pos + 4 + len as usize).unwrap_or_default();
        if id == 0x85 && body.len() > 8 && body[5] == 1 {
            let chars = body[6] as usize;
            let raw = &body[8..];
            let name = if body[7] & 1 == 1 {
                utf16le(&raw[..raw.len().min(chars * 2)])
            } else {
                latin_or_utf8(&raw[..raw.len().min(chars)])
            };
            out.push(format!("Lembar makro: {name}"));
        }
        // Daftar lembar selalu berada di bagian awal, sebelum catatan EOF pertama.
        if id == 0x0A {
            break;
        }
        pos += 4 + len as usize;
    }
    out
}

/// Nomor isian ringkasan OLE yang baku.
const SUMMARY: [(u32, &str); 18] = [
    (1, "Nomor pengodean teks"),
    (2, "Judul"),
    (3, "Subjek"),
    (4, "Penulis"),
    (5, "Kata kunci"),
    (6, "Komentar"),
    (7, "Templat"),
    (8, "Terakhir diubah oleh"),
    (9, "Nomor revisi"),
    (10, "Lama penyuntingan"),
    (11, "Terakhir dicetak"),
    (12, "Waktu dibuat"),
    (13, "Waktu disimpan"),
    (14, "Halaman"),
    (15, "Kata"),
    (16, "Huruf"),
    (18, "Aplikasi"),
    (19, "Tingkat perlindungan"),
];
const DETAILS: [(u32, &str); 10] = [
    (1, "Nomor pengodean teks"),
    (2, "Kategori"),
    (3, "Bentuk layar"),
    (4, "Ukuran isi (byte)"),
    (5, "Baris"),
    (6, "Paragraf"),
    (7, "Salindia"),
    (8, "Catatan"),
    (14, "Manajer"),
    (15, "Perusahaan"),
];

/// Baca kumpulan properti OLE menjadi pasangan (nomor, teks).
fn properties(d: &[u8]) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let Some(section) = u32le(d, 44).map(|v| v as usize) else { return out };
    let count = u32le(d, section.saturating_add(4)).unwrap_or(0).min(200) as usize;
    let entry = |i: usize| {
        let at = section + 8 + i * 8;
        Some((u32le(d, at)?, section.checked_add(u32le(d, at + 4)? as usize)?))
    };
    let utf8 = (0..count)
        .filter_map(entry)
        .find(|(id, _)| *id == 1)
        .and_then(|(_, at)| u16le(d, at + 4))
        == Some(65001);
    for (id, at) in (0..count).filter_map(entry) {
        let value = match u32le(d, at).unwrap_or(0) {
            30 => {
                let len = u32le(d, at + 4).unwrap_or(0) as usize;
                let raw = d.get(at + 8..(at + 8).saturating_add(len)).unwrap_or_default();
                let raw = raw.split(|&b| b == 0).next().unwrap_or_default();
                Some(if utf8 { String::from_utf8_lossy(raw).into_owned() } else { latin_or_utf8(raw) })
            }
            31 => {
                let len = u32le(d, at + 4).unwrap_or(0) as usize;
                let end = (at + 8).saturating_add(len.saturating_mul(2));
                Some(utf16le(d.get(at + 8..end).unwrap_or_default()).trim_matches('\0').to_string())
            }
            // Isian 10 adalah lama waktu, bukan tanggal.
            64 if id == 10 => u64le(d, at + 4)
                .map(|v| v / 600_000_000)
                .filter(|m| (1..10_000_000).contains(m))
                .map(|m| format!("{m} menit")),
            64 => u64le(d, at + 4).and_then(fmt_filetime),
            3 => u32le(d, at + 4).map(|v| v.to_string()),
            _ => None,
        };
        if let Some(v) = value.filter(|v| !v.trim().is_empty()) {
            out.push((id, v));
        }
    }
    out
}

/// Kumpulkan kode sumber VBA dari semua modul di dalam berkas OLE.
fn vba_code<F: Read + Seek>(cfb: &mut CompoundFile<F>) -> String {
    let mut code = String::new();
    for path in stream_paths(cfb) {
        if !path.to_uppercase().contains("VBA/") {
            continue;
        }
        let raw = read_stream(cfb, &path);
        // Kode terkompresi selalu dimulai dengan kata "Attribute", didahului 4 byte header.
        let mut from = 0;
        while let Some(p) = find_from(&raw, b"\0Attribut", from) {
            from = p + 9;
            if p >= 3 && raw[p - 3] == 1 {
                let text = latin_or_utf8(&vba_decompress(&raw[p - 3..]));
                for line in text.lines().filter(|l| !l.starts_with("Attribute ")) {
                    code.push_str(line);
                    code.push('\n');
                }
                break;
            }
        }
        if code.len() > 8 * 1024 * 1024 {
            break;
        }
    }
    code.trim().to_string()
}

/// Dekompresi MS-OVBA (varian LZ77 dengan potongan 4096 byte).
fn vba_decompress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 1;
    while let Some(header) = u16le(data, pos) {
        if header >> 12 & 7 != 3 || out.len() as u64 > MAX_ENTRY {
            break;
        }
        let end = (pos + 3 + (header & 0xFFF) as usize).min(data.len());
        pos += 2;
        if header & 0x8000 == 0 {
            out.extend_from_slice(&data[pos.min(end)..end]);
            pos = end;
            continue;
        }
        let chunk = out.len();
        while pos < end {
            let flags = data[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(data[pos]);
                    pos += 1;
                    continue;
                }
                let Some(token) = u16le(data, pos) else { return out };
                pos += 2;
                let written = out.len() - chunk;
                if written == 0 || written > 4096 {
                    return out;
                }
                let bits = (usize::BITS - (written - 1).leading_zeros()).max(4);
                let length = (token & (0xFFFF >> bits)) as usize + 3;
                let offset = (token >> (16 - bits)) as usize + 1;
                if offset > written {
                    return out;
                }
                for _ in 0..length {
                    out.push(out[out.len() - offset]);
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// RTF

/// `{\creatim\yr2024\mo5\dy1\hr10\min20}`
fn rtf_date(text: &str, name: &str) -> Option<String> {
    let at = text.find(&format!("{{\\{name}\\"))?;
    let group = text[at..].split('}').next()?;
    let get = |key: &str| -> Option<u32> {
        group.split('\\').find_map(|w| w.strip_prefix(key)?.trim().parse().ok())
    };
    let (year, month, day) = (get("yr")?, get("mo")?, get("dy")?);
    Some(fmt_date(year.into(), month, day, get("hr").unwrap_or(0), get("min").unwrap_or(0), ""))
}

pub fn rtf(report: &mut Report, data: &[u8]) {
    let text = latin_or_utf8(&data[..data.len().min(MAX_ENTRY as usize)]);
    let field = |name: &str| {
        let at = text.find(&format!("{{\\{name} "))? + name.len() + 3;
        Some(text[at..].split(['}', '{']).next()?.trim().to_string())
    };
    report.meta_opt("Judul", field("title"));
    report.meta_opt("Subjek", field("subject"));
    report.meta_opt("Kata kunci", field("keywords"));
    report.meta_opt("Komentar", field("doccomm"));
    report.meta_opt("Aplikasi pembuat", field("*\\generator").map(|g| g.trim_end_matches(';').to_string()));
    report.meta_opt("Dibuat (menurut dokumen)", rtf_date(&text, "creatim"));
    report.meta_opt("Diubah (menurut dokumen)", rtf_date(&text, "revtim"));
    report.meta_opt("Terakhir dicetak", rtf_date(&text, "printim"));
    personal(report, field("author"), field("operator"), field("company"));

    // Penulis file jahat suka menyelipkan pemisah, jadi dibandingkan tanpa spasi.
    let flat: String =
        text.chars().filter(|c| !c.is_whitespace() && *c != '{' && *c != '}').collect();
    if flat.contains("\\objdata") || flat.contains("\\objocx") {
        report.add(
            Level::Warning,
            "Ada objek tertanam",
            "Objek ini bisa berisi file lain. Jangan klik dua kali kalau tidak yakin.",
            ["Penanda \\objdata di dalam RTF"],
        );
    }
    let lower = flat.to_lowercase();
    if lower.contains("\\objupdate") {
        report.add(
            Level::Danger,
            "Objek tertanam dimuat otomatis",
            "Objek di dokumen ini dibuka sendiri tanpa diklik. Cara ini umum dipakai untuk \
             memanfaatkan celah keamanan Word.",
            ["Penanda \\objupdate"],
        );
    }
    // "Equation.3" dalam heksadesimal: penyunting rumus lama yang celahnya terkenal.
    if lower.contains("equation.3") || lower.contains("4571756174696f6e2e33") {
        report.add(
            Level::Danger,
            "Memakai penyunting rumus lama yang bercelah",
            "Komponen Equation 3.0 sudah dihapus Microsoft karena sering diserang.",
            ["Objek Equation.3"],
        );
    }
    if let Some(p) = lower.find("\\*\\template") {
        let target: String = flat.chars().skip(lower[..p].chars().count() + 11).take(200).collect();
        if target.to_lowercase().starts_with("http") || target.starts_with("\\\\") {
            report.add(
                Level::Danger,
                "Memuat templat dari internet",
                "Dokumen mengambil templat dari alamat lain saat dibuka. Templat itu bisa membawa \
                 makro yang tidak terlihat di sini.",
                [target],
            );
        }
    }
    dde(report, &text.match_indices("\\fldinst").map(|(p, _)| {
        text[p + 8..].chars().take(200).filter(|c| !matches!(c, '{' | '}')).collect::<String>()
    }).collect::<Vec<_>>().join(" "), "");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vba_decompression_matches_the_specification() {
        // Contoh dari MS-OVBA 3.2.2 (tanpa pengulangan) dan 3.2.3 (pengulangan penuh).
        let plain = [
            0x01, 0x19, 0xB0, 0x00, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x00, 0x69,
            0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x00, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
            0x2E,
        ];
        assert_eq!(vba_decompress(&plain), b"abcdefghijklmnopqrstuv.");
        let repeated = [0x01, 0x03, 0xB0, 0x02, 0x61, 0x45, 0x00];
        assert_eq!(vba_decompress(&repeated), [b'a'; 73]);
    }

    #[test]
    fn external_template_is_dangerous_but_links_are_not() {
        let rel = |kind: &str| {
            let mut r = Report::new("x", 1);
            relations(
                &mut r,
                &format!(r#"<Relationship Type="http://s/{kind}" Target="https://a.example/t" TargetMode="External"/>"#),
                "",
            );
            r.findings[0].level
        };
        assert_eq!(rel("attachedTemplate"), Level::Danger);
        assert_eq!(rel("hyperlink"), Level::Info);
        assert_eq!(rel("image"), Level::Privacy);
    }

    #[test]
    fn rtf_with_remote_template() {
        let mut r = Report::new("x", 1);
        rtf(&mut r, br"{\rtf1{\*\template http://a.example/t.dotm}{\info{\author Budi}}}");
        assert!(r.has(Level::Danger), "{:?}", r.findings);
        assert!(r.meta.contains(&("Penulis".into(), "Budi".into())));
    }

    #[test]
    fn rtf_dates_and_custom_properties() {
        let text = r"{\rtf1{\info{\creatim\yr2024\mo5\dy1\hr10\min20}{\*\x}}}";
        assert_eq!(rtf_date(text, "creatim").as_deref(), Some("1 Mei 2024, 10.20"));
        assert_eq!(rtf_date(text, "revtim"), None);
        let xml = r#"<Properties><property name="Nomor"><vt:lpwstr>12/IV</vt:lpwstr></property></Properties>"#;
        assert_eq!(custom_rows(xml), [("Nomor".to_string(), "12/IV".to_string())]);
    }

    #[test]
    fn damaged_properties_do_not_panic() {
        for len in 0..80 {
            properties(&vec![0xFF; len]);
            properties(&vec![0x2C; len]);
            excel4_sheets(&vec![0x85; len]);
            ole_package(&vec![b'a'; len]);
        }
    }
}
