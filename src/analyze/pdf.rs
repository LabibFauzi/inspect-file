//! Pemeriksa PDF. Bagian yang dipadatkan dibuka seperlunya, tanpa menggambar halamannya.

use super::{MAX_ENTRY, NO_EVIDENCE, xmp};
use crate::detect::{self, Family, detect, ext_family, extension};
use crate::report::{Level, Report, Row};
use crate::util::{
    contains, find, find_from, fmt_date, inflate, latin_or_utf8, rfind, thousands, url_host,
    utf16be, utf16le,
};

/// Total data hasil ekstrak untuk satu PDF.
const MAX_INFLATED: usize = 96 * 1024 * 1024;

pub fn analyze(report: &mut Report, data: &[u8], place: &str) {
    let at = |t: &str| if place.is_empty() { t.to_string() } else { format!("{t} ({place})") };
    let doc = Skeleton::read(report, data, place);
    let body = &doc.body;

    if place.is_empty() {
        let version = find(&data[..data.len().min(1024)], b"%PDF-").and_then(|p| data.get(p + 5..p + 8));
        report.meta_opt("Versi PDF", version.map(latin_or_utf8));
        if let Some(pages) = doc.pages() {
            report.meta("Jumlah halaman", thousands(pages));
        }
    }

    let encrypted = doc.has("/Encrypt");
    if encrypted {
        report.limit_main(at("Isi PDF ini dienkripsi, jadi skrip dan metadata di dalamnya bisa luput"));
    } else if place.is_empty() {
        metadata(report, &doc);
    }

    let js = doc.has("/JavaScript") || doc.has("/JS");
    let auto = doc.has("/OpenAction") || doc.has("/AA");
    if js {
        let mut evidence = doc.scripts(data);
        if evidence.is_empty() {
            evidence.push("Penanda /JavaScript ditemukan".to_string());
        }
        let (level, meaning) = if auto {
            (
                Level::Danger,
                "Skripnya bisa berjalan sendiri saat PDF dibuka. Sebagian formulir resmi juga \
                 begini, jadi pastikan asalnya.",
            )
        } else {
            (Level::Warning, "PDF biasa jarang membutuhkan skrip, kecuali formulir isian.")
        };
        report.add(level, at("PDF berisi JavaScript"), meaning, evidence);
    } else if doc.has("/AA") {
        report.add(
            Level::Warning,
            at("PDF punya aksi otomatis"),
            "Ada tindakan yang berjalan tanpa diklik, misalnya saat halaman dibuka.",
            NO_EVIDENCE,
        );
    }
    if doc.hidden_names {
        report.add(
            Level::Danger,
            at("Nama perintah PDF disamarkan"),
            "Kata kunci seperti JavaScript ditulis dengan kode supaya lolos dari pemeriksaan.",
            NO_EVIDENCE,
        );
    }
    if doc.has("/Launch") {
        let commands: Vec<String> =
            doc.positions("/Launch").filter_map(|p| doc.dict_text(p, &["/F", "/P"])).collect();
        report.add(
            Level::Danger,
            at("PDF mencoba menjalankan program"),
            "Perintah Launch membuka program atau file lain di komputermu.",
            commands,
        );
    }
    if doc.has("/SubmitForm") {
        report.add(
            Level::Warning,
            at("Formulir mengirim isian ke internet"),
            "Data yang kamu ketik di PDF ini bisa dikirim ke alamat lain.",
            NO_EVIDENCE,
        );
    }
    if doc.has("/RichMedia") || doc.has("/3D") {
        report.add(
            Level::Info,
            at("Berisi media interaktif"),
            "Video, suara, atau model 3D disisipkan di dalam PDF.",
            NO_EVIDENCE,
        );
    }
    attachments(report, &doc, place);

    let mut links: Vec<String> = Vec::new();
    for p in doc.positions("/URI") {
        if let Some(url) = string_at(body, p + 4) {
            let url = url_host(&url).map_or(url.clone(), |_| url);
            if !links.contains(&url) {
                links.push(url);
            }
        }
    }
    if !links.is_empty() {
        report.add(Level::Info, at("Berisi tautan"), "Tautan hanya dibuka kalau diklik.", links);
    }
}

fn metadata(report: &mut Report, doc: &Skeleton) {
    let info = doc
        .info()
        .or_else(|| {
            let known = ["/Producer", "/CreationDate", "/Author", "/Creator"];
            doc.dict_around(known.iter().find_map(|k| doc.positions(k).last())?)
        })
        .unwrap_or_default();
    let get = |key: &str| {
        name_positions(info, key.as_bytes())
            .find_map(|p| string_at(info, p + key.len()))
            .filter(|v| !v.trim().is_empty())
    };
    let xmp_text = |name: &str| {
        // XMP menyimpan nilai langsung di tag atau di dalam rdf:li.
        let start = doc.xmp.find(&format!("<{name}"))?;
        let part = &doc.xmp[start..];
        let part = &part[..part.find(&format!("</{name}"))?];
        let mut out = String::new();
        let mut inside = false;
        for c in part.chars() {
            match c {
                '<' => inside = true,
                '>' => inside = false,
                c if !inside => out.push(c),
                _ => {}
            }
        }
        let out = crate::util::unescape(out.trim());
        (!out.is_empty()).then_some(out)
    };
    report.meta_opt("Judul", get("/Title").or_else(|| xmp_text("dc:title")));
    report.meta_opt("Dibuat (menurut dokumen)", get("/CreationDate").map(|d| pdf_date(&d)));
    report.meta_opt("Diubah (menurut dokumen)", get("/ModDate").map(|d| pdf_date(&d)));
    report.meta_opt("Aplikasi pembuat", get("/Creator").or_else(|| xmp_text("xmp:CreatorTool")));
    report.meta_opt("Pengolah PDF", get("/Producer").or_else(|| xmp_text("pdf:Producer")));
    report.meta_opt("Subjek", get("/Subject"));
    report.meta_opt("Kata kunci", get("/Keywords"));
    if let Some(author) = get("/Author").or_else(|| xmp_text("dc:creator")) {
        xmp::identity(report, "Penulis", &author);
    }
    report.meta_opt("Ukuran halaman", doc.page_size());
    let fonts = doc.fonts();
    report.meta("Huruf yang dipakai", fonts.join(", "));
    report.group("Data PDF", info_rows(info));
    if !doc.xmp.is_empty() {
        xmp::apply(report, &doc.xmp);
    }
}

/// Semua isian teks di kamus Info, termasuk yang dibuat sendiri oleh aplikasinya.
fn info_rows(info: &[u8]) -> Vec<Row> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(p) = find_from(info, b"/", pos) {
        let len = info[p + 1..].iter().take_while(|&&b| !is_delimiter(b)).count();
        pos = p + 1 + len;
        let Some(value) = string_at(info, pos) else { continue };
        let name = latin_or_utf8(&info[p + 1..pos]);
        let name = match name.as_str() {
            "Title" => "Judul",
            "Author" => "Penulis",
            "Subject" => "Subjek",
            "Keywords" => "Kata kunci",
            "Creator" => "Aplikasi pembuat",
            "Producer" => "Pengolah PDF",
            "CreationDate" => "Waktu dibuat",
            "ModDate" => "Waktu diubah",
            "Company" => "Perusahaan",
            other => other,
        };
        out.push((name.to_string(), value));
        if out.len() >= 200 {
            break;
        }
    }
    out
}

fn attachments(report: &mut Report, doc: &Skeleton, place: &str) {
    let at = |t: &str| if place.is_empty() { t.to_string() } else { format!("{t} ({place})") };
    let mut names: Vec<String> = Vec::new();
    for p in doc.positions("/EF") {
        if let Some(name) = doc.dict_text(p, &["/UF", "/F"])
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    let present = doc.has("/EmbeddedFile") || doc.has("/EmbeddedFiles") || !names.is_empty();
    if !present && doc.attached.is_empty() {
        return;
    }
    let runnable: Vec<&String> =
        names.iter().filter(|n| detect::is_runnable_ext(&extension(n))).collect();
    for name in &names {
        detect::check_name(report, name, "lampiran PDF");
    }
    let programs: Vec<&String> = doc.attached.iter().collect();
    if !runnable.is_empty() || !programs.is_empty() {
        report.add(
            Level::Danger,
            at("PDF membawa lampiran berupa program"),
            "Lampiran ini bisa menjalankan perintah kalau dibuka.",
            runnable.into_iter().chain(programs),
        );
        return;
    }
    // Faktur elektronik resmi sering melampirkan data XML.
    let harmless = !names.is_empty()
        && names.iter().all(|n| {
            matches!(ext_family(&extension(n)), Some(Family::Text | Family::Image | Family::Pdf))
        });
    let level = if harmless { Level::Info } else { Level::Warning };
    report.add(
        level,
        at("PDF membawa lampiran"),
        "Ada file lain yang disimpan di dalam PDF ini.",
        names,
    );
}

/// Isi PDF tanpa data gambar dan huruf, ditambah objek yang tadinya dipadatkan.
struct Skeleton {
    /// Struktur dokumen dengan nama yang sudah dikembalikan dari kode `#xx`.
    body: Vec<u8>,
    xmp: String,
    hidden_names: bool,
    /// Lampiran yang isinya ternyata bisa dijalankan.
    attached: Vec<String>,
}

impl Skeleton {
    fn read(report: &mut Report, data: &[u8], place: &str) -> Self {
        let mut body = Vec::new();
        let mut xmp = String::new();
        let mut attached = Vec::new();
        let mut inflated = 0usize;
        let mut pos = 0;
        while let Some(p) = find_from(data, b"stream", pos) {
            let start = match (data.get(p + 6), data.get(p + 7)) {
                (Some(b'\r'), Some(b'\n')) => p + 8,
                (Some(b'\n' | b'\r'), _) => p + 7,
                _ => 0,
            };
            if start == 0 || !data[pos..p].trim_ascii_end().ends_with(b">>") {
                body.extend_from_slice(&data[pos..p + 6]);
                pos = p + 6;
                continue;
            }
            let end = find_from(data, b"endstream", start).unwrap_or(data.len());
            let head = &data[pos..p];
            let dict = decode_names(&head[rfind_near(head, b"obj")..]);
            body.extend_from_slice(head);
            body.push(b'\n');
            let raw = &data[start..end];
            let flate = contains(&dict, b"/FlateDecode") || contains(&dict, b"/Fl ");
            let useful = contains(&dict, b"/ObjStm");
            let file = has_name(&dict, b"/EmbeddedFile");
            let meta = contains(&dict, b"/Metadata") && contains(&dict, b"/XML");
            if useful || file || meta {
                let room = (MAX_INFLATED.saturating_sub(inflated) as u64).min(MAX_ENTRY);
                let content = if flate { inflate(raw, room) } else { raw.to_vec() };
                inflated += content.len();
                if inflated >= MAX_INFLATED {
                    report.limit("PDF ini terlalu padat, jadi sebagian objeknya tidak dibuka.");
                }
                if useful {
                    body.extend_from_slice(&content);
                    body.push(b'\n');
                } else if meta {
                    xmp = String::from_utf8_lossy(&content).into_owned();
                } else {
                    let kind = detect(&content, "");
                    if kind.runs_when_opened() {
                        attached.push(format!("Isi lampiran: {}", kind.label()));
                    }
                }
            }
            pos = end;
        }
        body.extend_from_slice(&data[pos..]);
        let clean = decode_names(&body);
        let risky: [&[u8]; 5] = [b"/JavaScript", b"/JS", b"/OpenAction", b"/Launch", b"/EmbeddedFile"];
        let count = |d: &[u8]| risky.iter().map(|n| name_positions(d, n).count()).sum::<usize>();
        let hidden_names = clean.len() != body.len() && count(&clean) > count(&body);
        let _ = place;
        Skeleton { body: clean, xmp, hidden_names, attached }
    }

    fn has(&self, name: &str) -> bool {
        has_name(&self.body, name.as_bytes())
    }

    fn positions<'a>(&'a self, name: &'a str) -> impl Iterator<Item = usize> + 'a {
        name_positions(&self.body, name.as_bytes()).take(5000)
    }

    fn pages(&self) -> Option<u64> {
        let from_tree = self
            .positions("/Pages")
            .take(200)
            .filter_map(|p| self.dict_around(p))
            .filter(|d| has_name(d, b"/Kids"))
            .filter_map(|d| {
                let p = name_positions(d, b"/Count").next()?;
                number_at(d, p + 6)
            })
            .max();
        from_tree.or_else(|| {
            let n = self.positions("/Page").filter(|&p| self.body[..p].trim_ascii_end().ends_with(b"/Type")).count();
            (n > 0).then_some(n as u64)
        })
    }

    /// Kamus `<< ... >>` terdalam yang memuat posisi ini.
    fn dict_around(&self, pos: usize) -> Option<&[u8]> {
        const REACH: usize = 64 * 1024;
        let d = &self.body;
        let mut depth = 0;
        let mut i = pos;
        let start = loop {
            i = i.checked_sub(1)?;
            if pos - i > REACH {
                return None;
            }
            match d.get(i..i + 2)? {
                b">>" => {
                    depth += 1;
                    i = i.checked_sub(1)?;
                }
                b"<<" if depth == 0 => break i,
                b"<<" => {
                    depth -= 1;
                    i = i.checked_sub(1)?;
                }
                _ => {}
            }
        };
        depth = 0;
        i = pos;
        while i + 1 < d.len() && i - pos < REACH {
            match &d[i..i + 2] {
                b"<<" => {
                    depth += 1;
                    i += 2;
                }
                b">>" if depth == 0 => return Some(&d[start..i + 2]),
                b">>" => {
                    depth -= 1;
                    i += 2;
                }
                _ => i += 1,
            }
        }
        None
    }

    /// Kamus Info yang ditunjuk bagian penutup PDF.
    fn info(&self) -> Option<&[u8]> {
        let id = self.positions("/Info").filter_map(|p| number_at(&self.body, p + 5)).last()?;
        // Versi terakhir yang berlaku kalau PDF pernah diubah.
        let marker = format!("{id} 0 obj");
        let mut end = self.body.len();
        let at = loop {
            let p = rfind(&self.body[..end], marker.as_bytes())?;
            if p == 0 || !self.body[p - 1].is_ascii_digit() {
                break p + marker.len();
            }
            end = p;
        };
        let open = find_from(&self.body, b"<<", at).filter(|p| p - at < 16)?;
        self.dict_around(open + 2)
    }

    /// Ukuran kertas dari `/MediaBox` pertama, dalam milimeter.
    fn page_size(&self) -> Option<String> {
        let at = self.positions("/MediaBox").next()? + 9;
        let rest = self.body.get(at..)?.trim_ascii_start().strip_prefix(b"[")?;
        let inside = &rest[..rest.iter().take(200).position(|&b| b == b']')?];
        let v: Vec<f64> = std::str::from_utf8(inside)
            .ok()?
            .split_whitespace()
            .filter_map(|n| n.parse().ok())
            .collect();
        let [left, bottom, right, top] = v[..] else { return None };
        let mm = |points: f64| (points.abs() * 25.4 / 72.0).round();
        let (w, h) = (mm(right - left), mm(top - bottom));
        let near = |a: f64, b: f64| (w.min(h) - a).abs() <= 2.0 && (w.max(h) - b).abs() <= 2.0;
        let name = if near(210.0, 297.0) {
            " (A4)"
        } else if near(148.0, 210.0) {
            " (A5)"
        } else if near(297.0, 420.0) {
            " (A3)"
        } else if near(216.0, 279.0) {
            " (Letter)"
        } else if near(216.0, 356.0) {
            " (Legal)"
        } else {
            ""
        };
        (w > 0.0 && h > 0.0 && w < 1e6 && h < 1e6).then(|| format!("{w} x {h} mm{name}"))
    }

    fn fonts(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for p in self.positions("/BaseFont") {
            let Some(rest) = self.body.get(p + 9..).map(<[u8]>::trim_ascii_start) else { continue };
            let Some(rest) = rest.strip_prefix(b"/") else { continue };
            let len = rest.iter().take(100).take_while(|&&b| !is_delimiter(b)).count();
            let name = latin_or_utf8(&rest[..len]);
            // Huruf yang disisipkan sebagian diawali enam huruf acak: ABCDEF+Arial.
            let name = name.split_once('+').map_or(name.clone(), |(_, n)| n.to_string());
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
            if out.len() == 20 {
                break;
            }
        }
        out
    }

    fn dict_text(&self, pos: usize, keys: &[&str]) -> Option<String> {
        let dict = self.dict_around(pos)?;
        keys.iter().find_map(|k| {
            name_positions(dict, k.as_bytes()).find_map(|p| string_at(dict, p + k.len()))
        })
    }

    /// Potongan kode JavaScript, baik yang tertulis langsung maupun di objek lain.
    fn scripts(&self, data: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        for p in self.positions("/JS").take(20) {
            let code = string_at(&self.body, p + 3).or_else(|| {
                let id = number_at(&self.body, p + 3)?;
                let marker = format!("\n{id} 0 obj");
                let at = find(data, marker.as_bytes())?;
                let end = find_from(data, b"endobj", at)?;
                let object = &data[at..end];
                let s = find(object, b"stream")? + 6;
                let raw = object.get(s..)?;
                let raw = raw.strip_prefix(b"\r\n").or_else(|| raw.strip_prefix(b"\n")).unwrap_or(raw);
                let plain = inflate(raw, 64 * 1024);
                Some(latin_or_utf8(if plain.is_empty() { raw } else { &plain }))
            });
            if let Some(code) = code.filter(|c| !c.trim().is_empty()) {
                out.push(format!("Kode: {}", code.chars().take(200).collect::<String>()));
            }
        }
        out
    }
}

/// Awal kamus objek: setelah kata kunci terakhir, atau 4 KB terakhir.
fn rfind_near(head: &[u8], key: &[u8]) -> usize {
    let from = head.len().saturating_sub(4096);
    rfind(&head[from..], key).map_or(from, |p| from + p)
}

/// Kembalikan `/J#61vaScript` menjadi `/JavaScript`.
fn decode_names(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len());
    let mut in_name = false;
    let mut i = 0;
    while i < d.len() {
        let b = d[i];
        if b == b'/' {
            in_name = true;
        } else if is_delimiter(b) {
            in_name = false;
        }
        if in_name && b == b'#' {
            let hex = d.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

fn is_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0 || b"()<>[]{}/%".contains(&b)
}

fn name_positions<'a>(d: &'a [u8], name: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut from = 0;
    std::iter::from_fn(move || {
        loop {
            let p = find_from(d, name, from)?;
            from = p + name.len();
            if d.get(from).is_none_or(|&b| is_delimiter(b)) {
                return Some(p);
            }
        }
    })
}

fn has_name(d: &[u8], name: &[u8]) -> bool {
    name_positions(d, name).next().is_some()
}

fn number_at(d: &[u8], pos: usize) -> Option<u64> {
    let rest = d.get(pos..)?.trim_ascii_start();
    let len = rest.iter().take(12).take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&rest[..len]).ok()?.parse().ok()
}

/// String PDF pada posisi ini: `(teks)` atau `<heksadesimal>`.
fn string_at(d: &[u8], pos: usize) -> Option<String> {
    let rest = d.get(pos..)?.trim_ascii_start();
    let rest = &rest[..rest.len().min(64 * 1024)];
    let mut out = Vec::new();
    match rest.first()? {
        b'(' => {
            let mut depth = 0;
            let mut i = 0;
            while let Some(&b) = rest.get(i) {
                i += 1;
                match b {
                    b'(' => {
                        depth += 1;
                        if depth > 1 {
                            out.push(b);
                        }
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        out.push(b);
                    }
                    b'\\' => {
                        let c = *rest.get(i)?;
                        i += 1;
                        match c {
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            b'b' | b'f' | b'\n' => {}
                            b'0'..=b'7' => {
                                let mut v = u32::from(c - b'0');
                                for _ in 0..2 {
                                    match rest.get(i) {
                                        Some(&o @ b'0'..=b'7') => {
                                            v = v * 8 + u32::from(o - b'0');
                                            i += 1;
                                        }
                                        _ => break,
                                    }
                                }
                                out.push(v as u8);
                            }
                            c => out.push(c),
                        }
                    }
                    b => out.push(b),
                }
            }
        }
        b'<' if rest.get(1) != Some(&b'<') => {
            let digits: Vec<u8> = rest[1..]
                .iter()
                .take_while(|&&b| b != b'>')
                .filter_map(|&b| (b as char).to_digit(16).map(|v| v as u8))
                .collect();
            out.extend(digits.chunks(2).map(|c| c[0] << 4 | c.get(1).unwrap_or(&0)));
        }
        _ => return None,
    }
    Some(if let Some(w) = out.strip_prefix(b"\xFE\xFF") {
        utf16be(w)
    } else if let Some(w) = out.strip_prefix(b"\xFF\xFE") {
        utf16le(w)
    } else {
        latin_or_utf8(out.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&out))
    })
}

/// `D:20240501102030+07'00'`
fn pdf_date(text: &str) -> String {
    let d = text.trim_start_matches("D:");
    let num = |a: usize, b: usize| d.get(a..b).and_then(|s| s.parse::<u32>().ok());
    match (num(0, 4), num(4, 6), num(6, 8)) {
        (Some(y), Some(m @ 1..=12), Some(day)) => {
            let zone = d.get(14..17).filter(|z| z.starts_with(['+', '-']));
            let zone = zone.map(|z| format!(" (UTC{z})")).unwrap_or_default();
            fmt_date(y.into(), m, day, num(8, 10).unwrap_or(0), num(10, 12).unwrap_or(0), &zone)
        }
        _ => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn run(data: &[u8]) -> Report {
        let mut r = Report::new("x.pdf", 1);
        analyze(&mut r, data, "");
        r.sort();
        r
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn plain_document() {
        let r = run(b"%PDF-1.4\n1 0 obj <</Type/Pages/Kids[2 0 R]/Count 3>> endobj\n\
            4 0 obj <</Author (Budi \\(IT\\))/Producer<FEFF00410042>/CreationDate(D:20240501102030+07'00')>> endobj\n\
            5 0 obj <</Type/Catalog/OpenAction[2 0 R/Fit]>> endobj");
        assert!(!r.has(Level::Danger) && !r.has(Level::Warning), "{:?}", r.findings);
        let get = |k: &str| r.meta.iter().find(|(l, _)| l == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Jumlah halaman"), Some("3"));
        assert_eq!(get("Penulis"), Some("Budi (IT)"));
        assert_eq!(get("Pengolah PDF"), Some("AB"));
        assert_eq!(get("Dibuat (menurut dokumen)"), Some("1 Mei 2024, 10.20 (UTC+07)"));
    }

    #[test]
    fn every_info_entry_is_listed() {
        let r = run(b"%PDF-1.4\n14 0 obj <</Creator(salah)>> endobj\n\
            4 0 obj <</Creator(Word)/NomorSurat(12/IV)>> endobj\n\
            5 0 obj <</Type/Page/MediaBox[0 0 595.3 841.9]>> endobj\n\
            6 0 obj <</Type/Font/BaseFont/ABCDEF+Arial>> endobj trailer <</Info 4 0 R>>");
        let get = |k: &str| r.meta.iter().find(|(l, _)| l == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Aplikasi pembuat"), Some("Word"));
        assert_eq!(get("Ukuran halaman"), Some("210 x 297 mm (A4)"));
        assert_eq!(get("Huruf yang dipakai"), Some("Arial"));
        assert!(r.groups[0].rows.contains(&("NomorSurat".into(), "12/IV".into())));
    }

    #[test]
    fn script_inside_object_stream_is_found() {
        let mut d = b"%PDF-1.5\n1 0 obj <</Type/ObjStm/Filter/FlateDecode>>\nstream\n".to_vec();
        d.extend(zlib(b"<</OpenAction<</S/JavaScript/JS(app.alert\\('hai'\\))>>>>"));
        d.extend(b"\nendstream endobj");
        let r = run(&d);
        assert_eq!(r.findings[0].level, Level::Danger);
        assert_eq!(r.findings[0].evidence, ["Kode: app.alert('hai')"]);
    }

    #[test]
    fn disguised_names_and_launch() {
        let r = run(b"%PDF-1.4\n1 0 obj <</S/J#61vaScript/JS(x)>> endobj");
        assert!(r.findings.iter().any(|f| f.title.contains("disamarkan")));
        let r = run(b"%PDF-1.4\n1 0 obj <</S/Launch/Win<</F(cmd.exe)>>>> endobj");
        assert!(r.has(Level::Danger));
    }

    #[test]
    fn words_in_page_text_are_not_commands() {
        let r = run(b"%PDF-1.4\n1 0 obj <<>>\nstream\n(/JavaScript /Launch) Tj\nendstream endobj");
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }

    #[test]
    fn attachments_by_type() {
        let level = |name: &str| {
            run(format!("%PDF-1.7\n1 0 obj <</Type/Filespec/F({name})/EF<</F 2 0 R>>>> endobj").as_bytes())
                .findings[0].level
        };
        assert_eq!(level("data.xml"), Level::Info);
        assert_eq!(level("buka.docm"), Level::Warning);
        assert_eq!(level("setup.exe"), Level::Danger);
    }
}
