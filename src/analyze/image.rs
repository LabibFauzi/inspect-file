//! Pemeriksa gambar: ukuran, EXIF, GPS, data tersembunyi di akhir, dan skrip dalam SVG.

use std::io::Cursor;

use exif::{Exif, Field, In, Tag, Value};

use super::{Input, xmp};
use crate::detect::hidden_file;
use crate::report::{Level, Report, Row};
use crate::util::{
    find, fmt_date, fmt_iso, fmt_size, inflate, latin_or_utf8, tag_text, tags, thousands, u16le,
    u32be, u32le, utf16le,
};

pub fn analyze(report: &mut Report, input: &Input, format: &str) {
    match imagesize::blob_size(input.data) {
        Ok(s) => report.meta(
            "Dimensi",
            format!("{} x {} piksel", thousands(s.width as u64), thousands(s.height as u64)),
        ),
        Err(_) => report.limit("Dimensi gambar tidak bisa dibaca."),
    }
    if let Ok(exif) = exif::Reader::new().read_from_container(&mut Cursor::new(input.data)) {
        camera(report, &exif);
    }
    match format {
        "PNG" => png_info(report, input.data),
        "JPEG" => jpeg_info(report, input.data),
        "GIF" => gif_info(report, input.data),
        _ => {}
    }
    xmp::iptc(report, input.data);
    xmp::describe(report, input.data);
    let end = match format {
        "JPEG" => jpeg_end(input.data),
        "PNG" => png_chunks(input.data).last().filter(|c| c.0 == b"IEND").map(|c| c.2),
        "GIF" => gif_end(input.data),
        "WebP" => u32le(input.data, 4).map(|n| n as usize + 8),
        "BMP" => u32le(input.data, 2).map(|n| n as usize),
        _ => None,
    };
    match end {
        Some(end) => trailing(report, input, end),
        None if matches!(format, "PNG" | "JPEG" | "GIF") => {
            report.limit("Akhir gambar tidak ditemukan. Filenya mungkin terpotong atau rusak.");
        }
        None => {}
    }
}

/// Nama isian EXIF yang umum. Yang lain memakai keterangan bahasa Inggris dari standarnya.
const EXIF_NAMES: [(Tag, &str); 54] = [
    (Tag::Make, "Merek kamera"),
    (Tag::Model, "Model kamera"),
    (Tag::LensMake, "Merek lensa"),
    (Tag::LensModel, "Model lensa"),
    (Tag::LensSerialNumber, "Nomor seri lensa"),
    (Tag::BodySerialNumber, "Nomor seri kamera"),
    (Tag::CameraOwnerName, "Pemilik kamera"),
    (Tag::Artist, "Pembuat"),
    (Tag::Copyright, "Hak cipta"),
    (Tag::ImageDescription, "Keterangan gambar"),
    (Tag::UserComment, "Komentar"),
    (Tag::Software, "Aplikasi"),
    (Tag::DateTime, "Waktu diubah"),
    (Tag::DateTimeOriginal, "Waktu pengambilan"),
    (Tag::DateTimeDigitized, "Waktu disimpan digital"),
    (Tag::OffsetTime, "Zona waktu diubah"),
    (Tag::OffsetTimeOriginal, "Zona waktu pengambilan"),
    (Tag::OffsetTimeDigitized, "Zona waktu disimpan digital"),
    (Tag::Orientation, "Arah gambar"),
    (Tag::PixelXDimension, "Lebar"),
    (Tag::PixelYDimension, "Tinggi"),
    (Tag::XResolution, "Resolusi mendatar"),
    (Tag::YResolution, "Resolusi tegak"),
    (Tag::ExposureTime, "Kecepatan rana"),
    (Tag::FNumber, "Bukaan"),
    (Tag::PhotographicSensitivity, "ISO"),
    (Tag::ExposureProgram, "Mode pemotretan"),
    (Tag::ExposureBiasValue, "Kompensasi cahaya"),
    (Tag::MeteringMode, "Cara ukur cahaya"),
    (Tag::Flash, "Lampu kilat"),
    (Tag::FocalLength, "Panjang fokus"),
    (Tag::FocalLengthIn35mmFilm, "Panjang fokus setara 35 mm"),
    (Tag::WhiteBalance, "Keseimbangan putih"),
    (Tag::DigitalZoomRatio, "Zum digital"),
    (Tag::SceneCaptureType, "Jenis pemandangan"),
    (Tag::ColorSpace, "Ruang warna"),
    (Tag::ImageUniqueID, "Nomor unik gambar"),
    (Tag::ImageWidth, "Lebar gambar"),
    (Tag::ImageLength, "Tinggi gambar"),
    (Tag::Compression, "Cara pemadatan"),
    (Tag::ResolutionUnit, "Satuan resolusi"),
    (Tag::ExifVersion, "Versi EXIF"),
    (Tag::GPSLatitudeRef, "Sisi lintang GPS"),
    (Tag::GPSLongitudeRef, "Sisi bujur GPS"),
    (Tag::GPSAltitudeRef, "Acuan ketinggian GPS"),
    (Tag::GPSLatitude, "Lintang GPS"),
    (Tag::GPSLongitude, "Bujur GPS"),
    (Tag::GPSAltitude, "Ketinggian GPS"),
    (Tag::GPSDateStamp, "Tanggal GPS (UTC)"),
    (Tag::GPSTimeStamp, "Jam GPS (UTC)"),
    (Tag::GPSImgDirection, "Arah kamera"),
    (Tag::GPSSpeed, "Kecepatan bergerak"),
    (Tag::GPSProcessingMethod, "Sumber lokasi"),
    (Tag::GPSAreaInformation, "Nama daerah"),
];

/// Isi satu isian EXIF dalam bentuk yang bisa dibaca.
fn exif_text(exif: &Exif, field: &Field) -> Option<String> {
    let value = match &field.value {
        Value::Ascii(parts) => {
            parts.iter().map(|p| latin_or_utf8(p)).collect::<Vec<_>>().join(" ")
        }
        // Judul, komentar, dan penulis yang diisi lewat Windows Explorer.
        Value::Byte(raw) if (0x9C9B..=0x9C9F).contains(&field.tag.number()) => utf16le(raw),
        // Teks dengan penanda pengodean sepanjang 8 byte di depannya.
        Value::Undefined(raw, _)
            if matches!(
                field.tag,
                Tag::UserComment | Tag::GPSProcessingMethod | Tag::GPSAreaInformation
            ) =>
        {
            let body = raw.get(8..).unwrap_or_default();
            if raw.starts_with(b"UNICODE") {
                let (even, odd) = body.chunks_exact(2).fold((0, 0), |(e, o), c| {
                    (e + usize::from(c[0] == 0), o + usize::from(c[1] == 0))
                });
                if even > odd { crate::util::utf16be(body) } else { utf16le(body) }
            } else {
                latin_or_utf8(body)
            }
        }
        Value::Undefined(raw, _) if raw.len() > 64 => format!("{} data biner", fmt_size(raw.len() as u64)),
        _ => field.display_value().with_unit(exif).to_string(),
    };
    let value = value.trim_matches(['\0', ' ']).to_string();
    (!value.is_empty()).then_some(value)
}

fn camera(report: &mut Report, exif: &Exif) {
    let text = |tag: Tag| exif_text(exif, exif.get_field(tag, In::PRIMARY)?);
    let windows = |number: u16| text(Tag(exif::Context::Tiff, number));
    let camera = match (text(Tag::Make), text(Tag::Model)) {
        (Some(make), Some(model)) if model.starts_with(&make) => Some(model),
        (Some(make), Some(model)) => Some(format!("{make} {model}")),
        (make, model) => make.or(model),
    };
    report.meta_opt("Kamera", camera);
    report.meta_opt("Lensa", text(Tag::LensModel));
    // EXIF menulis tanggal sebagai 2024:05:01 10:20:30.
    let date = |tag: Tag, zone: Tag| {
        let day = fmt_iso(&text(tag)?.replacen(':', "-", 2));
        Some(text(zone).map_or(day.clone(), |z| format!("{day} (UTC{z})")))
    };
    let taken = date(Tag::DateTimeOriginal, Tag::OffsetTimeOriginal);
    let changed = date(Tag::DateTime, Tag::OffsetTime);
    if taken.is_some() {
        report.meta_opt("Tanggal pengambilan", taken);
        report.meta_opt("Diubah (menurut gambar)", changed);
    } else {
        report.meta_opt("Tanggal pengambilan", changed);
    }
    let settings: Vec<String> = [
        text(Tag::ExposureTime),
        text(Tag::FNumber),
        text(Tag::PhotographicSensitivity).map(|v| format!("ISO {v}")),
        text(Tag::FocalLength),
    ]
    .into_iter()
    .flatten()
    .collect();
    report.meta("Setelan kamera", settings.join(", "));
    report.meta_opt("Aplikasi", text(Tag::Software));
    report.meta_opt("Judul", windows(0x9C9B));
    report.meta_opt("Keterangan", text(Tag::ImageDescription));
    report.meta_opt("Komentar", text(Tag::UserComment).or_else(|| windows(0x9C9C)));
    report.meta_opt("Kata kunci", windows(0x9C9E));
    report.meta_opt("Hak cipta", text(Tag::Copyright));

    for (label, value) in [
        ("Penulis", text(Tag::Artist).or_else(|| windows(0x9C9D))),
        ("Pemilik kamera", text(Tag::CameraOwnerName)),
        ("Nomor seri kamera", text(Tag::BodySerialNumber)),
    ] {
        xmp::identity(report, label, &value.unwrap_or_default());
    }
    if let Some((lat, lon)) = gps(exif) {
        xmp::location(report, lat, lon, "Foto menyimpan lokasi GPS");
        report.meta_opt("Ketinggian", text(Tag::GPSAltitude));
    }

    let rows: Vec<Row> = exif
        .fields()
        .filter_map(|f| {
            let known = EXIF_NAMES.iter().find(|(t, _)| *t == f.tag).map(|(_, n)| n.to_string());
            let name = known.unwrap_or_else(|| match f.tag.number() {
                0x9C9B => "Judul (Windows)".into(),
                0x9C9C => "Komentar (Windows)".into(),
                0x9C9D => "Pembuat (Windows)".into(),
                0x9C9E => "Kata kunci (Windows)".into(),
                0x9C9F => "Subjek (Windows)".into(),
                n => f.tag.description().map_or(format!("Nomor {n:#06x}"), String::from),
            });
            let name = if f.ifd_num == In::PRIMARY { name } else { format!("{name} (gambar mini)") };
            Some((name, exif_text(exif, f)?))
        })
        .collect();
    report.group("Data EXIF", rows);
}

fn gps(exif: &Exif) -> Option<(f64, f64)> {
    let read = |tag: Tag, reference: Tag, negative: u8| {
        let Value::Rational(parts) = &exif.get_field(tag, In::PRIMARY)?.value else { return None };
        let part = |i: usize| parts.get(i).map(|r| r.to_f64()).filter(|v| v.is_finite());
        let degrees = part(0)? + part(1).unwrap_or(0.0) / 60.0 + part(2).unwrap_or(0.0) / 3600.0;
        let sign = match &exif.get_field(reference, In::PRIMARY)?.value {
            Value::Ascii(v) if v.first()?.first() == Some(&negative) => -1.0,
            _ => 1.0,
        };
        Some(degrees * sign)
    };
    let lat = read(Tag::GPSLatitude, Tag::GPSLatitudeRef, b'S')?;
    let lon = read(Tag::GPSLongitude, Tag::GPSLongitudeRef, b'W')?;
    // Titik 0,0 berarti kamera belum mendapat sinyal.
    (lat.abs() <= 90.0 && lon.abs() <= 180.0 && (lat, lon) != (0.0, 0.0)).then_some((lat, lon))
}

/// Potongan PNG: nama, isi, dan posisi akhirnya.
fn png_chunks(d: &[u8]) -> impl Iterator<Item = (&[u8], &[u8], usize)> {
    let mut pos = 8;
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        let len = u32be(d, pos)? as usize;
        let end = pos.checked_add(12)?.checked_add(len)?;
        let chunk = d.get(pos..end)?;
        pos = end;
        done = &chunk[4..8] == b"IEND";
        Some((&chunk[4..8], &chunk[8..8 + len], end))
    })
}

fn png_info(report: &mut Report, d: &[u8]) {
    let mut rows: Vec<Row> = Vec::new();
    let mut evidence = Vec::new();
    for (kind, body, _) in png_chunks(d) {
        match kind {
            b"IHDR" if body.len() >= 10 => {
                let color = match body[9] {
                    0 => "abu-abu",
                    2 => "berwarna",
                    3 => "palet warna",
                    4 => "abu-abu transparan",
                    6 => "berwarna dan transparan",
                    _ => "tidak dikenal",
                };
                report.meta("Warna", format!("{} bit per saluran, {color}", body[8]));
            }
            b"pHYs" if body.get(8) == Some(&1) => {
                let dpi = u32be(body, 0).map(|v| (f64::from(v) * 0.0254).round());
                report.meta_opt("Resolusi", dpi.map(|v| format!("{v} dpi")));
            }
            b"tIME" if body.len() == 7 => {
                let year = i64::from(body[0]) << 8 | i64::from(body[1]);
                let at = |i: usize| u32::from(body[i]);
                report.meta("Diubah (menurut gambar)", fmt_date(year, at(2), at(3), at(4), at(5), " UTC"));
            }
            _ => {}
        }
        let mut parts = body.splitn(2, |&b| b == 0);
        let (Some(key), Some(rest)) = (parts.next(), parts.next()) else { continue };
        let value = match kind {
            b"tEXt" => latin_or_utf8(rest),
            b"zTXt" => latin_or_utf8(&inflate(rest.get(1..).unwrap_or_default(), 64 * 1024)),
            b"iTXt" => {
                // Penanda kompresi, metode, bahasa\0, kunci terjemahan\0, isi.
                let packed = rest.first() == Some(&1);
                let mut fields = rest.get(2..).unwrap_or_default().splitn(3, |&b| b == 0);
                let text = fields.nth(2).unwrap_or_default();
                if packed { latin_or_utf8(&inflate(text, 64 * 1024)) } else { latin_or_utf8(text) }
            }
            _ => continue,
        };
        let key = latin_or_utf8(key);
        if key != "XML:com.adobe.xmp" && !value.trim().is_empty() {
            evidence.push(format!("{key}: {value}"));
            rows.push((key, value));
        }
    }
    let get = |name: &str| rows.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    report.meta_new("Judul", get("Title"));
    report.meta_new("Keterangan", get("Description"));
    report.meta_new("Komentar", get("Comment"));
    report.meta_new("Hak cipta", get("Copyright"));
    report.meta_new("Aplikasi", get("Software"));
    report.meta_new("Dibuat (menurut gambar)", get("Creation Time").map(|d| fmt_iso(&d)));
    // Isian khas pembuat gambar Stable Diffusion dan ComfyUI.
    if get("parameters").is_some() || get("prompt").is_some() && get("workflow").is_some() {
        report.meta_new("Dibuat oleh AI", Some("Ya, perintah pembuatnya masih tersimpan"));
    }
    xmp::identity(report, "Penulis", &get("Author").or_else(|| get("Artist")).unwrap_or_default());
    report.group("Catatan di dalam PNG", rows);
    if !evidence.is_empty() {
        report.add(
            Level::Info,
            "Gambar menyimpan catatan teks",
            "Catatan ini tidak terlihat di gambar, misalnya nama aplikasi atau perintah pembuat \
             gambar AI.",
            evidence,
        );
    }
}

/// Bagian-bagian JPEG sebelum data gambarnya: penanda dan isi.
fn jpeg_parts(d: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut pos = 2;
    std::iter::from_fn(move || {
        while d.get(pos) == Some(&0xFF) && d.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let marker = *d.get(pos + 1).filter(|_| d[pos] == 0xFF)?;
        let len = u16le(d, pos + 2)?.swap_bytes() as usize;
        let body = d.get(pos + 4..pos + 2 + len)?;
        pos += 2 + len;
        (marker != 0xDA).then_some((marker, body))
    })
}

fn jpeg_info(report: &mut Report, d: &[u8]) {
    for (marker, body) in jpeg_parts(d) {
        match marker {
            0xFE => report.meta("Komentar", latin_or_utf8(body)),
            0xE0 if body.starts_with(b"JFIF\0") && body.get(7) == Some(&1) => {
                let dpi = u16le(body, 8).map(u16::swap_bytes).filter(|&v| v > 1);
                report.meta_opt("Resolusi", dpi.map(|v| format!("{v} dpi")));
            }
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF if body.len() >= 6 => {
                let color = match body[5] {
                    1 => "abu-abu",
                    3 => "berwarna",
                    4 => "CMYK (untuk cetak)",
                    _ => "tidak dikenal",
                };
                report.meta("Warna", format!("{} bit per saluran, {color}", body[0]));
                report.meta("Cara simpan", if marker == 0xC2 { "Bertahap" } else { "Biasa" });
            }
            _ => {}
        }
    }
}

fn gif_info(report: &mut Report, d: &[u8]) {
    // Penanda komentar GIF: 21 FE, lalu potongan pertama dengan panjang di depannya.
    if let Some(p) = find(d, b"\x21\xFE")
        && let Some(&len) = d.get(p + 2)
        && let Some(text) = d.get(p + 3..p + 3 + len as usize)
        && let Ok(text) = std::str::from_utf8(text)
        && !text.chars().any(char::is_control)
    {
        report.meta("Komentar", text);
    }
}

/// Keterangan yang ditinggalkan aplikasi gambar vektor di dalam SVG.
pub fn svg_info(report: &mut Report, text: &str) {
    let mut rows: Vec<Row> = Vec::new();
    for t in tags(text).filter(|t| t.name == "svg") {
        for (key, value) in &t.attrs {
            if !key.starts_with("xmlns") {
                rows.push((key.clone(), value.clone()));
            }
        }
    }
    let get = |name: &str| rows.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    report.meta_new("Judul", tag_text(text, "title"));
    report.meta_new("Keterangan", tag_text(text, "desc"));
    report.meta_opt("Nama asli", get("sodipodi:docname"));
    report.meta_opt("Aplikasi pembuat", get("inkscape:version").map(|v| format!("Inkscape {v}")));
    // Illustrator dan CorelDRAW menulis namanya sebagai komentar di awal file.
    let head: String = text.chars().take(3000).collect();
    let comment = head.split("<!--").skip(1).filter_map(|c| c.split("-->").next());
    let made = comment.map(str::trim).find(|c| {
        let c = c.to_lowercase();
        c.contains("generator") || c.contains("creator") || c.contains("created with")
    });
    report.meta_new("Aplikasi pembuat", made);
    if let Some(p) = text.find("inkscape:export-filename=\"") {
        let path = text[p + 26..].split('"').next().unwrap_or_default();
        super::origin_folder(report, path);
    }
    report.group("Data SVG", rows);
    xmp::describe(report, text.as_bytes());
}

fn jpeg_end(d: &[u8]) -> Option<usize> {
    let mut pos = 2;
    loop {
        if *d.get(pos)? != 0xFF {
            return None;
        }
        let marker = *d.get(pos + 1)?;
        match marker {
            0xD9 => return Some(pos + 2),
            0xFF => pos += 1,
            0x01 | 0xD0..=0xD7 => pos += 2,
            _ => {
                pos += 2 + u16le(d, pos + 2)?.swap_bytes() as usize;
                if marker == 0xDA {
                    // Data gambar: maju sampai penanda berikutnya yang sungguhan.
                    while !(*d.get(pos)? == 0xFF && !matches!(d.get(pos + 1)?, 0 | 0xD0..=0xD7)) {
                        pos += 1;
                    }
                }
            }
        }
    }
}

fn gif_end(d: &[u8]) -> Option<usize> {
    let table = |flags: u8| if flags & 0x80 != 0 { 3 << ((flags & 7) + 1) } else { 0 };
    let mut pos = 13 + table(*d.get(10)?);
    let skip_blocks = |mut pos: usize| {
        loop {
            let len = *d.get(pos)? as usize;
            pos += len + 1;
            if len == 0 {
                return Some(pos);
            }
        }
    };
    loop {
        match *d.get(pos)? {
            0x3B => return Some(pos + 1),
            0x21 => pos = skip_blocks(pos + 2)?,
            0x2C => pos = skip_blocks(pos + 11 + table(*d.get(pos + 9)?))?,
            _ => return None,
        }
    }
}

/// Data setelah akhir gambar yang resmi.
fn trailing(report: &mut Report, input: &Input, end: usize) {
    let Some(extra) = input.data.get(end..).filter(|e| e.iter().any(|&b| b != 0)) else { return };
    let size = fmt_size(input.size.saturating_sub(end as u64));
    if let Some(kind) = hidden_file(extra) {
        report.add(
            Level::Danger,
            "Ada file lain yang disembunyikan di belakang gambar",
            "Gambar tetap tampil normal, tetapi membawa file lain yang menempel di belakangnya.",
            [format!("{} berukuran {size}", kind.label())],
        );
        return;
    }
    // Ponsel menyimpan video pendek, foto kedalaman, dan catatan pabrik di sini.
    let head = &extra[..extra.len().min(4096)];
    let tail = &extra[extra.len().saturating_sub(64)..];
    let phone = crate::util::contains(head, b"ftyp")
        || head.starts_with(b"\xFF\xD8\xFF")
        || crate::util::contains(tail, b"SEFT")
        || crate::util::contains(extra, b"MotionPhoto");
    if phone {
        report.add(
            Level::Info,
            "Foto membawa data tambahan dari ponsel",
            "Biasanya video pendek (foto bergerak) atau gambar pendukung dari kamera.",
            [size],
        );
    } else if extra.len() > 32 {
        report.add(
            Level::Warning,
            "Ada data tambahan di akhir gambar",
            "Gambar normal berhenti sebelum bagian ini. Bisa sisa aplikasi, bisa juga data yang \
             sengaja disembunyikan.",
            [size],
        );
    }
}

pub fn svg(report: &mut Report, text: &str, place: &str) {
    let at = |t: &str| if place.is_empty() { t.to_string() } else { format!("{t} ({place})") };
    let mut scripts = Vec::new();
    let mut remote = Vec::new();
    let mut links = Vec::new();
    for t in tags(text) {
        if place.is_empty() && t.name == "svg" {
            let size = t.attr("width").zip(t.attr("height")).map(|(w, h)| format!("{w} x {h}"));
            report.meta_opt("Dimensi", size.or_else(|| t.attr("viewbox").map(String::from)));
        }
        if t.name == "script" || t.name.ends_with(":script") {
            let code = t.attr("href").or(t.attr("xlink:href")).unwrap_or(t.text);
            scripts.push(format!("<script> {}", code.trim().trim_start_matches("<![CDATA[")));
        }
        if matches!(t.name.as_str(), "iframe" | "embed" | "object") {
            scripts.push(format!("<{}> menyisipkan halaman lain", t.name));
        }
        for (key, value) in &t.attrs {
            let v = value.trim().to_lowercase();
            if key.starts_with("on") && key.len() > 3 {
                scripts.push(format!("{key}=\"{value}\""));
            } else if v.starts_with("javascript:") || v.starts_with("data:text/html") {
                scripts.push(format!("{key}=\"{value}\""));
            } else if key == "href" || key == "xlink:href" {
                if v.starts_with("http") && t.name == "a" {
                    links.push(value.clone());
                } else if v.starts_with("http") {
                    remote.push(value.clone());
                }
            }
        }
    }
    if !scripts.is_empty() {
        report.add(
            Level::Danger,
            at("Gambar SVG berisi skrip"),
            "Gambar tidak perlu menjalankan kode. Cara ini umum dipakai untuk membuka halaman \
             masuk palsu saat SVG dibuka di peramban.",
            scripts,
        );
    }
    if !remote.is_empty() {
        report.add(
            Level::Privacy,
            at("Memuat gambar dari internet"),
            "Pemilik alamat itu bisa tahu kapan dan dari mana file ini dibuka.",
            remote,
        );
    }
    if !links.is_empty() {
        report.add(Level::Info, at("Berisi tautan"), "Tautan hanya dibuka kalau diklik.", links);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn png(extra: &[u8]) -> Vec<u8> {
        let mut d = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut chunk = |kind: &[u8], body: &[u8]| {
            d.extend((body.len() as u32).to_be_bytes());
            d.extend(kind);
            d.extend(body);
            d.extend([0; 4]);
        };
        chunk(b"IHDR", &[0, 0, 0, 2, 0, 0, 0, 3, 8, 0, 0, 0, 0]);
        chunk(b"tEXt", b"Software\0Contoh");
        chunk(b"IEND", b"");
        d.extend(extra);
        d
    }

    fn run(data: &[u8], format: &str) -> Report {
        let mut r = Report::new("x", data.len() as u64);
        let input = Input { path: Path::new("x"), name: "x", data, size: data.len() as u64 };
        analyze(&mut r, &input, format);
        r
    }

    #[test]
    fn png_tail() {
        assert!(!run(&png(b""), "PNG").has(Level::Warning));
        assert!(!run(&png(&[0; 100]), "PNG").has(Level::Warning));
        assert!(run(&png(&[7; 100]), "PNG").has(Level::Warning));
        assert!(run(&png(b"PK\x03\x04isi"), "PNG").has(Level::Danger));
        assert!(run(&png(b""), "PNG").meta.contains(&("Dimensi".into(), "2 x 3 piksel".into())));
    }

    #[test]
    fn jpeg_and_gif_end() {
        let jpeg = b"\xFF\xD8\xFF\xE0\x00\x04ab\xFF\xDA\x00\x02\x01\xFF\x00\x02\xFF\xD0\x03\xFF\xD9rest";
        assert_eq!(jpeg_end(jpeg), Some(jpeg.len() - 4));
        let gif = b"GIF89a\x01\0\x01\0\0\0\0\x2C\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3Bzz";
        assert_eq!(gif_end(gif), Some(gif.len() - 2));
        assert_eq!(jpeg_end(b"\xFF\xD8\xFF"), None);
    }

    #[test]
    fn svg_scripts() {
        let check = |s: &str| {
            let mut r = Report::new("x", 1);
            svg(&mut r, s, "");
            r.has(Level::Danger)
        };
        assert!(check("<svg><script>alert(1)</script></svg>"));
        assert!(check("<svg onload='x()'/>"));
        assert!(!check("<svg width='1' height='2'><path d='M0'/><a href='https://a.b'/></svg>"));
    }
}
