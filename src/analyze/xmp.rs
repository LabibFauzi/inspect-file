//! Pembaca XMP dan IPTC, dua cara umum aplikasi menitipkan keterangan di dalam gambar, video,
//! dan dokumen.

use crate::report::{Level, Report, Row};
use crate::util::{find, find_from, fmt_iso, latin_or_utf8, tags, u16le, u32be, unescape};

/// Nama XMP yang umum dengan artinya. Yang lain ditampilkan dengan nama aslinya.
const NAMES: [(&str, &str); 44] = [
    ("dc:title", "Judul"),
    ("dc:creator", "Pembuat"),
    ("dc:description", "Keterangan"),
    ("dc:subject", "Kata kunci"),
    ("dc:rights", "Hak cipta"),
    ("dc:publisher", "Penerbit"),
    ("dc:language", "Bahasa"),
    ("dc:format", "Format"),
    ("xmp:creatortool", "Aplikasi pembuat"),
    ("xmp:createdate", "Waktu dibuat"),
    ("xmp:modifydate", "Waktu diubah"),
    ("xmp:metadatadate", "Waktu keterangan diubah"),
    ("xmp:rating", "Peringkat"),
    ("xmp:label", "Label"),
    ("xmprights:owner", "Pemilik hak"),
    ("xmprights:usageterms", "Syarat pemakaian"),
    ("xmprights:webstatement", "Alamat syarat pemakaian"),
    ("xmpmm:documentid", "Nomor dokumen"),
    ("xmpmm:instanceid", "Nomor simpanan"),
    ("xmpmm:originaldocumentid", "Nomor dokumen asli"),
    ("stevt:action", "Riwayat: tindakan"),
    ("stevt:when", "Riwayat: waktu"),
    ("stevt:softwareagent", "Riwayat: aplikasi"),
    ("stevt:changed", "Riwayat: bagian yang diubah"),
    ("photoshop:datecreated", "Tanggal karya dibuat"),
    ("photoshop:city", "Kota"),
    ("photoshop:state", "Provinsi"),
    ("photoshop:country", "Negara"),
    ("photoshop:headline", "Tajuk"),
    ("photoshop:credit", "Kredit"),
    ("photoshop:source", "Sumber"),
    ("photoshop:instructions", "Petunjuk"),
    ("photoshop:authorsposition", "Jabatan pembuat"),
    ("photoshop:captionwriter", "Penulis keterangan"),
    ("iptc4xmpcore:location", "Lokasi"),
    ("iptc4xmpcore:countrycode", "Kode negara"),
    ("iptc4xmpext:digitalsourcetype", "Jenis sumber digital"),
    ("exif:gpslatitude", "Lintang GPS"),
    ("exif:gpslongitude", "Bujur GPS"),
    ("exif:gpsaltitude", "Ketinggian GPS"),
    ("pdf:producer", "Pengolah PDF"),
    ("pdf:keywords", "Kata kunci PDF"),
    ("tiff:make", "Merek kamera"),
    ("tiff:model", "Model kamera"),
];

/// Cari paket XMP di dalam data biner apa pun.
pub fn packet(data: &[u8]) -> Option<String> {
    let (start, close): (usize, &[u8]) = match find(data, b"<x:xmpmeta") {
        Some(p) => (p, b"</x:xmpmeta>"),
        None => (find(data, b"<rdf:RDF")?, b"</rdf:RDF>"),
    };
    let end = find_from(data, close, start)?.min(start + 4 * 1024 * 1024);
    Some(String::from_utf8_lossy(&data[start..end]).into_owned())
}

/// Semua isian XMP dengan nama aslinya (huruf kecil).
pub fn rows(xml: &str) -> Vec<Row> {
    let mut out = Vec::new();
    let mut owner = String::new();
    for t in tags(xml).take(20_000) {
        let wrapper = t.name.starts_with("rdf:") || t.name.starts_with("x:");
        if !wrapper {
            owner = t.name.clone();
        }
        for (key, value) in &t.attrs {
            let technical = key.starts_with("xmlns") || key.starts_with("rdf:")
                || key.starts_with("xml:") || key.starts_with("x:");
            if !technical {
                out.push((key.clone(), value.clone()));
            }
        }
        let text = unescape(t.text);
        if !text.trim().is_empty() && !owner.is_empty() {
            out.push((owner.clone(), text.trim().to_string()));
        }
        if out.len() >= 2000 {
            break;
        }
    }
    out
}

/// Cari XMP di `data`, lalu masukkan ke laporan.
pub fn describe(report: &mut Report, data: &[u8]) {
    if let Some(xml) = packet(data) {
        apply(report, &xml);
    }
}

pub fn apply(report: &mut Report, xml: &str) {
    let rows = rows(xml);
    let all = |name: &str| {
        let values: Vec<&str> =
            rows.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect();
        (!values.is_empty()).then(|| values.join(", "))
    };
    let one = |name: &str| rows.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    report.meta_new("Judul", one("dc:title"));
    report.meta_new("Keterangan", one("dc:description"));
    report.meta_new("Kata kunci", all("dc:subject"));
    report.meta_new("Hak cipta", one("dc:rights"));
    let made = one("photoshop:datecreated").or_else(|| one("xmp:createdate"));
    if !report.has_meta("Tanggal pengambilan") && !report.has_meta("Dibuat (menurut dokumen)") {
        report.meta_new("Dibuat (menurut gambar)", made.map(|d| fmt_iso(&d)));
    }
    if !report.has_meta("Aplikasi") {
        report.meta_new("Aplikasi pembuat", one("xmp:creatortool"));
    }
    if one("iptc4xmpext:digitalsourcetype").is_some_and(|v| v.contains("lgorithmicMedia")) {
        report.meta_new("Dibuat oleh AI", Some("Ya, menurut catatan di dalam file"));
    }
    if let Some(author) = all("dc:creator") {
        identity(report, "Penulis", &author);
    }
    place(report, [
        one("iptc4xmpcore:location"),
        one("photoshop:city"),
        one("photoshop:state"),
        one("photoshop:country"),
    ]);
    if !report.has_meta("Lokasi GPS") {
        let point = one("exif:gpslatitude")
            .and_then(|v| coordinate(&v))
            .zip(one("exif:gpslongitude").and_then(|v| coordinate(&v)));
        if let Some((lat, lon)) = point {
            location(report, lat, lon, "File menyimpan lokasi GPS");
        }
    }
    report.group("Data XMP", rows.into_iter().map(|(k, v)| {
        let name = NAMES.iter().find(|(n, _)| *n == k).map(|(_, label)| label.to_string());
        (name.unwrap_or(k), v)
    }));
}

/// Catat titik GPS beserta tautan petanya. Tautannya tidak dibuka sendiri.
pub fn location(report: &mut Report, lat: f64, lon: f64, title: &str) {
    if lat.abs() > 90.0 || lon.abs() > 180.0 || (lat, lon) == (0.0, 0.0) {
        return;
    }
    let point = format!("{lat:.6}, {lon:.6}");
    report.meta("Lokasi GPS", &point);
    report.meta("Tautan peta", format!("https://www.google.com/maps?q={lat:.6},{lon:.6}"));
    report.add(
        Level::Privacy,
        title,
        "Siapa pun yang menerima file ini bisa tahu tempat pembuatannya.",
        [point],
    );
}

fn place(report: &mut Report, parts: [Option<String>; 4]) {
    let parts: Vec<String> = parts.into_iter().flatten().filter(|p| !p.trim().is_empty()).collect();
    if !parts.is_empty() {
        report.meta_new("Tempat", Some(parts.join(", ")));
    }
}

pub fn identity(report: &mut Report, label: &str, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    report.meta_new(label, Some(value));
    report.add(
        Level::Privacy,
        "Menyimpan nama pembuatnya",
        "Keterangan ini bisa menghubungkan file dengan orang atau alatnya.",
        [format!("{label}: {value}")],
    );
}

/// Koordinat XMP: `6,12.5S` (derajat dan menit) atau `6,12,30S` (dengan detik).
fn coordinate(text: &str) -> Option<f64> {
    let text = text.trim();
    let sign = match text.chars().last()? {
        'S' | 's' | 'W' | 'w' => -1.0,
        'N' | 'n' | 'E' | 'e' => 1.0,
        _ => return None,
    };
    let mut value = 0.0;
    let mut unit = 1.0;
    for part in text[..text.len() - 1].split(',').take(3) {
        value += part.trim().parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)? / unit;
        unit *= 60.0;
    }
    Some(value * sign)
}

/// Isian IPTC-IIM dari blok Photoshop (8BIM 0x0404) di dalam gambar.
pub fn iptc(report: &mut Report, data: &[u8]) {
    let mut rows: Vec<Row> = Vec::new();
    let mut from = 0;
    while let Some(p) = find_from(data, b"8BIM\x04\x04", from) {
        from = p + 6;
        // Nama blok berpanjang genap, lalu ukuran 4 byte.
        let Some(name) = data.get(from).map(|&n| (n as usize + 2) & !1) else { break };
        let Some(size) = u32be(data, from + name) else { break };
        let start = from + name + 4;
        let body = &data[start.min(data.len())..start.saturating_add(size as usize).min(data.len())];
        rows.extend(records(body));
        if rows.len() > 500 {
            break;
        }
    }
    let get = |name: &str| rows.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    report.meta_new("Judul", get("Judul").or_else(|| get("Tajuk")));
    report.meta_new("Keterangan", get("Keterangan"));
    report.meta_new("Hak cipta", get("Hak cipta"));
    if let Some(author) = get("Pembuat") {
        identity(report, "Penulis", &author);
    }
    place(report, [get("Lokasi"), get("Kota"), get("Provinsi"), get("Negara")]);
    report.group("Data IPTC", rows);
}

fn records(d: &[u8]) -> Vec<Row> {
    let mut out = Vec::new();
    let mut pos = 0;
    while d.get(pos) == Some(&0x1C) {
        let (Some(&record), Some(&id)) = (d.get(pos + 1), d.get(pos + 2)) else { break };
        let Some(len) = u16le(d, pos + 3).map(|v| v.swap_bytes() as usize) else { break };
        let Some(body) = d.get(pos + 5..pos + 5 + len) else { break };
        pos += 5 + len;
        let name = match (record, id) {
            (2, 5) => "Judul",
            (2, 15) => "Kategori",
            (2, 25) => "Kata kunci",
            (2, 40) => "Petunjuk",
            (2, 55) => "Tanggal dibuat",
            (2, 60) => "Jam dibuat",
            (2, 65) => "Aplikasi",
            (2, 80) => "Pembuat",
            (2, 85) => "Jabatan pembuat",
            (2, 90) => "Kota",
            (2, 92) => "Lokasi",
            (2, 95) => "Provinsi",
            (2, 101) => "Negara",
            (2, 105) => "Tajuk",
            (2, 110) => "Kredit",
            (2, 115) => "Sumber",
            (2, 116) => "Hak cipta",
            (2, 118) => "Kontak",
            (2, 120) => "Keterangan",
            (2, 122) => "Penulis keterangan",
            _ => continue,
        };
        out.push((name.to_string(), latin_or_utf8(body)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(r: &'a Report, label: &str) -> Option<&'a str> {
        r.meta.iter().find(|(l, _)| l == label).map(|(_, v)| v.as_str())
    }

    #[test]
    fn xmp_attributes_lists_and_places() {
        let xml = r#"..<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description rdf:about=""
            xmp:CreatorTool="Lightroom" xmp:CreateDate="2024-05-01T10:20:30+07:00"
            exif:GPSLatitude="6,12.0S" exif:GPSLongitude="106,49.0E">
            <dc:creator><rdf:Seq><rdf:li>Budi &amp; Ani</rdf:li></rdf:Seq></dc:creator>
            <photoshop:City>Bandung</photoshop:City><photoshop:Country>Indonesia</photoshop:Country>
            <khusus:Kode>42</khusus:Kode></rdf:Description></rdf:RDF></x:xmpmeta>.."#;
        let mut r = Report::new("a", 1);
        describe(&mut r, xml.as_bytes());
        assert_eq!(get(&r, "Penulis"), Some("Budi & Ani"));
        assert_eq!(get(&r, "Aplikasi pembuat"), Some("Lightroom"));
        assert_eq!(get(&r, "Tempat"), Some("Bandung, Indonesia"));
        assert_eq!(get(&r, "Lokasi GPS"), Some("-6.200000, 106.816667"));
        assert_eq!(get(&r, "Dibuat (menurut gambar)"), Some("1 Mei 2024, 10.20"));
        assert!(r.groups[0].rows.contains(&("khusus:kode".into(), "42".into())));
    }

    #[test]
    fn iptc_records() {
        let mut body = Vec::new();
        for (id, text) in [(80u8, "Siti"), (90, "Medan"), (101, "Indonesia")] {
            body.extend([0x1C, 2, id, 0, text.len() as u8]);
            body.extend(text.as_bytes());
        }
        let mut d = b"Photoshop 3.0\x008BIM\x04\x04\0\0".to_vec();
        d.extend((body.len() as u32).to_be_bytes());
        d.extend(&body);
        let mut r = Report::new("a", 1);
        iptc(&mut r, &d);
        assert_eq!(get(&r, "Penulis"), Some("Siti"));
        assert_eq!(get(&r, "Tempat"), Some("Medan, Indonesia"));
        for len in 0..d.len() {
            iptc(&mut r, &d[..len]);
        }
    }

    #[test]
    fn odd_coordinates_are_ignored() {
        assert_eq!(coordinate("6,30S"), Some(-6.5));
        assert_eq!(coordinate("6,30,36N"), Some(6.51));
        for bad in ["", "S", "x,1N", "6,30", "-6,1S", "é"] {
            assert_eq!(coordinate(bad), None, "{bad}");
        }
    }
}
