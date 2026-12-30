//! Pemeriksa audio dan video. Yang dibaca hanya keterangannya, medianya tidak diputar.

use std::io::{Read, Seek, SeekFrom};
use std::time::Duration;

use lofty::prelude::*;
use lofty::probe::Probe;
use lofty::tag::ItemValue;

use super::{Input, Outcome, xmp};
use crate::report::{Report, Row};
use crate::util::{
    find, find_from, fmt_duration, fmt_filetime, fmt_iso, fmt_size, fmt_unix, latin_or_utf8, u16le,
    u32be, u32le, u64be, u64le, utf16le,
};

pub fn audio(report: &mut Report, input: &Input) -> Outcome {
    let file = Probe::new(input.open()?)
        .guess_file_type()
        .map_err(|e| e.to_string())?
        .read()
        .map_err(|e| format!("susunan audionya tidak terbaca ({e})"))?;
    if let Some(tag) = file.primary_tag().or_else(|| file.first_tag()) {
        report.meta_opt("Judul", tag.title());
        report.meta_opt("Artis", tag.artist());
        report.meta_opt("Album", tag.album());
        report.meta_opt("Genre", tag.genre());
        report.meta_opt("Tanggal rilis", tag.date().map(|d| d.to_string()));
        report.meta_opt("Nomor lagu", tag.track().map(|n| n.to_string()));
        report.meta_opt("Komentar", tag.comment());
        for (label, key) in [
            ("Artis album", ItemKey::AlbumArtist),
            ("Pencipta lagu", ItemKey::Composer),
            ("Penerbit", ItemKey::Publisher),
            ("Hak cipta", ItemKey::CopyrightMessage),
            ("Aplikasi", ItemKey::EncoderSoftware),
            ("Direkam", ItemKey::RecordingDate),
        ] {
            report.meta_opt(label, tag.get_string(key));
        }
        if !tag.pictures().is_empty() {
            report.meta("Gambar sampul", format!("{} gambar", tag.pictures().len()));
        }
    }
    for tag in file.tags() {
        let kind = tag.tag_type();
        let rows: Vec<Row> = tag
            .items()
            .map(|item| {
                let name = item.key().map_key(kind).map_or(format!("{:?}", item.key()), String::from);
                let value = match item.value() {
                    ItemValue::Text(t) | ItemValue::Locator(t) => t.clone(),
                    ItemValue::Binary(b) => format!("{} data biner", fmt_size(b.len() as u64)),
                };
                (name, value)
            })
            .collect();
        report.group(&format!("Data audio ({kind:?})"), rows);
    }
    broadcast_wave(report, input.data);
    xmp::describe(report, input.data);
    let p = file.properties();
    if !p.duration().is_zero() {
        report.meta("Durasi", fmt_duration(p.duration()));
    }
    report.meta_opt("Laju bit", p.audio_bitrate().map(|b| format!("{b} kbps")));
    report.meta_opt("Laju sampel", p.sample_rate().map(|r| format!("{r} Hz")));
    report.meta_opt("Saluran", p.channels().map(|c| match c {
        1 => "Mono".to_string(),
        2 => "Stereo".to_string(),
        n => format!("{n} saluran"),
    }));
    // Rekaman suara ponsel berformat M4A juga bisa menyimpan waktu dan lokasi.
    if let Ok(moov) = read_moov(input) {
        movie(report, &moov);
    }
    Ok(())
}

/// Bagian `bext` di WAV: ditulis alat perekam suara, lengkap dengan waktu perekaman.
fn broadcast_wave(report: &mut Report, d: &[u8]) {
    if !d.starts_with(b"RIFF") {
        return;
    }
    let Some(p) = find(&d[..d.len().min(1 << 20)], b"bext") else { return };
    let text = |from: usize, len: usize| {
        let raw = d.get(p + 8 + from..p + 8 + from + len).unwrap_or_default();
        latin_or_utf8(raw.split(|&b| b == 0).next().unwrap_or_default())
    };
    report.meta_new("Keterangan", Some(text(0, 256)));
    report.meta_new("Model perangkat", Some(text(256, 32)));
    let when = format!("{}T{}", text(320, 10).replace([':', '/', '_', '.'], "-"), text(330, 8));
    if when.len() > 10 {
        report.meta_new("Tanggal perekaman", Some(fmt_iso(&when)));
    }
}

pub fn mp4(report: &mut Report, input: &Input) -> Outcome {
    let brand = input.data.get(8..12).map(latin_or_utf8);
    let moov = read_moov(input)?;
    movie(report, &moov);
    report.meta_opt("Varian berkas", brand);
    xmp::describe(report, input.data);
    Ok(())
}

/// Nama kotak MP4 dan kunci QuickTime yang umum. Kolom terakhir: nama di ringkasan.
const MOVIE_NAMES: [(&str, &str); 38] = [
    ("\u{A9}nam", "Judul"),
    ("com.apple.quicktime.title", "Judul"),
    ("\u{A9}ART", "Artis"),
    ("com.apple.quicktime.artist", "Artis"),
    ("com.apple.quicktime.author", "Penulis"),
    ("\u{A9}aut", "Penulis"),
    ("aART", "Artis album"),
    ("\u{A9}alb", "Album"),
    ("\u{A9}gen", "Genre"),
    ("\u{A9}wrt", "Pencipta lagu"),
    ("\u{A9}day", "Tanggal rilis"),
    ("\u{A9}too", "Aplikasi"),
    ("\u{A9}swr", "Aplikasi"),
    ("com.apple.quicktime.software", "Aplikasi"),
    ("\u{A9}mak", "Merek perangkat"),
    ("com.apple.quicktime.make", "Merek perangkat"),
    ("com.android.manufacturer", "Merek perangkat"),
    ("\u{A9}mod", "Model perangkat"),
    ("com.apple.quicktime.model", "Model perangkat"),
    ("com.android.model", "Model perangkat"),
    ("com.android.version", "Versi Android"),
    ("com.android.capture.fps", "Gambar per detik saat merekam"),
    ("\u{A9}cmt", "Komentar"),
    ("com.apple.quicktime.comment", "Komentar"),
    ("\u{A9}des", "Keterangan"),
    ("desc", "Keterangan"),
    ("ldes", "Keterangan panjang"),
    ("com.apple.quicktime.description", "Keterangan"),
    ("cprt", "Hak cipta"),
    ("\u{A9}cpy", "Hak cipta"),
    ("com.apple.quicktime.copyright", "Hak cipta"),
    ("com.apple.quicktime.creationdate", "Tanggal perekaman"),
    ("\u{A9}xyz", "Lokasi"),
    ("com.apple.quicktime.location.ISO6709", "Lokasi"),
    ("com.apple.quicktime.location.name", "Nama tempat"),
    ("\u{A9}lyr", "Lirik"),
    ("tvsh", "Acara"),
    ("purl", "Alamat asal"),
];

/// Keterangan dari kotak `moov`, dipakai video maupun rekaman suara M4A.
fn movie(report: &mut Report, moov: &[u8]) {
    let mut raw: Vec<Row> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    let (mut size, mut length, mut created) = (None, None, None);
    let mut codecs: Vec<String> = Vec::new();
    walk(moov, 0, &mut |kind, body| match kind {
        b"mvhd" => {
            let wide = body.first() == Some(&1);
            let (made, scale, count) = if wide {
                (u64be(body, 4), u32be(body, 20), u64be(body, 24))
            } else {
                (u32be(body, 4).map(u64::from), u32be(body, 12), u32be(body, 16).map(u64::from))
            };
            if let (Some(scale @ 1..), Some(count)) = (scale, count) {
                length = Some(count / u64::from(scale));
            }
            // Dihitung dari tahun 1904; nol berarti tidak diisi.
            let unix = made.and_then(|c| i64::try_from(c).ok()).map(|c| c.saturating_sub(2_082_844_800));
            created = unix.filter(|&u| u > 0).and_then(fmt_unix);
        }
        b"tkhd" => {
            let n = body.len();
            if let (Some(w @ 1..), Some(h @ 1..)) =
                (u32be(body, n.wrapping_sub(8)), u32be(body, n.wrapping_sub(4)))
            {
                size = size.or(Some((w >> 16, h >> 16)));
            }
        }
        b"stsd" => {
            if let Some(code) = body.get(12..16) {
                let name = codec_name(&latin_or_utf8(code));
                if !codecs.contains(&name) {
                    codecs.push(name);
                }
            }
        }
        b"keys" => {
            let mut pos = 8;
            while let Some(len) = u32be(body, pos).map(|v| v as usize).filter(|&v| v >= 8) {
                let Some(name) = body.get(pos + 8..pos.saturating_add(len)) else { break };
                keys.push(latin_or_utf8(name));
                pos += len;
            }
        }
        // Isi daftar QuickTime: namanya berupa nomor urut di kotak `keys`.
        [0, 0, _, _] => {
            let index = u32be(kind, 0).unwrap_or(0) as usize;
            if let (Some(name), Some(value)) = (index.checked_sub(1).and_then(|i| keys.get(i)), item_value(body)) {
                raw.push((name.clone(), value));
            }
        }
        [0xA9, ..] | b"cprt" | b"desc" | b"ldes" | b"aART" | b"tvsh" | b"purl" => {
            let name: String = kind.iter().map(|&b| b as char).collect();
            raw.extend(item_value(body).map(|v| (name, v)));
        }
        _ => {}
    });
    report.meta_new("Durasi", length.filter(|&s| s > 0).map(|s| fmt_duration(Duration::from_secs(s))));
    report.meta_new("Dimensi", size.map(|(w, h)| format!("{w} x {h} piksel")));
    report.meta_new("Kodek", Some(codecs.join(", ")).filter(|c| !c.is_empty()));
    for (key, value) in &raw {
        let Some((_, label)) = MOVIE_NAMES.iter().find(|(k, _)| k == key) else { continue };
        match *label {
            "Lokasi" => {}
            "Nama tempat" => report.meta_new("Tempat", Some(value)),
            "Tanggal perekaman" => report.meta_new(label, Some(fmt_iso(value))),
            "Penulis" => xmp::identity(report, label, value),
            _ => report.meta_new(label, Some(value)),
        }
    }
    report.meta_new("Tanggal perekaman", created);
    if !location(report, moov) {
        location_3gpp(report, moov);
    }
    report.group("Data video dan suara", raw.into_iter().map(|(key, value)| {
        let label = MOVIE_NAMES.iter().find(|(k, _)| *k == key).map(|(_, l)| l.to_string());
        (label.unwrap_or(key), value)
    }));
}

fn codec_name(code: &str) -> String {
    match code.trim() {
        "avc1" | "avc3" => "H.264",
        "hvc1" | "hev1" => "H.265 (HEVC)",
        "av01" => "AV1",
        "vp08" => "VP8",
        "vp09" => "VP9",
        "mp4v" => "MPEG-4",
        "mp4a" => "AAC",
        "alac" => "Apple Lossless",
        "samr" => "AMR",
        "ac-3" => "Dolby Digital",
        "ec-3" => "Dolby Digital Plus",
        "Opus" => "Opus",
        "apcn" | "apch" | "apcs" | "apco" => "Apple ProRes",
        "text" | "tx3g" => "teks",
        other => other,
    }
    .to_string()
}

/// Cari kotak `moov` yang berisi semua keterangan. Letaknya sering di akhir file.
fn read_moov(input: &Input) -> Result<Vec<u8>, String> {
    let mut file = input.open()?;
    let mut pos = 0u64;
    for _ in 0..10_000 {
        let mut head = [0u8; 16];
        if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut head[..8]).is_err() {
            break;
        }
        let mut size = u64::from(u32be(&head, 0).unwrap_or(0));
        let mut skip = 8;
        if size == 1 {
            file.read_exact(&mut head[8..]).map_err(|e| e.to_string())?;
            size = u64be(&head, 8).unwrap_or(0);
            skip = 16;
        } else if size == 0 {
            size = input.size - pos;
        }
        if size < skip {
            break;
        }
        if &head[4..8] == b"moov" {
            let mut body = Vec::new();
            file.take((size - skip).min(super::MAX_ENTRY))
                .read_to_end(&mut body)
                .map_err(|e| e.to_string())?;
            return Ok(body);
        }
        pos = pos.checked_add(size).ok_or("ukuran bagiannya tidak wajar")?;
    }
    Err("bagian keterangan video tidak ditemukan".into())
}

/// Telusuri kotak MP4 bertingkat.
fn walk(d: &[u8], depth: u8, found: &mut dyn FnMut(&[u8], &[u8])) {
    let mut pos = 0;
    while let (Some(size), Some(kind)) = (u32be(d, pos), d.get(pos + 4..pos + 8)) {
        let end = if size == 0 { d.len() } else { pos.saturating_add(size as usize) };
        let Some(body) = d.get(pos + 8..end) else { break };
        found(kind, body);
        if depth < 8 {
            match kind {
                b"trak" | b"mdia" | b"minf" | b"stbl" | b"udta" | b"ilst" => walk(body, depth + 1, found),
                // Versi QuickTime tidak memakai 4 byte versi di depan.
                b"meta" if body.get(4..8) == Some(b"hdlr") => walk(body, depth + 1, found),
                b"meta" => walk(body.get(4..).unwrap_or_default(), depth + 1, found),
                _ => {}
            }
        }
        pos = end;
    }
}

/// Isi bergaya iTunes (`data` di dalamnya) atau QuickTime (panjang dan bahasa di depan).
fn item_value(body: &[u8]) -> Option<String> {
    let text = if body.get(4..8) == Some(b"data") {
        let value = body.get(16..)?;
        match u32be(body, 8)? {
            // Angka bertanda atau tidak, paling panjang 8 byte.
            21 | 22 if value.len() <= 8 => {
                value.iter().fold(0u64, |a, &b| a << 8 | u64::from(b)).to_string()
            }
            23 => f32::from_bits(u32be(value, 0)?).to_string(),
            13 | 14 | 27 => format!("gambar {}", fmt_size(value.len() as u64)),
            _ => latin_or_utf8(value),
        }
    } else {
        latin_or_utf8(body.get(4..)?)
    };
    Some(text.trim_matches('\0').to_string()).filter(|t| !t.is_empty())
}

/// Lokasi ISO 6709 seperti `+06.2000-106.8166/`, dipakai Android dan iPhone.
fn iso6709(d: &[u8]) -> Option<(f64, f64)> {
    let part = |from: usize| -> Option<(f64, usize)> {
        let rest = d.get(from..)?;
        if !matches!(rest.first()?, b'+' | b'-') {
            return None;
        }
        let len = 1 + rest[1..].iter().take(16).take_while(|b| b.is_ascii_digit() || **b == b'.').count();
        let text = std::str::from_utf8(&rest[..len]).ok()?;
        (len > 4 && text.contains('.')).then(|| text.parse().ok())?.map(|v| (v, from + len))
    };
    (0..d.len()).find_map(|i| {
        let (lat, next) = part(i)?;
        let (lon, _) = part(next)?;
        (lat.abs() <= 90.0 && lon.abs() <= 180.0 && (lat, lon) != (0.0, 0.0)).then_some((lat, lon))
    })
}

fn location(report: &mut Report, moov: &[u8]) -> bool {
    if find(moov, b"\xA9xyz").is_none() && find(moov, b"ISO6709").is_none() {
        return false;
    }
    let place = iso6709(moov);
    if let Some(place) = place {
        report_location(report, place);
    }
    place.is_some()
}

/// MKV dan WMV menyimpan lokasi sebagai isian teks biasa.
fn location_in_rows(report: &mut Report, rows: &[Row]) {
    let place = rows
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
        .find_map(|(_, value)| iso6709(value.as_bytes()));
    if let Some(place) = place {
        report_location(report, place);
    }
}

/// Kotak `loci` milik 3GPP: nama tempat, lalu bujur dan lintang sebagai pecahan 16.16.
fn location_3gpp(report: &mut Report, moov: &[u8]) {
    let mut found = None;
    walk(moov, 0, &mut |kind, body| {
        if kind == b"loci" {
            let name = body.get(6..).and_then(|b| b.iter().position(|&c| c == 0));
            let number = |at: usize| u32be(body, at).map(|v| f64::from(v as i32) / 65536.0);
            found = name.and_then(|n| Some((number(6 + n + 6)?, number(6 + n + 2)?)));
        }
    });
    if let Some(place) = found.filter(|p| *p != (0.0, 0.0) && p.0.abs() <= 90.0) {
        report_location(report, place);
    }
}

fn report_location(report: &mut Report, (lat, lon): (f64, f64)) {
    xmp::location(report, lat, lon, "Rekaman menyimpan lokasi GPS");
}

/// Elemen EBML: nomor, isi, dan posisi berikutnya.
fn ebml(d: &[u8], pos: usize) -> Option<(u32, &[u8], usize)> {
    let first = *d.get(pos)?;
    let id_len = first.leading_zeros() as usize + 1;
    if id_len > 4 {
        return None;
    }
    let id = d.get(pos..pos + id_len)?.iter().fold(0u32, |a, &b| a << 8 | u32::from(b));
    let at = pos + id_len;
    let lead = *d.get(at)?;
    let size_len = lead.leading_zeros() as usize + 1;
    if size_len > 8 {
        return None;
    }
    let raw = d.get(at..at + size_len)?;
    let mask = 0xFFu32 >> size_len;
    let size = raw[1..].iter().fold(u64::from(u32::from(lead) & mask), |a, &b| a << 8 | u64::from(b));
    let start = at + size_len;
    // Semua bit satu berarti ukurannya tidak diketahui (siaran langsung).
    let unknown = size == (1u64 << (7 * size_len)) - 1;
    let end = if unknown { d.len() } else { start.saturating_add(usize::try_from(size).ok()?).min(d.len()) };
    Some((id, d.get(start..end)?, end))
}

fn elements(d: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        let (id, body, next) = ebml(d, pos)?;
        if next <= pos {
            return None;
        }
        pos = next;
        Some((id, body))
    })
}

pub fn mkv(report: &mut Report, data: &[u8]) -> Outcome {
    let segment = elements(data).find(|(id, _)| *id == 0x1853_8067).map(|(_, b)| b);
    let info = segment
        .and_then(|s| elements(s).take(1000).find(|(id, _)| *id == 0x1549_A966))
        .map(|(_, b)| b)
        .ok_or("bagian keterangan video tidak ditemukan")?;
    let uint = |b: &[u8]| b.iter().take(8).fold(0u64, |a, &x| a << 8 | u64::from(x));
    let mut scale = 1_000_000;
    let mut duration = None;
    for (id, body) in elements(info) {
        match id {
            0x2A_D7B1 => scale = uint(body),
            0x4489 => {
                duration = match body.len() {
                    4 => u32be(body, 0).map(|v| f64::from(f32::from_bits(v))),
                    8 => u64be(body, 0).map(f64::from_bits),
                    _ => None,
                }
            }
            0x7BA9 => report.meta("Judul", latin_or_utf8(body)),
            0x5741 => report.meta("Aplikasi", latin_or_utf8(body)),
            0x4D80 => report.meta("Pustaka pembuat", latin_or_utf8(body)),
            0x7384 => report.meta("Nama asli", latin_or_utf8(body)),
            // Nanodetik sejak 1 Januari 2001.
            0x4461 => {
                let secs = u64be(body, 0).map(|v| v as i64 / 1_000_000_000 + 978_307_200);
                report.meta_opt("Tanggal perekaman", secs.and_then(fmt_unix));
            }
            _ => {}
        }
    }
    let mut codecs = Vec::new();
    let mut raw = Vec::new();
    for (id, body) in segment.into_iter().flat_map(|s| elements(s).take(5000)) {
        match id {
            0x1654_AE6B => {
                for (_, track) in elements(body).filter(|(id, _)| *id == 0xAE).take(100) {
                    for (id, body) in elements(track) {
                        match id {
                            0x86 => codecs.push(latin_or_utf8(body)),
                            0xE0 => {
                                let get = |n: u32| elements(body).find(|(id, _)| *id == n).map(|(_, b)| uint(b));
                                let size = get(0xB0).zip(get(0xBA));
                                report.meta_new("Dimensi", size.map(|(w, h)| format!("{w} x {h} piksel")));
                            }
                            _ => {}
                        }
                    }
                }
            }
            // Tags > Tag > SimpleTag > nama dan teks.
            0x1254_C367 => {
                for (_, tag) in elements(body).filter(|(id, _)| *id == 0x7373).take(200) {
                    for (_, simple) in elements(tag).filter(|(id, _)| *id == 0x67C8).take(200) {
                        let get = |n: u32| elements(simple).find(|(id, _)| *id == n).map(|(_, b)| latin_or_utf8(b));
                        raw.extend(get(0x45A3).zip(get(0x4487)));
                    }
                }
            }
            _ => {}
        }
    }
    codecs.dedup();
    report.meta("Kodek", codecs.join(", "));
    let get = |name: &str| raw.iter().find(|(k, _): &&Row| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone());
    report.meta_new("Artis", get("ARTIST"));
    report.meta_new("Komentar", get("COMMENT").or_else(|| get("DESCRIPTION")));
    report.meta_new("Alamat asal", get("PURL"));
    location_in_rows(report, &raw);
    report.group("Data video dan suara", raw);
    let seconds = duration.map(|d| d * scale as f64 / 1e9).filter(|s| (0.0..1e9).contains(s));
    report.meta_opt("Durasi", seconds.map(|s| fmt_duration(Duration::from_secs_f64(s))));
    Ok(())
}

pub fn other_video(report: &mut Report, input: &Input, format: &str) -> Outcome {
    if format == "AVI" && avi(report, input.data) || asf(report, input.data) {
        return Ok(());
    }
    report.limit(format!(
        "Keterangan di dalam video {format} ({}) belum bisa dibaca.",
        fmt_size(input.size)
    ));
    Ok(())
}

fn avi(report: &mut Report, d: &[u8]) -> bool {
    let Some(p) = find(&d[..d.len().min(4096)], b"avih").map(|p| p + 8) else { return false };
    let (Some(us), Some(frames), Some(w), Some(h)) =
        (u32le(d, p), u32le(d, p + 16), u32le(d, p + 32), u32le(d, p + 36))
    else {
        return false;
    };
    let length = Duration::from_micros(u64::from(us) * u64::from(frames));
    report.meta("Durasi", fmt_duration(length));
    report.meta("Dimensi", format!("{w} x {h} piksel"));

    let mut rows: Vec<Row> = Vec::new();
    let mut from = 0;
    while let Some(p) = find_from(d, b"LIST", from) {
        from = p + 4;
        if d.get(p + 8..p + 12) != Some(b"INFO") {
            continue;
        }
        let end = (p + 8).saturating_add(u32le(d, p + 4).unwrap_or(0) as usize).min(d.len());
        let mut at = p + 12;
        while at + 8 <= end && rows.len() < 100 {
            let len = u32le(d, at + 4).unwrap_or(0) as usize;
            let Some(body) = d.get(at + 8..(at + 8).saturating_add(len)) else { break };
            let name = match &d[at..at + 4] {
                b"INAM" => "Judul",
                b"IART" => "Artis",
                b"ICMT" => "Komentar",
                b"ICOP" => "Hak cipta",
                b"ICRD" => "Tanggal perekaman",
                b"IGNR" => "Genre",
                b"ISFT" => "Aplikasi",
                b"ISRC" => "Sumber",
                _ => "Lainnya",
            };
            rows.push((name.to_string(), latin_or_utf8(body).trim_matches('\0').to_string()));
            // Panjang ganjil diberi satu byte pengisi.
            at += 8 + len + (len & 1);
        }
        break;
    }
    for (name, value) in rows.iter().filter(|(n, _)| n != "Lainnya") {
        report.meta_new(name, Some(value));
    }
    report.group("Data video dan suara", rows);
    true
}

/// WMV dan WMA: objek berpenanda 16 byte dengan ukuran 8 byte di belakangnya.
fn asf(report: &mut Report, d: &[u8]) -> bool {
    const HEADER: [u8; 4] = [0x30, 0x26, 0xB2, 0x75];
    const PROPERTIES: [u8; 4] = [0xA1, 0xDC, 0xAB, 0x8C];
    const CONTENT: [u8; 4] = [0x33, 0x26, 0xB2, 0x75];
    const EXTENDED: [u8; 4] = [0x40, 0xA4, 0xD0, 0xD2];
    if !d.starts_with(&HEADER) {
        return false;
    }
    let text = |raw: &[u8]| utf16le(raw).trim_matches('\0').to_string();
    let mut rows: Vec<Row> = Vec::new();
    let mut pos = 30;
    for _ in 0..200 {
        let Some(size) = u64le(d, pos + 16).and_then(|s| usize::try_from(s).ok()) else { break };
        let end = pos.saturating_add(size);
        let (Some(id), Some(body)) = (d.get(pos..pos + 4), d.get(pos + 24..end)) else { break };
        if id == PROPERTIES {
            report.meta_opt("Tanggal perekaman", u64le(body, 24).and_then(fmt_filetime));
            // Durasi dalam 100 nanodetik, dikurangi waktu tunggu awal dalam milidetik.
            if let (Some(play), Some(wait)) = (u64le(body, 40), u64le(body, 56)) {
                let seconds = (play / 10_000_000).saturating_sub(wait / 1000);
                report.meta("Durasi", fmt_duration(Duration::from_secs(seconds)));
            }
        } else if id == CONTENT {
            let mut at = 10;
            for (i, name) in ["Judul", "Penulis", "Hak cipta", "Keterangan"].iter().enumerate() {
                let len = u16le(body, i * 2).unwrap_or(0) as usize;
                let value = text(body.get(at..at + len).unwrap_or_default());
                at += len;
                rows.push((name.to_string(), value));
            }
        } else if id == EXTENDED {
            let mut at = 2;
            for _ in 0..u16le(body, 0).unwrap_or(0).min(300) {
                let Some(n) = u16le(body, at).map(usize::from) else { break };
                let name = text(body.get(at + 2..at + 2 + n).unwrap_or_default());
                at += 2 + n;
                let (Some(kind), Some(len)) = (u16le(body, at), u16le(body, at + 2)) else { break };
                let raw = body.get(at + 4..at + 4 + len as usize).unwrap_or_default();
                at += 4 + len as usize;
                let value = match kind {
                    0 => text(raw),
                    1 => fmt_size(raw.len() as u64),
                    2 | 3 => u32le(raw, 0).unwrap_or(0).to_string(),
                    4 => u64le(raw, 0).unwrap_or(0).to_string(),
                    _ => u16le(raw, 0).unwrap_or(0).to_string(),
                };
                rows.push((name, value));
            }
        }
        if size < 24 {
            break;
        }
        pos = end;
    }
    for (name, value) in &rows {
        match name.as_str() {
            "Penulis" => xmp::identity(report, name, value),
            "Judul" | "Hak cipta" | "Keterangan" if !value.is_empty() => report.meta_new(name, Some(value)),
            "WM/AlbumTitle" => report.meta_new("Album", Some(value)),
            "WM/ToolName" => report.meta_new("Aplikasi", Some(value)),
            _ => {}
        }
    }
    location_in_rows(report, &rows);
    report.group("Data video dan suara", rows);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn atom(kind: &[u8], body: &[u8]) -> Vec<u8> {
        [&(body.len() as u32 + 8).to_be_bytes(), kind, body].concat()
    }

    #[test]
    fn location_is_read_from_android_and_apple() {
        for body in [
            atom(b"udta", &atom(b"\xA9xyz", b"\0\x12\x15\xC7-06.2000+106.8166/")),
            b"..com.apple.quicktime.location.ISO6709....-06.2000+106.8166+012.3/".to_vec(),
        ] {
            let mut r = Report::new("x", 1);
            location(&mut r, &body);
            assert_eq!(r.findings[0].evidence, ["-6.200000, 106.816600"]);
        }
    }

    #[test]
    fn nested_atoms() {
        let data = atom(b"udta", &atom(b"\xA9nam", &atom(b"data", b"\0\0\0\x01\0\0\0\0Halo")));
        let mut seen = Vec::new();
        walk(&data, 0, &mut |k, b| {
            if k == b"\xA9nam" {
                seen.extend(item_value(b));
            }
        });
        assert_eq!(seen, ["Halo"]);
    }

    #[test]
    fn quicktime_keys_name_the_device() {
        let key = |name: &[u8]| [&(name.len() as u32 + 8).to_be_bytes(), b"mdta".as_slice(), name].concat();
        let keys = [
            b"\0\0\0\0\0\0\0\x02".to_vec(),
            key(b"com.apple.quicktime.model"),
            key(b"com.apple.quicktime.creationdate"),
        ]
        .concat();
        let value = |v: &[u8]| atom(b"data", &[b"\0\0\0\x01\0\0\0\0", v].concat());
        let list = [
            atom(b"\0\0\0\x01", &value(b"iPhone 15")),
            atom(b"\0\0\0\x02", &value(b"2024-05-01T10:20:30+0700")),
        ]
        .concat();
        let meta = [atom(b"hdlr", b"x"), atom(b"keys", &keys), atom(b"ilst", &list)].concat();
        let mut r = Report::new("x", 1);
        movie(&mut r, &atom(b"meta", &meta));
        assert!(r.meta.contains(&("Model perangkat".into(), "iPhone 15".into())), "{:?}", r.meta);
        assert!(r.meta.contains(&("Tanggal perekaman".into(), "1 Mei 2024, 10.20".into())));
    }

    #[test]
    fn damaged_media_do_not_panic() {
        for fill in [0u8, 1, 0x7F, 0xFF] {
            for len in 0..200 {
                let mut d = vec![fill; len];
                let mut r = Report::new("x", 1);
                movie(&mut r, &d);
                broadcast_wave(&mut r, &[b"RIFFbext".as_slice(), &d].concat());
                avi(&mut r, &[b"avihLIST\xFF\0\0\0INFO".as_slice(), &d].concat());
                if len >= 4 {
                    d[..4].copy_from_slice(&[0x30, 0x26, 0xB2, 0x75]);
                    asf(&mut r, &d);
                }
            }
        }
    }

    #[test]
    fn mkv_info() {
        // Durasi 5000 x 1 ms.
        let info = [b"\x44\x89\x84".as_slice(), &5000f32.to_be_bytes(), b"\x7B\xA9\x84Film"].concat();
        let info = [b"\x15\x49\xA9\x66".as_slice(), &[0x80 | info.len() as u8], &info].concat();
        let file = [b"\x1A\x45\xDF\xA3\x80\x18\x53\x80\x67\xFF".as_slice(), &info].concat();
        let mut r = Report::new("x", 1);
        mkv(&mut r, &file).unwrap();
        assert!(r.meta.contains(&("Durasi".into(), "0:05".into())), "{:?}", r.meta);
        assert!(r.meta.contains(&("Judul".into(), "Film".into())));
    }
}
