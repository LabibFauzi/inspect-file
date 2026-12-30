//! Pemeriksa email: EML (teks MIME) dan MSG (Outlook).

use std::io::{Read, Seek};

use cfb::CompoundFile;

use super::office::read_stream;
use super::{MAX_ENTRY, Outcome, embedded, web};
use crate::report::{Level, Report};
use crate::util::{base64, fmt_filetime, fmt_size, latin_or_utf8, u32le, u64le, urls_in_text, utf16le};

const PLACE: &str = "di lampiran email";
/// Email bisa memuat email lain; kedalamannya dibatasi.
const MAX_DEPTH: u8 = 6;

type Headers = Vec<(String, String)>;

fn header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

pub fn eml(report: &mut Report, data: &[u8]) {
    let (headers, body) = split_headers(data);
    let get = |name: &str| header(&headers, name).map(decode_words);
    // Halaman MHT memakai format yang sama, tapi tidak punya pengirim sungguhan.
    let from = get("from").unwrap_or_default();
    sender(report, &from, &get("reply-to").unwrap_or_default());
    report.meta_opt("Kepada", get("to"));
    report.meta_opt("Tembusan", get("cc"));
    report.meta_opt("Judul", get("subject"));
    report.meta_opt("Tanggal kirim", get("date"));
    header_info(report, &headers);
    report.meta_opt("Aplikasi pengirim", get("x-mailer").or_else(|| get("user-agent")));

    let results: String = headers
        .iter()
        .filter(|(k, _)| k == "authentication-results")
        .map(|(_, v)| v.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let failed: Vec<&str> =
        ["spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail"].into_iter().filter(|p| results.contains(p)).collect();
    if !failed.is_empty() {
        report.add(
            Level::Warning,
            "Keaslian pengirim gagal diperiksa server",
            "Server penerima tidak bisa memastikan email ini benar dari alamat yang tertulis.",
            failed,
        );
    }
    let mut state = State::default();
    part(report, &mut state, &headers, body, 0);
    state.finish(report);
}

/// Jejak perjalanan email dan semua baris kepalanya.
fn header_info(report: &mut Report, headers: &Headers) {
    let get = |name: &str| header(headers, name).map(decode_words);
    report.meta_opt("Nomor email", get("message-id"));
    report.meta_opt("Alamat IP pengirim", get("x-originating-ip"));
    report.meta_opt("Organisasi", get("organization"));
    // Baris paling bawah ditulis oleh server pertama yang menerima email.
    let first = headers.iter().rev().find(|(k, _)| k == "received").map(|(_, v)| v.as_str());
    report.meta_opt("Dikirim lewat", first);
    let rows = headers.iter().map(|(k, v)| (k.clone(), decode_words(v)));
    report.group("Semua kepala email", rows);
}

#[derive(Default)]
struct State {
    attachments: Vec<String>,
    preview: String,
}

impl State {
    fn attach(&mut self, report: &mut Report, name: &str, data: &[u8]) {
        self.attachments.push(format!("{name} ({})", fmt_size(data.len() as u64)));
        embedded(report, name, data, true, PLACE);
        if super::archive::is_archive_name(name) {
            report.add(
                Level::Warning,
                "Lampiran berupa arsip",
                "Simpan lalu periksa arsipnya secara terpisah sebelum membukanya.",
                [name],
            );
        }
    }

    fn finish(self, report: &mut Report) {
        if !self.attachments.is_empty() {
            report.meta("Jumlah lampiran", self.attachments.len().to_string());
            report.add(
                Level::Info,
                "Email membawa lampiran",
                "File yang ikut dikirim bersama email ini.",
                self.attachments,
            );
        }
        report.block("Pratinjau isi", &self.preview, 40);
    }
}

fn sender(report: &mut Report, from: &str, reply_to: &str) {
    report.meta("Pengirim", from);
    report.meta("Balasan ke", reply_to);
    let real = address(from);
    // Nama tampilan yang berisi alamat lain: "admin@bank.com" <x@jahat.ru>
    if let (Some((name, _)), Some(real)) = (from.rsplit_once('<'), &real)
        && let Some(shown) = address(name)
        && domain(&shown) != domain(real)
    {
        report.add(
            Level::Danger,
            "Nama pengirim memalsukan alamat lain",
            "Alamat yang terlihat berbeda dari alamat pengirim sebenarnya.",
            [format!("Terlihat {shown}, sebenarnya {real}")],
        );
    }
    if let (Some(real), Some(reply)) = (&real, address(reply_to))
        && domain(real) != domain(&reply)
    {
        report.add(
            Level::Warning,
            "Balasan dikirim ke alamat lain",
            "Kalau kamu membalas, pesannya pergi ke domain yang berbeda dari pengirim. Milis dan \
             layanan bantuan juga kadang begini.",
            [format!("Dari {real}, balasan ke {reply}")],
        );
    }
}

/// Alamat email terakhir di dalam teks.
fn address(text: &str) -> Option<String> {
    text.split(|c: char| c.is_whitespace() || "<>\"'(),;".contains(c))
        .rfind(|w| w.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.')))
        .map(str::to_lowercase)
}

fn domain(address: &str) -> String {
    let host = address.rsplit('@').next().unwrap_or_default();
    let parts: Vec<&str> = host.rsplit('.').collect();
    let take = if parts.len() > 2 && parts[0].len() == 2 && parts[1].len() <= 3 { 3 } else { 2 };
    parts.into_iter().take(take).collect::<Vec<_>>().join(".")
}

fn part(report: &mut Report, state: &mut State, headers: &Headers, body: &[u8], depth: u8) {
    if depth > MAX_DEPTH {
        report.limit("Email bertumpuk terlalu dalam, sebagian tidak diperiksa.");
        return;
    }
    let kind = header(headers, "content-type").unwrap_or("text/plain");
    let mime = kind.split(';').next().unwrap_or_default().trim().to_lowercase();
    if mime.starts_with("multipart/") {
        let Some(boundary) = parameter(kind, "boundary") else {
            report.limit_main("Bagian-bagian email tidak bisa dipisahkan.");
            return;
        };
        for piece in pieces(body, &boundary) {
            let (headers, body) = split_headers(piece);
            part(report, state, &headers, body, depth + 1);
        }
        return;
    }
    let disposition = header(headers, "content-disposition").unwrap_or_default();
    let name = parameter(disposition, "filename").or_else(|| parameter(kind, "name")).map(|n| decode_words(&n));
    let encoding = header(headers, "content-transfer-encoding").unwrap_or_default().trim().to_lowercase();
    let data = match encoding.as_str() {
        "base64" => match base64(body) {
            Some(d) => d,
            None => {
                report.limit("Ada bagian email yang sandinya rusak.");
                return;
            }
        },
        "quoted-printable" => quoted_printable(body, false),
        _ => body.to_vec(),
    };
    if mime == "message/rfc822" {
        let (headers, body) = split_headers(&data);
        part(report, state, &headers, body, depth + 1);
    } else if let Some(name) = name {
        state.attach(report, &name, &data);
    } else if disposition.trim_start().to_lowercase().starts_with("attachment") {
        state.attach(report, "(tanpa nama)", &data);
    } else if mime == "text/html" {
        web::html(report, &latin_or_utf8(&data), "di isi email");
    } else if mime == "text/plain" {
        body_text(report, state, &latin_or_utf8(&data));
    }
}

fn body_text(report: &mut Report, state: &mut State, text: &str) {
    let urls = urls_in_text(text, 30);
    if !urls.is_empty() {
        report.add(Level::Info, "Berisi tautan", "Tautan hanya dibuka kalau diklik.", urls);
    }
    if state.preview.is_empty() {
        state.preview = text.to_string();
    }
}

fn split_headers(data: &[u8]) -> (Headers, &[u8]) {
    let mut headers: Headers = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let end = data[pos..].iter().position(|&b| b == b'\n').map_or(data.len(), |p| pos + p + 1);
        let line = data[pos..end].trim_ascii_end();
        pos = end;
        if line.is_empty() {
            if headers.is_empty() {
                continue;
            }
            break;
        }
        let text = latin_or_utf8(line);
        if text.starts_with([' ', '\t']) {
            if let Some((_, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(text.trim());
            }
        } else if let Some((name, value)) = text.split_once(':') {
            headers.push((name.trim().to_lowercase(), value.trim().to_string()));
        }
        if headers.len() > 1000 {
            break;
        }
    }
    (headers, &data[pos..])
}

/// Potong isi multipart menurut garis pembatasnya.
fn pieces<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let marker = format!("--{boundary}");
    let mut out = Vec::new();
    let mut start = None;
    let mut pos = 0;
    while pos < body.len() {
        let end = body[pos..].iter().position(|&b| b == b'\n').map_or(body.len(), |p| pos + p + 1);
        let line = body[pos..end].trim_ascii_end();
        if let Some(rest) = line.strip_prefix(marker.as_bytes())
            && (rest.is_empty() || rest == b"--")
        {
            if let Some(s) = start {
                out.push(&body[s..pos]);
            }
            start = (rest != b"--").then_some(end);
        }
        pos = end;
    }
    // Pembatas penutup kadang hilang di email yang terpotong.
    if let Some(s) = start.filter(|&s| s < body.len()) {
        out.push(&body[s..]);
    }
    out.truncate(1000);
    out
}

/// Nilai parameter header: `name="a; b.pdf"`, juga bentuk `name*=UTF-8''a%20b` dan `name*0=`.
fn parameter(value: &str, name: &str) -> Option<String> {
    let mut parts: Vec<(String, String)> = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in value.chars().chain([';']) {
        match c {
            '"' => quoted = !quoted,
            ';' if !quoted => {
                if let Some((k, v)) = current.split_once('=') {
                    parts.push((k.trim().to_lowercase(), v.trim().to_string()));
                }
                current.clear();
            }
            c => current.push(c),
        }
    }
    if let Some((_, v)) = parts.iter().find(|(k, _)| k == name) {
        return Some(v.clone());
    }
    let mut joined = String::new();
    let mut encoded = false;
    for (k, v) in &parts {
        let Some(rest) = k.strip_prefix(name).and_then(|r| r.strip_prefix('*')) else { continue };
        encoded |= rest.is_empty() || rest.ends_with('*');
        joined.push_str(v);
    }
    if joined.is_empty() {
        return None;
    }
    if !encoded {
        return Some(joined);
    }
    let text = joined.splitn(3, '\'').last().unwrap_or_default();
    Some(latin_or_utf8(&hex_escapes(text.as_bytes(), b'%')))
}

fn hex_escapes(data: &[u8], mark: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let hex = data.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
        match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(v) if data[i] == mark => {
                out.push(v);
                i += 3;
            }
            _ => {
                out.push(data[i]);
                i += 1;
            }
        }
    }
    out
}

fn quoted_printable(data: &[u8], header: bool) -> Vec<u8> {
    let mut joined = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        // Tanda sama dengan di akhir baris berarti barisnya bersambung.
        if data[i] == b'=' && data[i + 1..].starts_with(b"\r\n") {
            i += 3;
        } else if data[i] == b'=' && data.get(i + 1) == Some(&b'\n') {
            i += 2;
        } else {
            joined.push(if header && data[i] == b'_' { b' ' } else { data[i] });
            i += 1;
        }
    }
    hex_escapes(&joined, b'=')
}

/// Buka teks header bersandi: `=?UTF-8?B?SGFsbw==?=`.
fn decode_words(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    let mut after_word = false;
    while let Some(p) = rest.find("=?") {
        let fields: Vec<&str> = rest[p + 2..].splitn(4, '?').collect();
        let decoded = if let [charset, encoding, body, tail] = fields[..]
            && let Some(tail) = tail.strip_prefix('=')
        {
            let raw = match encoding {
                "B" | "b" => base64(body.as_bytes()),
                "Q" | "q" => Some(quoted_printable(body.as_bytes(), true)),
                _ => None,
            };
            raw.map(|r| (if charset.eq_ignore_ascii_case("utf-8") { String::from_utf8_lossy(&r).into_owned() } else { latin_or_utf8(&r) }, tail))
        } else {
            None
        };
        // Spasi di antara dua kata bersandi tidak ikut ditampilkan.
        if !(after_word && decoded.is_some() && rest[..p].trim().is_empty()) {
            out.push_str(&rest[..p]);
        }
        match decoded {
            Some((word, tail)) => {
                out.push_str(&word);
                rest = tail;
                after_word = true;
            }
            None => {
                out.push_str("=?");
                rest = &rest[p + 2..];
                after_word = false;
            }
        }
    }
    out + rest
}

pub fn msg<F: Read + Seek>(report: &mut Report, reader: F) -> Outcome {
    let mut cfb = CompoundFile::open(reader).map_err(|e| format!("emailnya rusak ({e})"))?;
    let mut read = |folder: &str, id: &str| -> String {
        let wide = read_stream(&mut cfb, &format!("{folder}/__substg1.0_{id}001F"));
        if !wide.is_empty() {
            return utf16le(&wide).trim_end_matches('\0').to_string();
        }
        latin_or_utf8(&read_stream(&mut cfb, &format!("{folder}/__substg1.0_{id}001E")))
    };
    let name = read("", "0C1A");
    let mut mail = read("", "5D01");
    if mail.is_empty() {
        mail = read("", "0C1F");
    }
    let from = if mail.is_empty() { name } else { format!("{name} <{mail}>") };
    let headers_text = read("", "007D");
    report.meta("Judul", read("", "0037"));
    report.meta("Kepada", read("", "0E04"));
    let body = read("", "1000");

    let (headers, _) = split_headers(headers_text.as_bytes());
    sender(report, &from, &header(&headers, "reply-to").map(decode_words).unwrap_or_default());
    report.meta_opt("Tanggal kirim", header(&headers, "date"));
    header_info(report, &headers);
    // Kepala email tidak ada di pesan yang belum terkirim, tapi waktunya tetap dicatat.
    let fixed = read_stream(&mut cfb, "/__properties_version1.0");
    let time = |id: u32| {
        fixed.get(32..)?.chunks_exact(16).find(|c| u32le(c, 0) == Some(id))
            .and_then(|c| fmt_filetime(u64le(c, 8)?))
    };
    report.meta_new("Tanggal kirim", time(0x0039_0040));
    report.meta_opt("Dibuat (menurut dokumen)", time(0x3007_0040));
    report.meta_opt("Diubah (menurut dokumen)", time(0x3008_0040));

    let mut state = State::default();
    body_text(report, &mut state, &body);
    let html = read_stream(&mut cfb, "/__substg1.0_10130102");
    if !html.is_empty() {
        web::html(report, &latin_or_utf8(&html), "di isi email");
    }
    let folders: Vec<String> = cfb
        .read_root_storage()
        .filter(|e| e.is_storage() && e.name().starts_with("__attach_version1.0_"))
        .take(500)
        .map(|e| format!("/{}", e.name()))
        .collect();
    for folder in folders {
        let text = |cfb: &mut CompoundFile<F>, id: &str| {
            utf16le(&read_stream(cfb, &format!("{folder}/__substg1.0_{id}001F")))
        };
        let mut name = text(&mut cfb, "3707");
        if name.is_empty() {
            name = text(&mut cfb, "3704");
        }
        let name = name.trim_end_matches('\0').to_string();
        let name = if name.is_empty() { "(tanpa nama)".to_string() } else { name };
        let data = read_stream(&mut cfb, &format!("{folder}/__substg1.0_37010102"));
        if data.is_empty() {
            report.limit(format!("Lampiran {name} tidak bisa dibaca."));
        }
        if data.len() as u64 >= MAX_ENTRY {
            report.limit(format!("Lampiran {name} hanya diperiksa sebagian."));
        }
        state.attach(report, &name, &data);
    }
    state.finish(report);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_message() {
        let text = "From: \"cs@bank.co.id\" <x@jahat.example>\r\n\
            Reply-To: y@lain.example\r\n\
            Subject: =?UTF-8?B?VGFnaWhhbg==?= =?UTF-8?Q?_Anda?=\r\n\
            Authentication-Results: mx; spf=fail\r\n\
            Content-Type: multipart/mixed;\r\n boundary=\"b1\"\r\n\r\n\
            --b1\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
            <a href=3D\"http://jahat.example\">www.bank.co.id</a>\r\n\
            --b1\r\nContent-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename*=UTF-8''faktur%2Epdf.js\r\n\
            Content-Transfer-Encoding: base64\r\n\r\ndmFyIGEgPSAxOw==\r\n--b1--\r\n";
        let mut r = Report::new("x.eml", 1);
        eml(&mut r, text.as_bytes());
        assert!(r.meta.contains(&("Judul".into(), "Tagihan Anda".into())), "{:?}", r.meta);
        let titles: Vec<_> = r.findings.iter().map(|f| f.title.as_str()).collect();
        for expected in ["memalsukan", "Balasan", "Keaslian", "menyamar", "tidak sesuai tulisannya"] {
            assert!(titles.iter().any(|t| t.contains(expected)), "{expected}: {titles:?}");
        }
    }

    #[test]
    fn parameters() {
        assert_eq!(parameter("a/b; name=\"x; y.pdf\"", "name").as_deref(), Some("x; y.pdf"));
        assert_eq!(parameter("a; filename*0=\"ab\"; filename*1=\"cd\"", "filename").as_deref(), Some("abcd"));
        assert_eq!(parameter("a; b=c", "name"), None);
    }

    #[test]
    fn same_company_is_not_flagged() {
        let mut r = Report::new("x", 1);
        sender(&mut r, "Budi <budi@mail.contoh.co.id>", "bantuan@contoh.co.id");
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }
}
