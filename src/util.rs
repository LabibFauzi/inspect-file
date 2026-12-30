//! Fungsi kecil yang dipakai bersama oleh semua pemeriksa.

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Karakter tak terlihat yang bisa mengubah tampilan teks (arah tulis, spasi nol).
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// Bersihkan satu baris teks dari file sebelum ditampilkan.
///
/// Karakter kontrol (termasuk ESC untuk terminal) dibuang dan karakter
/// tak terlihat ditulis terang-terangan, misalnya `[U+202E]`.
pub fn clean(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (n, c) in text.trim().chars().enumerate() {
        if n >= max_chars {
            out.push('…');
            break;
        }
        if is_invisible(c) {
            out.push_str(&format!("[U+{:04X}]", c as u32));
        } else if c == '\u{2028}' || c == '\u{2029}' || c.is_whitespace() {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// Seperti [`clean`], tetapi baris dan indentasi dipertahankan.
pub fn clean_lines(text: &str, max_lines: usize, max_chars: usize) -> String {
    let mut out = String::new();
    for (n, line) in text.lines().enumerate() {
        if n == max_lines {
            out.push('…');
            break;
        }
        let expanded = line.replace('\t', "    ");
        let indent = expanded.len() - expanded.trim_start_matches(' ').len();
        out.push_str(&" ".repeat(indent.min(40)));
        out.push_str(&clean(&expanded, max_chars));
        out.push('\n');
    }
    out.trim_end().to_string()
}

/// Angka dengan pemisah ribuan titik: `1.234.567`.
pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push('.');
        }
        out.push(c);
    }
    out
}

/// Ukuran yang mudah dibaca, dengan koma desimal: `1,2 MB`.
pub fn fmt_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KB", "MB", "GB", "TB", "PB", "EB"];
    if bytes < 1024 {
        return format!("{bytes} byte");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1023.95 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let text = format!("{value:.1}").replace('.', ",");
    format!("{} {}", text.trim_end_matches(",0"), UNITS[unit])
}

pub fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

const MONTHS: [&str; 12] = [
    "Januari", "Februari", "Maret", "April", "Mei", "Juni", "Juli", "Agustus", "September",
    "Oktober", "November", "Desember",
];

pub fn fmt_date(y: i64, mo: u32, d: u32, h: u32, mi: u32, zone: &str) -> String {
    let month = MONTHS.get(mo.wrapping_sub(1) as usize).copied().unwrap_or("?");
    format!("{d} {month} {y}, {h:02}.{mi:02}{zone}")
}

/// Tanggal sampai detiknya, menurut jam komputer ini (di luar Windows: UTC).
pub fn fmt_time(t: SystemTime) -> Option<String> {
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok()?,
        Err(e) => -i64::try_from(e.duration().as_secs()).ok()?,
    };
    // Selisih zona waktu selalu berupa menit utuh, jadi detiknya sama.
    fmt_unix_zone(secs, &format!(".{:02}", secs.rem_euclid(60)))
}

/// Tanggal menurut jam komputer ini (di luar Windows: UTC).
pub fn fmt_unix(secs: i64) -> Option<String> {
    fmt_unix_zone(secs, "")
}

fn fmt_unix_zone(secs: i64, tail: &str) -> Option<String> {
    #[cfg(windows)]
    if let Some(text) = local_time(secs, tail) {
        return Some(text);
    }
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let rest = secs.rem_euclid(86_400) as u32;
    let tail = format!("{tail} UTC");
    (0..=9999).contains(&y).then(|| fmt_date(y, mo, d, rest / 3600, rest / 60 % 60, &tail))
}

/// FILETIME: hitungan 100 nanodetik sejak 1 Januari 1601.
pub fn fmt_filetime(ft: u64) -> Option<String> {
    let secs = i64::try_from(ft / 10_000_000).ok()? - 11_644_473_600;
    // Nilai di luar 1970-2200 hampir pasti data kosong atau acak.
    (1..7_258_118_400).contains(&secs).then(|| fmt_unix(secs))?
}

#[cfg(windows)]
fn local_time(secs: i64, tail: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let ticks = secs.checked_add(11_644_473_600)?.checked_mul(10_000_000)?;
    let ticks = u64::try_from(ticks).ok()?;
    let ft = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    // SAFETY: semua penunjuk mengarah ke variabel lokal yang masih hidup.
    unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut local: SYSTEMTIME = std::mem::zeroed();
        if FileTimeToSystemTime(&ft, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0
        {
            return None;
        }
        Some(fmt_date(
            local.wYear.into(),
            local.wMonth.into(),
            local.wDay.into(),
            local.wHour.into(),
            local.wMinute.into(),
            tail,
        ))
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_from(haystack, needle, 0)
}

pub fn find_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    memchr::memmem::find(haystack.get(from..)?, needle).map(|p| from + p)
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

pub fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::rfind(haystack, needle)
}

/// Pembacaan angka yang aman: `None` kalau di luar batas.
pub fn u16le(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
pub fn u32le(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
pub fn u64le(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at.checked_add(8)?)?.try_into().ok()?))
}
pub fn u32be(d: &[u8], at: usize) -> Option<u32> {
    u32le(d, at).map(u32::swap_bytes)
}
pub fn u64be(d: &[u8], at: usize) -> Option<u64> {
    u64le(d, at).map(u64::swap_bytes)
}

pub fn utf16le(bytes: &[u8]) -> String {
    let units = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}
pub fn utf16be(bytes: &[u8]) -> String {
    let units = bytes.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
    char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

/// UTF-8 kalau sah, selain itu dibaca sebagai Latin-1.
pub fn latin_or_utf8(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

/// Ubah byte menjadi teks kalau isinya memang tampak seperti teks.
pub fn decode_text(data: &[u8]) -> Option<String> {
    if let Some(rest) = data.strip_prefix(b"\xEF\xBB\xBF") {
        return Some(String::from_utf8_lossy(rest).into_owned());
    }
    if let Some(rest) = data.strip_prefix(b"\xFF\xFE") {
        return Some(utf16le(rest));
    }
    if let Some(rest) = data.strip_prefix(b"\xFE\xFF") {
        return Some(utf16be(rest));
    }
    let sample = &data[..data.len().min(8192)];
    if sample.is_empty() {
        return None;
    }
    // UTF-16 tanpa penanda: hampir semua byte ganjil bernilai nol.
    if sample.len() >= 16 {
        let zeros = sample.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let even_zeros = sample.iter().step_by(2).filter(|&&b| b == 0).count();
        if zeros * 10 > sample.len() / 2 * 9 && even_zeros == 0 {
            return Some(utf16le(data));
        }
    }
    let odd = sample
        .iter()
        .filter(|&&b| b < 32 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B))
        .count();
    if sample.contains(&0) || odd * 50 > sample.len() {
        return None;
    }
    // Teks bukan UTF-8 masih diterima selama sebagian besar isinya ASCII.
    if std::str::from_utf8(sample).is_err_and(|e| e.error_len().is_some()) {
        let high = sample.iter().filter(|&&b| b >= 128).count();
        if high * 3 > sample.len() {
            return None;
        }
    }
    Some(latin_or_utf8(data))
}

/// Dekode Base64 (biasa maupun URL-safe) dan abaikan spasi. `None` kalau ada karakter asing.
pub fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in text {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b if b.is_ascii_whitespace() => continue,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Entropi Shannon, 0 sampai 8 bit per byte. Di atas 7,2 berarti dipadatkan atau dienkripsi.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| c as f64 / len).map(|p| -p * p.log2()).sum()
}

/// Ekstrak data zlib/deflate dengan batas ukuran hasil.
pub fn inflate(data: &[u8], limit: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = flate2::read::ZlibDecoder::new(data).take(limit).read_to_end(&mut out);
    out
}

/// Bagian host dari sebuah URL, tanpa pengguna dan port.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if host.starts_with('[') {
        host.split_inclusive(']').next()?
    } else {
        host.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Alamat IP publik yang ditulis langsung, bukan nama domain.
pub fn is_public_ip(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
        !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
            || ip.is_broadcast() || ip.is_documentation() || ip.is_multicast())
    })
}

/// Alamat yang hanya jadi penanda format, bukan tujuan sungguhan.
fn is_schema_host(host: &str) -> bool {
    const HOSTS: [&str; 12] = [
        "w3.org", "www.w3.org", "schemas.openxmlformats.org", "schemas.microsoft.com",
        "ns.adobe.com", "purl.org", "purl.oclc.org", "schemas.xmlsoap.org", "xml.apache.org",
        "docs.oasis-open.org", "iptc.org", "www.iec.ch",
    ];
    HOSTS.contains(&host)
}

/// Semua URL http/https/ftp unik di dalam teks, urut kemunculan.
pub fn urls_in_text(text: &str, max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut from = 0;
    while let Some(off) = text[from..].find("://") {
        let mid = from + off;
        from = mid + 3;
        let Some(scheme) = ["https", "http", "ftp", "hxxps", "hxxp"].into_iter().find(|s| {
            mid.checked_sub(s.len())
                .and_then(|a| text.get(a..mid))
                .is_some_and(|t| t.eq_ignore_ascii_case(s))
        }) else {
            continue;
        };
        let body: String = text[mid..]
            .chars()
            .take(2000)
            .take_while(|&c| {
                !c.is_whitespace() && !c.is_control() && !"\"'<>`|{}^)]\\,;".contains(c)
                    && c != '\u{FFFD}'
            })
            .collect();
        let url = format!("{scheme}{}", body.trim_end_matches(['.', '&']));
        let Some(host) = url_host(&url) else { continue };
        let plausible = host.contains('.') || host == "localhost" || host.starts_with('[');
        if plausible && !is_schema_host(&host) && !out.contains(&url) {
            out.push(url);
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

/// URL di dalam data biner, baik yang tersimpan sebagai ASCII maupun UTF-16.
pub fn urls_in_bytes(data: &[u8], max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = find_from(data, b"://", from) {
        from = p + 3;
        let start = p.saturating_sub(5);
        let end = data[p..].iter().take(500).position(|&b| !(0x21..0x7F).contains(&b));
        let end = p + end.unwrap_or(500.min(data.len() - p));
        let text: String = data[start..end].iter().map(|&b| b as char).collect();
        for url in urls_in_text(&text, 1) {
            if !out.contains(&url) {
                out.push(url);
            }
        }
        if out.len() >= max {
            return out;
        }
    }
    from = 0;
    while let Some(p) = find_from(data, b":\0/\0/\0", from) {
        from = p + 6;
        let start = p.saturating_sub(10);
        let end = data[p..]
            .chunks_exact(2)
            .take(500)
            .position(|c| c[1] != 0 || !(0x21..0x7F).contains(&c[0]))
            .unwrap_or(500)
            * 2;
        let text = utf16le(&data[start..(p + end).min(data.len())]);
        for url in urls_in_text(&text, 1) {
            if !out.contains(&url) {
                out.push(url);
            }
        }
        if out.len() >= max {
            break;
        }
    }
    out
}

/// Kembalikan entitas XML/HTML umum ke karakter aslinya.
pub fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let end = rest.char_indices().take(12).find(|&(_, c)| c == ';').map(|(i, _)| i);
        let decoded = end.and_then(|e| {
            let name = &rest[1..e];
            let c = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "nbsp" => ' ',
                _ => {
                    let num = name.strip_prefix('#')?;
                    let code = match num.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => num.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, e + 1))
        });
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &rest[used..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Satu tag XML/HTML hasil pemindaian longgar.
pub struct Tag<'a> {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    /// Teks tepat setelah tag, sampai tag berikutnya.
    pub text: &'a str,
    /// Posisi setelah tag.
    pub end: usize,
}

impl Tag<'_> {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// Pemindai tag yang tidak pernah gagal pada dokumen rusak.
/// Nama tag dan atribut dikecilkan; tag penutup dan komentar dilewati.
pub fn tags(doc: &str) -> impl Iterator<Item = Tag<'_>> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        loop {
            pos += doc[pos..].find('<')? + 1;
            let rest = &doc[pos..];
            if rest.starts_with("!--") {
                pos += rest.find("-->").map_or(rest.len(), |p| p + 3);
                continue;
            }
            if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
                continue;
            }
            // Cari '>' yang tidak berada di dalam tanda kutip nilai atribut.
            let mut quote = None;
            let mut prev = ' ';
            let mut close = None;
            for (i, c) in rest.char_indices() {
                match quote {
                    Some(q) if c == q => quote = None,
                    Some(_) => {}
                    None if (c == '"' || c == '\'') && prev == '=' => quote = Some(c),
                    None if c == '>' => {
                        close = Some(i);
                        break;
                    }
                    None => {}
                }
                if !c.is_whitespace() {
                    prev = c;
                }
            }
            // Kutip yang tidak pernah ditutup: anggap tag berakhir di '>' terdekat.
            let close = close.or_else(|| rest.find('>'))?;
            let body = &rest[..close];
            let name_len = body
                .find(|c: char| c.is_whitespace() || c == '/')
                .unwrap_or(body.len());
            pos += close + 1;
            let after = &doc[pos..];
            return Some(Tag {
                name: body[..name_len].to_ascii_lowercase(),
                attrs: parse_attrs(&body[name_len..]),
                text: &after[..after.find('<').unwrap_or(after.len())],
                end: pos,
            });
        }
    })
}

fn parse_attrs(mut s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    loop {
        s = s.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        if s.is_empty() || out.len() >= 200 {
            return out;
        }
        let end = s.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(s.len());
        let name = s[..end].to_ascii_lowercase();
        let after = s[end..].trim_start();
        let Some(value) = after.strip_prefix('=') else {
            out.push((name, String::new()));
            s = after;
            continue;
        };
        let value = value.trim_start();
        let (val, rest) = match value.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let inner = &value[1..];
                match inner.find(q) {
                    Some(e) => (&inner[..e], &inner[e + 1..]),
                    None => (inner, ""),
                }
            }
            _ => value.split_at(value.find(char::is_whitespace).unwrap_or(value.len())),
        };
        out.push((name, unescape(val)));
        s = rest;
    }
}

/// Teks dari tag pertama dengan nama ini, kalau tidak kosong.
pub fn tag_text(doc: &str, name: &str) -> Option<String> {
    tags(doc)
        .find(|t| t.name == name)
        .map(|t| unescape(t.text).trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Tanggal ISO `2024-05-01T10:20:30Z` menjadi bentuk yang mudah dibaca.
pub fn fmt_iso(text: &str) -> String {
    let num = |a: usize, b: usize| text.get(a..b).and_then(|s| s.parse::<u32>().ok());
    match (num(0, 4), num(5, 7), num(8, 10)) {
        (Some(y), Some(m), Some(d)) if (1..=12).contains(&m) => {
            let zone = if text.ends_with('Z') { " UTC" } else { "" };
            fmt_date(y.into(), m, d, num(11, 13).unwrap_or(0), num(14, 16).unwrap_or(0), zone)
        }
        _ => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_use_indonesian_format() {
        assert_eq!(fmt_size(12), "12 byte");
        assert_eq!(fmt_size(1024), "1 KB");
        assert_eq!(fmt_size(1_258_291), "1,2 MB");
        assert_eq!(fmt_size(u64::MAX), "16 EB");
        assert_eq!(thousands(1_234_567), "1.234.567");
    }

    #[test]
    fn clean_exposes_tricks() {
        assert_eq!(clean("a\u{202E}b\x1b[31m\nc", 99), "a[U+202E]b[31m c");
        assert_eq!(clean("abcdef", 3), "abc…");
    }

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(fmt_iso("2024-05-01T10:20:30Z"), "1 Mei 2024, 10.20 UTC");
        assert_eq!(fmt_filetime(0), None);
    }

    #[test]
    fn base64_and_urls() {
        assert_eq!(base64(b"SGFsbw==").unwrap(), b"Halo");
        assert_eq!(base64(b"!!"), None);
        let t = "x https://a.com/b?c=1. (http://1.2.3.4:80/x) http://www.w3.org/2000/svg";
        assert_eq!(urls_in_text(t, 9), ["https://a.com/b?c=1", "http://1.2.3.4:80/x"]);
        let wide: Vec<u8> = "zz http://b.id/q ".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(urls_in_bytes(&wide, 9), ["http://b.id/q"]);
        assert_eq!(url_host("http://bank.com@evil.ru:8080/x").as_deref(), Some("evil.ru"));
    }

    #[test]
    fn tag_scanner_survives_broken_markup() {
        let doc = r#"<!-- <x> --><A HREF="a>b" disabled>Hai &amp; halo</A><broken "#;
        let found: Vec<_> = tags(doc).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].attr("href"), Some("a>b"));
        assert_eq!(tag_text(doc, "a").as_deref(), Some("Hai & halo"));
    }

    #[test]
    fn text_detection() {
        assert!(decode_text(b"halo dunia\n").is_some());
        assert!(decode_text(b"\x00\x01\x02\x03rest").is_none());
        assert_eq!(decode_text(b"\xFF\xFEh\0i\0").as_deref(), Some("hi"));
    }
}
