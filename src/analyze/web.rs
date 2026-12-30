//! Pemeriksa halaman web: formulir sandi, file yang disisipkan, dan tautan yang menipu.

use super::{MAX_ENTRY, archive};
use crate::detect::{self, detect};
use crate::report::{Level, Report, Row};
use crate::util::{base64, fmt_iso, tags, thousands, unescape, url_host, urls_in_text};

/// Keterangan halaman dari tag `meta`, dan alamat asalnya kalau disimpan dari peramban.
pub fn html_info(report: &mut Report, text: &str) {
    let mut rows: Vec<Row> = Vec::new();
    for t in tags(text).take(20_000) {
        if t.name == "meta" {
            let name = ["name", "property", "http-equiv", "itemprop"].iter().find_map(|k| t.attr(k));
            rows.extend(name.zip(t.attr("content")).map(|(n, c)| (n.to_string(), c.to_string())));
        } else if t.name == "html" {
            rows.extend(t.attr("lang").map(|l| ("lang".to_string(), l.to_string())));
        } else if t.name == "link" && t.attr("rel") == Some("canonical") {
            rows.extend(t.attr("href").map(|h| ("canonical".to_string(), h.to_string())));
        }
    }
    let get = |names: &[&str]| {
        names.iter().find_map(|n| rows.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)))
            .map(|(_, v)| v.clone())
    };
    // Chrome dan Edge menulis: <!-- saved from url=(0024)https://contoh.id/ -->
    let head: String = text.chars().take(4000).collect();
    let saved = head.split_once("saved from url=(").and_then(|(_, r)| r.split_once(')'));
    let saved = saved.and_then(|(_, r)| r.split_whitespace().next()).map(String::from);
    report.meta_opt("Penulis", get(&["author", "article:author", "dc.creator"]));
    report.meta_opt("Keterangan", get(&["description", "og:description"]));
    report.meta_opt("Kata kunci", get(&["keywords"]));
    report.meta_opt("Aplikasi pembuat", get(&["generator"]));
    report.meta_opt("Bahasa", get(&["lang", "content-language"]));
    let made = get(&["article:published_time", "date", "dc.date", "creation_date"]);
    report.meta_opt("Dibuat (menurut halaman)", made.map(|d| fmt_iso(&d)));
    report.meta_opt("Disimpan dari", saved);
    report.meta_opt("Alamat resmi", get(&["canonical", "og:url"]));
    report.group("Data halaman web", rows);
}

pub fn html(report: &mut Report, text: &str, place: &str) {
    let at = |t: &str| if place.is_empty() { t.to_string() } else { format!("{t} ({place})") };
    let mut password = false;
    let mut actions = Vec::new();
    let mut links: Vec<String> = Vec::new();
    let mut tricks = Vec::new();
    let mut frames = Vec::new();
    let mut redirects = Vec::new();
    let mut offered = Vec::new();
    let mut script = String::new();
    // Huruf kecil ASCII tidak mengubah posisi, jadi cukup dihitung sekali.
    let lower = text.to_ascii_lowercase();

    for t in tags(text) {
        match t.name.as_str() {
            "input" if t.attr("type").is_some_and(|v| v.eq_ignore_ascii_case("password")) => {
                password = true;
            }
            "form" => actions.extend(t.attr("action").map(String::from)),
            "a" => {
                if let Some(name) = t.attr("download").filter(|n| !n.is_empty()) {
                    offered.push(name.to_string());
                }
                let Some(href) = t.attr("href") else { continue };
                if !href.to_lowercase().starts_with("http") {
                    continue;
                }
                if !links.iter().any(|l| l == href) {
                    links.push(href.to_string());
                }
                if let Some(trick) = deceptive(&unescape(t.text), href) {
                    tricks.push(trick);
                }
            }
            "iframe" | "embed" | "object" => {
                let source = t.attr("src").or(t.attr("data")).unwrap_or_default();
                if source.starts_with("http") {
                    frames.push(source.to_string());
                }
            }
            "meta" if t.attr("http-equiv").is_some_and(|v| v.eq_ignore_ascii_case("refresh")) => {
                let content = t.attr("content").unwrap_or_default();
                redirects.extend(urls_in_text(content, 1));
            }
            "script" => {
                let rest = &text[t.end..];
                let end = lower[t.end..].find("</script").unwrap_or(rest.len());
                script.push_str(&rest[..end]);
                script.push('\n');
            }
            _ => {}
        }
    }

    let remote: Vec<&String> =
        actions.iter().filter(|a| a.to_lowercase().starts_with("http")).collect();
    if password && !remote.is_empty() {
        report.add(
            Level::Danger,
            at("Halaman meminta sandi dan mengirimkannya ke internet"),
            "Halaman masuk yang asli dibuka lewat alamat situsnya, bukan dari file kiriman. Jangan \
             isi sandimu di sini.",
            remote.iter().map(|a| format!("Dikirim ke: {a}")),
        );
    } else if password {
        report.add(
            Level::Warning,
            at("Halaman meminta sandi"),
            "Halaman masuk yang asli dibuka lewat alamat situsnya, bukan dari file kiriman.",
            super::NO_EVIDENCE,
        );
    }

    smuggling(report, text, &script, &offered, &at);

    if !tricks.is_empty() {
        report.add(
            Level::Warning,
            at("Tautan tidak sesuai tulisannya"),
            "Tulisan tautannya menyebut satu situs, tetapi tujuannya situs lain.",
            tricks,
        );
    }
    if !redirects.is_empty() {
        report.add(
            Level::Warning,
            at("Langsung berpindah ke alamat lain"),
            "Begitu dibuka, halaman ini mengantarmu ke situs lain.",
            redirects,
        );
    }
    let coded = script.matches("_0x").count() >= 30
        || script.contains("eval(atob(")
        || script.contains("document.write(unescape(")
        || script.contains("document.write(atob(");
    if coded {
        report.add(
            Level::Warning,
            at("Skrip halaman sengaja disamarkan"),
            "Isinya dibuat sulit dibaca. Halaman yang jujur jarang memerlukannya.",
            super::NO_EVIDENCE,
        );
    }
    if !frames.is_empty() {
        report.add(
            Level::Info,
            at("Menampilkan halaman dari situs lain"),
            "Sebagian isinya diambil dari internet saat dibuka.",
            frames,
        );
    }
    if place.is_empty() {
        report.meta("Jumlah tautan", thousands(links.len() as u64));
    }
    if !links.is_empty() {
        report.add(Level::Info, at("Berisi tautan"), "Tautan hanya dibuka kalau diklik.", links);
    }
}

/// Tulisan tautan yang menyebut domain berbeda dari tujuannya.
fn deceptive(label: &str, href: &str) -> Option<String> {
    let label = label.trim();
    if label.contains(' ') || !label.contains('.') || label.len() > 200 {
        return None;
    }
    let shown = if label.contains("://") { label.to_string() } else { format!("http://{label}") };
    let shown = url_host(&shown)?;
    let real = url_host(href)?;
    // Hanya yang benar-benar tampak seperti domain, bukan nama file atau angka.
    let tld = shown.rsplit('.').next()?;
    let looks_real = label.contains("://")
        || label.starts_with("www.")
        || matches!(tld, "com" | "id" | "net" | "org" | "co" | "gov" | "io");
    let base = |h: &str| {
        let parts: Vec<&str> = h.trim_start_matches("www.").rsplit('.').collect();
        // Akhiran bertingkat seperti co.id dihitung satu.
        let take = if parts.len() > 2 && parts[0].len() == 2 && parts[1].len() <= 3 { 3 } else { 2 };
        parts.into_iter().take(take).collect::<Vec<_>>().join(".")
    };
    (looks_real && !label.contains('@') && base(&shown) != base(&real))
        .then(|| format!("Tertulis {shown}, menuju {real}"))
}

/// File yang disisipkan di halaman lalu disusun sendiri oleh peramban.
fn smuggling(
    report: &mut Report,
    text: &str,
    script: &str,
    offered: &[String],
    at: &dyn Fn(&str) -> String,
) {
    let mut found = Vec::new();
    for part in text.split("base64,").skip(1) {
        let len = part.bytes().take_while(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b)).count();
        inspect_blob(&part[..len], &mut found);
    }
    // Teks Base64 panjang di dalam skrip, tanpa awalan data:.
    for word in script.split(['"', '\'', '`']).filter(|w| w.len() > 400) {
        inspect_blob(word, &mut found);
    }
    found.dedup();
    let builds = (script.contains("new Blob(") || script.contains("msSaveOrOpenBlob"))
        && (script.contains("createObjectURL") || script.contains("msSaveOrOpenBlob"))
        && (script.contains(".download") || script.contains("msSaveOrOpenBlob"));
    let names: Vec<String> = offered
        .iter()
        .filter(|n| detect::is_runnable_ext(&detect::extension(n)) || archive::is_archive_name(n))
        .map(|n| format!("Nama yang ditawarkan: {n}"))
        .collect();
    if !found.is_empty() || builds && (script.contains("atob(") || script.contains("Uint8Array")) {
        let mut evidence = found;
        evidence.extend(names);
        if builds {
            evidence.push("Skrip menyusun file lalu mengunduhkannya sendiri".to_string());
        }
        report.add(
            Level::Danger,
            at("Halaman menyimpan file tersembunyi"),
            "File disisipkan sebagai teks supaya lolos dari pemeriksaan email, lalu muncul sebagai \
             unduhan saat halaman dibuka.",
            evidence,
        );
    }
}

fn inspect_blob(encoded: &str, found: &mut Vec<String>) {
    if encoded.len() < 40 || encoded.len() as u64 > MAX_ENTRY {
        return;
    }
    let Some(data) = base64(encoded.as_bytes()) else { return };
    let kind = detect::hidden_file(&data).or_else(|| {
        let k = detect(&data, "");
        k.runs_when_opened().then_some(k)
    });
    if let Some(kind) = kind.filter(|k| *k != detect::Kind::Pdf) {
        found.push(format!("Tersisip: {}", kind.label()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worst(text: &str) -> Option<Level> {
        let mut r = Report::new("x.html", 1);
        html(&mut r, text, "");
        r.findings.iter().map(|f| f.level).min()
    }

    #[test]
    fn password_forms() {
        let form = |action: &str| format!("<form action='{action}'><input type=password></form>");
        assert_eq!(worst(&form("https://a.example/x.php")), Some(Level::Danger));
        assert_eq!(worst(&form("/login")), Some(Level::Warning));
    }

    #[test]
    fn hidden_download() {
        // "UEsDB..." adalah awal arsip ZIP dalam Base64.
        let data = format!("UEsDBBQAAAAIA{}", "A".repeat(60));
        assert_eq!(worst(&format!("<a href='data:application/zip;base64,{data}'>x</a>")), Some(Level::Danger));
        assert_eq!(worst("<img src='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ'>"), None);
    }

    #[test]
    fn deceptive_links() {
        assert!(deceptive("www.bank.co.id", "http://jahat.example/").is_some());
        assert!(deceptive("https://bank.com/a", "https://login.bank.com/b").is_none());
        assert!(deceptive("laporan.pdf", "https://a.example/laporan.pdf").is_none());
        assert!(deceptive("Klik di sini", "https://a.example").is_none());
    }
}
