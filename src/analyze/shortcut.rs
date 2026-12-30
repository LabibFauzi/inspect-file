//! Pemeriksa pintasan Windows (LNK) dan pintasan internet (URL).

use super::{Outcome, script};
use crate::detect::{Lang, extension, is_runnable_ext};
use crate::report::{Level, Report, Row};
use crate::util::{
    contains, fmt_filetime, fmt_size, latin_or_utf8, u16le, u32le, u64le, utf16le,
};

/// Program bawaan yang bisa menjalankan perintah apa pun lewat argumennya.
const RUNNERS: [&str; 20] = [
    "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "rundll32.exe", "regsvr32.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe", "curl.exe",
    "forfiles.exe", "conhost.exe", "wmic.exe", "msbuild.exe", "installutil.exe", "python.exe",
    "pythonw.exe", "ssh.exe",
];

#[derive(Default, Debug)]
struct Link {
    target: String,
    arguments: String,
    folder: String,
    description: String,
    icon: String,
    machine: String,
    minimized: bool,
    /// Catatan tentang file tujuannya saat pintasan dibuat.
    notes: Vec<Row>,
}

pub fn lnk(report: &mut Report, data: &[u8], place: &str) -> Outcome {
    let link = parse(data).ok_or("susunan pintasannya rusak")?;
    let at = |t: &str| if place.is_empty() { t.to_string() } else { format!("{t} ({place})") };
    if place.is_empty() {
        report.meta("Tujuan", &link.target);
        report.meta("Argumen", &link.arguments);
        report.meta("Folder kerja", &link.folder);
        report.meta("Keterangan", &link.description);
        report.meta("Ikon", &link.icon);
        for (label, value) in &link.notes {
            report.meta(label, value);
        }
        report.meta("Nama komputer pembuat", &link.machine);
        if !link.machine.is_empty() {
            report.add(
                Level::Privacy,
                "Menyimpan nama komputer pembuatnya",
                "Pintasan mencatat nama komputer tempat ia dibuat.",
                [&link.machine],
            );
        }
    }
    if link.target.is_empty() {
        report.limit_main(at("Tujuan pintasan tidak tersimpan dalam bentuk yang bisa dibaca"));
    }

    let command = format!("{} {}", link.target, link.arguments);
    let program = link.target.rsplit(['\\', '/']).next().unwrap_or_default().to_lowercase();
    let lower = link.arguments.to_lowercase();
    let runner = RUNNERS.contains(&program.as_str());
    if runner && !link.arguments.trim().is_empty() {
        let remote = lower.contains("http:") || lower.contains("https:") || lower.contains("\\\\");
        // Menu Start program resmi kadang memanggil .bat di folder pemasangannya sendiri.
        let script = [".js", ".vbs", ".hta", ".ps1", ".bat"].iter().any(|e| lower.contains(e))
            && !lower.contains(":\\program files");
        let level = if remote || script { Level::Danger } else { Level::Warning };
        report.add(
            level,
            at("Pintasan menjalankan perintah"),
            "Pintasan biasa hanya membuka program atau folder. Yang ini menitipkan perintah ke \
             alat bawaan Windows.",
            [&command],
        );
    }
    if !link.arguments.is_empty() {
        let lang = if program.starts_with("powershell") || program.starts_with("pwsh") {
            Lang::PowerShell
        } else {
            Lang::Batch
        };
        let where_ = if place.is_empty() { "di argumen pintasan" } else { place };
        script::scan(report, &command, lang, where_);
    }
    // Kotak Properties hanya menampilkan sekitar 260 huruf pertama.
    let padded = link.arguments.contains(&" ".repeat(20)) || link.arguments.contains(['\n', '\t']);
    if link.arguments.chars().count() > 260 || padded {
        report.add(
            Level::Danger,
            at("Perintah pintasan disembunyikan"),
            "Argumennya terlalu panjang atau didorong dengan spasi, sehingga tidak terlihat di \
             jendela Properties.",
            [format!("Panjang argumen: {} huruf", link.arguments.chars().count())],
        );
    }
    if link.target.starts_with("\\\\") {
        report.add(
            Level::Warning,
            at("Pintasan menuju komputer lain"),
            "Tujuannya berada di jaringan, bukan di komputer ini.",
            [&link.target],
        );
    }
    if runner && link.minimized {
        report.add(
            Level::Warning,
            at("Perintah dijalankan dengan jendela diperkecil"),
            "Jendelanya tidak akan terlihat di layar saat perintah berjalan.",
            super::NO_EVIDENCE,
        );
    }
    Ok(())
}

fn parse(d: &[u8]) -> Option<Link> {
    let flags = u32le(d, 20)?;
    let mut link = Link { minimized: u32le(d, 60)? == 7, ..Default::default() };
    let mut note = |label: &str, value: Option<String>| {
        link.notes.extend(value.map(|v| (label.to_string(), v)));
    };
    note("Tujuan dibuat", u64le(d, 28).and_then(fmt_filetime));
    note("Tujuan terakhir dibuka", u64le(d, 36).and_then(fmt_filetime));
    note("Tujuan terakhir diubah", u64le(d, 44).and_then(fmt_filetime));
    note("Ukuran tujuan", u32le(d, 52).filter(|&s| s > 0).map(|s| fmt_size(s.into())));
    let mut pos = 76;
    let mut from_list = String::new();
    if flags & 0x1 != 0 {
        let size = u16le(d, pos)? as usize;
        from_list = id_list(d.get(pos + 2..pos + 2 + size)?);
        pos += 2 + size;
    }
    if flags & 0x2 != 0 {
        let size = u32le(d, pos)? as usize;
        let info = d.get(pos..pos.checked_add(size)?)?;
        link.target = link_info(info).unwrap_or_default();
        link.notes.extend(volume(info));
        pos += size;
    }
    let unicode = flags & 0x80 != 0;
    let mut relative = String::new();
    for bit in 2..7 {
        if flags >> bit & 1 == 0 {
            continue;
        }
        let count = u16le(d, pos)? as usize;
        let bytes = if unicode { count * 2 } else { count };
        let raw = d.get(pos + 2..pos + 2 + bytes)?;
        let text = if unicode { utf16le(raw) } else { latin_or_utf8(raw) };
        pos += 2 + bytes;
        match bit {
            2 => link.description = text,
            3 => relative = text,
            4 => link.folder = text,
            5 => link.arguments = text,
            _ => link.icon = text,
        }
    }
    while let (Some(size), Some(signature)) = (u32le(d, pos), u32le(d, pos + 4)) {
        if size < 8 {
            break;
        }
        let Some(block) = pos.checked_add(size as usize).and_then(|end| d.get(pos..end)) else { break };
        match signature {
            0xA000_0001 if link.target.is_empty() => {
                let wide = utf16le(block.get(268..788).unwrap_or_default());
                link.target = wide.split('\0').next().unwrap_or_default().to_string();
            }
            0xA000_0003 => {
                link.machine = until_nul(block.get(16..32).unwrap_or_default());
                // Nomor unik bergaya lama memuat alamat kartu jaringan di 6 byte terakhirnya.
                if let Some(id) = block.get(48..64).filter(|id| id[7] >> 4 == 1) {
                    let mac: Vec<String> = id[10..].iter().map(|b| format!("{b:02X}")).collect();
                    link.notes.push(("Alamat jaringan komputer pembuat".into(), mac.join("-")));
                }
            }
            _ => {}
        }
        pos += size as usize;
    }
    if link.target.is_empty() {
        link.target = if from_list.is_empty() { relative } else { from_list };
    }
    Some(link)
}

fn until_nul(raw: &[u8]) -> String {
    latin_or_utf8(raw.split(|&b| b == 0).next().unwrap_or_default())
}

/// Jenis, nomor seri, dan nama disk tempat tujuannya berada.
fn volume(d: &[u8]) -> Option<Row> {
    if u32le(d, 8)? & 1 == 0 {
        return None;
    }
    let v = d.get(u32le(d, 12)? as usize..)?;
    let kind = match u32le(v, 4)? {
        2 => "USB atau kartu memori",
        3 => "disk komputer",
        4 => "folder jaringan",
        5 => "CD/DVD",
        _ => "jenis tidak dikenal",
    };
    let serial = u32le(v, 8)?;
    let label = v.get(u32le(v, 12)? as usize..).map(until_nul).unwrap_or_default();
    let label = if label.is_empty() { label } else { format!(", \"{label}\"") };
    let serial = format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF);
    Some(("Disk tujuan".into(), format!("{kind}{label}, nomor seri {serial}")))
}

fn link_info(d: &[u8]) -> Option<String> {
    let flags = u32le(d, 8)?;
    let ansi = |offset: usize| Some(until_nul(d.get(offset..)?));
    let suffix = ansi(u32le(d, 24)? as usize).unwrap_or_default();
    if flags & 1 != 0 {
        // Header yang lebih panjang menyediakan versi Unicode.
        if u32le(d, 4)? >= 0x24
            && let Some(raw) = d.get(u32le(d, 28)? as usize..)
        {
            let text = utf16le(raw);
            let base = text.split('\0').next().unwrap_or_default();
            if !base.is_empty() {
                return Some(format!("{base}{suffix}"));
            }
        }
        return Some(format!("{}{suffix}", ansi(u32le(d, 16)? as usize)?));
    }
    let network = u32le(d, 20)? as usize;
    let share = ansi(network + u32le(d, network + 8)? as usize)?;
    Some(format!("{share}\\{suffix}"))
}

/// Susun ulang jalur dari daftar item shell: huruf drive lalu nama tiap folder.
fn id_list(d: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut pos = 0;
    while let Some(size) = u16le(d, pos).map(usize::from).filter(|&s| s >= 3) {
        let Some(item) = d.get(pos + 2..pos + size) else { break };
        match item[0] & 0x70 {
            0x20 if item.len() > 3 => parts.push(until_nul(&item[1..]).trim_end_matches('\\').to_string()),
            0x30 if item.len() > 12 => parts.push(if item[0] & 4 != 0 {
                utf16le(&item[12..]).split('\0').next().unwrap_or_default().to_string()
            } else {
                until_nul(&item[12..])
            }),
            _ => {}
        }
        pos += size;
    }
    parts.retain(|p| !p.is_empty());
    parts.join("\\")
}

pub fn url_file(report: &mut Report, text: &str, place: &str) {
    let at = |t: &str| if place.is_empty() { t.to_string() } else { format!("{t} ({place})") };
    let get = |key: &str| {
        text.lines()
            .filter_map(|l| l.split_once('='))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let Some(target) = get("URL") else {
        report.limit_main(at("Tujuan pintasan tidak ditemukan"));
        return;
    };
    if place.is_empty() {
        report.meta("Tujuan", &target);
        report.meta_opt("Ikon", get("IconFile"));
    }
    let lower = target.to_lowercase();
    let network = |s: &str| {
        s.starts_with("\\\\") || s.starts_with("file://") && !s.starts_with("file:///")
            || contains(s.as_bytes(), b"@ssl\\") || contains(s.as_bytes(), b"davwwwroot")
    };
    let path = lower.split(['?', '#']).next().unwrap_or_default();
    if network(&lower) || lower.starts_with("file:") && is_runnable_ext(&extension(path)) {
        report.add(
            Level::Danger,
            at("Pintasan membuka file, bukan halaman web"),
            "Pintasan internet seharusnya menuju situs. Yang ini bisa menjalankan file dari \
             komputer lain.",
            [&target],
        );
    } else if lower.starts_with("http:") || lower.starts_with("https:") {
        report.add(Level::Info, at("Membuka halaman web"), "Pastikan alamatnya kamu kenal.", [&target]);
    } else {
        report.add(
            Level::Warning,
            at("Pintasan memakai alamat yang tidak biasa"),
            "Alamat ini membuka aplikasi lain, bukan halaman web.",
            [&target],
        );
    }
    if let Some(icon) = get("IconFile").filter(|i| network(&i.to_lowercase())) {
        report.add(
            Level::Warning,
            at("Ikon pintasan diambil dari komputer lain"),
            "Hanya dengan melihat foldernya, Windows bisa mengirim data masukmu ke alamat ini.",
            [icon],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(target: &str, arguments: &str) -> Vec<u8> {
        let mut d = vec![0u8; 76];
        d[0] = 0x4C;
        d[20..24].copy_from_slice(&(0x80u32 | 0x8 | 0x20).to_le_bytes());
        for text in [target, arguments] {
            let units: Vec<u16> = text.encode_utf16().collect();
            d.extend((units.len() as u16).to_le_bytes());
            d.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        }
        d.extend([0; 4]);
        d
    }

    #[test]
    fn commands_in_shortcuts() {
        let check = |target: &str, arguments: &str| {
            let mut r = Report::new("x.lnk", 1);
            lnk(&mut r, &link(target, arguments), "").unwrap();
            r.findings.iter().map(|f| f.level).min()
        };
        let mshta = "C:\\Windows\\System32\\mshta.exe";
        assert_eq!(check(mshta, "https://a.example/x"), Some(Level::Danger));
        assert_eq!(check("C:\\Windows\\cmd.exe", "/c echo halo"), Some(Level::Warning));
        let installed = "/k \"C:\\Program Files\\nodejs\\nodevars.bat\"";
        assert_eq!(check("C:\\Windows\\cmd.exe", installed), Some(Level::Warning));
        assert_eq!(check("C:\\Windows\\cmd.exe", "/c data\\buka.bat"), Some(Level::Danger));
        assert_eq!(check("C:\\Program Files\\App\\app.exe", ""), None);
        assert_eq!(check("C:\\a.exe", &format!("a{}b", " ".repeat(300))), Some(Level::Danger));
    }

    #[test]
    fn damaged_links_do_not_panic() {
        let full = link("C:\\a.exe", "-x");
        for len in 0..full.len() {
            parse(&full[..len]);
        }
        let mut noisy = vec![0xFF; 200];
        noisy[20] = 0x7F;
        parse(&noisy);
        link_info(&noisy);
        volume(&noisy);
        volume(&[1; 40]);
        id_list(&noisy);
    }

    #[test]
    fn url_targets() {
        let check = |url: &str| {
            let mut r = Report::new("x.url", 1);
            url_file(&mut r, &format!("[InternetShortcut]\r\nURL={url}\r\n"), "");
            r.findings[0].level
        };
        assert_eq!(check("https://a.example/"), Level::Info);
        assert_eq!(check("file://1.2.3.4/a/b.exe"), Level::Danger);
        assert_eq!(check("ms-settings:about"), Level::Warning);
    }
}
