//! Catatan sistem tentang sebuah file: letak, waktu, pemilik, dan asal unduhannya.

use std::fs::Metadata;
use std::path::Path;
use std::time::SystemTime;

use crate::report::Report;
use crate::util::{fmt_size, fmt_time, thousands};

pub fn describe(report: &mut Report, path: &Path, info: &Metadata, hash: &str) {
    let folder = path.parent().unwrap_or(path);
    report.system("Folder", folder.to_string_lossy());
    report.system("Ukuran persis", format!("{} byte", thousands(info.len())));

    let (created, modified) = (info.created().ok(), info.modified().ok());
    let show = |t: Option<SystemTime>| t.and_then(fmt_time);
    // Windows mengisi waktu "dibuat" saat file muncul di folder itu, termasuk karena disalin.
    let copied = created.zip(modified).is_some_and(|(c, m)| {
        c.duration_since(m).is_ok_and(|gap| gap.as_secs() > 2)
    });
    if let Some(t) = show(created) {
        let note = if copied { " (disalin atau diunduh, isinya lebih tua)" } else { "" };
        report.system("Dibuat di folder ini", format!("{t}{note}"));
    }
    if let Some(t) = show(modified) {
        report.system("Isi terakhir diubah", t);
    }
    if let Some(t) = show(info.accessed().ok()) {
        report.system("Terakhir dibuka", t);
    }
    let oldest = created.into_iter().chain(modified).min();
    report.since = show(oldest);

    #[cfg(windows)]
    windows::describe(report, path, info);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        report.system("Pemilik", format!("pengguna {}, grup {}", info.uid(), info.gid()));
        report.system("Hak akses", format!("{:o}", info.mode() & 0o7777));
        report.system("Ukuran di disk", fmt_size(info.blocks() * 512));
    }
    report.system("SHA-256", hash);
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::fs::{File, Metadata};
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{LookupAccountSidW, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        GetCompressedFileSizeW, GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW,
        WIN32_FIND_STREAM_DATA,
    };

    use super::fmt_size;
    use crate::report::{Level, Report, Row};
    use crate::util::decode_text;

    const ATTRIBUTES: [(u32, &str); 10] = [
        (0x1, "hanya-baca"),
        (0x2, "tersembunyi"),
        (0x4, "sistem"),
        (0x20, "siap diarsipkan"),
        (0x100, "sementara"),
        (0x400, "tautan"),
        (0x800, "dipadatkan"),
        (0x1000, "tidak tersimpan di komputer ini"),
        (0x4000, "dienkripsi Windows"),
        (0x40_0000, "tersimpan di awan"),
    ];

    pub fn describe(report: &mut Report, path: &Path, info: &Metadata) {
        let wide = wide(path);
        if let Some(size) = size_on_disk(&wide) {
            report.system("Ukuran di disk", fmt_size(size));
        }
        if let Some(owner) = owner(&wide) {
            report.system("Pemilik di Windows", owner);
        }
        if let Some(drive) = drive(&wide) {
            report.system("Penyimpanan", drive);
        }
        let attrs = info.file_attributes();
        let set: Vec<&str> =
            ATTRIBUTES.iter().filter(|(bit, _)| attrs & bit != 0).map(|(_, n)| *n).collect();
        report.system("Atribut", set.join(", "));

        let extra: Vec<Row> = streams(&wide)
            .into_iter()
            .map(|(name, size)| (name, fmt_size(size)))
            .collect();
        report.group("Data tersembunyi yang menempel (NTFS)", extra);
        download_origin(report, path);
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    fn until_nul(text: &[u16]) -> String {
        String::from_utf16_lossy(text.split(|&c| c == 0).next().unwrap_or_default())
    }

    fn size_on_disk(path: &[u16]) -> Option<u64> {
        let mut high = 0u32;
        // SAFETY: `path` diakhiri nol dan `high` hidup selama pemanggilan.
        let low = unsafe { GetCompressedFileSizeW(path.as_ptr(), &mut high) };
        // Nilai gagal juga bisa berarti ukuran sungguhan, tetapi hanya untuk file hampir 4 GB.
        (low != u32::MAX).then_some(u64::from(high) << 32 | u64::from(low))
    }

    fn owner(path: &[u16]) -> Option<String> {
        let mut sid = null_mut();
        let mut descriptor = null_mut();
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
        let mut kind = 0;
        // SAFETY: `path` diakhiri nol, ukuran penyangga sesuai panjangnya, `sid` hanya dipakai
        // sebelum `descriptor` yang memuatnya dilepas.
        let found = unsafe {
            let code = GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            );
            if code != 0 {
                return None;
            }
            let found = !sid.is_null()
                && LookupAccountSidW(
                    null(),
                    sid,
                    name.as_mut_ptr(),
                    &mut name_len,
                    domain.as_mut_ptr(),
                    &mut domain_len,
                    &mut kind,
                ) != 0;
            LocalFree(descriptor);
            found
        };
        if !found {
            return Some("Akun dari komputer lain (tidak dikenal di sini)".to_string());
        }
        let (name, domain) = (until_nul(&name), until_nul(&domain));
        Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") })
    }

    fn drive(path: &[u16]) -> Option<String> {
        let mut root = [0u16; 512];
        let (mut label, mut system) = ([0u16; 261], [0u16; 261]);
        // SAFETY: semua penyangga hidup selama pemanggilan dan ukurannya diberikan dengan benar.
        let kind = unsafe {
            if GetVolumePathNameW(path.as_ptr(), root.as_mut_ptr(), root.len() as u32) == 0 {
                return None;
            }
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                null_mut(),
                null_mut(),
                null_mut(),
                system.as_mut_ptr(),
                system.len() as u32,
            );
            GetDriveTypeW(root.as_ptr())
        };
        let kind = match kind {
            2 => "USB atau kartu memori",
            3 => "disk komputer",
            4 => "folder jaringan",
            5 => "CD/DVD",
            6 => "disk di memori",
            _ => "jenis tidak dikenal",
        };
        let mut parts = vec![until_nul(&root)];
        parts.extend(Some(until_nul(&label)).filter(|l| !l.is_empty()).map(|l| format!("\"{l}\"")));
        parts.push(kind.to_string());
        parts.extend(Some(until_nul(&system)).filter(|s| !s.is_empty()));
        Some(parts.join(", "))
    }

    /// Aliran data tambahan NTFS, yang tidak terlihat di Explorer.
    fn streams(path: &[u16]) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        let mut data = WIN32_FIND_STREAM_DATA { StreamSize: 0, cStreamName: [0; 296] };
        let pointer = (&raw mut data).cast::<c_void>();
        // SAFETY: `pointer` menunjuk struktur yang sesuai dengan tingkat informasi yang diminta,
        // dan pencarian yang berhasil dibuka selalu ditutup.
        unsafe {
            let search = FindFirstStreamW(path.as_ptr(), FindStreamInfoStandard, pointer, 0);
            if search == INVALID_HANDLE_VALUE {
                return out;
            }
            loop {
                let found = pointer.cast::<WIN32_FIND_STREAM_DATA>().read();
                let name = until_nul(&found.cStreamName);
                let name = name.trim_end_matches(":$DATA").trim_start_matches(':');
                if !name.is_empty() {
                    out.push((name.to_string(), found.StreamSize.max(0) as u64));
                }
                if out.len() >= 100 || FindNextStreamW(search, pointer) == 0 {
                    break;
                }
            }
            FindClose(search);
        }
        out
    }

    /// Catatan asal unduhan yang ditempelkan Windows pada file dari internet.
    fn download_origin(report: &mut Report, path: &Path) {
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        let Ok(file) = File::open(stream) else { return };
        let mut raw = Vec::new();
        let _ = file.take(16 * 1024).read_to_end(&mut raw);
        let text = decode_text(&raw).unwrap_or_default();
        let value = |key: &str| {
            text.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
                .map(|(_, v)| v.trim().to_string())
        };
        let mut evidence = Vec::new();
        for (label, key) in [
            ("Diunduh dari", "HostUrl"),
            ("Halaman asal", "ReferrerUrl"),
            ("Diunduh dengan", "LastWriterPackageFamilyName"),
        ] {
            if let Some(v) = value(key) {
                report.system(label, &v);
                evidence.push(format!("{label}: {v}"));
            }
        }
        match value("ZoneId").as_deref() {
            Some("3" | "4") => report.add(
                Level::Info,
                "File diunduh dari internet",
                "Windows mencatat bahwa file ini berasal dari luar komputermu.",
                evidence,
            ),
            Some("1" | "2") => report.add(
                Level::Info,
                "File berasal dari komputer lain",
                "Windows mencatat bahwa file ini datang dari jaringan yang kamu percayai.",
                evidence,
            ),
            _ => {}
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn windows_knows_owner_drive_and_streams() {
            let path = std::env::temp_dir().join(format!("inspect-file-sistem-{}.txt", std::process::id()));
            std::fs::write(&path, "halo").unwrap();
            let mut hidden = path.as_os_str().to_owned();
            hidden.push(":rahasia");
            std::fs::write(&hidden, "12345").unwrap();
            let w = wide(&path);
            let result = (owner(&w), drive(&w), streams(&w));
            std::fs::remove_file(&path).unwrap();
            assert!(result.0.is_some_and(|o| !o.is_empty()));
            assert!(result.1.is_some_and(|d| d.contains(":\\")));
            assert_eq!(result.2, [("rahasia".to_string(), 5)]);
        }
    }
}
