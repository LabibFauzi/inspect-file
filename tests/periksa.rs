//! Uji menyeluruh: file sungguhan di disk, dari jenis sampai kesimpulan.

use std::io::Write;
use std::path::PathBuf;

use inspect_file::analyze::inspect;
use inspect_file::report::{Level, Report, Verdict};

/// Folder sementara yang terhapus sendiri.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("inspect-file-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    fn check(&self, name: &str, data: &[u8]) -> Report {
        let path = self.0.join(name);
        std::fs::write(&path, data).unwrap();
        inspect(&path).unwrap()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, body) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(body).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn docx(extra: &[(&str, &[u8])]) -> Vec<u8> {
    let core = b"<p><dc:creator>Budi</dc:creator><cp:revision>4</cp:revision></p>";
    let mut files: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
        ("docProps/core.xml", core),
    ];
    files.extend(extra);
    zip(&files)
}

/// Program 64-bit paling kecil yang masih dikenali: header saja, tanpa isi.
fn tiny_program() -> Vec<u8> {
    let mut d = vec![0u8; 0x400];
    d[..2].copy_from_slice(b"MZ");
    d[0x3C] = 0x80;
    d[0x80..0x84].copy_from_slice(b"PE\0\0");
    d[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    d[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    d[0x96] = 0x02;
    d[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
    d
}

fn titles(r: &Report) -> String {
    r.findings.iter().map(|f| f.title.as_str()).collect::<Vec<_>>().join(" | ")
}

#[test]
fn example_from_the_readme() {
    let dir = Folder::new("contoh");
    let text = dir.check("faktur.pdf.exe", &tiny_program()).to_text();
    assert!(text.starts_with("KEMUNGKINAN BERBAHAYA\nJangan dibuka, kecuali kamu"), "{text}");
    assert!(text.contains("File    : faktur.pdf.exe\nJenis   : Program Windows\n"));
    assert!(text.contains("[Bahaya]  Nama file menyamar sebagai PDF\n"));
    #[cfg(windows)]
    assert!(text.contains("[Waspada] Program tanpa tanda tangan digital\n"));
}

#[test]
fn program_disguised_as_picture() {
    let dir = Folder::new("samaran");
    let r = dir.check("liburan.jpg", &tiny_program());
    assert_eq!(r.verdict(), Verdict::Dangerous);
    assert!(titles(&r).contains("bukan gambar"));
}

#[test]
fn ordinary_document_only_has_privacy_notes() {
    let dir = Folder::new("dokumen");
    let r = dir.check("surat.docx", &docx(&[]));
    assert_eq!(r.kind, "Dokumen Word");
    assert_eq!(r.verdict(), Verdict::NoSigns);
    assert!(r.has(Level::Privacy));
}

#[test]
fn document_threats() {
    let dir = Folder::new("ancaman");
    let rel = br#"<R><Relationship Type="x/attachedTemplate" Target="https://a.example/t.dotm" TargetMode="External"/></R>"#;
    let r = dir.check("a.docx", &docx(&[("word/_rels/settings.xml.rels", rel)]));
    assert_eq!(r.verdict(), Verdict::Dangerous, "{}", titles(&r));
    let r = dir.check("b.docm", &docx(&[("word/vbaProject.bin", b"rusak")]));
    assert_eq!(r.verdict(), Verdict::Caution);
    assert!(r.limits.iter().any(|l| l.contains("makro")));
}

#[test]
fn archive_contents() {
    let dir = Folder::new("arsip");
    let inner = docx(&[]);
    let r = dir.check("a.zip", &zip(&[("baca.txt", b"hai"), ("surat.docx", &inner)]));
    assert_eq!(r.verdict(), Verdict::NoSigns, "{}", titles(&r));
    let program = tiny_program();
    let r = dir.check("b.zip", &zip(&[("foto.png", &program), ("../x.txt", b"x")]));
    assert_eq!(r.verdict(), Verdict::Dangerous);
    assert!(titles(&r).contains("bukan gambar") && titles(&r).contains("keluar dari foldernya"));
}

#[test]
fn unreadable_content_is_admitted() {
    let dir = Folder::new("batas");
    for (name, data) in [("a.7z", b"7z\xBC\xAF\x27\x1C\0\0".as_slice()), ("b.docx", &docx(&[])[..200])] {
        let r = dir.check(name, data);
        assert_eq!(r.verdict(), Verdict::Unchecked, "{name}: {}", titles(&r));
        assert!(!r.limits.is_empty());
    }
}

#[cfg(windows)]
#[test]
fn download_origin_is_shown() {
    let dir = Folder::new("asal");
    dir.check("a.txt", b"halo");
    let stream = dir.0.join("a.txt:Zone.Identifier");
    std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://a.example/a.txt\r\n").unwrap();
    let r = inspect(&dir.0.join("a.txt")).unwrap();
    assert_eq!(r.findings[0].evidence, ["Diunduh dari: https://a.example/a.txt"]);
    assert_eq!(r.verdict(), Verdict::NoSigns);
}

#[test]
fn folders_and_missing_files_are_explained() {
    let dir = Folder::new("galat");
    assert!(inspect(&dir.0).unwrap_err().contains("folder"));
    assert_eq!(inspect(&dir.0.join("tidak-ada")).unwrap_err(), "file tidak ditemukan");
}

/// File rusak tidak boleh menjatuhkan aplikasi atau membuatnya berputar terus.
#[test]
fn damaged_files_never_stop_the_app() {
    let dir = Folder::new("rusak");
    let program = tiny_program();
    let samples: [(&str, Vec<u8>); 6] = [
        ("a.exe", program.clone()),
        ("a.docx", docx(&[("word/vbaProject.bin", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")])),
        ("a.zip", zip(&[("b.exe", &program), ("c.txt", b"halo")])),
        ("a.pdf", b"%PDF-1.5\n1 0 obj<</Type/ObjStm/Filter/FlateDecode>>\nstream\nx\nendstream <</JS(a)>>".to_vec()),
        ("a.gif", b"GIF89a\x01\0\x01\0\0\0\0\x2C\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3B".to_vec()),
        ("a.mp4", b"\0\0\0\x10ftypisom\0\0\0\0\0\0\0\x20moov\0\0\0\x18mvhd\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec()),
    ];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = |max: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % max.max(1) as u64) as usize
    };
    for (name, original) in &samples {
        for _ in 0..10 {
            let mut data = original.clone();
            for _ in 0..1 + random(8) {
                let at = random(data.len());
                data[at] = random(256) as u8;
            }
            data.truncate(data.len() - random(data.len() / 2));
            dir.check(name, &data);
        }
    }
}
