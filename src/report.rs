//! Bentuk laporan, tingkat temuan, dan kesimpulan.

use crate::util::{clean, clean_lines, fmt_size};

/// Panjang teks paling banyak untuk satu nilai atau satu bukti.
const MAX_TEXT: usize = 300;
/// Panjang teks paling banyak untuk satu baris data mentah.
const MAX_RAW: usize = 1000;
/// Banyaknya baris data mentah dalam satu kelompok.
const MAX_ROWS: usize = 300;
/// Banyaknya bukti yang ditampilkan untuk satu temuan.
const MAX_EVIDENCE: usize = 8;
/// Setelah sebanyak ini, temuan baru digabung per tingkat supaya laporan tetap terbaca.
const MAX_FINDINGS: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Danger,
    Warning,
    Privacy,
    Info,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Danger => "Bahaya",
            Level::Warning => "Waspada",
            Level::Privacy => "Privasi",
            Level::Info => "Info",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    /// Arti temuan dalam bahasa sehari-hari.
    pub meaning: String,
    pub evidence: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Dangerous,
    Caution,
    /// Tidak ada tanda bahaya, tetapi isi utamanya memang tidak bisa dibaca.
    Unchecked,
    NoSigns,
}

impl Verdict {
    pub fn title(self) -> &'static str {
        match self {
            Verdict::Dangerous => "KEMUNGKINAN BERBAHAYA",
            Verdict::Caution => "PERLU WASPADA",
            Verdict::Unchecked => "ISINYA BELUM BISA DIPASTIKAN",
            Verdict::NoSigns => "TIDAK ADA TANDA BAHAYA",
        }
    }

    pub fn advice(self) -> &'static str {
        match self {
            Verdict::Dangerous => {
                "Jangan dibuka, kecuali kamu benar-benar tahu asal dan fungsinya."
            }
            Verdict::Caution => {
                "Bisa saja wajar. Pastikan dulu kamu mengenal pengirim dan kegunaannya."
            }
            Verdict::Unchecked => {
                "Isi utamanya tidak bisa diperiksa. Lihat bagian yang tidak diperiksa di bawah."
            }
            Verdict::NoSigns => "Ini bukan jaminan aman. Tetap pastikan kamu mengenal asalnya.",
        }
    }
}

/// Daftar panjang yang ditampilkan terpisah, misalnya isi arsip atau pratinjau skrip.
#[derive(Clone, Debug)]
pub struct Block {
    pub title: String,
    pub text: String,
}

/// Pasangan nama dan nilai.
pub type Row = (String, String);

/// Data mentah dari satu sumber, misalnya semua isian EXIF sebuah foto.
#[derive(Clone, Debug)]
pub struct Group {
    pub title: String,
    pub rows: Vec<Row>,
}

/// Nama metadata yang menjawab "siapa", "kapan", "di mana", dan "dengan apa", urut dari yang
/// paling bisa dipercaya.
const WHO: [&str; 7] = [
    "Penulis", "Artis", "Pembuat", "Pengirim", "Pemilik kamera", "Terakhir diubah oleh",
    "Perusahaan",
];
const WHEN: [&str; 10] = [
    "Tanggal pengambilan", "Tanggal perekaman", "Dibuat (menurut dokumen)",
    "Dibuat (menurut penginstal)", "Dibuat (menurut gambar)", "Dibuat (menurut halaman)",
    "Ditandatangani pada", "Tanggal pembuatan (menurut program)", "Tanggal kirim",
    "Dipadatkan pada",
];
const WHERE: [&str; 5] =
    ["Lokasi GPS", "Tempat", "Folder asal", "Nama komputer pembuat", "Disimpan dari"];
const WITH: [&str; 8] = [
    "Kamera", "Model perangkat", "Merek perangkat", "Aplikasi pembuat", "Aplikasi",
    "Pengolah PDF", "Aplikasi pengirim", "Aplikasi terakhir",
];

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub file_name: String,
    pub kind: String,
    pub size: u64,
    /// Catatan sistem tentang file ini: letak, waktu, pemilik. Bukan bagian dari isinya.
    pub system: Vec<Row>,
    /// Keterangan yang tersimpan di dalam file.
    pub meta: Vec<Row>,
    /// Semua data mentah, dikelompokkan menurut sumbernya.
    pub groups: Vec<Group>,
    pub findings: Vec<Finding>,
    pub blocks: Vec<Block>,
    /// Bagian yang tidak bisa diperiksa.
    pub limits: Vec<String>,
    main_content_unchecked: bool,
    /// Waktu tertua yang dicatat sistem untuk file ini.
    pub since: Option<String>,
}

impl Report {
    pub fn new(file_name: &str, size: u64) -> Self {
        Report { file_name: clean(file_name, MAX_TEXT), size, ..Default::default() }
    }

    /// Tambah metadata. Nilai kosong diabaikan.
    pub fn meta(&mut self, label: &str, value: impl AsRef<str>) {
        let value = clean(value.as_ref(), MAX_TEXT);
        if !value.is_empty() && !self.meta.iter().any(|(l, v)| l == label && *v == value) {
            self.meta.push((label.to_string(), value));
        }
    }

    pub fn has_meta(&self, label: &str) -> bool {
        self.meta.iter().any(|(l, _)| l == label)
    }

    /// Seperti [`Report::meta`], tetapi hanya kalau nama itu belum terisi.
    pub fn meta_new(&mut self, label: &str, value: Option<impl AsRef<str>>) {
        if !self.has_meta(label) {
            self.meta_opt(label, value);
        }
    }

    pub fn system(&mut self, label: &str, value: impl AsRef<str>) {
        let value = clean(value.as_ref(), MAX_RAW);
        if !value.is_empty() {
            self.system.push((label.to_string(), value));
        }
    }

    /// Tambah data mentah. Baris kosong dan baris kembar dibuang.
    pub fn group(&mut self, title: &str, rows: impl IntoIterator<Item = Row>) {
        let index = self.groups.iter().position(|g| g.title == title);
        let mut group = match index {
            Some(i) => self.groups.remove(i),
            None => Group { title: title.to_string(), rows: Vec::new() },
        };
        for (label, value) in rows {
            let row = (clean(&label, 120), clean(&value, MAX_RAW));
            if row.1.is_empty() || group.rows.contains(&row) {
                continue;
            }
            if group.rows.len() == MAX_ROWS {
                self.limit(format!("{title}: hanya {MAX_ROWS} baris pertama yang ditampilkan."));
                break;
            }
            group.rows.push(row);
        }
        if !group.rows.is_empty() {
            self.groups.insert(index.unwrap_or(self.groups.len()), group);
        }
    }

    /// Jawaban singkat: siapa pembuatnya, kapan, di mana, dan dengan apa.
    ///
    /// Yang tidak tercatat tetap disebut, supaya tidak dikira terlewat.
    pub fn origin(&self) -> [(&'static str, String); 4] {
        let first = |names: &[&str]| {
            names.iter().find_map(|n| self.meta.iter().find(|(l, _)| l == n)).map(|(_, v)| v.clone())
        };
        let missing = || {
            if self.main_content_unchecked {
                "Tidak bisa dipastikan, isinya tidak terbaca".to_string()
            } else {
                "Tidak tercatat di dalam file".to_string()
            }
        };
        let when = first(&WHEN).unwrap_or_else(|| match &self.since {
            Some(t) => format!("{}. Menurut sistem, sudah ada sejak {t}", missing()),
            None => missing(),
        });
        // Nama tempat lebih mudah dibaca, titiknya lebih tepat. Kalau ada, keduanya ditulis.
        let place = match (first(&["Tempat"]), first(&["Lokasi GPS"])) {
            (Some(name), Some(point)) => Some(format!("{name} ({point})")),
            _ => first(&WHERE),
        };
        [
            ("Pembuat", first(&WHO).unwrap_or_else(missing)),
            ("Waktu dibuat", when),
            ("Lokasi dibuat", place.unwrap_or_else(missing)),
            ("Dibuat dengan", first(&WITH).unwrap_or_else(missing)),
        ]
    }

    pub fn meta_opt(&mut self, label: &str, value: Option<impl AsRef<str>>) {
        if let Some(value) = value {
            self.meta(label, value);
        }
    }

    /// Tambah temuan. Judul yang sama digabung supaya laporan tidak berulang-ulang.
    pub fn add<S: AsRef<str>>(
        &mut self,
        level: Level,
        title: impl AsRef<str>,
        meaning: impl Into<String>,
        evidence: impl IntoIterator<Item = S>,
    ) {
        let title = clean(title.as_ref(), MAX_TEXT);
        let known = self.findings.iter().any(|f| f.title == title);
        if !known && self.findings.len() >= MAX_FINDINGS {
            let group = format!("Temuan lain bertingkat {}", level.label());
            // Paling banyak empat kelompok, satu untuk tiap tingkat.
            if title != group {
                if !self.findings.iter().any(|f| f.title == group) {
                    let meaning = "Digabung karena jumlahnya terlalu banyak.".to_string();
                    self.findings.push(Finding { level, title: group.clone(), meaning, evidence: Vec::new() });
                }
                self.add(level, group, "", [title]);
            }
            return;
        }
        let index = match self.findings.iter().position(|f| f.title == title) {
            Some(i) => i,
            None => {
                let meaning = meaning.into();
                self.findings.push(Finding { level, title, meaning, evidence: Vec::new() });
                self.findings.len() - 1
            }
        };
        let found = &mut self.findings[index];
        found.level = found.level.min(level);
        for item in evidence {
            let item = clean(item.as_ref(), MAX_TEXT);
            if item.is_empty() || found.evidence.contains(&item) {
                continue;
            }
            if found.evidence.len() == MAX_EVIDENCE {
                found.evidence.push("… dan lainnya".to_string());
            }
            if found.evidence.len() > MAX_EVIDENCE {
                break;
            }
            found.evidence.push(item);
        }
    }

    pub fn block(&mut self, title: &str, text: &str, max_lines: usize) {
        let text = clean_lines(text, max_lines, 200);
        if !text.is_empty() {
            self.blocks.push(Block { title: title.to_string(), text });
        }
    }

    pub fn limit(&mut self, text: impl AsRef<str>) {
        let text = clean(text.as_ref(), MAX_TEXT);
        if !self.limits.contains(&text) {
            self.limits.push(text);
        }
    }

    /// Seperti [`Report::limit`], untuk kasus isi utamanya sama sekali tidak terbaca.
    pub fn limit_main(&mut self, text: impl AsRef<str>) {
        self.main_content_unchecked = true;
        self.limit(text);
    }

    pub fn has(&self, level: Level) -> bool {
        self.findings.iter().any(|f| f.level == level)
    }

    /// Hanya Bahaya dan Waspada yang menentukan. Privasi tidak membuat file berbahaya.
    pub fn verdict(&self) -> Verdict {
        if self.has(Level::Danger) {
            Verdict::Dangerous
        } else if self.has(Level::Warning) {
            Verdict::Caution
        } else if self.main_content_unchecked {
            Verdict::Unchecked
        } else {
            Verdict::NoSigns
        }
    }

    pub fn sort(&mut self) {
        self.findings.sort_by_key(|f| f.level);
    }

    /// Laporan lengkap dalam bentuk teks, dipakai terminal dan tombol salin.
    pub fn to_text(&self) -> String {
        let verdict = self.verdict();
        let mut out = format!(
            "{}\n{}\n\nFile    : {}\nJenis   : {}\nUkuran  : {}\n",
            verdict.title(),
            verdict.advice(),
            self.file_name,
            self.kind,
            fmt_size(self.size)
        );
        let origin = self.origin().map(|(l, v)| (l.to_string(), v));
        push_rows(&mut out, "Asal-usul", &origin);
        out.push_str("\n== Temuan ==\n");
        if self.findings.is_empty() {
            out.push_str("Tidak ada.\n");
        }
        for f in &self.findings {
            let tag = format!("[{}]", f.level.label());
            out.push_str(&format!("{tag:<9} {}\n", f.title));
            out.push_str(&format!("          {}\n", f.meaning));
            for e in &f.evidence {
                out.push_str(&format!("          - {e}\n"));
            }
        }
        if !self.limits.is_empty() {
            out.push_str("\n== Tidak diperiksa ==\n");
            for l in &self.limits {
                out.push_str(&format!("- {l}\n"));
            }
        }
        push_rows(&mut out, META_TITLE, &self.meta);
        push_rows(&mut out, SYSTEM_TITLE, &self.system);
        for g in &self.groups {
            push_rows(&mut out, &g.title, &g.rows);
        }
        for b in &self.blocks {
            out.push_str(&format!("\n== {} ==\n{}\n", b.title, b.text));
        }
        out
    }
}

pub const META_TITLE: &str = "Keterangan di dalam file";
pub const SYSTEM_TITLE: &str = "Catatan di komputer ini";

fn push_rows(out: &mut String, title: &str, rows: &[Row]) {
    if rows.is_empty() {
        return;
    }
    out.push_str(&format!("\n== {title} ==\n"));
    // Nama yang sangat panjang tidak ikut melebarkan kolom.
    let width = rows.iter().map(|(l, _)| l.chars().count()).max().unwrap_or(0).min(40);
    for (label, value) in rows {
        out.push_str(&format!("{label:<width$} : {value}\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: [&str; 0] = [];

    #[test]
    fn privacy_does_not_affect_verdict() {
        let mut r = Report::new("a.jpg", 1);
        assert_eq!(r.verdict(), Verdict::NoSigns);
        r.add(Level::Privacy, "Lokasi", "x", NONE);
        r.add(Level::Info, "Info", "x", NONE);
        assert_eq!(r.verdict(), Verdict::NoSigns);
        r.limit_main("terkunci");
        assert_eq!(r.verdict(), Verdict::Unchecked);
        r.add(Level::Warning, "W", "x", NONE);
        assert_eq!(r.verdict(), Verdict::Caution);
        r.add(Level::Danger, "D", "x", NONE);
        assert_eq!(r.verdict(), Verdict::Dangerous);
    }

    #[test]
    fn same_title_is_merged_and_escalated() {
        let mut r = Report::new("a", 1);
        r.add(Level::Info, "T", "x", ["1"]);
        r.add(Level::Danger, "T", "x", ["1", "2"]);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].level, Level::Danger);
        assert_eq!(r.findings[0].evidence, ["1", "2"]);
        r.add(Level::Info, "T", "x", (0..50).map(|n| format!("b{n}")));
        assert_eq!(r.findings[0].evidence.len(), MAX_EVIDENCE + 1);
    }

    #[test]
    fn many_findings_are_grouped_without_losing_danger() {
        let mut r = Report::new("a", 1);
        for n in 0..500 {
            r.add(Level::Warning, format!("W{n}"), "x", ["e"]);
        }
        r.add(Level::Danger, "D", "x", ["e"]);
        assert_eq!(r.findings.len(), MAX_FINDINGS + 2);
        assert_eq!(r.verdict(), Verdict::Dangerous);
        assert_eq!(r.findings.last().unwrap().evidence, ["D"]);
    }

    #[test]
    fn origin_answers_or_admits() {
        let mut r = Report::new("a", 1);
        assert!(r.origin().iter().all(|(_, v)| v == "Tidak tercatat di dalam file"));
        r.meta("Perusahaan", "PT Contoh");
        r.meta("Penulis", "Budi");
        r.meta("Lokasi GPS", "-6.2, 106.8");
        r.since = Some("1 Mei 2024".into());
        let [who, when, place, with] = r.origin();
        assert_eq!((who.1.as_str(), place.1.as_str()), ("Budi", "-6.2, 106.8"));
        assert!(when.1.contains("sudah ada sejak 1 Mei 2024"));
        r.meta("Tempat", "Jakarta");
        assert_eq!(r.origin()[2].1, "Jakarta (-6.2, 106.8)");
        r.limit_main("terkunci");
        assert_eq!(with.1, "Tidak tercatat di dalam file");
        assert!(r.origin()[3].1.contains("tidak terbaca"));
    }

    #[test]
    fn raw_rows_are_merged_and_limited() {
        let row = |n: usize| (format!("k{n}"), "v".to_string());
        let mut r = Report::new("a", 1);
        r.group("Kosong", [("a".to_string(), " ".to_string())]);
        assert!(r.groups.is_empty());
        r.group("G", [row(1), row(1)]);
        r.group("G", (0..1000).map(row));
        assert_eq!((r.groups.len(), r.groups[0].rows.len()), (1, MAX_ROWS));
        assert_eq!(r.limits.len(), 1);
    }

    #[test]
    fn file_text_is_cleaned() {
        let mut r = Report::new("a\u{202E}gpj.exe", 1);
        r.meta("Judul", "\x1b[2Jhalo");
        let text = r.to_text();
        assert!(text.contains("a[U+202E]gpj.exe"));
        assert!(!text.contains('\x1b'));
    }
}
