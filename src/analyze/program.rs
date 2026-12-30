//! Pemeriksa program: EXE/DLL Windows, ELF Linux, dan Mach-O macOS.

use goblin::elf::Elf;
use goblin::mach::{Mach, MachO, constants::cputype::get_arch_name_from_types};
use goblin::pe::PE;
use goblin::pe::options::{ParseMode, ParseOptions};

use super::{Input, NO_EVIDENCE, Outcome};
use crate::detect::hidden_file;
use crate::report::{Level, Report};
use crate::util::{contains, entropy, fmt_size, fmt_unix, latin_or_utf8};

const PACKED: &str = "Isi program dipadatkan atau disembunyikan";
const PACKED_MEANING: &str = "Isi aslinya baru terbuka saat dijalankan. Bisa untuk memperkecil \
    ukuran, tapi juga umum untuk menghindari antivirus.";
const INJECT: &str = "Mampu menyusup ke program lain";
const INJECT_MEANING: &str = "Gabungan fungsi ini bisa menanam kode ke program yang sedang \
    berjalan. Wajar untuk alat pengembang, tapi juga khas virus.";

pub fn pe(report: &mut Report, input: &Input) -> Outcome {
    let signed = signature(report, input);
    let options = ParseOptions::default().with_parse_mode(ParseMode::Permissive);
    // Sebagian file merusak tabel sumber dayanya; bagian lain tetap berguna.
    let pe = PE::parse_with_opts(input.data, &options)
        .or_else(|_| PE::parse_with_opts(input.data, &options.with_parse_resources(false)))
        .map_err(|e| format!("susunan programnya rusak ({e})"))?;

    let role = if pe.is_lib { "Pustaka (DLL)" } else { "Program (EXE)" };
    let optional = pe.header.optional_header;
    let shown_as = match optional.map(|o| o.windows_fields.subsystem) {
        Some(1) => ", komponen sistem atau driver",
        Some(2) => ", berjendela",
        Some(3) => ", berjalan di terminal",
        _ => "",
    };
    report.meta("Bentuk", format!("{role}{shown_as}"));
    report.meta("Arsitektur", match pe.header.coff_header.machine {
        0x14C => "x86 (32-bit)",
        0x8664 => "x64 (64-bit)",
        0xAA64 => "ARM64",
        0x1C0 | 0x1C4 => "ARM (32-bit)",
        _ => "tidak dikenal",
    });
    if pe.clr_data.is_some() {
        report.meta("Teknologi", ".NET");
    }
    // Banyak kompilator modern mengisi angka acak, jadi tanggal yang mustahil dilewati.
    let built = i64::from(pe.header.coff_header.time_date_stamp);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if (946_684_800..=now).contains(&built) {
        report.meta_opt("Tanggal pembuatan (menurut program)", fmt_unix(built));
    }

    let version = pe.resource_data.as_ref().and_then(|r| r.version_info.as_ref());
    if let Some(info) = version.map(|v| &v.string_info) {
        let company = info.company_name();
        report.meta_opt("Pembuat", company.clone());
        report.meta_opt("Produk", info.product_name());
        report.meta_opt("Keterangan", info.file_description());
        report.meta_opt("Versi", info.file_version().or_else(|| info.product_version()));
        report.meta_opt("Hak cipta", info.legal_copyright());
        report.meta_opt("Nama asli", info.original_filename());
        report.group("Data versi program", [
            ("Pembuat", company.clone()),
            ("Produk", info.product_name()),
            ("Keterangan", info.file_description()),
            ("Versi file", info.file_version()),
            ("Versi produk", info.product_version()),
            ("Nama dalam", info.internal_name()),
            ("Nama asli", info.original_filename()),
            ("Hak cipta", info.legal_copyright()),
            ("Merek dagang", info.legal_trademarks()),
            ("Komentar", info.comments()),
            ("Catatan versi pribadi", info.private_build()),
            ("Catatan versi khusus", info.special_build()),
        ].into_iter().filter_map(|(name, value)| Some((name.to_string(), value?))));
        if signed == Some(false)
            && let Some(name) = company.filter(|c| c.to_lowercase().contains("microsoft"))
        {
            report.add(
                Level::Warning,
                "Mengaku buatan Microsoft tanpa bukti",
                "Nama pembuat bisa ditulis bebas. Program Microsoft yang asli hampir selalu \
                 bertanda tangan digital.",
                [format!("Pembuat yang tertulis: {name}")],
            );
        }
    }

    // Jejak folder tempat program ini dikompilasi.
    let debug = pe.debug_data.as_ref().and_then(|d| d.codeview_pdb70_debug_info);
    if let Some(debug) = debug {
        let path = latin_or_utf8(debug.filename.split(|&b| b == 0).next().unwrap_or_default());
        report.meta("Berkas debug", &path);
        super::origin_folder(report, &path);
    }
    if let Some(o) = optional {
        let v = o.standard_fields;
        report.meta("Versi penaut", format!("{}.{}", v.major_linker_version, v.minor_linker_version));
        let w = o.windows_fields;
        report.meta("Windows minimal", format!(
            "{}.{}", w.major_subsystem_version, w.minor_subsystem_version
        ));
    }
    let sections = pe.sections.iter().map(|s| {
        let name = latin_or_utf8(s.name.split(|&b| b == 0).next().unwrap_or_default());
        (name, fmt_size(s.size_of_raw_data.into()))
    });
    report.group("Bagian program", sections);

    pe_packing(report, &pe, input.data);
    pe_abilities(report, &pe, signed);
    pe_overlay(report, &pe, input);
    Ok(())
}

/// Hasil: `Some(true)` kalau sah, `Some(false)` kalau tidak, `None` kalau tidak bisa diperiksa.
#[cfg(windows)]
fn signature(report: &mut Report, input: &Input) -> Option<bool> {
    use super::signature::{Status, check};
    let sig = check(input.path);
    let signer = sig.signer.unwrap_or_else(|| "tidak diketahui".into());
    let evidence = [format!("Penanda tangan: {signer}")];
    report.meta_opt("Ditandatangani pada", sig.signed_at);
    report.group("Sertifikat digital", sig.details);
    match sig.status {
        Status::Valid => {
            report.meta("Tanda tangan digital", format!("Sah, oleh {signer}"));
            report.limit(
                "Pencabutan sertifikat tidak dicek karena aplikasi ini tidak menghubungi internet.",
            );
            return Some(true);
        }
        Status::Missing => {
            report.meta("Tanda tangan digital", "Tidak ada");
            report.add(
                Level::Warning,
                "Program tanpa tanda tangan digital",
                "Tidak ada bukti siapa pembuatnya. Program buatan sendiri atau proyek kecil juga \
                 sering begini.",
                NO_EVIDENCE,
            );
        }
        Status::Tampered => {
            report.meta("Tanda tangan digital", "Rusak");
            report.add(
                Level::Danger,
                "Program diubah setelah ditandatangani",
                "Isinya tidak lagi sama dengan yang dikeluarkan pembuatnya.",
                evidence,
            );
        }
        Status::Revoked => {
            report.meta("Tanda tangan digital", "Dicabut");
            report.add(
                Level::Danger,
                "Tanda tangan digitalnya sudah dicabut",
                "Sertifikat ini dinyatakan tidak boleh dipercaya lagi.",
                evidence,
            );
        }
        Status::Untrusted => {
            report.meta("Tanda tangan digital", format!("Tidak tepercaya, atas nama {signer}"));
            report.add(
                Level::Warning,
                "Tanda tangan digital tidak tepercaya",
                "Siapa pun bisa membuat tanda tangan seperti ini dengan nama apa saja, atau masa \
                 berlakunya sudah habis.",
                evidence,
            );
        }
        Status::Other(code) => {
            report.meta("Tanda tangan digital", "Gagal diperiksa");
            report.limit(format!(
                "Tanda tangan digital gagal diperiksa oleh Windows (kode {:08X}).",
                code as u32
            ));
            return None;
        }
    }
    Some(false)
}

#[cfg(not(windows))]
fn signature(report: &mut Report, _input: &Input) -> Option<bool> {
    report.limit("Tanda tangan digital hanya bisa diperiksa di Windows.");
    None
}

pub fn msi_signature(report: &mut Report, input: &Input) {
    signature(report, input);
    report.add(
        Level::Info,
        "Penginstal menjalankan langkahnya sendiri",
        "Saat dibuka, file ini memasang program dan bisa menjalankan perintah lain.",
        NO_EVIDENCE,
    );
    report.limit("Langkah-langkah di dalam penginstal MSI tidak diperiksa.");
}

fn pe_packing(report: &mut Report, pe: &PE, data: &[u8]) {
    const PACKERS: [(&str, &str); 12] = [
        ("UPX", "UPX"), (".aspack", "ASPack"), (".adata", "ASPack"), (".petite", "Petite"),
        (".mpress", "MPRESS"), (".themida", "Themida"), (".winlice", "WinLicense"),
        (".vmp", "VMProtect"), (".enigma", "Enigma Protector"), (".nsp", "NsPack"),
        ("PEC2", "PECompact"), (".packed", "pemadat tidak dikenal"),
    ];
    let mut evidence = Vec::new();
    for s in &pe.sections {
        let raw_name = s.name.split(|&b| b == 0).next().unwrap_or_default();
        let name = String::from_utf8_lossy(raw_name);
        if let Some((_, packer)) = PACKERS.iter().find(|(p, _)| name.starts_with(p)) {
            evidence.push(format!("Bagian {name} khas {packer}"));
        }
        let start = s.pointer_to_raw_data as usize;
        let end = start.saturating_add(s.size_of_raw_data as usize).min(data.len());
        let body = data.get(start..end).unwrap_or_default();
        let executable = s.characteristics & 0x2000_0000 != 0;
        if executable && body.len() > 4096 {
            let e = entropy(body);
            if e > 7.2 {
                let e = format!("{e:.1}").replace('.', ",");
                evidence.push(format!("Kode di bagian {name} tampak acak ({e} dari 8)"));
            }
        }
    }
    if !evidence.is_empty() {
        report.add(Level::Warning, PACKED, PACKED_MEANING, evidence);
    }
}

fn pe_abilities(report: &mut Report, pe: &PE, signed: Option<bool>) {
    let has = |names: &[&str]| -> Option<String> {
        pe.imports.iter().map(|i| i.name.as_ref()).find(|n| names.contains(n)).map(String::from)
    };
    let write = has(&["WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory",
        "NtMapViewOfSection", "ZwMapViewOfSection"]);
    let reserve = has(&["VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory",
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "NtCreateSection", "ZwCreateSection"]);
    let start = has(&["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx",
        "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext",
        "NtSetContextThread", "Wow64SetThreadContext"]);
    if let (Some(a), Some(b), Some(c)) = (reserve, write, start) {
        // Peramban, pelacak galat, dan komponen Windows yang sah juga memakainya.
        let level = if signed == Some(true) { Level::Info } else { Level::Danger };
        report.add(level, INJECT, INJECT_MEANING, [format!("Memakai {a}, {b}, dan {c}")]);
    }
    if signed != Some(true)
        && let (Some(a), Some(b)) = (
            has(&["SetWindowsHookExW", "SetWindowsHookExA"]),
            has(&["GetAsyncKeyState", "GetKeyboardState"]),
        )
    {
        report.add(
            Level::Info,
            "Bisa membaca tombol yang ditekan",
            "Wajar untuk gim dan aplikasi berjendela, tapi dipakai juga oleh perekam ketikan.",
            [format!("Memakai {a} dan {b}")],
        );
    }
    let mut libs: Vec<&str> = pe.libraries.clone();
    libs.sort_unstable();
    libs.dedup();
    report.block("Pustaka yang dipakai", &libs.join("\n"), 40);
}

/// Data yang menempel setelah bagian terakhir program.
fn pe_overlay(report: &mut Report, pe: &PE, input: &Input) {
    let end = pe
        .sections
        .iter()
        .map(|s| s.pointer_to_raw_data as usize + s.size_of_raw_data as usize)
        .max()
        .unwrap_or(0);
    let certificate = pe
        .header
        .optional_header
        .and_then(|o| o.data_directories.get_certificate_table().copied())
        .filter(|d| d.size > 0)
        .map_or(input.size as usize, |d| d.virtual_address as usize);
    let stop = certificate.min(input.data.len());
    if end > 0 && stop > end && stop - end > 1024 {
        let extra = &input.data[end..stop];
        let kind = hidden_file(extra).map_or("data", |_| "file lain");
        report.add(
            Level::Info,
            "Membawa data tambahan di akhir program",
            "Biasa pada penginstal. Data ini bisa berisi program lain yang dipasang.",
            [format!("{} {kind}", fmt_size((certificate - end) as u64))],
        );
        report.limit("Data tambahan di akhir program tidak dibongkar.");
    }
}

pub fn elf(report: &mut Report, data: &[u8]) -> Outcome {
    let elf = Elf::parse(data).map_err(|e| format!("susunan programnya rusak ({e})"))?;
    report.meta("Bentuk", if elf.is_lib && elf.interpreter.is_none() { "Pustaka" } else { "Program" });
    report.meta("Arsitektur", format!(
        "{} ({}-bit)",
        goblin::elf::header::machine_to_str(elf.header.e_machine).trim_start_matches("EM_"),
        if elf.is_64 { 64 } else { 32 }
    ));
    report.meta_opt("Nama asli", elf.soname);
    report.meta("Info debug", if elf.syms.is_empty() { "Sudah dibuang" } else { "Masih ada" });
    unverified(report, "Linux tidak punya tanda tangan bawaan untuk memastikan siapa pembuatnya.");
    let packed_by_upx = contains(&data[..data.len().min(4096)], b"UPX!");
    if packed_by_upx {
        report.add(Level::Warning, PACKED, PACKED_MEANING, ["Penanda UPX ditemukan"]);
    }
    let names: Vec<&str> =
        elf.dynsyms.iter().filter_map(|s| elf.dynstrtab.get_at(s.st_name)).collect();
    if names.contains(&"ptrace") && names.contains(&"process_vm_writev") {
        report.add(Level::Warning, INJECT, INJECT_MEANING, ["Memakai ptrace dan process_vm_writev"]);
    }
    report.block("Pustaka yang dipakai", &elf.libraries.join("\n"), 40);
    Ok(())
}

pub fn macho(report: &mut Report, data: &[u8]) -> Outcome {
    let mach = Mach::parse(data).map_err(|e| format!("susunan programnya rusak ({e})"))?;
    let slices: Vec<MachO> = match mach {
        Mach::Binary(one) => vec![one],
        Mach::Fat(many) => (0..many.narches.min(16))
            .filter_map(|i| match many.get(i) {
                Ok(goblin::mach::SingleArch::MachO(m)) => Some(m),
                _ => None,
            })
            .collect(),
    };
    let first = slices.first().ok_or("tidak ada program yang bisa dibaca di dalamnya")?;
    let arches: Vec<&str> = slices
        .iter()
        .map(|m| get_arch_name_from_types(m.header.cputype(), m.header.cpusubtype()).unwrap_or("lain"))
        .collect();
    report.meta("Arsitektur", arches.join(", "));
    report.meta_opt("Nama asli", first.name);
    let has_signature = first
        .load_commands
        .iter()
        .any(|c| matches!(c.command, goblin::mach::load_command::CommandVariant::CodeSignature(_)));
    if has_signature {
        report.meta("Tanda tangan digital", "Ada, belum dipastikan");
        unverified(report, "Tanda tangannya ada, tetapi hanya bisa dipastikan di macOS.");
    } else {
        report.meta("Tanda tangan digital", "Tidak ada");
        unverified(report, "Program ini tidak punya tanda tangan digital.");
    }
    let libs: Vec<&str> = first.libs.iter().copied().filter(|l| *l != "self").collect();
    report.block("Pustaka yang dipakai", &libs.join("\n"), 40);
    Ok(())
}

fn unverified(report: &mut Report, meaning: &str) {
    report.add(Level::Warning, "Pembuat program tidak bisa dipastikan", meaning, NO_EVIDENCE);
}
