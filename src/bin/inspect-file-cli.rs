//! inspect-file versi terminal.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use inspect_file::analyze::inspect;
use inspect_file::report::Verdict;

const HELP: &str = "\
inspect-file: lihat isi dan potensi bahaya sebuah file sebelum dibuka.

Pemakaian:
  inspect-file-cli <file> [file lain...]

File hanya dibaca, tidak pernah dijalankan atau diunggah.

Kode keluar:
  0  tidak ada tanda bahaya
  1  perlu waspada, atau isinya belum bisa dipastikan
  2  kemungkinan berbahaya
  3  ada file yang gagal dibaca
";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let asks = |names: [&str; 2]| args.len() == 1 && names.iter().any(|n| args[0] == *n);
    if asks(["-V", "--version"]) {
        print(concat!("inspect-file-cli ", env!("CARGO_PKG_VERSION"), "\n"));
        return ExitCode::SUCCESS;
    }
    if args.is_empty() || asks(["-h", "--help"]) {
        print(HELP);
        return if args.is_empty() { ExitCode::from(3) } else { ExitCode::SUCCESS };
    }

    inspect_file::quiet_panics();
    let mut worst = 0;
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            print("\n----------------------------------------\n\n");
        }
        match inspect(Path::new(arg)) {
            Ok(report) => {
                print(&report.to_text());
                worst = worst.max(match report.verdict() {
                    Verdict::NoSigns => 0,
                    Verdict::Caution | Verdict::Unchecked => 1,
                    Verdict::Dangerous => 2,
                });
            }
            Err(e) => {
                eprintln!("Gagal membaca {}: {e}", Path::new(arg).display());
                worst = 3;
            }
        }
    }
    ExitCode::from(worst)
}

/// Keluaran yang dipotong pipa (misalnya `| head`) bukan kesalahan.
fn print(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}
