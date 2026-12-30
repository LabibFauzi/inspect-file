//! inspect-file: lihat isi, metadata, dan potensi bahaya sebuah file sebelum dibuka.
//!
//! File yang diperiksa dianggap tidak tepercaya: hanya dibaca, tidak pernah dijalankan.

pub mod analyze;
pub mod detect;
pub mod report;
pub mod util;

/// Kegagalan satu pemeriksa sudah ditangkap dan dicatat di laporan,
/// jadi pesan panic bawaan Rust tidak perlu ikut tercetak.
pub fn quiet_panics() {
    std::panic::set_hook(Box::new(|_| {}));
}
