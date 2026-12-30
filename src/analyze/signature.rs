//! Memeriksa tanda tangan digital Authenticode lewat Windows, tanpa menghubungi internet.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust,
};
use windows_sys::core::GUID;

use crate::report::Row;
use crate::util::fmt_filetime;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Valid,
    Missing,
    /// Isi file berubah setelah ditandatangani.
    Tampered,
    Revoked,
    Untrusted,
    Other(i32),
}

pub struct Signature {
    pub status: Status,
    pub signer: Option<String>,
    /// Waktu penandatanganan, kalau dibuktikan oleh layanan cap waktu.
    pub signed_at: Option<String>,
    pub details: Vec<Row>,
}

const VERIFY_V2: GUID = GUID::from_u128(0x00aac56b_cd44_11d0_8cc2_00c04fc295ee);

pub fn check(path: &Path) -> Signature {
    let wide = wide(path.as_os_str().encode_wide());
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null_mut(),
    };
    let embedded = verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file });
    if embedded.status != Status::Missing {
        return embedded;
    }
    // Banyak program bawaan Windows ditandatangani lewat katalog terpisah.
    check_catalog(path, &wide).unwrap_or(embedded)
}

fn wide(units: impl Iterator<Item = u16>) -> Vec<u16> {
    units.chain(std::iter::once(0)).collect()
}

fn verify(choice: u32, subject: WINTRUST_DATA_0) -> Signature {
    let mut action = VERIFY_V2;
    // SAFETY: struktur ini hanya berisi angka dan penunjuk, jadi nol adalah nilai awal yang sah.
    // `subject` menunjuk data milik pemanggil yang hidup selama fungsi ini berjalan, dan
    // keadaan yang dibuka VERIFY selalu ditutup dengan CLOSE.
    unsafe {
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = choice;
        data.Anonymous = subject;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
        let data = &raw mut data;
        let code = WinVerifyTrust(null_mut(), &mut action, data.cast::<c_void>());
        let (signer, signed_at, details) = certificate((*data).hWVTStateData).unwrap_or_default();
        (*data).dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(null_mut(), &mut action, data.cast::<c_void>());
        Signature { status: status(code), signer, signed_at, details }
    }
}

fn status(code: i32) -> Status {
    match code as u32 {
        0 => Status::Valid,
        // Tidak bertanda tangan, atau formatnya memang tidak mendukung tanda tangan.
        0x800B_0100 | 0x800B_0001 | 0x800B_0002 | 0x800B_0003 => Status::Missing,
        0x8009_6010 => Status::Tampered,
        0x800B_010C | 0x800B_0111 => Status::Revoked,
        0x800B_0109 | 0x800B_010A | 0x800B_0101 | 0x800B_0004 => Status::Untrusted,
        _ => Status::Other(code),
    }
}

fn time(t: FILETIME) -> Option<String> {
    fmt_filetime(u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime))
}

/// Nama penanda tangan, waktu penandatanganan, dan rincian sertifikatnya.
///
/// SAFETY: `state` harus berasal dari pemanggilan VERIFY yang belum ditutup.
unsafe fn certificate(state: HANDLE) -> Option<(Option<String>, Option<String>, Vec<Row>)> {
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let cert = (*cert).pCert;
        let name = cert_name(cert, 0);
        // Tanpa cap waktu, waktu ini hanya berisi jam pemeriksaan.
        let stamped = (*signer).csCounterSigners > 0;
        let signed_at = stamped.then(|| time((*signer).sftVerifyAsOf)).flatten();
        let mut rows: Vec<Row> = Vec::new();
        let mut row = |label: &str, value: Option<String>| {
            rows.extend(value.map(|v| (label.to_string(), v)));
        };
        row("Atas nama", name.clone());
        row("Diterbitkan oleh", cert_name(cert, CERT_NAME_ISSUER_FLAG));
        row("Ditandatangani pada", signed_at.clone());
        let info = (*cert).pCertInfo;
        if !info.is_null() {
            row("Berlaku sejak", time((*info).NotBefore));
            row("Berlaku sampai", time((*info).NotAfter));
            let serial = (*info).SerialNumber;
            if !serial.pbData.is_null() && serial.cbData <= 64 {
                // Windows menyimpan nomor seri dari byte terakhir.
                let bytes = std::slice::from_raw_parts(serial.pbData, serial.cbData as usize);
                row("Nomor seri", Some(bytes.iter().rev().map(|b| format!("{b:02X}")).collect()));
            }
        }
        Some((name, signed_at, rows))
    }
}

/// SAFETY: `cert` harus sertifikat yang masih terbuka.
unsafe fn cert_name(cert: *const CERT_CONTEXT, flags: u32) -> Option<String> {
    let mut name = [0u16; 256];
    let len = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            null(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    } as usize;
    let text = String::from_utf16_lossy(name.get(..len.saturating_sub(1))?);
    (!text.is_empty()).then_some(text)
}

fn check_catalog(path: &Path, wide_path: &[u16]) -> Option<Signature> {
    let file = File::open(path).ok()?;
    let algorithm = wide("SHA256".encode_utf16());
    // SAFETY: semua penyangga cukup besar sesuai ukuran yang diberikan, `file` tetap terbuka
    // selama dipakai, dan setiap konteks dilepas sebelum keluar.
    unsafe {
        let mut admin = 0isize;
        if CryptCATAdminAcquireContext2(&mut admin, null(), algorithm.as_ptr(), null(), 0) == 0 {
            return None;
        }
        let result = (|| {
            let mut hash = [0u8; 64];
            let mut len = hash.len() as u32;
            let handle = file.as_raw_handle();
            if CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, hash.as_mut_ptr(), 0) == 0 {
                return None;
            }
            let catalog = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, null_mut());
            if catalog == 0 {
                return None;
            }
            let mut info: CATALOG_INFO = std::mem::zeroed();
            info.cbStruct = size_of::<CATALOG_INFO>() as u32;
            let found = CryptCATCatalogInfoFromContext(catalog, &mut info, 0) != 0;
            let result = found.then(|| {
                let tag: String =
                    hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect();
                let tag = wide(tag.encode_utf16());
                let mut member: WINTRUST_CATALOG_INFO = std::mem::zeroed();
                member.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
                member.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
                member.pcwszMemberTag = tag.as_ptr();
                member.pcwszMemberFilePath = wide_path.as_ptr();
                member.hMemberFile = handle;
                member.pbCalculatedFileHash = hash.as_mut_ptr();
                member.cbCalculatedFileHash = len;
                member.hCatAdmin = admin;
                verify(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut member })
            });
            CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            result
        })();
        CryptCATAdminReleaseContext(admin, 0);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_programs_are_signed_and_ours_is_not() {
        // notepad.exe ditandatangani lewat katalog, explorer.exe langsung di filenya.
        for name in ["System32\\notepad.exe", "explorer.exe"] {
            let path = Path::new(&std::env::var("SystemRoot").unwrap()).join(name);
            let sig = check(&path);
            assert_eq!(sig.status, Status::Valid, "{name}");
            assert!(sig.signer.unwrap().contains("Microsoft"), "{name}");
            assert!(sig.signed_at.is_some() && sig.details.len() >= 5, "{:?}", sig.details);
        }
        assert_eq!(check(&std::env::current_exe().unwrap()).status, Status::Missing);
    }
}
