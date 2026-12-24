//! Windows-only parts: reading the fingerprint and protecting the per-PC secret.

use crate::crypto::Key;
use crate::error::{HtkError, Result};
use crate::fingerprint::{smbios_board_serial, Fingerprint};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemFirmwareTable, GetSystemWindowsDirectoryW, RSMB,
};
use zeroize::Zeroize;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn os_error(what: &str) -> HtkError {
    HtkError::Io(format!("{what}: {}", std::io::Error::last_os_error()))
}

fn board_serial() -> String {
    // SAFETY: the first call only asks for the size; the second gets a buffer of that size.
    let raw = unsafe {
        let n = GetSystemFirmwareTable(RSMB, 0, null_mut(), 0);
        let mut b = vec![0u8; n as usize];
        let got = GetSystemFirmwareTable(RSMB, 0, b.as_mut_ptr(), n);
        b.truncate(got.min(n) as usize);
        b
    };
    // RawSMBIOSData has an 8-byte header before the table.
    raw.get(8..).and_then(smbios_board_serial).unwrap_or_default()
}

fn volume_serial() -> Result<String> {
    let mut dir = [0u16; 260];
    let mut serial = 0u32;
    // SAFETY: buffers are valid for the lengths given; unused outputs are null.
    unsafe {
        let n = GetSystemWindowsDirectoryW(dir.as_mut_ptr(), dir.len() as u32);
        if n < 3 || n as usize >= dir.len() {
            return Err(os_error("Windows folder"));
        }
        let root = [dir[0], dir[1], b'\\' as u16, 0];
        let ok = GetVolumeInformationW(
            root.as_ptr(),
            null_mut(),
            0,
            &mut serial,
            null_mut(),
            null_mut(),
            null_mut(),
            0,
        );
        if ok == 0 {
            return Err(os_error("volume serial"));
        }
    }
    Ok(format!("{serial:08X}"))
}

fn machine_guid() -> Result<String> {
    let mut buf = [0u16; 64];
    let mut bytes = std::mem::size_of_val(&buf) as u32;
    // SAFETY: `bytes` holds the size of `buf`; the strings are NUL-terminated.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(r"SOFTWARE\Microsoft\Cryptography").as_ptr(),
            wide("MachineGuid").as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc != 0 {
        return Err(HtkError::Io(format!("MachineGuid: error {rc}")));
    }
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

/// Same value as WMI `Win32_Processor.ProcessorId`. Leaf 1 EBX is left out
/// because it differs between cores.
#[cfg(target_arch = "x86_64")]
fn cpu_id() -> String {
    #[allow(unused_unsafe)] // `__cpuid` became safe in newer toolchains
    let r = unsafe { std::arch::x86_64::__cpuid(1) };
    format!("{:08X}{:08X}", r.edx, r.eax)
}

pub fn read_fingerprint() -> Result<Fingerprint> {
    Ok(Fingerprint::new(&board_serial(), &volume_serial()?, &machine_guid()?, &cpu_id()))
}

const ENTROPY: &[u8] = b"htk-pc-secret-v1";

fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    let blob =
        |b: &[u8]| CRYPT_INTEGER_BLOB { cbData: b.len() as u32, pbData: b.as_ptr() as *mut u8 };
    let (input, entropy) = (blob(data), blob(ENTROPY));
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    let flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE;
    // SAFETY: input blobs outlive the calls and are not written to. On success
    // `out` is a LocalAlloc buffer that we copy, wipe and free.
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, null(), &entropy, null(), null(), flags, &mut out)
        } else {
            CryptUnprotectData(&input, null_mut(), &entropy, null(), null(), flags, &mut out)
        };
        if ok == 0 {
            return Err(os_error("DPAPI"));
        }
        let s = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let v = s.to_vec();
        s.zeroize();
        LocalFree(out.pbData.cast());
        Ok(v)
    }
}

/// Protect the per-PC secret for storage. Any process on this PC can undo
/// DPAPI's machine scope, so the file must also have a SYSTEM-only ACL.
pub fn protect_secret(k: &Key) -> Result<Vec<u8>> {
    dpapi(k.expose(), true)
}

pub fn unprotect_secret(blob: &[u8]) -> Result<Key> {
    let mut v = dpapi(blob, false)?;
    let k = <[u8; 32]>::try_from(&v[..]).map(Key::from_bytes);
    v.zeroize();
    k.map_err(|_| HtkError::Damaged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable() {
        assert_eq!(read_fingerprint().unwrap(), read_fingerprint().unwrap());
        assert!(!machine_guid().unwrap().is_empty());
    }

    #[test]
    fn secret_round_trip() {
        let k = Key::random();
        let mut blob = protect_secret(&k).unwrap();
        assert!(!blob.windows(32).any(|w| w == k.expose()));
        assert!(unprotect_secret(&blob).unwrap() == k);
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(unprotect_secret(&blob).is_err());
    }
}
