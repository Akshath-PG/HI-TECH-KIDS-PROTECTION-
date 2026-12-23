//! Guard's settings under `HKLM\SOFTWARE\HiTech Kids\Guard`.

use super::{acl::Descriptor, wide};
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegGetValueW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_SZ,
    RRF_RT_REG_BINARY, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
};

pub const GUARD: &str = r"SOFTWARE\HiTech Kids\Guard";
/// Readable by SYSTEM only.
pub const RECORDS: &str = r"SOFTWARE\HiTech Kids\Guard\Records";
pub const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

fn result(rc: u32) -> io::Result<()> {
    match rc {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

fn get(key: &str, name: &str, kind: u32) -> io::Result<Option<Vec<u8>>> {
    let (key, name) = (wide(key), wide(name));
    let mut buf = vec![0u8; 512];
    loop {
        let mut n = buf.len() as u32;
        // SAFETY: `n` is the size of `buf`; both names end with NUL.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                kind | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut n,
            )
        };
        match rc {
            ERROR_FILE_NOT_FOUND => return Ok(None),
            ERROR_MORE_DATA => buf.resize((n as usize).max(buf.len() * 2), 0),
            rc => {
                result(rc)?;
                buf.truncate(n as usize);
                return Ok(Some(buf));
            }
        }
    }
}

fn set(key: &str, name: &str, kind: u32, data: &[u8], access: Option<&str>) -> io::Result<()> {
    let descriptor = access.map(Descriptor::new).transpose()?;
    let attributes = descriptor.as_ref().map(|d| SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: d.0,
        bInheritHandle: 0,
    });
    let mut h: HKEY = null_mut();
    // SAFETY: all pointers outlive the calls and the key is closed once.
    unsafe {
        result(RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(key).as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            attributes.as_ref().map_or(null(), |a| a),
            &mut h,
            null_mut(),
        ))?;
        let n = data.len() as u32;
        let rc = RegSetValueExW(h, wide(name).as_ptr(), 0, kind, data.as_ptr(), n);
        RegCloseKey(h);
        result(rc)
    }
}

pub fn get_text(key: &str, name: &str) -> io::Result<Option<String>> {
    Ok(get(key, name, RRF_RT_REG_SZ)?.map(|b| {
        let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u).trim_end_matches('\0').into()
    }))
}

pub fn set_text(key: &str, name: &str, text: &str) -> io::Result<()> {
    let b: Vec<u8> = wide(text).iter().flat_map(|c| c.to_le_bytes()).collect();
    set(key, name, REG_SZ, &b, None)
}

pub fn get_number(key: &str, name: &str) -> io::Result<Option<u32>> {
    let v = get(key, name, RRF_RT_REG_DWORD)?;
    Ok(v.and_then(|b| b.try_into().ok()).map(u32::from_le_bytes))
}

pub fn set_number(key: &str, name: &str, n: u32) -> io::Result<()> {
    set(key, name, REG_DWORD, &n.to_le_bytes(), None)
}

pub fn get_records() -> io::Result<Option<Vec<u8>>> {
    get(RECORDS, "State", RRF_RT_REG_BINARY)
}

pub fn set_records(data: &[u8]) -> io::Result<()> {
    set(RECORDS, "State", REG_BINARY, data, Some("O:SYD:P(A;CIOI;KA;;;SY)"))
}

pub fn delete(key: &str, name: &str) -> io::Result<()> {
    // SAFETY: both names end with NUL.
    match unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, wide(key).as_ptr(), wide(name).as_ptr()) }
    {
        ERROR_FILE_NOT_FOUND => Ok(()),
        rc => result(rc),
    }
}
