//! The Windows side of Guard.

pub mod acl;
pub mod cli;
pub mod pipe;
pub mod reg;
pub mod service;
pub mod session;
pub mod usb;

use std::io;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::BOOL;

pub const SERVICE: &str = "HTKGuard";
pub const DEFAULT_ROOT: &str = r"C:\HiTech Kids";
pub const FOLDER: &str = "HiTech Kids";
/// The signed program list, next to htk-guard.exe.
pub const PROGRAM_LIST: &str = "programs.htkm";

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(crate) fn check(ok: BOOL) -> io::Result<()> {
    match ok {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// The folder Guard and the protected programs are installed in.
pub fn program_dir() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    Ok(exe.parent().map(Into::into).unwrap_or(exe))
}
