//! Permissions of the HiTech Kids folder (specification 8.2, with the changes in
//! DECISIONS.md). Nothing outside that folder is ever changed.
//!
//! Every item is changed through an open handle whose real path was checked, and
//! links are not followed, because students can create links in `Saved Files`.

use super::{check, wide, FOLDER};
use htk_client::{SAVED, TEMPLATES};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetKernelObjectSecurity, LookupPrivilegeValueW, SetKernelObjectSecurity,
    DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, GetFinalPathNameByHandleW, SetFileAttributesW,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// A security descriptor made from its text form.
pub struct Descriptor(pub PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub fn new(sddl: &str) -> io::Result<Self> {
        let mut d = null_mut();
        // SAFETY: the text ends with NUL; `d` is freed in `drop`.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut d,
                null_mut(),
            )
        })?;
        Ok(Descriptor(d))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by Windows with LocalAlloc, and freed only here.
        unsafe { LocalFree(self.0) };
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Zone {
    Root,
    Templates,
    Saved,
    Private,
}

const FULL: &str = "0x1f01ff";
const READ: &str = "0x1200a9";
/// Read, create and change, but not delete, rename or change permissions.
const WRITE: &str = "0x1201bf";
const WRITE_AND_DELETE: &str = "0x1301bf";

/// `inherited`: below the zone's top folder. The entries are written the way Windows
/// would inherit them, so new files get the same ones.
fn sddl(zone: Zone, dir: bool, inherited: bool) -> String {
    // SY: Windows itself and Guard, BA: administrators, BU: users, OW: whoever
    // created the item, who could otherwise change its permissions.
    let entries: &[(&str, &str)] = match zone {
        Zone::Root => &[(FULL, "SY"), (READ, "BA"), (READ, "BU")],
        Zone::Templates => &[(FULL, "SY"), (WRITE_AND_DELETE, "BA"), (READ, "BU")],
        Zone::Saved => &[(FULL, "SY"), (WRITE_AND_DELETE, "BA"), (WRITE, "BU"), (WRITE, "OW")],
        Zone::Private => &[(FULL, "SY")],
    };
    let pass_on = if dir { "OICI" } else { "" };
    let (dacl, mark) = if inherited { ("ARAI", "ID") } else { ("P", "") };
    let entries: String =
        entries.iter().map(|(mask, who)| format!("(A;{pass_on}{mark};{mask};;;{who})")).collect();
    format!("O:SYD:{dacl}{entries}")
}

fn open_item(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn final_path(f: &File) -> io::Result<PathBuf> {
    let mut b = vec![0u16; 33_000];
    // SAFETY: the length given is the buffer's length.
    let n =
        unsafe { GetFinalPathNameByHandleW(f.as_raw_handle(), b.as_mut_ptr(), b.len() as u32, 0) };
    match n as usize {
        n if n > 0 && n < b.len() => Ok(String::from_utf16_lossy(&b[..n]).into()),
        _ => Err(io::Error::last_os_error()),
    }
}

struct Info {
    dir: bool,
    link: bool,
}

fn info(f: &File) -> io::Result<Info> {
    // SAFETY: plain data, filled in by Windows.
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    check(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) })?;
    let has = |a| i.dwFileAttributes & a != 0;
    let dir = has(FILE_ATTRIBUTE_DIRECTORY);
    // A file with a second name may also be reachable from outside the folder.
    let link = has(FILE_ATTRIBUTE_REPARSE_POINT) || (!dir && i.nNumberOfLinks > 1);
    Ok(Info { dir, link })
}

fn apply(f: &File, sddl: &str) -> io::Result<()> {
    let d = Descriptor::new(sddl)?;
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: the handle and the descriptor are valid for the call.
    check(unsafe { SetKernelObjectSecurity(f.as_raw_handle(), what, d.0) })
}

/// The permissions of a file or folder as text.
pub fn describe(path: &Path) -> io::Result<String> {
    let f = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut n = 0;
    let mut text = null_mut();
    // SAFETY: the first call asks for the size; u64 gives the needed alignment.
    // `text` is a NUL-terminated string that we copy and free.
    unsafe {
        GetKernelObjectSecurity(f.as_raw_handle(), what, null_mut(), 0, &mut n);
        let mut b = vec![0u64; (n as usize).div_ceil(8)];
        let p = b.as_mut_ptr().cast();
        check(GetKernelObjectSecurity(f.as_raw_handle(), what, p, n, &mut n))?;
        check(ConvertSecurityDescriptorToStringSecurityDescriptorW(
            p,
            SDDL_REVISION_1,
            what,
            &mut text,
            null_mut(),
        ))?;
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(s)
    }
}

/// Let this process repair items whose permissions shut everyone out. Works for
/// administrators and SYSTEM.
pub fn enable_repair_rights() -> io::Result<()> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the token is closed once; the structures are valid for the calls.
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token))?;
        let mut result = Ok(());
        for name in ["SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"] {
            let mut p = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: std::mem::zeroed(),
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let name = wide(name);
            let found =
                LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut p.Privileges[0].Luid);
            result = result.and(check(found)).and(check(AdjustTokenPrivileges(
                token,
                0,
                &p,
                0,
                null_mut(),
                null_mut(),
            )));
            // Success is also reported when the right was not there to enable.
            if result.is_ok() && GetLastError() != 0 {
                result = Err(io::Error::last_os_error());
            }
        }
        CloseHandle(token);
        result
    }
}

/// Refuse any folder that is not ours.
pub fn check_root(root: &Path) -> io::Result<()> {
    let bad = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    if !root.is_absolute() || root.file_name().is_none_or(|n| n != FOLDER) {
        return bad("the folder must be a full path ending in \"HiTech Kids\"");
    }
    match fs::symlink_metadata(root) {
        Ok(m) if !m.is_dir() => bad("the HiTech Kids folder must be a real folder, not a link"),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Create the folders and set every permission. Returns how many items could not be
/// repaired; the main folders must succeed.
pub fn secure(root: &Path) -> io::Result<usize> {
    check_root(root)?;
    fs::create_dir_all(root)?;
    let real_root = final_path(&open_item(root)?)?;
    let mut failed = 0;
    let tops = [(".htk", Zone::Private), (TEMPLATES, Zone::Templates), (SAVED, Zone::Saved)];
    set_top(&real_root, &real_root, Zone::Root)?;
    for (name, zone) in tops {
        let top = real_root.join(name);
        if let Err(e) = fs::create_dir(&top) {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        set_top(&top, &real_root, zone)?;
        walk(&top, &real_root, zone, &mut failed);
    }
    let hidden = wide(&real_root.join(".htk").to_string_lossy());
    // SAFETY: the path ends with NUL.
    check(unsafe { SetFileAttributesW(hidden.as_ptr(), FILE_ATTRIBUTE_HIDDEN) })?;
    for item in fs::read_dir(&real_root)?.flatten() {
        let name = item.file_name();
        if !tops.iter().any(|(t, _)| name.eq_ignore_ascii_case(t)) {
            set_item(&item.path(), &real_root, Zone::Root, &mut failed);
        }
    }
    Ok(failed)
}

fn set_top(path: &Path, root: &Path, zone: Zone) -> io::Result<()> {
    let f = open_item(path)?;
    let i = info(&f)?;
    if !i.dir || i.link || !final_path(&f)?.starts_with(root) {
        let why = format!("{} is not a real folder", path.display());
        return Err(io::Error::new(io::ErrorKind::InvalidData, why));
    }
    apply(&f, &sddl(zone, true, false))
}

fn walk(dir: &Path, root: &Path, zone: Zone, failed: &mut usize) {
    match fs::read_dir(dir) {
        Err(_) => *failed += 1,
        Ok(items) => {
            for item in items {
                match item {
                    Ok(i) => set_item(&i.path(), root, zone, failed),
                    Err(_) => *failed += 1,
                }
            }
        }
    }
}

fn set_item(path: &Path, root: &Path, zone: Zone, failed: &mut usize) {
    let set = || -> io::Result<bool> {
        let f = open_item(path)?;
        let i = info(&f)?;
        if i.link || !final_path(&f)?.starts_with(root) {
            return Ok(false);
        }
        apply(&f, &sddl(zone, i.dir, true))?;
        Ok(i.dir)
    };
    match set() {
        Ok(true) => walk(path, root, zone, failed),
        Ok(false) => {}
        Err(_) => *failed += 1,
    }
}
