//! Temporary files of signed-in users, and clock evidence from Windows.

use super::{check, wide};
use htk::date::{self, DAY};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{Duration, SystemTime};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsForUserW;
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken, WTS_SESSION_INFOW,
};

fn sessions() -> Vec<u32> {
    let mut list: *mut WTS_SESSION_INFOW = null_mut();
    let mut n = 0;
    // SAFETY: Windows returns `n` entries, which we copy and free.
    unsafe {
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut list, &mut n) == 0 {
            return vec![];
        }
        let ids =
            std::slice::from_raw_parts(list, n as usize).iter().map(|s| s.SessionId).collect();
        WTSFreeMemory(list.cast());
        ids
    }
}

/// Delete `htk-*` temporary files of everyone who is signed in. Each folder is cleaned
/// with its user's own rights, since users control what is in there.
pub fn clean_temp(min_age: Duration) {
    for id in sessions() {
        let mut token: HANDLE = null_mut();
        // SAFETY: the token is closed once, after the thread is itself again.
        unsafe {
            if WTSQueryUserToken(id, &mut token) == 0 {
                continue; // nobody is signed in here
            }
            if let Ok(dir) = temp_dir(token) {
                if ImpersonateLoggedOnUser(token) != 0 {
                    clean(&dir, min_age);
                    if RevertToSelf() == 0 {
                        std::process::abort();
                    }
                }
            }
            CloseHandle(token);
        }
    }
}

fn temp_dir(token: HANDLE) -> io::Result<PathBuf> {
    let mut b = [0u16; 1024];
    let n = b.len() as u32;
    // SAFETY: `n` is the buffer's length.
    check(unsafe {
        ExpandEnvironmentStringsForUserW(token, wide("%TEMP%").as_ptr(), b.as_mut_ptr(), n)
    })?;
    let len = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    Ok(String::from_utf16_lossy(&b[..len]).into())
}

/// Delete the `htk-*` items in `dir` that are old enough. Files in use are skipped.
pub fn clean(dir: &Path, min_age: Duration) {
    for item in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = item.file_name().to_string_lossy().to_ascii_lowercase();
        let Ok(meta) = item.metadata() else { continue };
        let age = meta.modified().ok().and_then(|m| SystemTime::now().duration_since(m).ok());
        if !name.starts_with("htk-") || age.is_some_and(|a| a < min_age) {
            continue;
        }
        let path = item.path();
        // A link is removed itself; what it points to stays.
        let _ = if meta.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path).or_else(|_| fs::remove_dir(&path))
        };
    }
}

/// True when Windows recorded a start later than `time`, although it is not that late yet.
pub fn started_after(time: i64) -> bool {
    let s = time.rem_euclid(DAY);
    let (h, m) = (s / 3600, s / 60 % 60);
    let query = format!(
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12 and \
         TimeCreated[@SystemTime>'{}T{h:02}:{m:02}:00.000Z']]]",
        date::format(time)
    );
    let flags = EvtQueryChannelPath | EvtQueryReverseDirection;
    let (mut event, mut n) = (0, 0);
    // SAFETY: both names end with NUL; every handle is closed once.
    unsafe {
        let q = EvtQuery(0, wide("System").as_ptr(), wide(&query).as_ptr(), flags);
        if q == 0 {
            return false;
        }
        let found = EvtNext(q, 1, &mut event, 5000, 0, &mut n) != 0 && n == 1;
        if found {
            EvtClose(event);
        }
        EvtClose(q);
        found
    }
}
