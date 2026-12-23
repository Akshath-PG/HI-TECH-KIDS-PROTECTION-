//! The named pipe the programs talk to.

use super::{acl::Descriptor, check, wide};
use crate::guard::{Caller, Guard, Platform};
use htk::manifest::Manifest;
use htk_client::{read_data, read_header, write_message, Failure, Reply, Request, MAX_DATA, PIPE};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, RevertToSelf, WinBuiltinAdministratorsSid,
    SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Full access for SYSTEM; connecting for signed-in users and administrators.
const ACCESS: &str = "O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x12019b;;;IU)(A;;0x12019b;;;BA)";
const CONNECTIONS: usize = 64;
const CONNECTIONS_PER_PROGRAM: usize = 8;

/// The programs that may open files, and the folder they must run from.
pub struct Programs {
    pub dir: PathBuf,
    pub list: Option<Manifest>,
}

impl Programs {
    fn identify(&self, exe: &Path) -> Option<String> {
        let exe = exe.canonicalize().ok()?;
        if !exe.starts_with(&self.dir) {
            return None;
        }
        let hash = htk::manifest::hash_reader(&mut BufReader::new(File::open(exe).ok()?)).ok()?;
        let known = &self.list.as_ref()?.programs;
        known.iter().find(|(_, h)| **h == hash).map(|(id, _)| id.clone())
    }
}

fn create(first: bool) -> io::Result<File> {
    let d = Descriptor::new(ACCESS)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: d.0,
        bInheritHandle: 0,
    };
    // Fails if some other program already uses our name.
    let first = if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY: the attributes outlive the call; the handle is owned by `File`.
    unsafe {
        let h = CreateNamedPipeW(
            wide(PIPE).as_ptr(),
            PIPE_ACCESS_DUPLEX | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &attributes,
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(h))
    }
}

/// Answer requests until the process ends.
pub fn serve<P: Platform + 'static>(guard: Arc<Mutex<Guard<P>>>, programs: Programs) {
    let programs = Arc::new(programs);
    let open: Arc<Mutex<HashMap<u32, usize>>> = Arc::default();
    let pause = || std::thread::sleep(Duration::from_secs(1));
    let mut noted = false;
    let mut pipe = loop {
        match create(true) {
            Ok(p) => break p,
            Err(e) if !noted => {
                noted = true;
                guard.lock().unwrap().note("pipe_failed", &e.to_string());
            }
            Err(_) => {}
        }
        pause();
    };
    loop {
        // SAFETY: a valid pipe handle, used without overlapped I/O.
        let ok = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) != 0 }
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        // The next instance is made before this one can close, so the name stays ours.
        let next = loop {
            match create(false) {
                Ok(p) => break p,
                Err(_) => pause(),
            }
        };
        let client = std::mem::replace(&mut pipe, next);
        let mut pid = 0;
        // SAFETY: a valid pipe handle.
        if !ok || unsafe { GetNamedPipeClientProcessId(client.as_raw_handle(), &mut pid) } == 0 {
            continue;
        }
        {
            let mut o = open.lock().unwrap();
            if o.values().sum::<usize>() >= CONNECTIONS
                || o.get(&pid).is_some_and(|n| *n >= CONNECTIONS_PER_PROGRAM)
            {
                continue;
            }
            *o.entry(pid).or_default() += 1;
        }
        let (guard, programs, open) = (guard.clone(), programs.clone(), open.clone());
        std::thread::spawn(move || {
            let _ = talk(client, pid, &guard, &programs);
            let mut o = open.lock().unwrap();
            if let Some(n) = o.get_mut(&pid) {
                *n -= 1;
                if *n == 0 {
                    o.remove(&pid);
                }
            }
        });
    }
}

fn talk<P: Platform>(
    mut pipe: File,
    pid: u32,
    guard: &Mutex<Guard<P>>,
    programs: &Programs,
) -> io::Result<()> {
    // Worked out once, when first needed: reading a large program takes a moment.
    let mut program: Option<Option<String>> = None;
    while let Some((header, len)) = read_header(&mut pipe)? {
        let request: Request = match serde_json::from_slice(&header) {
            Ok(r) => r,
            Err(_) => return refuse(&mut pipe, len, "Guard does not know this request."),
        };
        if matches!(
            request,
            Request::Decrypt
                | Request::Encrypt { .. }
                | Request::Save { .. }
                | Request::LogEvent { .. }
        ) && program.is_none()
        {
            program = Some(image_path(pid).ok().and_then(|p| programs.identify(&p)));
        }
        let program = program.as_ref().and_then(|p| p.as_deref());
        // Checked again for every request.
        let admin = as_client(&pipe, is_admin)?;
        if len > Guard::<P>::data_limit(&request, program.is_some()) {
            let why = match program {
                None => "This program may not open HiTech Kids files.",
                Some(_) => "This file is too large.",
            };
            return refuse(&mut pipe, len, why);
        }
        let data = read_data(&mut pipe, len)?;
        let write = |path: &Path, data: &[u8]| {
            as_client(&pipe, || {
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                }
                fs::write(path, data)
            })
        };
        let (reply, data) =
            guard.lock().unwrap().handle(request, &data, &Caller { program, admin, write: &write });
        write_message(&mut pipe, &reply, &data)?;
    }
    Ok(())
}

/// Read and drop what the client is still sending, then answer and hang up.
fn refuse(pipe: &mut File, len: usize, why: &str) -> io::Result<()> {
    if len > MAX_DATA * 2 {
        return Ok(());
    }
    io::copy(&mut pipe.take(len as u64), &mut io::sink())?;
    let error = Some(Failure { code: "HTK_E_REQUEST".into(), message: why.into() });
    write_message(pipe, &Reply { error, ..Default::default() }, &[])?;
    // SAFETY: a valid handle; waits until the client has read the answer.
    check(unsafe { FlushFileBuffers(pipe.as_raw_handle()) })
}

/// Run `f` with the rights of the program at the other end.
fn as_client<T>(pipe: &File, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    // SAFETY: a valid pipe handle. This thread never goes on with the wrong rights.
    unsafe {
        check(ImpersonateNamedPipeClient(pipe.as_raw_handle()))?;
        let r = f();
        if RevertToSelf() == 0 {
            std::process::abort();
        }
        r
    }
}

/// True when the current thread has administrator rights that are switched on.
fn is_admin() -> io::Result<bool> {
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4 + 1];
    let mut n = std::mem::size_of_val(&sid) as u32;
    let mut member = 0;
    let p = sid.as_mut_ptr().cast();
    // SAFETY: `n` is the size of the buffer, which is aligned for a SID.
    unsafe {
        check(CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), p, &mut n))?;
        check(CheckTokenMembership(null_mut(), p, &mut member))?;
    }
    Ok(member != 0)
}

fn image_path(pid: u32) -> io::Result<PathBuf> {
    let mut b = vec![0u16; 33_000];
    let mut n = b.len() as u32;
    // SAFETY: `n` is the buffer's length; the process handle is closed once.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let r = check(QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, b.as_mut_ptr(), &mut n));
        CloseHandle(h);
        r?;
    }
    Ok(String::from_utf16_lossy(&b[..n as usize]).into())
}
