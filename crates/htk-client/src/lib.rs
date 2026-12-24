//! The protocol between HTK Guard and the programs, and a client for it.
//!
//! A message is a JSON header and, for file contents, raw bytes:
//! `header length (u32 LE) | data length (u32 LE) | header | data`.
//! The client sends a [`Request`], Guard answers with a [`Reply`]. A connection can
//! carry any number of requests, one after another.

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const PIPE: &str = r"\\.\pipe\htk-guard";
/// Access a client must ask for when opening the pipe. `GENERIC_WRITE` is refused:
/// it includes the right to create more pipe instances.
pub const PIPE_ACCESS: u32 = 0x0012_019B;
pub const MAX_HEADER: usize = 64 * 1024;
/// Largest file that can be opened or saved in one request.
pub const MAX_DATA: usize = 256 * 1024 * 1024;
/// Largest licence or renewal file.
pub const MAX_IMPORT: usize = 4 * 1024 * 1024;

pub const TEMPLATES: &str = "Sample Template Files";
pub const SAVED: &str = "Saved Files";
/// The folders inside both of them, one per program.
pub const SUBFOLDERS: [&str; 8] = [
    "WordCraft",
    "GridCraft",
    "DeckCraft",
    "Python",
    "HTML",
    "Block Programming",
    "Pinta",
    "Database",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Anyone: a [`Status`].
    Status,
    /// Protected programs: file in, contents out.
    Decrypt,
    /// Protected programs: contents in, file out.
    Encrypt { name: String, mime: String },
    /// Protected programs: encrypt and write below `Saved Files`, keeping older versions.
    /// `path` is relative, such as `WordCraft/Essay.docx.htk`.
    Save { path: String, mime: String },
    /// Protected programs: add a line to the event log.
    LogEvent { event: String, detail: String },
    /// Anyone: a `licence.htkl` or `renewal.htkn` file in.
    ImportLicence,
    /// Anyone: use a typed code. `new_pin` is needed for a PIN reset code only.
    RedeemCode { code: String, new_pin: Option<String> },
    /// Anyone who knows the teacher PIN: a [`TeacherInfo`].
    Teacher { pin: String },
    /// Windows administrators, while no PIN is set.
    SetPin { pin: String },
    /// Windows administrators: `request.htkr` out.
    ActivationRequest,
    /// Windows administrators: the event log out.
    ExportLog,
    /// Windows administrators: the stored version numbers of a saved file.
    Versions { path: String },
    /// Windows administrators: put a stored version back.
    Restore { path: String, version: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    /// Stable identifier such as `HTK_E_EXPIRED`.
    pub code: String,
    /// Plain English, ready to show.
    pub message: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub error: Option<Failure>,
    #[serde(default)]
    pub result: serde_json::Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Unlicensed,
    WrongPc,
    /// Also during the last 30 days: only teachers are told.
    Active,
    /// Files open, but show the "licence expired" banner.
    Grace,
    Expired,
    Clock,
}

impl State {
    /// False when a program should show only the renewal screen.
    pub fn is_open(self) -> bool {
        matches!(self, State::Active | State::Grace)
    }
}

/// What every program and student may know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    /// For students, when files do not open.
    pub message: Option<String>,
    /// Put a mark on the tray icon: a teacher should look.
    pub teacher_notice: bool,
    pub pin_set: bool,
    pub school_name: Option<String>,
    pub watermark: Option<String>,
    /// "deny", "watermark" or "allow"
    pub print_policy: Option<String>,
    pub templates_dir: String,
    pub saved_dir: String,
}

/// Shown after the teacher PIN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeacherInfo {
    pub school_id: String,
    pub school_name: Option<String>,
    pub pc_id: String,
    pub state: State,
    /// First day (UTC) on which the licence has ended, as YYYY-MM-DD.
    pub valid_until: Option<String>,
    /// Days until the licence ends, or until the grace period ends.
    pub days_left: Option<i64>,
    pub usb_blocked: bool,
    /// A hardware value differs from the licence.
    pub hardware_changed: bool,
}

pub fn write_message(w: &mut impl Write, header: &impl Serialize, data: &[u8]) -> io::Result<()> {
    let header = serde_json::to_vec(header)?;
    let too_big = || io::Error::new(io::ErrorKind::InvalidInput, "message is too large");
    if header.len() > MAX_HEADER || data.len() > MAX_DATA * 2 {
        return Err(too_big());
    }
    let mut start = Vec::with_capacity(8 + header.len());
    start.extend((header.len() as u32).to_le_bytes());
    start.extend((data.len() as u32).to_le_bytes());
    start.extend(header);
    w.write_all(&start)?;
    w.write_all(data)?;
    w.flush()
}

/// Read a header and the length of the data that follows. `None` when the other
/// side has closed the connection.
pub fn read_header(r: &mut impl Read) -> io::Result<Option<(Vec<u8>, usize)>> {
    let mut n = [0u8; 8];
    match r.read(&mut n)? {
        0 => return Ok(None),
        got => r.read_exact(&mut n[got..])?,
    }
    let word = |i: usize| u32::from_le_bytes(n[i..i + 4].try_into().unwrap()) as usize;
    if word(0) > MAX_HEADER {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "header is too large"));
    }
    let mut header = vec![0u8; word(0)];
    r.read_exact(&mut header)?;
    Ok(Some((header, word(4))))
}

/// Read exactly `len` bytes, growing only as they arrive.
pub fn read_data(r: &mut impl Read, len: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    r.take(len as u64).read_to_end(&mut data)?;
    if data.len() != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(data)
}

pub struct Client<S>(S);

type Answer = Result<(serde_json::Value, Vec<u8>), Failure>;

impl<S: Read + Write> Client<S> {
    pub fn new(stream: S) -> Self {
        Client(stream)
    }

    pub fn call(&mut self, request: &Request, data: &[u8]) -> Answer {
        let (reply, data) = self.exchange(request, data).map_err(|e| unavailable(&e))?;
        match reply.error {
            Some(f) => Err(f),
            None => Ok((reply.result, data)),
        }
    }

    fn exchange(&mut self, request: &Request, data: &[u8]) -> io::Result<(Reply, Vec<u8>)> {
        write_message(&mut self.0, request, data)?;
        let (header, len) = read_header(&mut self.0)?.ok_or(io::ErrorKind::UnexpectedEof)?;
        let data = read_data(&mut self.0, len)?;
        Ok((serde_json::from_slice(&header)?, data))
    }

    pub fn status(&mut self) -> Result<Status, Failure> {
        let (v, _) = self.call(&Request::Status, &[])?;
        serde_json::from_value(v).map_err(|e| unavailable(&e.into()))
    }

    pub fn teacher(&mut self, pin: &str) -> Result<TeacherInfo, Failure> {
        let (v, _) = self.call(&Request::Teacher { pin: pin.into() }, &[])?;
        serde_json::from_value(v).map_err(|e| unavailable(&e.into()))
    }

    /// The contents of a `.htk` file.
    pub fn decrypt(&mut self, file: &[u8]) -> Result<Vec<u8>, Failure> {
        Ok(self.call(&Request::Decrypt, file)?.1)
    }

    /// Save to a path relative to `Saved Files`.
    pub fn save(&mut self, path: &str, mime: &str, contents: &[u8]) -> Result<(), Failure> {
        let request = Request::Save { path: path.into(), mime: mime.into() };
        self.call(&request, contents).map(drop)
    }
}

fn unavailable(e: &io::Error) -> Failure {
    Failure {
        code: "HTK_E_GUARD".into(),
        message: format!("HiTech Kids Guard is not answering. Please tell your teacher. ({e})"),
    }
}

/// Connect to Guard, waiting a few seconds if it is busy or still starting.
#[cfg(windows)]
pub fn connect() -> Result<Client<std::fs::File>, Failure> {
    connect_within(std::time::Duration::from_secs(5))
}

#[cfg(windows)]
pub fn connect_within(wait: std::time::Duration) -> Result<Client<std::fs::File>, Failure> {
    use std::os::windows::fs::OpenOptionsExt;
    let start = std::time::Instant::now();
    loop {
        let pipe = std::fs::OpenOptions::new().access_mode(PIPE_ACCESS).open(PIPE);
        match pipe.and_then(|p| owned_by_system(&p).map(|_| p)) {
            Ok(p) => return Ok(Client(p)),
            Err(e) if start.elapsed() >= wait => return Err(unavailable(&e)),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

/// Make sure the other end is Guard and not a program that took its name.
#[cfg(windows)]
fn owned_by_system(pipe: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION,
    };
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: `owner` points into `descriptor`, which is freed after its last use.
    unsafe {
        let rc = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let genuine = IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(descriptor);
        match genuine {
            true => Ok(()),
            false => Err(io::Error::new(io::ErrorKind::PermissionDenied, "not HiTech Kids Guard")),
        }
    }
}
