//! The Windows service itself.

use super::{acl, pipe, program_dir, reg, session, usb, PROGRAM_LIST, SERVICE};
use crate::guard::{Guard, Platform, Setup};
use ed25519_dalek::VerifyingKey;
use htk::licence::{builtin_master_key, verify};
use htk::windows::{protect_secret, read_fingerprint, unprotect_secret};
use htk::{HtkError, Key};
use std::ffi::OsString;
use std::io;
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType, SessionChangeReason,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;

const TICK: Duration = Duration::from_secs(5);
const SAVE_EVERY: Duration = Duration::from_secs(10 * 60);
/// Together these remove every left-over file within the hour.
const CLEAN_EVERY: Duration = Duration::from_secs(30 * 60);
const TEMP_AGE: Duration = Duration::from_secs(15 * 60);
const LAST_ERROR: &str = "LastError";

struct Windows;

impl Platform for Windows {
    fn now(&self) -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
    }
    fn uptime(&self) -> Duration {
        // SAFETY: no arguments.
        Duration::from_millis(unsafe { GetTickCount64() })
    }
    fn protect(&self, k: &Key) -> htk::Result<Vec<u8>> {
        protect_secret(k)
    }
    fn unprotect(&self, b: &[u8]) -> htk::Result<Key> {
        unprotect_secret(b)
    }
    fn load_copy(&self) -> io::Result<Option<Vec<u8>>> {
        reg::get_records()
    }
    fn store_copy(&self, data: &[u8]) -> io::Result<()> {
        reg::set_records(data)
    }
    fn set_usb_blocked(&self, blocked: bool) -> io::Result<()> {
        usb::set_blocked(blocked)
    }
    fn started_after(&self, time: i64) -> bool {
        session::started_after(time)
    }
}

fn master_key() -> htk::Result<VerifyingKey> {
    // Only test builds accept a key from outside; release builds have theirs built in.
    #[cfg(debug_assertions)]
    if let Some(k) = reg::get_text(reg::GUARD, "TestMasterKey")? {
        return htk::licence::parse_public_key(&k);
    }
    builtin_master_key()
}

type SharedGuard = Arc<Mutex<Guard<Windows>>>;

fn start() -> htk::Result<SharedGuard> {
    let setting = |name: &str| {
        reg::get_text(reg::GUARD, name)?
            .ok_or_else(|| HtkError::Input(format!("{name} is not set; run htk-guard install")))
    };
    let root = std::path::PathBuf::from(setting("Root")?);
    let master = master_key()?;
    let list = std::fs::read(program_dir()?.join(PROGRAM_LIST)).ok();
    let programs = list.and_then(|b| verify(&b, &master).ok());
    // Before anything secret is written.
    acl::enable_repair_rights()?;
    let not_repaired = acl::secure(&root)?;
    let mut guard = Guard::open(
        Windows,
        Setup {
            root,
            school_id: setting("School")?,
            pc_id: setting("PC")?,
            master,
            fingerprint: read_fingerprint()?,
            programs: programs.clone(),
        },
    )?;
    if not_repaired > 0 {
        guard.note("permissions_failed", &format!("{not_repaired} items"));
    }
    let guard = Arc::new(Mutex::new(guard));
    let (g, dir) = (guard.clone(), program_dir()?);
    std::thread::spawn(move || pipe::serve(g, pipe::Programs { dir, list: programs }));
    Ok(guard)
}

define_windows_service!(ffi_main, service_main);

pub fn dispatch() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE, ffi_main)
}

fn service_main(_: Vec<OsString>) {
    // Windows restarts the service whenever it ends without saying so.
    std::panic::set_hook(Box::new(|p| {
        let _ = reg::set_text(reg::GUARD, LAST_ERROR, &p.to_string());
        std::process::exit(1);
    }));
    if let Err(e) = run() {
        let _ = reg::set_text(reg::GUARD, LAST_ERROR, &e.to_string());
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = channel();
    let handle = service_control_handler::register(SERVICE, move |c| match c {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Preshutdown | ServiceControl::SessionChange(_) => {
            let _ = tx.send(c);
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let report = |current_state, controls_accepted| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(match current_state {
                ServiceState::StartPending => 300, // many files to check
                ServiceState::StopPending => 20,
                _ => 0,
            }),
            process_id: None,
        })
    };
    report(ServiceState::StartPending, ServiceControlAccept::empty())?;
    let guard = start()?;
    reg::delete(reg::GUARD, LAST_ERROR)?;
    report(
        ServiceState::Running,
        ServiceControlAccept::STOP
            | ServiceControlAccept::PRESHUTDOWN
            | ServiceControlAccept::SESSION_CHANGE,
    )?;
    session::clean_temp(Duration::ZERO);
    let (mut saved, mut cleaned) = (Instant::now(), Instant::now());
    loop {
        match rx.recv_timeout(TICK) {
            Ok(ServiceControl::SessionChange(s)) => {
                if s.reason == SessionChangeReason::SessionLogon {
                    session::clean_temp(Duration::ZERO);
                }
            }
            Ok(_) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        let mut g = guard.lock().unwrap();
        g.tick();
        if saved.elapsed() >= SAVE_EVERY {
            saved = Instant::now();
            if let Err(e) = g.save() {
                g.note("save_failed", &e.to_string());
            }
        }
        drop(g);
        if cleaned.elapsed() >= CLEAN_EVERY {
            cleaned = Instant::now();
            session::clean_temp(TEMP_AGE);
        }
    }
    report(ServiceState::StopPending, ServiceControlAccept::empty())?;
    // Kept locked until the process ends, so nothing changes after the last save.
    let mut g = guard.lock().unwrap();
    g.tick();
    g.note("guard_stopped", "");
    g.save()?;
    report(ServiceState::Stopped, ServiceControlAccept::empty())?;
    Ok(())
}
