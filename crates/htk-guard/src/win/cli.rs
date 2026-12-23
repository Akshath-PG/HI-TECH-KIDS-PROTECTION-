//! `htk-guard`: the service, and the commands technicians and administrators use.

use super::{acl, program_dir, reg, service, usb, DEFAULT_ROOT, SERVICE};
use clap::{Parser, Subcommand};
use htk_client::{connect, Request, Status};
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const TRAY: &str = "HiTech Kids";
const NO_SERVICE: i32 = 1060;

#[derive(Parser)]
#[command(name = "htk-guard", version, about = "HiTech Kids Guard for lab PCs")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up this PC and start Guard (administrator)
    Install {
        /// School id, as registered with HiTech Kids
        #[arg(long)]
        school: String,
        /// This PC's name, such as PC-01
        #[arg(long)]
        pc: String,
        #[arg(long, default_value = DEFAULT_ROOT)]
        root: PathBuf,
    },
    /// Remove Guard and turn pen drives back on; files are kept (administrator)
    Uninstall,
    /// Write request.htkr for HiTech Kids (administrator)
    Request {
        #[arg(long)]
        out: PathBuf,
    },
    /// Choose the teacher PIN; it is asked for (administrator)
    SetPin,
    /// Import licence.htkl or renewal.htkn
    Import { file: PathBuf },
    /// Use a code from HiTech Kids
    Code { code: String },
    /// Show whether files can be opened
    Status,
    /// Save the event log for HiTech Kids (administrator)
    ExportLog {
        #[arg(long)]
        out: PathBuf,
    },
    /// List older versions of a saved file, such as WordCraft\Essay.docx.htk (administrator)
    Versions { path: String },
    /// Put an older version of a saved file back (administrator)
    Restore {
        path: String,
        #[arg(long)]
        version: u32,
    },
    #[command(hide = true)]
    Service,
}

type Done = Result<(), Box<dyn Error>>;

pub fn main() -> ExitCode {
    match run(Args::parse().cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", explain(&*e));
            ExitCode::FAILURE
        }
    }
}

fn explain(e: &dyn Error) -> String {
    let mut s = e.to_string();
    let mut e = e.source();
    while let Some(cause) = e {
        s = format!("{s}: {cause}");
        e = cause.source();
    }
    s
}

fn ask_pin() -> Result<String, Box<dyn Error>> {
    let read = |prompt: &str| -> io::Result<String> {
        print!("{prompt}: ");
        io::stdout().flush()?;
        let mut s = String::new();
        io::stdin().read_line(&mut s)?;
        Ok(s.trim().into())
    };
    let pin = read("New teacher PIN (4 to 8 digits)")?;
    if read("The same PIN again")? != pin {
        return Err("the two PINs are different".into());
    }
    Ok(pin)
}

fn run(cmd: Cmd) -> Done {
    match cmd {
        Cmd::Service => service::dispatch()?,
        Cmd::Install { school, pc, root } => install(&school, &pc, &root)?,
        Cmd::Uninstall => uninstall()?,
        Cmd::Request { out } => {
            fs::write(&out, connect()?.call(&Request::ActivationRequest, &[])?.1)?;
            println!("Send {} to HiTech Kids", out.display());
        }
        Cmd::SetPin => {
            let pin = ask_pin()?;
            connect()?.call(&Request::SetPin { pin }, &[])?;
            println!("The teacher PIN is set");
        }
        Cmd::Import { file } => {
            connect()?.call(&Request::ImportLicence, &fs::read(file)?)?;
            println!("Imported");
        }
        Cmd::Code { code } => {
            let mut c = connect()?;
            let ask = |new_pin| Request::RedeemCode { code: code.clone(), new_pin };
            match c.call(&ask(None), &[]) {
                Err(e) if e.code == "HTK_E_PIN_NEEDED" => c.call(&ask(Some(ask_pin()?)), &[])?,
                r => r?,
            };
            println!("The code worked");
        }
        Cmd::Status => {
            let s: Status = connect()
                .map_err(|e| match reg::get_text(reg::GUARD, "LastError").ok().flatten() {
                    Some(why) => format!("{e}\nGuard's last error: {why}"),
                    None => e.to_string(),
                })?
                .status()?;
            println!("{}", serde_json::to_string_pretty(&s)?);
        }
        Cmd::ExportLog { out } => {
            fs::write(&out, connect()?.call(&Request::ExportLog, &[])?.1)?;
            println!("Send {} to HiTech Kids", out.display());
        }
        Cmd::Versions { path } => {
            println!("{}", connect()?.call(&Request::Versions { path }, &[])?.0);
        }
        Cmd::Restore { path, version } => {
            connect()?.call(&Request::Restore { path, version }, &[])?;
            println!("Restored");
        }
    }
    Ok(())
}

fn install(school: &str, pc: &str, root: &std::path::Path) -> Done {
    acl::check_root(root)?;
    let dir = program_dir()?;
    // Without the \\?\ prefix, which some Windows tools do not understand.
    let plain = |p: PathBuf| match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(s) => PathBuf::from(s),
        None => p,
    };
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE.into(),
        display_name: "HiTech Kids Guard".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: plain(dir.join("htk-guard.exe")),
        launch_arguments: vec!["service".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::ALL_ACCESS;
    let service = match manager.open_service(SERVICE, access) {
        Ok(s) => {
            stop(&s)?;
            s.change_config(&info)?;
            s
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NO_SERVICE) => {
            manager.create_service(&info, access)?
        }
        Err(e) => return Err(e.into()),
    };
    for (name, value) in
        [("Root", root.to_str().unwrap_or_default()), ("School", school), ("PC", pc)]
    {
        if value.trim().is_empty() {
            return Err(format!("{name} is empty").into());
        }
        reg::set_text(reg::GUARD, name, value)?;
    }
    service.set_description("Protects the HiTech Kids folder and its licence on this PC.")?;
    let restart =
        ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(1) };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart; 3]), // the last one repeats
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    let tray = plain(dir.join("htk-tray.exe"));
    if tray.exists() {
        reg::set_text(reg::RUN, TRAY, &format!("\"{}\"", tray.display()))?;
    }
    service.start::<OsString>(&[])?;
    wait(&service, ServiceState::Running)?;
    println!("Guard is running and protects {}", root.display());
    Ok(())
}

fn uninstall() -> Done {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(SERVICE, ServiceAccess::ALL_ACCESS) {
        Ok(s) => {
            stop(&s)?;
            s.delete()?;
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NO_SERVICE) => {}
        Err(e) => return Err(e.into()),
    }
    usb::set_blocked(false)?;
    reg::delete(reg::RUN, TRAY)?;
    println!("Guard is removed. The HiTech Kids folder was kept.");
    Ok(())
}

fn stop(s: &windows_service::service::Service) -> Done {
    if s.query_status()?.current_state != ServiceState::Stopped {
        s.stop()?;
        wait(s, ServiceState::Stopped)?;
    }
    Ok(())
}

fn wait(s: &windows_service::service::Service, wanted: ServiceState) -> Done {
    let start = Instant::now();
    loop {
        let now = s.query_status()?.current_state;
        if now == wanted {
            return Ok(());
        }
        let gave_up = wanted == ServiceState::Running && now == ServiceState::Stopped;
        if gave_up || start.elapsed() > Duration::from_secs(300) {
            let why = reg::get_text(reg::GUARD, "LastError")?.unwrap_or_default();
            return Err(format!("the service is {now:?}, not {wanted:?}. {why}").into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
