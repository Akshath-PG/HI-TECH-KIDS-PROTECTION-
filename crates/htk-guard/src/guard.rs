//! Guard's rules: who may do what, and when.

use crate::paths;
use crate::store::{write_atomic, Log, LogCheck, Versions};
use ed25519_dalek::VerifyingKey;
use htk::date;
use htk::eventlog::{log_key, Entry, EXPORTED};
use htk::fingerprint::Fingerprint;
use htk::licence::{self, PrintPolicy, Request as Activation, UsbPolicy};
use htk::manifest::Manifest;
use htk::shortcode::CodeKind;
use htk::vault::{Redeemed, Status as Licensed, CLOCK_TOLERANCE};
use htk::{crypto, HtkError, Key, Vault};
use htk_client::{
    Failure, Reply, Request, State, Status, TeacherInfo, MAX_DATA, MAX_IMPORT, SAVED, SUBFOLDERS,
    TEMPLATES,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const STATE_AAD: &[u8] = b"htk-guard-state-v1";
/// How often running time is added to the last known time, so that a clock which is
/// put back again and again does not stop the licence from ending.
const COUNT_EVERY: Duration = Duration::from_secs(500);
const PIN_TRIES: u32 = 5;
const PIN_WAIT: Duration = Duration::from_secs(5 * 60);
/// Room for the header and chunk tags around the largest file.
const MAX_FILE: usize = MAX_DATA + 1024 * 1024;

/// What Guard needs from the computer.
pub trait Platform: Send {
    /// Unix seconds.
    fn now(&self) -> i64;
    /// Time that cannot be changed by setting the clock.
    fn uptime(&self) -> Duration;
    /// Encrypt or decrypt the PC secret for storage on this PC only.
    fn protect(&self, secret: &Key) -> htk::Result<Vec<u8>>;
    fn unprotect(&self, blob: &[u8]) -> htk::Result<Key>;
    /// A second copy of Guard's records, kept away from the first.
    fn load_copy(&self) -> io::Result<Option<Vec<u8>>>;
    fn store_copy(&self, data: &[u8]) -> io::Result<()>;
    fn set_usb_blocked(&self, blocked: bool) -> io::Result<()>;
    /// True when the computer has a record of starting later than `time`.
    fn started_after(&self, _time: i64) -> bool {
        false
    }
}

/// Who sent a request, as established by Guard itself.
pub struct Caller<'a> {
    /// The protected program's id, once its path and hash have been checked.
    pub program: Option<&'a str>,
    /// Runs with Windows administrator rights.
    pub admin: bool,
    /// Writes a file with the caller's own rights, creating its folder.
    pub write: &'a dyn Fn(&Path, &[u8]) -> io::Result<()>,
}

#[derive(Serialize, Deserialize)]
struct Pin {
    salt: [u8; 16],
    hash: Key,
}

#[derive(Serialize, Deserialize)]
struct Records {
    v: u32,
    /// Grows with every save; the higher copy wins.
    seq: u64,
    school_id: String,
    pc_id: String,
    vault: Vec<u8>,
    pin: Option<Pin>,
    wrong_pins: u32,
    log_head: Option<Entry>,
}

pub struct Setup {
    pub root: PathBuf,
    pub school_id: String,
    pub pc_id: String,
    pub master: VerifyingKey,
    pub fingerprint: Fingerprint,
    /// None until the installer has put a signed list in place.
    pub programs: Option<Manifest>,
}

pub struct Guard<P> {
    platform: P,
    root: PathBuf,
    school_id: String,
    pc_id: String,
    secret: Key,
    fingerprint: Fingerprint,
    programs: Option<Manifest>,
    vault: Vault,
    log: Log,
    versions: Versions,
    seq: u64,
    pin: Option<Pin>,
    wrong_pins: u32,
    pin_wait_until: Duration,
    usb_open_until: Option<Duration>,
    usb_blocked: Option<bool>,
    usb_failed: bool,
    /// Running time already added to the vault's clock.
    counted: Duration,
    last_state: Option<State>,
}

type Answer = Result<(serde_json::Value, Vec<u8>), Failure>;

fn fail<T>(code: &str, message: &str) -> Result<T, Failure> {
    Err(Failure { code: code.into(), message: message.into() })
}

fn failure(e: HtkError) -> Failure {
    let message = match e {
        // These answer a teacher who is typing a code or importing a file.
        HtkError::CodeTypo
        | HtkError::CodeInvalid
        | HtkError::CodeUsed
        | HtkError::Outdated
        | HtkError::ClockWrong
        | HtkError::WrongLicence => {
            let s = e.to_string();
            s[..1].to_uppercase() + &s[1..] + "."
        }
        _ => e.student_message().into(),
    };
    Failure { code: e.code().into(), message }
}

fn disk(e: io::Error) -> Failure {
    Failure {
        code: "HTK_E_IO".into(),
        message: format!("The file could not be saved. Please tell your teacher. ({e})"),
    }
}

fn state_of(s: Licensed) -> State {
    match s {
        Licensed::Unlicensed => State::Unlicensed,
        Licensed::WrongPc => State::WrongPc,
        Licensed::Active { .. } | Licensed::RenewalDue { .. } => State::Active,
        Licensed::Grace { .. } => State::Grace,
        Licensed::Expired => State::Expired,
        Licensed::ClockLocked => State::Clock,
    }
}

fn is_pin(s: &str) -> bool {
    (4..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// The newest date in a folder, without following links.
fn newest_change(dir: &Path) -> Option<i64> {
    let items = fs::read_dir(dir).ok()?.flatten();
    items
        .filter_map(|i| {
            let m = i.metadata().ok()?;
            let own = m.modified().ok()?.duration_since(SystemTime::UNIX_EPOCH).ok()?;
            let below = if m.is_dir() { newest_change(&i.path()) } else { None };
            below.max(Some(own.as_secs() as i64))
        })
        .max()
}

const PIN_RULE: &str = "The PIN must have 4 to 8 digits.";

impl<P: Platform> Guard<P> {
    /// Load this PC's records, or create them on the first start.
    pub fn open(platform: P, setup: Setup) -> htk::Result<Self> {
        let private = setup.root.join(".htk");
        fs::create_dir_all(&private)?;
        for top in [TEMPLATES, SAVED] {
            for sub in SUBFOLDERS {
                fs::create_dir_all(setup.root.join(top).join(sub))?;
            }
        }
        let now = platform.now();
        let mut events: Vec<(&str, String)> = vec![];

        let secret_file = private.join("secret.bin");
        let secret = match fs::read(&secret_file) {
            Ok(blob) => platform.unprotect(&blob)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let k = Key::random();
                write_atomic(&secret_file, &platform.protect(&k)?)?;
                k
            }
            Err(e) => return Err(e.into()),
        };
        let state_key = secret.derive(b"", STATE_AAD);
        let decode = |b: &[u8]| -> Option<Records> {
            let r: Records =
                crypto::from_cbor(&crypto::open(&state_key, b, STATE_AAD).ok()?).ok()?;
            (r.v == 1).then_some(r)
        };
        let main = match fs::read(private.join("state.bin")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            r => Some(r?),
        };
        let copy = platform.load_copy()?;
        let existed = main.is_some() || copy.is_some();
        let (main, copy) = (main.and_then(|b| decode(&b)), copy.as_deref().and_then(decode));
        let main_seq = main.as_ref().map(|r| r.seq);
        // The main file is always written first, so it can only be ahead.
        if copy.as_ref().is_some_and(|c| main_seq.is_none_or(|m| m < c.seq)) {
            events.push(("old_records_replaced", "used the second copy".into()));
        }
        let records = main.into_iter().chain(copy).max_by_key(|r| r.seq);
        if records.is_none() && existed {
            events.push(("records_lost", "the licence must be imported again".into()));
        }

        let (fp, master) = (setup.fingerprint.clone(), setup.master);
        let first_start = records.is_none();
        let (vault, r) = match records {
            Some(mut r) => {
                let mut vault = Vault::load(master, secret.clone(), fp.clone(), &r.vault)?;
                // Until a licence is imported, a new installation may rename the PC.
                if vault.licence().is_none() {
                    (r.school_id, r.pc_id) = (setup.school_id, setup.pc_id);
                    vault = Vault::new(master, secret.clone(), fp, &r.pc_id, now);
                }
                (vault, r)
            }
            None => {
                let r = Records {
                    v: 1,
                    seq: 0,
                    school_id: setup.school_id,
                    pc_id: setup.pc_id,
                    vault: vec![],
                    pin: None,
                    wrong_pins: 0,
                    log_head: None,
                };
                (Vault::new(master, secret.clone(), fp, &r.pc_id, now), r)
            }
        };
        let ids = (r.school_id.clone(), r.pc_id.clone());
        let (log, check) = Log::open(private.join("logs"), log_key(&secret), ids, r.log_head)?;
        if check == LogCheck::Damaged {
            events.push(("log_damaged", "entries were removed or changed".into()));
        }
        let pin_wait_until = match r.wrong_pins {
            // Restarting the PC does not shorten the wait.
            PIN_TRIES.. => platform.uptime() + PIN_WAIT,
            _ => Duration::ZERO,
        };
        let counted = platform.uptime();
        let mut g = Guard {
            platform,
            versions: Versions(private.join("versions")),
            root: setup.root,
            school_id: r.school_id,
            pc_id: r.pc_id,
            secret,
            fingerprint: setup.fingerprint,
            programs: setup.programs,
            vault,
            log,
            seq: r.seq,
            pin: r.pin,
            wrong_pins: r.wrong_pins,
            pin_wait_until,
            usb_open_until: None,
            usb_blocked: None,
            usb_failed: false,
            counted,
            last_state: None,
        };
        g.note("guard_started", if first_start { "new records" } else { "" });
        for (event, detail) in events {
            g.note(event, &detail);
        }
        if g.vault.hardware_changed() {
            g.note("hardware_changed", "a hardware value differs from the licence");
        }
        if g.programs.is_none() {
            g.note("no_program_list", "programs.htkm is missing or not genuine");
        }
        g.tick();
        g.look_for_later_dates();
        g.save()?;
        Ok(g)
    }

    pub fn save(&mut self) -> io::Result<()> {
        self.seq += 1;
        let r = Records {
            v: 1,
            seq: self.seq,
            school_id: self.school_id.clone(),
            pc_id: self.pc_id.clone(),
            vault: self.vault.to_bytes(),
            pin: self.pin.as_ref().map(|p| Pin { salt: p.salt, hash: p.hash.clone() }),
            wrong_pins: self.wrong_pins,
            log_head: self.log.head().cloned(),
        };
        let key = self.secret.derive(b"", STATE_AAD);
        let sealed = crypto::seal(&key, &crypto::to_cbor(&r), STATE_AAD);
        write_atomic(&self.root.join(".htk/state.bin"), &sealed)?;
        self.platform.store_copy(&sealed)
    }

    /// Signs that the clock has been later than it is now. Only logged: these dates can
    /// also be wrong for harmless reasons.
    fn look_for_later_dates(&mut self) {
        let limit = self.platform.now() + CLOCK_TOLERANCE;
        if self.platform.started_after(limit) {
            self.note("clock_suspect", "the computer has started at a later date");
        }
        if newest_change(&self.root.join(SAVED)).is_some_and(|t| t > limit) {
            self.note("clock_suspect", "a saved file has a later date");
        }
    }

    /// Add a log entry. A full disk must not stop lessons, so errors are dropped.
    pub fn note(&mut self, event: &str, detail: &str) {
        let _ = self.log.append(self.platform.now(), event, detail);
    }

    pub fn programs(&self) -> Option<&Manifest> {
        self.programs.as_ref()
    }

    /// Check the licence, clock and USB lock. Runs every few seconds; only changes
    /// are logged.
    pub fn tick(&mut self) -> Licensed {
        let running = self.platform.uptime();
        let passed = running.saturating_sub(self.counted);
        if passed >= COUNT_EVERY {
            self.counted = running;
            let s = passed.as_secs() as i64;
            // A little less, as two clocks never agree exactly.
            self.vault.advance(s - s / 500);
        }
        let status = self.vault.tick(self.platform.now());
        let state = state_of(status);
        if self.last_state != Some(state) {
            let name = json!(state);
            self.note("state", name.as_str().unwrap_or_default());
            self.last_state = Some(state);
        }
        if self.usb_open_until.is_some_and(|t| self.platform.uptime() >= t) {
            self.usb_open_until = None;
        }
        let policy = self.vault.licence().map(|l| l.usb_policy);
        let block = policy == Some(UsbPolicy::BlockStorage) && self.usb_open_until.is_none();
        if self.usb_blocked != Some(block) {
            match self.platform.set_usb_blocked(block) {
                Ok(()) => {
                    self.usb_failed = false;
                    self.usb_blocked = Some(block);
                    self.note("usb", if block { "blocked" } else { "open" });
                }
                Err(e) => {
                    // Tried again at the next tick, but logged once.
                    self.usb_blocked = None;
                    if !std::mem::replace(&mut self.usb_failed, true) {
                        self.note("usb_failed", &e.to_string());
                    }
                }
            }
        }
        status
    }

    /// How much data a request may carry. Checked before the data is read.
    pub fn data_limit(request: &Request, caller_is_program: bool) -> usize {
        match request {
            Request::Decrypt if caller_is_program => MAX_FILE,
            Request::Encrypt { .. } | Request::Save { .. } if caller_is_program => MAX_DATA,
            Request::ImportLicence => MAX_IMPORT,
            _ => 0,
        }
    }

    pub fn handle(&mut self, request: Request, data: &[u8], caller: &Caller) -> (Reply, Vec<u8>) {
        match self.answer(request, data, caller) {
            Ok((result, data)) => (Reply { error: None, result }, data),
            Err(f) => (Reply { error: Some(f), result: json!(null) }, vec![]),
        }
    }

    fn answer(&mut self, request: Request, data: &[u8], caller: &Caller) -> Answer {
        let program = || match caller.program {
            Some(p) => Ok(p),
            None => fail("HTK_E_PROGRAM", "This program may not open HiTech Kids files."),
        };
        let admin = || match caller.admin {
            true => Ok(()),
            false => fail("HTK_E_ADMIN", "This needs a Windows administrator."),
        };
        let saved = |p: &str| match paths::saved_file(p) {
            Some(rel) => Ok(rel),
            None => fail("HTK_E_PATH", "Files can be saved only in the Saved Files folder."),
        };
        let now = self.platform.now();
        let done = Ok((json!(null), vec![]));
        match request {
            Request::Status => Ok((json!(self.status()), vec![])),
            Request::Decrypt => {
                let program = program()?;
                self.tick();
                let (_, plain) = self.vault.decrypt(program, data, now).map_err(failure)?;
                Ok((json!(null), plain.to_vec()))
            }
            Request::Encrypt { name, mime } => {
                let program = program()?;
                self.tick();
                let file = self.vault.encrypt(program, &name, &mime, data, now).map_err(failure)?;
                Ok((json!(null), file))
            }
            Request::Save { path, mime } => {
                let (program, rel) = (program()?, saved(&path)?);
                self.tick();
                let name = rel.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
                let file = self.vault.encrypt(program, name, &mime, data, now).map_err(failure)?;
                // The stored version comes first: if the PC loses power while the
                // file itself is being written, nothing is lost.
                self.versions.add(&rel, &file).map_err(disk)?;
                (caller.write)(&self.root.join(SAVED).join(&rel), &file).map_err(disk)?;
                done
            }
            Request::LogEvent { event, detail } => {
                let program = program()?;
                let cut = |s: &str, n| s.chars().take(n).collect::<String>();
                self.note(&format!("{program}:{}", cut(&event, 40)), &cut(&detail, 500));
                done
            }
            Request::ImportLicence => {
                let result = match self.vault.import_licence(data, now) {
                    // The signature says which kind of file it is.
                    Err(HtkError::Signature) => {
                        self.vault.import_renewal(data, now).map(|_| "renewal_imported")
                    }
                    r => r.map(|_| "licence_imported"),
                };
                match result {
                    Ok(event) => self.note(event, &date::format(self.vault.valid_until())),
                    Err(e) => {
                        self.note("import_refused", &e.to_string());
                        return Err(failure(e));
                    }
                }
                self.tick();
                self.save().map_err(disk)?;
                Ok((json!(self.status()), vec![]))
            }
            Request::RedeemCode { code, new_pin } => self.redeem(&code, new_pin.as_deref()),
            Request::Teacher { pin } => {
                self.check_pin(&pin)?;
                Ok((json!(self.teacher_info()), vec![]))
            }
            Request::SetPin { pin } => {
                admin()?;
                if self.pin.is_some() {
                    return fail("HTK_E_PIN", "A PIN is already set. Ask HiTech Kids for a code.");
                }
                self.replace_pin(&pin)?;
                self.save().map_err(disk)?;
                done
            }
            Request::ActivationRequest => {
                admin()?;
                let fp = self.fingerprint.clone();
                let r = Activation::new(&self.secret, &self.school_id, &self.pc_id, fp);
                Ok((json!({ "pc_id": self.pc_id }), r.to_bytes()))
            }
            Request::ExportLog => {
                admin()?;
                self.note(EXPORTED, "");
                self.save().map_err(disk)?;
                Ok((json!({ "pc_id": self.pc_id }), self.log.export().map_err(disk)?))
            }
            Request::Versions { path } => {
                admin()?;
                Ok((json!(self.versions.list(&saved(&path)?).map_err(disk)?), vec![]))
            }
            Request::Restore { path, version } => {
                admin()?;
                let rel = saved(&path)?;
                let file = self.versions.read(&rel, version).map_err(disk)?;
                // Stored again as the newest, so later saves cannot push it out.
                self.versions.add(&rel, &file).map_err(disk)?;
                (caller.write)(&self.root.join(SAVED).join(&rel), &file).map_err(disk)?;
                self.note("version_restored", &path);
                done
            }
        }
    }

    fn redeem(&mut self, code: &str, new_pin: Option<&str>) -> Answer {
        let now = self.platform.now();
        let kind = self.vault.code_kind(code).map_err(failure)?;
        if kind == CodeKind::PinReset {
            // Ask first: a code works only once.
            match new_pin {
                None => return fail("HTK_E_PIN_NEEDED", "Choose a new teacher PIN."),
                Some(p) if !is_pin(p) => return fail("HTK_E_PIN", PIN_RULE),
                _ => {}
            }
        }
        let used = match self.vault.redeem_code(code, now) {
            Ok(u) => u,
            Err(e) => {
                self.note("code_refused", &e.to_string());
                return Err(failure(e));
            }
        };
        match used {
            Redeemed::Renewed { valid_until } => {
                self.note("code_renewed", &date::format(valid_until));
            }
            Redeemed::ClockUnlocked => self.note("code_clock", ""),
            Redeemed::UsbUnlocked { minutes } => {
                let open = Duration::from_secs(u64::from(minutes) * 60);
                self.usb_open_until = Some(self.platform.uptime() + open);
                self.note("code_usb", &format!("{minutes} minutes"));
            }
            Redeemed::PinReset => {
                self.replace_pin(new_pin.unwrap_or_default())?;
                self.note("code_pin", "");
            }
        }
        self.tick();
        // Saved before answering, so a restart cannot make the code usable again.
        self.save().map_err(disk)?;
        Ok((json!(used), vec![]))
    }

    fn pin_hash(&self, salt: &[u8; 16], pin: &str) -> Key {
        // The secret is unknown outside Guard, so a short PIN cannot be guessed offline.
        self.secret.derive(salt, &[b"htk-pin-v1", pin.as_bytes()].concat())
    }

    fn replace_pin(&mut self, pin: &str) -> Result<(), Failure> {
        if !is_pin(pin) {
            return fail("HTK_E_PIN", PIN_RULE);
        }
        let salt = crypto::random();
        self.pin = Some(Pin { salt, hash: self.pin_hash(&salt, pin) });
        self.wrong_pins = 0;
        self.pin_wait_until = Duration::ZERO;
        self.note("pin_set", "");
        Ok(())
    }

    fn check_pin(&mut self, pin: &str) -> Result<(), Failure> {
        let Some(p) = &self.pin else {
            return fail("HTK_E_PIN", "No teacher PIN has been set on this computer.");
        };
        let up = self.platform.uptime();
        if up < self.pin_wait_until {
            let minutes = (self.pin_wait_until - up).as_secs().div_ceil(60);
            return fail(
                "HTK_E_PIN_WAIT",
                &format!("Too many wrong PINs. Try again in {minutes} minute(s)."),
            );
        }
        if self.wrong_pins >= PIN_TRIES {
            self.wrong_pins = 0; // the wait is over
        }
        if p.hash == self.pin_hash(&p.salt, pin) {
            if self.wrong_pins > 0 {
                self.wrong_pins = 0;
                self.save().map_err(disk)?;
            }
            return Ok(());
        }
        self.wrong_pins += 1;
        if self.wrong_pins >= PIN_TRIES {
            self.pin_wait_until = up + PIN_WAIT;
            self.note("pin_locked", "too many wrong PINs");
        }
        self.save().map_err(disk)?;
        fail("HTK_E_PIN", "That PIN is not right.")
    }

    fn status(&mut self) -> Status {
        let licensed = self.tick();
        let state = state_of(licensed);
        let lic = self.vault.licence();
        let dir = |d: &str| self.root.join(d).display().to_string();
        Status {
            state,
            message: licensed.check().err().map(|e| e.student_message().into()),
            teacher_notice: !matches!(licensed, Licensed::Active { .. }),
            pin_set: self.pin.is_some(),
            school_name: lic.map(|l| l.school_name.clone()),
            watermark: lic.map(|l| l.watermark()),
            print_policy: lic.map(|l| {
                let p = match l.print_policy {
                    PrintPolicy::Deny => "deny",
                    PrintPolicy::Watermark => "watermark",
                    PrintPolicy::Allow => "allow",
                };
                p.into()
            }),
            templates_dir: dir(TEMPLATES),
            saved_dir: dir(SAVED),
        }
    }

    fn teacher_info(&mut self) -> TeacherInfo {
        let licensed = self.tick();
        let lic: Option<&licence::Licence> = self.vault.licence();
        TeacherInfo {
            school_id: self.school_id.clone(),
            school_name: lic.map(|l| l.school_name.clone()),
            pc_id: self.pc_id.clone(),
            state: state_of(licensed),
            valid_until: lic.map(|_| date::format(self.vault.valid_until())),
            days_left: match licensed {
                Licensed::Active { days_left }
                | Licensed::RenewalDue { days_left }
                | Licensed::Grace { days_left } => Some(days_left),
                _ => None,
            },
            usb_blocked: self.usb_blocked == Some(true),
            hardware_changed: self.vault.hardware_changed(),
        }
    }
}
