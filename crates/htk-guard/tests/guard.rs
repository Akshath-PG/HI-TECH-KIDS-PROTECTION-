//! Guard's rules on a simulated PC (specification 12.3, without Windows).

use ed25519_dalek::SigningKey;
use htk::date::DAY;
use htk::eventlog::{log_key, Entry};
use htk::fingerprint::Fingerprint;
use htk::format::{encrypt, pack_key_id, school_key_id, Header, Kind, Meta};
use htk::licence::*;
use htk::shortcode::{Code, CodeKind};
use htk::Key;
use htk_client::{Request, SAVED};
use htk_guard::guard::{Caller, Guard, Platform, Setup};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;

const T0: i64 = 1_781_481_600;

#[derive(Default)]
struct Machine {
    now: i64,
    uptime: u64,
    copy: Option<Vec<u8>>,
    usb_blocked: Option<bool>,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<Machine>>);

impl Platform for Fake {
    fn now(&self) -> i64 {
        self.0.lock().unwrap().now
    }
    fn uptime(&self) -> Duration {
        Duration::from_secs(self.0.lock().unwrap().uptime)
    }
    fn protect(&self, k: &Key) -> htk::Result<Vec<u8>> {
        Ok(k.expose().to_vec())
    }
    fn unprotect(&self, b: &[u8]) -> htk::Result<Key> {
        Ok(Key::from_bytes(b.try_into().unwrap()))
    }
    fn load_copy(&self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().copy.clone())
    }
    fn store_copy(&self, data: &[u8]) -> io::Result<()> {
        self.0.lock().unwrap().copy = Some(data.into());
        Ok(())
    }
    fn set_usb_blocked(&self, b: bool) -> io::Result<()> {
        self.0.lock().unwrap().usb_blocked = Some(b);
        Ok(())
    }
}

struct Lab {
    dir: TempDir,
    fake: Fake,
    guard: Guard<Fake>,
    office: SigningKey,
    pack: Key,
    code_key: Key,
}

fn write(p: &Path, data: &[u8]) -> io::Result<()> {
    fs::create_dir_all(p.parent().unwrap())?;
    fs::write(p, data)
}

fn start(dir: &TempDir, fake: &Fake, office: &SigningKey) -> Guard<Fake> {
    start_as(dir, fake, office, "PC-01")
}

fn start_as(dir: &TempDir, fake: &Fake, office: &SigningKey, pc: &str) -> Guard<Fake> {
    let setup = Setup {
        root: dir.path().into(),
        school_id: "S".into(),
        pc_id: pc.into(),
        master: office.verifying_key(),
        fingerprint: Fingerprint::new("MB", "V", "G", "C"),
        programs: None,
    };
    Guard::open(fake.clone(), setup).unwrap()
}

impl Lab {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let fake =
            Fake(Arc::new(Mutex::new(Machine { now: T0, uptime: 100, ..Default::default() })));
        let office = SigningKey::from_bytes(Key::random().expose());
        let guard = start(&dir, &fake, &office);
        Lab { dir, fake, guard, office, pack: Key::random(), code_key: Key::random() }
    }
    fn activated() -> Self {
        let mut l = Lab::new();
        l.admin(Request::SetPin { pin: "2468".into() }).unwrap();
        let file = l.licence();
        l.call(Request::ImportLicence, &file, None, false).unwrap();
        l
    }
    fn licence(&mut self) -> Vec<u8> {
        let req = self.admin(Request::ActivationRequest).unwrap().1;
        let req = htk::licence::Request::from_bytes(&req).unwrap();
        let write_key = school_key_id("S", "2026-27");
        let keys =
            BTreeMap::from([(pack_key_id("P"), self.pack.clone()), (write_key, Key::random())]);
        let bundle = KeyBundle { keys, write_key, code_key: self.code_key.clone() };
        let l = Licence {
            v: 1,
            licence_id: "L".into(),
            school_id: "S".into(),
            school_name: "Test School".into(),
            academic_year: "2026-27".into(),
            issued_at: T0,
            valid_from: T0,
            valid_until: T0 + 100 * DAY,
            grace_days: 14,
            packs: vec!["P".into()],
            allowed_programs: vec!["wordcraft".into()],
            print_policy: PrintPolicy::Watermark,
            usb_policy: UsbPolicy::BlockStorage,
            pcs: vec![PcEntry::seal(&req, "L", &bundle).unwrap()],
            max_pcs: 1,
        };
        sign(&l, &self.office)
    }
    fn restart(&mut self) {
        self.guard = start(&self.dir, &self.fake, &self.office);
    }
    fn at(&self, now: i64) {
        self.fake.0.lock().unwrap().now = now;
    }
    fn wait(&self, seconds: u64) {
        self.fake.0.lock().unwrap().uptime += seconds;
    }
    fn usb_blocked(&self) -> Option<bool> {
        self.fake.0.lock().unwrap().usb_blocked
    }
    fn call(
        &mut self,
        r: Request,
        data: &[u8],
        program: Option<&str>,
        admin: bool,
    ) -> Result<(Value, Vec<u8>), String> {
        let (reply, data) = self.guard.handle(r, data, &Caller { program, admin, write: &write });
        match reply.error {
            Some(f) => Err(f.code),
            None => Ok((reply.result, data)),
        }
    }
    fn student(&mut self, r: Request) -> Result<(Value, Vec<u8>), String> {
        self.call(r, &[], None, false)
    }
    fn admin(&mut self, r: Request) -> Result<(Value, Vec<u8>), String> {
        self.call(r, &[], None, true)
    }
    fn save(&mut self, path: &str, text: &str) -> Result<(), String> {
        let r = Request::Save { path: path.into(), mime: "".into() };
        self.call(r, text.as_bytes(), Some("wordcraft"), false).map(drop)
    }
    fn open(&mut self, file: &[u8]) -> Result<Vec<u8>, String> {
        self.call(Request::Decrypt, file, Some("wordcraft"), false).map(|r| r.1)
    }
    fn saved(&self, path: &str) -> Vec<u8> {
        fs::read(self.dir.path().join(SAVED).join(path)).unwrap()
    }
    fn state(&mut self) -> String {
        self.student(Request::Status).unwrap().0["state"].as_str().unwrap().into()
    }
    fn redeem(&mut self, code: &str, new_pin: Option<&str>) -> Result<Value, String> {
        let r = Request::RedeemCode { code: code.into(), new_pin: new_pin.map(Into::into) };
        self.student(r).map(|r| r.0)
    }
    fn code(&self, kind: CodeKind, day: i64) -> String {
        Code { kind, day, nonce: 9 }.encode("L", "PC-01", &self.code_key).unwrap()
    }
    fn events(&mut self) -> Vec<Entry> {
        let log = String::from_utf8(self.admin(Request::ExportLog).unwrap().1).unwrap();
        log.lines().map(|l| Entry::from_line(l).unwrap()).collect()
    }
    fn logged(&mut self, event: &str) -> usize {
        self.events().iter().filter(|e| e.event == event).count()
    }
}

#[test]
fn a_lesson_and_who_may_do_what() {
    let mut l = Lab::new();
    assert_eq!(l.state(), "unlicensed");
    assert_eq!(l.usb_blocked(), Some(false), "a pen drive can bring the first licence");
    l = Lab::activated();
    assert_eq!((l.state().as_str(), l.usb_blocked()), ("active", Some(true)));

    let h = Header::new(Kind::Template, pack_key_id("P"), 0, Meta::default());
    let template = encrypt(h, &l.pack, b"template").unwrap();
    assert_eq!(l.open(&template).unwrap(), b"template");
    l.save("WordCraft/Class 6/Essay.docx.htk", "MY-WORK").unwrap();
    let file = l.saved("WordCraft/Class 6/Essay.docx.htk");
    assert!(!file.windows(7).any(|w| w == b"MY-WORK"));
    assert_eq!(l.open(&file).unwrap(), b"MY-WORK");
    assert_eq!(l.save("../x.htk", ""), Err("HTK_E_PATH".into()));

    let e = l.call(Request::Decrypt, &template, None, true).unwrap_err();
    assert_eq!(e, "HTK_E_PROGRAM", "not even an administrator");
    let e = l.call(Request::Decrypt, &template, Some("excel"), false).unwrap_err();
    assert_eq!(e, "HTK_E_LICENCE");
    for r in [
        Request::SetPin { pin: "1111".into() },
        Request::ActivationRequest,
        Request::ExportLog,
        Request::Versions { path: "WordCraft/a.htk".into() },
        Request::Restore { path: "WordCraft/a.htk".into(), version: 1 },
    ] {
        assert_eq!(l.student(r).unwrap_err(), "HTK_E_ADMIN");
    }
}

#[test]
fn students_are_not_told_about_the_renewal() {
    let mut l = Lab::activated();
    let status = l.student(Request::Status).unwrap().0;
    assert_eq!(status["teacher_notice"], false);
    l.at(T0 + 80 * DAY);
    let status = l.student(Request::Status).unwrap().0;
    assert_eq!((&status["state"], &status["teacher_notice"]), (&"active".into(), &true.into()));
    assert!(!status.to_string().contains("20") && status["message"].is_null(), "{status}");
    let t = l.student(Request::Teacher { pin: "2468".into() }).unwrap().0;
    assert_eq!((&t["days_left"], &t["usb_blocked"]), (&20.into(), &true.into()));
}

#[test]
fn expiry_keeps_work_and_a_code_brings_it_back() {
    let mut l = Lab::activated();
    l.save("WordCraft/a.htk", "work").unwrap();
    let file = l.saved("WordCraft/a.htk");
    l.at(T0 + 101 * DAY);
    assert_eq!(l.state(), "grace");
    assert!(l.open(&file).is_ok());
    let late = T0 + 200 * DAY;
    l.at(late);
    assert_eq!(l.state(), "expired");
    assert_eq!(l.open(&file).unwrap_err(), "HTK_E_EXPIRED");
    assert_eq!(l.save("WordCraft/a.htk", "x").unwrap_err(), "HTK_E_EXPIRED");
    assert_eq!(l.saved("WordCraft/a.htk"), file);
    let code = l.code(CodeKind::Renew, late / DAY + 300);
    assert_eq!(l.redeem(&code, None).unwrap()["action"], "renewed");
    assert_eq!(l.open(&file).unwrap(), b"work");
    l.restart();
    assert_eq!(l.redeem(&code, None).unwrap_err(), "HTK_E_CODE");
    assert_eq!(l.state(), "active");
}

#[test]
fn clock_lock_ends_by_itself_and_is_logged() {
    let mut l = Lab::activated();
    l.save("WordCraft/a.htk", "work").unwrap();
    let file = l.saved("WordCraft/a.htk");
    l.at(T0 + 10 * DAY);
    assert_eq!(l.state(), "active");
    l.guard.save().unwrap();
    l.at(T0 + 9 * DAY);
    l.restart();
    assert_eq!(l.state(), "clock");
    assert_eq!(l.open(&file).unwrap_err(), "HTK_E_CLOCK");
    l.at(T0 + 10 * DAY);
    assert!(l.open(&file).is_ok());
    let states: Vec<String> =
        l.events().into_iter().filter(|e| e.event == "state").map(|e| e.detail).collect();
    assert_eq!(states[states.len() - 2..], ["clock", "active"]);
}

#[test]
fn turning_the_clock_back_every_day_gains_nothing() {
    let mut l = Lab::activated();
    let lesson = |l: &mut Lab| {
        // An hour and a half of use, always at the same time of the same day.
        for minute in (0..90).step_by(10) {
            l.at(T0 + minute * 60);
            l.guard.tick();
            l.wait(600);
        }
        l.at(T0 + 90 * 60);
        l.state()
    };
    assert_eq!(lesson(&mut l), "active");
    lesson(&mut l);
    assert_eq!(lesson(&mut l), "clock");
    // The right time still works.
    l.at(T0 + 270 * 60);
    assert_eq!(l.state(), "active");
}

#[test]
fn an_unlicensed_pc_can_be_renamed() {
    let mut l = Lab::new();
    let id = |l: &mut Lab| l.admin(Request::ActivationRequest).unwrap().0["pc_id"].clone();
    assert_eq!(id(&mut l), "PC-01");
    l.guard = start_as(&l.dir, &l.fake, &l.office, "PC-07");
    assert_eq!(id(&mut l), "PC-07");
    l = Lab::activated();
    l.guard = start_as(&l.dir, &l.fake, &l.office, "PC-07");
    assert_eq!(id(&mut l), "PC-01");
}

#[test]
fn usb_code_opens_pen_drives_for_a_while() {
    let mut l = Lab::activated();
    let c = Code::usb(T0 / DAY, 30, 1).unwrap().encode("L", "PC-01", &l.code_key).unwrap();
    assert_eq!(l.redeem(&c, None).unwrap()["minutes"], 30);
    assert_eq!(l.usb_blocked(), Some(false));
    // Setting the clock does not stretch the time.
    l.wait(30 * 60 - 1);
    l.at(T0 - 3600);
    l.guard.tick();
    assert_eq!(l.usb_blocked(), Some(false));
    l.wait(1);
    l.guard.tick();
    assert_eq!(l.usb_blocked(), Some(true));
    // Still blocked after the licence has ended.
    l.at(T0 + 200 * DAY);
    l.restart();
    assert_eq!(l.usb_blocked(), Some(true));
}

#[test]
fn teacher_pin() {
    let mut l = Lab::activated();
    let try_pin = |l: &mut Lab, p: &str| l.student(Request::Teacher { pin: p.into() }).err();
    assert_eq!(l.admin(Request::SetPin { pin: "1111".into() }).unwrap_err(), "HTK_E_PIN");
    for _ in 0..4 {
        assert_eq!(try_pin(&mut l, "0000").unwrap(), "HTK_E_PIN");
    }
    assert_eq!(try_pin(&mut l, "2468"), None, "a right PIN clears the count");
    for _ in 0..5 {
        assert_eq!(try_pin(&mut l, "0000").unwrap(), "HTK_E_PIN");
    }
    assert_eq!(try_pin(&mut l, "2468").unwrap(), "HTK_E_PIN_WAIT");
    l.wait(200);
    l.restart();
    l.wait(299);
    assert_eq!(try_pin(&mut l, "2468").unwrap(), "HTK_E_PIN_WAIT", "restarting does not help");
    l.wait(1);
    assert_eq!(try_pin(&mut l, "2468"), None);

    let code = l.code(CodeKind::PinReset, T0 / DAY);
    assert_eq!(l.redeem(&code, None).unwrap_err(), "HTK_E_PIN_NEEDED");
    assert_eq!(l.redeem(&code, Some("12")).unwrap_err(), "HTK_E_PIN");
    assert_eq!(l.redeem(&code, Some("97531")).unwrap()["action"], "pin_reset");
    assert_eq!(try_pin(&mut l, "2468").unwrap(), "HTK_E_PIN");
    l.restart();
    assert_eq!(try_pin(&mut l, "97531"), None);
    assert_eq!(l.redeem(&code, Some("1111")).unwrap_err(), "HTK_E_CODE");
}

#[test]
fn older_versions_can_be_restored() {
    let mut l = Lab::activated();
    let path = "WordCraft/a.docx.htk";
    for i in 1..=7 {
        l.save(path, &format!("version {i}")).unwrap();
    }
    let versions = |l: &mut Lab| l.admin(Request::Versions { path: path.into() }).unwrap().0;
    assert_eq!(versions(&mut l), serde_json::json!([3, 4, 5, 6, 7]));
    fs::write(l.dir.path().join(SAVED).join(path), "wiped by a classmate").unwrap();
    l.admin(Request::Restore { path: path.into(), version: 7 }).unwrap();
    let file = l.saved(path);
    assert_eq!(l.open(&file).unwrap(), b"version 7");
    assert_eq!(versions(&mut l), serde_json::json!([4, 5, 6, 7, 8]));
    assert!(l.admin(Request::Restore { path: path.into(), version: 1 }).is_err());
}

#[test]
fn putting_back_old_records_does_not_help() {
    let mut l = Lab::activated();
    let state = l.dir.path().join(".htk/state.bin");
    let old = fs::read(&state).unwrap();
    let code = l.code(CodeKind::Renew, T0 / DAY + 300);
    l.redeem(&code, None).unwrap();
    fs::write(&state, &old).unwrap();
    l.restart();
    assert_eq!(l.redeem(&code, None).unwrap_err(), "HTK_E_CODE");
    assert_eq!(l.logged("old_records_replaced"), 1);
    // A damaged file is repaired the same way.
    fs::write(&state, "rubbish").unwrap();
    l.restart();
    assert_eq!(l.state(), "active");
    // With both gone the licence has to be imported again.
    fs::write(&state, "rubbish").unwrap();
    l.fake.0.lock().unwrap().copy = None;
    l.restart();
    assert_eq!((l.state().as_str(), l.logged("records_lost")), ("unlicensed", 1));
}

#[test]
fn log_is_signed_and_cuts_are_noticed() {
    let mut l = Lab::activated();
    let secret = Key::from_bytes(
        fs::read(l.dir.path().join(".htk/secret.bin")).unwrap().try_into().unwrap(),
    );
    let pk = log_key(&secret).verifying_key();
    let events = l.events();
    assert!(events.iter().all(|e| e.verify(&pk).is_ok()));
    assert!(events.windows(2).all(|w| w[1].follows(&w[0])));
    assert_eq!(events.last().unwrap().event, "exported");
    l.restart();
    assert_eq!(l.logged("log_damaged"), 0);

    let file =
        fs::read_dir(l.dir.path().join(".htk/logs")).unwrap().next().unwrap().unwrap().path();
    let text = fs::read_to_string(&file).unwrap();
    let cut: Vec<&str> = text.lines().collect();
    fs::write(&file, cut[..cut.len() - 2].join("\n") + "\n").unwrap();
    l.restart();
    assert_eq!(l.logged("log_damaged"), 1);
    let events = l.events();
    assert!(!events.windows(2).all(|w| w[1].follows(&w[0])), "the gap stays visible");
}
