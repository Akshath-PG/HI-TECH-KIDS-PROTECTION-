//! Guard on a real Windows PC (specification 12.3). This installs the service and a
//! student account, so it runs only when asked for, as administrator, on a machine
//! that can be thrown away: `cargo test -p htk-guard --test windows -- --ignored`.
#![cfg(windows)]

use ed25519_dalek::SigningKey;
use htk::date::DAY;
use htk::format::{encrypt, pack_key_id, school_key_id, Header, Kind, Meta};
use htk::licence::*;
use htk::manifest::{hash_reader, Manifest};
use htk::shortcode::{Code, CodeKind};
use htk::{eventlog, Key};
use htk_client::{connect, State, SAVED, TEMPLATES};
use htk_guard::win::{acl, reg, session, wide};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Security::{
    ImpersonateLoggedOnUser, LogonUserW, RevertToSelf, LOGON32_LOGON_INTERACTIVE,
    LOGON32_PROVIDER_DEFAULT,
};

const STUDENT: &str = "htk-test-student";
const USBSTOR: &str = r"SYSTEM\CurrentControlSet\Services\USBSTOR";

fn run(program: &str, args: &[&str]) -> Output {
    Command::new(program).args(args).output().unwrap()
}

fn ok(program: &str, args: &[&str]) -> String {
    let o = run(program, args);
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    assert!(o.status.success(), "{program} {args:?}: {}{}", text(&o.stdout), text(&o.stderr));
    text(&o.stdout)
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Run `f` as a student who is signed in at the PC.
fn as_student<T>(password: &str, f: impl FnOnce() -> T) -> T {
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            // SAFETY: no arguments.
            unsafe { RevertToSelf() };
        }
    }
    let mut token = null_mut();
    // SAFETY: all texts end with NUL. The token is leaked, which is fine in a test.
    unsafe {
        let (user, here, password) = (wide(STUDENT), wide("."), wide(password));
        let kind = LOGON32_LOGON_INTERACTIVE;
        let ok = LogonUserW(
            user.as_ptr(),
            here.as_ptr(),
            password.as_ptr(),
            kind,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        );
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        assert_ne!(ImpersonateLoggedOnUser(token), 0);
    }
    let _back = Back;
    f()
}

struct Pc {
    root: PathBuf,
    programs: PathBuf,
    office: SigningKey,
    pack: Key,
    code_key: Key,
    password: String,
}

impl Pc {
    fn exe(&self, name: &str) -> String {
        self.programs.join(name).to_str().unwrap().into()
    }
    fn guard(&self, args: &[&str]) -> String {
        ok(&self.exe("htk-guard.exe"), args)
    }
    fn demo(&self, args: &[&str]) -> String {
        ok(&self.exe("wordcraft.exe"), args)
    }
    fn state(&self) -> State {
        connect().unwrap().status().unwrap().state
    }
    fn code(&self, code: Code) -> String {
        code.encode("L", "PC-01", &self.code_key).unwrap()
    }
    fn licence(&self, request: &[u8], valid_until: i64) -> Vec<u8> {
        let request = Request::from_bytes(request).unwrap();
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
            issued_at: now() - 60 * DAY,
            valid_from: now() - 60 * DAY,
            valid_until,
            grace_days: 14,
            packs: vec!["P".into()],
            allowed_programs: vec!["wordcraft".into()],
            print_policy: PrintPolicy::Watermark,
            usb_policy: UsbPolicy::BlockStorage,
            pcs: vec![PcEntry::seal(&request, "L", &bundle).unwrap()],
            max_pcs: 1,
        };
        sign(&l, &self.office)
    }
    fn service_pid(&self) -> u32 {
        let text = ok("sc", &["queryex", "HTKGuard"]);
        let line = text.lines().find(|l| l.contains("PID")).unwrap();
        line.split(':').nth(1).unwrap().trim().parse().unwrap()
    }
    fn restart(&self) {
        ok("net", &["stop", "HTKGuard"]);
        ok("net", &["start", "HTKGuard"]);
    }
}

fn install() -> Pc {
    let programs = PathBuf::from(r"C:\Program Files\HiTech Kids Test");
    let root = PathBuf::from(r"C:\HTK Test\HiTech Kids");
    assert!(!programs.exists() && !root.exists(), "left over from an earlier run");
    let built = Path::new(env!("CARGO_BIN_EXE_htk-guard"));
    let demo = built.parent().unwrap().join("examples/demo_program.exe");
    fs::create_dir_all(&programs).unwrap();
    fs::create_dir_all(root.parent().unwrap()).unwrap();
    fs::copy(built, programs.join("htk-guard.exe")).unwrap();
    fs::copy(&demo, programs.join("wordcraft.exe")).unwrap();
    let password: String =
        Key::random().expose()[..12].iter().map(|b| format!("{b:02x}")).collect();
    let pc = Pc {
        root,
        programs,
        office: SigningKey::from_bytes(Key::random().expose()),
        pack: Key::random(),
        code_key: Key::random(),
        password: format!("Aa1!{}", &password[..10]),
    };
    let hash = hash_reader(&mut File::open(demo).unwrap()).unwrap();
    let list = Manifest { v: 1, issued_at: 0, programs: [("wordcraft".into(), hash)].into() };
    fs::write(pc.programs.join("programs.htkm"), sign(&list, &pc.office)).unwrap();
    let key: String =
        pc.office.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    reg::set_text(reg::GUARD, "TestMasterKey", &key).unwrap();
    ok("net", &["user", STUDENT, &pc.password, "/add"]);
    let root = pc.root.to_str().unwrap();
    pc.guard(&["install", "--school", "S", "--pc", "PC-01", "--root", root]);
    pc
}

#[test]
#[ignore = "installs a service and a user account"]
fn guard_protects_a_lab_pc() {
    let usb_before = reg::get_number(USBSTOR, "Start").unwrap().unwrap();
    let pc = install();
    assert_eq!(pc.state(), State::Unlicensed);
    let work = pc.root.join(SAVED).join("WordCraft");
    let templates = pc.root.join(TEMPLATES).join("WordCraft");
    let private = pc.root.join(".htk");

    permissions(&pc, &work, &templates, &private);
    activation_and_lesson(&pc, &work, &templates, usb_before);
    service_comes_back(&pc);
    pin(&pc);
    codes(&pc, usb_before);
    temp_files(&pc);
    log(&pc);

    // Uninstalling puts the USB setting back and keeps the work.
    pc.guard(&["uninstall"]);
    assert_eq!(reg::get_number(USBSTOR, "Start").unwrap(), Some(usb_before));
    assert!(work.join("essay.htk").exists());
    assert!(!run("sc", &["query", "HTKGuard"]).status.success());
    ok("net", &["user", STUDENT, "/delete"]);
}

fn permissions(pc: &Pc, work: &Path, templates: &Path, private: &Path) {
    let expected = |p: &Path| acl::describe(p).unwrap();
    let root = expected(&pc.root);
    assert!(root.starts_with("O:SYD:P"), "{root}");
    assert_eq!(root.matches("(A;").count(), 3, "{root}");
    assert!(fs::read_dir(private).is_err(), "not even administrators");
    // From here on this test may look at permissions that shut it out. The student
    // below has a sign-in of their own and does not get this right.
    acl::enable_repair_rights().unwrap();
    let p = expected(private);
    assert!(p.contains("D:P(A;OICI;FA;;;SY)") && p.matches("(A;").count() == 1, "{p}");

    // Template files arrive with the installer, which is an administrator.
    let template = templates.join("letter.htk");
    fs::write(&template, "x").unwrap();
    let denied = |r: std::io::Result<()>| {
        assert_eq!(r.unwrap_err().kind(), ErrorKind::PermissionDenied);
    };
    as_student(&pc.password, || {
        denied(fs::read_dir(private).map(drop));
        denied(fs::write(private.join("x"), ""));
        denied(File::open(private.join("state.bin")).map(drop));
        denied(fs::write(pc.root.join("x"), ""));
        assert_eq!(fs::read_to_string(&template).unwrap(), "x");
        denied(fs::write(&template, "y"));
        denied(fs::write(templates.join("new"), ""));
        denied(fs::remove_file(&template));

        // Saved work: create and change, but not delete or rename.
        let mine = work.join("mine.txt");
        fs::write(&mine, "one").unwrap();
        fs::write(&mine, "two").unwrap();
        fs::create_dir(work.join("Class 6")).unwrap();
        denied(fs::remove_file(&mine));
        denied(fs::rename(&mine, work.join("other.txt")));
        denied(fs::remove_dir(work.join("Class 6")));
        denied(OpenOptions::new().append(true).open(templates.join("letter.htk")).map(drop));

        // Nothing changes anywhere else on the PC.
        let elsewhere = Path::new(r"C:\Users\Public\htk-elsewhere.txt");
        fs::write(elsewhere, "").unwrap();
        fs::remove_file(elsewhere).unwrap();
    });
    // The owner of a file cannot change its permissions either.
    as_student(&pc.password, || {
        use std::os::windows::fs::OpenOptionsExt;
        const WRITE_DAC: u32 = 0x4_0000;
        let f = OpenOptions::new().access_mode(WRITE_DAC).open(work.join("mine.txt"));
        denied(f.map(drop));
    });
    fs::remove_file(work.join("mine.txt")).unwrap();
    fs::remove_dir(work.join("Class 6")).unwrap();

    // Changed permissions are repaired at the next start, and links are not followed.
    let outside = PathBuf::from(r"C:\HTK Test\outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), "").unwrap();
    let link = work.join("link");
    ok("cmd", &["/c", "mklink", "/J", link.to_str().unwrap(), outside.to_str().unwrap()]);
    pc.restart(); // the template now belongs to Windows, like the installed ones
    let before = [expected(&pc.root), expected(templates), expected(&template)];
    let name = |p: &Path| p.to_str().unwrap().to_string();
    // Their own result does not matter; the student's write below shows that they worked.
    run("takeown", &["/f", &name(&pc.root), "/r", "/d", "y"]);
    run("icacls", &[&name(&pc.root), "/grant", "Everyone:(OI)(CI)F", "/t", "/l", "/c"]);
    as_student(&pc.password, || fs::write(&template, "changed").unwrap());
    // Taken only now, because those tools may follow the link.
    let outside_before = [acl::describe(&outside), acl::describe(&outside.join("file"))];
    pc.restart();
    assert_eq!([expected(&pc.root), expected(templates), expected(&template)], before);
    as_student(&pc.password, || {
        denied(fs::write(&template, "again"));
        denied(fs::read_dir(private).map(drop));
    });
    let outside_after = [acl::describe(&outside), acl::describe(&outside.join("file"))];
    assert_eq!(outside_before.map(Result::unwrap), outside_after.map(Result::unwrap));
    fs::remove_dir(&link).unwrap();
}

fn activation_and_lesson(pc: &Pc, work: &Path, templates: &Path, usb_before: u32) {
    let request = pc.programs.join("request.htkr");
    let file = pc.programs.join("licence.htkl");
    assert_eq!(reg::get_number(USBSTOR, "Start").unwrap(), Some(usb_before));
    pc.guard(&["request", "--out", request.to_str().unwrap()]);
    // Ended after the grace period: nothing opens until a renewal.
    fs::write(&file, pc.licence(&fs::read(&request).unwrap(), now() - 20 * DAY)).unwrap();
    pc.guard(&["import", file.to_str().unwrap()]);
    assert_eq!(pc.state(), State::Expired);
    assert_eq!(reg::get_number(USBSTOR, "Start").unwrap(), Some(4), "pen drives are blocked");

    let h = Header::new(Kind::Template, pack_key_id("P"), 0, Meta::default());
    let template = templates.join("letter.htk");
    fs::write(&template, encrypt(h, &pc.pack, b"Dear friend").unwrap()).unwrap();
    let o = run(&pc.exe("wordcraft.exe"), &["open", template.to_str().unwrap()]);
    let message = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && message.contains("licence has ended"), "{message}");
    let code = Code { kind: CodeKind::Renew, day: now() / DAY + 200, nonce: 1 };
    pc.guard(&["code", &pc.code(code)]);
    assert_eq!(pc.state(), State::Active);
    assert_eq!(pc.demo(&["open", template.to_str().unwrap()]).trim(), "Dear friend");
    pc.demo(&["save", "WordCraft/essay.htk", "SECRET-ESSAY"]);
    let essay = work.join("essay.htk");
    let bytes = fs::read(&essay).unwrap();
    assert!(!bytes.windows(12).any(|w| w == b"SECRET-ESSAY"));
    assert_eq!(pc.demo(&["open", essay.to_str().unwrap()]).trim(), "SECRET-ESSAY");
    assert!(!run(&pc.exe("wordcraft.exe"), &["save", "../x.htk", ""]).status.success());

    // This test program is not on the list, and neither is a copy somewhere else.
    let e = connect().unwrap().decrypt(&bytes).unwrap_err();
    assert_eq!(e.code, "HTK_E_REQUEST");
    let copy = PathBuf::from(r"C:\HTK Test\wordcraft.exe");
    fs::copy(pc.exe("wordcraft.exe"), &copy).unwrap();
    assert!(!run(copy.to_str().unwrap(), &["open", essay.to_str().unwrap()]).status.success());

    // A student can reach Guard, but has no administrator commands.
    as_student(&pc.password, || {
        let mut c = connect().unwrap();
        assert!(c.status().unwrap().state.is_open());
        for r in [htk_client::Request::ExportLog, htk_client::Request::ActivationRequest] {
            assert_eq!(c.call(&r, &[]).unwrap_err().code, "HTK_E_ADMIN");
        }
    });

    // Older versions come back.
    pc.demo(&["save", "WordCraft/essay.htk", "second"]);
    assert_eq!(pc.guard(&["versions", "WordCraft/essay.htk"]).trim(), "[1,2]");
    pc.guard(&["restore", "WordCraft/essay.htk", "--version", "1"]);
    assert_eq!(pc.demo(&["open", essay.to_str().unwrap()]).trim(), "SECRET-ESSAY");
}

fn service_comes_back(pc: &Pc) {
    let config = ok("sc", &["qc", "HTKGuard"]);
    assert!(config.contains("AUTO_START") && config.contains("LocalSystem"), "{config}");
    for _ in 0..2 {
        let before = pc.service_pid();
        ok("taskkill", &["/f", "/pid", &before.to_string()]);
        until("restart after a kill", || ![0, before].contains(&pc.service_pid()));
        assert_eq!(pc.state(), State::Active);
    }
}

fn pin(pc: &Pc) {
    let mut c = Command::new(pc.exe("htk-guard.exe"))
        .arg("set-pin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(b"2468\r\n2468\r\n").unwrap();
    assert!(c.wait().unwrap().success());
    let mut c = connect().unwrap();
    assert_eq!(c.teacher("1111").unwrap_err().code, "HTK_E_PIN");
    let info = c.teacher("2468").unwrap();
    assert!(info.usb_blocked && info.days_left > Some(190), "{info:?}");
}

fn codes(pc: &Pc, usb_before: u32) {
    pc.guard(&["code", &pc.code(Code::usb(now() / DAY, 5, 1).unwrap())]);
    assert_eq!(reg::get_number(USBSTOR, "Start").unwrap(), Some(usb_before));
    // A restart of Guard ends the open time early.
    pc.restart();
    assert_eq!(reg::get_number(USBSTOR, "Start").unwrap(), Some(4));
}

fn temp_files(pc: &Pc) {
    let dir = pc.programs.join("temp");
    let target = pc.programs.join("target");
    fs::create_dir_all(dir.join("htk-folder")).unwrap();
    fs::create_dir_all(&target).unwrap();
    for f in ["htk-a.tmp", "other.tmp", "htk-folder/b"] {
        fs::write(dir.join(f), "").unwrap();
    }
    fs::write(target.join("keep"), "").unwrap();
    let (link, to) = (dir.join("htk-link"), target.to_str().unwrap());
    ok("cmd", &["/c", "mklink", "/J", link.to_str().unwrap(), to]);
    session::clean(&dir, Duration::from_secs(900));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 4, "too new to delete");
    session::clean(&dir, Duration::ZERO);
    let left: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, ["other.tmp"]);
    assert!(target.join("keep").exists());
}

fn log(pc: &Pc) {
    assert!(session::started_after(now() - 400 * DAY), "this PC has started before");
    assert!(!session::started_after(now() + DAY));
    let out = pc.programs.join("PC-01.htklog");
    pc.guard(&["export-log", "--out", out.to_str().unwrap()]);
    let text = fs::read_to_string(out).unwrap();
    let entries: Vec<_> = text.lines().map(|l| eventlog::Entry::from_line(l).unwrap()).collect();
    assert!(entries.windows(2).all(|w| w[1].follows(&w[0])));
    let seen = |event: &str| entries.iter().any(|e| e.event == event);
    for event in ["guard_started", "licence_imported", "code_renewed", "code_usb", "pin_set"] {
        assert!(seen(event), "{event}");
    }
    for event in ["log_damaged", "permissions_failed", "usb_failed", "records_lost"] {
        assert!(!seen(event), "{event}");
    }
}
