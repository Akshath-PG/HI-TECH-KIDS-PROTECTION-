//! Runs the real program against simulated lab PCs (specification 12.2).

use htk::eventlog::{log_key, Entry};
use htk::fingerprint::Fingerprint;
use htk::licence::{parse_public_key, verify, Request};
use htk::manifest::{hash_reader, Manifest, PackManifest};
use htk::vault::Redeemed;
use htk::{HtkError, Key, Status, Vault};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const PASS: &str = "correct horse battery";
const SCHOOL: &str = "TN-CBE-0042";

struct Office {
    dir: TempDir,
    master: ed25519_dalek::VerifyingKey,
}

struct Pc {
    id: String,
    secret: Key,
    fp: Fingerprint,
}

fn now() -> i64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64
}

fn pc(n: usize) -> Pc {
    let v = |s: &str| format!("{s}{n}");
    let fp = Fingerprint::new(&v("MB"), &v("VOL"), &v("GUID"), "same cpu");
    Pc { id: format!("PC-{n:02}"), secret: Key::random(), fp }
}

fn command(home: &Path, pass: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_htk-office"))
        .args(args)
        .env("HTK_OFFICE_HOME", home)
        .env("HTK_OFFICE_PASSPHRASE", pass)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

/// The typed code in a command's output.
fn code(out: &str) -> String {
    let at = out.find("HTK-").expect("a code");
    out[at..at + 33].into()
}

impl Office {
    /// Master key, one school, one small pack.
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let out = command(&dir.path().join("home"), PASS, &["init-master"]);
        assert!(out.status.success(), "{}", text(&out));
        let s = text(&out);
        let at = s.find("HTK_MASTER_PUBKEY=").unwrap() + 18;
        let o = Office { master: parse_public_key(&s[at..at + 64]).unwrap(), dir };
        let src = o.path("templates");
        fs::create_dir_all(src.join("WordCraft")).unwrap();
        fs::create_dir_all(src.join("Python/Lesson 1")).unwrap();
        fs::write(src.join("WordCraft/Anniversary Offer.docx"), "docx text").unwrap();
        fs::write(src.join("Python/Lesson 1/pumpkin.py"), "print('pumpkin')").unwrap();
        fs::write(src.join("Python/empty.py"), "").unwrap();
        fs::write(src.join("Python/Thumbs.db"), "junk").unwrap();
        fs::write(src.join("video.mp4"), vec![7; 9 << 20]).unwrap();
        o.ok(&["pack", "create", "--name", "C6", "--src", src.to_str().unwrap()]);
        o.ok(&["school", "add", "--id", SCHOOL, "--name", "Sri Example School"]);
        o
    }
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = command(&self.path("home"), PASS, args);
        assert!(o.status.success(), "{args:?}: {}", text(&o));
        text(&o)
    }
    fn fails(&self, args: &[&str], expect: &str) {
        let o = command(&self.path("home"), PASS, args);
        let s = text(&o);
        assert!(!o.status.success() && s.contains(expect), "{args:?}: {s}");
    }
    /// Writes request files the way a technician's pen drive holds them.
    fn requests(&self, folder: &str, school: &str, pcs: &[&Pc]) -> String {
        for p in pcs {
            let d = self.path(folder).join(&p.id);
            fs::create_dir_all(&d).unwrap();
            let r = Request::new(&p.secret, school, &p.id, p.fp.clone());
            fs::write(d.join("request.htkr"), r.to_bytes()).unwrap();
        }
        self.path(folder).to_str().unwrap().into()
    }
    fn issue(&self, folder: &str, pcs: &[&Pc]) -> Vec<u8> {
        let (dir, out) = (self.requests(folder, SCHOOL, pcs), self.path(&format!("{folder}.htkl")));
        let args = ["licence", "issue", "--school", SCHOOL, "--packs", "C6", "--requests", &dir];
        self.ok(&[&args[..], &["--out", out.to_str().unwrap()]].concat());
        fs::read(out).unwrap()
    }
    fn vault(&self, p: &Pc) -> Vault {
        Vault::new(self.master, p.secret.clone(), p.fp.clone(), &p.id, now())
    }
    fn activated(&self, p: &Pc, licence: &[u8]) -> Vault {
        let mut v = self.vault(p);
        v.import_licence(licence, now()).unwrap();
        v
    }
    fn template(&self) -> Vec<u8> {
        fs::read(self.path("home/packs/C6/Python/Lesson 1/pumpkin.py.htk")).unwrap()
    }
}

#[test]
fn pack_has_one_encrypted_file_per_template() {
    let o = Office::new();
    let pack = o.path("home/packs/C6");
    let m: PackManifest = verify(&fs::read(pack.join("pack.htkm")).unwrap(), &o.master).unwrap();
    let names: Vec<&str> = m.files.keys().map(|s| s.as_str()).collect();
    assert_eq!(
        names,
        [
            "Python/Lesson 1/pumpkin.py.htk",
            "Python/empty.py.htk",
            "WordCraft/Anniversary Offer.docx.htk",
            "video.mp4.htk"
        ]
    );
    for (name, hash) in &m.files {
        let data = fs::read(pack.join(name)).unwrap();
        assert_eq!(hash_reader(&mut &data[..]).unwrap(), *hash);
        assert!(!data.windows(7).any(|w| w == b"print('"));
    }

    let file = pack.join("Python/Lesson 1/pumpkin.py.htk");
    let file = file.to_str().unwrap();
    let s = o.ok(&["inspect", file]);
    assert!(s.contains("template") && s.contains("pumpkin.py") && s.contains("Not checked"), "{s}");
    assert!(!s.contains("print("));
    assert!(o.ok(&["inspect", file, "--verify"]).contains("Genuine: pack C6"));
    let mut bad = fs::read(file).unwrap();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let bad_path = o.path("bad.htk");
    fs::write(&bad_path, bad).unwrap();
    o.fails(&["inspect", bad_path.to_str().unwrap(), "--verify"], "NOT GENUINE");
}

#[test]
fn pack_mistakes_are_refused() {
    let o = Office::new();
    let src = o.path("templates");
    let src = src.to_str().unwrap();
    let create = ["pack", "create", "--src", src, "--name"];
    let with = |extra: &[&'static str]| [&create[..], extra].concat();
    o.fails(&with(&["C6"]), "already exists");
    o.fails(&with(&["../x"]), "only letters");
    o.fails(&with(&["C7", "--update"]), "does not exist");
    let inside = o.path("templates/out");
    o.fails(&[&create[..], &["C7", "--out", inside.to_str().unwrap()]].concat(), "inside");
    let pack = o.path("home/packs/C6");
    let again = ["pack", "create", "--name", "C7", "--src", pack.to_str().unwrap()];
    o.fails(&again, "already protected");

    // An updated pack keeps its key, so existing licences open it.
    let p = pc(1);
    let mut v = o.activated(&p, &o.issue("r", &[&p]));
    fs::write(o.path("templates/new.py"), "new").unwrap();
    let out = o.path("v2");
    o.ok(&[&create[..], &["C6", "--update", "--out", out.to_str().unwrap()]].concat());
    let file = fs::read(out.join("new.py.htk")).unwrap();
    assert_eq!(&v.decrypt("thonny", &file, now()).unwrap().1[..], b"new");
}

#[test]
fn licence_works_on_30_pcs_and_not_on_a_31st() {
    let o = Office::new();
    let pcs: Vec<Pc> = (1..=31).map(pc).collect();
    let licence = o.issue("r", &pcs[..30].iter().collect::<Vec<_>>());
    let template = o.template();
    for p in &pcs[..30] {
        let mut v = o.activated(p, &licence);
        assert!(matches!(v.tick(now()), Status::Active { .. }));
        let (_, plain) = v.decrypt("thonny", &template, now()).unwrap();
        assert_eq!(&plain[..], b"print('pumpkin')");
    }
    let e = o.vault(&pcs[30]).import_licence(&licence, now()).unwrap_err();
    assert_eq!(e, HtkError::WrongPc);
}

#[test]
fn bad_requests_are_refused() {
    let o = Office::new();
    let (a, b) = (pc(1), pc(2));
    let issue = |dir: &str, expect: &str| {
        let args = ["licence", "issue", "--school", SCHOOL, "--packs", "C6", "--requests", dir];
        o.fails(&args, expect);
        args.map(String::from)
    };
    issue(&o.requests("other", "OTHER", &[&a]), "not TN-CBE-0042");
    let clone = Pc { id: "PC-09".into(), secret: a.secret.clone(), fp: a.fp.clone() };
    issue(&o.requests("clone", SCHOOL, &[&a, &clone]), "same secret");
    fs::create_dir(o.path("none")).unwrap();
    issue(o.path("none").to_str().unwrap(), "no .htkr");
    let dir = o.requests("two", SCHOOL, &[&a, &b]);
    let base = ["licence", "issue", "--school", SCHOOL, "--requests", &dir, "--packs"];
    o.fails(&[&base[..], &["C6", "--max-pcs", "1"]].concat(), "allows 1");
    o.fails(&[&base[..], &["C9"]].concat(), "C9 does not exist");
    o.fails(&[&base[..], &["C6", "--until", "2026-01-01"]].concat(), "already have ended");
    // Same disk image but separately installed: issued, with a warning.
    let image = Pc { id: "PC-03".into(), secret: Key::random(), fp: a.fp.clone() };
    let dir = o.requests("image", SCHOOL, &[&a, &image]);
    let args = ["licence", "issue", "--school", SCHOOL, "--packs", "C6", "--requests", &dir];
    assert!(o.ok(&args).contains("copies of one disk"));
}

#[test]
fn renewals_addons_and_codes() {
    let o = Office::new();
    let (a, b) = (pc(1), pc(2));
    let mut va = o.activated(&a, &o.issue("r", &[&a]));
    let first_end = va.valid_until();
    let work = va.encrypt("wordcraft", "essay.docx", "", b"old work", now()).unwrap();

    // Traces a leaked file back to the school and PC.
    let leak = o.path("leak.htk");
    fs::write(&leak, &work).unwrap();
    let s = o.ok(&["inspect", leak.to_str().unwrap(), "--verify"]);
    assert!(s.contains(SCHOOL) && s.contains("PC-01") && s.contains("Genuine: student work"));

    // The code and the file from one renewal give the same date, in either order.
    let out = o.path("renewal.htkn");
    let args = ["renew", "--school", SCHOOL, "--months", "11", "--new-school-key"];
    o.fails(
        &args.iter().copied().chain(["--year", &year()]).collect::<Vec<_>>(),
        "already has a key",
    );
    let more = ["--year", "2099-00", "--out", out.to_str().unwrap()];
    let c = code(&o.ok(&[&args[..], &more].concat()));
    let late = first_end + 60 * 86_400;
    assert_eq!(va.tick(late), Status::Expired);
    let Ok(Redeemed::Renewed { valid_until }) = va.redeem_code(&c, late) else { panic!() };
    assert_eq!(va.redeem_code(&c, late), Err(HtkError::CodeUsed));
    va.import_renewal(&fs::read(&out).unwrap(), late).unwrap();
    assert_eq!(va.valid_until(), valid_until);
    assert_eq!(&va.decrypt("wordcraft", &work, late).unwrap().1[..], b"old work");
    let new = va.encrypt("wordcraft", "b", "", b"new", late).unwrap();
    assert_ne!(new[28..44], work[28..44], "new work uses the new key");

    // A PC added later gets the renewed date, reads old work, and shares renewal codes.
    let dir = o.requests("add", SCHOOL, &[&b]);
    let out = o.path("addon.htkl");
    let addpc = ["licence", "addpc", "--school", SCHOOL, "--requests", &dir];
    o.ok(&[&addpc[..], &["--out", out.to_str().unwrap()]].concat());
    o.fails(&addpc, "already registered");
    o.ok(&[&addpc[..], &["--replace"]].concat());
    let mut vb = o.activated(&b, &fs::read(&out).unwrap());
    assert_eq!(vb.valid_until(), valid_until);
    assert!(vb.decrypt("wordcraft", &work, now()).is_ok());
    assert!(vb.decrypt("wordcraft", &new, now()).is_ok());
    let c = code(&o.ok(&["renew", "--school", SCHOOL]));
    assert!(va.redeem_code(&c, late).is_ok() && vb.redeem_code(&c, now()).is_ok());

    // Unlock and USB codes are for one PC.
    vb.tick(now() + 86_400);
    assert_eq!(vb.tick(now()), Status::ClockLocked);
    let unlock = ["unlock", "--school", SCHOOL, "--reason", "clock", "--pc"];
    let other = code(&o.ok(&[&unlock[..], &["PC-01"]].concat()));
    assert_eq!(vb.redeem_code(&other, now()), Err(HtkError::CodeInvalid));
    let c = code(&o.ok(&[&unlock[..], &["PC-02"]].concat()));
    assert_eq!(vb.redeem_code(&c, now()), Ok(Redeemed::ClockUnlocked));
    let usb = ["usb-unlock", "--school", SCHOOL, "--pc", "PC-02", "--minutes"];
    let c = code(&o.ok(&[&usb[..], &["30"]].concat()));
    assert_eq!(vb.redeem_code(&c, now()), Ok(Redeemed::UsbUnlocked { minutes: 30 }));
    let c = code(&o.ok(&["pin-reset", "--school", SCHOOL, "--pc", "PC-02"]));
    assert_eq!(vb.redeem_code(&c, now()), Ok(Redeemed::PinReset));
    o.fails(&[&usb[..], &["31"]].concat(), "multiple of 5");
    o.fails(&[&unlock[..], &["PC-77"]].concat(), "not registered");
}

fn year() -> String {
    let (y, m, _) = htk::date::civil_from_days(now() / 86_400);
    let y = if m >= 4 { y } else { y - 1 };
    format!("{y}-{:02}", (y + 1) % 100)
}

#[test]
fn keys_are_useless_without_the_passphrase() {
    let o = Office::new();
    let home = o.path("home");
    let s =
        text(&command(&home, "wrong passphrase", &["school", "add", "--id", "X", "--name", "x"]));
    assert!(s.contains("wrong passphrase"), "{s}");
    o.fails(&["init-master"], "already exists");
    let raw = fs::read(home.join("register.htkdb")).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"SQLite"));
    assert!(!raw.windows(SCHOOL.len()).any(|w| w == SCHOOL.as_bytes()));
    let short = o.path("short");
    let s = text(&command(&short, "short", &["init-master"]));
    assert!(s.contains("at least 12") && !short.join("master.key").exists());
    // A register from another office does not open.
    let other = Office::new();
    fs::copy(other.path("home/register.htkdb"), home.join("register.htkdb")).unwrap();
    o.fails(&["school", "add", "--id", "X", "--name", "x"], "belongs to another key");
}

#[test]
fn audit_finds_edited_and_missing_entries() {
    let o = Office::new();
    let p = pc(1);
    o.issue("r", &[&p]);
    let k = log_key(&p.secret);
    let mut log: Vec<Entry> = vec![];
    for (i, e) in ["start", "clock_lock", "code_used", "exported"].iter().enumerate() {
        log.push(Entry::next(log.last(), &k, (SCHOOL, &p.id), now() + i as i64, e, "\x1b[2J"));
    }
    let dir = o.path("logs");
    fs::create_dir(&dir).unwrap();
    let write = |name: &str, es: &[Entry]| {
        fs::write(dir.join(name), es.iter().map(Entry::to_line).collect::<String>()).unwrap()
    };
    let audit = ["audit", dir.to_str().unwrap()];
    write("b.htklog", &log[..2]);
    write("a.htklog", &log[2..]);
    let s = o.ok(&audit);
    assert!(s.contains("clock_lock") && s.contains("All entries are genuine"), "{s}");
    assert!(!s.contains('\x1b'));

    write("a.htklog", &log[2..3]);
    o.fails(&audit, "the end is missing");
    write("a.htklog", &log[2..]);
    write("b.htklog", &log[..1]);
    o.fails(&audit, "missing between 1 and 3");
    write("b.htklog", &log[1..2]);
    o.fails(&audit, "starts at entry 2");
    let mut edited = log[..2].to_vec();
    edited[1].event = "nothing".into();
    write("b.htklog", &edited);
    o.fails(&audit, "entry 2 was changed");
    fs::write(dir.join("b.htklog"), "rubbish\n").unwrap();
    o.fails(&audit, "unreadable");
}

#[test]
fn only_one_command_runs_at_a_time() {
    let o = Office::new();
    let add = ["school", "add", "--id", "X", "--name", "x"];
    let lock = fs::OpenOptions::new().write(true).open(o.path("home/office.lock")).unwrap();
    lock.lock().unwrap();
    o.fails(&add, "another htk-office command is running");
    drop(lock);
    o.ok(&add);
}

#[test]
fn program_list_is_signed() {
    let o = Office::new();
    let (exe, out) = (o.path("w.exe"), o.path("programs.htkm"));
    fs::write(&exe, "program").unwrap();
    let arg = format!("wordcraft={}", exe.display());
    o.ok(&["programs", "--program", &arg, "--out", out.to_str().unwrap()]);
    let m: Manifest = verify(&fs::read(&out).unwrap(), &o.master).unwrap();
    assert!(m.check("wordcraft", &mut &b"program"[..]).is_ok());
    let arg = arg.replacen("wordcraft", "excel", 1);
    o.fails(&["programs", "--program", &arg, "--out", "x"], "unknown program");
}
