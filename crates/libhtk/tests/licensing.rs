//! Threat-model scenarios, run against simulated PCs.

use ed25519_dalek::SigningKey;
use htk::date::{self, DAY};
use htk::fingerprint::Fingerprint;
use htk::format::{self, pack_key_id, school_key_id, Header, Kind, Meta};
use htk::licence::*;
use htk::manifest::{hash_reader, Manifest};
use htk::shortcode::{Code, CodeKind};
use htk::vault::Redeemed;
use htk::{HtkError, Key, Status, Vault};
use std::collections::BTreeMap;

const T0: i64 = 1_781_481_600; // 2026-06-15
const SCHOOL: &str = "TN-CBE-0042";

struct Pc {
    secret: Key,
    fp: Fingerprint,
    id: String,
}

impl Pc {
    fn new(n: u32) -> Self {
        let fp =
            Fingerprint::new(&format!("MB{n}"), &format!("VOL{n}"), &format!("GUID{n}"), "CPU");
        Pc { secret: Key::random(), fp, id: format!("PC-{n:02}") }
    }
    fn request(&self) -> Request {
        Request::new(&self.secret, SCHOOL, &self.id, self.fp.clone())
    }
}

struct Office {
    sk: SigningKey,
    pack: Key,
    school: Key,
    code: Key,
}

impl Office {
    fn new() -> Self {
        let sk = SigningKey::from_bytes(Key::random().expose());
        Office { sk, pack: Key::random(), school: Key::random(), code: Key::random() }
    }
    fn bundle(&self) -> KeyBundle {
        let w = school_key_id(SCHOOL, "2026-27");
        let keys =
            BTreeMap::from([(pack_key_id("C6"), self.pack.clone()), (w, self.school.clone())]);
        KeyBundle { keys, write_key: w, code_key: self.code.clone() }
    }
    fn licence(&self, pcs: &[&Pc]) -> Licence {
        let seal = |p: &&Pc| PcEntry::seal(&p.request(), "lic-1", &self.bundle()).unwrap();
        Licence {
            v: 1,
            licence_id: "lic-1".into(),
            school_id: SCHOOL.into(),
            school_name: "Sri Example School".into(),
            academic_year: "2026-27".into(),
            issued_at: T0,
            valid_from: T0,
            valid_until: date::add_months(T0, DEFAULT_MONTHS),
            grace_days: DEFAULT_GRACE_DAYS,
            packs: vec!["C6".into()],
            allowed_programs: vec!["wordcraft".into()],
            print_policy: PrintPolicy::Watermark,
            usb_policy: UsbPolicy::BlockStorage,
            pcs: pcs.iter().map(seal).collect(),
            max_pcs: 40,
        }
    }
    fn vault(&self, pc: &Pc) -> Vault {
        Vault::new(self.sk.verifying_key(), pc.secret.clone(), pc.fp.clone(), &pc.id, T0)
    }
    fn template(&self) -> Vec<u8> {
        let h = Header::new(Kind::Template, pack_key_id("C6"), 0, Meta::default());
        format::encrypt(h, &self.pack, b"template").unwrap()
    }
    fn code(&self, kind: CodeKind, day: i64, nonce: u16) -> String {
        Code { kind, day, nonce }.encode("lic-1", "PC-01", &self.code).unwrap()
    }
}

fn activated() -> (Office, Pc, Vault) {
    let (o, pc) = (Office::new(), Pc::new(1));
    let mut v = o.vault(&pc);
    v.import_licence(&sign(&o.licence(&[&pc]), &o.sk), T0).unwrap();
    (o, pc, v)
}

fn open_code(v: &mut Vault, file: &[u8], now: i64) -> &'static str {
    v.decrypt("wordcraft", file, now).unwrap_err().code()
}

#[test]
fn normal_lesson() {
    let (o, _, mut v) = activated();
    let (h, p) = v.decrypt("wordcraft", &o.template(), T0).unwrap();
    assert_eq!((h.kind, &p[..]), (Kind::Template, &b"template"[..]));
    let work = v.encrypt("wordcraft", "essay.docx", "", b"my work", T0).unwrap();
    let (h, p) = v.decrypt("wordcraft", &work, T0).unwrap();
    assert_eq!((h.kind, &p[..]), (Kind::Student, &b"my work"[..]));
    assert_eq!((h.meta.school_id.as_str(), h.meta.pc_id.as_str()), (SCHOOL, "PC-01"));
    assert_eq!(h.meta.watermark_text, "HiTech Kids \u{2022} Sri Example School");
    assert_eq!(v.decrypt("excel", &work, T0).unwrap_err(), HtkError::ProgramNotAllowed);
}

#[test]
fn unlicensed_pc_opens_nothing_but_can_fix_its_clock() {
    let (o, pc) = (Office::new(), Pc::new(1));
    let mut v = o.vault(&pc);
    assert_eq!(open_code(&mut v, &o.template(), T0), "HTK_E_LICENCE");
    // A wrong clock before activation is refused at import, not locked.
    let file = sign(&o.licence(&[&pc]), &o.sk);
    v.tick(T0 + 3650 * DAY);
    assert_eq!(v.import_licence(&file, T0 - 3650 * DAY), Err(HtkError::ClockWrong));
    assert!(v.import_licence(&file, T0).unwrap().check().is_ok());
}

#[test]
fn files_from_another_school_do_not_open() {
    let (_, _, mut a) = activated();
    let (o2, _, _) = activated();
    let h = Header::new(Kind::Student, school_key_id("OTHER", "2026-27"), 0, Meta::default());
    let foreign = format::encrypt(h, &o2.school, b"x").unwrap();
    assert_eq!(open_code(&mut a, &foreign, T0), "HTK_E_KEY");
}

#[test]
fn work_opens_on_another_pc_of_the_same_school() {
    let (o, a, b) = (Office::new(), Pc::new(1), Pc::new(2));
    let file = sign(&o.licence(&[&a, &b]), &o.sk);
    let (mut va, mut vb) = (o.vault(&a), o.vault(&b));
    va.import_licence(&file, T0).unwrap();
    vb.import_licence(&file, T0).unwrap();
    let work = va.encrypt("wordcraft", "a", "", b"w", T0).unwrap();
    assert_eq!(&vb.decrypt("wordcraft", &work, T0).unwrap().1[..], b"w");
}

#[test]
fn copied_or_edited_licence_fails() {
    let (o, a, b) = (Office::new(), Pc::new(1), Pc::new(2));
    let file = sign(&o.licence(&[&a]), &o.sk);
    let e = o.vault(&b).import_licence(&file, T0).unwrap_err();
    assert_eq!(e.code(), "HTK_E_PC");
    // Pretending to be PC-01 does not help, even with its fingerprint faked.
    let fake = Pc { secret: b.secret.clone(), fp: a.fp.clone(), id: a.id.clone() };
    assert_eq!(o.vault(&fake).import_licence(&file, T0), Err(HtkError::WrongPc));
    for i in 0..file.len() {
        let mut bad = file.clone();
        bad[i] ^= 1;
        assert_eq!(o.vault(&a).import_licence(&bad, T0), Err(HtkError::Signature), "byte {i}");
    }
    let forged = sign(&o.licence(&[&a]), &Office::new().sk);
    assert_eq!(o.vault(&a).import_licence(&forged, T0), Err(HtkError::Signature));
    assert!(verify::<Renewal>(&file, &o.sk.verifying_key()).is_err(), "type confusion");
}

#[test]
fn motherboard_and_two_other_values_must_match() {
    let (o, pc) = (Office::new(), Pc::new(1));
    let file = sign(&o.licence(&[&pc]), &o.sk);
    for (hw, ok) in [
        (["NEW", "VOL1", "GUID1", "CPU"], false),
        (["MB1", "NEW", "GUID1", "CPU"], true),
        (["MB1", "VOL1", "NEW", "CPU"], true),
        (["MB1", "VOL1", "GUID1", "NEW"], true),
        (["MB1", "NEW", "NEW", "CPU"], false),
    ] {
        let fp = Fingerprint::new(hw[0], hw[1], hw[2], hw[3]);
        let mut v = o.vault(&Pc { secret: pc.secret.clone(), fp, id: pc.id.clone() });
        assert_eq!(v.import_licence(&file, T0).is_ok(), ok, "{hw:?}");
        assert_eq!(v.hardware_changed(), ok);
    }
    // The same rule applies to a vault that is already activated.
    let mut v = o.vault(&pc);
    v.import_licence(&file, T0).unwrap();
    assert!(!v.hardware_changed());
    let fp = Fingerprint::new("X", "Y", "GUID1", "CPU");
    let mut v = Vault::load(o.sk.verifying_key(), pc.secret.clone(), fp, &v.to_bytes()).unwrap();
    assert_eq!(v.tick(T0), Status::WrongPc);
}

#[test]
fn expiry_grace_and_boundaries() {
    let (o, _, mut v) = activated();
    let end = v.valid_until();
    assert_eq!(date::format(end), "2027-05-15");
    assert_eq!(v.tick(end - 31 * DAY), Status::Active { days_left: 31 });
    assert_eq!(v.tick(end - 30 * DAY), Status::RenewalDue { days_left: 30 });
    assert_eq!(v.tick(end - 1), Status::RenewalDue { days_left: 1 });
    assert_eq!(v.tick(end), Status::Grace { days_left: 14 });
    assert!(v.decrypt("wordcraft", &o.template(), end + 14 * DAY - 1).is_ok());
    assert_eq!(open_code(&mut v, &o.template(), end + 14 * DAY), "HTK_E_EXPIRED");
    assert!(v.encrypt("wordcraft", "a", "", b"", end + 14 * DAY).is_err());
}

#[test]
fn renewal_code_restores_old_work_and_is_single_use() {
    let (o, pc, mut v) = activated();
    let work = v.encrypt("wordcraft", "a", "", b"old", T0).unwrap();
    let late = v.valid_until() + 60 * DAY;
    assert_eq!(open_code(&mut v, &work, late), "HTK_E_EXPIRED");
    // A code whose date has already passed is rejected.
    let stale = o.code(CodeKind::Renew, late / DAY - 2, 6);
    assert_eq!(v.redeem_code(&stale, late), Err(HtkError::CodeInvalid));
    let code = o.code(CodeKind::Renew, late / DAY + 300, 7);
    let until = (late / DAY + 301) * DAY;
    assert_eq!(v.redeem_code(&code, late), Ok(Redeemed::Renewed { valid_until: until }));
    assert_eq!(&v.decrypt("wordcraft", &work, late).unwrap().1[..], b"old");
    // Used codes are remembered across a restart.
    let mut v =
        Vault::load(o.sk.verifying_key(), pc.secret.clone(), pc.fp.clone(), &v.to_bytes()).unwrap();
    assert_eq!(v.redeem_code(&code, late), Err(HtkError::CodeUsed));
}

#[test]
fn renewal_file_adds_new_year_key_and_keeps_old_one() {
    let (o, pc, mut v) = activated();
    let old = v.encrypt("wordcraft", "a", "", b"old", T0).unwrap();
    let new_id = school_key_id(SCHOOL, "2027-28");
    let mut b = o.bundle();
    b.keys = BTreeMap::from([(new_id, Key::random())]);
    b.write_key = new_id;
    let now = v.valid_until() + 90 * DAY;
    let r = Renewal {
        v: 1,
        licence_id: "lic-1".into(),
        issued_at: now,
        valid_until: date::add_months(now, 11),
        pcs: vec![PcEntry::seal(&pc.request(), "lic-1", &b).unwrap()],
    };
    assert!(v.import_renewal(&sign(&r, &o.sk), now).unwrap().check().is_ok());
    let new = v.encrypt("wordcraft", "b", "", b"new", now).unwrap();
    assert_eq!(new[28..44], new_id);
    assert_eq!(&v.decrypt("wordcraft", &old, now).unwrap().1[..], b"old");
    assert_eq!(&v.decrypt("wordcraft", &new, now).unwrap().1[..], b"new");
    // The original licence file is still accepted but does not cut the renewal short.
    v.import_licence(&sign(&o.licence(&[&pc]), &o.sk), now).unwrap();
    assert_eq!(v.valid_until(), r.valid_until);
}

#[test]
fn turning_the_clock_back_locks_until_the_date_is_right() {
    let (o, pc, mut v) = activated();
    let now = T0 + 100 * DAY;
    v.tick(now);
    assert!(v.tick(now - 3600).check().is_ok(), "one hour is accepted");
    assert_eq!(v.tick(now - 3 * 3600), Status::ClockLocked);
    // The lock survives a restart and ends when the date is right.
    let mut v =
        Vault::load(o.sk.verifying_key(), pc.secret.clone(), pc.fp.clone(), &v.to_bytes()).unwrap();
    assert_eq!(open_code(&mut v, &o.template(), now - DAY), "HTK_E_CLOCK");
    assert!(v.decrypt("wordcraft", &o.template(), now).is_ok());
    // After a clock was set years ahead, the right date needs an unlock code. It is
    // refused while the date is still wrong, and is not used up.
    v.tick(now + 3000 * DAY);
    assert_eq!(v.tick(now), Status::ClockLocked);
    let code = o.code(CodeKind::Unlock, now / DAY, 3);
    assert_eq!(v.redeem_code(&code, now - 50 * DAY), Err(HtkError::ClockWrong));
    assert_eq!(v.redeem_code(&code, now), Ok(Redeemed::ClockUnlocked));
    assert!(v.tick(now).check().is_ok());
    assert_eq!(v.redeem_code(&code, now), Err(HtkError::CodeUsed));
}

#[test]
fn small_clock_steps_never_extend_the_licence() {
    let (_, _, mut v) = activated();
    let end = v.valid_until() + 14 * DAY;
    assert_eq!(v.tick(end), Status::Expired);
    assert_eq!(v.tick(end - 3600), Status::Expired);
}

#[test]
fn state_cannot_be_edited_or_moved() {
    let (o, pc, v) = activated();
    let s = v.to_bytes();
    let load =
        |k: &Key, b: &[u8]| Vault::load(o.sk.verifying_key(), k.clone(), pc.fp.clone(), b).err();
    assert_eq!(load(&pc.secret, &s), None);
    assert_eq!(load(&Key::random(), &s), Some(HtkError::Damaged));
    let mut bad = s.clone();
    bad[40] ^= 1;
    assert_eq!(load(&pc.secret, &bad), Some(HtkError::Damaged));
}

#[test]
fn typed_codes() {
    let k = Key::random();
    let first = date::parse("2026-01-01").unwrap() / DAY;
    for (kind, day) in [
        (CodeKind::Renew, first),
        (CodeKind::Unlock, first + 65_535),
        (CodeKind::PinReset, first),
        (CodeKind::Usb, first),
    ] {
        let c = Code { kind, day, nonce: u16::MAX };
        let s = c.encode("L", "PC", &k).unwrap();
        assert_eq!((s.len(), &s[..4]), (33, "HTK-"));
        assert_eq!(Code::decode(&s, "L", "PC", &k), Ok(c));
        let messy = s.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert_eq!(Code::decode(&messy, "L", "PC", &k), Ok(c));
        assert_eq!(Code::decode(&s[4..], "L", "PC", &k), Ok(c), "prefix is optional");
        assert_eq!(Code::decode(&s, "other", "PC", &k), Err(HtkError::CodeInvalid));
        assert_eq!(Code::decode(&s, "L", "PC", &Key::random()), Err(HtkError::CodeInvalid));
        // Only renewal codes work on every PC.
        assert_eq!(Code::decode(&s, "L", "PC2", &k).is_ok(), kind == CodeKind::Renew);
        for i in 4..s.len() {
            let mut b = s.clone().into_bytes();
            if b[i] != b'-' {
                b[i] = if b[i] == b'7' { b'8' } else { b'7' };
                let changed = String::from_utf8(b).unwrap();
                assert!(Code::decode(&changed, "L", "PC", &k).is_err(), "character {i}");
            }
        }
    }
    assert_eq!(Code::decode("", "L", "PC", &k), Err(HtkError::CodeTypo));
    let too_old = Code { kind: CodeKind::Renew, day: 0, nonce: 0 };
    assert!(too_old.encode("L", "PC", &k).is_err());
}

#[test]
fn usb_code() {
    let (o, _, mut v) = activated();
    for m in [5, 30, 160] {
        assert_eq!(Code::usb(1, m, u16::MAX).unwrap().usb_minutes(), m);
    }
    for m in [0, 7, 165] {
        assert!(Code::usb(1, m, 0).is_err());
    }
    let c = Code::usb(T0 / DAY, 30, 9).unwrap().encode("lic-1", "PC-01", &o.code).unwrap();
    assert_eq!(v.redeem_code(&c, T0 + 30 * DAY), Err(HtkError::ClockWrong), "code is too old");
    let (o, _, mut v) = activated();
    let c = Code::usb(T0 / DAY, 30, 9).unwrap().encode("lic-1", "PC-01", &o.code).unwrap();
    assert_eq!(v.redeem_code(&c, T0), Ok(Redeemed::UsbUnlocked { minutes: 30 }));
    assert_eq!(v.redeem_code(&c, T0), Err(HtkError::CodeUsed));
}

#[test]
fn replaced_program_is_refused() {
    let hash = hash_reader(&mut &b"exe"[..]).unwrap();
    let m =
        Manifest { v: 1, issued_at: T0, programs: BTreeMap::from([("wordcraft".into(), hash)]) };
    let o = Office::new();
    let m: Manifest = verify(&sign(&m, &o.sk), &o.sk.verifying_key()).unwrap();
    assert_eq!(m.check("wordcraft", &mut &b"exe"[..]), Ok(()));
    assert_eq!(m.check("wordcraft", &mut &b"patched"[..]), Err(HtkError::ProgramChanged));
    assert_eq!(m.check("other", &mut &b"exe"[..]), Err(HtkError::ProgramChanged));
}
