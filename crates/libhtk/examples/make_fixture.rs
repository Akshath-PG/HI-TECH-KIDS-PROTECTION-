//! Writes throwaway test data for the binding tests: `make_fixture <folder>`.
//! Every key is random and used only here.

use ed25519_dalek::SigningKey;
use htk::date::{add_months, DAY};
use htk::fingerprint::Fingerprint;
use htk::format::{encrypt, pack_key_id, school_key_id, Header, Kind, Meta};
use htk::licence::*;
use htk::shortcode::{Code, CodeKind};
use htk::Key;
use std::collections::BTreeMap;

const NOW: i64 = 1_781_481_600;

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("folder"));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, data: &[u8]| std::fs::write(dir.join(name), data).unwrap();

    let sk = SigningKey::from_bytes(Key::random().expose());
    let (secret, pack, code_key) = (Key::random(), Key::random(), Key::random());
    let fp = Fingerprint::new("board", "volume", "guid", "cpu");
    let req = Request::new(&secret, "TEST", "PC-01", fp);
    let write_key = school_key_id("TEST", "2026-27");
    let keys = BTreeMap::from([(pack_key_id("P"), pack.clone()), (write_key, Key::random())]);
    let bundle = KeyBundle { keys, write_key, code_key: code_key.clone() };
    let licence = Licence {
        v: 1,
        licence_id: "test".into(),
        school_id: "TEST".into(),
        school_name: "Test School".into(),
        academic_year: "2026-27".into(),
        issued_at: NOW,
        valid_from: NOW,
        valid_until: add_months(NOW, DEFAULT_MONTHS),
        grace_days: DEFAULT_GRACE_DAYS,
        packs: vec!["P".into()],
        allowed_programs: vec!["thonny".into(), "blocks".into()],
        print_policy: PrintPolicy::Watermark,
        usb_policy: UsbPolicy::BlockStorage,
        pcs: vec![PcEntry::seal(&req, "test", &bundle).unwrap()],
        max_pcs: 1,
    };
    let meta = Meta { orig_name: "pumpkin.py".into(), ..Default::default() };
    let header = Header::new(Kind::Template, pack_key_id("P"), NOW as u64, meta);
    let code = Code { kind: CodeKind::Renew, day: NOW / DAY + 700, nonce: 1 };

    write("master.pub", sk.verifying_key().as_bytes());
    write("secret.bin", secret.expose());
    write("licence.htkl", &sign(&licence, &sk));
    write("pumpkin.py.htk", &encrypt(header, &pack, b"print('pumpkin')\n").unwrap());
    write("renew.txt", code.encode("test", "PC-01", &code_key).unwrap().as_bytes());
}
