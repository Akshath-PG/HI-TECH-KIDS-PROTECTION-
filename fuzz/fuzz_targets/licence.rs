#![no_main]
//! Licences and requests. Payloads are parsed directly, because a fuzzer can
//! never get past the signature check.
use htk::crypto::from_cbor;
use htk::fingerprint::{smbios_board_serial, Fingerprint};
use htk::licence::{verify, Licence, PcEntry, Request};
use htk::Key;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let pk = ed25519_dalek::SigningKey::from_bytes(&[2; 32]).verifying_key();
    let _ = verify::<Licence>(data, &pk);
    let _ = from_cbor::<Licence>(data);
    let _ = Request::from_bytes(data);
    let _ = smbios_board_serial(data);
    let fp = Fingerprint::new("a", "b", "c", "d");
    let e = PcEntry { pc_id: "x".into(), fp: fp.clone(), keys: data.to_vec() };
    let _ = e.open(&Key::from_bytes([3; 32]), &fp, "l");
});
