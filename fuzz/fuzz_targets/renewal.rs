#![no_main]
use htk::crypto::from_cbor;
use htk::licence::Renewal;
use htk::shortcode::Code;
use htk::Key;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = from_cbor::<Renewal>(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Code::decode(s, "l", "p", &Key::from_bytes([4; 32]));
    }
});
