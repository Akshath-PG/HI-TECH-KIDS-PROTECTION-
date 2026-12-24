#![no_main]
use htk::format::{decrypt, Header};
use htk::Key;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok((h, _)) = Header::read(&mut &data[..]) {
        h.to_json();
    }
    let _ = decrypt(data, |_| Ok(Key::from_bytes([1; 32])));
});
