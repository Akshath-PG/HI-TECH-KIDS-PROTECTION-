use htk::format::*;
use htk::{HtkError, Key};
use std::io::{Read, Write};

fn header(kind: Kind) -> Header {
    let meta = Meta {
        orig_name: "Save Water.pptx".into(),
        school_id: "TN-1".into(),
        ..Default::default()
    };
    Header::new(kind, pack_key_id("P"), 1_767_225_600, meta)
}

fn enc(k: &Key, p: &[u8]) -> Vec<u8> {
    encrypt(header(Kind::Template), k, p).unwrap()
}

fn dec(k: &Key, d: &[u8]) -> Result<Vec<u8>, HtkError> {
    decrypt(d, |_| Ok(k.clone())).map(|(_, p)| p.to_vec())
}

#[test]
fn round_trip_around_chunk_boundaries() {
    let k = Key::random();
    for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 5] {
        let plain: Vec<u8> = (0..len).map(|i| (i / 251) as u8).collect();
        assert!(dec(&k, &enc(&k, &plain)).unwrap() == plain, "single {len}");
        let mut out = Vec::new();
        encrypt_stream(header(Kind::Student), &k, &mut &plain[..], &mut out).unwrap();
        assert!(dec(&k, &out).unwrap() == plain, "stream {len}");
    }
    let big = vec![7u8; CHUNK_THRESHOLD + 1];
    let e = enc(&k, &big);
    assert_eq!(e[10] & 4, 4, "large content is chunked");
    assert!(dec(&k, &e).unwrap() == big);
}

#[test]
fn layout_matches_the_specification() {
    let e = enc(&Key::random(), b"hello");
    assert_eq!(&e[..12], b"HTKVAULT\x01\x00\x01\x00");
    assert_eq!(e[28..44], pack_key_id("P"));
    assert_eq!(u64::from_le_bytes(e[44..52].try_into().unwrap()), 1_767_225_600);
    let n = u16::from_le_bytes([e[52], e[53]]) as usize;
    assert_eq!(e.len(), 54 + n + 72 + 24 + 5 + 16);
}

#[test]
fn every_changed_or_missing_byte_is_detected() {
    let k = Key::random();
    let e = enc(&k, b"some template content");
    for i in 0..e.len() {
        let mut bad = e.clone();
        bad[i] ^= 1;
        assert_eq!(dec(&k, &bad).unwrap_err().code(), "HTK_E_INTEGRITY", "byte {i}");
    }
    for n in 0..e.len() {
        assert_eq!(dec(&k, &e[..n]).unwrap_err().code(), "HTK_E_INTEGRITY", "cut to {n}");
    }
    assert!(dec(&Key::random(), &e).is_err());
    assert_eq!(dec(&k, &[b'P'; 99]).unwrap_err(), HtkError::Format);
}

#[test]
fn chunks_cannot_be_cut_or_swapped() {
    let k = Key::random();
    let mut plain = vec![1u8; 3 * CHUNK];
    plain[CHUNK..].fill(2);
    let mut e = Vec::new();
    encrypt_stream(header(Kind::Student), &k, &mut &plain[..], &mut e).unwrap();
    let c = CHUNK + 16;
    let start = e.len() - 3 * c;
    assert!(dec(&k, &e[..e.len() - c]).is_err(), "last chunk removed");
    let mut swapped = e.clone();
    swapped[start..start + 2 * c].rotate_left(c);
    assert!(dec(&k, &swapped).is_err(), "chunks swapped");
    e.extend([0; 40]);
    assert!(dec(&k, &e).is_err(), "data appended");
}

#[test]
fn plaintext_and_repeated_content_do_not_show() {
    let k = Key::random();
    let secret = b"UNIQUE-TEMPLATE-TEXT";
    let (a, b) = (enc(&k, secret), enc(&k, secret));
    assert!(!a.windows(secret.len()).any(|w| w == secret));
    assert_ne!(a[a.len() - 36..], b[b.len() - 36..]);
}

/// Position-dependent bytes, generated on the fly.
struct Pattern(u64);
fn pattern(pos: u64) -> u8 {
    (pos ^ (pos >> 20)) as u8
}
struct Source {
    pos: u64,
    len: u64,
}
impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (self.len - self.pos).min(buf.len() as u64) as usize;
        for b in &mut buf[..n] {
            *b = pattern(self.pos);
            self.pos += 1;
        }
        Ok(n)
    }
}
impl Write for Pattern {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for b in buf {
            assert_eq!(*b, pattern(self.0));
            self.0 += 1;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run with `cargo test --release -- --ignored`. Uses a few MiB of memory and no disk.
#[test]
#[ignore = "2 GiB; run in release mode"]
fn two_gib_file_streams() {
    let len = 2u64 << 30;
    let k = Key::random();
    let (mut r, mut w) = std::io::pipe().unwrap();
    let k2 = k.clone();
    let t = std::thread::spawn(move || {
        encrypt_stream(header(Kind::Template), &k2, &mut Source { pos: 0, len }, &mut w).unwrap();
    });
    let mut sink = Pattern(0);
    decrypt_stream(&mut r, &mut sink, |_| Ok(k)).unwrap();
    t.join().unwrap();
    assert_eq!(sink.0, len);
}
