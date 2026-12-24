//! The `.htk` file format, version 1.
//!
//! ```text
//! 0   8   magic "HTKVAULT"
//! 8   2   version (u16 LE) = 1
//! 10  2   flags: bit0 template, bit1 student work, bit2 chunked content
//! 12  16  file id
//! 28  16  key id (which pack key or school key wraps this file)
//! 44  8   created (unix seconds, u64 LE)
//! 52  2   header-extension length N
//! 54  N   header extension (CBOR)
//! ..  72  wrapped content key: nonce(24) || key(32) || tag(16); AAD = bytes above
//! ..  24  content nonce (chunked: 19-byte STREAM prefix, then zeros)
//! ..  L   ciphertext; AAD = all bytes above
//! ```
//!
//! Chunked content is STREAM-BE32 over 1 MiB plaintext chunks.

use crate::crypto::{self, open_key, random, Key, NONCE_LEN, TAG_LEN, WRAPPED_LEN};
use crate::error::{HtkError, Result};
use chacha20poly1305::{
    aead::{
        stream::{DecryptorBE32, EncryptorBE32},
        KeyInit, Payload,
    },
    XChaCha20Poly1305,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"HTKVAULT";
pub const VERSION: u16 = 1;
pub const EXTENSION: &str = "htk";
pub const CHUNK: usize = 1024 * 1024;
/// Content larger than this is written in chunks.
pub const CHUNK_THRESHOLD: usize = 8 * CHUNK;

const FLAG_TEMPLATE: u16 = 1;
const FLAG_STUDENT: u16 = 2;
const FLAG_CHUNKED: u16 = 4;
const FIXED: usize = 54;
const STREAM_PREFIX: usize = 19;

pub type KeyId = [u8; 16];

pub fn pack_key_id(pack: &str) -> KeyId {
    short(crypto::hash_parts("htk-pack-id-v1", &[pack.as_bytes()]))
}

pub fn school_key_id(school_id: &str, year: &str) -> KeyId {
    short(crypto::hash_parts("htk-school-id-v1", &[school_id.as_bytes(), year.as_bytes()]))
}

fn short(h: [u8; 32]) -> KeyId {
    h[..16].try_into().unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Read-only sample file, wrapped with a pack key.
    Template,
    /// Student work, wrapped with the school key.
    Student,
}

/// Readable without a key, but authenticated: changes are detected on open.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub orig_name: String,
    pub mime: String,
    pub school_id: String,
    pub pc_id: String,
    pub author: String,
    pub watermark_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub file_id: [u8; 16],
    pub key_id: KeyId,
    pub created: u64,
    pub meta: Meta,
    chunked: bool,
}

impl Header {
    pub fn new(kind: Kind, key_id: KeyId, created: u64, meta: Meta) -> Self {
        Header {
            kind,
            file_id: *uuid::Uuid::new_v4().as_bytes(),
            key_id,
            created,
            meta,
            chunked: false,
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::json!({
            "kind": self.kind,
            "file_id": uuid::Uuid::from_bytes(self.file_id).to_string(),
            "key_id": uuid::Uuid::from_bytes(self.key_id).simple().to_string(),
            "created": self.created,
            "meta": self.meta,
        })
        .to_string()
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let ext = crypto::to_cbor(&self.meta);
        let ext_len = u16::try_from(ext.len())
            .map_err(|_| HtkError::Input("file details are too long".into()))?;
        let kind = match self.kind {
            Kind::Template => FLAG_TEMPLATE,
            Kind::Student => FLAG_STUDENT,
        };
        let flags = kind | if self.chunked { FLAG_CHUNKED } else { 0 };
        let mut b = Vec::with_capacity(FIXED + ext.len() + WRAPPED_LEN + NONCE_LEN);
        b.extend(MAGIC);
        b.extend(VERSION.to_le_bytes());
        b.extend(flags.to_le_bytes());
        b.extend(self.file_id);
        b.extend(self.key_id);
        b.extend(self.created.to_le_bytes());
        b.extend(ext_len.to_le_bytes());
        b.extend(ext.iter());
        Ok(b)
    }

    /// Parse the header, returning it with its raw bytes. The result is
    /// unauthenticated until the content has been opened.
    pub fn read(r: &mut impl Read) -> Result<(Header, Vec<u8>)> {
        let mut raw = vec![0u8; FIXED];
        read_full(r, &mut raw)?;
        let u16_at = |i: usize| u16::from_le_bytes([raw[i], raw[i + 1]]);
        if &raw[..8] != MAGIC || u16_at(8) != VERSION {
            return Err(HtkError::Format);
        }
        let flags = u16_at(10);
        let kind = match flags & !FLAG_CHUNKED {
            FLAG_TEMPLATE => Kind::Template,
            FLAG_STUDENT => Kind::Student,
            _ => return Err(HtkError::Format),
        };
        let mut ext = vec![0u8; u16_at(52) as usize];
        read_full(r, &mut ext)?;
        let header = Header {
            kind,
            chunked: flags & FLAG_CHUNKED != 0,
            file_id: raw[12..28].try_into().unwrap(),
            key_id: raw[28..44].try_into().unwrap(),
            created: u64::from_le_bytes(raw[44..52].try_into().unwrap()),
            meta: crypto::from_cbor(&ext)?,
        };
        raw.extend(ext);
        Ok((header, raw))
    }
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> Result<()> {
    r.read_exact(buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => HtkError::Format,
        _ => e.into(),
    })
}

/// Header, wrapped key and nonce; returns (bytes, content key, nonce).
fn prelude(header: &Header, kek: &Key) -> Result<(Vec<u8>, Key, [u8; NONCE_LEN])> {
    let mut out = header.encode()?;
    let content = Key::random();
    let wrapped = crypto::seal(kek, content.expose(), &out);
    out.extend(wrapped);
    let mut nonce: [u8; NONCE_LEN] = random();
    if header.chunked {
        nonce[STREAM_PREFIX..].fill(0);
    }
    out.extend(nonce);
    Ok((out, content, nonce))
}

pub fn encrypt(mut header: Header, kek: &Key, plain: &[u8]) -> Result<Vec<u8>> {
    if plain.len() > CHUNK_THRESHOLD {
        let mut out = Vec::with_capacity(plain.len() + plain.len() / CHUNK * TAG_LEN + 4096);
        encrypt_stream(header, kek, &mut &plain[..], &mut out)?;
        return Ok(out);
    }
    header.chunked = false;
    let (mut out, content, nonce) = prelude(&header, kek)?;
    let ct = crypto::seal_with_nonce(&content, &nonce, plain, &out);
    out.extend(ct);
    Ok(out)
}

/// Encrypt in 1 MiB chunks without holding the whole file in memory.
pub fn encrypt_stream(
    mut header: Header,
    kek: &Key,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<()> {
    header.chunked = true;
    let (aad, content, nonce) = prelude(&header, kek)?;
    output.write_all(&aad)?;
    let cipher = XChaCha20Poly1305::new(content.expose().into());
    let mut enc = EncryptorBE32::from_aead(cipher, nonce[..STREAM_PREFIX].into());
    let mut cur = read_chunk(input, CHUNK)?;
    loop {
        // Look ahead one chunk so that the last one can be marked as last.
        let next =
            if cur.len() == CHUNK { read_chunk(input, CHUNK)? } else { Zeroizing::default() };
        let p = Payload { msg: &cur, aad: &aad };
        let too_big = |_| HtkError::Input("file is too large".into());
        if next.is_empty() {
            output.write_all(&enc.encrypt_last(p).map_err(too_big)?)?;
            return Ok(());
        }
        output.write_all(&enc.encrypt_next(p).map_err(too_big)?)?;
        cur = next;
    }
}

fn read_chunk(r: &mut impl Read, size: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0u8; size]);
    let mut n = 0;
    while n < size {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

/// Decrypt to memory. `find_key` supplies the KEK for the file's key id.
pub fn decrypt(
    data: &[u8],
    find_key: impl FnOnce(&Header) -> Result<Key>,
) -> Result<(Header, Zeroizing<Vec<u8>>)> {
    // Plaintext is always shorter than the file, so this never reallocates
    // and leaves no unwiped copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let header = decrypt_stream(&mut &data[..], &mut *out, find_key)?;
    Ok((header, out))
}

/// Streaming decrypt. Each chunk is authenticated before it is written, but a
/// truncated file is noticed only at the end: discard the output on error.
pub fn decrypt_stream(
    input: &mut impl Read,
    output: &mut impl Write,
    find_key: impl FnOnce(&Header) -> Result<Key>,
) -> Result<Header> {
    let (header, mut aad) = Header::read(input)?;
    let kek = find_key(&header)?;
    let mut rest = [0u8; WRAPPED_LEN + NONCE_LEN];
    read_full(input, &mut rest)?;
    let (wrapped, nonce) = rest.split_at(WRAPPED_LEN);
    let content = open_key(&kek, wrapped, &aad)?;
    aad.extend(rest);

    if !header.chunked {
        let mut ct = Vec::new();
        input.read_to_end(&mut ct)?;
        output.write_all(&crypto::open_with_nonce(&content, nonce, &ct, &aad)?)?;
        return Ok(header);
    }
    let cipher = XChaCha20Poly1305::new(content.expose().into());
    let mut dec = DecryptorBE32::from_aead(cipher, nonce[..STREAM_PREFIX].into());
    let mut cur = read_chunk(input, CHUNK + TAG_LEN)?;
    loop {
        let next = if cur.len() == CHUNK + TAG_LEN {
            read_chunk(input, CHUNK + TAG_LEN)?
        } else {
            Zeroizing::default()
        };
        let p = Payload { msg: &cur, aad: &aad };
        if next.is_empty() {
            let pt = Zeroizing::new(dec.decrypt_last(p).map_err(|_| HtkError::Damaged)?);
            output.write_all(&pt)?;
            return Ok(header);
        }
        let pt = Zeroizing::new(dec.decrypt_next(p).map_err(|_| HtkError::Damaged)?);
        output.write_all(&pt)?;
        cur = next;
    }
}
