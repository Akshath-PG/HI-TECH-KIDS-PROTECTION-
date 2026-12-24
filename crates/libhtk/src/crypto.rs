//! Thin wrappers over RustCrypto. No home-made primitives.

use crate::error::{HtkError, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
/// nonce + 32-byte key + tag
pub const WRAPPED_LEN: usize = NONCE_LEN + 32 + TAG_LEN;

/// A 32-byte secret, wiped on drop and never printed.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct Key(#[serde(with = "serde_bytes")] [u8; 32]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Key {
    pub fn random() -> Self {
        Key(random())
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Key(b)
    }
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    /// HKDF-SHA256 with this key as input material.
    pub fn derive(&self, salt: &[u8], info: &[u8]) -> Key {
        let mut out = Key([0; 32]);
        Hkdf::<Sha256>::new(Some(salt), &self.0)
            .expand(info, &mut out.0)
            .expect("32 bytes is a valid HKDF length");
        out
    }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// SHA-256 over length-prefixed parts, so part boundaries are unambiguous.
pub fn hash_parts(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in std::iter::once(&domain.as_bytes()).chain(parts) {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// Encrypt as `nonce || ciphertext || tag`.
pub fn seal(key: &Key, plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE_LEN] = random();
    let mut out = nonce.to_vec();
    out.extend(seal_with_nonce(key, &nonce, plain, aad));
    out
}

pub fn open(key: &Key, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, ct) = blob.split_at_checked(NONCE_LEN).ok_or(HtkError::Damaged)?;
    open_with_nonce(key, nonce, ct, aad)
}

pub(crate) fn seal_with_nonce(key: &Key, nonce: &[u8; 24], msg: &[u8], aad: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.expose().into())
        .encrypt(XNonce::from_slice(nonce), Payload { msg, aad })
        .expect("input is far below the cipher's length limit")
}

pub(crate) fn open_with_nonce(
    key: &Key,
    nonce: &[u8],
    msg: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    XChaCha20Poly1305::new(key.expose().into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| HtkError::Damaged)
}

pub(crate) fn open_key(key: &Key, blob: &[u8], aad: &[u8]) -> Result<Key> {
    let plain = open(key, blob, aad)?;
    if plain.len() != 32 {
        return Err(HtkError::Damaged);
    }
    let mut k = Key([0; 32]);
    k.0.copy_from_slice(&plain);
    Ok(k)
}

pub fn to_cbor<T: Serialize>(v: &T) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(4096));
    ciborium::into_writer(v, &mut *out).expect("in-memory CBOR encoding cannot fail");
    out
}

pub fn from_cbor<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    ciborium::from_reader(b).map_err(|_| HtkError::Format)
}
