//! The signed event log that Guard writes and the Office Tool audits.
//!
//! One JSON object per line. Each entry is signed with the PC's log key and
//! carries the hash of the entry before it, so edits, removals and reordering
//! show up.

use crate::crypto::{hash_parts, Key};
use crate::error::{HtkError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const EXTENSION: &str = "htklog";
/// The event that closes every export.
pub const EXPORTED: &str = "exported";

/// Derived from the per-PC secret; the public half travels in the activation request.
pub fn log_key(secret: &Key) -> SigningKey {
    SigningKey::from_bytes(secret.derive(b"", b"htk-log-key-v1").expose())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub time: i64,
    pub school_id: String,
    pub pc_id: String,
    /// Short name such as "licence_imported" or "clock_lock".
    pub event: String,
    pub detail: String,
    /// Hash of the previous entry; empty for the first.
    pub prev: String,
    pub sig: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

impl Entry {
    /// The entry that follows `prev`, signed.
    pub fn next(
        prev: Option<&Entry>,
        key: &SigningKey,
        (school_id, pc_id): (&str, &str),
        time: i64,
        event: &str,
        detail: &str,
    ) -> Entry {
        let mut e = Entry {
            seq: prev.map_or(1, |p| p.seq + 1),
            time,
            school_id: school_id.into(),
            pc_id: pc_id.into(),
            event: event.into(),
            detail: detail.into(),
            prev: prev.map(Entry::hash).unwrap_or_default(),
            sig: String::new(),
        };
        e.sig = hex(&key.sign(&e.digest()).to_bytes());
        e
    }

    fn digest(&self) -> [u8; 32] {
        hash_parts(
            "htk-log-entry-v1",
            &[
                &self.seq.to_le_bytes(),
                &self.time.to_le_bytes(),
                self.school_id.as_bytes(),
                self.pc_id.as_bytes(),
                self.event.as_bytes(),
                self.detail.as_bytes(),
                self.prev.as_bytes(),
            ],
        )
    }

    pub fn hash(&self) -> String {
        hex(&hash_parts("htk-log-hash-v1", &[&self.digest(), self.sig.as_bytes()]))
    }

    pub fn to_line(&self) -> String {
        serde_json::to_string(self).expect("plain data") + "\n"
    }

    pub fn from_line(s: &str) -> Result<Entry> {
        serde_json::from_str(s).map_err(|_| HtkError::Format)
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<()> {
        let sig = unhex(&self.sig)
            .and_then(|b| Signature::from_slice(&b).ok())
            .ok_or(HtkError::Signature)?;
        key.verify(&self.digest(), &sig).map_err(|_| HtkError::Signature)
    }

    /// True when this entry directly follows `prev`.
    pub fn follows(&self, prev: &Entry) -> bool {
        prev.seq.checked_add(1) == Some(self.seq) && self.prev == prev.hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_and_gaps_are_detected() {
        let k = log_key(&Key::from_bytes([1; 32]));
        let pk = k.verifying_key();
        let a = Entry::next(None, &k, ("S", "PC-01"), 10, "start", "");
        let b = Entry::next(Some(&a), &k, ("S", "PC-01"), 20, "clock_lock", "x");
        let c = Entry::next(Some(&b), &k, ("S", "PC-01"), 30, "stop", "");
        assert_eq!(Entry::from_line(&b.to_line()).unwrap(), b);
        assert!(a.verify(&pk).is_ok() && b.verify(&pk).is_ok());
        assert!(b.follows(&a) && c.follows(&b) && !c.follows(&a) && !a.follows(&b));
        let mut bad = b.clone();
        bad.detail = "y".into();
        assert_eq!(bad.verify(&pk), Err(HtkError::Signature));
        let other = log_key(&Key::from_bytes([2; 32])).verifying_key();
        assert_eq!(b.verify(&other), Err(HtkError::Signature));
        bad.sig = "é1".into();
        assert!(bad.verify(&pk).is_err());
    }
}
