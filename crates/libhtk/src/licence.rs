//! Signed documents: activation request, licence, renewal file.

use crate::crypto::{self, open_key, Key};
use crate::error::{HtkError, Result};
use crate::fingerprint::{Fingerprint, PARTS};
use crate::format::KeyId;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;
use x25519_dalek::{PublicKey, StaticSecret};

pub const DEFAULT_MONTHS: i64 = 11;
pub const DEFAULT_GRACE_DAYS: u32 = 14;
const SIG_LEN: usize = 64;

/// A signed document type. The domain string stops one type being passed off as another.
pub trait Document: Serialize + DeserializeOwned {
    const DOMAIN: &'static [u8];
    fn version(&self) -> u32;
}

/// `CBOR payload || Ed25519 signature`.
pub fn sign<D: Document>(doc: &D, key: &SigningKey) -> Vec<u8> {
    let mut out = crypto::to_cbor(doc).to_vec();
    let sig = key.sign(&[D::DOMAIN, &out].concat());
    out.extend(sig.to_bytes());
    out
}

pub fn verify<D: Document>(bytes: &[u8], key: &VerifyingKey) -> Result<D> {
    let split = bytes.len().checked_sub(SIG_LEN).ok_or(HtkError::Signature)?;
    let (payload, sig) = bytes.split_at(split);
    let sig = Signature::from_slice(sig).map_err(|_| HtkError::Signature)?;
    key.verify(&[D::DOMAIN, payload].concat(), &sig).map_err(|_| HtkError::Signature)?;
    let doc: D = crypto::from_cbor(payload)?;
    if doc.version() != 1 {
        return Err(HtkError::Format);
    }
    Ok(doc)
}

/// The public key built into release builds, from `HTK_MASTER_PUBKEY` (64 hex digits).
pub fn builtin_master_key() -> Result<VerifyingKey> {
    let hex = option_env!("HTK_MASTER_PUBKEY")
        .ok_or_else(|| HtkError::Input("this build has no HiTech Kids public key".into()))?;
    parse_public_key(hex)
}

pub fn parse_public_key(hex: &str) -> Result<VerifyingKey> {
    let bad = || HtkError::Input("public key must be 64 hex digits".into());
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut b = [0u8; 32];
    for (i, o) in b.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    VerifyingKey::from_bytes(&b).map_err(|_| bad())
}

/// Written by the installer to `request.htkr`. Contains nothing secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    pub school_id: String,
    pub pc_id: String,
    pub fp: Fingerprint,
    #[serde(with = "serde_bytes")]
    pub public_key: [u8; 32],
    /// Checks this PC's event log.
    #[serde(with = "serde_bytes")]
    pub log_key: [u8; 32],
    pub installer_version: String,
}

impl Request {
    pub fn new(secret: &Key, school_id: &str, pc_id: &str, fp: Fingerprint) -> Self {
        Request {
            v: 1,
            school_id: school_id.into(),
            pc_id: pc_id.into(),
            fp,
            public_key: PublicKey::from(&StaticSecret::from(*secret.expose())).to_bytes(),
            log_key: crate::eventlog::log_key(secret).verifying_key().to_bytes(),
            installer_version: env!("CARGO_PKG_VERSION").into(),
        }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        crypto::to_cbor(self).to_vec()
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let r: Request = crypto::from_cbor(b)?;
        if r.v != 1 {
            return Err(HtkError::Format);
        }
        Ok(r)
    }
}

/// Secrets delivered to one PC.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyBundle {
    /// Pack keys and school keys, by key id.
    pub keys: BTreeMap<KeyId, Key>,
    /// Which of `keys` encrypts new student work.
    pub write_key: KeyId,
    /// Verifies typed codes.
    pub code_key: Key,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcEntry {
    pub pc_id: String,
    pub fp: Fingerprint,
    #[serde(with = "serde_bytes")]
    pub keys: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    #[serde(with = "serde_bytes")]
    ephemeral: [u8; 32],
    /// The body key, wrapped once per accepted set of three fingerprint values.
    wraps: Vec<serde_bytes::ByteBuf>,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

fn wrap_key(dh: &Key, eph: &[u8; 32], pc_pub: &[u8; 32], fp: &Fingerprint, skip: usize) -> Key {
    dh.derive(&[&eph[..], &pc_pub[..]].concat(), &[&b"htk-seal-v1"[..], &fp.triple(skip)].concat())
}

fn seal_context(licence_id: &str, pc_id: &str) -> [u8; 32] {
    crypto::hash_parts("htk-seal-ctx-v1", &[licence_id.as_bytes(), pc_id.as_bytes()])
}

impl PcEntry {
    /// Seal `bundle` so only the PC that made `req` can open it.
    pub fn seal(req: &Request, licence_id: &str, bundle: &KeyBundle) -> Result<Self> {
        let eph = StaticSecret::from(crypto::random::<32>());
        let eph_pub = PublicKey::from(&eph).to_bytes();
        let shared = eph.diffie_hellman(&PublicKey::from(req.public_key));
        if !shared.was_contributory() {
            return Err(HtkError::Input(format!("{}: bad request key", req.pc_id)));
        }
        let dh = Key::from_bytes(shared.to_bytes());
        let ctx = seal_context(licence_id, &req.pc_id);
        let body_key = Key::random();
        let wraps = req
            .fp
            .may_skip()
            .map(|skip| {
                let k = wrap_key(&dh, &eph_pub, &req.public_key, &req.fp, skip);
                serde_bytes::ByteBuf::from(crypto::seal(&k, body_key.expose(), &ctx))
            })
            .collect();
        let sealed = Sealed {
            ephemeral: eph_pub,
            wraps,
            body: crypto::seal(&body_key, &crypto::to_cbor(bundle), &ctx),
        };
        Ok(PcEntry {
            pc_id: req.pc_id.clone(),
            fp: req.fp.clone(),
            keys: crypto::to_cbor(&sealed).to_vec(),
        })
    }

    pub fn open(&self, secret: &Key, fp: &Fingerprint, licence_id: &str) -> Result<KeyBundle> {
        let sealed: Sealed = crypto::from_cbor(&self.keys)?;
        let me = StaticSecret::from(*secret.expose());
        let my_pub = PublicKey::from(&me).to_bytes();
        let shared = me.diffie_hellman(&PublicKey::from(sealed.ephemeral));
        let dh = Key::from_bytes(shared.to_bytes());
        let ctx = seal_context(licence_id, &self.pc_id);
        let body_key = (0..PARTS)
            .find_map(|skip| {
                let k = wrap_key(&dh, &sealed.ephemeral, &my_pub, fp, skip);
                sealed.wraps.iter().take(PARTS).find_map(|w| open_key(&k, w, &ctx).ok())
            })
            .ok_or(HtkError::WrongPc)?;
        crypto::from_cbor(&crypto::open(&body_key, &sealed.body, &ctx)?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrintPolicy {
    Deny,
    Watermark,
    Allow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbPolicy {
    Allow,
    BlockStorage,
}

/// `licence.htkl`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Licence {
    pub v: u32,
    pub licence_id: String,
    pub school_id: String,
    pub school_name: String,
    pub academic_year: String,
    pub issued_at: i64,
    pub valid_from: i64,
    pub valid_until: i64,
    pub grace_days: u32,
    pub packs: Vec<String>,
    pub allowed_programs: Vec<String>,
    pub print_policy: PrintPolicy,
    pub usb_policy: UsbPolicy,
    pub pcs: Vec<PcEntry>,
    pub max_pcs: u32,
}

impl Licence {
    pub fn watermark(&self) -> String {
        format!("HiTech Kids \u{2022} {}", self.school_name)
    }
}

impl Document for Licence {
    const DOMAIN: &'static [u8] = b"HTK-LICENCE-v1\0";
    fn version(&self) -> u32 {
        self.v
    }
}

/// `renewal.htkn`: extends one licence and can deliver new packs and a new school key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renewal {
    pub v: u32,
    pub licence_id: String,
    pub issued_at: i64,
    pub valid_until: i64,
    pub pcs: Vec<PcEntry>,
}

impl Document for Renewal {
    const DOMAIN: &'static [u8] = b"HTK-RENEWAL-v1\0";
    fn version(&self) -> u32 {
        self.v
    }
}
