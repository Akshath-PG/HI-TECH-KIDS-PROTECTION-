//! Node binding for libhtk. Errors carry an `HTK_E_...` code as their message.
//!
//! Do not load this into HiTech Blocks: that program is GPL-3.0 and must reach
//! libhtk through a separate process (see docs/licensing.md).

use htk::fingerprint::Fingerprint;
use htk::{HtkError, Key};
use napi::bindgen_prelude::{Buffer, Error, Result};
use napi_derive::napi;

fn err(e: HtkError) -> Error {
    Error::from_reason(e.code())
}

fn key32(b: &Buffer) -> Result<[u8; 32]> {
    b[..].try_into().map_err(|_| err(HtkError::Input("32-byte key".into())))
}

/// (board serial, volume serial, machine GUID, CPU ID)
#[napi(object)]
pub struct FingerprintParts {
    pub board: String,
    pub volume: String,
    pub guid: String,
    pub cpu: String,
}

/// One lab PC. Store `save()` after every call that changes the vault.
/// `now` is always Unix seconds.
#[napi]
pub struct Vault(htk::Vault);

#[napi]
impl Vault {
    #[napi(factory)]
    pub fn create(
        master: Buffer,
        secret: Buffer,
        fp: FingerprintParts,
        pc_id: String,
        now: i64,
    ) -> Result<Self> {
        let (m, s, f) = identity(&master, &secret, &fp)?;
        Ok(Vault(htk::Vault::new(m, s, f, &pc_id, now)))
    }

    #[napi(factory)]
    pub fn load(
        master: Buffer,
        secret: Buffer,
        fp: FingerprintParts,
        state: Buffer,
    ) -> Result<Self> {
        let (m, s, f) = identity(&master, &secret, &fp)?;
        htk::Vault::load(m, s, f, &state).map(Vault).map_err(err)
    }

    #[napi]
    pub fn save(&self) -> Buffer {
        self.0.to_bytes().into()
    }

    /// JSON text.
    #[napi]
    pub fn status(&mut self, now: i64) -> String {
        self.0.status_json(now)
    }

    #[napi]
    pub fn import_licence(&mut self, data: Buffer, now: i64) -> Result<()> {
        self.0.import_licence(&data, now).map(drop).map_err(err)
    }

    #[napi]
    pub fn import_renewal(&mut self, data: Buffer, now: i64) -> Result<()> {
        self.0.import_renewal(&data, now).map(drop).map_err(err)
    }

    /// JSON text describing what the code did.
    #[napi]
    pub fn redeem_code(&mut self, code: String, now: i64) -> Result<String> {
        let done = self.0.redeem_code(&code, now).map_err(err)?;
        Ok(serde_json::to_string(&done).expect("plain data"))
    }

    #[napi]
    pub fn decrypt(&mut self, program: String, data: Buffer, now: i64) -> Result<Buffer> {
        let (_, plain) = self.0.decrypt(&program, &data, now).map_err(err)?;
        Ok(plain.to_vec().into())
    }

    #[napi]
    pub fn encrypt(
        &mut self,
        program: String,
        name: String,
        mime: String,
        data: Buffer,
        now: i64,
    ) -> Result<Buffer> {
        let file = self.0.encrypt(&program, &name, &mime, &data, now);
        file.map(Into::into).map_err(err)
    }
}

fn identity(
    master: &Buffer,
    secret: &Buffer,
    fp: &FingerprintParts,
) -> Result<(ed25519_dalek::VerifyingKey, Key, Fingerprint)> {
    let m = ed25519_dalek::VerifyingKey::from_bytes(&key32(master)?)
        .map_err(|_| err(HtkError::Signature))?;
    let f = Fingerprint::new(&fp.board, &fp.volume, &fp.guid, &fp.cpu);
    Ok((m, Key::from_bytes(key32(secret)?), f))
}

/// A file's header as JSON text. Needs no key, so nothing in it is verified.
#[napi]
pub fn inspect(data: Buffer) -> Result<String> {
    let (h, _) = htk::format::Header::read(&mut &data[..]).map_err(err)?;
    Ok(h.to_json())
}
