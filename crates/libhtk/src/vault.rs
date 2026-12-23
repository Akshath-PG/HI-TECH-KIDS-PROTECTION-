//! Everything one lab PC knows, and the rules for when files may be opened.
//!
//! The caller owns persistence: after any `&mut self` call, save `to_bytes()`.

use crate::crypto::{self, Key};
use crate::date::DAY;
use crate::error::{HtkError, Result};
use crate::fingerprint::Fingerprint;
use crate::format::{self, Header, KeyId, Kind, Meta};
use crate::licence::{self, KeyBundle, Licence, PcEntry, Renewal};
use crate::shortcode::{Code, CodeKind};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The clock may fall this far behind the last time seen before access is locked.
pub const CLOCK_TOLERANCE: i64 = 2 * 3600;
pub const REMINDER_DAYS: i64 = 30;
/// Unlock and USB codes work only while the PC date is this close to the issue date.
pub const CODE_WINDOW_DAYS: i64 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum Status {
    Unlicensed,
    /// The licence is not for this PC, or its hardware changed too much.
    WrongPc,
    Active {
        days_left: i64,
    },
    /// Works normally; remind teachers only.
    RenewalDue {
        days_left: i64,
    },
    /// Works, with a banner.
    Grace {
        days_left: i64,
    },
    Expired,
    /// Renewal screen with code `CLOCK`.
    ClockLocked,
}

impl Status {
    /// `Ok` when files may be opened and saved.
    pub fn check(&self) -> Result<()> {
        match self {
            Status::Active { .. } | Status::RenewalDue { .. } | Status::Grace { .. } => Ok(()),
            Status::Unlicensed => Err(HtkError::Licence),
            Status::WrongPc => Err(HtkError::WrongPc),
            Status::Expired => Err(HtkError::Expired),
            Status::ClockLocked => Err(HtkError::ClockTamper),
        }
    }
}

/// What a typed code did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum Redeemed {
    Renewed {
        valid_until: i64,
    },
    ClockUnlocked,
    /// The caller must allow USB storage for this long.
    UsbUnlocked {
        minutes: u16,
    },
    /// The caller must replace the teacher PIN.
    PinReset,
}

#[derive(Serialize, Deserialize)]
struct State {
    v: u32,
    pc_id: String,
    licence: Option<Licence>,
    /// Later than the licence's own date once it has been renewed.
    valid_until: i64,
    /// Keys are only ever added, so old student work stays readable.
    keys: BTreeMap<KeyId, Key>,
    write_key: KeyId,
    code_key: Option<Key>,
    last_seen: i64,
    clock_locked: bool,
    used_codes: BTreeSet<(String, u8, u16)>,
}

pub struct Vault {
    master: VerifyingKey,
    secret: Key,
    fp: Fingerprint,
    state: State,
}

const STATE_AAD: &[u8] = b"htk-state-v1";

impl Vault {
    /// A freshly installed PC. `secret` is the per-PC secret, which the caller
    /// must store where only SYSTEM can read it.
    pub fn new(master: VerifyingKey, secret: Key, fp: Fingerprint, pc_id: &str, now: i64) -> Self {
        let state = State {
            v: 1,
            pc_id: pc_id.into(),
            licence: None,
            valid_until: 0,
            keys: BTreeMap::new(),
            write_key: [0; 16],
            code_key: None,
            last_seen: now,
            clock_locked: false,
            used_codes: BTreeSet::new(),
        };
        Vault { master, secret, fp, state }
    }

    pub fn load(master: VerifyingKey, secret: Key, fp: Fingerprint, bytes: &[u8]) -> Result<Self> {
        let plain = crypto::open(&secret.derive(b"", STATE_AAD), bytes, STATE_AAD)?;
        let state: State = crypto::from_cbor(&plain)?;
        if state.v != 1 {
            return Err(HtkError::Format);
        }
        Ok(Vault { master, secret, fp, state })
    }

    /// Encrypted and authenticated with the per-PC secret.
    pub fn to_bytes(&self) -> Vec<u8> {
        let key = self.secret.derive(b"", STATE_AAD);
        crypto::seal(&key, &crypto::to_cbor(&self.state), STATE_AAD)
    }

    pub fn licence(&self) -> Option<&Licence> {
        self.state.licence.as_ref()
    }

    pub fn valid_until(&self) -> i64 {
        self.state.valid_until
    }

    /// Record the time and report the state. Call at start-up, every 10 minutes
    /// and at shutdown. A clock lock ends when the date is right again, or with an
    /// unlock code if the clock had once been set too far ahead.
    pub fn tick(&mut self, now: i64) -> Status {
        let s = &mut self.state;
        // Nothing to protect, and no way to unlock, before activation.
        if s.licence.is_none() {
            s.last_seen = now;
            return Status::Unlicensed;
        }
        s.clock_locked = now < s.last_seen.saturating_sub(CLOCK_TOLERANCE);
        if !s.clock_locked {
            s.last_seen = s.last_seen.max(now);
        }
        self.status()
    }

    /// Add time that has certainly passed, whatever the clock says.
    pub fn advance(&mut self, seconds: i64) {
        self.state.last_seen = self.state.last_seen.saturating_add(seconds.max(0));
    }

    fn entry(&self) -> Option<&PcEntry> {
        let pcs = &self.licence()?.pcs;
        pcs.iter().find(|p| p.pc_id == self.state.pc_id)
    }

    fn status(&self) -> Status {
        let s = &self.state;
        let Some(lic) = &s.licence else {
            return Status::Unlicensed;
        };
        if self.entry().is_none_or(|p| !p.fp.covers(&self.fp)) {
            return Status::WrongPc;
        }
        if s.clock_locked {
            return Status::ClockLocked;
        }
        // Using the latest time seen means the tolerated 2 hours never buy extra time.
        let now = s.last_seen;
        let days = |end: i64| (end.saturating_sub(now) + DAY - 1) / DAY;
        let grace_end = s.valid_until.saturating_add(i64::from(lic.grace_days) * DAY);
        if now < s.valid_until {
            match days(s.valid_until) {
                days_left if days_left <= REMINDER_DAYS => Status::RenewalDue { days_left },
                days_left => Status::Active { days_left },
            }
        } else if now < grace_end {
            Status::Grace { days_left: days(grace_end) }
        } else {
            Status::Expired
        }
    }

    /// True when a hardware value differs from the licence; worth logging.
    pub fn hardware_changed(&self) -> bool {
        self.entry().is_some_and(|p| p.fp != self.fp)
    }

    pub fn import_licence(&mut self, bytes: &[u8], now: i64) -> Result<Status> {
        let lic: Licence = licence::verify(bytes, &self.master)?;
        let bundle = self.unseal(&lic.pcs, &lic.licence_id)?;
        // One day of slack: lab clocks and time zones are often slightly wrong.
        if now < lic.issued_at.max(lic.valid_from).saturating_sub(DAY) {
            return Err(HtkError::ClockWrong);
        }
        let mut until = lic.valid_until;
        if let Some(cur) = &self.state.licence {
            if cur.school_id != lic.school_id {
                return Err(HtkError::WrongLicence);
            }
            if lic.issued_at < cur.issued_at {
                return Err(HtkError::Outdated);
            }
            if cur.licence_id == lic.licence_id {
                until = until.max(self.state.valid_until);
            }
        } else {
            // First activation: a wrong clock before this must not cause a lock.
            self.state.last_seen = now;
        }
        self.add_keys(bundle);
        self.state.valid_until = until;
        self.state.licence = Some(lic);
        Ok(self.tick(now))
    }

    pub fn import_renewal(&mut self, bytes: &[u8], now: i64) -> Result<Status> {
        let r: Renewal = licence::verify(bytes, &self.master)?;
        let lic = self.licence().ok_or(HtkError::Licence)?;
        if lic.licence_id != r.licence_id {
            return Err(HtkError::WrongLicence);
        }
        let bundle = self.unseal(&r.pcs, &r.licence_id)?;
        if r.valid_until < self.state.valid_until {
            return Err(HtkError::Outdated);
        }
        self.add_keys(bundle);
        self.state.valid_until = r.valid_until;
        Ok(self.tick(now))
    }

    fn unseal(&self, pcs: &[PcEntry], licence_id: &str) -> Result<KeyBundle> {
        pcs.iter().find(|p| p.pc_id == self.state.pc_id).ok_or(HtkError::WrongPc)?.open(
            &self.secret,
            &self.fp,
            licence_id,
        )
    }

    fn add_keys(&mut self, b: KeyBundle) {
        self.state.keys.extend(b.keys);
        self.state.write_key = b.write_key;
        self.state.code_key = Some(b.code_key);
    }

    /// What kind of code this is, without using it up.
    pub fn code_kind(&self, text: &str) -> Result<CodeKind> {
        let id = &self.licence().ok_or(HtkError::Licence)?.licence_id;
        let key = self.state.code_key.as_ref().ok_or(HtkError::Licence)?;
        Ok(Code::decode(text, id, &self.state.pc_id, key)?.kind)
    }

    /// Redeem a typed code. Each code works once per PC.
    pub fn redeem_code(&mut self, text: &str, now: i64) -> Result<Redeemed> {
        self.tick(now);
        let id = self.licence().ok_or(HtkError::Licence)?.licence_id.clone();
        let key = self.state.code_key.as_ref().ok_or(HtkError::Licence)?;
        let code = Code::decode(text, &id, &self.state.pc_id, key)?;
        let used = (id, code.kind as u8, code.nonce);
        if self.state.used_codes.contains(&used) {
            return Err(HtkError::CodeUsed);
        }
        if code.kind != CodeKind::Renew && (now.div_euclid(DAY) - code.day).abs() > CODE_WINDOW_DAYS
        {
            return Err(HtkError::ClockWrong);
        }
        let done = match code.kind {
            CodeKind::Renew => {
                let valid_until = code.end_of_day();
                if valid_until <= self.state.valid_until || valid_until <= now {
                    return Err(HtkError::CodeInvalid);
                }
                self.state.valid_until = valid_until;
                Redeemed::Renewed { valid_until }
            }
            CodeKind::Unlock => {
                self.state.clock_locked = false;
                self.state.last_seen = now;
                Redeemed::ClockUnlocked
            }
            CodeKind::PinReset => Redeemed::PinReset,
            CodeKind::Usb => Redeemed::UsbUnlocked { minutes: code.usb_minutes() },
        };
        self.state.used_codes.insert(used);
        Ok(done)
    }

    fn authorise(&mut self, program: &str, now: i64) -> Result<&Licence> {
        self.tick(now).check()?;
        let lic = self.licence().ok_or(HtkError::Licence)?;
        if !lic.allowed_programs.iter().any(|p| p == program) {
            return Err(HtkError::ProgramNotAllowed);
        }
        Ok(lic)
    }

    /// Decrypt a file to memory. The caller has already checked the program's
    /// identity and hash; `program` is its id in the licence.
    pub fn decrypt(
        &mut self,
        program: &str,
        data: &[u8],
        now: i64,
    ) -> Result<(Header, Zeroizing<Vec<u8>>)> {
        self.authorise(program, now)?;
        format::decrypt(data, |h| {
            self.state.keys.get(&h.key_id).cloned().ok_or(HtkError::MissingKey)
        })
    }

    /// Encrypt student work. School, PC and watermark come from the licence,
    /// never from the calling program.
    pub fn encrypt(
        &mut self,
        program: &str,
        name: &str,
        mime: &str,
        plain: &[u8],
        now: i64,
    ) -> Result<Vec<u8>> {
        let lic = self.authorise(program, now)?;
        let meta = Meta {
            orig_name: name.into(),
            mime: mime.into(),
            school_id: lic.school_id.clone(),
            watermark_text: lic.watermark(),
            pc_id: self.state.pc_id.clone(),
            author: String::new(),
        };
        let id = self.state.write_key;
        let key = self.state.keys.get(&id).ok_or(HtkError::MissingKey)?;
        let created = u64::try_from(now).unwrap_or(0);
        format::encrypt(Header::new(Kind::Student, id, created, meta), key, plain)
    }

    /// Status and policies as JSON, for the bindings and the Guard pipe.
    pub fn status_json(&mut self, now: i64) -> String {
        #[derive(Serialize)]
        struct Out<'a> {
            #[serde(flatten)]
            status: Status,
            valid_until: i64,
            hardware_changed: bool,
            school_id: Option<&'a str>,
            school_name: Option<&'a str>,
            print_policy: Option<licence::PrintPolicy>,
            usb_policy: Option<licence::UsbPolicy>,
        }
        let status = self.tick(now);
        let lic = self.licence();
        serde_json::to_string(&Out {
            status,
            valid_until: self.valid_until(),
            hardware_changed: self.hardware_changed(),
            school_id: lic.map(|l| &*l.school_id),
            school_name: lic.map(|l| &*l.school_name),
            print_policy: lic.map(|l| l.print_policy),
            usb_policy: lic.map(|l| l.usb_policy),
        })
        .expect("plain data always serialises")
    }
}
