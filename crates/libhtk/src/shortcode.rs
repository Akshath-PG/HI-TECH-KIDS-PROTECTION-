//! Typed codes: `HTK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (25 base32 characters, 125 bits).
//!
//! Most significant first: type 2 | licence 32 | day 16 | nonce 16 | MAC 55 | check 4

use crate::crypto::{hash_parts, Key};
use crate::date::{days_from_civil, DAY};
use crate::error::{HtkError, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Crockford base32: no I, L, O or U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHARS: usize = 25;
/// USB minutes travel in the top 5 bits of the nonce field, in 5-minute steps.
pub const USB_STEP: u16 = 5;
pub const USB_MAX: u16 = 32 * USB_STEP;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeKind {
    /// Works on every PC of the licence. Day: the last valid day.
    Renew = 0,
    /// Clears a clock lock on one PC. Day: when the code was issued.
    Unlock = 1,
    /// Allows USB storage on one PC for a while. Day: when the code was issued.
    Usb = 2,
    /// Lets one PC's teacher PIN be replaced. Day: when the code was issued.
    PinReset = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code {
    pub kind: CodeKind,
    /// Days since 1970-01-01.
    pub day: i64,
    pub nonce: u16,
}

fn epoch() -> i64 {
    days_from_civil(2026, 1, 1)
}

fn licence_short(licence_id: &str) -> u32 {
    let h = hash_parts("htk-code-licence-v1", &[licence_id.as_bytes()]);
    u32::from_be_bytes(h[..4].try_into().unwrap())
}

fn mac55(key: &Key, licence_id: &str, pc_id: &str, fields: u128) -> u128 {
    // Renewal codes are shared by the whole school; the others are for one PC.
    let pc_id = if fields >> 64 == CodeKind::Renew as u128 { "" } else { pc_id };
    let bound = hash_parts(
        "htk-code-v1",
        &[&fields.to_be_bytes(), licence_id.as_bytes(), pc_id.as_bytes()],
    );
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key.expose()).expect("any key length works");
    m.update(&bound);
    let out = m.finalize().into_bytes();
    (u64::from_be_bytes(out[..8].try_into().unwrap()) >> 9) as u128
}

fn check4(body: u128) -> u128 {
    (hash_parts("htk-code-check-v1", &[&body.to_be_bytes()])[0] >> 4) as u128
}

impl Code {
    pub fn usb(day: i64, minutes: u16, nonce: u16) -> Result<Code> {
        if minutes == 0 || minutes > USB_MAX || !minutes.is_multiple_of(USB_STEP) {
            return Err(HtkError::Input(format!(
                "minutes must be a multiple of {USB_STEP}, up to {USB_MAX}"
            )));
        }
        let nonce = (minutes / USB_STEP - 1) << 11 | nonce & 0x7ff;
        Ok(Code { kind: CodeKind::Usb, day, nonce })
    }

    pub fn usb_minutes(&self) -> u16 {
        ((self.nonce >> 11) + 1) * USB_STEP
    }

    /// Midnight UTC at the end of the code's day.
    pub fn end_of_day(&self) -> i64 {
        (self.day + 1) * DAY
    }

    pub fn encode(&self, licence_id: &str, pc_id: &str, key: &Key) -> Result<String> {
        let day = u16::try_from(self.day - epoch())
            .map_err(|_| HtkError::Input("date is out of range for a code".into()))?;
        let fields = (self.kind as u128) << 64
            | (licence_short(licence_id) as u128) << 32
            | (day as u128) << 16
            | self.nonce as u128;
        let body = fields << 55 | mac55(key, licence_id, pc_id, fields);
        let all = body << 4 | check4(body);
        let mut s = String::from("HTK");
        for i in 0..CHARS {
            if i % 5 == 0 {
                s.push('-');
            }
            s.push(ALPHABET[(all >> (5 * (CHARS - 1 - i)) & 31) as usize] as char);
        }
        Ok(s)
    }

    /// Accepts lower case, missing or extra dashes and spaces, and O/0, I/L/1 mix-ups.
    pub fn decode(text: &str, licence_id: &str, pc_id: &str, key: &Key) -> Result<Code> {
        let clean: Vec<u8> = text
            .bytes()
            .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
            .map(|b| match b.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                c => c,
            })
            .collect();
        let digits = match clean.len() {
            CHARS => &clean[..],
            n if n == CHARS + 3 && clean.starts_with(b"HTK") => &clean[3..],
            _ => return Err(HtkError::CodeTypo),
        };
        let mut all = 0u128;
        for c in digits {
            let v = ALPHABET.iter().position(|a| a == c).ok_or(HtkError::CodeTypo)?;
            all = all << 5 | v as u128;
        }
        let body = all >> 4;
        if check4(body) != all & 15 {
            return Err(HtkError::CodeTypo);
        }
        let fields = body >> 55;
        // Timing is irrelevant: codes are typed by hand, and guessing one takes
        // about 2^54 tries.
        if mac55(key, licence_id, pc_id, fields) != body & ((1 << 55) - 1)
            || (fields >> 32) as u32 != licence_short(licence_id)
        {
            return Err(HtkError::CodeInvalid);
        }
        Ok(Code {
            kind: match fields >> 64 {
                0 => CodeKind::Renew,
                1 => CodeKind::Unlock,
                2 => CodeKind::Usb,
                _ => CodeKind::PinReset, // two bits
            },
            day: epoch() + (fields >> 16 & 0xffff) as i64,
            nonce: fields as u16,
        })
    }
}
