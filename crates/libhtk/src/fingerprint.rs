//! PC fingerprint: four separately hashed hardware/OS values. The motherboard and two
//! of the others must match.

use crate::crypto::hash_parts;
use serde::{Deserialize, Serialize};

pub const PARTS: usize = 4;

/// Hashes, in order: motherboard serial, system volume serial, MachineGuid, CPU ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint(pub [[u8; 32]; PARTS]);

const BOARD: usize = 0;

/// Serials that manufacturers leave unset. They say nothing about the PC.
fn is_placeholder(s: &str) -> bool {
    const KNOWN: [&str; 13] = [
        "NONE",
        "N/A",
        "NA",
        "OEM",
        "UNKNOWN",
        "INVALID",
        "DEFAULT STRING",
        "TO BE FILLED BY O.E.M.",
        "SYSTEM SERIAL NUMBER",
        "BASE BOARD SERIAL NUMBER",
        "NOT APPLICABLE",
        "NOT SPECIFIED",
        "123456789",
    ];
    // Also covers rows of one character, such as "0000000" or "........".
    KNOWN.contains(&s) || s.bytes().all(|b| Some(b) == s.bytes().next())
}

fn hash_value(part: usize, value: &str) -> [u8; 32] {
    let v = value.trim().to_ascii_uppercase();
    let v = if part == BOARD && is_placeholder(&v) { "" } else { &v };
    hash_parts("htk-fp-v1", &[&[part as u8 + 1], v.as_bytes()])
}

impl Fingerprint {
    pub fn new(board: &str, volume: &str, machine_guid: &str, cpu: &str) -> Self {
        let values = [board, volume, machine_guid, cpu];
        Fingerprint(std::array::from_fn(|i| hash_value(i, values[i])))
    }

    /// False when the motherboard reports no usable serial.
    pub fn has_board_serial(&self) -> bool {
        self.0[BOARD] != hash_value(BOARD, "")
    }

    /// Which single value may differ from this (licensed) fingerprint: never the
    /// motherboard, unless it has no serial, and then nothing else may.
    pub(crate) fn may_skip(&self) -> std::ops::Range<usize> {
        if self.has_board_serial() {
            BOARD + 1..PARTS
        } else {
            BOARD..BOARD + 1
        }
    }

    /// True when a PC that now reports `now` is still the PC licensed as `self`.
    pub fn covers(&self, now: &Self) -> bool {
        self.may_skip().any(|skip| self.triple(skip) == now.triple(skip))
    }

    /// Hash of the three values left when `skip` is ignored.
    pub(crate) fn triple(&self, skip: usize) -> [u8; 32] {
        let rest: Vec<u8> = (0..PARTS).filter(|i| *i != skip).flat_map(|i| self.0[i]).collect();
        hash_parts("htk-fp-triple-v1", &[&[skip as u8], &rest])
    }
}

/// The baseboard serial (type 2, string at offset 7) from a raw SMBIOS table.
pub fn smbios_board_serial(mut table: &[u8]) -> Option<String> {
    loop {
        let (kind, len) = (*table.first()?, *table.get(1)? as usize);
        if len < 4 {
            return None;
        }
        let strings = table.get(len..)?;
        let end = strings.windows(2).position(|w| w == [0, 0])?;
        if kind == 2 {
            let n = *table.get(..len)?.get(7)? as usize;
            let s = strings[..end].split(|b| *b == 0).nth(n.checked_sub(1)?)?;
            return Some(String::from_utf8_lossy(s).trim().to_string());
        }
        table = &strings[end + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motherboard_must_match() {
        let licensed = Fingerprint::new("MB1", "V", "G", "C");
        assert!(licensed.covers(&Fingerprint::new(" mb1 ", "V", "new", "C")));
        assert!(!licensed.covers(&Fingerprint::new("MB2", "V", "G", "C")), "cloned disk");
        assert!(!licensed.covers(&Fingerprint::new("MB1", "new", "new", "C")));
        assert!(!licensed.covers(&Fingerprint::new("", "V", "G", "C")));
        for blank in ["", "To be filled by O.E.M.", "00000000", "Default string"] {
            let licensed = Fingerprint::new(blank, "V", "G", "C");
            assert!(!licensed.has_board_serial(), "{blank}");
            assert!(licensed.covers(&Fingerprint::new("None", "V", "G", "C")));
            assert!(!licensed.covers(&Fingerprint::new(blank, "new", "G", "C")));
        }
    }

    #[test]
    fn reads_board_serial() {
        let mut t = vec![0, 5, 0, 0, 1];
        t.extend(b"BIOS\0\0");
        t.extend([1, 4, 0, 0, 0, 0]); // structure without strings
        t.extend([2, 8, 0, 0, 1, 2, 0, 3]);
        t.extend(b"Maker\0Model\0 SN-123 \0\0");
        assert_eq!(smbios_board_serial(&t).as_deref(), Some("SN-123"));
        for n in 0..t.len() {
            smbios_board_serial(&t[..n]); // must not panic
        }
        assert_eq!(smbios_board_serial(&[2, 8, 0, 0, 1, 2, 0, 0, 0, 0]), None);
    }
}
