//! PC fingerprint: four separately hashed hardware/OS values, 3 of 4 must match.

use crate::crypto::hash_parts;
use serde::{Deserialize, Serialize};

pub const PARTS: usize = 4;

/// Hashes, in order: motherboard serial, system volume serial, MachineGuid, CPU ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint(pub [[u8; 32]; PARTS]);

impl Fingerprint {
    pub fn new(board: &str, volume: &str, machine_guid: &str, cpu: &str) -> Self {
        let mut i = 0u8;
        Fingerprint([board, volume, machine_guid, cpu].map(|v| {
            i += 1;
            hash_parts("htk-fp-v1", &[&[i], v.trim().to_ascii_uppercase().as_bytes()])
        }))
    }

    /// Hash of the three values left when `skip` is ignored.
    pub(crate) fn triple(&self, skip: usize) -> [u8; 32] {
        let rest: Vec<u8> = (0..PARTS).filter(|i| *i != skip).flat_map(|i| self.0[i]).collect();
        hash_parts("htk-fp-triple-v1", &[&[skip as u8], &rest])
    }

    pub fn matching(&self, other: &Self) -> usize {
        self.0.iter().zip(&other.0).filter(|(a, b)| a == b).count()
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
