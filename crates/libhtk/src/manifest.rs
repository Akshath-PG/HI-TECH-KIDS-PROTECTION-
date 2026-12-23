//! Signed list of the protected programs' SHA-256 hashes.

use crate::error::{HtkError, Result};
use crate::licence::Document;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u32,
    pub issued_at: i64,
    /// Program id (e.g. "wordcraft") to the hash of its executable.
    pub programs: BTreeMap<String, [u8; 32]>,
}

impl Document for Manifest {
    const DOMAIN: &'static [u8] = b"HTK-MANIFEST-v1\0";
    fn version(&self) -> u32 {
        self.v
    }
}

pub fn hash_program(r: &mut impl Read) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    std::io::copy(r, &mut h)?;
    Ok(h.finalize().into())
}

impl Manifest {
    pub fn check(&self, program: &str, exe: &mut impl Read) -> Result<()> {
        if self.programs.get(program) == Some(&hash_program(exe)?) {
            Ok(())
        } else {
            Err(HtkError::ProgramChanged)
        }
    }
}
