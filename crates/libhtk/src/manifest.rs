//! Signed lists of SHA-256 hashes: the protected programs, and the files in a template pack.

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

/// `pack.htkm`: the encrypted files of one template pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifest {
    pub v: u32,
    pub name: String,
    pub created: i64,
    /// Path with forward slashes, relative to the pack folder, to the file's hash.
    pub files: BTreeMap<String, [u8; 32]>,
}

impl Document for PackManifest {
    const DOMAIN: &'static [u8] = b"HTK-PACK-v1\0";
    fn version(&self) -> u32 {
        self.v
    }
}

pub fn hash_reader(r: &mut impl Read) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    std::io::copy(r, &mut h)?;
    Ok(h.finalize().into())
}

impl Manifest {
    pub fn check(&self, program: &str, exe: &mut impl Read) -> Result<()> {
        if self.programs.get(program) == Some(&hash_reader(exe)?) {
            Ok(())
        } else {
            Err(HtkError::ProgramChanged)
        }
    }
}
