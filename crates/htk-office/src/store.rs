//! The office folder: `master.key` (passphrase-protected keys) and
//! `register.htkdb` (a SQLite database, encrypted as a whole).

use anyhow::{bail, ensure, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::SigningKey;
use htk::{crypto, Key};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const KEY_AAD: &[u8] = b"htk-office-master-v1";
const DB_AAD: &[u8] = b"htk-office-register-v1";
const MIN_PASSPHRASE: usize = 12;

const SCHEMA: &str = "
CREATE TABLE schools(id TEXT PRIMARY KEY, name TEXT NOT NULL) STRICT;
CREATE TABLE school_keys(n INTEGER PRIMARY KEY, school TEXT NOT NULL REFERENCES schools,
    year TEXT NOT NULL, key BLOB NOT NULL, UNIQUE(school, year)) STRICT;
CREATE TABLE packs(name TEXT PRIMARY KEY, key BLOB NOT NULL) STRICT;
CREATE TABLE licences(n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
    school TEXT NOT NULL REFERENCES schools, doc BLOB NOT NULL, code_key BLOB NOT NULL) STRICT;
CREATE TABLE pcs(licence TEXT NOT NULL REFERENCES licences(id), pc TEXT NOT NULL,
    request BLOB NOT NULL, PRIMARY KEY(licence, pc)) STRICT;
CREATE TABLE codes(licence TEXT NOT NULL REFERENCES licences(id), kind INTEGER NOT NULL,
    pc TEXT NOT NULL, nonce INTEGER NOT NULL, issued INTEGER NOT NULL,
    PRIMARY KEY(licence, kind, pc, nonce)) STRICT;
CREATE TABLE history(n INTEGER PRIMARY KEY, time INTEGER NOT NULL, what TEXT NOT NULL) STRICT;
PRAGMA user_version = 1;
";

#[derive(Serialize, Deserialize)]
struct KeyFile {
    v: u32,
    salt: [u8; 16],
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    #[serde(with = "serde_bytes_vec")]
    sealed: Vec<u8>,
}

/// CBOR byte string instead of an array of numbers.
mod serde_bytes_vec {
    use serde::{de::Visitor, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E>(self, b: &[u8]) -> Result<Vec<u8>, E> {
                Ok(b.to_vec())
            }
        }
        d.deserialize_byte_buf(V)
    }
}

#[derive(Serialize, Deserialize)]
struct Secrets {
    signing: Key,
    register: Key,
}

fn stretch(pass: &str, f: &KeyFile) -> Result<Key> {
    // Bounds stop a damaged file from asking for absurd amounts of memory.
    ensure!(f.memory_kib <= 1 << 20 && f.passes <= 100 && f.lanes <= 16, "master.key is damaged");
    let params = Params::new(f.memory_kib, f.passes, f.lanes, Some(32))
        .map_err(|e| anyhow::anyhow!("master.key is damaged: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), &f.salt, &mut *out)
        .map_err(|e| anyhow::anyhow!("Argon2: {e}"))?;
    Ok(Key::from_bytes(*out))
}

fn passphrase(new: bool) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("HTK_OFFICE_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    let ask = |q: &str| rpassword::prompt_password(q).map(Zeroizing::new);
    let p = ask("Master passphrase: ").context("cannot read the passphrase")?;
    if new {
        ensure!(*p == *ask("Type it again: ")?, "the two passphrases differ");
    }
    Ok(p)
}

/// Write through a temporary file so a crash never leaves half a file.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let write = || -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    };
    write().with_context(|| format!("cannot write {}", path.display()))
}

pub struct Office {
    home: PathBuf,
    pub signing: SigningKey,
    register_key: Key,
    pub db: Connection,
    _lock: File,
}

fn lock(home: &Path) -> Result<File> {
    let path = home.join("office.lock");
    // Windows refuses to lock a file that is open for appending only.
    let f = OpenOptions::new().create(true).truncate(false).write(true).open(&path)?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(TryLockError::WouldBlock) => bail!("another htk-office command is running"),
        Err(TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

impl Office {
    pub fn init(home: &Path) -> Result<Office> {
        fs::create_dir_all(home).with_context(|| format!("cannot create {}", home.display()))?;
        let lock = lock(home)?;
        let key_path = home.join("master.key");
        for p in [&key_path, &home.join("register.htkdb")] {
            ensure!(!p.exists(), "{} already exists; nothing was changed", p.display());
        }
        let pass = passphrase(true)?;
        ensure!(
            pass.chars().count() >= MIN_PASSPHRASE,
            "the passphrase needs at least {MIN_PASSPHRASE} characters"
        );
        let secrets = Secrets { signing: Key::random(), register: Key::random() };
        let mut f = KeyFile {
            v: 1,
            salt: crypto::random(),
            memory_kib: 128 * 1024,
            passes: 3,
            lanes: 1,
            sealed: vec![],
        };
        f.sealed = crypto::seal(&stretch(&pass, &f)?, &crypto::to_cbor(&secrets), KEY_AAD);
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let office = Office::build(home, secrets, db, lock)?;
        // The register goes first: without master.key, init can simply be repeated.
        office.save()?;
        if let Err(e) = write_atomic(&key_path, &crypto::to_cbor(&f)) {
            let _ = fs::remove_file(home.join("register.htkdb"));
            return Err(e);
        }
        Ok(office)
    }

    pub fn open(home: &Path) -> Result<Office> {
        let key_path = home.join("master.key");
        let raw = fs::read(&key_path).with_context(|| {
            format!("cannot read {}; run `htk-office init-master` first", key_path.display())
        })?;
        let lock = lock(home)?;
        let f: KeyFile = crypto::from_cbor(&raw).context("master.key")?;
        ensure!(f.v == 1, "master.key was made by a newer version");
        let plain = crypto::open(&stretch(&passphrase(false)?, &f)?, &f.sealed, KEY_AAD)
            .map_err(|_| anyhow::anyhow!("wrong passphrase, or master.key is damaged"))?;
        let secrets: Secrets = crypto::from_cbor(&plain)?;

        let path = home.join("register.htkdb");
        let raw = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        let plain = crypto::open(&secrets.register, &raw, DB_AAD)
            .map_err(|_| anyhow::anyhow!("register.htkdb is damaged or belongs to another key"))?;
        let mut db = Connection::open_in_memory()?;
        db.deserialize_read_exact("main", &plain[..], plain.len(), false)?;
        let v: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(v == 1, "register.htkdb was made by a newer version");
        Office::build(home, secrets, db, lock)
    }

    fn build(home: &Path, s: Secrets, db: Connection, lock: File) -> Result<Office> {
        // Nothing may spill to disk unencrypted.
        db.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA foreign_keys = ON;")?;
        Ok(Office {
            home: home.into(),
            signing: SigningKey::from_bytes(s.signing.expose()),
            register_key: s.register.clone(),
            db,
            _lock: lock,
        })
    }

    pub fn save(&self) -> Result<()> {
        let plain = Zeroizing::new(self.db.serialize("main")?.to_vec());
        let sealed = crypto::seal(&self.register_key, &plain, DB_AAD);
        write_atomic(&self.home.join("register.htkdb"), &sealed)
    }

    pub fn note(&self, now: i64, what: &str) -> Result<()> {
        self.db.execute("INSERT INTO history(time, what) VALUES (?, ?)", (now, what))?;
        Ok(())
    }
}
