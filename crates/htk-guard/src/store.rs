//! Files in the `.htk` folder: the event log and older versions of saved work.

use ed25519_dalek::{SigningKey, VerifyingKey};
use htk::eventlog::{Entry, EXTENSION};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const LOG_FILE_SIZE: u64 = 1024 * 1024;
pub const VERSIONS_KEPT: usize = 5;

/// Write through a temporary file, so a crash never leaves half a file.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)
}

/// The signed log. Every file is named after the number of its first entry.
pub struct Log {
    dir: PathBuf,
    key: SigningKey,
    ids: (String, String),
    head: Option<Entry>,
}

/// How the log on disk compares with the last entry Guard remembers.
#[derive(Debug, PartialEq, Eq)]
pub enum LogCheck {
    Intact,
    Damaged,
}

fn last_line(path: &Path) -> io::Result<(String, bool)> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(128 * 1024)))?;
    let mut tail = Vec::new();
    f.read_to_end(&mut tail)?;
    let text = String::from_utf8_lossy(&tail);
    Ok((text.lines().last().unwrap_or("").into(), text.is_empty() || text.ends_with('\n')))
}

impl Log {
    pub fn open(
        dir: PathBuf,
        key: SigningKey,
        ids: (String, String),
        remembered: Option<Entry>,
    ) -> io::Result<(Log, LogCheck)> {
        fs::create_dir_all(&dir)?;
        let mut log = Log { dir, key, ids, head: remembered };
        let pk: VerifyingKey = log.key.verifying_key();
        let Some(newest) = log.files()?.pop() else {
            let check = if log.head.is_some() { LogCheck::Damaged } else { LogCheck::Intact };
            return Ok((log, check));
        };
        let (line, complete) = last_line(&newest)?;
        if !complete {
            // A power cut in the middle of a line: start the next entry on a new one.
            OpenOptions::new().append(true).open(&newest)?.write_all(b"\n")?;
        }
        let on_disk = Entry::from_line(&line).ok().filter(|e| e.verify(&pk).is_ok());
        let check = match (&log.head, &on_disk) {
            (Some(h), Some(d)) if d == h => LogCheck::Intact,
            // Guard stopped after writing the log but before saving its own state.
            (Some(h), Some(d)) if d.seq > h.seq => {
                log.head = on_disk;
                LogCheck::Intact
            }
            (None, Some(_)) => {
                log.head = on_disk;
                LogCheck::Damaged
            }
            _ => LogCheck::Damaged,
        };
        Ok((log, check))
    }

    pub fn head(&self) -> Option<&Entry> {
        self.head.as_ref()
    }

    fn files(&self) -> io::Result<Vec<PathBuf>> {
        let mut v: Vec<PathBuf> =
            fs::read_dir(&self.dir)?.map(|e| e.map(|e| e.path())).collect::<io::Result<_>>()?;
        v.retain(|p| p.extension().is_some_and(|x| x == EXTENSION));
        v.sort();
        Ok(v)
    }

    pub fn append(&mut self, time: i64, event: &str, detail: &str) -> io::Result<()> {
        let ids = (&*self.ids.0, &*self.ids.1);
        let e = Entry::next(self.head.as_ref(), &self.key, ids, time, event, detail);
        let newest = self.files()?.pop();
        let path = match newest {
            Some(p) if fs::metadata(&p)?.len() < LOG_FILE_SIZE => p,
            _ => self.dir.join(format!("events-{:010}.{EXTENSION}", e.seq)),
        };
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(e.to_line().as_bytes())?;
        f.sync_data()?;
        self.head = Some(e);
        Ok(())
    }

    pub fn export(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        for f in self.files()? {
            File::open(f)?.read_to_end(&mut out)?;
        }
        Ok(out)
    }
}

/// Older versions of the files in `Saved Files`, in one folder per file.
pub struct Versions(pub PathBuf);

impl Versions {
    pub fn list(&self, file: &Path) -> io::Result<Vec<u32>> {
        let dir = match fs::read_dir(self.0.join(file)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            d => d?,
        };
        let mut v = Vec::new();
        for e in dir {
            // Other names are subfolders of a folder, or an unfinished ".tmp".
            v.extend(e?.file_name().to_str().and_then(|n| n.parse::<u32>().ok()));
        }
        v.sort_unstable();
        Ok(v)
    }

    pub fn add(&self, file: &Path, data: &[u8]) -> io::Result<()> {
        let dir = self.0.join(file);
        fs::create_dir_all(&dir)?;
        let old = self.list(file)?;
        let next = old.last().map_or(1, |n| n.saturating_add(1));
        write_atomic(&dir.join(next.to_string()), data)?;
        for n in &old[..old.len().saturating_sub(VERSIONS_KEPT - 1)] {
            fs::remove_file(dir.join(n.to_string()))?;
        }
        Ok(())
    }

    pub fn read(&self, file: &Path, version: u32) -> io::Result<Vec<u8>> {
        fs::read(self.0.join(file).join(version.to_string()))
    }
}
