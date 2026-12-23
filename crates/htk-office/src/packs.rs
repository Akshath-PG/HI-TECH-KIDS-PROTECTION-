//! Encrypting a folder of templates.

use crate::store::{write_atomic, Office};
use anyhow::{bail, ensure, Context, Result};
use htk::format::{self, pack_key_id, Header, Kind, Meta, CHUNK_THRESHOLD};
use htk::manifest::{hash_reader, PackManifest};
use htk::{licence, Key};
use rusqlite::OptionalExtension;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

pub const MANIFEST: &str = "pack.htkm";

/// Files that Windows, macOS and Office leave behind.
fn is_junk(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("~$") || ["thumbs.db", "desktop.ini", ".ds_store"].contains(&&*n)
}

fn mime(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match &*ext {
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "sb3" => "application/x.scratch.sb3",
        "odb" => "application/vnd.oasis.opendocument.database",
        "py" => "text/x-python",
        "html" | "htm" => "text/html",
        "csv" => "text/csv",
        "txt" => "text/plain",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "mp4" => "video/mp4",
        _ => "application/octet-stream",
    }
}

/// Files below `dir` as (relative path with forward slashes, full path).
fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    for e in fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
        let e = e?;
        let path = e.path();
        let name = e.file_name();
        let name = name.to_str().with_context(|| format!("unusable name: {}", path.display()))?;
        let rel = format!("{prefix}{name}");
        let kind = e.file_type()?;
        if kind.is_dir() {
            walk(&path, &format!("{rel}/"), out)?;
        } else if !kind.is_file() {
            bail!("{} is a link or special file; replace it with a real file", path.display());
        } else if is_junk(name) {
            println!("skipped {rel}");
        } else if name.to_ascii_lowercase().ends_with(".htk") || rel == MANIFEST {
            bail!("{} is already protected; use the original templates", path.display());
        } else {
            out.insert(rel, path);
        }
    }
    Ok(())
}

pub fn create(
    office: &Office,
    name: &str,
    src: &Path,
    out: &Path,
    update: bool,
    now: i64,
) -> Result<()> {
    let old: Option<[u8; 32]> = office
        .db
        .query_row("SELECT key FROM packs WHERE name = ?", [name], |r| r.get(0))
        .optional()?;
    let key = match (old, update) {
        (Some(_), false) => bail!("pack {name} already exists; add --update to encrypt it again"),
        (None, true) => bail!("pack {name} does not exist yet; leave out --update"),
        (Some(k), true) => Key::from_bytes(k),
        (None, false) => Key::random(),
    };
    ensure!(!out.exists(), "{} already exists; choose another --out folder", out.display());
    let mut files = BTreeMap::new();
    walk(src, "", &mut files)?;
    ensure!(!files.is_empty(), "no template files in {}", src.display());
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    ensure!(
        !parent.canonicalize()?.starts_with(src.canonicalize()?),
        "the --out folder must not be inside the template folder"
    );

    // Build beside the target, then rename, so a finished folder is always complete.
    let mut tmp = out.as_os_str().to_owned();
    tmp.push(".partial");
    let tmp = PathBuf::from(tmp);
    fs::create_dir(&tmp).with_context(|| {
        format!("cannot create {}; delete it if an earlier run stopped", tmp.display())
    })?;
    let build = || -> Result<()> {
        let mut manifest =
            PackManifest { v: 1, name: name.into(), created: now, files: BTreeMap::new() };
        for (rel, path) in &files {
            let target = tmp.join(format!("{rel}.{}", format::EXTENSION));
            fs::create_dir_all(target.parent().expect("inside tmp"))?;
            encrypt_file(name, &key, rel, path, &target, now)
                .with_context(|| format!("cannot encrypt {}", path.display()))?;
            let hash = hash_reader(&mut BufReader::new(File::open(&target)?))?;
            manifest.files.insert(format!("{rel}.{}", format::EXTENSION), hash);
        }
        write_atomic(&tmp.join(MANIFEST), &licence::sign(&manifest, &office.signing))?;
        if old.is_none() {
            office
                .db
                .execute("INSERT INTO packs(name, key) VALUES (?, ?)", (name, key.expose()))?;
        }
        office.note(now, &format!("pack {name}: {} files", files.len()))?;
        // Save the key before anyone can ship files that need it.
        office.save()?;
        fs::rename(&tmp, out)?;
        Ok(())
    };
    if let Err(e) = build() {
        let _ = fs::remove_dir_all(&tmp); // created above by this run
        return Err(e);
    }
    println!("Encrypted {} files into {}", files.len(), out.display());
    Ok(())
}

fn encrypt_file(pack: &str, key: &Key, rel: &str, from: &Path, to: &Path, now: i64) -> Result<()> {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let meta = Meta {
        orig_name: name.into(),
        mime: mime(name).into(),
        author: "HiTech Kids".into(),
        ..Default::default()
    };
    let header = Header::new(Kind::Template, pack_key_id(pack), now.try_into()?, meta);
    let mut out = BufWriter::new(File::create_new(to)?);
    if fs::metadata(from)?.len() > CHUNK_THRESHOLD as u64 {
        format::encrypt_stream(header, key, &mut File::open(from)?, &mut out)?;
    } else {
        out.write_all(&format::encrypt(header, key, &fs::read(from)?)?)?;
    }
    out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    Ok(())
}
