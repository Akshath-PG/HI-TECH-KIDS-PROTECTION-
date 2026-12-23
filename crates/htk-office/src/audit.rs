//! Checking the event logs a technician brings back from a school.

use crate::store::Office;
use anyhow::{ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use htk::date;
use htk::eventlog::{Entry, EXPORTED, EXTENSION};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn find(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
        let e = e?;
        let p = e.path();
        if e.file_type()?.is_dir() {
            find(&p, out)?;
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case(EXTENSION)) {
            out.push(p);
        }
    }
    Ok(())
}

/// Log text is untrusted: keep control characters away from the terminal.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn stamp(t: i64) -> String {
    let s = t.rem_euclid(date::DAY);
    // Beyond four-digit years only a damaged or forged entry remains.
    let t = t.clamp(0, 253_402_300_799);
    format!("{} {:02}:{:02}", date::format(t), s / 3600, s / 60 % 60)
}

/// Prints every entry and returns the number of problems.
pub fn run(office: &Office, dir: &Path) -> Result<usize> {
    let mut files = vec![];
    find(dir, &mut files)?;
    files.sort();
    ensure!(!files.is_empty(), "no .{EXTENSION} files in {}", dir.display());
    let mut problems = 0;
    let mut problem = |s: String| {
        problems += 1;
        println!("  PROBLEM: {s}");
    };
    let mut by_pc: BTreeMap<(String, String), Vec<Entry>> = BTreeMap::new();
    for f in &files {
        let text = fs::read(f).with_context(|| format!("cannot read {}", f.display()))?;
        for (i, line) in String::from_utf8_lossy(&text).lines().enumerate() {
            match Entry::from_line(line) {
                Ok(e) => by_pc.entry((e.school_id.clone(), e.pc_id.clone())).or_default().push(e),
                Err(_) => problem(format!("{} line {} is unreadable", f.display(), i + 1)),
            }
        }
    }
    for ((school, pc), mut entries) in by_pc {
        println!("{} {}", clean(&school), clean(&pc));
        let keys: Vec<VerifyingKey> = office
            .requests_for(&school, &pc)?
            .iter()
            .filter_map(|r| VerifyingKey::from_bytes(&r.log_key).ok())
            .collect();
        if keys.is_empty() {
            problem("this PC is not in the register, so its log cannot be checked".into());
            continue;
        }
        // Rotated files may overlap or be read in any order.
        entries.sort_by_key(|e| e.seq);
        entries.dedup();
        let mut prev: Option<Entry> = None;
        for e in entries {
            let (event, detail) = (clean(&e.event), clean(&e.detail));
            println!("  {:>6}  {}  {event}  {detail}", e.seq, stamp(e.time));
            if !keys.iter().any(|k| e.verify(k).is_ok()) {
                problem(format!("entry {} was changed or is forged", e.seq));
                continue;
            }
            match &prev {
                Some(p) if !e.follows(p) => {
                    problem(format!("entries are missing between {} and {}", p.seq, e.seq))
                }
                None if e.seq != 1 => {
                    problem(format!("the log starts at entry {}; earlier ones are missing", e.seq))
                }
                _ => {}
            }
            prev = Some(e);
        }
        // Guard ends every export with this entry, so a shortened log shows.
        if prev.is_some_and(|e| e.event != EXPORTED) {
            problem("the end is missing, or the files were not exported with htk-guard".into());
        }
    }
    Ok(problems)
}
