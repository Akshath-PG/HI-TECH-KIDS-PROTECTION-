//! Issuing licences, renewals and typed codes.

use crate::store::Office;
use anyhow::{bail, ensure, Context, Result};
use htk::crypto::{from_cbor, random, to_cbor};
use htk::date::{self, DAY};
use htk::format::{pack_key_id, school_key_id};
use htk::licence::{sign, KeyBundle, Licence, PcEntry, Renewal, Request};
use htk::shortcode::{Code, CodeKind};
use htk::Key;
use rusqlite::{params, OptionalExtension};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Indian school years start in April or June: April 2026 to March 2027 is "2026-27".
pub fn academic_year(t: i64) -> String {
    let (y, m, _) = date::civil_from_days(t.div_euclid(DAY));
    let y = if m >= 4 { y } else { y - 1 };
    format!("{y}-{:02}", (y + 1) % 100)
}

fn round_up_to_midnight(t: i64) -> i64 {
    (t + DAY - 1).div_euclid(DAY) * DAY
}

/// Every `.htkr` file below `dir`. Requests are all called `request.htkr`, so
/// technicians keep them in one subfolder per PC.
pub fn read_requests(dir: &Path, out: &mut Vec<Request>) -> Result<()> {
    for e in fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
        let e = e?;
        let p = e.path();
        if e.file_type()?.is_dir() {
            read_requests(&p, out)?;
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("htkr")) {
            let r = Request::from_bytes(&fs::read(&p)?);
            out.push(r.with_context(|| format!("{} is not a request file", p.display()))?);
        }
    }
    Ok(())
}

/// Check new requests against each other and against PCs already in the licence.
fn check_requests(school: &str, known: &[Request], new: &[Request]) -> Result<()> {
    ensure!(!new.is_empty(), "no .htkr request files found");
    for (i, r) in new.iter().enumerate() {
        ensure!(
            r.school_id == school,
            "{} was registered for school {}, not {school}",
            r.pc_id,
            r.school_id
        );
        ensure!(!r.pc_id.trim().is_empty(), "a request has no PC name");
        if !r.fp.has_board_serial() {
            eprintln!(
                "warning: {} reports no motherboard serial, so its other hardware must not change",
                r.pc_id
            );
        }
        for o in known.iter().chain(&new[..i]) {
            ensure!(r.pc_id != o.pc_id, "two requests are for {}", r.pc_id);
            ensure!(
                r.public_key != o.public_key,
                "{} and {} have the same secret, so one was copied from the other; \
                 install HTK again on one of them",
                o.pc_id,
                r.pc_id
            );
            if o.fp.covers(&r.fp) {
                eprintln!(
                    "warning: {} and {} look like copies of one disk; check them before sending \
                     this licence",
                    o.pc_id, r.pc_id
                );
            }
        }
    }
    Ok(())
}

/// A licence as kept in the register: everything except the sealed PC entries.
pub struct Current {
    pub doc: Licence,
    pub code_key: Key,
}

pub struct IssueOptions<'a> {
    pub school: &'a str,
    pub packs: &'a [String],
    pub year: String,
    pub valid_until: i64,
    /// Settings to copy; ids, dates, packs and PCs are filled in here.
    pub base: Licence,
}

impl Office {
    pub fn add_school(&self, id: &str, name: &str) -> Result<()> {
        ensure!(
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "a school id may contain only letters, digits and dashes"
        );
        ensure!(!name.trim().is_empty(), "the school needs a name");
        let n = self
            .db
            .execute("INSERT OR IGNORE INTO schools(id, name) VALUES (?, ?)", (id, name.trim()))?;
        ensure!(n == 1, "school {id} already exists");
        Ok(())
    }

    fn school_name(&self, id: &str) -> Result<String> {
        self.db
            .query_row("SELECT name FROM schools WHERE id = ?", [id], |r| r.get(0))
            .optional()?
            .with_context(|| format!("school {id} is not in the register; use `school add`"))
    }

    /// The school's most recent licence.
    pub fn current(&self, school: &str) -> Result<Current> {
        self.school_name(school)?;
        let (doc, key): (Vec<u8>, [u8; 32]) = self
            .db
            .query_row(
                "SELECT doc, code_key FROM licences WHERE school = ? ORDER BY n DESC LIMIT 1",
                [school],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .with_context(|| format!("school {school} has no licence yet"))?;
        Ok(Current { doc: from_cbor(&doc)?, code_key: Key::from_bytes(key) })
    }

    fn save_doc(&self, doc: &Licence) -> Result<()> {
        let sql = "UPDATE licences SET doc = ? WHERE id = ?";
        self.db.execute(sql, params![&to_cbor(doc)[..], doc.licence_id])?;
        Ok(())
    }

    pub fn pcs(&self, licence: &str) -> Result<Vec<Request>> {
        let mut q = self.db.prepare("SELECT request FROM pcs WHERE licence = ? ORDER BY pc")?;
        let rows = q.query_map([licence], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| Ok(Request::from_bytes(&b?)?)).collect()
    }

    fn save_pcs(&self, licence: &str, reqs: &[Request]) -> Result<()> {
        for r in reqs {
            self.db.execute(
                "INSERT OR REPLACE INTO pcs(licence, pc, request) VALUES (?, ?, ?)",
                params![licence, r.pc_id, r.to_bytes()],
            )?;
        }
        Ok(())
    }

    fn has_year(&self, school: &str, year: &str) -> Result<bool> {
        let sql = "SELECT EXISTS(SELECT 1 FROM school_keys WHERE school = ? AND year = ?)";
        Ok(self.db.query_row(sql, (school, year), |r| r.get(0))?)
    }

    fn ensure_year(&self, school: &str, year: &str) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO school_keys(school, year, key) VALUES (?, ?, ?)",
            params![school, year, Key::random().expose()],
        )?;
        Ok(())
    }

    fn check_packs(&self, packs: &[String]) -> Result<()> {
        for p in packs {
            let sql = "SELECT EXISTS(SELECT 1 FROM packs WHERE name = ?)";
            let found: bool = self.db.query_row(sql, [p], |r| r.get(0))?;
            ensure!(found, "pack {p} does not exist; use `pack create`");
        }
        Ok(())
    }

    /// The licence's packs and all of the school's yearly keys, so old work stays readable.
    fn bundle(&self, cur: &Current) -> Result<KeyBundle> {
        let doc = &cur.doc;
        let mut keys = BTreeMap::new();
        for p in &doc.packs {
            let sql = "SELECT key FROM packs WHERE name = ?";
            let k: [u8; 32] = self.db.query_row(sql, [p], |r| r.get(0))?;
            keys.insert(pack_key_id(p), Key::from_bytes(k));
        }
        let mut q = self.db.prepare("SELECT year, key FROM school_keys WHERE school = ?")?;
        let mut rows = q.query([&doc.school_id])?;
        while let Some(r) = rows.next()? {
            let year: String = r.get(0)?;
            keys.insert(school_key_id(&doc.school_id, &year), Key::from_bytes(r.get(1)?));
        }
        let write_key = school_key_id(&doc.school_id, &doc.academic_year);
        ensure!(keys.contains_key(&write_key), "the register has no key for this school year");
        Ok(KeyBundle { keys, write_key, code_key: cur.code_key.clone() })
    }

    fn seal_for(&self, cur: &Current, reqs: &[Request]) -> Result<Vec<PcEntry>> {
        let bundle = self.bundle(cur)?;
        let seal = |r| Ok(PcEntry::seal(r, &cur.doc.licence_id, &bundle)?);
        reqs.iter().map(seal).collect()
    }

    pub fn issue(&self, o: IssueOptions, reqs: &[Request], now: i64) -> Result<(Licence, Vec<u8>)> {
        let school_name = self.school_name(o.school)?;
        check_requests(o.school, &[], reqs)?;
        ensure!(!o.packs.is_empty(), "name at least one pack");
        self.check_packs(o.packs)?;
        ensure!(o.valid_until > now, "the licence would already have ended");
        check_count(reqs.len(), o.base.max_pcs)?;
        self.ensure_year(o.school, &o.year)?;
        let doc = Licence {
            licence_id: uuid::Uuid::new_v4().to_string(),
            school_id: o.school.into(),
            school_name,
            academic_year: o.year,
            issued_at: now,
            valid_from: now,
            valid_until: o.valid_until,
            packs: o.packs.to_vec(),
            pcs: vec![],
            ..o.base
        };
        let cur = Current { doc, code_key: Key::random() };
        self.db.execute(
            "INSERT INTO licences(id, school, doc, code_key) VALUES (?, ?, ?, ?)",
            params![cur.doc.licence_id, o.school, &to_cbor(&cur.doc)[..], cur.code_key.expose()],
        )?;
        self.save_pcs(&cur.doc.licence_id, reqs)?;
        self.sign_licence(&cur, reqs)
    }

    fn sign_licence(&self, cur: &Current, reqs: &[Request]) -> Result<(Licence, Vec<u8>)> {
        let doc = Licence { pcs: self.seal_for(cur, reqs)?, ..cur.doc.clone() };
        let bytes = sign(&doc, &self.signing);
        Ok((doc, bytes))
    }

    /// An add-on licence: same licence id and code key, but only the new PCs.
    pub fn add_pcs(
        &self,
        school: &str,
        reqs: &[Request],
        replace: bool,
        max_pcs: Option<u32>,
        now: i64,
    ) -> Result<(Licence, Vec<u8>)> {
        let mut cur = self.current(school)?;
        ensure!(cur.doc.valid_until > now, "the licence has ended; renew it first");
        let mut known = self.pcs(&cur.doc.licence_id)?;
        if replace {
            known.retain(|k| !reqs.iter().any(|r| r.pc_id == k.pc_id));
        } else if let Some(k) = known.iter().find(|k| reqs.iter().any(|r| r.pc_id == k.pc_id)) {
            bail!("{} is already registered; add --replace if the PC was replaced", k.pc_id);
        }
        check_requests(school, &known, reqs)?;
        cur.doc.max_pcs = max_pcs.unwrap_or(cur.doc.max_pcs);
        check_count(known.len() + reqs.len(), cur.doc.max_pcs)?;
        self.save_pcs(&cur.doc.licence_id, reqs)?;
        self.save_doc(&cur.doc)?;
        cur.doc.issued_at = now;
        self.sign_licence(&cur, reqs)
    }

    /// Returns the renewal file and one typed code that works on every PC.
    pub fn renew(
        &self,
        school: &str,
        months: i64,
        new_key: bool,
        year: Option<String>,
        packs: &[String],
        now: i64,
    ) -> Result<(i64, Vec<u8>, String)> {
        let mut cur = self.current(school)?;
        // Early renewals add to the time left; late ones count from today.
        let start = cur.doc.valid_until.max(now);
        // Whole days, so that the file and the typed code give the same date.
        let until = round_up_to_midnight(date::add_months(start, months));
        if new_key {
            let year = year.unwrap_or_else(|| academic_year(start));
            ensure!(
                !self.has_year(school, &year)?,
                "{school} already has a key for {year}; name the new school year with --year"
            );
            self.ensure_year(school, &year)?;
            cur.doc.academic_year = year;
        } else {
            ensure!(year.is_none(), "--year is only used with --new-school-key");
        }
        self.check_packs(packs)?;
        for p in packs {
            if !cur.doc.packs.contains(p) {
                cur.doc.packs.push(p.clone());
            }
        }
        cur.doc.valid_until = until;
        self.save_doc(&cur.doc)?;
        let reqs = self.pcs(&cur.doc.licence_id)?;
        let doc = Renewal {
            v: 1,
            licence_id: cur.doc.licence_id.clone(),
            issued_at: now,
            valid_until: until,
            pcs: self.seal_for(&cur, &reqs)?,
        };
        let code = Code { kind: CodeKind::Renew, day: until / DAY - 1, nonce: 0 };
        let code = self.new_code(&cur, "", now, |nonce| Ok(Code { nonce, ..code }))?;
        Ok((until, sign(&doc, &self.signing), code))
    }

    /// A code with a number not used before, because every PC accepts each number once.
    fn new_code(
        &self,
        cur: &Current,
        pc: &str,
        now: i64,
        make: impl Fn(u16) -> htk::Result<Code>,
    ) -> Result<String> {
        for _ in 0..10_000 {
            let code = make(u16::from_le_bytes(random()))?;
            let n = self.db.execute(
                "INSERT OR IGNORE INTO codes(licence, kind, pc, nonce, issued)
                 VALUES (?, ?, ?, ?, ?)",
                params![cur.doc.licence_id, code.kind as u8, pc, code.nonce, now],
            )?;
            if n == 1 {
                return Ok(code.encode(&cur.doc.licence_id, pc, &cur.code_key)?);
            }
        }
        bail!("no unused codes are left for this licence; issue a new licence")
    }

    /// A code for one PC. `usb_minutes` applies to USB codes only.
    pub fn pc_code(
        &self,
        school: &str,
        pc: &str,
        kind: CodeKind,
        usb_minutes: u16,
        now: i64,
    ) -> Result<String> {
        let cur = self.current(school)?;
        let known = self.pcs(&cur.doc.licence_id)?;
        ensure!(known.iter().any(|r| r.pc_id == pc), "{pc} is not registered for {school}");
        let day = now / DAY;
        self.new_code(&cur, pc, now, |nonce| match kind {
            CodeKind::Usb => Code::usb(day, usb_minutes, nonce),
            _ => Ok(Code { kind, day, nonce }),
        })
    }

    /// Any stored key by id, for checking a leaked file.
    pub fn find_key(&self, id: &[u8; 16]) -> Result<Option<(String, Key)>> {
        let mut q = self.db.prepare("SELECT name, key FROM packs")?;
        let mut rows = q.query([])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            if pack_key_id(&name) == *id {
                return Ok(Some((format!("pack {name}"), Key::from_bytes(r.get(1)?))));
            }
        }
        let mut q = self.db.prepare("SELECT school, year, key FROM school_keys")?;
        let mut rows = q.query([])?;
        while let Some(r) = rows.next()? {
            let (school, year): (String, String) = (r.get(0)?, r.get(1)?);
            if school_key_id(&school, &year) == *id {
                let what = format!("student work of school {school}, {year}");
                return Ok(Some((what, Key::from_bytes(r.get(2)?))));
            }
        }
        Ok(None)
    }

    /// Every request ever registered for a PC, newest licence first.
    pub fn requests_for(&self, school: &str, pc: &str) -> Result<Vec<Request>> {
        let mut q = self.db.prepare(
            "SELECT request FROM pcs JOIN licences l ON l.id = licence
             WHERE l.school = ? AND pc = ? ORDER BY l.n DESC",
        )?;
        let rows = q.query_map([school, pc], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| Ok(Request::from_bytes(&b?)?)).collect()
    }
}

fn check_count(n: usize, max: u32) -> Result<()> {
    ensure!(n <= max as usize, "{n} PCs, but the licence allows {max}; see --max-pcs");
    Ok(())
}
