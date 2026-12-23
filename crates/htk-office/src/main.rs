//! HiTech Kids Office Tool. Runs offline on one secure office PC.

mod audit;
mod licences;
mod packs;
mod store;

use anyhow::{ensure, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use htk::crypto::hash_parts;
use htk::date;
use htk::format::{decrypt_stream, Header, Kind};
use htk::licence::{sign, Licence, PrintPolicy, UsbPolicy, DEFAULT_GRACE_DAYS, DEFAULT_MONTHS};
use htk::manifest::{hash_reader, Manifest};
use htk::shortcode::CodeKind;
use licences::{academic_year, read_requests, IssueOptions};
use std::fs::{self, File};
use std::io::{BufReader, Seek};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use store::{write_atomic, Office};

const PROGRAMS: &str = "wordcraft,gridcraft,deckcraft,thonny,blocks";

#[derive(Parser)]
#[command(name = "htk-office", version, about = "HiTech Kids Office Tool")]
struct Cli {
    /// Folder with the master key and the register [default: "HTK Office" in your user folder]
    #[arg(long, global = true, env = "HTK_OFFICE_HOME")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the master key and an empty register
    InitMaster,
    /// Template packs
    #[command(subcommand)]
    Pack(PackCmd),
    /// Schools in the register
    #[command(subcommand)]
    School(SchoolCmd),
    /// Licences for a school's PCs
    #[command(subcommand)]
    Licence(LicenceCmd),
    /// Extend a school's licence: writes renewal.htkn and prints a typed code
    Renew(RenewArgs),
    /// Print a code that clears a clock lock on one PC
    Unlock {
        #[arg(long)]
        school: String,
        #[arg(long)]
        pc: String,
        #[arg(long, value_enum)]
        reason: Reason,
    },
    /// Print a code that allows pen drives on one PC for a while
    UsbUnlock {
        #[arg(long)]
        school: String,
        #[arg(long)]
        pc: String,
        /// 5 to 160, in steps of 5
        #[arg(long, default_value_t = 30)]
        minutes: u16,
    },
    /// Print a code that lets one PC's teacher PIN be replaced
    PinReset {
        #[arg(long)]
        school: String,
        #[arg(long)]
        pc: String,
    },
    /// Sign the list of protected programs that Guard will trust
    Programs {
        /// A program id and its .exe, such as wordcraft=C:\build\wordcraft.exe; repeatable
        #[arg(long = "program", required = true, value_name = "ID=EXE")]
        programs: Vec<String>,
        /// Where to write programs.htkm
        #[arg(long)]
        out: PathBuf,
    },
    /// Show where a .htk file came from
    Inspect {
        file: PathBuf,
        /// Also check with the register's keys that the details are genuine
        #[arg(long)]
        verify: bool,
    },
    /// Check and print the event logs from a school
    Audit { folder: PathBuf },
}

#[derive(Subcommand)]
enum PackCmd {
    /// Encrypt a folder of templates
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        src: PathBuf,
        /// New folder for the encrypted files [default: packs/<name> in the office folder]
        #[arg(long)]
        out: Option<PathBuf>,
        /// Encrypt an existing pack again with the same key, after changing templates
        #[arg(long)]
        update: bool,
    },
}

#[derive(Subcommand)]
enum SchoolCmd {
    /// Add a school
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
    },
}

#[derive(Subcommand)]
enum LicenceCmd {
    /// Issue licence.htkl for all of a school's PCs
    Issue(IssueArgs),
    /// Issue an add-on licence for extra or replaced PCs
    Addpc {
        #[arg(long)]
        school: String,
        /// Folder with only the new PCs' request files
        #[arg(long)]
        requests: PathBuf,
        /// Allow a new request for a PC name that is already registered
        #[arg(long)]
        replace: bool,
        /// Raise the number of PCs the licence allows
        #[arg(long)]
        max_pcs: Option<u32>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Args)]
struct IssueArgs {
    #[arg(long)]
    school: String,
    /// Folder with the request files, one subfolder per PC if the names clash
    #[arg(long)]
    requests: PathBuf,
    #[arg(long, value_delimiter = ',', required = true)]
    packs: Vec<String>,
    #[arg(long, default_value_t = DEFAULT_MONTHS, value_parser = clap::value_parser!(i64).range(1..=60))]
    months: i64,
    /// Exact end date (YYYY-MM-DD, UTC) instead of --months
    #[arg(long, conflicts_with = "months")]
    until: Option<String>,
    #[arg(long, default_value_t = DEFAULT_GRACE_DAYS)]
    grace_days: u32,
    /// School year such as 2026-27 [default: from today's date]
    #[arg(long)]
    year: Option<String>,
    #[arg(long, value_delimiter = ',', default_value = PROGRAMS)]
    programs: Vec<String>,
    #[arg(long, value_enum, default_value = "watermark")]
    print: Print,
    #[arg(long, value_enum, default_value = "block-storage")]
    usb: Usb,
    #[arg(long, default_value_t = 40)]
    max_pcs: u32,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct RenewArgs {
    #[arg(long)]
    school: String,
    #[arg(long, default_value_t = DEFAULT_MONTHS, value_parser = clap::value_parser!(i64).range(1..=60))]
    months: i64,
    /// Encrypt new student work with a new key; old work stays readable
    #[arg(long)]
    new_school_key: bool,
    /// The new school year, with --new-school-key [default: from the renewal's start]
    #[arg(long)]
    year: Option<String>,
    /// Packs to add
    #[arg(long, value_delimiter = ',')]
    packs: Vec<String>,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Reason {
    Clock,
}

#[derive(Clone, Copy, ValueEnum)]
enum Print {
    Deny,
    Watermark,
    Allow,
}

#[derive(Clone, Copy, ValueEnum)]
enum Usb {
    Allow,
    BlockStorage,
}

fn now() -> Result<i64> {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    ensure!(t > date::parse("2026-01-01")?, "this PC's date is wrong; correct it first");
    Ok(t)
}

/// Where an issued file goes. Never overwrites: each issue gets its own folder.
fn output(home: &Path, out: Option<PathBuf>, school: &str, name: &str, t: i64) -> Result<PathBuf> {
    let path = out.unwrap_or_else(|| {
        let s = t % date::DAY;
        let time = format!("{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60);
        home.join("issued").join(school).join(format!("{}-{time}", date::format(t))).join(name)
    });
    ensure!(!path.exists(), "{} already exists", path.display());
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    Ok(path)
}

fn run(cli: Cli) -> Result<ExitCode> {
    let home = match cli.home {
        Some(h) => h,
        None => std::env::home_dir().context("no user folder; give --home")?.join("HTK Office"),
    };
    let t = now()?;
    match cli.cmd {
        Cmd::InitMaster => {
            let o = Office::init(&home)?;
            let pk = o.signing.verifying_key();
            let hex: String = pk.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
            let fp = hash_parts("htk-master-fingerprint-v1", &[pk.as_bytes()]);
            let fp: Vec<String> =
                fp[..16].chunks(2).map(|c| format!("{:02X}{:02X}", c[0], c[1])).collect();
            println!("Created the master key in {}", home.display());
            println!("Public key, for building libhtk:\n  HTK_MASTER_PUBKEY={hex}");
            println!("Fingerprint, for the office file:\n  {}", fp.join(" "));
            println!("Now copy master.key and register.htkdb to two encrypted USB drives.");
            println!("Without the key and its passphrase, no licence can ever be renewed.");
        }
        Cmd::Pack(PackCmd::Create { name, src, out, update }) => {
            ensure!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "a pack name may contain only letters, digits and dashes"
            );
            let o = Office::open(&home)?;
            let out = out.unwrap_or_else(|| home.join("packs").join(&name));
            packs::create(&o, &name, &src, &out, update, t)?;
        }
        Cmd::School(SchoolCmd::Add { id, name }) => {
            let o = Office::open(&home)?;
            o.add_school(&id, &name)?;
            o.note(t, &format!("school {id} added"))?;
            o.save()?;
            println!("Added {id}: {name}");
        }
        Cmd::Licence(LicenceCmd::Issue(a)) => {
            let mut reqs = vec![];
            read_requests(&a.requests, &mut reqs)?;
            let o = Office::open(&home)?;
            let valid_until = match &a.until {
                Some(d) => date::parse(d)?,
                None => date::add_months(t, a.months),
            };
            let base = Licence {
                v: 1,
                licence_id: String::new(),
                school_id: String::new(),
                school_name: String::new(),
                academic_year: String::new(),
                issued_at: 0,
                valid_from: 0,
                valid_until: 0,
                grace_days: a.grace_days,
                packs: vec![],
                allowed_programs: a.programs,
                print_policy: match a.print {
                    Print::Deny => PrintPolicy::Deny,
                    Print::Watermark => PrintPolicy::Watermark,
                    Print::Allow => PrintPolicy::Allow,
                },
                usb_policy: match a.usb {
                    Usb::Allow => UsbPolicy::Allow,
                    Usb::BlockStorage => UsbPolicy::BlockStorage,
                },
                pcs: vec![],
                max_pcs: a.max_pcs,
            };
            let opts = IssueOptions {
                school: &a.school,
                packs: &a.packs,
                year: a.year.unwrap_or_else(|| academic_year(t)),
                valid_until,
                base,
            };
            let (doc, bytes) = o.issue(opts, &reqs, t)?;
            finish_licence(&o, &home, a.out, &doc, &bytes, t)?;
        }
        Cmd::Licence(LicenceCmd::Addpc { school, requests, replace, max_pcs, out }) => {
            let mut reqs = vec![];
            read_requests(&requests, &mut reqs)?;
            let o = Office::open(&home)?;
            let (doc, bytes) = o.add_pcs(&school, &reqs, replace, max_pcs, t)?;
            finish_licence(&o, &home, out, &doc, &bytes, t)?;
            println!("Import it only on these PCs; the others keep their licence.");
        }
        Cmd::Renew(a) => {
            let o = Office::open(&home)?;
            let (until, bytes, code) =
                o.renew(&a.school, a.months, a.new_school_key, a.year, &a.packs, t)?;
            let path = output(&home, a.out, &a.school, "renewal.htkn", t)?;
            o.note(t, &format!("{} renewed until {}", a.school, date::format(until)))?;
            o.save()?;
            write_atomic(&path, &bytes)?;
            println!("Renewed until the start of {} (UTC)", date::format(until));
            println!("Renewal file: {}", path.display());
            println!("Typed code, once on each PC: {code}");
            if a.new_school_key || !a.packs.is_empty() {
                println!("The code only extends the date. New keys and packs need the file.");
            }
        }
        Cmd::Unlock { school, pc, reason: Reason::Clock } => {
            let o = Office::open(&home)?;
            let code = o.pc_code(&school, &pc, CodeKind::Unlock, 0, t)?;
            o.note(t, &format!("{school} {pc}: clock unlock code"))?;
            o.save()?;
            println!("Correct the date on {pc} first, then type this within 7 days:\n  {code}");
        }
        Cmd::UsbUnlock { school, pc, minutes } => {
            let o = Office::open(&home)?;
            let code = o.pc_code(&school, &pc, CodeKind::Usb, minutes, t)?;
            o.note(t, &format!("{school} {pc}: USB code, {minutes} minutes"))?;
            o.save()?;
            println!("Allows pen drives on {pc} for {minutes} minutes, within 7 days:\n  {code}");
        }
        Cmd::PinReset { school, pc } => {
            let o = Office::open(&home)?;
            let code = o.pc_code(&school, &pc, CodeKind::PinReset, 0, t)?;
            o.note(t, &format!("{school} {pc}: PIN reset code"))?;
            o.save()?;
            println!("Lets {pc} choose a new teacher PIN, within 7 days:\n  {code}");
        }
        Cmd::Programs { programs, out } => {
            let mut m = Manifest { v: 1, issued_at: t, programs: Default::default() };
            for p in &programs {
                let (id, exe) = p.split_once('=').context("use --program <id>=<exe>")?;
                ensure!(
                    PROGRAMS.split(',').any(|x| x == id),
                    "unknown program {id}; use one of {PROGRAMS}"
                );
                let f = File::open(exe).with_context(|| format!("cannot open {exe}"))?;
                let hash = hash_reader(&mut BufReader::new(f))?;
                ensure!(m.programs.insert(id.into(), hash).is_none(), "{id} is listed twice");
            }
            let o = Office::open(&home)?;
            write_atomic(&out, &sign(&m, &o.signing))?;
            println!("Signed {} programs: {}", m.programs.len(), out.display());
        }
        Cmd::Inspect { file, verify } => inspect(&home, &file, verify)?,
        Cmd::Audit { folder } => {
            let n = audit::run(&Office::open(&home)?, &folder)?;
            if n > 0 {
                println!("{n} problem(s) found");
                return Ok(ExitCode::from(2));
            }
            println!("All entries are genuine and in order");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn finish_licence(
    o: &Office,
    home: &Path,
    out: Option<PathBuf>,
    doc: &Licence,
    bytes: &[u8],
    t: i64,
) -> Result<()> {
    let path = output(home, out, &doc.school_id, "licence.htkl", t)?;
    let until = date::format(doc.valid_until);
    o.note(t, &format!("{}: licence for {} PCs until {until}", doc.school_id, doc.pcs.len()))?;
    // Register first: a licence the register does not know could never be renewed.
    o.save()?;
    write_atomic(&path, bytes)?;
    println!("Licence for {} PCs, valid until {until}: {}", doc.pcs.len(), path.display());
    Ok(())
}

fn inspect(home: &Path, file: &Path, verify: bool) -> Result<()> {
    let open = || File::open(file).with_context(|| format!("cannot open {}", file.display()));
    let mut f = BufReader::new(open()?);
    let (h, _) = Header::read(&mut f).with_context(|| format!("{}", file.display()))?;
    let show = |k: &str, v: &str| println!("{k:<10} {}", if v.is_empty() { "-" } else { v });
    let kind = match h.kind {
        Kind::Template => "template",
        Kind::Student => "student work",
    };
    show("Kind", kind);
    // Debug form escapes control characters: this text is untrusted.
    let text = |s: &str| s.escape_debug().to_string();
    show("Name", &text(&h.meta.orig_name));
    show("School", &text(&h.meta.school_id));
    show("PC", &text(&h.meta.pc_id));
    show("Watermark", &text(&h.meta.watermark_text));
    let created = i64::try_from(h.created).ok().filter(|t| *t < 253_402_300_800);
    show("Created", &created.map_or("unreadable".into(), date::format));
    show("File id", &uuid::Uuid::from_bytes(h.file_id).to_string());
    if !verify {
        println!("Not checked: add --verify to confirm that these details are genuine.");
        return Ok(());
    }
    let o = Office::open(home)?;
    let Some((what, key)) = o.find_key(&h.key_id)? else {
        anyhow::bail!("NOT CONFIRMED: no key in the register fits this file");
    };
    f.rewind()?;
    decrypt_stream(&mut f, &mut std::io::sink(), |_| Ok(key))
        .context("NOT GENUINE: the file is damaged or its details were changed")?;
    println!("Genuine: {what}");
    Ok(())
}

fn main() -> ExitCode {
    run(Cli::parse()).unwrap_or_else(|e| {
        eprintln!("error: {e:#}");
        ExitCode::FAILURE
    })
}
