//! Stands in for a protected program until the real ones exist (M4): it opens and
//! saves `.htk` files through Guard. For tests only.

#[cfg(windows)]
fn main() {
    use std::process::exit;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = || -> Result<(), Box<dyn std::error::Error>> {
        let mut guard = htk_client::connect()?;
        match args[..] {
            ["open", file] => {
                let text = guard.decrypt(&std::fs::read(file)?)?;
                println!("{}", String::from_utf8_lossy(&text));
            }
            ["save", path, text] => guard.save(path, "text/plain", text.as_bytes())?,
            _ => return Err("use: demo_program open <file> | save <path> <text>".into()),
        }
        Ok(())
    };
    if let Err(e) = run() {
        eprintln!("{e}");
        exit(1);
    }
}

#[cfg(not(windows))]
fn main() {}
