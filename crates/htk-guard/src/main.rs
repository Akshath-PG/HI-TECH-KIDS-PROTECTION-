#[cfg(windows)]
fn main() -> std::process::ExitCode {
    htk_guard::win::cli::main()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("htk-guard runs on Windows only");
    std::process::exit(1);
}
