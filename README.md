# HiTech Kids Lab Protection Suite

Keeps HiTech Kids templates and student work encrypted, and usable only on licensed lab
PCs until the licence ends. Everything works offline.

| Milestone | State |
|---|---|
| M0 Repo and CI | Done |
| M1 libhtk core | Done, see below |
| M2 Office Tool | Done, except the test pack from the real Class 6 templates |
| M3 Guard, M4–M9 | Not started |

## What is here

- `crates/libhtk`: `.htk` files, licences, renewals, typed codes, PC fingerprint, clock lock.
  C header in `include/htk.h`.
- `crates/htk-office`: the office command-line tool, see `docs/office-guide.md`.
- `bindings/python`, `bindings/node`: wrappers around libhtk.
- `fuzz`: fuzz targets for the header, licence and renewal parsers.
- `ci`: scripts used by GitHub Actions; they also run locally.
- `DECISIONS.md`: choices the specification left open, and where we differ from it.

## Build and test

Needs Rust 1.95 or newer, plus Python 3 and Node 18+ for the binding tests.

```sh
cargo test --workspace
cargo test --release -p libhtk --test format -- --ignored   # 2 GiB streaming test
ci/test-bindings.sh
ci/check-no-network.sh
cargo +nightly fuzz run header                              # or licence, renewal
```

After changing `src/ffi.rs`, regenerate the header:

```sh
cbindgen --config crates/libhtk/cbindgen.toml --output crates/libhtk/include/htk.h crates/libhtk/src/ffi.rs
```

Release builds set `HTK_MASTER_PUBKEY` to the 64-digit public key from the Office Tool.

**Never commit a private key, a licence, or a real template.** Tests create throwaway keys.
