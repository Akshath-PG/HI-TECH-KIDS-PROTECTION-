//! HiTech Kids vault library.
//!
//! No network access anywhere. Apart from [`windows`], the library does not touch
//! the disk or the clock either: callers pass in bytes and the current time.

pub mod crypto;
pub mod date;
pub mod error;
pub mod eventlog;
pub mod ffi;
pub mod fingerprint;
pub mod format;
pub mod licence;
pub mod manifest;
pub mod shortcode;
pub mod vault;
#[cfg(windows)]
pub mod windows;

pub use crypto::Key;
pub use error::{HtkError, Result};
pub use vault::{Status, Vault};
