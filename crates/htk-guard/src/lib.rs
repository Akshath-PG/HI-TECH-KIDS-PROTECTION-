//! HTK Guard. [`guard`] holds all the rules and runs anywhere; the Windows parts
//! (service, pipe, permissions, USB) only connect it to the system.

pub mod guard;
pub mod paths;
pub mod store;
#[cfg(windows)]
pub mod win;
