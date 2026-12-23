//! C ABI. The header `include/htk.h` is generated from this file by cbindgen.
//!
//! Every fallible function returns NULL on success or a static error code such
//! as `"HTK_E_EXPIRED"`, which must not be freed. Strings are UTF-8. After any
//! call that changes the vault, store the result of `htk_vault_save`.
#![allow(clippy::missing_safety_doc)] // the contract above applies to all of them

use crate::crypto::Key;
use crate::error::{HtkError, Result};
use crate::fingerprint::Fingerprint;
use crate::format::Header;
use crate::vault::Vault;
use ed25519_dalek::VerifyingKey;
use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

pub struct HtkVault(Vault);

/// Owned bytes. Release with `htk_buffer_free`, which also wipes them.
#[repr(C)]
pub struct HtkBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl HtkBuffer {
    fn new(v: Vec<u8>) -> Self {
        let b = Box::leak(v.into_boxed_slice());
        HtkBuffer { data: b.as_mut_ptr(), len: b.len() }
    }
}

/// The four fingerprint values, as strings.
#[repr(C)]
pub struct HtkFingerprint {
    pub board_serial: *const c_char,
    pub volume_serial: *const c_char,
    pub machine_guid: *const c_char,
    pub cpu_id: *const c_char,
}

fn run(f: impl FnOnce() -> Result<()>) -> *const c_char {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => std::ptr::null(),
        Ok(Err(e)) => e.code_c().as_ptr(),
        Err(_) => c"HTK_E_INTERNAL".as_ptr(),
    }
}

fn null() -> HtkError {
    HtkError::Input("null pointer".into())
}

unsafe fn text<'a>(p: *const c_char) -> Result<&'a str> {
    if p.is_null() {
        return Err(null());
    }
    CStr::from_ptr(p).to_str().map_err(|_| HtkError::Input("not UTF-8".into()))
}

unsafe fn bytes<'a>(p: *const u8, len: usize) -> Result<&'a [u8]> {
    match (p.is_null(), len) {
        (_, 0) => Ok(&[]),
        (true, _) => Err(null()),
        _ => Ok(std::slice::from_raw_parts(p, len)),
    }
}

unsafe fn vault<'a>(p: *mut HtkVault) -> Result<&'a mut Vault> {
    p.as_mut().map(|v| &mut v.0).ok_or_else(null)
}

unsafe fn put<T>(out: *mut T, v: T) -> Result<()> {
    if out.is_null() {
        return Err(null());
    }
    out.write(v);
    Ok(())
}

unsafe fn identity(
    master: *const u8,
    secret: *const u8,
    fp: *const HtkFingerprint,
) -> Result<(VerifyingKey, Key, Fingerprint)> {
    let arr = |p| bytes(p, 32).map(|b| <[u8; 32]>::try_from(b).unwrap());
    let fp = fp.as_ref().ok_or_else(null)?;
    Ok((
        VerifyingKey::from_bytes(&arr(master)?).map_err(|_| HtkError::Signature)?,
        Key::from_bytes(arr(secret)?),
        Fingerprint::new(
            text(fp.board_serial)?,
            text(fp.volume_serial)?,
            text(fp.machine_guid)?,
            text(fp.cpu_id)?,
        ),
    ))
}

/// ABI version; changes when an existing function changes.
#[no_mangle]
pub extern "C" fn htk_abi_version() -> u32 {
    1
}

/// Wipe and release a buffer, leaving it empty.
#[no_mangle]
pub unsafe extern "C" fn htk_buffer_free(buf: *mut HtkBuffer) {
    if let Some(b) = buf.as_mut() {
        if !b.data.is_null() {
            let s = std::ptr::slice_from_raw_parts_mut(b.data, b.len);
            Box::from_raw(s).zeroize();
            b.data = std::ptr::null_mut();
            b.len = 0;
        }
    }
}

/// A newly installed PC. `master` and `secret` are 32 bytes each.
#[no_mangle]
pub unsafe extern "C" fn htk_vault_new(
    master: *const u8,
    secret: *const u8,
    fp: *const HtkFingerprint,
    pc_id: *const c_char,
    now: i64,
    out: *mut *mut HtkVault,
) -> *const c_char {
    run(|| {
        let (m, s, f) = identity(master, secret, fp)?;
        let v = Vault::new(m, s, f, text(pc_id)?, now);
        if out.is_null() {
            return Err(null());
        }
        put(out, Box::into_raw(Box::new(HtkVault(v))))
    })
}

/// Restore a vault from bytes made by `htk_vault_save`.
#[no_mangle]
pub unsafe extern "C" fn htk_vault_load(
    master: *const u8,
    secret: *const u8,
    fp: *const HtkFingerprint,
    state: *const u8,
    state_len: usize,
    out: *mut *mut HtkVault,
) -> *const c_char {
    run(|| {
        let (m, s, f) = identity(master, secret, fp)?;
        let v = Vault::load(m, s, f, bytes(state, state_len)?)?;
        if out.is_null() {
            return Err(null());
        }
        put(out, Box::into_raw(Box::new(HtkVault(v))))
    })
}

#[no_mangle]
pub unsafe extern "C" fn htk_vault_free(v: *mut HtkVault) {
    if !v.is_null() {
        drop(Box::from_raw(v));
    }
}

/// The encrypted state to store on disk.
#[no_mangle]
pub unsafe extern "C" fn htk_vault_save(v: *mut HtkVault, out: *mut HtkBuffer) -> *const c_char {
    run(|| put(out, HtkBuffer::new(vault(v)?.to_bytes())))
}

/// Record the time and write the status as JSON.
#[no_mangle]
pub unsafe extern "C" fn htk_vault_status(
    v: *mut HtkVault,
    now: i64,
    out: *mut HtkBuffer,
) -> *const c_char {
    run(|| put(out, HtkBuffer::new(vault(v)?.status_json(now).into())))
}

#[no_mangle]
pub unsafe extern "C" fn htk_vault_import_licence(
    v: *mut HtkVault,
    data: *const u8,
    len: usize,
    now: i64,
) -> *const c_char {
    run(|| vault(v)?.import_licence(bytes(data, len)?, now).map(drop))
}

#[no_mangle]
pub unsafe extern "C" fn htk_vault_import_renewal(
    v: *mut HtkVault,
    data: *const u8,
    len: usize,
    now: i64,
) -> *const c_char {
    run(|| vault(v)?.import_renewal(bytes(data, len)?, now).map(drop))
}

/// Redeem a typed code and write what it did as JSON.
#[no_mangle]
pub unsafe extern "C" fn htk_vault_redeem_code(
    v: *mut HtkVault,
    code: *const c_char,
    now: i64,
    out: *mut HtkBuffer,
) -> *const c_char {
    run(|| {
        let (v, code) = (vault(v)?, text(code)?);
        if out.is_null() {
            return Err(null()); // before the code is used up
        }
        let done = v.redeem_code(code, now)?;
        put(out, HtkBuffer::new(serde_json::to_vec(&done).expect("plain data")))
    })
}

/// Decrypt a whole `.htk` file to memory.
#[no_mangle]
pub unsafe extern "C" fn htk_vault_decrypt(
    v: *mut HtkVault,
    program: *const c_char,
    data: *const u8,
    len: usize,
    now: i64,
    out: *mut HtkBuffer,
) -> *const c_char {
    run(|| {
        let (_, plain) = vault(v)?.decrypt(text(program)?, bytes(data, len)?, now)?;
        // Copied at exact size, so shrinking cannot leave plaintext behind.
        put(out, HtkBuffer::new(plain.as_slice().to_vec()))
    })
}

/// Encrypt student work as a whole `.htk` file.
#[no_mangle]
pub unsafe extern "C" fn htk_vault_encrypt(
    v: *mut HtkVault,
    program: *const c_char,
    name: *const c_char,
    mime: *const c_char,
    data: *const u8,
    len: usize,
    now: i64,
    out: *mut HtkBuffer,
) -> *const c_char {
    run(|| {
        let plain = bytes(data, len)?;
        let file = vault(v)?.encrypt(text(program)?, text(name)?, text(mime)?, plain, now)?;
        put(out, HtkBuffer::new(file))
    })
}

/// Write a file's header as JSON. Needs no key, so nothing in it is verified.
#[no_mangle]
pub unsafe extern "C" fn htk_inspect(
    data: *const u8,
    len: usize,
    out: *mut HtkBuffer,
) -> *const c_char {
    run(|| {
        let (h, _) = Header::read(&mut bytes(data, len)?)?;
        put(out, HtkBuffer::new(h.to_json().into()))
    })
}
