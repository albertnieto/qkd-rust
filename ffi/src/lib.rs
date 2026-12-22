//! C interface to qkd-rust; see `include/qkd.h`. All `unsafe` code of the
//! project is here: turning C pointers into slices.

use qkd_rust::error::Error;
use qkd_rust::protocol::{abort_frame, Alice, AliceData, Auth, Bob, BobData, Config, Outcome, MAX_FRAME, MAX_PULSES};
use qkd_rust::psk::Pool;
use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Memory handed to C.
#[repr(C)]
pub struct Buf {
    data: *mut u8,
    len: usize,
}

/// One side of a session.
pub enum Party {
    /// Sender.
    Alice(Box<Alice>),
    /// Receiver.
    Bob(Box<Bob>),
}

fn give(out: *mut Buf, v: Vec<u8>) {
    if out.is_null() {
        return;
    }
    let b = v.into_boxed_slice();
    let len = b.len();
    let data = Box::into_raw(b).cast::<u8>();
    // SAFETY: `out` is not null and the caller provides a valid Buf.
    unsafe { out.write(Buf { data, len }) };
}

/// # Safety
/// `p` must be null (only with `len == 0`) or point to `len` readable bytes.
unsafe fn slice<'a>(p: *const u8, len: usize, limit: usize) -> Result<&'a [u8], Error> {
    if len > limit || (p.is_null() && len > 0) {
        return Err(Error::Invalid("bad buffer".into()));
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: checked above; the caller guarantees the size.
    Ok(unsafe { std::slice::from_raw_parts(p, len) })
}

/// # Safety
/// `path` must be null or a NUL-terminated string.
unsafe fn auth(path: *const c_char) -> Result<Auth, Error> {
    if path.is_null() {
        return Ok(Auth::Insecure);
    }
    // SAFETY: not null, NUL-terminated by contract.
    let path = unsafe { CStr::from_ptr(path) }
        .to_str()
        .map_err(|_| Error::Invalid("path is not UTF-8".into()))?;
    Ok(Auth::Psk(Pool::load(std::path::Path::new(path))?))
}

fn config(json: &[u8]) -> Result<Config, Error> {
    serde_json::from_slice(json).map_err(|e| Error::Invalid(format!("config: {e}")))
}

fn create(err: *mut Buf, make: impl FnOnce() -> Result<Party, Error>) -> *mut Party {
    match catch_unwind(AssertUnwindSafe(make)) {
        Ok(Ok(p)) => Box::into_raw(Box::new(p)),
        Ok(Err(e)) => {
            give(err, e.to_string().into_bytes());
            std::ptr::null_mut()
        }
        Err(_) => {
            give(err, b"internal error".to_vec());
            std::ptr::null_mut()
        }
    }
}

/// See `qkd.h`.
///
/// # Safety
/// Pointers must be valid for the given lengths.
#[no_mangle]
pub unsafe extern "C" fn qkd_alice_new(
    config_json: *const u8,
    config_len: usize,
    pool_path: *const c_char,
    bits: *const u8,
    bases: *const u8,
    intensities: *const u8,
    pulses: usize,
    err: *mut Buf,
) -> *mut Party {
    create(err, || {
        // SAFETY: forwarded from this function's contract.
        unsafe {
            let cfg = config(slice(config_json, config_len, MAX_FRAME)?)?;
            let data = AliceData {
                bits: slice(bits, pulses, MAX_PULSES)?.to_vec(),
                bases: slice(bases, pulses, MAX_PULSES)?.to_vec(),
                detected: Vec::new(),
                intensities: if intensities.is_null() {
                    Vec::new()
                } else {
                    slice(intensities, pulses, MAX_PULSES)?.to_vec()
                },
            };
            Ok(Party::Alice(Box::new(Alice::new(cfg, auth(pool_path)?, data)?)))
        }
    })
}

/// See `qkd.h`.
///
/// # Safety
/// Pointers must be valid for the given lengths.
#[no_mangle]
pub unsafe extern "C" fn qkd_alice_new_bbm92(
    config_json: *const u8,
    config_len: usize,
    pool_path: *const c_char,
    detected: *const u8,
    bases: *const u8,
    bits: *const u8,
    slots: usize,
    err: *mut Buf,
) -> *mut Party {
    create(err, || {
        // SAFETY: forwarded from this function's contract.
        unsafe {
            let cfg = config(slice(config_json, config_len, MAX_FRAME)?)?;
            let data = AliceData {
                bits: slice(bits, slots, MAX_PULSES)?.to_vec(),
                bases: slice(bases, slots, MAX_PULSES)?.to_vec(),
                detected: slice(detected, slots, MAX_PULSES)?.to_vec(),
                intensities: Vec::new(),
            };
            Ok(Party::Alice(Box::new(Alice::new(cfg, auth(pool_path)?, data)?)))
        }
    })
}

/// See `qkd.h`.
///
/// # Safety
/// Pointers must be valid for the given lengths.
#[no_mangle]
pub unsafe extern "C" fn qkd_bob_new(
    config_json: *const u8,
    config_len: usize,
    pool_path: *const c_char,
    detected: *const u8,
    bases: *const u8,
    bits: *const u8,
    slots: usize,
    err: *mut Buf,
) -> *mut Party {
    create(err, || {
        // SAFETY: forwarded from this function's contract.
        unsafe {
            let cfg = config(slice(config_json, config_len, MAX_FRAME)?)?;
            let data = BobData {
                detected: slice(detected, slots, MAX_PULSES)?.to_vec(),
                bases: slice(bases, slots, MAX_PULSES)?.to_vec(),
                bits: slice(bits, slots, MAX_PULSES)?.to_vec(),
            };
            Ok(Party::Bob(Box::new(Bob::new(cfg, auth(pool_path)?, data)?)))
        }
    })
}

fn framed(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in frames {
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn reply(out: *mut Buf, err: *mut Buf, step: impl FnOnce() -> Result<Vec<Vec<u8>>, Error>) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(step)).unwrap_or_else(|_| Err(Error::Protocol("internal error".into())));
    match result {
        Ok(frames) => {
            give(out, framed(&frames));
            0
        }
        Err(e) => {
            let tell = if matches!(e, Error::PeerAborted(_)) {
                Vec::new()
            } else {
                vec![abort_frame(&e)]
            };
            give(out, framed(&tell));
            give(err, e.to_string().into_bytes());
            1
        }
    }
}

/// See `qkd.h`.
///
/// # Safety
/// `party` must come from `qkd_alice_new` and not be freed.
#[no_mangle]
pub unsafe extern "C" fn qkd_start(party: *mut Party, out: *mut Buf, err: *mut Buf) -> c_int {
    // SAFETY: valid and not shared by contract.
    let party = unsafe { party.as_mut() };
    reply(out, err, || match party {
        Some(Party::Alice(a)) => a.start(),
        _ => Err(Error::Invalid("only Alice starts".into())),
    })
}

/// See `qkd.h`.
///
/// # Safety
/// `party` must be live, `frame` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qkd_handle(
    party: *mut Party,
    frame: *const u8,
    len: usize,
    out: *mut Buf,
    err: *mut Buf,
) -> c_int {
    // SAFETY: valid and not shared by contract.
    let (party, frame) = unsafe { (party.as_mut(), slice(frame, len, MAX_FRAME)) };
    reply(out, err, || match party {
        Some(Party::Alice(a)) => a.handle(frame?),
        Some(Party::Bob(b)) => b.handle(frame?),
        None => Err(Error::Invalid("no session".into())),
    })
}

fn stats(o: &Outcome) -> Vec<u8> {
    let s = &o.stats;
    serde_json::json!({
        "pulses": s.pulses, "detected": s.detected, "key_bits": s.key_bits, "test_bits": s.test_bits,
        "test_errors": s.test_errors, "qber": s.qber, "single_photons": s.single_photons,
        "phase_error": s.phase_error, "leak_budget": s.leak_budget, "leaked": s.leaked,
        "corrected": s.corrected, "check_bits": s.check_bits, "check_errors": s.check_errors, "secret_bits": s.secret_bits, "authenticated": s.authenticated,
    })
    .to_string()
    .into_bytes()
}

/// See `qkd.h`.
///
/// # Safety
/// `party` must be live.
#[no_mangle]
pub unsafe extern "C" fn qkd_outcome(party: *const Party, key: *mut Buf, stats_json: *mut Buf) -> c_int {
    // SAFETY: valid by contract.
    let outcome = match unsafe { party.as_ref() } {
        Some(Party::Alice(a)) => a.outcome(),
        Some(Party::Bob(b)) => b.outcome(),
        None => None,
    };
    match outcome {
        Some(o) => {
            give(key, o.key.clone());
            give(stats_json, stats(o));
            1
        }
        None => 0,
    }
}

/// See `qkd.h`.
///
/// # Safety
/// `party` must come from this library and not be used again.
#[no_mangle]
pub unsafe extern "C" fn qkd_party_free(party: *mut Party) {
    if !party.is_null() {
        // SAFETY: made by Box::into_raw, freed once by contract.
        drop(unsafe { Box::from_raw(party) });
    }
}

/// See `qkd.h`.
///
/// # Safety
/// `buf` must come from this library and not be used again.
#[no_mangle]
pub unsafe extern "C" fn qkd_buf_free(buf: Buf) {
    if !buf.data.is_null() {
        // SAFETY: made from a boxed slice of this length, freed once.
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(buf.data, buf.len)) });
    }
}
