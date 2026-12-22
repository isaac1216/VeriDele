//! In-process C ABI. Handles are monotonic registry IDs, never raw
//! Rust pointers. The caller must provide valid readable/writable C buffers.
pub mod v10;
use crate::{schnorr::KeyPair, Error, Result};
use std::{
    collections::HashMap,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, Mutex, OnceLock},
};
enum Object {
    Domain10(crate::v10::Domain),
    Holder10(Box<Mutex<crate::v10::Credential>>),
    Verifier10(Box<crate::v10::GatewayVerifier>),
    Ack10(crate::v10::Admission),
    Key(KeyPair),
    Blob(Vec<u8>),
}
struct Registry {
    next: u64,
    items: HashMap<u64, Arc<Object>>,
}
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            next: 1,
            items: HashMap::new(),
        })
    })
}
fn put(o: Object) -> Result<u64> {
    let mut r = registry().lock().map_err(|_| Error::Poisoned)?;
    let id = r.next;
    r.next = r.next.checked_add(1).ok_or(Error::State)?;
    r.items.insert(id, Arc::new(o));
    Ok(id)
}
fn get(id: u64) -> Result<Arc<Object>> {
    registry()
        .lock()
        .map_err(|_| Error::Poisoned)?
        .items
        .get(&id)
        .cloned()
        .ok_or(Error::State)
}
fn code(e: Error) -> i32 {
    match e {
        Error::Encoding => -1,
        Error::Point => -2,
        Error::Key => -3,
        Error::Signature => -4,
        Error::RangeProof => -5,
        Error::Policy => -6,
        Error::Domain => -7,
        Error::Trust => -8,
        Error::Time => -9,
        Error::Depth => -10,
        Error::State => -11,
        Error::Tool => -12,
        Error::Poisoned => -13,
    }
}
fn boundary(f: impl FnOnce() -> Result<()>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => code(e),
        Err(_) => -999,
    }
}
unsafe fn bytes<'a>(p: *const u8, n: usize) -> Result<&'a [u8]> {
    if p.is_null() || n > 16 * 1024 * 1024 {
        return Err(Error::Encoding);
    }
    Ok(unsafe { std::slice::from_raw_parts(p, n) })
}
unsafe fn write<T: Copy>(p: *mut T, v: T) -> Result<()> {
    if p.is_null() {
        return Err(Error::Encoding);
    }
    unsafe { p.write(v) };
    Ok(())
}
fn key(o: &Object) -> Result<&KeyPair> {
    if let Object::Key(k) = o {
        Ok(k)
    } else {
        Err(Error::State)
    }
}
#[no_mangle]
pub extern "C" fn vd_release(handle: u64) -> i32 {
    boundary(|| {
        registry()
            .lock()
            .map_err(|_| Error::Poisoned)?
            .items
            .remove(&handle)
            .ok_or(Error::State)?;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_public_key(handle: u64, out: *mut u8) -> i32 {
    boundary(|| {
        if out.is_null() {
            return Err(Error::Encoding);
        }
        let obj = get(handle)?;
        let k = key(&obj)?;
        unsafe { std::ptr::copy_nonoverlapping(k.public.as_ptr(), out, 32) };
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_blob_len(blob: u64, out: *mut usize) -> i32 {
    boundary(|| {
        let obj = get(blob)?;
        let b = if let Object::Blob(b) = &*obj {
            b
        } else {
            return Err(Error::State);
        };
        unsafe { write(out, b.len()) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_blob_copy(blob: u64, out: *mut u8, capacity: usize) -> i32 {
    boundary(|| {
        let obj = get(blob)?;
        let b = if let Object::Blob(b) = &*obj {
            b
        } else {
            return Err(Error::State);
        };
        if out.is_null() || capacity < b.len() {
            return Err(Error::Encoding);
        }
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
        Ok(())
    })
}
