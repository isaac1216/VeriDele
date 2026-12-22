//! Paper protocol API. Handles share the existing release/key/blob registry.
//! All non-null pointers must refer to valid buffers of the specified length for
//! the duration of the call. Published C extractors must remain callable on
//! all threads until the domain and every dependent handle have been released.
use super::{boundary, bytes, get, key, put, write, Object};
use crate::{schnorr::KeyPair, v10::*, Bytes32, Error, Result};
use rand_core::OsRng;
use std::sync::Mutex;

type Extract = unsafe extern "C" fn(*const u8, usize, *mut u32, *mut u32, usize) -> i32;
fn domain(obj: &Object) -> Result<&Domain> {
    match obj {
        Object::Domain10(v) => Ok(v),
        _ => Err(Error::Domain),
    }
}
fn holder(obj: &Object) -> Result<std::sync::MutexGuard<'_, Credential>> {
    match obj {
        Object::Holder10(c) => c.lock().map_err(|_| Error::Poisoned),
        _ => Err(Error::State),
    }
}
fn gateway(obj: &Object) -> Result<&GatewayVerifier> {
    match obj {
        Object::Verifier10(g) => Ok(g),
        _ => Err(Error::State),
    }
}
unsafe fn read_policy(d: &Domain, b: *const u8, len: usize) -> Result<Policy> {
    let mut rd = crate::wire::Reader::new(unsafe { bytes(b, len) }?);
    let bits = rd.slice(d.tools.div_ceil(8))?;
    let tools = (0..d.tools)
        .map(|t| bits[t / 8] & (1 << (t % 8)) != 0)
        .collect();
    if d.tools % 8 != 0 && bits[bits.len() - 1] >> (d.tools % 8) != 0 {
        return Err(Error::Encoding);
    }
    let upper = (0..d.dimensions).map(|_| rd.u32()).collect::<Result<_>>()?;
    let p = Policy {
        tools,
        upper,
        quota: rd.u32()?,
        exp: rd.u32()?,
        depth: rd.u8()?,
    };
    rd.finish()?;
    Ok(p)
}
fn output(p: *mut u64) -> Result<()> {
    if p.is_null() {
        Err(Error::Encoding)
    } else {
        Ok(())
    }
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_publish(
    dom: *const u8,
    n: u32,
    l: u32,
    block: u32,
    max_quota: u32,
    map_height: u32,
    delta: u32,
    pk: *const u8,
    count: usize,
    used: *const u8,
    callback: Option<Extract>,
    out: *mut u64,
) -> i32 {
    unsafe {
        vd_tree_publish_versioned(
            dom, 1, n, l, block, max_quota, map_height, delta, pk, count, used, callback, out,
        )
    }
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_publish_versioned(
    dom: *const u8,
    version: u32,
    n: u32,
    l: u32,
    block: u32,
    max_quota: u32,
    map_height: u32,
    delta: u32,
    pk: *const u8,
    count: usize,
    used: *const u8,
    callback: Option<Extract>,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        output(out)?;
        let d = Domain::new(
            unsafe { bytes(dom, 16) }?.try_into().unwrap(),
            n as usize,
            l as usize,
        )?;
        let d = d.with_limits(
            block,
            max_quota,
            map_height.try_into().map_err(|_| Error::Domain)?,
            delta,
        )?;
        let cb = callback.ok_or(Error::Domain)?;
        let roots = unsafe { bytes(pk, count.checked_mul(32).ok_or(Error::Encoding)?) }?
            .chunks_exact(32)
            .map(|b| b.try_into().unwrap())
            .collect::<Vec<Bytes32>>();
        let masks = unsafe { bytes(used, d.tools) }?;
        let dim = d.dimensions;
        let d = d.publish_versioned(version, &roots, masks, move |req| {
            let mut tool = u32::MAX;
            let mut values = vec![0; dim];
            if unsafe { cb(req.as_ptr(), req.len(), &mut tool, values.as_mut_ptr(), dim) } != 0 {
                return Err(Error::Encoding);
            }
            Ok((tool, values))
        })?;
        initialize();
        unsafe { write(out, put(Object::Domain10(d))?) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_key(out: *mut u64) -> i32 {
    boundary(|| {
        output(out)?;
        unsafe { write(out, put(Object::Key(KeyPair::generate(&mut OsRng)))?) }
    })
}
#[repr(C)]
pub struct DomainGrant {
    pub domain: u64,
    pub policy: *const u8,
    pub len: usize,
}
unsafe fn grants(spec: *const DomainGrant, count: usize) -> Result<Vec<(Domain, Policy)>> {
    if spec.is_null() || !(1..=65536).contains(&count) {
        return Err(Error::Encoding);
    }
    unsafe { std::slice::from_raw_parts(spec, count) }
        .iter()
        .map(|g| {
            let rt = get(g.domain)?;
            let d = domain(&rt)?;
            Ok((d.clone(), unsafe { read_policy(d, g.policy, g.len) }?))
        })
        .collect()
}
fn receive(
    h: Handoff,
    ps: &[(Domain, Policy)],
    receiver: &KeyPair,
    issuer: &Bytes32,
) -> Result<u64> {
    let domains = ps.iter().map(|(d, _)| d.clone()).collect::<Vec<_>>();
    let c = h.accept_domains(&domains, receiver, issuer, &mut OsRng)?;
    put(Object::Holder10(Box::new(Mutex::new(c))))
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_authorize(
    issuer: u64,
    receiver: u64,
    sid_out: *mut u8,
    spec: *const DomainGrant,
    count: usize,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        output(out)?;
        let a = get(issuer)?;
        let r = get(receiver)?;
        let ps = unsafe { grants(spec, count) }?;
        if sid_out.is_null() {
            return Err(Error::Encoding);
        }
        let h = authorize(&ps, key(&a)?, &key(&r)?.public, &mut OsRng)?;
        let sid = h.sid();
        let handle = receive(h, &ps, key(&r)?, &key(&a)?.public)?;
        unsafe {
            std::ptr::copy_nonoverlapping(sid.as_ptr(), sid_out, 16);
            write(out, handle)
        }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_delegate(
    parent: u64,
    receiver: u64,
    issuer_pk: *const u8,
    spec: *const DomainGrant,
    count: usize,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        output(out)?;
        let a = get(parent)?;
        let r = get(receiver)?;
        let ps = unsafe { grants(spec, count) }?;
        let issuer = unsafe { bytes(issuer_pk, 32) }?.try_into().unwrap();
        let mut c = holder(&a)?;
        if c.issuer() != issuer {
            return Err(Error::Trust);
        }
        let h = c.delegate_domains(&key(&r)?.public, &ps, &mut OsRng)?;
        unsafe { write(out, receive(h, &ps, key(&r)?, &issuer)?) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_select_domain(c: u64, id: *const u8) -> i32 {
    boundary(|| holder(&*get(c)?)?.select_domain(unsafe { bytes(id, 16) }?.try_into().unwrap()))
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_pseudonym(c: u64, out: *mut u8) -> i32 {
    boundary(|| {
        if out.is_null() {
            return Err(Error::Encoding);
        }
        let k = holder(&*get(c)?)?.pseudonym();
        unsafe { std::ptr::copy_nonoverlapping(k.as_ptr(), out, 32) };
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_verifier(rt: u64, out: *mut u64) -> i32 {
    boundary(|| {
        output(out)?;
        let g = GatewayVerifier::from_domain(domain(&*get(rt)?)?.clone())?;
        unsafe { write(out, put(Object::Verifier10(Box::new(g)))?) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_prove(
    c: u64,
    req: *const u8,
    len: usize,
    ts: u32,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        output(out)?;
        let p = holder(&*get(c)?)?.present(unsafe { bytes(req, len) }?, ts, &mut OsRng)?;
        unsafe { write(out, put(Object::Blob(p.wire))?) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_verify(
    g: u64,
    first: u32,
    b: *const u8,
    n: usize,
    req: *const u8,
    len: usize,
    clock: Option<extern "C" fn() -> u32>,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        output(out)?;
        if first > 1 {
            return Err(Error::Encoding);
        }
        let now = clock.ok_or(Error::Time)?;
        let a = gateway(&*get(g)?)?.verify_wire(
            first == 1,
            unsafe { bytes(b, n) }?,
            unsafe { bytes(req, len) }?,
            || now(),
        )?;
        unsafe { write(out, put(Object::Ack10(a))?) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_confirmation(ack: u64, out: *mut u8) -> i32 {
    boundary(|| {
        if out.is_null() {
            return Err(Error::Encoding);
        }
        let obj = get(ack)?;
        let Object::Ack10(a) = &*obj else {
            return Err(Error::State);
        };
        unsafe {
            std::ptr::copy_nonoverlapping(a.bytes().as_ptr(), out, 36);
        }
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn vd_tree_confirm(c: u64, ack: u64) -> i32 {
    boundary(|| match &*get(ack)? {
        Object::Ack10(a) => holder(&*get(c)?)?.confirm(a),
        _ => Err(Error::State),
    })
}
#[no_mangle]
pub extern "C" fn vd_tree_abort(c: u64) -> i32 {
    boundary(|| {
        holder(&*get(c)?)?.abort();
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn vd_tree_revoke_root(
    issuer: u64,
    sid: *const u8,
    exp: u32,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        output(out)?;
        let a = get(issuer)?;
        let w = revoke_root(
            key(&a)?,
            unsafe { bytes(sid, 16) }?.try_into().unwrap(),
            exp,
            &mut OsRng,
        );
        unsafe { write(out, put(Object::Blob(w))?) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_revoke_child(c: u64, child: *const u8, out: *mut u64) -> i32 {
    boundary(|| {
        output(out)?;
        let w = holder(&*get(c)?)?
            .revoke_child(unsafe { bytes(child, 32) }?.try_into().unwrap(), &mut OsRng)?;
        unsafe { write(out, put(Object::Blob(w))?) }
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_process_revocation(
    g: u64,
    b: *const u8,
    n: usize,
    clock: Option<extern "C" fn() -> u32>,
    out: *mut u8,
) -> i32 {
    boundary(|| {
        if out.is_null() {
            return Err(Error::Encoding);
        }
        let now = clock.ok_or(Error::Time)?;
        let ack = gateway(&*get(g)?)?.revoke(unsafe { bytes(b, n) }?, || now())?;
        unsafe { std::ptr::copy_nonoverlapping(ack.bytes().as_ptr(), out, 34) };
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn vd_tree_check_receipt(
    b: *const u8,
    n: usize,
    ack: *const u8,
    len: usize,
) -> i32 {
    boundary(|| {
        Receipt::check(unsafe { bytes(b, n) }?, unsafe { bytes(ack, len) }?)?;
        Ok(())
    })
}
