//! Private benchmark ABI. The Python adapter owns opaque boxes, keeps initialization
//! handles alive, and serializes access to each session. Only CapAgent uses replay_*.
use state_backend::{ns, Replay};
use std::{panic::{catch_unwind, AssertUnwindSafe}, slice, time::Instant};

#[no_mangle]
pub extern "C" fn replay_new() -> *mut Replay {
    Box::into_raw(Box::default())
}
#[no_mangle]
pub unsafe extern "C" fn replay_insert(seen: &Replay, fp: *const u8, len: usize) -> i32 {
    seen.insert(slice::from_raw_parts(fp, len)) as i32
}
#[no_mangle]
pub extern "C" fn replay_size(seen: &Replay) -> usize {
    seen.len()
}
#[no_mangle]
pub unsafe extern "C" fn replay_free(seen: *mut Replay) {
    drop(Box::from_raw(seen))
}

pub enum Public {
    F(fdaac::Setup),
    D(dac::Setup),
}
pub enum Session {
    F(fdaac::Session),
    D(dac::Session),
}
fn boxed<T>(f: impl FnOnce() -> Option<T>) -> *mut T {
    catch_unwind(AssertUnwindSafe(f))
        .ok()
        .flatten()
        .map(|x| Box::into_raw(Box::new(x)))
        .unwrap_or_default()
}
#[no_mangle]
pub extern "C" fn bench_public(mode: u32, n: usize) -> *mut Public {
    boxed(|| {
        if !(1..=256).contains(&n) {
            return None;
        }
        match mode {
            2 => Some(Public::F(fdaac::Setup::new(n))),
            3 => Some(Public::D(dac::Setup::new(n)?)),
            _ => None,
        }
    })
}
#[no_mangle]
pub unsafe extern "C" fn bench_release(p: *mut Public) {
    drop(Box::from_raw(p))
}
#[no_mangle]
pub unsafe extern "C" fn bench_open(
    pp: &Public,
    n: usize,
    k: usize,
    masks: *const u8,
    stats: *mut u64,
) -> *mut Session {
    boxed(|| {
        if !(1..=256).contains(&n) || !(1..=16).contains(&k) {
            return None;
        }
        let sets: Vec<Vec<_>> = slice::from_raw_parts(masks, n * k)
            .chunks_exact(n)
            .map(|row| (0..n).filter(|&i| row[i] == 1).collect())
            .collect();
        if sets.iter().any(Vec::is_empty)
            || sets
                .windows(2)
                .any(|w| w[1].iter().any(|i| !w[0].contains(i)))
        {
            return None;
        }
        let stats = slice::from_raw_parts_mut(stats, k + 1);
        match pp {
            Public::F(p) => fdaac::Session::new(p, &sets, stats).map(Session::F),
            Public::D(p) => dac::Session::new(p, &sets, stats).map(Session::D),
        }
    })
}
#[no_mangle]
pub unsafe extern "C" fn bench_close(s: *mut Session) {
    drop(Box::from_raw(s))
}
#[no_mangle]
pub unsafe extern "C" fn bench_make(
    s: &Session,
    pp: &Public,
    env: *const u8,
    out: *mut u8,
    cap: usize,
    elapsed: &mut u64,
) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        let t = Instant::now();
        let i = u32::from_le_bytes(*(env as *const [u8; 4])) as usize;
        let w = match (s, pp) {
            (Session::F(s), Public::F(p)) => s.show(&p.public, i),
            (Session::D(s), Public::D(p)) => s.show(&p.public, i),
            _ => None,
        };
        *elapsed = ns(t);
        let Some(w) = w else { return 0 };
        if w.len() > cap {
            return 0;
        }
        std::ptr::copy_nonoverlapping(w.as_ptr(), out, w.len());
        w.len()
    }))
    .unwrap_or(0)
}
#[no_mangle]
pub unsafe extern "C" fn bench_check_show(
    s: &Session,
    pp: &Public,
    env: *const u8,
    wire: *const u8,
    len: usize,
    stats: *mut u64,
) -> i32 {
    let stats = slice::from_raw_parts_mut(stats, 2);
    let w = slice::from_raw_parts(wire, len);
    let t = Instant::now();
    let status = catch_unwind(AssertUnwindSafe(|| {
        let i = u32::from_le_bytes(*(env as *const [u8; 4])) as usize;
        match (s, pp) {
            (Session::F(s), Public::F(p)) => s.verify(&p.public, i, w, &mut stats[1]),
            (Session::D(s), Public::D(p)) => s.verify(&p.public, i, w),
            _ => false,
        }
    }));
    stats[0] = ns(t);
    match status {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(_) => -1,
    }
}
