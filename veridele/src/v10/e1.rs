//! FFI entry points for E1 and E2 benchmarks.
use super::*;
use rand_core::OsRng;
use std::{
    cell::RefCell,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

struct Trial {
    domains: Vec<Domain>,
    holders: Vec<Credential>,
    gateway: GatewayVerifier,
    expiry: u32,
}
struct BlockState {
    issuer: KeyPair,
    catalogs: BTreeMap<(usize, u32), Vec<Domain>>,
    trial: Option<Trial>,
}
thread_local! {
    static STATE: RefCell<Option<BlockState>> = const { RefCell::new(None) };
}

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32
}
fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}
fn with_state(f: impl FnOnce(&mut BlockState) -> Result<()>) -> i32 {
    match STATE.with(|cell| f(cell.borrow_mut().as_mut().ok_or(Error::State)?)) {
        Ok(()) => 0,
        Err(e) => -(1 + e as i32),
    }
}

#[no_mangle]
pub extern "C" fn vd_e1_init() -> i32 {
    STATE.with(|cell| {
        if cell.borrow().is_some() {
            return -1;
        }
        initialize();
        let issuer = KeyPair::generate(&mut OsRng);
        cell.replace(Some(BlockState {
            issuer,
            catalogs: BTreeMap::new(),
            trial: None,
        }));
        0
    })
}

#[no_mangle]
pub extern "C" fn vd_e1_catalog(n: usize, max: u32, block: u32, height: u8, count: usize) -> i32 {
    with_state(|s| {
        if !(1..=256).contains(&n)
            || height > 16
            || !(1..=(1usize << height)).contains(&count)
            || s.catalogs.contains_key(&(n, max))
        {
            return Err(Error::Domain);
        }
        let mut domains = Vec::new();
        for i in 0..count {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&(n as u32).to_le_bytes());
            id[4..8].copy_from_slice(&max.to_le_bytes());
            id[8..12].copy_from_slice(&(i as u32).to_le_bytes());
            let d = Domain::new(id, n, 1)?
                .with_limits(block, max, height, 60)?
                .publish(&[s.issuer.public], &vec![1; n], |req| {
                    if req.len() != 8 {
                        return Err(Error::Encoding);
                    }
                    Ok((
                        u32::from_le_bytes(req[..4].try_into().unwrap()),
                        vec![u32::from_le_bytes(req[4..].try_into().unwrap())],
                    ))
                })?;
            domains.push(d);
        }
        s.catalogs.insert((n, max), domains);
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn vd_e1_open(n: usize, max: u32, count: usize) -> i32 {
    with_state(|s| {
        let domains = s
            .catalogs
            .get(&(n, max))
            .and_then(|v| v.get(..count))
            .ok_or(Error::Domain)?
            .to_vec();
        let gateway = GatewayVerifier::from_domain(domains.first().ok_or(Error::Domain)?.clone())?;
        s.trial = Some(Trial {
            domains,
            gateway,
            holders: vec![],
            expiry: now() + 3600,
        });
        Ok(())
    })
}

// stats: holder key, issue/delegate, receipt validation + leaf selection, logical bytes.
#[no_mangle]
pub extern "C" fn vd_e1_edge(
    parent: usize,
    tools: usize,
    upper: u32,
    quota: u32,
    depth: u8,
    stats: &mut [u64; 4],
) -> i32 {
    with_state(|s| {
        let t = s.trial.as_mut().ok_or(Error::State)?;
        if tools > t.domains[0].tools {
            return Err(Error::Tool);
        }
        let policies: Vec<_> = t
            .domains
            .iter()
            .map(|d| {
                (
                    d.clone(),
                    Policy {
                        tools: (0..d.tools).map(|i| i < tools).collect(),
                        upper: vec![upper],
                        quota,
                        depth,
                        exp: t.expiry + 100 * u32::from(depth),
                    },
                )
            })
            .collect();
        let start = Instant::now();
        let receiver = KeyPair::generate(&mut OsRng);
        stats[0] = ns(start);
        let start = Instant::now();
        let transfer = if parent == 0 {
            authorize(&policies, &s.issuer, &receiver.public, &mut OsRng)?
        } else {
            t.holders
                .get_mut(parent - 1)
                .ok_or(Error::State)?
                .delegate_domains(&receiver.public, &policies, &mut OsRng)?
        };
        stats[1] = ns(start);
        stats[3] = transfer.payload_size() as u64;
        let start = Instant::now();
        let mut holder =
            transfer.accept_domains(&t.domains, &receiver, &s.issuer.public, &mut OsRng)?;
        if depth == 0 {
            holder.select_domain(t.domains[0].id)?;
        }
        stats[2] = ns(start);
        t.holders.push(holder);
        Ok(())
    })
}

// stats: prove, verify through commit, wire size, actual prefix hits, mask,
// switch, sequence and local acknowledgement handling (outside online time).
#[no_mangle]
pub extern "C" fn vd_e1_call(node: usize, req: &[u8; 8], stats: &mut [u64; 8]) -> i32 {
    with_state(|s| {
        let t = s.trial.as_mut().ok_or(Error::State)?;
        let holder = t
            .holders
            .get_mut(node.checked_sub(1).ok_or(Error::State)?)
            .ok_or(Error::State)?;
        let ts = now();
        let start = Instant::now();
        let msg = holder.present(req, ts, &mut OsRng)?;
        stats[0] = ns(start);
        let start = Instant::now();
        let checked = t
            .gateway
            .verify_internal(msg.sequence == 1, &msg.wire, req, now)?;
        stats[1] = ns(start);
        let start = Instant::now();
        let _ = std::hint::black_box(checked.confirmation.bytes());
        holder.confirm(&checked.confirmation)?;
        stats[7] = ns(start);
        stats[2] = msg.wire.len() as u64;
        stats[3] = checked.cached_hops as u64;
        stats[4] = msg.mask as u64;
        stats[5] = msg.switch as u64;
        stats[6] = msg.sequence as u64;
        Ok(())
    })
}
