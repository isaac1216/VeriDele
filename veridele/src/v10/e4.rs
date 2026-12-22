//! Paper E4. One gateway per task, one pending receipt until the tool returns.
use super::*;
use rand_core::OsRng;
use std::{
    cell::RefCell,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
const N: usize = 128;
struct Trial {
    domain: Domain,
    holders: Vec<Credential>,
    gateway: GatewayVerifier,
    pending: Option<(usize, Admission)>,
    expiry: u32,
}
struct State {
    issuer: KeyPair,
    catalogs: BTreeMap<Id, Domain>,
    current: Option<Trial>,
}
thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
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
fn run(f: impl FnOnce(&mut State) -> Result<()>) -> i32 {
    match STATE.with(|s| f(s.borrow_mut().as_mut().ok_or(Error::State)?)) {
        Ok(()) => 0,
        Err(e) => -1 - e as i32,
    }
}
fn blob<'a>(r: &mut Reader<'a>) -> Result<&'a [u8]> {
    let len = r.u32()? as usize;
    r.slice(len)
}
// The trusted tool adapter serializes normalized arguments. Count list entries
// from length-delimited records, not a client-provided authorization vector.
fn extract(req: &[u8], id: Id, l: usize, rules: &[u8; N]) -> Result<(u32, Vec<u32>)> {
    let mut r = Reader::new(req);
    let tool = r.u32()?;
    if r.take::<16>()? != id {
        return Err(Error::Domain);
    }
    let rule = *rules.get(tool as usize).ok_or(Error::Tool)?;
    let mut v = vec![0; l];
    match rule {
        0 => {}               // read
        1 => v[l - 1] = 1,    // operation
        2 => v[0] = r.u32()?, // cents
        3 | 4 => {
            // Hotel days or rental microseconds.
            let bounded = if rule == 4 { r.u8()? } else { 1 };
            if bounded > 1 {
                return Err(Error::Encoding);
            }
            if bounded == 0 {
                v[l - 1] = 1;
            } else {
                let start = i64::from_le_bytes(r.take()?);
                let end = i64::from_le_bytes(r.take()?);
                let delta = u64::try_from(end.checked_sub(start).ok_or(Error::Policy)?)
                    .map_err(|_| Error::Policy)?;
                let days = if rule == 3 {
                    delta
                } else {
                    delta.div_ceil(86_400_000_000)
                };
                v[0] = u32::try_from(days).map_err(|_| Error::Policy)?;
            }
        }
        5 | 6 | 7 => {
            // recipients, participants, or item list
            let mut list = blob(&mut r)?;
            let mut count = 0u32;
            while !list.is_empty() {
                let mut record = Reader::new(list);
                let item = blob(&mut record)?;
                if item.is_empty() {
                    return Err(Error::Encoding);
                }
                list = &list[4 + item.len()..];
                count = count.checked_add(1).ok_or(Error::Encoding)?;
            }
            let index = if rule == 7 {
                2
            } else if l == 4 {
                1
            } else {
                0
            };
            *v.get_mut(index).ok_or(Error::Domain)? = count;
            if rule != 7 {
                v[l - 1] = 1;
            }
        }
        _ => return Err(Error::Tool),
    }
    if blob(&mut r)?.is_empty() {
        return Err(Error::Encoding);
    }
    r.finish()?;
    Ok((tool, v))
}
#[no_mangle]
pub extern "C" fn vd_e4_init() -> i32 {
    STATE.with(|s| {
        if s.borrow().is_some() {
            return -1;
        }
        initialize();
        s.replace(Some(State {
            issuer: KeyPair::generate(&mut OsRng),
            catalogs: BTreeMap::new(),
            current: None,
        }));
        0
    })
}
#[no_mangle]
pub extern "C" fn vd_e4_catalog(id: &Id, l: usize, rules: &[u8; N], used: &[u8; N]) -> i32 {
    run(|s| {
        let id = *id;
        let rules = *rules;
        if s.catalogs.contains_key(&id) || !matches!(l, 1 | 2 | 4) {
            return Err(Error::Domain);
        }
        let d = Domain::new(id, N, l)?.with_limits(8, 512, 8, 60)?.publish(
            &[s.issuer.public],
            used,
            move |req| extract(req, id, l, &rules),
        )?;
        s.catalogs.insert(id, d);
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn vd_e4_open(id: &Id) -> i32 {
    run(|s| {
        if s.current.as_ref().is_some_and(|t| t.pending.is_some()) {
            return Err(Error::State);
        }
        let d = s.catalogs.get(id).ok_or(Error::Domain)?.clone();
        s.current = Some(Trial {
            gateway: GatewayVerifier::from_domain(d.clone())?,
            domain: d,
            holders: vec![],
            pending: None,
            expiry: now() + 3600,
        });
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn vd_e4_edge(
    parent: usize,
    tools: &[u8; N],
    upper: u32,
    quota: u32,
    depth: u8,
    stats: &mut [u64; 4],
) -> i32 {
    run(|s| {
        let t = s.current.as_mut().ok_or(Error::State)?;
        if t.pending.is_some() || tools.iter().any(|&b| b > 1) {
            return Err(Error::State);
        }
        let d = &t.domain;
        let policies = [(
            d.clone(),
            Policy {
                tools: tools.iter().map(|&b| b == 1).collect(),
                upper: vec![upper; d.dimensions],
                quota,
                depth,
                exp: t.expiry + 100 * u32::from(depth),
            },
        )];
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
        let mut holder = transfer.accept_domains(
            std::slice::from_ref(d),
            &receiver,
            &s.issuer.public,
            &mut OsRng,
        )?;
        if depth == 0 {
            holder.select_domain(d.id)?;
        }
        stats[2] = ns(start);
        t.holders.push(holder);
        Ok(())
    })
}
/// # Safety
/// The private measurement caller must provide a readable buffer of len bytes.
#[no_mangle]
pub unsafe extern "C" fn vd_e4_call(
    node: usize,
    ptr: *const u8,
    len: usize,
    stats: &mut [u64; 7],
) -> i32 {
    if ptr.is_null() || len > isize::MAX as usize {
        return -1;
    }
    let req = unsafe { std::slice::from_raw_parts(ptr, len) };
    run(|s| {
        let t = s.current.as_mut().ok_or(Error::State)?;
        if t.pending.is_some() {
            return Err(Error::State);
        }
        let index = node.checked_sub(1).ok_or(Error::State)?;
        let holder = t.holders.get_mut(index).ok_or(Error::State)?;
        let ts = now();
        let start = Instant::now();
        let msg = holder.present(req, ts, &mut OsRng)?;
        stats[0] = ns(start);
        let start = Instant::now();
        let checked = t
            .gateway
            .verify_internal(msg.sequence == 1, &msg.wire, req, now)?;
        stats[1] = ns(start);
        stats[2] = msg.wire.len() as u64;
        stats[3] = checked.cached_hops as u64;
        stats[4] = msg.mask as u64;
        stats[5] = msg.switch as u64;
        stats[6] = msg.sequence as u64;
        t.pending = Some((index, checked.confirmation));
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn vd_e4_finish(success: u8, elapsed: &mut u64) -> i32 {
    run(|s| {
        let t = s.current.as_mut().ok_or(Error::State)?;
        let (i, ack) = t.pending.take().ok_or(Error::State)?;
        let start = Instant::now();
        if success == 1 {
            std::hint::black_box(ack.bytes());
            t.holders[i].confirm(&ack)?;
        } else {
            t.holders[i].abort();
        }
        *elapsed = ns(start);
        Ok(())
    })
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    fn frame(data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_le_bytes().to_vec();
        out.extend(data);
        out
    }
    fn parse(rule: u8, l: usize, fields: &[u8]) -> Result<Vec<u32>> {
        let mut body = vec![0; 20];
        body.extend(fields);
        body.extend(frame(b"{}"));
        extract(&body, [0; 16], l, &[rule; N]).map(|(_, v)| v)
    }
    #[test]
    fn projections_and_malformed_fields() {
        assert_eq!(parse(0, 2, &[]).unwrap(), [0, 0]);
        assert_eq!(parse(2, 1, &512u32.to_le_bytes()).unwrap(), [512]);
        let people = frame(&[frame(b"a"), frame(b"b")].concat());
        assert_eq!(parse(5, 4, &people).unwrap(), [0, 2, 0, 1]);
        assert_eq!(parse(6, 2, &people).unwrap(), [2, 1]);
        assert_eq!(parse(7, 4, &people).unwrap(), [0, 0, 2, 0]);
        assert_eq!(parse(4, 4, &[0]).unwrap(), [0, 0, 0, 1]);
        let dates = [2i64.to_le_bytes(), 5i64.to_le_bytes()].concat();
        assert_eq!(parse(3, 4, &dates).unwrap(), [3, 0, 0, 0]);
        assert!(parse(4, 4, &[2]).is_err());
        assert!(parse(7, 4, &frame(&[3])).is_err());
        assert!(parse(255, 4, &[]).is_err());
        assert!(parse(0, 4, &[1]).is_err());
    }
}
