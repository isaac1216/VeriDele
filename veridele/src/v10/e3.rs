//! Single-domain, single-leaf ablation benchmarks.
use super::*;
use crate::{merkle::PathOpening, pedersen};
use bulletproofs::{BulletproofGens, RangeProof};
use curve25519_dalek::ristretto::CompressedRistretto;
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, SeedableRng};
use std::{
    cell::RefCell,
    sync::OnceLock,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const N: usize = 128;
const L: usize = 4;
pub(super) const K: usize = 5;
const BITS: usize = 992; // 8 * 256 bits
const DELTA: usize = 928; // 8 * 128 bits
const QUOTA: usize = 608;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    WithoutBoth,
    WithoutI,
    WithoutII,
    WithoutSV,
    Reference,
}
impl Mode {
    pub fn bp(self) -> bool {
        matches!(self, Self::WithoutBoth | Self::WithoutII | Self::WithoutSV)
    }
}
fn generators(width: usize) -> &'static BulletproofGens {
    static TOOL: OnceLock<BulletproofGens> = OnceLock::new();
    if width == 8 {
        TOOL.get_or_init(|| BulletproofGens::new(8, 2 * N))
    } else {
        path::bp()
    }
}
fn transcript(tag: &'static [u8], ad: &[u8]) -> Transcript {
    let mut tr = Transcript::new(tag);
    tr.append_message(b"statement", ad);
    tr
}
pub(super) fn prove(
    tag: &'static [u8],
    ad: &[u8],
    v: &[u64],
    b: &[Scalar],
    width: usize,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Vec<u8>> {
    Ok(RangeProof::prove_multiple_with_rng(
        generators(width),
        pedersen(),
        &mut transcript(tag, ad),
        v,
        b,
        width,
        rng,
    )
    .map_err(|_| Error::RangeProof)?
    .0
    .to_bytes())
}
pub(super) fn verify(
    tag: &'static [u8],
    ad: &[u8],
    v: &[CompressedRistretto],
    width: usize,
    proof: &[u8],
) -> Result<()> {
    RangeProof::from_bytes(proof)
        .map_err(|_| Error::RangeProof)?
        .verify_multiple(
            generators(width),
            pedersen(),
            &mut transcript(tag, ad),
            v,
            width,
        )
        .map_err(|_| Error::RangeProof)
}

// The first tool commitment occupies the ordinary tool-root field. The other
// commitments and range proofs are part of the signed domain-map opening.
pub(super) fn extra(k: usize) -> usize {
    k * ((N - 1) * 32 + BITS) + (k - 1) * (DELTA + QUOTA)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Public {
    pub bits: Vec<Bytes32>,
    binary: Vec<u8>,
    narrowing: Vec<u8>,
    budget: Vec<u8>,
}
impl Public {
    pub fn write_tail(&self, out: &mut Vec<u8>) {
        for b in &self.bits[1..] {
            out.extend(b)
        }
        out.extend(&self.binary);
        out.extend(&self.narrowing);
        out.extend(&self.budget);
    }
    pub fn read_tail(first: Bytes32, i: usize, r: &mut Reader<'_>) -> Result<Self> {
        let mut bits = vec![first];
        for _ in 1..N {
            bits.push(r.take()?)
        }
        Ok(Self {
            bits,
            binary: r.slice(BITS)?.to_vec(),
            narrowing: r.slice(if i == 0 { 0 } else { DELTA })?.to_vec(),
            budget: r.slice(if i == 0 { 0 } else { QUOTA })?.to_vec(),
        })
    }
    pub fn verify(&self, path: &Chain, i: usize) -> Result<()> {
        let c = &path.hops[i].c;
        let tag = &c.tree.tag;
        let mut pairs = Vec::with_capacity(2 * N);
        for b in &self.bits {
            pairs.push(CompressedRistretto(*b));
            pairs.push((pedersen().B - point(b)?).compress());
        }
        verify(b"E3/bit", tag, &pairs, 8, &self.binary)?;
        let q = point(&c.tree.root)?;
        if i != 0 {
            let p = &path.hops[i - 1].c;
            let mut delta = Vec::with_capacity(N);
            for (a, b) in p
                .uniform
                .as_ref()
                .ok_or(Error::Tool)?
                .bits
                .iter()
                .zip(&self.bits)
            {
                delta.push((point(a)? - point(b)?).compress());
            }
            verify(b"E3/narrow", tag, &delta, 8, &self.narrowing)?;
            verify(
                b"E3/budget",
                tag,
                &[(point(&p.tree.root)? - q).compress()],
                32,
                &self.budget,
            )?;
        }
        Ok(())
    }
}
// Private witnesses are ordered as L numerical limits, quota, N tool bits.
pub(super) fn make(
    p: &Policy,
    tag: Bytes32,
    parent: Option<(&Policy, &[Scalar])>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Tuple, Vec<Scalar>, path::Openings, Vec<Block>)> {
    if p.tools.len() != N || p.upper.len() != L {
        return Err(Error::Policy);
    }
    let blind: Vec<_> = (0..L + 1 + N).map(|_| Scalar::random(&mut *rng)).collect();
    let upper = p
        .upper
        .iter()
        .zip(&blind)
        .map(|(&v, &b)| commitment(v, b))
        .collect();
    let tree = TreeId {
        tag,
        root: commitment(p.quota, blind[L]),
    };
    let mut openings = path::Openings::new();
    let mut bits = vec![];
    let mut values = vec![];
    let mut masks = vec![];
    for (i, &allowed) in p.tools.iter().enumerate() {
        let b = blind[L + 1 + i];
        bits.push(commitment(allowed as u32, b));
        values.extend([allowed as u64, (!allowed) as u64]);
        masks.extend([b, -b]);
        if allowed {
            openings.insert(
                i as u32,
                PathOpening {
                    salt: b.to_bytes(),
                    siblings: vec![],
                },
            );
        }
    }
    let binary = prove(b"E3/bit", &tag, &values, &masks, 8, rng)?;
    let (narrowing, budget) = if let Some((prev, old)) = parent {
        let mut delta = vec![];
        let mut db = vec![];
        for i in 0..N {
            delta.push(
                (prev.tools[i] as u64)
                    .checked_sub(p.tools[i] as u64)
                    .ok_or(Error::Tool)?,
            );
            db.push(old[L + 1 + i] - blind[L + 1 + i]);
        }
        let q = prev.quota.checked_sub(p.quota).ok_or(Error::Policy)?;
        (
            prove(b"E3/narrow", &tag, &delta, &db, 8, rng)?,
            prove(
                b"E3/budget",
                &tag,
                &[q.into()],
                &[old[L] - blind[L]],
                32,
                rng,
            )?,
        )
    } else {
        (vec![], vec![])
    };
    let c = Tuple {
        tools: bits[0],
        tree,
        upper,
        uniform: Some(Public {
            bits,
            binary,
            narrowing,
            budget,
        }),
    };
    Ok((c, blind, openings, vec![]))
}
pub(super) fn receipt(c: &Tuple, p: &Policy, b: &[Scalar]) -> Result<()> {
    let public = c.uniform.as_ref().ok_or(Error::Policy)?;
    if b.len() != L + 1 + N
        || c.tree.root != commitment(p.quota, b[L])
        || public.bits.len() != N
        || p.tools
            .iter()
            .enumerate()
            .any(|(i, &x)| public.bits[i] != commitment(x as u32, b[L + 1 + i]))
    {
        return Err(Error::Policy);
    }
    Ok(())
}

struct Trial {
    timestamp: u32,
    holder: Credential,
    gateway: GatewayVerifier,
}
struct Round {
    edges: [[u32; 4]; K],
    time: u32,
    seeds: [Bytes32; 2],
    paths: [Option<Bytes32>; 2],
}
struct State {
    round: Option<Round>,
    issuer: KeyPair,
    domains: Vec<Domain>,
    trial: Option<Trial>,
}
thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}
fn clock() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32
}
fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}
fn run(f: impl FnOnce(&mut Option<State>) -> Result<()>) -> i32 {
    match STATE.with(|s| f(&mut s.borrow_mut())) {
        Ok(()) => 0,
        Err(e) => -1 - e as i32,
    }
}
#[no_mangle]
pub extern "C" fn vd_e3_init(elapsed: &mut u64) -> i32 {
    run(|slot| {
        if slot.is_some() {
            return Err(Error::State);
        }
        let t = Instant::now();
        initialize();
        let _ = generators(8);
        let issuer = KeyPair::generate(&mut OsRng);
        let mut domains = vec![];
        for mode in [
            Mode::WithoutBoth,
            Mode::WithoutI,
            Mode::WithoutII,
            Mode::WithoutSV,
            Mode::Reference,
        ] {
            let mut d = Domain::new([3; 16], N, L)?.with_limits(8, 512, 8, 60)?;
            d.mode = mode;
            domains.push(d.publish(&[issuer.public], &[15; N], |req| {
                if req.len() != 20 {
                    return Err(Error::Encoding);
                }
                let mut words = req
                    .chunks_exact(4)
                    .map(|x| u32::from_le_bytes(x.try_into().unwrap()));
                Ok((words.next().unwrap(), words.collect()))
            })?);
        }
        *slot = Some(State {
            issuer,
            domains,
            trial: None,
            round: None,
        });
        *elapsed = ns(t);
        Ok(())
    })
}
// Recreate exactly the same path within each commitment family. Never allow
// the setup stream to be reused for a different policy or online proof.
#[no_mangle]
pub extern "C" fn vd_e3_round(edges: &[[u32; 4]; K]) -> i32 {
    run(|slot| {
        let s = slot.as_mut().ok_or(Error::State)?;
        s.trial = None;
        s.round = Some(Round {
            edges: *edges,
            time: clock(),
            seeds: [random(&mut OsRng), random(&mut OsRng)],
            paths: [None, None],
        });
        Ok(())
    })
}
// Packed rows are tools, upper, quota, depth. Fixture creation and gateway
// allocation stay outside Setup, just as in the E1/E2 native entry points.
#[no_mangle]
pub extern "C" fn vd_e3_open(mode: usize, stats: &mut [u64; 3]) -> i32 {
    run(|slot| {
        let s = slot.as_mut().ok_or(Error::State)?;
        s.trial = None;
        let d = s.domains.get(mode).ok_or(Error::Domain)?;
        let gateway = GatewayVerifier::from_domain(d.clone())?;
        let round = s.round.as_mut().ok_or(Error::State)?;
        let family = usize::from(d.uniform());
        let mut rng = ChaCha20Rng::from_seed(round.seeds[family]);
        let edges = &round.edges;
        let expiry = round.time + 3600;
        let mut holders: Vec<Credential> = vec![];
        *stats = [0; 3];
        for (i, &[tools, upper, quota, depth]) in edges.iter().enumerate() {
            if tools > N as u32 || depth as usize != K - i - 1 {
                return Err(Error::Policy);
            }
            let policies = [(
                d.clone(),
                Policy {
                    tools: (0..N).map(|j| j < tools as usize).collect(),
                    upper: vec![upper; L],
                    quota,
                    depth: depth as u8,
                    exp: expiry + 100 * depth,
                },
            )];
            let t = Instant::now();
            let owner = KeyPair::generate(&mut rng);
            stats[0] += ns(t);
            let t = Instant::now();
            let transfer = if let Some(parent) = holders.last_mut() {
                parent.delegate_domains(&owner.public, &policies, &mut rng)?
            } else {
                authorize(&policies, &s.issuer, &owner.public, &mut rng)?
            };
            stats[1] += ns(t);
            let t = Instant::now();
            let mut holder = transfer.accept_domains(
                std::slice::from_ref(d),
                &owner,
                &s.issuer.public,
                &mut rng,
            )?;
            if depth == 0 {
                holder.select_domain(d.id)?;
            }
            stats[2] += ns(t);
            holders.push(holder);
        }
        let holder = holders.pop().ok_or(Error::State)?;
        let path = hash(&[&holder.public_path()]);
        if round.paths[family].replace(path).is_some_and(|x| x != path) {
            return Err(Error::State);
        }
        s.trial = Some(Trial {
            timestamp: round.time,
            holder,
            gateway,
        });
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn vd_e3_call(req: &[u8; 20], stats: &mut [u64; 8]) -> i32 {
    run(|slot| {
        let t = slot
            .as_mut()
            .and_then(|s| s.trial.as_mut())
            .ok_or(Error::State)?;
        let ts = t.timestamp;
        let start = Instant::now();
        let msg = t.holder.present(req, ts, &mut OsRng)?;
        stats[0] = ns(start);
        let start = Instant::now();
        let checked = t
            .gateway
            .verify_internal(msg.sequence == 1, &msg.wire, req, || ts)?;
        stats[1] = ns(start);
        let start = Instant::now();
        let _ = std::hint::black_box(checked.confirmation.bytes());
        t.holder.confirm(&checked.confirmation)?;
        stats[7] = ns(start);
        t.timestamp += 1;
        stats[2] = msg.wire.len() as u64;
        stats[3] = checked.cached_hops as u64;
        stats[4] = msg.mask as u64;
        stats[5] = msg.switch as u64;
        stats[6] = msg.sequence as u64;
        Ok(())
    })
}
