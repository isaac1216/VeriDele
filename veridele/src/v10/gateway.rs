//! Root directory -> root -> leaf -> ordered slot locks.
//! Invocation proofs are checked before taking write locks.
use super::*;
use std::sync::{Arc, Mutex, RwLock};

#[cfg(test)]
#[path = "e5_state.rs"]
pub(super) mod e5_state;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub context: Bytes32,
    pub sequence: u32,
}
impl Admission {
    /// Only the authenticated response channel may carry this confirmation.
    pub fn bytes(&self) -> [u8; 36] {
        let mut out = [0; 36];
        out[..32].copy_from_slice(&self.context);
        out[32..].copy_from_slice(&self.sequence.to_le_bytes());
        out
    }
}
pub(super) struct Verified {
    pub confirmation: Admission,
    #[cfg(any(test, feature = "measure"))]
    pub cached_hops: usize,
}
type RootId = (Bytes32, Id);
type SlotKey = (TreeId, u16);
type SlotTable = BTreeMap<SlotKey, Mutex<Bytes32>>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Registration {
    pub parent: Bytes32,
    digest: Bytes32,
    pub exp: u32,
    pub(super) leaf: bool,
    depth: u8,
    commitments: Tuple,
}
struct Leaf {
    path: Arc<Chain>,
    ctx: Bytes32,
    history: History,
    positions: Vec<u16>,
}
#[derive(Default)]
pub(super) struct Root {
    pub(super) digest: Option<Bytes32>,
    pub expires: u32,
    pub revoked: bool,
    pub registered: BTreeMap<Bytes32, Registration>,
    pub revoked_keys: BTreeSet<Bytes32>,
    pub pending: BTreeMap<(Bytes32, Bytes32), u32>,
    leaves: BTreeMap<Bytes32, Mutex<Leaf>>,
    slots: RwLock<SlotTable>,
}
#[derive(Default)]
pub(super) struct Directory {
    pub roots: BTreeMap<RootId, Arc<RwLock<Root>>>,
    // Route requests that carry only the pseudonym. Never resolve ambiguously.
    pub owners: BTreeMap<Bytes32, RootId>,
}
pub struct GatewayVerifier {
    pub(super) domain: Domain,
    pub(super) trusted: BTreeSet<Bytes32>,
    pub(super) directory: RwLock<Directory>,
}
impl Root {
    fn path_check(&self, chain: &Chain, regs: &[Registration]) -> Result<usize> {
        if self.revoked || self.digest.is_some_and(|x| x != chain.root_digest()) {
            return Err(Error::State);
        }
        let mut cached = 0;
        for (i, h) in chain.hops.iter().enumerate() {
            let reg = &regs[i];
            if self.revoked_keys.contains(&h.key) || self.pending.contains_key(&(reg.parent, h.key))
            {
                return Err(Error::State);
            }
            if let Some(found) = self.registered.get(&h.key) {
                if cached != i || reg != found || reg.leaf {
                    return Err(Error::State);
                }
                cached += 1;
            }
        }
        Ok(cached)
    }
    fn live(&self, path: &Chain) -> Result<()> {
        if self.revoked || path.hops.iter().any(|h| self.revoked_keys.contains(&h.key)) {
            return Err(Error::State);
        }
        Ok(())
    }
    // Read-only quota check before SV-Agg. Drop all guards before the
    // remaining proofs. Only consume() may advance the table and cursors.
    fn check_slots(&self, path: &Chain, positions: &[u16], call: &Call) -> Result<()> {
        let table = self.slots.read().map_err(|_| Error::Poisoned)?;
        for (i, (hop, slot)) in path.hops.iter().zip(&call.slots).enumerate() {
            let tree = hop.c.tree;
            if let Some((pos, _)) = &slot.switch {
                if table.contains_key(&(tree, *pos)) {
                    return Err(Error::State);
                }
            } else {
                let pos = *positions.get(i).ok_or(Error::State)?;
                let expected = tree.step(&path.sid, &path.dom, pos, slot.x);
                let entry = table.get(&(tree, pos)).ok_or(Error::State)?;
                if *entry.lock().map_err(|_| Error::Poisoned)? != expected {
                    return Err(Error::Policy);
                }
            }
        }
        Ok(())
    }
    // A switch claims previously absent positions. A single write guard makes
    // insertion across trees atomic, without speculative entries on rejection.
    fn consume(
        &self,
        path: &Chain,
        positions: &mut Vec<u16>,
        call: &Call,
        before_write: impl FnOnce() -> Result<()>,
        commit: impl FnOnce(),
    ) -> Result<()> {
        #[cfg(feature = "e3")]
        if path.leaf().c.uniform.is_some() {
            before_write()?;
            commit();
            return Ok(());
        }
        if call.switch() {
            let new: Vec<_> = call
                .slots
                .iter()
                .map(|s| s.switch.as_ref().map(|v| v.0).ok_or(Error::Encoding))
                .collect::<Result<_>>()?;
            let keys: Vec<_> = path
                .hops
                .iter()
                .zip(&new)
                .map(|(h, p)| (h.c.tree, *p))
                .collect();
            let mut table = self.slots.write().map_err(|_| Error::Poisoned)?;
            if keys.iter().any(|k| table.contains_key(k)) {
                return Err(Error::State);
            }
            before_write()?;
            for (key, s) in keys.into_iter().zip(&call.slots) {
                table.insert(key, Mutex::new(s.x));
            }
            *positions = new;
            commit();
        } else {
            if positions.len() != path.hops.len() {
                return Err(Error::State);
            }
            let mut keys: Vec<_> = path
                .hops
                .iter()
                .zip(positions.iter())
                .zip(&call.slots)
                .map(|((h, p), s)| ((h.c.tree, *p), s.x))
                .collect();
            keys.sort_unstable_by_key(|x| x.0);
            let table = self.slots.read().map_err(|_| Error::Poisoned)?;
            let mut locks = Vec::new();
            for ((tree, pos), x) in keys {
                let old = table
                    .get(&(tree, pos))
                    .ok_or(Error::State)?
                    .lock()
                    .map_err(|_| Error::Poisoned)?;
                if tree.step(&path.sid, &path.dom, pos, x) != *old {
                    return Err(Error::Policy);
                }
                locks.push((old, x));
            }
            before_write()?;
            for (old, x) in &mut locks {
                **old = *x;
            }
            commit();
        }
        Ok(())
    }
}
pub(super) fn registrations(path: &Chain, ts: u32) -> Result<Vec<Registration>> {
    let mut keys = BTreeSet::new();
    let mut trees = BTreeSet::new();
    let mut out = Vec::new();
    let mut parent = path.issuer;
    let mut depth = K_MAX as u8;
    let mut exp = u32::MAX;
    for (i, h) in path.hops.iter().enumerate() {
        if !keys.insert(h.key) || !trees.insert(h.c.tree) {
            return Err(Error::Key);
        }
        if h.depth >= depth {
            return Err(Error::Depth);
        }
        if h.exp > exp || ts > h.exp {
            return Err(Error::Time);
        }
        out.push(Registration {
            parent,
            digest: hash(&[b"INCOMING", &path.hop_bytes(i)]),
            depth: h.depth,
            commitments: h.c.clone(),
            exp: h.exp,
            leaf: i + 1 == path.hops.len(),
        });
        parent = h.key;
        depth = h.depth;
        exp = h.exp;
    }
    Ok(out)
}
struct Input<'a> {
    body: &'a [u8],
    received: u32,
    clock: &'a dyn Fn() -> u32,
}
fn fresh(now: u32, call: &Call, d: &Domain) -> Result<()> {
    if now.abs_diff(call.ts) > d.freshness {
        return Err(Error::Time);
    }
    Ok(())
}
impl GatewayVerifier {
    pub fn from_domain(domain: Domain) -> Result<Self> {
        domain.validate()?;
        Ok(Self {
            trusted: domain.rules()?.trusted.clone(),
            domain,
            directory: RwLock::default(),
        })
    }
    #[cfg(test)]
    pub(super) fn new(
        domain: Domain,
        issuers: &[Bytes32],
        extract: fn(&[u8]) -> Result<(u32, Vec<u32>)>,
    ) -> Result<Self> {
        let masks = vec![u8::MAX >> (8 - domain.dimensions); domain.tools];
        Self::from_domain(domain.publish(issuers, &masks, extract)?)
    }
    /// Service boundary. The tool runs only after the local commit, outside the
    /// locks. Even a tool result of Err is returned with its confirmation.
    pub fn verify_and_forward<T>(
        &self,
        first: bool,
        wire: &[u8],
        req: &[u8],
        clock: impl Fn() -> u32,
        tool: impl FnOnce(&[u8]) -> T,
    ) -> Result<(T, Admission)> {
        let admission = self.verify_wire(first, wire, req, clock)?;
        Ok((tool(req), admission))
    }
    /// Low-level authorization step. A caller providing its own dispatcher
    /// must forward the same request and authenticate the resulting response.
    pub fn verify_wire(
        &self,
        first: bool,
        wire: &[u8],
        req: &[u8],
        clock: impl Fn() -> u32,
    ) -> Result<Admission> {
        Ok(self.verify_internal(first, wire, req, clock)?.confirmation)
    }
    pub(super) fn verify_internal(
        &self,
        first: bool,
        wire: &[u8],
        req: &[u8],
        clock: impl Fn() -> u32,
    ) -> Result<Verified> {
        let input = Input {
            received: clock(),
            clock: &clock,
            body: req,
        };
        if first {
            self.first(wire, input)
        } else {
            self.later(wire, input)
        }
    }
    fn check(
        &self,
        call: &Call,
        path: &Chain,
        ctx: &Bytes32,
        hist: &History,
        input: &Input<'_>,
        check_slots: impl FnOnce() -> Result<()>,
    ) -> Result<(u32, Vec<u32>)> {
        let d = &self.domain;
        if hist.count.checked_add(1) != Some(call.seq) || call.seq > d.max_quota {
            return Err(Error::State);
        }
        fresh(input.received, call, d)?;
        if call.ts > path.leaf().exp {
            return Err(Error::Time);
        }
        call.signature
            .verify(&path.leaf().key, b"INVOKE", &call.signed(ctx, input.body))?;
        let (tool, values) = d.request(input.body)?;
        if call.tools.is_empty() != (!d.full_check() && hist.opened.contains(&tool)) {
            return Err(Error::Tool);
        }
        if call.mask != hist.mask(d, &values) {
            return Err(Error::RangeProof);
        }
        let switch = hist.count % d.block == 0;
        if call.slots.len() != if d.uniform() { 0 } else { path.hops.len() }
            || call.slots.iter().any(|s| s.switch.is_some() != switch)
        {
            return Err(Error::State);
        }
        for (h, t) in path.hops.iter().zip(&call.tools) {
            h.c.check_tool(d, &path.sid, tool, t)?;
        }
        check_slots()?;
        for (h, s) in path.hops.iter().zip(&call.slots) {
            if let Some((pos, opening)) = &s.switch {
                let id = h.c.tree;
                id.check(
                    &path.sid,
                    d,
                    *pos,
                    id.step(&path.sid, &d.id, *pos, s.x),
                    opening,
                )?;
            }
        }
        let numeric = &call.proof[..d.numeric_len(call.mask)];
        #[cfg(feature = "e3")]
        if d.uniform() {
            let v = point(&path.leaf().c.tree.root)? - crate::base_mul(&Scalar::from(call.seq));
            e3::verify(
                b"E3/quota",
                &call.signed(ctx, input.body),
                &[v.compress()],
                32,
                &call.proof[numeric.len()..],
            )?;
        }
        if call.mask != 0 {
            let stmt =
                sv_agg::Statement::new(ctx, &path.leaf().c.upper, call, hist, &values, input.body)?;
            #[cfg(feature = "e3")]
            if d.mode.bp() {
                stmt.verify_bp(numeric)?;
                return Ok((tool, values));
            }
            stmt.verify(numeric)?;
        }
        Ok((tool, values))
    }
    fn first(&self, b: &[u8], input: Input<'_>) -> Result<Verified> {
        let d = &self.domain;
        let mut hist = History::new(d);
        let mut rd = Reader::new(b);
        let path = Arc::new(wire::first_path(d, b, &mut rd)?);
        let call = Call::read(d, true, path.hops.len(), &mut rd)?;
        rd.finish()?;
        let ctx = path.context();
        if !self.trusted.contains(&path.issuer) {
            return Err(Error::Trust);
        }
        for h in &path.hops {
            h.map.check(d, &path.sid, &h.c)?;
        }
        let id = (path.issuer, path.sid);
        let regs = registrations(&path, call.ts)?;
        let root = {
            let dir = self.directory.read().map_err(|_| Error::Poisoned)?;
            if dir.owners.contains_key(&path.leaf().key) {
                return Err(Error::State);
            }
            dir.roots.get(&id).cloned()
        };
        let cached = match &root {
            None => 0,
            Some(r) => r
                .read()
                .map_err(|_| Error::Poisoned)?
                .path_check(&path, &regs)?,
        };
        for i in cached..path.hops.len() {
            path.verify_hop(i)?;
        }
        let (tool, values) = self.check(&call, &path, &ctx, &hist, &input, || {
            // An absent root has an empty table in the initial snapshot.
            // Concurrent first calls are resolved against the live table at commit.
            if let Some(state) = &root {
                state
                    .read()
                    .map_err(|_| Error::Poisoned)?
                    .check_slots(&path, &[], &call)?;
            }
            Ok(())
        })?;
        let mut dir = self.directory.write().map_err(|_| Error::Poisoned)?;
        if dir.owners.contains_key(&path.leaf().key) {
            return Err(Error::State);
        }
        if d.uniform() && dir.roots.contains_key(&id) {
            return Err(Error::State);
        }
        let state = dir.roots.get(&id).cloned().unwrap_or_default();
        let mut r = state.write().map_err(|_| Error::Poisoned)?;
        let known = r.path_check(&path, &regs)?;
        if known < cached {
            return Err(Error::State);
        }
        let mut positions = vec![];
        r.consume(
            &path,
            &mut positions,
            &call,
            || fresh((input.clock)(), &call, d),
            || hist.record(tool, &values),
        )?;
        // From here to publication there are no fallible protocol operations.
        r.expires = path.hops[0].exp;
        r.digest = Some(path.root_digest());
        dir.owners.insert(path.leaf().key, id);
        for (h, reg) in path.hops.iter().zip(regs).skip(known) {
            r.registered.insert(h.key, reg);
        }
        r.leaves.insert(
            path.leaf().key,
            Mutex::new(Leaf {
                path,
                ctx,
                history: hist,
                positions,
            }),
        );
        drop(r);
        dir.roots.entry(id).or_insert(state);
        Ok(Verified {
            confirmation: Admission {
                context: ctx,
                sequence: 1,
            },
            #[cfg(any(test, feature = "measure"))]
            cached_hops: cached,
        })
    }
    fn later(&self, b: &[u8], input: Input<'_>) -> Result<Verified> {
        let mut rd = Reader::new(b);
        #[cfg(feature = "e3")]
        let repeated = if self.domain.full_check() {
            Some(Chain::read(&self.domain, e3::K, &mut rd)?)
        } else {
            None
        };
        #[cfg(not(feature = "e3"))]
        let repeated: Option<Chain> = None;
        let key = match &repeated {
            Some(p) => p.leaf().key,
            None => rd.take::<32>()?,
        };
        let state = {
            let dir = self.directory.read().map_err(|_| Error::Poisoned)?;
            let id = dir.owners.get(&key).ok_or(Error::State)?;
            dir.roots.get(id).cloned().ok_or(Error::State)?
        };
        let (path, ctx, history, cursors) = {
            let r = state.read().map_err(|_| Error::Poisoned)?;
            let l = r
                .leaves
                .get(&key)
                .ok_or(Error::State)?
                .lock()
                .map_err(|_| Error::Poisoned)?;
            r.live(&l.path)?;
            (
                l.path.clone(),
                l.ctx,
                l.history.clone(),
                l.positions.clone(),
            )
        };
        let call = Call::read(&self.domain, false, path.hops.len(), &mut rd)?;
        rd.finish()?;
        #[cfg(feature = "e3")]
        let path = if let Some(p) = repeated {
            if !self.trusted.contains(&p.issuer) || p.context() != ctx {
                return Err(Error::Trust);
            }
            registrations(&p, call.ts)?;
            for (i, h) in p.hops.iter().enumerate() {
                h.map.check(&self.domain, &p.sid, &h.c)?;
                p.verify_hop(i)?;
            }
            Arc::new(p)
        } else {
            path
        };
        let (tool, values) = self.check(&call, &path, &ctx, &history, &input, || {
            state
                .read()
                .map_err(|_| Error::Poisoned)?
                .check_slots(&path, &cursors, &call)
        })?;
        #[cfg(test)]
        e5_state::before_commit(self);
        let r = state.read().map_err(|_| Error::Poisoned)?;
        let mut l = r
            .leaves
            .get(&key)
            .ok_or(Error::State)?
            .lock()
            .map_err(|_| Error::Poisoned)?;
        r.live(&path)?;
        if l.history.count != history.count || l.positions != cursors {
            return Err(Error::State);
        }
        let Leaf {
            positions, history, ..
        } = &mut *l;
        r.consume(
            &path,
            positions,
            &call,
            || fresh((input.clock)(), &call, &self.domain),
            || history.record(tool, &values),
        )?;
        Ok(Verified {
            confirmation: Admission {
                context: ctx,
                sequence: call.seq,
            },
            #[cfg(any(test, feature = "measure"))]
            cached_hops: 0,
        })
    }
    /// Explicit maintenance between requests. Keep records for the entire allowed clock skew.
    pub fn prune(&mut self, now: u32) -> Result<()> {
        let dir = self.directory.get_mut().map_err(|_| Error::Poisoned)?;
        let expired = |exp: u32| now > exp.saturating_add(self.domain.freshness);
        let mut dead = Vec::new();
        for (id, r) in &dir.roots {
            let root = r.read().map_err(|_| Error::Poisoned)?;
            if expired(root.expires) {
                dead.push(*id)
            }
        }
        for id in dead {
            dir.roots.remove(&id);
        }
        dir.owners.retain(|_, id| dir.roots.contains_key(id));
        Ok(())
    }
}
#[cfg(test)]
impl GatewayVerifier {
    // Slot values remain in memory for comparison.
    pub(super) fn snapshot(&self) -> Bytes32 {
        let dir = self.directory.read().unwrap();
        let mut s = format!("{:?}", dir.owners);
        for (id, r) in &dir.roots {
            let r = r.read().unwrap();
            s += &format!(
                "{id:?}{:?}{:?}{:?}{:?}{:?}{:?}",
                r.expires, r.digest, r.revoked, r.registered, r.revoked_keys, r.pending
            );
            for (k, l) in &r.leaves {
                let l = l.lock().unwrap();
                s += &format!("{k:?}{:?}{:?}{:?}", l.ctx, l.history, l.positions);
            }
            for (k, v) in r.slots.read().unwrap().iter() {
                s += &format!("{k:?}{:?}", v.lock().unwrap());
            }
        }
        hash(&[s.as_bytes()])
    }
}
#[cfg(test)]
mod unit {
    use super::*;
    use std::sync::Barrier;
    fn fixture() -> (Chain, Vec<Registration>) {
        let mut rng = crate::test_rng(34, 10);
        let d = Domain::new([1; 16], 16, 1).unwrap();
        let hops = (0..3)
            .map(|i| Hop {
                key: [i + 1; 32],
                exp: 100,
                depth: 3 - i,
                map: Default::default(),
                c: Tuple {
                    #[cfg(feature = "e3")]
                    uniform: None,
                    tools: random(&mut rng),
                    tree: TreeId {
                        tag: random(&mut rng),
                        root: random(&mut rng),
                    },
                    upper: vec![[0; 32]],
                },
                proof: vec![],
                sig: Signature {
                    r: [0; 32],
                    s: [0; 32],
                },
            })
            .collect();
        let path = Chain {
            issuer: [5; 32],
            sid: [6; 16],
            dom: d.id,
            hops,
        };
        let regs = registrations(&path, 100).unwrap();
        (path, regs)
    }
    #[test]
    fn p1_through_p7_prefix_invariants() {
        let (mut path, regs) = fixture();
        let mut r = Root::default();
        assert_eq!(r.path_check(&path, &regs), Ok(0));
        r.digest = Some([9; 32]);
        assert!(r.path_check(&path, &regs).is_err());
        r.digest = Some(path.root_digest());

        r.registered.insert(path.hops[1].key, regs[1].clone());
        assert!(r.path_check(&path, &regs).is_err());
        r.registered.insert(path.hops[0].key, regs[0].clone());
        assert_eq!(r.path_check(&path, &regs), Ok(2));
        let mut alt = regs.clone();
        alt[1].parent = [7; 32];
        assert!(r.path_check(&path, &alt).is_err());
        alt = regs.clone();
        alt[0].leaf = true;
        assert!(r.path_check(&path, &alt).is_err());
        r.registered.insert(path.hops[2].key, regs[2].clone());
        assert!(r.path_check(&path, &regs).is_err());
        r.registered.remove(&path.hops[2].key);
        r.pending.insert((path.hops[1].key, path.hops[2].key), 100);
        assert!(r.path_check(&path, &regs).is_err());
        assert_eq!(r.pending.len(), 1);
        r.pending.clear();
        r.revoked_keys.insert(path.hops[1].key);
        assert!(r.path_check(&path, &regs).is_err());
        assert_eq!(registrations(&path, 101), Err(Error::Time));
        path.hops[2].depth = 2;
        assert_eq!(registrations(&path, 1), Err(Error::Depth));
        path.hops[2].depth = 1;
        path.hops[2].c.tree = path.hops[0].c.tree;
        assert_eq!(registrations(&path, 1), Err(Error::Key));
    }
    #[test]
    fn slot_precheck_is_read_only_and_commit_rechecks_each_tree() {
        let (path, _) = fixture();
        let r = Root::default();
        let mut cursors = vec![];
        let mut call = Call {
            seq: 1,
            ts: 100,
            mask: 0,
            slots: path
                .hops
                .iter()
                .enumerate()
                .map(|(i, h)| {
                    let pos = i as u16;
                    Slot {
                        switch: Some((pos, vec![])),
                        x: h.c.tree.step(&path.sid, &path.dom, pos, [9; 32]),
                    }
                })
                .collect(),
            tools: vec![],
            proof: vec![],
            signature: path.leaf().sig.clone(),
        };
        // Two branch verifications may see the same empty table.
        r.check_slots(&path, &[], &call).unwrap();
        r.check_slots(&path, &[], &call).unwrap();
        assert!(r.slots.read().unwrap().is_empty());
        r.consume(&path, &mut cursors, &call, || Ok(()), || {})
            .unwrap();
        assert_eq!(cursors, [0, 1, 2]);
        assert_eq!(r.check_slots(&path, &[], &call), Err(Error::State));
        let mut other = vec![];
        assert_eq!(
            r.consume(
                &path,
                &mut other,
                &call,
                || Ok(()),
                || panic!("duplicate switch")
            ),
            Err(Error::State)
        );
        assert!(other.is_empty());
        call.seq = 2;
        for slot in &mut call.slots {
            slot.switch = None;
            slot.x = [9; 32];
        }
        r.check_slots(&path, &cursors, &call).unwrap();
        r.check_slots(&path, &cursors, &call).unwrap();
        r.consume(&path, &mut cursors, &call, || Ok(()), || {})
            .unwrap();
        assert_eq!(r.check_slots(&path, &cursors, &call), Err(Error::Policy));
        assert_eq!(
            r.consume(
                &path,
                &mut cursors,
                &call,
                || Ok(()),
                || panic!("duplicate step")
            ),
            Err(Error::Policy)
        );
        assert!(r
            .slots
            .read()
            .unwrap()
            .values()
            .all(|v| *v.lock().unwrap() == [9; 32]));
    }
    #[test]
    fn reverse_tree_order_and_atomic_rollback() {
        let (mut path, _) = fixture();
        let r = Root::default();
        path.hops.sort_by_key(|h| h.c.tree);
        let slots = path
            .hops
            .iter()
            .map(|_| Slot {
                x: [9; 32],
                switch: None,
            })
            .collect();
        let mut call = Call {
            seq: 2,
            ts: 100,
            mask: 0,
            slots,
            tools: vec![],
            proof: vec![],
            signature: path.leaf().sig.clone(),
        };
        let mut before = vec![];
        for h in &path.hops {
            let id = h.c.tree;
            let x = id.step(&path.sid, &path.dom, 0, [9; 32]);
            before.push(x);
            r.slots.write().unwrap().insert((id, 0), Mutex::new(x));
        }
        call.slots[2].x = [8; 32];
        assert_eq!(r.check_slots(&path, &[0; 3], &call), Err(Error::Policy));
        assert_eq!(
            r.consume(
                &path,
                &mut vec![0; 3],
                &call,
                || Ok(()),
                || panic!("partial commit")
            ),
            Err(Error::Policy)
        );
        let saved: Vec<_> = r
            .slots
            .read()
            .unwrap()
            .values()
            .map(|m| *m.lock().unwrap())
            .collect();
        assert_eq!(saved, before);
        call.slots[2].x = [9; 32];
        let mut rev = path.clone();
        rev.hops.reverse();
        let gate = Barrier::new(2);
        std::thread::scope(|s| {
            let attempt = |p: &Chain| {
                gate.wait();
                r.consume(p, &mut vec![0; 3], &call, || Ok(()), || {})
            };
            let a = s.spawn(move || attempt(&path));
            let b = attempt(&rev);
            assert_ne!(a.join().unwrap().is_ok(), b.is_ok());
        });
        assert!(r
            .slots
            .read()
            .unwrap()
            .values()
            .all(|m| *m.lock().unwrap() == [9; 32]));
    }
}
