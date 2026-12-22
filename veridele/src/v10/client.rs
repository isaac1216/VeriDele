use super::*;
use path::Openings;
use sv_agg::Statement;

#[cfg(test)]
#[path = "e5.rs"]
mod e5;

struct Material {
    domain: Domain,
    chain: Chain,
    policy: Policy,
    blinds: Vec<Scalar>,
    openings: Vec<Openings>,
    grants: Vec<Vec<Block>>,
}
/// Private transfer. Do not send this object or the grants to the verifier.
pub struct Handoff {
    items: Vec<Material>,
    beta: Scalar,
}
#[derive(PartialEq, Eq)]
enum Role {
    Unused,
    Internal,
    Leaf,
    Closed,
}
struct Pending {
    sequence: u32,
    tool: u32,
    values: Vec<u32>,
}
/// Single owner: a credential cannot be cloned or used as both a leaf and a delegator.
pub struct Credential {
    m: Material,
    others: BTreeMap<Id, Material>,
    key: KeyPair,
    ctx: Bytes32,
    role: Role,
    history: History,
    pending: Option<Pending>,
}
pub struct Presentation {
    pub wire: Vec<u8>,
    pub sequence: u32,
    pub context: Bytes32,
    pub mask: u8,
    pub switch: bool,
}
fn blank() -> Signature {
    Signature {
        r: [0; 32],
        s: [0; 32],
    }
}
fn new_key(receiver: &Bytes32, rng: &mut (impl RngCore + CryptoRng)) -> Result<(Bytes32, Scalar)> {
    let p = public_key(receiver)?;
    loop {
        let b = Scalar::random(&mut *rng);
        let k = (p + crate::base_mul(&b)).compress().to_bytes();
        if k != [0; 32] {
            return Ok((k, b));
        }
    }
}
/// Each policy is local to a service. Expiration and depth are shared by the hop.
pub fn authorize(
    policies: &[(Domain, Policy)],
    issuer: &KeyPair,
    receiver: &Bytes32,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Handoff> {
    for (domain, _) in policies {
        if !domain.rules()?.trusted.contains(&issuer.public) {
            return Err(Error::Trust);
        }
    }
    let mut sid = [0; 16];
    rng.fill_bytes(&mut sid);
    issue_domains(policies, issuer, receiver, sid, rng)
}
// Explicit session IDs are private to this module and fixed test fixtures.
pub(super) fn issue_domains(
    policies: &[(Domain, Policy)],
    issuer: &KeyPair,
    receiver: &Bytes32,
    sid: Id,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Handoff> {
    let (handoff, _) = prepare(policies, receiver, issuer, sid, None, rng)?;
    Ok(handoff)
}
#[cfg(test)]
pub(super) fn issue(
    d: &Domain,
    issuer: &KeyPair,
    receiver: &Bytes32,
    sid: Id,
    policy: Policy,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Handoff> {
    issue_domains(&[(d.clone(), policy)], issuer, receiver, sid, rng)
}

type Inventory = BTreeMap<Id, Vec<Vec<Block>>>;
// All allocations are staged until every domain and proof has succeeded.
fn prepare(
    policies: &[(Domain, Policy)],
    receiver: &Bytes32,
    signer: &KeyPair,
    sid: Id,
    parent: Option<&Credential>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Handoff, Inventory)> {
    let (first, common) = policies.first().ok_or(Error::Domain)?;
    first.validate()?;
    if policies.len() > 1usize << first.map_height {
        return Err(Error::Domain);
    }
    let mut ids = BTreeSet::new();
    let mut inventory = Inventory::new();
    let mut items = Vec::new();
    let mut witnesses = Vec::new();
    let (key, beta) = new_key(receiver, rng)?;
    let tag = random(rng);
    for (d, p) in policies {
        d.validate()?;
        p.validate(d)?;
        if !ids.insert(d.id) || d.map_height != first.map_height {
            return Err(Error::Domain);
        }
        if (p.exp, p.depth) != (common.exp, common.depth) {
            return Err(Error::Policy);
        }
        #[cfg(feature = "e3")]
        let uniform = if d.uniform() {
            if policies.len() != 1 || parent.is_some_and(|v| v.role != Role::Unused) {
                return Err(Error::State);
            }
            Some(e3::make(
                p,
                tag,
                parent.map(|v| (&v.m.policy, v.m.blinds.as_slice())),
                rng,
            )?)
        } else {
            None
        };
        #[cfg(not(feature = "e3"))]
        let uniform = None;
        let (c, blinds, tools, blocks) =
            uniform.unwrap_or_else(|| Tuple::make(d, &sid, p, tag, rng));
        let (mut chain, mut openings, mut grants) = if let Some(parent) = parent {
            let m = parent.material(&d.id).ok_or(Error::Domain)?;
            if &m.domain != d {
                return Err(Error::Domain);
            }
            if p.depth >= m.policy.depth || m.chain.hops.len() >= K_MAX {
                return Err(Error::Depth);
            }
            if p.exp > m.policy.exp
                || p.quota > m.policy.quota
                || p.tools.iter().zip(&m.policy.tools).any(|(&a, &b)| a && !b)
            {
                return Err(Error::Policy);
            }
            let diff = m
                .policy
                .upper
                .iter()
                .zip(&p.upper)
                .map(|(a, b)| a.checked_sub(*b).map(u64::from).ok_or(Error::Policy))
                .collect::<Result<Vec<_>>>()?;
            let delta: Vec<_> = m
                .blinds
                .iter()
                .take(d.dimensions)
                .zip(&blinds)
                .map(|(a, b)| a - b)
                .collect();
            witnesses.push((diff, delta));
            let mut stock = m.grants.clone();
            let mut grants = Vec::new();
            for (g, h) in stock.iter_mut().zip(&m.chain.hops) {
                grants.push(if d.uniform() {
                    vec![]
                } else {
                    slot_tree::split(&sid, d, h.c.tree, g, p.quota)?
                });
            }
            inventory.insert(d.id, stock);
            let mut paths = m.openings.clone();
            for map in &mut paths {
                map.retain(|&t, _| p.tools[t as usize]);
            }
            (m.chain.clone(), paths, grants)
        } else {
            (
                Chain {
                    issuer: signer.public,
                    sid,
                    dom: d.id,
                    hops: vec![],
                },
                vec![],
                vec![],
            )
        };
        chain.hops.push(Hop {
            key,
            exp: p.exp,
            depth: p.depth,
            c,
            map: Default::default(),
            proof: vec![],
            sig: blank(),
        });
        openings.push(tools);
        grants.push(blocks);
        items.push(Material {
            domain: d.clone(),
            chain,
            policy: p.clone(),
            blinds,
            openings,
            grants,
        });
    }
    domain_map::build(
        first.map_height,
        &mut items.iter_mut().map(|m| &mut m.chain).collect::<Vec<_>>(),
        rng,
    )?;
    for (m, (diff, delta)) in items.iter_mut().zip(witnesses) {
        m.chain.append_proof(&diff, &delta, rng)?;
    }
    let i = items[0].chain.hops.len() - 1;
    let (purpose, msg) = items[0].chain.signing(i);
    let sig = signer.sign(purpose, &msg, rng);
    for m in &mut items {
        let (label, fields) = m.chain.signing(i);
        if label != purpose || fields != msg {
            return Err(Error::Domain);
        }
        m.chain.hops[i].sig = sig.clone();
    }
    Ok((Handoff { items, beta }, inventory))
}

impl Handoff {
    /// Retain this identifier for root revocation, including before activation.
    pub fn sid(&self) -> Id {
        self.items[0].chain.sid
    }
    /// E1 logical packed payload, not a transport codec. The public rules,
    /// tool bitmap and current quota determine all variable record counts.
    /// Benchmark output excludes private openings and block seeds.
    #[cfg(feature = "measure")]
    pub(super) fn payload_size(&self) -> usize {
        let mut n = 32 + 4; // beta and number of domains
        for m in &self.items {
            n += 16 + m.chain.bytes().len();
            n += m.policy.tools.len().div_ceil(8) + 4 * m.policy.upper.len() + 9;
            n += 32 * m.blinds.len();
            for opening in m.openings.iter().flat_map(|map| map.values()) {
                n += 32 * (1 + opening.siblings.len());
            }
            for block in m.grants.iter().flatten() {
                n += 38 + 32 * block.path.len();
            }
        }
        n
    }

    pub fn grant_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        for g in self.items.iter().flat_map(|m| m.grants.iter().flatten()) {
            b.extend(g.pos.to_le_bytes());
            b.extend(g.seed);
            b.extend(g.steps.to_le_bytes());
            for s in &g.path {
                b.extend(s);
            }
        }
        b
    }
    pub fn accept_root(
        self,
        d: &Domain,
        owner: &KeyPair,
        issuer: &Bytes32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Credential> {
        if self.items.first().is_none_or(|m| m.chain.hops.len() != 1) {
            return Err(Error::Trust);
        }
        self.accept_domains(std::slice::from_ref(d), owner, issuer, rng)
    }
    pub fn accept(
        self,
        d: &Domain,
        owner: &KeyPair,
        issuer: &Bytes32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Credential> {
        if self.items.first().is_none_or(|m| m.chain.hops.len() < 2) {
            return Err(Error::Trust);
        }
        self.accept_domains(std::slice::from_ref(d), owner, issuer, rng)
    }
    /// The receiver supplies the expected issuer and the public rules for all retained domains.
    pub fn accept_domains(
        mut self,
        domains: &[Domain],
        owner: &KeyPair,
        issuer: &Bytes32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Credential> {
        let local = self.check_paths(domains, issuer)?;
        // Bind the receiver's own parser after matching every public rule.
        for (material, domain) in self.items.iter_mut().zip(local) {
            material.domain = domain.clone();
        }
        self.receive(owner, rng)
    }
    fn check_paths<'a>(&self, domains: &'a [Domain], issuer: &Bytes32) -> Result<Vec<&'a Domain>> {
        let first = self.items.first().ok_or(Error::Domain)?;
        let mut rules: BTreeMap<_, _> = domains.iter().map(|d| (d.id, d)).collect();
        if rules.len() != domains.len() || rules.len() != self.items.len() {
            return Err(Error::Domain);
        }
        let mut local = Vec::with_capacity(domains.len());
        let mut positions = vec![BTreeSet::new(); first.chain.hops.len()];
        for m in &self.items {
            let d = &m.domain;
            d.validate()?;
            let path = &m.chain;
            let expected = rules.remove(&path.dom).ok_or(Error::Domain)?;
            if expected != d || d.map_height != first.domain.map_height {
                return Err(Error::Domain);
            }
            local.push(expected);
            if path.issuer != *issuer || path.sid != first.chain.sid {
                return Err(Error::Trust);
            }
            if path.hops.len() != first.chain.hops.len() || !(1..=K_MAX).contains(&path.hops.len())
            {
                return Err(Error::Depth);
            }
            gateway::registrations(path, 0)?;
            for (i, (h, ref_h)) in path.hops.iter().zip(&first.chain.hops).enumerate() {
                if h.message(i == 0) != ref_h.message(i == 0) || h.sig != ref_h.sig {
                    return Err(Error::Domain);
                }
                if !positions[i].insert(h.map.position) {
                    return Err(Error::Domain);
                }
                h.map.check(d, &path.sid, &h.c)?;
                path.verify_hop(i)?;
            }
        }
        Ok(local)
    }
    fn receive(
        mut self,
        owner: &KeyPair,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Credential> {
        let key = KeyPair::from_secret(owner.secret() + self.beta)?;
        for m in &mut self.items {
            let d = &m.domain;
            let p = &m.policy;
            p.validate(d)?;
            let h = m.chain.leaf();
            if h.key != key.public || h.exp != p.exp || h.depth != p.depth {
                return Err(Error::Key);
            }
            #[cfg(feature = "e3")]
            if d.uniform() {
                e3::receipt(&h.c, p, &m.blinds)?;
            }
            if m.blinds.len() != d.dimensions + if d.uniform() { d.tools + 1 } else { 0 }
                || m.openings.len() != m.chain.hops.len()
                || m.grants.len() != m.chain.hops.len()
            {
                return Err(Error::Policy);
            }
            for (i, &u) in p.upper.iter().enumerate() {
                if h.c.upper.get(i) != Some(&commitment(u, m.blinds[i])) {
                    return Err(Error::Policy);
                }
            }
            for (i, h) in m.chain.hops.iter().enumerate() {
                let g = &mut m.grants[i];
                if !d.uniform() {
                    slot_tree::validate(&m.chain.sid, d, h.c.tree, g, p.quota)?;
                    slot_tree::order(g, d.block, rng);
                }
                if m.openings[i].len() != p.tools.iter().filter(|&&v| v).count() {
                    return Err(Error::Tool);
                }
                for (t, &allowed) in p.tools.iter().enumerate() {
                    if allowed {
                        h.c.check_tool(
                            d,
                            &m.chain.sid,
                            t as u32,
                            m.openings[i].get(&(t as u32)).ok_or(Error::Tool)?,
                        )?;
                    }
                }
            }
        }
        let mut iter = self.items.into_iter();
        let m = iter.next().ok_or(Error::Domain)?;
        Ok(Credential {
            ctx: m.chain.context(),
            history: History::new(&m.domain),
            m,
            others: iter.map(|x| (x.domain.id, x)).collect(),
            key,
            role: Role::Unused,
            pending: None,
        })
    }
}
impl Credential {
    pub fn domain(&self) -> &Domain {
        &self.m.domain
    }
    pub fn issuer(&self) -> Bytes32 {
        self.m.chain.issuer
    }
    pub fn pseudonym(&self) -> Bytes32 {
        self.key.public
    }
    fn material(&self, id: &Id) -> Option<&Material> {
        if self.m.domain.id == *id {
            Some(&self.m)
        } else {
            self.others.get(id)
        }
    }
    pub fn public_path(&self) -> Vec<u8> {
        self.m.chain.bytes()
    }
    pub fn path_for(&self, id: &Id) -> Result<Vec<u8>> {
        Ok(self.material(id).ok_or(Error::Domain)?.chain.bytes())
    }
    /// A leaf fixes a single domain before its first call. No switching after use.
    pub fn select_domain(&mut self, id: Id) -> Result<()> {
        if self.role != Role::Unused {
            return Err(Error::State);
        }
        if self.m.domain.id != id {
            self.m = self.others.remove(&id).ok_or(Error::Domain)?;
        }
        self.others.clear();
        self.ctx = self.m.chain.context();
        self.history = History::new(&self.m.domain);
        Ok(())
    }
    pub fn remaining(&self) -> u32 {
        self.remaining_in(&self.m.domain.id).unwrap()
    }
    pub fn remaining_in(&self, id: &Id) -> Result<u32> {
        let m = self.material(id).ok_or(Error::Domain)?;
        Ok(match self.role {
            Role::Closed => 0,
            Role::Leaf => m.policy.quota - self.history.count,
            Role::Unused if m.domain.uniform() => m.policy.quota,
            _ => m.grants[0].iter().map(|b| b.steps).sum(),
        })
    }
    pub fn delegate(
        &mut self,
        receiver: &Bytes32,
        policy: Policy,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Handoff> {
        if !self.others.is_empty() {
            return Err(Error::Domain);
        }
        self.delegate_domains(receiver, &[(self.m.domain.clone(), policy)], rng)
    }
    pub fn delegate_domains(
        &mut self,
        receiver: &Bytes32,
        policies: &[(Domain, Policy)],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Handoff> {
        if !matches!(self.role, Role::Unused | Role::Internal) {
            return Err(Error::State);
        }
        let (handoff, stock) = prepare(
            policies,
            receiver,
            &self.key,
            self.m.chain.sid,
            Some(self),
            rng,
        )?;
        for (id, g) in stock {
            let m = if id == self.m.domain.id {
                &mut self.m
            } else {
                self.others.get_mut(&id).unwrap()
            };
            m.grants = g;
        }
        self.role = Role::Internal;
        Ok(handoff)
    }
    pub fn revoke_child(
        &self,
        child: Bytes32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>> {
        if self.role != Role::Internal {
            return Err(Error::State);
        }
        public_key(&child)?;
        Ok(revocation::subtree(
            &self.key,
            self.m.chain.issuer,
            self.m.chain.sid,
            child,
            rng,
        ))
    }
    /// Generate a single in-flight request. No cursor is advanced before confirmation.
    pub fn present(
        &mut self,
        req: &[u8],
        ts: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Presentation> {
        self.prove_with(req, Domain::request, ts, rng)
    }
    // Test fixtures use a fixed parser for unpublished domains.
    // Published rules take precedence.
    #[cfg(test)]
    pub(super) fn prove(
        &mut self,
        req: &[u8],
        extract: fn(&[u8]) -> Result<(u32, Vec<u32>)>,
        ts: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Presentation> {
        if self.m.domain.rules.is_some() {
            return self.present(req, ts, rng);
        }
        self.prove_with(req, |d, body| d.validate_values(extract(body)?), ts, rng)
    }
    fn prove_with(
        &mut self,
        req: &[u8],
        extract: impl FnOnce(&Domain, &[u8]) -> Result<(u32, Vec<u32>)>,
        ts: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Presentation> {
        if self.pending.is_some() || !matches!(self.role, Role::Unused | Role::Leaf) {
            return Err(Error::State);
        }
        if !self.others.is_empty() {
            return Err(Error::Domain);
        }
        let d = &self.m.domain;
        let m = &self.m;
        let p = &m.policy;
        let (tool, values) = extract(d, req)?;
        if !p.tools[tool as usize] {
            return Err(Error::Tool);
        }
        if ts > p.exp {
            return Err(Error::Time);
        }
        if self.history.count >= p.quota || values.iter().zip(&p.upper).any(|(a, b)| a > b) {
            return Err(Error::Policy);
        }
        let used = self.history.count;
        let seq = used + 1;
        let mut slots = Vec::new();
        let mut tools = Vec::new();
        for (i, h) in m.chain.hops.iter().enumerate() {
            if !d.uniform() {
                let block = &m.grants[i][(used / d.block) as usize];
                slots.push(block.reveal(&m.chain.sid, d, h.c.tree, used % d.block)?);
            }
            if d.full_check() || !self.history.opened.contains(&tool) {
                tools.push(m.openings[i][&tool].clone());
            }
        }
        let mask = self.history.mask(d, &values);
        let mut call = Call {
            seq,
            ts,
            mask,
            slots,
            tools,
            proof: Vec::new(),
            signature: blank(),
        };
        if mask != 0 {
            let stmt = Statement::new(
                &self.ctx,
                &m.chain.leaf().c.upper,
                &call,
                &self.history,
                &values,
                req,
            )?;
            #[cfg(feature = "e3")]
            let bp = if d.mode.bp() {
                Some(stmt.prove_bp(&p.upper, &values, &m.blinds, rng)?)
            } else {
                None
            };
            #[cfg(not(feature = "e3"))]
            let bp = None;
            call.proof = match bp {
                Some(proof) => proof,
                None => stmt.prove(&p.upper, &values, &m.blinds, rng)?,
            };
        }
        #[cfg(feature = "e3")]
        if d.uniform() {
            let ad = call.signed(&self.ctx, req);
            call.proof.extend(e3::prove(
                b"E3/quota",
                &ad,
                &[u64::from(p.quota - seq)],
                &[m.blinds[d.dimensions]],
                32,
                rng,
            )?);
        }
        call.signature = self.key.sign(b"INVOKE", &call.signed(&self.ctx, req), rng);
        self.role = Role::Leaf;
        self.pending = Some(Pending {
            sequence: seq,
            tool,
            values,
        });
        Ok(Presentation {
            wire: call.encode_path(&m.chain, d.full_check()),
            sequence: seq,
            context: self.ctx,
            mask,
            switch: call.switch(),
        })
    }
    /// Accept only an authenticated response matching the pending (context, sequence).
    pub fn confirm(&mut self, ack: &Admission) -> Result<()> {
        let pending = self.pending.take().ok_or(Error::State)?;
        if ack.context != self.ctx || ack.sequence != pending.sequence {
            self.abort();
            return Err(Error::State);
        }
        self.history.record(pending.tool, &pending.values);
        Ok(())
    }
    pub fn abort(&mut self) {
        self.pending = None;
        self.role = Role::Closed;
    }
}
#[cfg(test)]
#[test]
fn private_handoff_rejects_wrong_material_and_duplicate_grants() {
    let mut rng = crate::test_rng(100, 3);
    let d = Domain::new([0; 16], 16, 2).unwrap();
    let user = KeyPair::generate(&mut rng);
    let root = KeyPair::generate(&mut rng);
    let policy = Policy {
        tools: vec![true; 16],
        upper: vec![7, 8],
        quota: 16,
        depth: 1,
        exp: 999,
    };
    for fault in 0..4 {
        let mut h = issue(&d, &root, &user.public, [1; 16], policy.clone(), &mut rng).unwrap();
        match fault {
            0 => h.items[0].grants[0][0] = h.items[0].grants[0][1].clone(),
            1 => h.items[0].openings[0].get_mut(&3).unwrap().salt[0] ^= 1,
            2 => h.items[0].blinds[1] += Scalar::ONE,
            _ => h.items[0].grants[0][1].steps = 1,
        }
        assert!(h.accept_root(&d, &user, &root.public, &mut rng).is_err());
    }
}

#[cfg(test)]
#[test]
fn recipient_validates_signed_hops_and_openings() {
    let mut rng = crate::test_rng(604, 81);
    let d = Domain::new([1; 16], 16, 2).unwrap();
    let issuer = KeyPair::generate(&mut rng);
    let agent = KeyPair::generate(&mut rng);
    let leaf = KeyPair::generate(&mut rng);
    let policy = Policy {
        tools: vec![true; 16],
        upper: vec![7, 9],
        quota: 48,
        depth: 2,
        exp: 500,
    };
    let mut root = issue(
        &d,
        &issuer,
        &agent.public,
        [5; 16],
        policy.clone(),
        &mut rng,
    )
    .unwrap()
    .accept_root(&d, &agent, &issuer.public, &mut rng)
    .unwrap();
    for i in 0..6 {
        let mut h = root
            .delegate(
                &leaf.public,
                Policy {
                    quota: 8,
                    depth: 1,
                    ..policy.clone()
                },
                &mut rng,
            )
            .unwrap();
        let hops = &mut h.items[0].chain.hops;
        match i {
            0 => hops[0].sig.s[0] ^= 1,
            1 => hops[1].sig.s[0] ^= 1,
            2 => hops[0].map.salt[0] ^= 1,
            3 => hops[1].map.siblings[0][0] ^= 1,
            4 => hops[1].proof[0] ^= 1,
            _ => {}
        }
        let expected = if i == 5 { agent.public } else { issuer.public };
        assert!(h.accept(&d, &leaf, &expected, &mut rng).is_err());
    }
}
