//! Receipts must be carried on the authenticated gateway response channel.
use super::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Ok = 0,
    AlreadyRevoked = 1,
    ParentUnregistered = 2,
    BadSignature = 3,
    ParentMismatch = 4,
    CapExceeded = 5,
    InvalidContext = 6,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub request_id: Bytes32,
    pub reason: Reason,
}
impl Receipt {
    fn new(request: &[u8], reason: Reason) -> Self {
        Self {
            request_id: hash(&[b"REVOKE-ACK", request]),
            reason,
        }
    }
    pub fn success(&self) -> bool {
        matches!(self.reason, Reason::Ok | Reason::AlreadyRevoked)
    }
    pub fn bytes(&self) -> [u8; 34] {
        let mut out = [0; 34];
        out[..32].copy_from_slice(&self.request_id);
        out[32] = self.success() as u8;
        out[33] = self.reason as u8;
        out
    }
    pub fn check(request: &[u8], b: &[u8]) -> Result<Self> {
        if b.len() != 34 {
            return Err(Error::Encoding);
        }
        let reason = match b[33] {
            0 => Reason::Ok,
            1 => Reason::AlreadyRevoked,
            2 => Reason::ParentUnregistered,
            3 => Reason::BadSignature,
            4 => Reason::ParentMismatch,
            5 => Reason::CapExceeded,
            6 => Reason::InvalidContext,
            _ => return Err(Error::Encoding),
        };
        let r = Self::new(request, reason);
        if b != r.bytes() {
            return Err(Error::Encoding);
        }
        Ok(r)
    }
}
fn signed(k: &KeyPair, body: Vec<u8>, rng: &mut (impl RngCore + CryptoRng)) -> Vec<u8> {
    let sig = k.sign(b"REVOKE", &body, rng);
    [b"REVOKE".as_slice(), &body, &sig.to_bytes()].concat()
}
/// Keep the returned bytes for all affected verifiers and retries.
pub fn revoke_root(
    k: &KeyPair,
    sid: Id,
    exp: u32,
    rng: &mut (impl RngCore + CryptoRng),
) -> Vec<u8> {
    let mut b = b"ROOT".to_vec();
    b.extend(k.public);
    b.extend(sid);
    b.extend(exp.to_le_bytes());
    signed(k, b, rng)
}
pub(super) fn subtree(
    k: &KeyPair,
    issuer: Bytes32,
    sid: Id,
    child: Bytes32,
    rng: &mut (impl RngCore + CryptoRng),
) -> Vec<u8> {
    let mut b = b"SUBTREE".to_vec();
    b.extend(issuer);
    b.extend(sid);
    b.extend(k.public);
    b.extend(child);
    signed(k, b, rng)
}
enum Target {
    Root(u32),
    Edge(Bytes32, Bytes32),
}
struct Rev {
    issuer: Bytes32,
    sid: Id,
    target: Target,
    sig: Signature,
}
impl Rev {
    fn read(wire: &[u8]) -> Result<Self> {
        let body = wire.strip_prefix(b"REVOKE").ok_or(Error::Encoding)?;
        let (sub, rest) = if let Some(b) = body.strip_prefix(b"SUBTREE") {
            (true, b)
        } else {
            (false, body.strip_prefix(b"ROOT").ok_or(Error::Encoding)?)
        };
        let mut r = Reader::new(rest);
        let issuer = r.take()?;
        public_key(&issuer)?;
        let sid = r.take()?;
        let target = if sub {
            let parent = r.take()?;
            let child = r.take()?;
            public_key(&parent)?;
            public_key(&child)?;
            Target::Edge(parent, child)
        } else {
            Target::Root(r.u32()?)
        };
        let sig = Signature::from_bytes(r.slice(64)?)?;
        r.finish()?;
        Ok(Self {
            issuer,
            sid,
            target,
            sig,
        })
    }
}
impl GatewayVerifier {
    pub fn revoke(&self, wire: &[u8], clock: impl Fn() -> u32) -> Result<Receipt> {
        Ok(Receipt::new(wire, self.apply_revocation(wire, clock)?))
    }
    fn apply_revocation(&self, wire: &[u8], clock: impl Fn() -> u32) -> Result<Reason> {
        let Ok(v) = Rev::read(wire) else {
            return Ok(Reason::InvalidContext);
        };
        if !self.trusted.contains(&v.issuer) {
            return Ok(Reason::InvalidContext);
        }
        let verify = |pk: &Bytes32| {
            v.sig
                .verify(pk, b"REVOKE", &wire[6..wire.len() - 64])
                .is_ok()
        };
        let expired = |exp: u32| clock() > exp.saturating_add(self.domain.freshness);
        let id = (v.issuer, v.sid);
        match v.target {
            Target::Root(exp) => {
                let mut dir = self.directory.write().map_err(|_| Error::Poisoned)?;
                // Publish a pre-registration mark only after every check succeeds.
                let state = dir.roots.get(&id).cloned().unwrap_or_default();
                let mut r = state.write().map_err(|_| Error::Poisoned)?;
                if !verify(&v.issuer) {
                    return Ok(Reason::BadSignature);
                }
                if expired(exp) || ((r.revoked || r.digest.is_some()) && r.expires != exp) {
                    return Ok(Reason::InvalidContext);
                }
                if r.revoked {
                    return Ok(Reason::AlreadyRevoked);
                }
                r.revoked = true;
                r.expires = exp;
                drop(r);
                dir.roots.entry(id).or_insert(state);
            }
            Target::Edge(parent, child) => {
                let dir = self.directory.read().map_err(|_| Error::Poisoned)?;
                let Some(state) = dir.roots.get(&id) else {
                    return Ok(Reason::ParentUnregistered);
                };
                let mut r = state.write().map_err(|_| Error::Poisoned)?;
                if !verify(&parent) {
                    return Ok(Reason::BadSignature);
                }
                if expired(r.expires) {
                    return Ok(Reason::InvalidContext);
                }
                if !r.registered.get(&parent).is_some_and(|reg| !reg.leaf) {
                    return Ok(Reason::ParentUnregistered);
                }
                if r.pending.contains_key(&(parent, child)) {
                    return Ok(Reason::AlreadyRevoked);
                }
                if let Some(reg) = r.registered.get(&child) {
                    if reg.parent != parent {
                        return Ok(Reason::ParentMismatch);
                    }
                    if !r.revoked_keys.insert(child) {
                        return Ok(Reason::AlreadyRevoked);
                    }
                } else {
                    if r.pending.keys().filter(|(p, _)| *p == parent).count()
                        >= self.domain.max_quota as usize
                    {
                        return Ok(Reason::CapExceeded);
                    }
                    let exp = r.expires;
                    r.pending.insert((parent, child), exp);
                }
            }
        }
        Ok(Reason::Ok)
    }
}
