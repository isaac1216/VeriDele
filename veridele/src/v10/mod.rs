//! VeriDele paper protocol. Authenticated confidential transport is supplied by the caller.
use crate::{
    hash, merkle, point, public_key,
    schnorr::{KeyPair, Signature},
    wire::Reader,
    Bytes32, Error, Result, K_MAX,
};
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
mod client;
mod domain_map;
#[cfg(feature = "measure")]
mod e1;
#[cfg(feature = "measure")]
mod e4;
#[cfg(feature = "e3")]
mod e3;
mod gateway;
mod path;
mod revocation;
mod slot_tree;
mod sv_agg;
mod wire;
pub use client::{authorize, Credential, Handoff, Presentation};
#[cfg(test)]
use client::{issue, issue_domains};
pub use gateway::{Admission, GatewayVerifier};
use path::{Chain, Hop, Tuple};
pub use revocation::{revoke_root, Reason, Receipt};
use slot_tree::{Block, Slot, TreeId};
use wire::Call;

fn commitment(value: u32, blind: Scalar) -> Bytes32 {
    crate::pedersen()
        .commit(Scalar::from(value), blind)
        .compress()
        .to_bytes()
}

pub type Id = [u8; 16];
type Extractor = dyn Fn(&[u8]) -> Result<(u32, Vec<u32>)> + Send + Sync;

struct Rules {
    version: u32,
    trusted: BTreeSet<Bytes32>,
    used: Vec<u8>,
    extract: Box<Extractor>,
}
// Domain derives equality for its identifier and all public parameters.
// The service assigns a version to its tool catalog, units and Extract semantics.
// Each participant binds its own implementation of that published version.
impl PartialEq for Rules {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version && self.trusted == other.trusted && self.used == other.used
    }
}
impl Eq for Rules {}
impl std::fmt::Debug for Rules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rules")
            .field("version", &self.version)
            .field("trusted", &self.trusted)
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub(crate) id: Id,
    pub(crate) tools: usize,
    pub(crate) dimensions: usize,
    pub(crate) block: u32,
    pub(crate) max_quota: u32,
    /// Public system parameter h_D, common to all domains in a delegation tree.
    pub(crate) map_height: u8,
    pub(crate) freshness: u32,
    rules: Option<Arc<Rules>>,
    forced_first: bool,
    #[cfg(feature = "e3")]
    mode: e3::Mode,
}
impl Domain {
    fn uniform(&self) -> bool {
        #[cfg(feature = "e3")]
        {
            matches!(self.mode, e3::Mode::WithoutI | e3::Mode::WithoutBoth)
        }
        #[cfg(not(feature = "e3"))]
        {
            false
        }
    }
    fn full_check(&self) -> bool {
        #[cfg(feature = "e3")]
        {
            matches!(self.mode, e3::Mode::WithoutII | e3::Mode::WithoutBoth)
        }
        #[cfg(not(feature = "e3"))]
        {
            false
        }
    }
    fn numeric_len(&self, mask: u8) -> usize {
        #[cfg(feature = "e3")]
        if mask != 0 && self.mode.bp() {
            return path::bp_length(mask.count_ones() as usize);
        }
        sv_agg::length(mask)
    }
    fn proof_len(&self, mask: u8) -> usize {
        self.numeric_len(mask)
            + if self.uniform() {
                path::bp_length(1)
            } else {
                0
            }
    }
    pub fn new(id: Id, tools: usize, dimensions: usize) -> Result<Self> {
        let d = Self {
            id,
            tools,
            dimensions,
            block: 8,
            max_quota: 512,
            map_height: 8,
            freshness: 60,
            rules: None,
            forced_first: false,
            #[cfg(feature = "e3")]
            mode: e3::Mode::Reference,
        };
        d.validate()?;
        Ok(d)
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn tools(&self) -> usize {
        self.tools
    }
    pub fn dimensions(&self) -> usize {
        self.dimensions
    }
    pub fn block(&self) -> u32 {
        self.block
    }
    pub fn max_quota(&self) -> u32 {
        self.max_quota
    }
    pub fn map_height(&self) -> u8 {
        self.map_height
    }
    pub fn freshness(&self) -> u32 {
        self.freshness
    }
    pub fn with_limits(
        mut self,
        block: u32,
        max_quota: u32,
        map_height: u8,
        freshness: u32,
    ) -> Result<Self> {
        if self.rules.is_some() {
            return Err(Error::Domain);
        }
        self.block = block;
        self.max_quota = max_quota;
        self.map_height = map_height;
        self.freshness = freshness;
        self.validate()?;
        Ok(self)
    }
    /// Publish the service's recognized keys, active dimensions per tool, and
    /// deterministic parser of the complete business request in fixed units.
    pub fn publish(
        self,
        issuers: &[Bytes32],
        used: &[u8],
        extract: impl Fn(&[u8]) -> Result<(u32, Vec<u32>)> + Send + Sync + 'static,
    ) -> Result<Self> {
        self.publish_versioned(1, issuers, used, extract)
    }
    /// The version is public configuration scoped to this domain. Change it
    /// when the tool mapping, fixed units or extraction semantics change.
    pub fn publish_versioned(
        mut self,
        version: u32,
        issuers: &[Bytes32],
        used: &[u8],
        extract: impl Fn(&[u8]) -> Result<(u32, Vec<u32>)> + Send + Sync + 'static,
    ) -> Result<Self> {
        self.validate()?;
        if self.rules.is_some()
            || used.len() != self.tools
            || used
                .iter()
                .any(|&mask| (mask as usize) >> self.dimensions != 0)
        {
            return Err(Error::Domain);
        }
        let mut trusted = BTreeSet::new();
        for key in issuers {
            public_key(key)?;
            trusted.insert(*key);
        }
        self.rules = Some(Arc::new(Rules {
            version,
            trusted,
            used: used.to_vec(),
            extract: Box::new(extract),
        }));
        Ok(self)
    }
    fn rules(&self) -> Result<&Rules> {
        self.rules.as_deref().ok_or(Error::Domain)
    }
    /// Only for the internal, single-chain reference comparison.
    #[cfg(test)]
    fn degenerate(id: Id, n: usize) -> Self {
        Self {
            block: 512,
            forced_first: true,
            ..Self::new(id, n, 1).unwrap()
        }
    }
    pub(crate) fn validate(&self) -> Result<()> {
        merkle::depth(self.tools)?;
        if !(1..=8).contains(&self.dimensions)
            || self.map_height > 16
            || self.block == 0
            || self.max_quota == 0
            || self.max_quota.div_ceil(self.block) > 65536
        {
            return Err(Error::Policy);
        }
        Ok(())
    }
    fn height(&self) -> usize {
        self.max_quota
            .div_ceil(self.block)
            .next_power_of_two()
            .trailing_zeros() as usize
    }
    fn request(&self, req: &[u8]) -> Result<(u32, Vec<u32>)> {
        self.validate_values((self.rules()?.extract)(req)?)
    }
    fn validate_values(&self, (t, v): (u32, Vec<u32>)) -> Result<(u32, Vec<u32>)> {
        if t as usize >= self.tools {
            return Err(Error::Tool);
        }
        if v.len() != self.dimensions {
            return Err(Error::Encoding);
        }
        if let Some(binding) = &self.rules {
            let used = *binding.used.get(t as usize).ok_or(Error::Domain)?;
            if v.iter()
                .enumerate()
                .any(|(i, &x)| used & (1 << i) == 0 && x != 0)
            {
                return Err(Error::Encoding);
            }
        }
        Ok((t, v))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub tools: Vec<bool>,
    pub upper: Vec<u32>,
    pub quota: u32,
    pub exp: u32,
    pub depth: u8,
}
impl Policy {
    fn validate(&self, d: &Domain) -> Result<()> {
        if self.tools.len() != d.tools
            || self.upper.len() != d.dimensions
            || !(1..=d.max_quota).contains(&self.quota)
        {
            return Err(Error::Policy);
        }
        if self.depth as usize >= K_MAX {
            return Err(Error::Depth);
        }
        Ok(())
    }
}
/// Call during issuer/verifier initialization, outside per-session work.
pub fn initialize() {
    let _ = path::bp();
    sv_agg::initialize();
}
fn random(rng: &mut (impl RngCore + CryptoRng)) -> Bytes32 {
    let mut x = [0; 32];
    rng.fill_bytes(&mut x);
    x
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct History {
    count: u32,
    max: Vec<u32>,
    opened: BTreeSet<u32>,
}
impl History {
    fn new(d: &Domain) -> Self {
        Self {
            count: 0,
            max: vec![0; d.dimensions],
            opened: BTreeSet::new(),
        }
    }
    fn mask(&self, d: &Domain, v: &[u32]) -> u8 {
        if d.full_check() {
            return u8::MAX >> (8 - d.dimensions);
        }
        v.iter()
            .zip(&self.max)
            .enumerate()
            .fold(0, |m, (i, (x, y))| {
                m | ((x > y || self.count == 0 && d.forced_first) as u8) << i
            })
    }
    fn record(&mut self, t: u32, v: &[u32]) {
        self.count += 1;
        self.opened.insert(t);
        for (y, x) in self.max.iter_mut().zip(v) {
            *y = (*y).max(*x)
        }
    }
}
#[cfg(test)]
mod tests;
