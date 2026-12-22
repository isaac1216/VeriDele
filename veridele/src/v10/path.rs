//! Per-hop commitments, salted tool openings, path signatures and aggregate BP.
use super::*;
use crate::merkle::PathOpening;
use crate::pedersen;
use bulletproofs::{BulletproofGens, RangeProof};
use curve25519_dalek::ristretto::CompressedRistretto;
use merlin::Transcript;
use std::sync::OnceLock;
pub(super) fn bp() -> &'static BulletproofGens {
    static BP: OnceLock<BulletproofGens> = OnceLock::new();
    BP.get_or_init(|| BulletproofGens::new(32, 8))
}
pub(super) type Openings = BTreeMap<u32, PathOpening>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Tuple {
    pub tools: Bytes32,
    #[cfg(feature = "e3")]
    pub uniform: Option<e3::Public>,
    pub tree: TreeId,
    pub upper: Vec<Bytes32>,
}
fn tool_hash(sid: &Id, dom: &Id, tag: &Bytes32, t: u32, bit: bool, salt: &Bytes32) -> Bytes32 {
    hash(&[b"LEAF", sid, dom, tag, &t.to_le_bytes(), &[bit as u8], salt])
}
impl Tuple {
    pub fn make(
        d: &Domain,
        sid: &Id,
        p: &Policy,
        tag: Bytes32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> (Self, Vec<Scalar>, Openings, Vec<Block>) {
        let (tree, grant) = slot_tree::build(sid, d, tag, p.quota, rng);
        let salts: Vec<_> = (0..d.tools.next_power_of_two())
            .map(|_| random(rng))
            .collect();
        let mut layer: Vec<_> = salts
            .iter()
            .enumerate()
            .map(|(i, s)| tool_hash(sid, &d.id, &tag, i as u32, p.tools.get(i) == Some(&true), s))
            .collect();
        let mut openings: Openings = p
            .tools
            .iter()
            .enumerate()
            .filter(|(_, yes)| **yes)
            .map(|(i, _)| {
                (
                    i as u32,
                    PathOpening {
                        salt: salts[i],
                        siblings: vec![],
                    },
                )
            })
            .collect();
        let mut h = 0;
        while layer.len() > 1 {
            for (&t, path) in &mut openings {
                path.siblings.push(layer[((t as usize) >> h) ^ 1]);
            }
            layer = layer
                .chunks_exact(2)
                .map(|v| merkle::node(h, &v[0], &v[1]))
                .collect();
            h += 1;
        }
        let blinds: Vec<_> = p.upper.iter().map(|_| Scalar::random(&mut *rng)).collect();
        let upper = p
            .upper
            .iter()
            .zip(&blinds)
            .map(|(&v, &b)| commitment(v, b))
            .collect();
        (
            Self {
                tools: layer[0],
                #[cfg(feature = "e3")]
                uniform: None,
                tree,
                upper,
            },
            blinds,
            openings,
            grant,
        )
    }
    pub fn check_tool(&self, d: &Domain, sid: &Id, t: u32, p: &PathOpening) -> Result<()> {
        #[cfg(feature = "e3")]
        if d.uniform() {
            let b =
                Option::<Scalar>::from(Scalar::from_canonical_bytes(p.salt)).ok_or(Error::Tool)?;
            return if p.siblings.is_empty()
                && self.uniform.as_ref().and_then(|u| u.bits.get(t as usize))
                    == Some(&commitment(1, b))
            {
                Ok(())
            } else {
                Err(Error::Tool)
            };
        }
        if t as usize >= d.tools || p.siblings.len() != merkle::depth(d.tools)? {
            return Err(Error::Tool);
        }
        let mut v = tool_hash(sid, &d.id, &self.tree.tag, t, true, &p.salt);
        for (h, s) in p.siblings.iter().enumerate() {
            v = if (t >> h) & 1 == 0 {
                merkle::node(h, &v, s)
            } else {
                merkle::node(h, s, &v)
            };
        }
        if v != self.tools {
            return Err(Error::Tool);
        }
        Ok(())
    }
    pub(super) fn write(&self, b: &mut Vec<u8>) {
        b.extend(self.tools);
        #[cfg(feature = "e3")]
        if let Some(u) = &self.uniform {
            u.write_tail(b)
        }

        b.extend(self.tree.root);
        for u in &self.upper {
            b.extend(u)
        }
    }
}
#[derive(Clone)]
pub(super) struct Hop {
    pub key: Bytes32,
    pub exp: u32,
    pub depth: u8,
    pub c: Tuple,
    pub map: domain_map::Opening,
    pub proof: Vec<u8>,
    pub sig: Signature,
}
impl Hop {
    pub fn message(&self, root: bool) -> Vec<u8> {
        let mut b = Vec::new();
        if !root {
            b.extend(self.key);
        }
        b.extend(self.exp.to_le_bytes());
        b.push(self.depth);
        if root {
            b.extend(self.key);
        }
        b.extend(self.c.tree.tag);
        b.extend(self.map.root);
        b
    }
}
#[derive(Clone)]
pub(super) struct Chain {
    pub issuer: Bytes32,
    pub sid: Id,
    pub dom: Id,
    pub hops: Vec<Hop>,
}
impl Chain {
    pub fn leaf(&self) -> &Hop {
        self.hops.last().expect("nonempty path")
    }
    pub fn root_credential(&self) -> Vec<u8> {
        let h = &self.hops[0];
        let mut b = self.issuer.to_vec();
        b.extend(self.sid);
        b.extend(h.message(true));
        b.extend(h.sig.to_bytes());
        b
    }
    pub fn root_digest(&self) -> Bytes32 {
        hash(&[b"ROOT-DIGEST", &self.root_credential()])
    }
    pub fn hop_bytes(&self, i: usize) -> Vec<u8> {
        let h = &self.hops[i];
        let mut b = if i == 0 {
            self.root_credential()
        } else {
            h.message(false)
        };
        h.c.write(&mut b);
        b.extend(h.map.position.to_le_bytes());
        b.extend(h.map.salt);
        for s in &h.map.siblings {
            b.extend(s);
        }
        if i != 0 {
            b.extend(&h.proof);
            b.extend(h.sig.to_bytes());
        }
        b
    }
    pub fn bytes(&self) -> Vec<u8> {
        (0..self.hops.len())
            .flat_map(|i| self.hop_bytes(i))
            .collect()
    }
    pub fn context(&self) -> Bytes32 {
        hash(&[b"CTX", &self.dom, &self.bytes()])
    }
    pub fn read(d: &Domain, k: usize, r: &mut Reader<'_>) -> Result<Self> {
        if !(1..=K_MAX).contains(&k) {
            return Err(Error::Depth);
        }
        let issuer = r.take()?;
        let sid = r.take()?;
        let dom = d.id;
        let mut hops = Vec::with_capacity(k);
        for i in 0..k {
            let key = if i > 0 { Some(r.take()?) } else { None };
            let exp = r.u32()?;
            let depth = r.u8()?;
            let key = match key {
                Some(k) => k,
                None => r.take()?,
            };
            public_key(&key)?;
            let tag = r.take()?;
            let map_root = r.take()?;
            let root_sig = if i == 0 {
                Some(Signature::from_bytes(r.slice(64)?)?)
            } else {
                None
            };
            let tools = r.take()?;
            #[cfg(feature = "e3")]
            let uniform = if d.uniform() {
                Some(e3::Public::read_tail(tools, i, r)?)
            } else {
                None
            };
            let tree = TreeId {
                tag,
                root: r.take()?,
            };
            let mut upper = Vec::new();
            for _ in 0..d.dimensions {
                let u = r.take()?;
                point(&u)?;
                upper.push(u);
            }
            let map = domain_map::Opening {
                root: map_root,
                position: u16::from_le_bytes(r.take()?),
                salt: r.take()?,
                siblings: (0..d.map_height).map(|_| r.take()).collect::<Result<_>>()?,
            };
            let proof = if i == 0 {
                vec![]
            } else {
                r.slice(bp_length(d.dimensions))?.to_vec()
            };
            let sig = match root_sig {
                Some(s) => s,
                None => Signature::from_bytes(r.slice(64)?)?,
            };
            hops.push(Hop {
                key,
                exp,
                depth,
                c: Tuple {
                    tools,
                    tree,
                    upper,
                    #[cfg(feature = "e3")]
                    uniform,
                },
                map,
                proof,
                sig,
            });
        }
        Ok(Self {
            issuer,
            sid,
            dom,
            hops,
        })
    }
    pub fn signing(&self, i: usize) -> (&'static [u8], Vec<u8>) {
        let mut b = self.sid.to_vec();

        if i > 0 {
            b.extend(if i == 1 {
                self.issuer
            } else {
                self.hops[i - 2].key
            });
        }
        b.extend(self.hops[i].message(i == 0));
        (if i == 0 { b"ROOT" } else { b"DELE" }, b)
    }
    fn transcript(&self, i: usize) -> Transcript {
        let parent = &self.hops[i - 1];
        let mut ad = self.sid.to_vec();
        ad.extend(self.dom);
        ad.extend(parent.key);
        ad.extend(parent.c.tree.tag);
        parent.c.write(&mut ad);
        self.hops[i].c.write(&mut ad);
        ad.extend(self.hops[i].message(false));
        let mut t = Transcript::new(b"VeriDele/v10/hop");
        t.append_message(b"ad", &ad);
        t
    }
    pub fn append_proof(
        &mut self,
        diff: &[u64],
        blind: &[Scalar],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<()> {
        let i = self.hops.len() - 1;
        let mut tr = self.transcript(i);
        let mut v = diff.to_vec();
        let mut b = blind.to_vec();
        let n = v.len().next_power_of_two();
        v.resize(n, 0);
        b.resize(n, Scalar::ZERO);
        let rp = if n == 1 {
            RangeProof::prove_single_with_rng(bp(), pedersen(), &mut tr, v[0], &b[0], 32, rng)
                .map_err(|_| Error::RangeProof)?
                .0
        } else {
            RangeProof::prove_multiple_with_rng(bp(), pedersen(), &mut tr, &v, &b, 32, rng)
                .map_err(|_| Error::RangeProof)?
                .0
        };
        self.hops[i].proof = rp.to_bytes();
        Ok(())
    }
    pub fn verify_hop(&self, i: usize) -> Result<()> {
        #[cfg(feature = "e3")]
        if let Some(u) = &self.hops[i].c.uniform {
            u.verify(self, i)?
        }
        let (tag, msg) = self.signing(i);
        let h = &self.hops[i];
        if i == 0 {
            return h.sig.verify(&self.issuer, tag, &msg);
        }
        let p = &self.hops[i - 1];
        h.sig.verify(&p.key, tag, &msg)?;
        let mut commitments = Vec::new();
        for (a, b) in p.c.upper.iter().zip(&h.c.upper) {
            commitments.push((point(a)? - point(b)?).compress());
        }
        commitments.resize(
            commitments.len().next_power_of_two(),
            CompressedRistretto([0; 32]),
        );
        let proof = RangeProof::from_bytes(&h.proof).map_err(|_| Error::RangeProof)?;
        let mut tr = self.transcript(i);
        if commitments.len() == 1 {
            proof.verify_single(bp(), pedersen(), &mut tr, &commitments[0], 32)
        } else {
            proof.verify_multiple(bp(), pedersen(), &mut tr, &commitments, 32)
        }
        .map_err(|_| Error::RangeProof)
    }
}
pub(super) fn bp_length(l: usize) -> usize {
    608 + 64 * l.next_power_of_two().trailing_zeros() as usize
}
pub(super) fn chain_length(d: &Domain, k: usize) -> usize {
    // PK0 + sid, then metadata, signature, tuple and opening per hop.
    #[cfg(feature = "e3")]
    let extra = if d.uniform() { e3::extra(k) } else { 0 };
    #[cfg(not(feature = "e3"))]
    let extra = 0;
    extra
        + 48
        + k * (101 + 64 + 64 + 32 * d.dimensions + 34 + 32 * d.map_height as usize)
        + (k - 1) * bp_length(d.dimensions)
}
