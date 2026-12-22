//! First call carries the path. Both flags are implicit on the first call.
//! The one-byte mask is present on every call. Integers are little endian.
use super::*;
use crate::merkle::PathOpening;
#[derive(Clone)]
pub(super) struct Call {
    pub seq: u32,
    pub ts: u32,
    pub mask: u8,
    pub slots: Vec<Slot>,
    pub tools: Vec<PathOpening>,
    pub proof: Vec<u8>,
    pub signature: Signature,
}
impl Call {
    pub fn switch(&self) -> bool {
        self.slots.first().is_some_and(|s| s.switch.is_some())
    }
    fn flags(&self) -> u8 {
        u8::from(!self.tools.is_empty()) | (u8::from(self.switch()) << 1)
    }
    fn header(&self, explicit: bool) -> Vec<u8> {
        let mut b = self.seq.to_le_bytes().to_vec();
        b.extend(self.ts.to_le_bytes());
        if explicit {
            b.push(self.flags())
        }
        b.push(self.mask);
        for slot in &self.slots {
            if let Some((pos, path)) = &slot.switch {
                b.extend(pos.to_le_bytes());
                b.extend(slot.x);
                for p in path {
                    b.extend(p)
                }
            } else {
                b.extend(slot.x)
            }
        }
        b
    }
    pub fn signed(&self, ctx: &Bytes32, req: &[u8]) -> Vec<u8> {
        let mut b = ctx.to_vec();
        b.extend(self.header(true));
        b.extend(req);
        b
    }
    #[cfg(test)]
    pub fn encode(&self, chain: &Chain) -> Vec<u8> {
        self.encode_path(chain, false)
    }
    pub fn encode_path(&self, chain: &Chain, full: bool) -> Vec<u8> {
        let mut b = if self.seq == 1 || full {
            chain.bytes()
        } else {
            chain.leaf().key.to_vec()
        };
        b.extend(self.header(self.seq != 1));
        b.extend(&self.proof);
        for p in &self.tools {
            b.extend(p.salt);
            for s in &p.siblings {
                b.extend(s)
            }
        }
        b.extend(self.signature.to_bytes());
        b
    }
    pub fn read(d: &Domain, first: bool, k: usize, r: &mut Reader<'_>) -> Result<Self> {
        let seq = r.u32()?;
        let ts = r.u32()?;
        if seq == 0 || (seq == 1) != first {
            return Err(Error::State);
        }
        let flags = if first {
            if d.uniform() {
                1
            } else {
                3
            }
        } else {
            r.u8()?
        };
        if d.uniform() && flags & 2 != 0 {
            return Err(Error::Encoding);
        }
        let mask = r.u8()?;
        if flags > 3 || (mask as usize) >> d.dimensions != 0 {
            return Err(Error::Encoding);
        }
        let mut slots = Vec::with_capacity(k);
        for _ in 0..if d.uniform() { 0 } else { k } {
            if flags & 2 != 0 {
                let pos = u16::from_le_bytes(r.take()?);
                if pos as usize >= 1usize << d.height() {
                    return Err(Error::Encoding);
                }
                let x = r.take()?;
                let path = (0..d.height()).map(|_| r.take()).collect::<Result<_>>()?;
                slots.push(Slot {
                    switch: Some((pos, path)),
                    x,
                });
            } else {
                slots.push(Slot {
                    switch: None,
                    x: r.take()?,
                });
            }
        }
        let proof = r.slice(d.proof_len(mask))?.to_vec();
        let mut tools = Vec::new();
        if flags & 1 != 0 {
            for _ in 0..k {
                let salt = r.take()?;
                let siblings = (0..if d.uniform() {
                    0
                } else {
                    merkle::depth(d.tools)?
                })
                    .map(|_| r.take())
                    .collect::<Result<_>>()?;
                tools.push(PathOpening { salt, siblings })
            }
        }
        let signature = Signature::from_bytes(r.slice(64)?)?;
        Ok(Self {
            seq,
            ts,
            mask,
            slots,
            tools,
            proof,
            signature,
        })
    }
}
pub(super) fn first_path(d: &Domain, b: &[u8], rd: &mut Reader<'_>) -> Result<Chain> {
    let tool = if d.uniform() {
        32
    } else {
        32 * (merkle::depth(d.tools)? + 1)
    };
    let slot = if d.uniform() { 0 } else { 34 + 32 * d.height() };
    // Parse the declared mask, then check its semantics against the independently
    // extracted request in GatewayVerifier. Reject any ambiguous framing.
    let mut sizes = (1..=K_MAX).filter(|&k| {
        let path = path::chain_length(d, k);
        b.get(path + 8)
            .is_some_and(|&mask| b.len() == path + 73 + k * (tool + slot) + d.proof_len(mask))
    });
    let k = sizes.next().ok_or(Error::Encoding)?;
    if sizes.next().is_some() {
        return Err(Error::Encoding);
    }
    Chain::read(d, k, rd)
}
