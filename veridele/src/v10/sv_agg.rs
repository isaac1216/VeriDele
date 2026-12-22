//! SV-Agg. Fixed-width bits within each selected dimension, no padding.
use super::*;
use crate::{pedersen, sv32};
use curve25519_dalek::{
    ristretto::RistrettoPoint as Point,
    traits::{MultiscalarMul, VartimeMultiscalarMul},
};
use merlin::Transcript;
use sha2::{Digest, Sha512};
use std::sync::OnceLock;
type F = Scalar;
fn bases() -> &'static [Point; 256] {
    static P: OnceLock<[Point; 256]> = OnceLock::new();
    P.get_or_init(|| {
        std::array::from_fn(|i| {
            let mut h = Sha512::new();
            h.update(b"VeriDele/SV32/Ristretto255/P/v1");
            h.update((i as u32).to_le_bytes());
            Point::from_uniform_bytes(&h.finalize().into())
        })
    })
}
pub(super) fn initialize() {
    sv32::init_generators();
    let _ = bases();
}
pub(super) fn length(mask: u8) -> usize {
    if mask == 0 {
        0
    } else {
        192 + 1024 * mask.count_ones() as usize
    }
}
fn challenge(mut t: Transcript, label: &'static [u8]) -> F {
    loop {
        let mut b = [0; 64];
        t.challenge_bytes(label, &mut b);
        let x = F::from_bytes_mod_order_wide(&b);
        if x != F::ZERO {
            return x;
        }
    }
}
fn finish(mut t: Transcript, y: F, t1: Bytes32, t2: Bytes32) -> F {
    t.append_message(b"y_echo", y.as_bytes());
    t.append_message(b"T1", &t1);
    t.append_message(b"T2", &t2);
    challenge(t, b"x")
}
pub(super) struct Statement {
    digest: Bytes32,
    mask: u8,
    selected: Vec<usize>,
    v: Vec<Point>,
}
#[cfg(feature = "e3")]
impl Statement {
    pub fn prove_bp(
        &self,
        upper: &[u32],
        values: &[u32],
        blinds: &[F],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>> {
        let mut v = vec![];
        let mut b = vec![];
        for &i in &self.selected {
            v.push(u64::from(
                upper[i].checked_sub(values[i]).ok_or(Error::Policy)?,
            ));
            b.push(blinds[i]);
        }
        e3::prove(b"E3/BP-Agg", &self.digest, &v, &b, 32, rng)
    }
    pub fn verify_bp(&self, proof: &[u8]) -> Result<()> {
        let v: Vec<_> = self.v.iter().map(Point::compress).collect();
        e3::verify(b"E3/BP-Agg", &self.digest, &v, 32, proof)
    }
}
impl Statement {
    pub fn new(
        ctx: &Bytes32,
        upper: &[Bytes32],
        call: &Call,
        history: &History,
        values: &[u32],
        request: &[u8],
    ) -> Result<Self> {
        // Encode both vector counts and the byte length of the variable request.
        // These are framing for X only, never additional challenge inputs.
        if history.max.len() != upper.len() || values.len() != upper.len() || upper.len() > 8 {
            return Err(Error::Encoding);
        }
        let selected: Vec<_> = (0..upper.len())
            .filter(|i| call.mask & (1 << i) != 0)
            .collect();
        if selected.is_empty() || selected.len() != call.mask.count_ones() as usize {
            return Err(Error::Encoding);
        }
        let mut buf = vec![selected.len() as u8];
        let mut v = Vec::new();
        for &i in &selected {
            buf.extend(upper[i]);
            v.push(point(&upper[i])? - crate::base_mul(&F::from(values[i])));
        }
        buf.extend(call.seq.to_le_bytes());
        buf.extend(call.ts.to_le_bytes());
        buf.push(call.mask);
        buf.push(history.max.len() as u8);
        for m in &history.max {
            buf.extend(m.to_le_bytes());
        }
        buf.extend((request.len() as u64).to_le_bytes());
        Ok(Self {
            digest: hash(&[b"SVAGG-X", ctx, &buf, request]),
            mask: call.mask,
            selected,
            v,
        })
    }
    fn prefix(&self, a: Bytes32, s: Bytes32) -> (Transcript, F, F) {
        let mut tr = Transcript::new(b"VeriDele/SVAgg/Ristretto255/v1");
        tr.append_message(b"statement", &self.digest);
        for v in &self.v {
            tr.append_message(b"V", v.compress().as_bytes());
        }
        tr.append_message(b"A", &a);
        tr.append_message(b"S", &s);
        let z = challenge(tr.clone(), b"z");
        tr.append_message(b"z_echo", z.as_bytes());
        let y = challenge(tr.clone(), b"y");
        (tr, z, y)
    }
    pub fn prove(
        &self,
        upper: &[u32],
        values: &[u32],
        blinds: &[F],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>> {
        let slack = |i: usize| upper[i].checked_sub(values[i]).ok_or(Error::Policy);
        if let [i] = self.selected[..] {
            return Ok(sv32::prove(
                &self.digest,
                &self.v[0],
                slack(i)?,
                blinds[i],
                rng,
            ));
        }
        let pc = pedersen();
        let mut bits = Vec::new();
        for &i in &self.selected {
            let d = slack(i)?;
            bits.extend((0..32).map(|j| F::from((d >> j) & 1)));
        }
        let p = &bases()[..bits.len()];
        let r: Vec<_> = p.iter().map(|_| F::random(&mut *rng)).collect();
        let [alpha, rho, u1, u2] = std::array::from_fn(|_| F::random(&mut *rng));
        let com = |b: &[F], blind: F| {
            (Point::multiscalar_mul(b, p) + blind * pc.B_blinding)
                .compress()
                .to_bytes()
        };
        let a = com(&bits, alpha);
        let s = com(&r, rho);
        let (tr, z, y) = self.prefix(a, s);
        let (mut t1, mut t2, mut rz) = (F::ZERO, F::ZERO, F::ZERO);
        let (mut yi, mut zi) = (y, F::ONE);
        for (j, &dim) in self.selected.iter().enumerate() {
            rz += zi * blinds[dim];
            for bit in 0..32 {
                let i = j * 32 + bit;
                t1 += (zi * F::from(1u64 << bit) + yi * (bits[i] + bits[i] - F::ONE)) * r[i];
                t2 += yi * r[i] * r[i];
                yi *= y;
            }
            zi *= z;
        }
        let t1 = pc.commit(t1, u1).compress().to_bytes();
        let t2 = pc.commit(t2, u2).compress().to_bytes();
        let x = finish(tr, y, t1, t2);
        let mut out = Vec::with_capacity(length(self.mask));
        for e in [a, s, t1, t2] {
            out.extend(e)
        }
        for (b, r) in bits.iter().zip(r) {
            out.extend((b + x * r).to_bytes());
        }
        out.extend((alpha + x * rho).to_bytes());
        out.extend((rz + x * (u1 + x * u2)).to_bytes());
        Ok(out)
    }
    pub fn verify(&self, proof: &[u8]) -> Result<()> {
        if proof.len() != length(self.mask) {
            return Err(Error::Encoding);
        }
        if self.v.len() == 1 {
            return sv32::verify(&self.digest, &self.v[0], proof).ok_or(Error::RangeProof);
        }
        let mut rd = Reader::new(proof);
        let [a, s, t1, t2] = [rd.take()?, rd.take()?, rd.take()?, rd.take()?];
        let (tr, z, y) = self.prefix(a, s);
        let x = finish(tr, y, t1, t2);
        let mut scalar =
            || Option::<F>::from(F::from_canonical_bytes(rd.take()?)).ok_or(Error::Encoding);
        let mut f = Vec::new();
        let mut sum = F::ZERO;
        let mut yi = y;
        let mut zi = F::ONE;
        let mut zs = Vec::new();
        for _ in &self.v {
            zs.push(zi);
            for bit in 0..32 {
                let b = scalar()?;
                f.push(b);
                sum += b * (zi * F::from(1u64 << bit) + yi * (b - F::ONE));
                yi *= y;
            }
            zi *= z;
        }
        let mu = scalar()?;
        let omega = scalar()?;
        rd.finish()?;
        let pc = pedersen();
        if Point::vartime_multiscalar_mul(&f, &bases()[..f.len()]) + mu * pc.B_blinding
            != point(&a)? + x * point(&s)?
            || pc.commit(sum, omega)
                != Point::vartime_multiscalar_mul(zs, &self.v)
                    + x * point(&t1)?
                    + x * x * point(&t2)?
        {
            return Err(Error::RangeProof);
        }
        Ok(())
    }
}
#[cfg(test)]
#[test]
fn single_dimension_exact_transcript() {
    // Independently reconstruct the two Merlin prefixes from the serialized proof.
    fn challenges(ctx: &Bytes32, v: &Point, proof: &[u8]) -> (F, F) {
        let mut t = Transcript::new(b"VeriDele/SV32/Ristretto255/v1");
        t.append_message(b"statement", ctx);
        t.append_message(b"V", v.compress().as_bytes());
        t.append_message(b"A", &proof[..32]);
        t.append_message(b"S", &proof[32..64]);
        let y = challenge(t.clone(), b"y");
        t.append_message(b"y_echo", y.as_bytes());
        t.append_message(b"T1", &proof[64..96]);
        t.append_message(b"T2", &proof[96..128]);
        (y, challenge(t, b"x"))
    }
    for l in [1, 2, 4, 8] {
        let d = Domain::new([4; 16], 16, l).unwrap();
        let mut rng = crate::test_rng(l as u64, 103);
        let mut v = vec![0; l];
        v[l - 1] = 7;
        let blind = vec![F::random(&mut rng); l];
        let upper = vec![99; l];
        let commits = vec![commitment(99, blind[0]); l];
        let call = Call {
            seq: 1,
            ts: 10,
            mask: 1 << (l - 1),
            slots: vec![],
            tools: vec![],
            proof: vec![],
            signature: Signature {
                r: [0; 32],
                s: [0; 32],
            },
        };
        let st = Statement::new(&[1; 32], &commits, &call, &History::new(&d), &v, b"body").unwrap();
        let old = sv32::prove(&st.digest, &st.v[0], 92, blind[l - 1], &mut rng.clone());
        let new = st.prove(&upper, &v, &blind, &mut rng).unwrap();
        assert_eq!(new, old);
        assert_eq!(new.len(), 1216);
        let (y, x) = challenges(&st.digest, &st.v[0], &new);
        assert_eq!((y, x), challenges(&st.digest, &st.v[0], &old));
        // Check both derived values against the scalar equation, independently of sv32::verify.
        let mut rd = Reader::new(&new);
        let _a = rd.take::<32>().unwrap();
        let _s = rd.take::<32>().unwrap();
        let t1 = point(&rd.take().unwrap()).unwrap();
        let t2 = point(&rd.take().unwrap()).unwrap();
        let mut f = F::ZERO;
        let mut yi = y;
        for j in 0..32 {
            let b = F::from_canonical_bytes(rd.take().unwrap()).unwrap();
            f += b * (F::from(1u64 << j) + yi * (b - F::ONE));
            yi *= y;
        }
        let _mu = rd.take::<32>().unwrap();
        let w = F::from_canonical_bytes(rd.take().unwrap()).unwrap();
        assert_eq!(pedersen().commit(f, w), st.v[0] + x * t1 + (x * x) * t2);
        st.verify(&old).unwrap();
    }
}

#[cfg(test)]
#[test]
fn paper_challenges_use_mask_once_in_x() {
    let mut rng = crate::test_rng(607, 81);
    let ctx = [11; 32];
    let d = Domain::new([55; 16], 16, 3).unwrap();
    let mut history = History::new(&d);
    history.record(2, &[0, 4, 1]);
    let call = Call {
        seq: 2,
        ts: 21,
        mask: 5,
        slots: vec![],
        tools: vec![],
        proof: vec![],
        signature: Signature {
            r: [0; 32],
            s: [0; 32],
        },
    };
    let blinds: [F; 3] = std::array::from_fn(|_| F::random(&mut rng));
    let upper = [8, 20, 12];
    let commits: [Bytes32; 3] = std::array::from_fn(|i| commitment(upper[i], blinds[i]));
    let st = Statement::new(&ctx, &commits, &call, &history, &[3, 1, 5], b"request").unwrap();
    let expected = hash(&[
        b"SVAGG-X",
        &ctx,
        &[2],
        &commits[0],
        &commits[2],
        &2u32.to_le_bytes(),
        &21u32.to_le_bytes(),
        &[5],
        &[3],
        &0u32.to_le_bytes(),
        &4u32.to_le_bytes(),
        &1u32.to_le_bytes(),
        &7u64.to_le_bytes(),
        b"request",
    ]);
    assert_eq!(st.digest, expected);
    let mut t = Transcript::new(b"VeriDele/SVAgg/Ristretto255/v1");
    t.append_message(b"statement", &expected);
    t.append_message(b"V", &commitment(5, blinds[0]));
    t.append_message(b"V", &commitment(7, blinds[2]));
    let a = commitment(1, blinds[0]);
    let s = commitment(2, blinds[1]);
    t.append_message(b"A", &a);
    t.append_message(b"S", &s);
    let z = challenge(t.clone(), b"z");
    t.append_message(b"z_echo", z.as_bytes());
    let y = challenge(t.clone(), b"y");
    t.append_message(b"y_echo", y.as_bytes());
    t.append_message(b"T1", &a);
    t.append_message(b"T2", &s);
    let (prefix, actual_z, actual_y) = st.prefix(a, s);
    assert_eq!(
        (actual_z, actual_y, finish(prefix, actual_y, a, s)),
        (z, y, challenge(t, b"x"))
    );
}
