//! SV32. A single, fully online proof for the leaf's 32-bit slack.
//! The two verification equations are checked separately. No secret preprocessing.
use crate::{pedersen, Bytes32};
use curve25519_dalek::{
    ristretto::{
        CompressedRistretto as Enc, RistrettoBasepointTable as Table, RistrettoPoint as Point,
        VartimeRistrettoPrecomputation,
    },
    scalar::Scalar as F,
    traits::{MultiscalarMul, VartimeMultiscalarMul, VartimePrecomputedMultiscalarMul},
};
use merlin::Transcript;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use std::sync::OnceLock;
use subtle::{Choice, ConditionallySelectable};

pub(crate) const LEN: usize = (4 + 32 + 2) * 32;
struct Public {
    p: [Point; 32],
    g: Table,
    h: Table,
    open: VartimeRistrettoPrecomputation,
}
fn public() -> &'static Public {
    static CACHE: OnceLock<Public> = OnceLock::new();
    CACHE.get_or_init(|| {
        let pc = pedersen();
        let p: [Point; 32] = std::array::from_fn(|i| {
            let mut h = Sha512::new();
            h.update(b"VeriDele/SV32/Ristretto255/P/v1");
            h.update((i as u32).to_le_bytes());
            let b: [u8; 64] = h.finalize().into();
            Point::from_uniform_bytes(&b)
        });
        for (i, t) in p.iter().enumerate() {
            assert!(
                *t != Point::default() && *t != pc.B && *t != pc.B_blinding && !p[..i].contains(t)
            );
        }
        let open =
            VartimeRistrettoPrecomputation::new(p.iter().chain(std::iter::once(&pc.B_blinding)));
        Public {
            p,
            open,
            g: Table::create(&pc.B),
            h: Table::create(&pc.B_blinding),
        }
    })
}

pub(crate) fn init_generators() {
    let _ = public();
}

fn challenge(mut tr: Transcript, label: &'static [u8]) -> F {
    loop {
        let mut wide = [0; 64];
        tr.challenge_bytes(label, &mut wide);
        let a = F::from_bytes_mod_order_wide(&wide);
        if a != F::ZERO {
            return a;
        }
    }
}
fn prefix(ctx: &Bytes32, v: &Point, a: &Bytes32, s: &Bytes32) -> Transcript {
    let mut tr = Transcript::new(b"VeriDele/SV32/Ristretto255/v1");
    tr.append_message(b"statement", ctx);
    tr.append_message(b"V", v.compress().as_bytes());
    tr.append_message(b"A", a);
    tr.append_message(b"S", s);
    tr
}
fn second(mut tr: Transcript, y: F, t1: &Bytes32, t2: &Bytes32) -> F {
    tr.append_message(b"y_echo", y.as_bytes());
    tr.append_message(b"T1", t1);
    tr.append_message(b"T2", t2);
    challenge(tr, b"x")
}
pub(crate) fn prove(
    ctx: &Bytes32,
    v: &Point,
    d: u32,
    b: F,
    rng: &mut (impl CryptoRng + RngCore),
) -> Vec<u8> {
    let pp = public();
    let pc = pedersen();
    let a: [F; 32] = std::array::from_fn(|i| F::from((d >> i) & 1));
    let s: [F; 32] = std::array::from_fn(|_| F::random(&mut *rng));
    let alpha = F::random(&mut *rng);
    let rho = F::random(&mut *rng);
    let u = F::random(&mut *rng);
    let w = F::random(&mut *rng);
    let mut ca = &alpha * &pp.h;
    for i in 0..32 {
        ca += Point::conditional_select(
            &Point::default(),
            &pp.p[i],
            Choice::from(((d >> i) & 1) as u8),
        );
    }
    let cs = Point::multiscalar_mul(
        s.iter().chain(std::iter::once(&rho)),
        pp.p.iter().chain(std::iter::once(&pc.B_blinding)),
    );
    let ca = ca.compress().to_bytes();
    let cs = cs.compress().to_bytes();
    let tr = prefix(ctx, v, &ca, &cs);
    let y = challenge(tr.clone(), b"y");
    let mut t1 = F::ZERO;
    let mut t2 = F::ZERO;
    let mut yi = y;
    for i in 0..32 {
        t1 += (F::from(1u64 << i) + yi * (a[i] + a[i] - F::ONE)) * s[i];
        t2 += yi * s[i] * s[i];
        yi *= y;
    }
    let e1 = (&t1 * &pp.g + &u * &pp.h).compress().to_bytes();
    let e2 = (&t2 * &pp.g + &w * &pp.h).compress().to_bytes();
    let x = second(tr, y, &e1, &e2);
    let mut out = Vec::with_capacity(LEN);
    for e in [ca, cs, e1, e2] {
        out.extend(e);
    }
    for i in 0..32 {
        out.extend((a[i] + x * s[i]).to_bytes());
    }
    out.extend((alpha + x * rho).to_bytes());
    out.extend((b + x * (u + x * w)).to_bytes());
    out
}

pub(crate) fn verify(ctx: &Bytes32, v: &Point, bytes: &[u8]) -> Option<()> {
    if bytes.len() != LEN {
        return None;
    }
    let pp = public();
    let pc = pedersen();
    let read = |i: usize| -> Bytes32 { bytes[32 * i..32 * (i + 1)].try_into().unwrap() };
    let scalar = |i| -> Option<F> { F::from_canonical_bytes(read(i)).into() };
    let (ca, cs, t1, t2) = (
        Enc(read(0)).decompress()?,
        Enc(read(1)).decompress()?,
        Enc(read(2)).decompress()?,
        Enc(read(3)).decompress()?,
    );
    let tr = prefix(ctx, v, &read(0), &read(1));
    let y = challenge(tr.clone(), b"y");
    let x = second(tr, y, &read(2), &read(3));
    let mut f = [F::ZERO; 33];
    let mut fy = F::ZERO;
    let mut yi = y;
    for i in 0..32 {
        f[i] = scalar(4 + i)?;
        fy += f[i] * (F::from(1u64 << i) + yi * (f[i] - F::ONE));
        yi *= y;
    }
    f[32] = scalar(36)?;
    let tau = scalar(37)?;
    // Only the public proof and public bases enter the variable time verifier.
    if pp.open.vartime_mixed_multiscalar_mul(f.iter(), [-x], [cs]) != ca {
        return None;
    }
    if Point::vartime_multiscalar_mul([fy, tau, -x, -x * x], [pc.B, pc.B_blinding, t1, t2]) != *v {
        return None;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sv32_full_domain_roundtrips() {
        let mut rng = crate::test_rng(32, 20261212);
        let pc = pedersen();
        for d in [
            0,
            1,
            2,
            8,
            9,
            255,
            256,
            6400,
            65535,
            65536,
            0x7fff_ffff,
            0x8000_0000,
            0xaaaa_aaaa,
            0xffff_fffe,
            u32::MAX,
        ] {
            let blind = F::random(&mut rng);
            let v = pc.commit(F::from(d), blind);
            let ctx = crate::hash(&[b"domain-test", &d.to_le_bytes()]);
            let out = prove(&ctx, &v, d, blind, &mut rng);
            assert_eq!(out.len(), LEN);
            assert_eq!(verify(&ctx, &v, &out), Some(()));
        }
    }
}
