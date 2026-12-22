//! VeriDele core protocol and FFI.
pub mod ffi;
mod merkle;
pub mod schnorr;
mod sv32;
pub mod v10;
mod wire;
use bulletproofs::PedersenGens;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    traits::Identity,
};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
pub type Bytes32 = [u8; 32];
pub const K_MAX: usize = 16;
#[cfg(test)]
pub const MASTER_SEED: u64 = 20261207;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Point,
    Key,
    Signature,
    RangeProof,
    Policy,
    Domain,
    Trust,
    Time,
    Depth,
    State,
    Tool,
    Poisoned,
}
pub type Result<T> = std::result::Result<T, Error>;
fn pedersen() -> &'static PedersenGens {
    static PC: OnceLock<PedersenGens> = OnceLock::new();
    PC.get_or_init(PedersenGens::default)
}
pub fn point(b: &Bytes32) -> Result<RistrettoPoint> {
    CompressedRistretto(*b).decompress().ok_or(Error::Point)
}
pub fn public_key(b: &Bytes32) -> Result<RistrettoPoint> {
    let p = point(b)?;
    if p == RistrettoPoint::identity() {
        Err(Error::Key)
    } else {
        Ok(p)
    }
}
pub fn hash(parts: &[&[u8]]) -> Bytes32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
#[cfg(test)]
pub fn test_rng(param_id: u64, run_id: u64) -> rand_chacha::ChaCha20Rng {
    use rand_core::SeedableRng;
    let digest = hash(&[
        &MASTER_SEED.to_le_bytes(),
        &param_id.to_le_bytes(),
        &run_id.to_le_bytes(),
    ]);
    rand_chacha::ChaCha20Rng::seed_from_u64(u64::from_le_bytes(digest[..8].try_into().unwrap()))
}

/// Fixed-base multiplication, same G as PedersenGens::default().
#[inline]
pub fn base_mul(s: &curve25519_dalek::scalar::Scalar) -> RistrettoPoint {
    RistrettoPoint::mul_base(s)
}
