use crate::{base_mul, point, public_key, Bytes32, Error, Result};
use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use rand_core::{CryptoRng, RngCore};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
#[derive(Clone)]
pub struct KeyPair {
    secret: Scalar,
    pub public: Bytes32,
}
impl KeyPair {
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        loop {
            let s = Scalar::random(rng);
            if s != Scalar::ZERO {
                return Self::from_secret(s).unwrap();
            }
        }
    }
    pub fn from_secret(secret: Scalar) -> Result<Self> {
        if secret == Scalar::ZERO {
            return Err(Error::Key);
        }
        Ok(Self {
            secret,
            public: base_mul(&secret).compress().to_bytes(),
        })
    }
    pub(crate) fn secret(&self) -> Scalar {
        self.secret
    }
    pub fn sign(&self, tag: &[u8], msg: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Signature {
        let nonce = loop {
            let theta = Scalar::random(&mut *rng);
            if theta != Scalar::ZERO {
                break theta;
            }
        };
        let r = base_mul(&nonce).compress().to_bytes();
        let challenge = hs(&[&r, &self.public, tag, msg]);
        Signature {
            r,
            s: (nonce + challenge * self.secret).to_bytes(),
        }
    }
}
pub fn hs(parts: &[&[u8]]) -> Scalar {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p)
    }
    let mut wide = [0; 64];
    h.finalize_xof().read(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: Bytes32,
    pub s: Bytes32,
}
impl Signature {
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0; 64];
        out[..32].copy_from_slice(&self.r);
        out[32..].copy_from_slice(&self.s);
        out
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != 64 {
            return Err(Error::Encoding);
        }
        let sig = Self {
            r: b[..32].try_into().unwrap(),
            s: b[32..].try_into().unwrap(),
        };
        point(&sig.r)?;
        Option::<Scalar>::from(Scalar::from_canonical_bytes(sig.s)).ok_or(Error::Encoding)?;
        Ok(sig)
    }
    pub fn verify(&self, pk: &Bytes32, tag: &[u8], msg: &[u8]) -> Result<()> {
        let pk_point = public_key(pk)?;
        let r = point(&self.r)?;
        let s =
            Option::<Scalar>::from(Scalar::from_canonical_bytes(self.s)).ok_or(Error::Encoding)?;
        let e = hs(&[&self.r, pk, tag, msg]);
        if RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-e), &pk_point, &s) == r {
            Ok(())
        } else {
            Err(Error::Signature)
        }
    }
}
