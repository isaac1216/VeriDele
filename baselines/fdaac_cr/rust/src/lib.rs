//! Port of the multi-hop Python adapter and Xie et al.'s Python core.
//! Attribute indices are zero based, levels in the paper are one based.
use ark_bls12_381::{Bls12_381, Fr as F, G1Affine, G1Projective as G, G2Affine, G2Projective as H};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    scalar_mul::fixed_base::FixedBase,
    AffineRepr, CurveGroup, Group,
};
use ark_ff::{BigInteger, FftField, Field, PrimeField, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use state_backend::{decode, encode, ns};
type Gt = PairingOutput<Bls12_381>;
type Prepared = <Bls12_381 as Pairing>::G2Prepared;
use num_bigint::{BigInt, Sign};
use num_integer::Integer;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc, time::Instant};

const CAPACITY: usize = 16;
const RA_SIZE: usize = 32;
fn random() -> F {
    loop {
        let x = F::rand(&mut rand::thread_rng());
        if x != F::ZERO {
            return x;
        }
    }
}
fn pair(x: G, y: impl Into<Prepared>) -> Gt {
    Bls12_381::pairing(x, y)
}
fn from_bytes(b: &[u8]) -> F {
    F::from_be_bytes_mod_order(b)
}
fn message(i: usize) -> F {
    from_bytes(format!("tool_{i}").as_bytes())
}
fn hash(x: impl CanonicalSerialize) -> F {
    from_bytes(&Sha256::digest(encode(&x)))
}

// Low degree first. Attribute factors use X - x_i, identifier factors X + id.
fn times_linear(p: &[F], c: F) -> Vec<F> {
    let mut r = vec![F::ZERO; p.len() + 1];
    for (i, a) in p.iter().enumerate() {
        r[i] += *a * c;
        r[i + 1] += a;
    }
    r
}
fn divide(p: &[F], x: F) -> (Vec<F>, F) {
    let mut q = vec![F::ZERO; p.len() - 1];
    let mut r = *p.last().unwrap();
    for i in (0..q.len()).rev() {
        q[i] = r;
        r = r * x + p[i];
    }
    (q, r)
}
fn eval(p: &[F], x: F) -> F {
    p.iter().rev().fold(F::ZERO, |v, a| v * x + a)
}
// arkworks 0.4 fixed-base multiplication uses variable-time table lookups.
// These tables contain only public bases and live for one initialization group.
struct FixedTable<T: CurveGroup<ScalarField = F>>(Vec<Vec<T::Affine>>);
impl<T: CurveGroup<ScalarField = F>> FixedTable<T> {
    const WINDOW: usize = 4;

    fn new(base: T) -> Self {
        Self(FixedBase::get_window_table(
            F::MODULUS_BIT_SIZE as usize,
            Self::WINDOW,
            base,
        ))
    }
    fn mul(&self, scalar: F) -> T {
        FixedBase::windowed_mul::<T>(self.0.len(), Self::WINDOW, &self.0, &scalar)
    }
}

struct Generators {
    g: FixedTable<G>,
    h: FixedTable<H>,
}
impl Generators {
    fn new() -> Self {
        Self {
            g: FixedTable::new(G::generator()),
            h: FixedTable::new(H::generator()),
        }
    }
    fn powers(&self, x: F, n: usize) -> (Vec<G1Affine>, Vec<G2Affine>) {
        let mut v = F::ONE;
        let (g, h): (Vec<_>, Vec<_>) = (0..n)
            .map(|_| {
                let p = (self.g.mul(v), self.h.mul(v));
                v *= x;
                p
            })
            .unzip();
        (G::normalize_batch(&g), H::normalize_batch(&h))
    }
}
// Follow the reference's ec_sum_with_coeffs and AccCom
fn sum_products<A: AffineRepr<ScalarField = F>>(bases: &[A], coeffs: &[F]) -> A::Group {
    let mut sum = A::Group::zero();
    for (&base, &coeff) in bases[..coeffs.len()].iter().zip(coeffs) {
        sum += base * coeff;
    }
    sum
}
struct Revocations {
    poly: Vec<F>,
    acc: G,
    value: F,
}
struct Authority {
    trap: F,
    g: Vec<G1Affine>,
    h: Vec<G2Affine>,
}
impl Authority {
    fn new(bases: &Generators) -> Self {
        let trap = random();
        let (g, h) = bases.powers(trap, RA_SIZE);
        Self { trap, g, h }
    }
    fn empty(&self) -> Revocations {
        let poly = vec![F::ONE];
        Revocations {
            acc: sum_products(&self.g, &poly),
            value: eval(&poly, self.trap),
            poly,
        }
    }
    fn revoke(&self, list: &mut Revocations, id: F) {
        list.poly = times_linear(&list.poly, id);
        list.acc *= self.trap + id;
        list.value = eval(&list.poly, self.trap);
    }
    // Match Acc.py: extended GCD of the two canonical integer evaluations.
    // Do not substitute polynomial Bezout or silently retry non-coprime inputs.
    fn nonmember(&self, bases: &Generators, list: &Revocations, poly: &[F]) -> Option<(H, G)> {
        let integer = |x: F| BigInt::from_bytes_be(Sign::Plus, &x.into_bigint().to_bytes_be());
        let scalar = |v: BigInt| {
            let (s, b) = v.to_bytes_be();
            let x = from_bytes(&b);
            if s == Sign::Minus {
                -x
            } else {
                x
            }
        };
        let v = eval(poly, self.trap);
        if v == F::ZERO || list.value == F::ZERO {
            return None;
        }
        let e = integer(list.value).extended_gcd(&integer(v));
        if e.gcd != BigInt::from(1) {
            return None;
        }
        Some((bases.h.mul(scalar(e.x)), bases.g.mul(scalar(e.y))))
    }
    fn commit_ids(&self, p: &[F]) -> H {
        sum_products(&self.h, p)
    }
}

pub struct Public {
    bases: Generators,
    points: Vec<F>,
    basis: Vec<Vec<F>>,
    li: Vec<G1Affine>,
    g: Vec<G1Affine>,
    h: Vec<G2Affine>,
    pedersen: G,
    ra: Authority,
    black: Revocations,
}
impl Public {
    pub fn new(n: usize) -> Self {
        let bases = Generators::new();
        // The opening divisor needs the degree-one power even for a single slot.
        let (g, h) = bases.powers(random(), n.max(2));
        let mut points = Vec::with_capacity(n);
        let mut all = vec![F::ONE];
        let mut x = F::ONE;
        for _ in 0..n {
            points.push(x);
            all = times_linear(&all, -x);
            x *= F::GENERATOR;
        }
        let mut basis = Vec::with_capacity(n);
        let mut li = Vec::with_capacity(n);
        for &x in &points {
            let (mut b, _) = divide(&all, x);
            let denom = eval(&b, x).inverse().unwrap();
            for a in &mut b {
                *a *= denom
            }
            li.push(sum_products(&g, &b));
            basis.push(b);
        }
        let li = G::normalize_batch(&li);
        let ra = Authority::new(&bases);
        let black = ra.empty();
        let pedersen = bases.g.mul(random());
        Self {
            bases,
            points,
            basis,
            li,
            g,
            h,
            ra,
            black,
            pedersen,
        }
    }
    pub fn revoke(&mut self, id: F) {
        self.ra.revoke(&mut self.black, id)
    }
    fn commit(&self, ids: &[usize], root: bool) -> (G, Vec<F>) {
        let mut poly = vec![F::ZERO; self.points.len()];
        let mut bases = Vec::new();
        let mut values = Vec::new();
        for i in 0..self.points.len() {
            let v = if ids.contains(&i) {
                message(i)
            } else if root {
                from_bytes(b"DISALLOWED")
            } else {
                continue;
            };
            for (a, b) in poly.iter_mut().zip(&self.basis[i]) {
                *a += v * b
            }
            bases.push(self.li[i]);
            values.push(v);
        }
        (sum_products(&bases, &values), poly)
    }
    // aSVC.verify_subset for a single disclosure. Evaluate both polynomials
    // against the SRS on every verification, including for repeated tools.
    fn opening_inputs(&self, i: usize, m: F) -> (H, G) {
        let divisor = times_linear(&[F::ONE], -self.points[i]);
        let disclosed: Vec<_> = self.basis[i].iter().map(|&a| a * m).collect();
        (
            sum_products(&self.h, &divisor),
            sum_products(&self.g, &disclosed),
        )
    }
}

#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct NymProof {
    challenge: F,
    blind: F,
    w: F,
    announcement: G,
    commit: G,
    nym: G,
    response: F,
}
impl NymProof {
    fn create(pp: &Public, secret: F, nym: G) -> Self {
        let blind = random();
        let w = random();
        let announcement = pp.bases.g.mul(w);
        let commit = pp.pedersen * blind + announcement;
        let challenge = hash((b"schnorr".to_vec(), G::generator(), pp.pedersen, commit));
        Self {
            blind,
            w,
            announcement,
            commit,
            challenge,
            nym,
            response: w + challenge * secret,
        }
    }
    fn verify(&self, pp: &Public) -> bool {
        pp.bases.g.mul(self.response) == self.announcement + self.nym * self.challenge
            && pp.pedersen * self.blind + pp.bases.g.mul(self.w) == self.commit
    }
}

struct Keys {
    x: F,
    a: Vec<F>,
    b: Vec<F>,
}
struct Vk {
    bar: G,
    x: Prepared,
    a: Vec<Prepared>,
    b: Vec<Prepared>,
}
impl Keys {
    fn generate(bases: &Generators) -> (Self, Vk) {
        let sk = Self {
            x: random(),
            a: (0..=CAPACITY).map(|_| random()).collect(),
            b: (0..=CAPACITY).map(|_| random()).collect(),
        };
        let vk = Vk {
            bar: bases.g.mul(sk.x),
            x: Prepared::from(bases.h.mul(sk.x)),
            a: sk
                .a
                .iter()
                .map(|&s| Prepared::from(bases.h.mul(s)))
                .collect(),
            b: sk
                .b
                .iter()
                .map(|&s| Prepared::from(bases.h.mul(s)))
                .collect(),
        };
        (sk, vk)
    }
}
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone)]
struct Signature {
    z: G,
    y: G,
    y_hat: H,
    t: G,
}
impl Signature {
    fn randomize(&mut self, vk: &Vk, ratio: F, psi: F, chi: F) {
        self.z *= ratio;
        self.y *= psi;
        self.y_hat *= psi;
        self.t = (self.t + vk.bar * chi) * psi;
    }
    fn verify(&self, vk: &Vk, nym: G, c: &[G], d: &[G]) -> bool {
        let mut rhs = Gt::zero();
        for i in 0..c.len() {
            rhs += pair(c[i], vk.a[i + 1].clone()) + pair(d[i], vk.b[i + 1].clone());
        }
        pair(self.y, H::generator()) == pair(G::generator(), self.y_hat)
            && pair(self.t, H::generator())
                == pair(self.y, vk.a[0].clone()) + pair(nym, vk.x.clone())
            && pair(self.z, self.y_hat) == rhs
    }
}
struct Update {
    attrs: BTreeMap<usize, G>,
    s: G,
    id: G,
}
struct Credential {
    sig: Signature,
    updates: Vec<Update>,
    c: Vec<G>,
    d: Vec<G>,
    polys: Vec<Vec<F>>,
    ids: Vec<F>,
    fid: Vec<F>,
    scale: F,
    secret: F,
    nym: G,
}
impl Credential {
    fn issue(pp: &Public, sk: &Keys, ids: &[usize], secret: F, nym: G) -> Self {
        let (c, poly) = pp.commit(ids, true);
        let id = random();
        let d = pp.bases.g.mul(id) + pp.ra.g[1];
        let y = random();
        let inv = y.inverse().unwrap();
        let sig = Signature {
            z: (c * sk.a[1] + d * sk.b[1]) * inv,
            y: pp.bases.g.mul(y),
            y_hat: pp.bases.h.mul(y),
            t: pp.bases.g.mul(y * sk.a[0]) + nym * sk.x,
        };
        let t = random();
        let mask = pp.bases.g.mul(t);
        // BlindCom and unblinding for each future identifier position.
        let updates = (2..=CAPACITY)
            .rev()
            .map(|j| {
                let id = pp.bases.g.mul(sk.b[j] * inv);
                let blinded = (mask + id) * pp.ra.trap;
                let attrs = ids
                    .iter()
                    .map(|&i| (i, pp.li[i] * (sk.a[j] * inv)))
                    .collect();
                Update {
                    attrs,
                    s: blinded - pp.ra.g[1] * t,
                    id,
                }
            })
            .collect();
        Self {
            sig,
            updates,
            c: vec![c],
            d: vec![d],
            polys: vec![poly],
            ids: vec![id],
            fid: vec![id, F::ONE],
            scale: F::ONE,
            secret,
            nym,
        }
    }
    fn delegate(&mut self, pp: &Public, vk: &Vk, ids: &[usize], secret: F, nym: G) -> Option<()> {
        let key = self.updates.pop()?;
        let (c, mut poly) = pp.commit(ids, false);
        let id = random();
        let mut addition = key.s + key.id * id;
        for &i in ids {
            addition += *key.attrs.get(&i)? * message(i)
        }
        self.sig.z += addition;
        self.c.push(c * self.scale);
        self.d.push((pp.bases.g.mul(id) + pp.ra.g[1]) * self.scale);
        for a in &mut poly {
            *a *= self.scale
        }
        self.polys.push(poly);
        self.ids.push(id);
        self.fid = times_linear(&self.fid, id);
        self.sig.t -= vk.bar * self.secret;
        self.sig.t += vk.bar * secret;
        let mu = random();
        let psi = random();
        let chi = random();
        let ratio = mu * psi.inverse().unwrap();
        self.sig.randomize(vk, ratio, psi, chi);
        for v in self.c.iter_mut().chain(&mut self.d) {
            *v *= mu
        }
        for p in &mut self.polys {
            for a in p {
                *a *= mu
            }
        }
        for u in &mut self.updates {
            u.attrs.retain(|i, _| ids.contains(i));
            for v in u.attrs.values_mut() {
                *v *= ratio
            }
            u.s *= ratio;
            u.id *= ratio;
        }
        self.scale *= mu;
        self.secret = (secret + chi) * psi;
        self.nym = (nym + pp.bases.g.mul(chi)) * psi;
        Some(())
    }
}

#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct Proof {
    sig: Signature,
    c: Vec<G>,
    d: Vec<G>,
    nym: G,
    witness: G,
    proof: NymProof,
    acc: H,
    r: H,
    membership: Vec<H>,
    nonmember: (H, G),
}
// The signing secret stays in the block's initialization handle. Sessions
// retain only a shared reference to the prepared verification key.
pub struct Setup {
    pub public: Public,
    sk: Keys,
    vk: Arc<Vk>,
}
impl Setup {
    pub fn new(n: usize) -> Self {
        let public = Public::new(n);
        let (sk, vk) = Keys::generate(&public.bases);
        Self {
            public,
            sk,
            vk: Arc::new(vk),
        }
    }
}
pub struct Session {
    vk: Arc<Vk>,
    cred: Credential,
}
impl Session {
    pub fn new(setup: &Setup, sets: &[Vec<usize>], stats: &mut [u64]) -> Option<Self> {
        let pp = &setup.public;
        stats[0] = 0; // Per-hop holder keys, pseudonyms and their proofs.
        let mut cred: Option<Credential> = None;
        for (j, set) in sets.iter().enumerate() {
            let start = Instant::now();
            let usk = random();
            let pk = pp.bases.g.mul(usk);
            let psi = random();
            let chi = random();
            let nym = (pk + pp.bases.g.mul(chi)) * psi;
            let secret = (usk + chi) * psi;
            let pn = NymProof::create(pp, secret, nym);
            stats[0] += ns(start);
            let start = Instant::now();
            if !pn.verify(pp) {
                return None;
            }
            match cred.as_mut() {
                None => cred = Some(Credential::issue(pp, &setup.sk, set, secret, nym)),
                Some(c) => c.delegate(pp, &setup.vk, set, secret, nym)?,
            }
            stats[j + 1] = ns(start);
        }
        Some(Self {
            vk: Arc::clone(&setup.vk),
            cred: cred?,
        })
    }
    pub fn revoke_level(&self, pp: &mut Public, level: usize) -> Option<()> {
        pp.revoke(*self.cred.ids.get(level)?);
        Some(())
    }
    fn randomized_polynomials(&self, factor: F) -> Vec<Vec<F>> {
        self.cred
            .polys
            .iter()
            .map(|poly| poly.iter().map(|&a| a * factor).collect())
            .collect()
    }
    pub fn show(&self, pp: &Public, i: usize) -> Option<Vec<u8>> {
        let cr = &self.cred;
        let x = *pp.points.get(i)?;
        let r = random();
        let point = pp.bases.h.mul(r);
        let m = message(i);
        let mu = r + hash((point, m, i as u32));
        let psi = random();
        let rho = random();
        let chi = random();
        let inv = cr.scale.inverse().unwrap();
        let factor = mu * inv;
        let mut sig = cr.sig.clone();
        sig.randomize(&self.vk, factor * psi.inverse().unwrap(), psi, chi);
        let c = cr.c.iter().map(|v| *v * factor).collect();
        // Random_All returns all randomized polynomials. proof_cred opens the
        // original leaf separately, so keep this work observable in release.
        let randomized = self.randomized_polynomials(factor);
        std::hint::black_box(&randomized);
        let d = cr.d.iter().map(|v| *v * factor).collect();
        let nym = (cr.nym + pp.bases.g.mul(chi)) * psi;
        let (a, b) = pp.ra.nonmember(&pp.bases, &pp.black, &cr.fid)?;
        let proof = NymProof::create(pp, (cr.secret + chi) * psi, nym);
        let diff: Vec<_> = cr
            .polys
            .last()?
            .iter()
            .zip(&pp.basis[i])
            .map(|(v, l)| *v * inv - *l * m)
            .collect();
        // As in open_subset, even a false disclosure produces a quotient.
        // The verifier detects the nonzero remainder via the pairing equation.
        let witness = sum_products(&pp.g, &divide(&diff, x).0) * mu;
        let acc = pp.ra.commit_ids(&cr.fid) * (mu * rho);
        let membership = cr
            .ids
            .iter()
            .map(|id| pp.ra.commit_ids(&divide(&cr.fid, -*id).0) * rho)
            .collect();
        Some(encode(&Proof {
            sig,
            c,
            d,
            nym,
            witness,
            proof,
            acc,
            r: point,
            membership,
            nonmember: (a * mu, b * rho.inverse().unwrap()),
        }))
    }
    pub fn verify(&self, pp: &Public, i: usize, bytes: &[u8], rev: &mut u64) -> bool {
        let Some(p) = decode::<Proof>(bytes) else {
            return false;
        };
        let k = p.c.len();
        if i >= pp.points.len()
            || k == 0
            || k > CAPACITY
            || p.d.len() != k
            || p.membership.len() != k
        {
            return false;
        }
        let m = message(i);
        let u = p.r + pp.bases.h.mul(hash((p.r, m, i as u32)));
        let t = Instant::now();
        let member = (0..k).all(|j| pair(G::generator(), p.acc) == pair(p.d[j], p.membership[j]));
        *rev = ns(t);
        let (divisor, disclosed) = pp.opening_inputs(i, m);
        if pair(p.c[k - 1], H::generator()) != pair(p.witness, divisor) + pair(disclosed, u)
            || !p.proof.verify(pp)
            || !p.sig.verify(&self.vk, p.proof.nym, &p.c, &p.d)
            || !member
        {
            return false;
        }
        let t = Instant::now();
        let ok = pair(pp.black.acc, p.nonmember.0) + pair(p.nonmember.1, p.acc)
            == pair(G::generator(), u);
        *rev += ns(t);
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_tables_match_direct_arithmetic() {
        let pp = Public::new(16);
        for x in [F::ZERO, F::ONE, -F::ONE, random()] {
            assert_eq!(pp.bases.g.mul(x), G::generator() * x);
            assert_eq!(pp.bases.h.mul(x), H::generator() * x);
        }
        assert_eq!(H::from(pp.h[0]), H::generator());
        for (i, &x) in pp.points.iter().enumerate() {
            for m in [message(i), random()] {
                let (divisor, disclosed) = pp.opening_inputs(i, m);
                assert_eq!(divisor, H::from(pp.h[1]) - H::generator() * x);
                assert_eq!(disclosed, pp.li[i] * m);
            }
        }
    }

    #[test]
    fn random_all_scales_every_opening_without_changing_the_credential() {
        let setup = Setup::new(16);
        let sets = [vec![0, 3, 7, 15], vec![3, 7, 15], vec![3, 15]];
        let s = Session::new(&setup, &sets, &mut [0; 4]).unwrap();
        let original = s.cred.polys.clone();
        let factor = random() * s.cred.scale.inverse().unwrap();
        let randomized = s.randomized_polynomials(factor);
        assert_eq!(randomized.len(), sets.len());
        for (j, poly) in randomized.iter().enumerate() {
            assert_eq!(poly.len(), setup.public.points.len());
            assert_eq!(sum_products(&setup.public.g, poly), s.cred.c[j] * factor);
        }
        assert_eq!(s.cred.polys, original);
    }

    #[test]
    fn prepared_issuer_matches_unprepared_key() {
        let bases = Generators::new();
        let (sk, vk) = Keys::generate(&bases);
        assert_eq!(vk.bar, G::generator() * sk.x);
        assert_eq!(vk.x, Prepared::from(H::generator() * sk.x));
        for i in 0..=CAPACITY {
            assert_eq!(vk.a[i], Prepared::from(H::generator() * sk.a[i]));
            assert_eq!(vk.b[i], Prepared::from(H::generator() * sk.b[i]));
        }
    }

    #[test]
    fn shared_issuer_keeps_holders_tools_and_other_issuers_separate() {
        let mut setup = Setup::new(16);
        let sets = [vec![0, 3, 15], vec![0, 15]];
        let mut stats = [0; 3];
        let a = Session::new(&setup, &sets, &mut stats).unwrap();
        assert!(stats.iter().all(|&t| t > 0));
        let b = Session::new(&setup, &sets, &mut [0; 3]).unwrap();
        assert!(Arc::ptr_eq(&a.vk, &b.vk));
        assert_ne!(a.cred.nym, b.cred.nym);
        assert_ne!(a.cred.ids, b.cred.ids);
        // Rotate only the issuer for the negative control, keeping the catalog fixed.
        let (sk, vk) = Keys::generate(&setup.public.bases);
        setup.sk = sk;
        setup.vk = Arc::new(vk);
        let other = Session::new(&setup, &sets, &mut [0; 3]).unwrap();
        let pp = &setup.public;
        for i in [0, 15] {
            let wire = a.show(pp, i).unwrap();
            assert!(a.verify(pp, i, &wire, &mut 0));
            assert!(b.verify(pp, i, &wire, &mut 0));
            assert!(!a.verify(pp, 15 - i, &wire, &mut 0));
            assert!(!other.verify(pp, i, &wire, &mut 0));
        }
        let denied = a.show(pp, 3).unwrap();
        assert!(!a.verify(pp, 3, &denied, &mut 0));
    }

    #[test]
    fn accumulator_checks() {
        let setup = Setup::new(16);
        let s = Session::new(&setup, &[vec![1, 3, 5], vec![3, 5]], &mut [0; 3]).unwrap();
        let mut pp = setup.public;
        let wire = s.show(&pp, 3).unwrap();
        assert!(s.verify(&pp, 3, &wire, &mut 0));
        let mut p: Proof = decode(&wire).unwrap();
        assert_eq!(&wire[..48], encode(&p.sig.z).as_slice());
        p.membership[0] += H::generator();
        assert!(!s.verify(&pp, 3, &encode(&p), &mut 0));
        let mut p: Proof = decode(&wire).unwrap();
        p.nonmember.0 += H::generator();
        assert!(!s.verify(&pp, 3, &encode(&p), &mut 0));
        s.revoke_level(&mut pp, 0).unwrap();
        assert_eq!(pp.black.acc, sum_products(&pp.ra.g, &pp.black.poly));
        assert!(!s.verify(&pp, 3, &wire, &mut 0));
    }
}
