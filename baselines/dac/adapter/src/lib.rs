//! Mir et al., PETS 2023, section 5 footnote 14. One T_i per commitment.
use state_backend::{decode, encode, ns};
use ark_bls12_381::{Bls12_381 as E, Fr, G1Affine};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use blake2::Blake2b512;
use delegatable_credentials::{
    msbm::{
        issuance::{Credential, Pseudonym},
        keys::{
            PreparedRootIssuerPublicKey, RootIssuerPublicKey, RootIssuerSecretKey, UserPublicKey,
            UserSecretKey,
        },
        show::{CredentialShow, CredentialShowProtocol},
        sps_eq_uc_sig::Signature,
    },
    set_commitment::{
        AggregateSubsetWitness, PreparedSetCommitmentSRS, SetCommitment, SetCommitmentSRS,
    },
};
use rand::thread_rng;
use schnorr_pok::{compute_random_oracle_challenge, discrete_log::PokDiscreteLog};
use std::{sync::Arc, time::Instant};

// Dock's show container has no serialization derive. Preserve all five fields.
#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct Wire {
    commitments: Vec<SetCommitment<E>>,
    signature: Signature<E>,
    disclosed_attributes_witness: AggregateSubsetWitness<E>,
    pseudonym: UserPublicKey<E>,
    schnorr: PokDiscreteLog<G1Affine>,
}

pub struct Public {
    srs: SetCommitmentSRS<E>,
    prepared: PreparedSetCommitmentSRS<E>,
    tools: Vec<Fr>,
}

impl Public {
    pub fn new(n: usize) -> Self {
        let (srs, _) = SetCommitmentSRS::<E>::generate_with_random_trapdoor::<_, Blake2b512>(
            &mut thread_rng(),
            n as u32,
            None,
        );
        Self {
            prepared: srs.clone().into(),
            srs,
            tools: (1..=n).map(|i| Fr::from(i as u64)).collect(),
        }
    }
}

pub struct Setup {
    pub public: Public,
    sk: RootIssuerSecretKey<E>,
    issuer: Arc<PreparedRootIssuerPublicKey<E>>,
}

impl Setup {
    pub fn new(n: usize) -> Option<Self> {
        let public = Public::new(n);
        let sk = RootIssuerSecretKey::<E>::new(&mut thread_rng(), 16).ok()?;
        let pk = RootIssuerPublicKey::new(&sk, public.srs.get_P1(), public.srs.get_P2());
        let issuer = Arc::new(PreparedRootIssuerPublicKey::from(pk));
        Some(Self { public, sk, issuer })
    }
}

pub struct Session {
    issuer: Arc<PreparedRootIssuerPublicKey<E>>,
    holder: Pseudonym<E>,
    cred: Credential<E>,
    depth: usize,
}

impl Session {
    pub fn new(setup: &Setup, sets: &[Vec<usize>], stats: &mut [u64]) -> Option<Self> {
        let mut rng = thread_rng();
        let pp = &setup.public;
        let issuer = setup.issuer.as_ref();
        let depth = sets.len();
        let last = (depth - 1) as u32;
        let t = Instant::now();
        let key = UserSecretKey::<E>::new(&mut rng);
        let user = UserPublicKey::new(&key, pp.srs.get_P1());
        stats[0] = ns(t);
        let attributes = |set: &[usize]| set.iter().map(|&i| pp.tools[i]).collect::<Vec<_>>();
        let t = Instant::now();
        let (root, uk) = Credential::issue_root(
            &mut rng,
            vec![attributes(&sets[0])],
            &user,
            (depth > 1).then_some(last),
            &setup.sk,
            pp.tools.len() as u32,
            &pp.srs,
        )
        .ok()?;
        let (mut cred, mut holder, mut update) = root
            .process_received_from_root(&mut rng, uk.as_ref(), &user, &key, issuer.clone(), &pp.srs)
            .ok()?;
        stats[1] = ns(t);
        for (j, tools) in sets.iter().enumerate().skip(1) {
            let t = Instant::now();
            let key = UserSecretKey::<E>::new(&mut rng);
            let user = UserPublicKey::new(&key, pp.srs.get_P1());
            stats[0] += ns(t);
            let t = Instant::now();
            let (sent, uk) = cred
                .delegate_with_new_attributes(
                    &mut rng,
                    attributes(tools),
                    &holder.secret,
                    &issuer.X_0,
                    (j + 1 < depth).then_some(last),
                    update.as_ref()?,
                    &pp.srs,
                )
                .ok()?;
            (cred, holder, update) = sent
                .process_received_delegated(
                    &mut rng,
                    uk.as_ref(),
                    &user,
                    &key,
                    issuer.clone(),
                    &pp.srs,
                )
                .ok()?;
            stats[j + 1] = ns(t);
        }
        if cred.commitments.len() != depth || update.is_some() {
            return None;
        }
        Some(Self {
            issuer: Arc::clone(&setup.issuer),
            holder,
            cred,
            depth,
        })
    }
    pub fn show(&self, pp: &Public, i: usize) -> Option<Vec<u8>> {
        let attr = *pp.tools.get(i)?;
        // Dock's init uses open_subset_unchecked and requires valid subsets.
        if !self.cred.attributes.iter().all(|s| s.contains(&attr)) {
            return None;
        }
        let p = CredentialShowProtocol::init::<_, Blake2b512>(
            &mut thread_rng(),
            self.cred.clone(),
            vec![vec![attr]; self.depth],
            &self.holder.secret,
            &self.holder.nym,
            &self.issuer.X_0,
            &pp.srs,
        )
        .ok()?;
        // As in Dock msbm/show.rs, start with an empty challenge buffer.
        let mut t = Vec::new();
        p.challenge_contribution(pp.srs.get_P1(), &mut t).ok()?;
        let CredentialShow {
            commitments,
            signature,
            disclosed_attributes_witness,
            pseudonym,
            schnorr,
        } = p.gen_show(&compute_random_oracle_challenge::<Fr, Blake2b512>(&t));
        Some(encode(&Wire {
            commitments,
            signature,
            disclosed_attributes_witness,
            pseudonym,
            schnorr,
        }))
    }
    pub fn verify(&self, pp: &Public, i: usize, wire: &[u8]) -> bool {
        let Some(attr) = pp.tools.get(i) else {
            return false;
        };
        if !wire.starts_with(&(self.depth as u64).to_le_bytes()) {
            return false;
        }
        let Some(Wire {
            commitments,
            signature,
            disclosed_attributes_witness,
            pseudonym,
            schnorr,
        }) = decode(wire)
        else {
            return false;
        };
        let p = CredentialShow::<E> {
            commitments,
            signature,
            disclosed_attributes_witness,
            pseudonym,
            schnorr,
        };
        let mut t = Vec::new();
        if p.challenge_contribution(pp.srs.get_P1(), &mut t).is_err() {
            return false;
        }
        let challenge = compute_random_oracle_challenge::<Fr, Blake2b512>(&t);
        p.verify::<Blake2b512>(
            vec![vec![*attr]; self.depth],
            &challenge,
            self.issuer.as_ref().clone(),
            pp.prepared.clone(),
        )
        .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn presentation_verifies_with_dock_challenge() {
        let setup = Setup::new(16).unwrap();
        let pp = &setup.public;
        let s = Session::new(&setup, &[vec![0, 1], vec![1]], &mut [0; 3]).unwrap();
        let wire = s.show(pp, 1).unwrap();
        let w = decode::<Wire>(&wire).unwrap();
        let show = CredentialShow::<E> {
            commitments: w.commitments,
            signature: w.signature,
            disclosed_attributes_witness: w.disclosed_attributes_witness,
            pseudonym: w.pseudonym,
            schnorr: w.schnorr,
        };
        // Check interoperability independently of the adapter's verifier.
        let mut chal_bytes = vec![];
        show.challenge_contribution(pp.srs.get_P1(), &mut chal_bytes)
            .unwrap();
        let challenge = compute_random_oracle_challenge::<Fr, Blake2b512>(&chal_bytes);
        // Dock does not consume a presentation. Both checks must match on reuse.
        for _ in 0..2 {
            let accepted = show
                .verify::<Blake2b512>(
                    vec![vec![pp.tools[1]]; 2],
                    &challenge,
                    s.issuer.as_ref().clone(),
                    pp.prepared.clone(),
                )
                .is_ok();
            assert!(accepted);
            assert_eq!(s.verify(pp, 1, &wire), accepted);
        }
    }

    #[test]
    fn shared_issuer_and_fresh_holders() {
        let setup = Setup::new(16).unwrap();
        let sets = [vec![0, 1], vec![1]];
        let mut stats = [0; 3];
        let a = Session::new(&setup, &sets, &mut stats).unwrap();
        let b = Session::new(&setup, &sets, &mut [0; 3]).unwrap();
        assert!(stats.iter().all(|&t| t > 0));
        assert!(Arc::ptr_eq(&a.issuer, &b.issuer));
        assert_ne!(a.holder.nym, b.holder.nym);
        let wire = a.show(&setup.public, 1).unwrap();
        assert!(b.verify(&setup.public, 1, &wire));
    }

    #[test]
    fn intersection_matches_plaintext() {
        // A test-only non-nested vector makes checking only the leaf insufficient.
        // The benchmark itself keeps its original monotonically shrinking sets.
        let setup = Setup::new(16).unwrap();
        let pp = &setup.public;
        let sets = [vec![0, 1, 2, 3], vec![0, 1, 2, 4], vec![0, 1, 3, 4]];
        let s = Session::new(&setup, &sets, &mut [0; 4]).unwrap();
        for i in 0..16 {
            let expected = sets.iter().all(|level| level.contains(&i));
            let wire = s.show(pp, i);
            assert_eq!(wire.is_some(), expected, "show tool {i}");
            let actual = wire.is_some_and(|w| s.verify(pp, i, &w));
            assert_eq!(actual, expected, "verify tool {i}");
        }
    }

    #[test]
    fn catalog_and_task_sizes() {
        for n in (16..=256).step_by(16) {
            let setup = Setup::new(n).unwrap();
            let pp = &setup.public;
            let mut sizes = vec![[10, 9, 8, 6, 5]];
            if n == 128 {
                sizes.push([34, 33, 32, 25, 20]);
            }
            for lengths in sizes {
                let sets = lengths.map(|len| (n - len..n).collect::<Vec<_>>());
                let s = Session::new(&setup, &sets, &mut [0; 6]).unwrap();
                let wire = s.show(pp, n - 1).unwrap();
                assert_eq!(decode::<Wire>(&wire).unwrap().commitments.len(), sets.len());
                assert!(s.verify(pp, n - 1, &wire));
            }
        }
    }

    #[test]
    fn each_hop_checks_the_disclosed_tool() {
        let setup = Setup::new(16).unwrap();
        let pp = &setup.public;
        for k in 1..=16 {
            let sets = (0..k)
                .map(|j| (j..16).collect::<Vec<_>>())
                .collect::<Vec<_>>();
            let s = Session::new(&setup, &sets, &mut vec![0; k + 1]).unwrap();
            let wire = s.show(pp, 15).unwrap();
            assert_eq!(decode::<Wire>(&wire).unwrap().commitments.len(), k);
            assert!(!s.verify(pp, 14, &wire));
            assert!(s.verify(pp, 15, &wire));
            let fresh = s.show(pp, 15).unwrap();
            assert!(s.verify(pp, 15, &fresh));
            if k > 1 {
                assert!(s.show(pp, 0).is_none());
            }
        }
    }
}
