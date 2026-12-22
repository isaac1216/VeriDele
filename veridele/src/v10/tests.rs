use super::*;
use crate::test_rng;
use rand_chacha::ChaCha20Rng as Rng;
use std::sync::Barrier;
const NOW: u32 = 1_800_000_000;
const SID: Id = [19; 16];
fn domain(l: usize) -> Domain {
    Domain::new([11; 16], 128, l).unwrap()
}
fn req(t: u32, v: &[u32]) -> Vec<u8> {
    std::iter::once(&t)
        .chain(v)
        .flat_map(|x| x.to_le_bytes())
        .collect()
}
fn extract(b: &[u8]) -> Result<(u32, Vec<u32>)> {
    if b.len() < 8 || b.len() % 4 != 0 {
        return Err(Error::Encoding);
    }
    let mut it = b
        .chunks_exact(4)
        .map(|v| u32::from_le_bytes(v.try_into().unwrap()));
    Ok((it.next().unwrap(), it.collect()))
}
fn policy(d: &Domain, q: u32, depth: u8) -> Policy {
    Policy {
        tools: (0..d.tools).map(|t| t < 5).collect(),
        upper: vec![10000; d.dimensions],
        quota: q,
        exp: NOW + 100,
        depth,
    }
}
fn root(d: &Domain, q: u32, rng: &mut Rng) -> (KeyPair, Credential, GatewayVerifier) {
    let k = KeyPair::generate(rng);
    let user = KeyPair::generate(rng);
    let c = issue(d, &k, &user.public, SID, policy(d, q, 15), rng)
        .unwrap()
        .accept_root(d, &user, &k.public, rng)
        .unwrap();
    let g = GatewayVerifier::new(d.clone(), &[k.public], extract).unwrap();
    (k, c, g)
}
fn child(d: &Domain, p: &mut Credential, q: u32, depth: u8, rng: &mut Rng) -> Credential {
    let k = KeyPair::generate(rng);
    p.delegate(&k.public, policy(d, q, depth), rng)
        .unwrap()
        .accept(d, &k, &p.issuer(), rng)
        .unwrap()
}
fn call(
    g: &GatewayVerifier,
    c: &mut Credential,
    rng: &mut Rng,
    req: &[u8],
) -> (Presentation, gateway::Verified) {
    let p = c.prove(req, extract, NOW, rng).unwrap();
    let ack = g
        .verify_internal(p.sequence == 1, &p.wire, req, || NOW)
        .unwrap();
    c.confirm(&ack.confirmation).unwrap();
    (p, ack)
}
fn reject(g: &GatewayVerifier, first: bool, b: &[u8], r: &[u8]) -> Error {
    let pre = g.snapshot();
    let e = g.verify_wire(first, b, r, || NOW).unwrap_err();
    assert_eq!(pre, g.snapshot());
    e
}

#[test]
fn aggregate_bp_padding_and_sv_all_dimensions() {
    initialize();
    for l in 1..=8 {
        let mut rng = test_rng(l as u64, 10);
        let d = domain(l);
        let (_, mut parent, g) = root(&d, 32, &mut rng);
        let key = KeyPair::generate(&mut rng);
        let mut p = policy(&d, 16, 3);
        for (i, u) in p.upper.iter_mut().enumerate() {
            *u -= i as u32;
        }
        let mut c = parent
            .delegate(&key.public, p.clone(), &mut rng)
            .unwrap()
            .accept(&d, &key, &parent.issuer(), &mut rng)
            .unwrap();
        let len = path::chain_length(&d, 2);
        assert_eq!(len, c.public_path().len());
        let zero = req(0, &vec![0; l]);
        let (a, _) = call(&g, &mut c, &mut rng, &zero);
        assert_eq!(a.mask, 0);
        assert_eq!(a.wire.len(), len + 73 + 2 * (226 + 256));
        let mut v = vec![1; l];
        let b = req(0, &v);
        let x = c.prove(&b, extract, NOW, &mut rng).unwrap();
        assert_eq!(x.mask as usize, (1 << l) - 1);
        assert_eq!(x.wire.len(), 106 + 64 + 192 + 1024 * l);
        let mut bad = x.wire.clone();
        bad[42 + 64 + 32] ^= 1;
        reject(&g, false, &bad, &b);
        c.confirm(&g.verify_wire(false, &x.wire, &b, || NOW).unwrap())
            .unwrap();
        v[l - 1] = 2;
        let (x, _) = call(&g, &mut c, &mut rng, &req(0, &v));
        assert_eq!(x.mask, 1 << (l - 1));
        assert_eq!(x.wire.len(), 106 + 64 + 1216);
        call(&g, &mut c, &mut rng, &req(1, &p.upper));
        let mut over = p.upper;
        over[0] += 1;
        assert!(matches!(
            c.prove(&req(1, &over), extract, NOW, &mut rng),
            Err(Error::Policy)
        ));
    }
}
#[test]
fn five_hops_lengths_rollover_and_partial_end() {
    let mut rng = test_rng(1, 10);
    let d = domain(1);
    let (_, mut c, g) = root(&d, 64, &mut rng);
    for (i, q) in [48, 32, 24, 11].into_iter().enumerate() {
        c = child(&d, &mut c, q, 14 - i as u8, &mut rng);
    }
    let b = req(0, &[10]);
    for seq in 1..=11 {
        let (p, _) = call(&g, &mut c, &mut rng, &b);
        assert_eq!(p.switch, seq == 1 || seq == 9);
        assert_eq!(
            p.wire.len(),
            match seq {
                1 => 7340 - 16 + 5 * (66 + 32 * 8),
                9 => 1236,
                _ => 266,
            }
        );
        assert_eq!(c.remaining(), 11 - seq);
        assert_eq!(reject(&g, seq == 1, &p.wire, &b), Error::State);
    }
    assert!(matches!(
        c.prove(&b, extract, NOW, &mut rng),
        Err(Error::Policy)
    ));
}
#[test]
fn branch_split_role_and_cached_prefix() {
    let mut rng = test_rng(2, 10);
    let d = domain(1);
    let (_, mut parent, g) = root(&d, 20, &mut rng);
    let mut a = child(&d, &mut parent, 11, 1, &mut rng);
    assert_eq!(parent.remaining(), 8);
    let k = KeyPair::generate(&mut rng);
    assert!(parent
        .delegate(&k.public, policy(&d, 9, 1), &mut rng)
        .is_err());
    assert_eq!(parent.remaining(), 8);
    let mut b = child(&d, &mut parent, 8, 1, &mut rng);
    let r = req(1, &[5]);
    assert!(parent.prove(&r, extract, NOW, &mut rng).is_err());
    assert_eq!(call(&g, &mut a, &mut rng, &r).1.cached_hops, 0);
    assert_eq!(call(&g, &mut b, &mut rng, &r).1.cached_hops, 1);
    assert!(a.delegate(&k.public, policy(&d, 1, 0), &mut rng).is_err());
    for i in 2..=11 {
        call(&g, &mut a, &mut rng, &r);
        if i <= 8 {
            call(&g, &mut b, &mut rng, &r);
        }
    }
    assert_eq!(
        (parent.remaining(), a.remaining(), b.remaining()),
        (0, 0, 0)
    );
}
#[test]
fn split_truncation_sparse_paths_and_tool_domains() {
    let mut rng = test_rng(3, 10);
    let mut d = domain(3);
    d.tools = 33;
    let (_, mut p, _) = root(&d, 13, &mut rng);
    let mut a = child(&d, &mut p, 11, 4, &mut rng);
    let mut b = child(&d, &mut a, 10, 3, &mut rng);
    assert_eq!(b.remaining(), 10);
    let key = KeyPair::generate(&mut rng);
    let h = b.delegate(&key.public, policy(&d, 9, 1), &mut rng).unwrap();
    assert_eq!(h.grant_bytes().len(), 4 * 2 * 230);
    let c = h.accept(&d, &key, &b.issuer(), &mut rng).unwrap();
    assert_eq!(c.remaining(), 9);
    let (mut t, _, openings, g) =
        Tuple::make(&d, &SID, &policy(&d, 3, 0), random(&mut rng), &mut rng);
    let mut fake = g.clone();
    fake[0].pos ^= 1;
    assert!(slot_tree::validate(&SID, &d, t.tree, &fake, 3).is_err());
    t.tree.tag[0] ^= 1;
    assert!(t.check_tool(&d, &SID, 0, &openings[&0]).is_err());
    assert!(slot_tree::validate(&SID, &d, t.tree, &g, 3).is_err());
}
#[test]
fn receipt_retries_pending_p7_and_siblings() {
    let mut rng = test_rng(4, 10);
    let mut d = domain(1);
    d.max_quota = 32;
    let (issuer, mut p, g) = root(&d, 32, &mut rng);
    let mut a = child(&d, &mut p, 8, 2, &mut rng);
    let mut b = child(&d, &mut p, 8, 2, &mut rng);
    let mut c = child(&d, &mut p, 8, 2, &mut rng);
    let rev = p.revoke_child(b.pseudonym(), &mut rng).unwrap();
    let req = req(1, &[1]);
    let empty = g.snapshot();
    assert_eq!(
        g.revoke(&rev, || NOW).unwrap().reason,
        Reason::ParentUnregistered
    );
    assert_eq!(empty, g.snapshot());
    call(&g, &mut a, &mut rng, &req);
    let ack = g.revoke(&rev, || NOW).unwrap();
    assert_eq!(ack.reason, Reason::Ok);
    assert_eq!(Receipt::check(&rev, &ack.bytes()).unwrap(), ack);
    let pending = g.snapshot();
    assert_eq!(
        g.revoke(&rev, || NOW).unwrap().reason,
        Reason::AlreadyRevoked
    );
    assert_eq!(pending, g.snapshot());
    let other = p.revoke_child(c.pseudonym(), &mut rng).unwrap();
    assert!(Receipt::check(&other, &ack.bytes()).is_err());
    let mut wrong = ack.bytes();
    wrong[32] = 0;
    assert!(Receipt::check(&rev, &wrong).is_err());
    for _ in 1..d.max_quota {
        let extra = p
            .revoke_child(KeyPair::generate(&mut rng).public, &mut rng)
            .unwrap();
        assert_eq!(g.revoke(&extra, || NOW).unwrap().reason, Reason::Ok);
    }
    let pending = g.snapshot();
    assert_eq!(
        g.revoke(&other, || NOW).unwrap().reason,
        Reason::CapExceeded
    );
    assert_eq!(
        g.revoke(&rev, || NOW).unwrap().reason,
        Reason::AlreadyRevoked
    );
    let x = b.prove(&req, extract, NOW, &mut rng).unwrap();
    assert_eq!(reject(&g, true, &x.wire, &req), Error::State);
    assert_eq!(g.snapshot(), pending);
    b.abort();
    call(&g, &mut c, &mut rng, &req);
    let before = g.snapshot();
    assert!(matches!(
        a.revoke_child(c.pseudonym(), &mut rng),
        Err(Error::State)
    ));
    let mut broken = other.clone();
    // Keep the packet canonical so this checks signature validation, not point decoding.
    let end = broken.len() - 64;
    broken[end - 32..end].copy_from_slice(&a.pseudonym());
    assert_eq!(
        g.revoke(&broken, || NOW).unwrap().reason,
        Reason::BadSignature
    );
    assert_eq!(
        g.revoke(&other[..20], || NOW).unwrap().reason,
        Reason::InvalidContext
    );
    assert_eq!(before, g.snapshot());
    let revoke_a = p.revoke_child(a.pseudonym(), &mut rng).unwrap();
    assert!(g.revoke(&revoke_a, || NOW).unwrap().success());
    let xa = a.prove(&req, extract, NOW, &mut rng).unwrap();
    reject(&g, false, &xa.wire, &req);
    call(&g, &mut c, &mut rng, &req);
    let root = revoke_root(&issuer, SID, NOW + 100, &mut rng);
    assert!(g.revoke(&root, || NOW).unwrap().success());
    let xc = c.prove(&req, extract, NOW, &mut rng).unwrap();
    reject(&g, false, &xc.wire, &req);
}
#[test]
fn preactivation_root_and_expiry() {
    let mut rng = test_rng(5, 10);
    let d = domain(1);
    let (issuer, mut p, mut g) = root(&d, 11, &mut rng);
    let empty = g.snapshot();
    let b = req(2, &[1]);
    let x = p.prove(&b, extract, NOW, &mut rng).unwrap();
    let rev = revoke_root(&issuer, SID, NOW + 100, &mut rng);
    assert!(g.revoke(&rev, || NOW).unwrap().success());
    let pre = g.snapshot();
    assert_eq!(
        g.revoke(&rev, || NOW).unwrap().reason,
        Reason::AlreadyRevoked
    );
    reject(&g, true, &x.wire, &b);
    g.prune(NOW + 160).unwrap();
    assert_eq!(pre, g.snapshot());
    g.prune(NOW + 161).unwrap();
    assert_eq!(empty, g.snapshot());
}
#[test]
fn degeneracy_v94_decisions_and_lengths() {
    let mut rng = test_rng(10, 3);
    let mut rows = include_str!("../../tests/data/degeneracy_reference.csv")
        .lines()
        .skip(1);
    let mut compared = 0;
    for (n, k) in [(16, 1), (33, 3), (128, 5), (256, 16)] {
        let d = Domain::degenerate([11; 16], n);
        let key = KeyPair::generate(&mut rng);
        let holder = KeyPair::generate(&mut rng);
        let d = d.publish(&[key.public], &vec![1; n], extract).unwrap();
        let make = |i: usize| {
            let mut p = policy(&d, 12 + (k - i) as u32, (k - i) as u8);
            p.upper[0] += 10 * (k - i) as u32;
            p.exp += (k - i) as u32;
            p
        };
        let mut v10 = issue(&d, &key, &holder.public, SID, make(1), &mut rng)
            .unwrap()
            .accept_root(&d, &holder, &key.public, &mut rng)
            .unwrap();
        for i in 2..=k {
            let holder = KeyPair::generate(&mut rng);
            v10 = v10
                .delegate(&holder.public, make(i), &mut rng)
                .unwrap()
                .accept(&d, &holder, &key.public, &mut rng)
                .unwrap();
        }
        let g10 = GatewayVerifier::from_domain(d).unwrap();
        for seq in 1..=12 {
            let row: [u32; 12] = rows
                .next()
                .unwrap()
                .split(',')
                .map(|x| x.parse().unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
            assert_eq!(&row[..3], &[n as u32, k as u32, seq]);
            let first = seq == 1;
            let value = row[4];
            let b = req(row[3], &[value]);
            let p = v10.present(&b, NOW, &mut rng).unwrap();
            assert_eq!(u32::from(p.mask), row[5]);
            assert_eq!(p.switch, first);
            assert_eq!(
                p.wire.len(),
                row[6] as usize
                    + 1
                    + if first {
                        (34 + 66 + 32 * 8) * k - 16
                    } else {
                        0
                    }
            );
            let mut altered = p.wire.clone();
            *altered.last_mut().unwrap() ^= 1;
            let modified = req(3, &[value + 1]);
            let cases = [
                (&altered, &b, NOW),
                (&p.wire, &modified, NOW),
                (&p.wire, &b, NOW + 61),
                (&p.wire, &b, NOW),
                (&p.wire, &b, NOW),
            ];
            assert_eq!(&row[7..], &[0, 0, 0, 1, 0]);
            for ((wire, request, now), &expected) in cases.into_iter().zip(&row[7..]) {
                let before = g10.snapshot();
                let verdict = g10.verify_wire(first, wire, request, || now);
                assert_eq!(
                    u32::from(verdict.is_ok()),
                    expected,
                    "n={n} k={k} seq={seq} {verdict:?}"
                );
                if expected == 1 {
                    v10.confirm(&verdict.unwrap()).unwrap();
                } else {
                    assert_eq!(before, g10.snapshot());
                }
                compared += 1;
            }
        }
        assert!(v10.present(&req(0, &[1]), NOW, &mut rng).is_err());
    }
    assert!(rows.next().is_none());
    assert_eq!(compared, 240);
}
#[test]
fn races_commit_once_and_revoke_linearizes() {
    let mut rng = test_rng(18, 10);
    let d = domain(2);
    let (issuer, mut p, g) = root(&d, 20, &mut rng);
    let mut a = child(&d, &mut p, 16, 1, &mut rng);
    let b = req(1, &[0, 1]);
    for seq in 1..=9 {
        let x = a.prove(&b, extract, NOW, &mut rng).unwrap();
        let gate = Barrier::new(4);
        let outcomes = std::thread::scope(|s| {
            let jobs: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        gate.wait();
                        g.verify_wire(seq == 1, &x.wire, &b, || NOW)
                    })
                })
                .collect();
            jobs.into_iter()
                .filter_map(|j| j.join().unwrap().ok())
                .collect::<Vec<_>>()
        });
        assert_eq!(outcomes.len(), 1);
        a.confirm(&outcomes[0]).unwrap();
    }
    let rev = revoke_root(&issuer, SID, NOW + 100, &mut rng);
    let x = a.prove(&b, extract, NOW, &mut rng).unwrap();
    let gate = Barrier::new(2);
    let accepted = std::thread::scope(|s| {
        let r = s.spawn(|| {
            gate.wait();
            g.revoke(&rev, || NOW).unwrap()
        });
        gate.wait();
        let ok = g.verify_wire(false, &x.wire, &b, || NOW);
        assert!(r.join().unwrap().success());
        ok
    });
    if let Ok(ack) = accepted {
        a.confirm(&ack).unwrap();
    }
    reject(&g, false, &x.wire, &b);
}
#[test]
fn rejected_headers_proofs_and_lost_confirmation() {
    let mut rng = test_rng(6, 2);
    let d = domain(4);
    let (_, mut p, g) = root(&d, 32, &mut rng);
    let b = req(1, &[1, 0, 3, 0]);
    let mut a = child(&d, &mut p, 16, 5, &mut rng);
    let x = a.prove(&b, extract, NOW, &mut rng).unwrap();
    let chain = a.public_path().len();
    for off in [
        0,
        chain - 1,
        chain + 8,
        chain + 9,
        chain + 9 + 34,
        chain + 9 + 226,
        chain + 9 + 452,
    ] {
        let mut bad = x.wire.clone();
        bad[off] ^= 0x80;
        reject(&g, true, &bad, &b);
    }
    let mut malformed = x.wire.clone();
    malformed.drain(chain + 9..chain + 9 + 194);
    reject(&g, true, &malformed, &b);
    assert!(a.prove(&b, extract, NOW, &mut rng).is_err());
    let ack = g.verify_wire(true, &x.wire, &b, || NOW).unwrap();
    a.confirm(&ack).unwrap();
    let y = a.prove(&b, extract, NOW, &mut rng).unwrap();
    for (off, bit) in [(40, 2), (41, 4), (40, 128), (41, 128)] {
        let mut bad = y.wire.clone();
        bad[off] ^= bit;
        reject(&g, false, &bad, &b);
    }
    assert!(a.confirm(&ack).is_err());
    assert!(a.prove(&b, extract, NOW, &mut rng).is_err());
}
#[test]
fn root_digest_cannot_be_replaced() {
    let mut rng = test_rng(7, 2);
    let d = domain(1);
    let (key, mut p, g) = root(&d, 16, &mut rng);
    let b = req(0, &[1]);
    call(&g, &mut p, &mut rng, &b);
    let holder = KeyPair::generate(&mut rng);
    let mut other = issue(&d, &key, &holder.public, SID, policy(&d, 16, 0), &mut rng)
        .unwrap()
        .accept_root(&d, &holder, &key.public, &mut rng)
        .unwrap();
    let packet = other.prove(&b, extract, NOW, &mut rng).unwrap();
    assert_eq!(reject(&g, true, &packet.wire, &b), Error::State);
}
#[test]
fn all_branch_counts_and_disjoint_concurrent_leaves() {
    for f in [2, 4, 8] {
        let d = domain(1);
        let mut rng = test_rng(f, 10);
        let (_, mut p, g) = root(&d, 8 * f as u32, &mut rng);
        let mut leaves: Vec<_> = (0..f).map(|_| child(&d, &mut p, 8, 0, &mut rng)).collect();
        assert_eq!(p.remaining(), 0);
        let gate = Barrier::new(f as usize);
        std::thread::scope(|s| {
            let mut jobs = Vec::new();
            for (i, l) in leaves.iter_mut().enumerate() {
                let (gate, g) = (&gate, &g);
                jobs.push(s.spawn(move || {
                    let mut rng = test_rng(88, i as u64);
                    let b = req(0, &[0]);
                    gate.wait();
                    for _ in 0..8 {
                        call(g, l, &mut rng, &b);
                    }
                    assert_eq!(l.remaining(), 0);
                }));
            }
            for j in jobs {
                j.join().unwrap();
            }
        });
    }
}
#[test]
fn freshness_bounds_and_independent_roots() {
    let mut rng = test_rng(11, 10);
    let d = domain(1);
    let (issuer, mut a, g) = root(&d, 16, &mut rng);
    let h = KeyPair::generate(&mut rng);
    let mut b = issue(&d, &issuer, &h.public, [8; 16], policy(&d, 10, 0), &mut rng)
        .unwrap()
        .accept_root(&d, &h, &issuer.public, &mut rng)
        .unwrap();
    let request = req(0, &[0]);
    let xa = a.prove(&request, extract, NOW, &mut rng).unwrap();
    let before = g.snapshot();
    assert_eq!(
        g.verify_wire(true, &xa.wire, &request, || NOW + 61),
        Err(Error::Time)
    );
    assert_eq!(before, g.snapshot());
    let ack = g
        .verify_wire(true, &xa.wire, &request, || NOW + 60)
        .unwrap();
    a.confirm(&ack).unwrap();
    let msg = revoke_root(&issuer, SID, NOW + 100, &mut rng);
    assert!(g.revoke(&msg, || NOW).unwrap().success());
    let xa = a.prove(&request, extract, NOW, &mut rng).unwrap();
    reject(&g, false, &xa.wire, &request);
    call(&g, &mut b, &mut rng, &request);
    let xb = b.prove(&request, extract, NOW + 100, &mut rng).unwrap();
    b.confirm(
        &g.verify_wire(false, &xb.wire, &request, || NOW + 100)
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        b.prove(&request, extract, NOW + 101, &mut rng),
        Err(Error::Time)
    ));
}
#[test]
fn self_delegation_uses_a_distinct_role_and_key() {
    let mut rng = test_rng(12, 10);
    let d = domain(1);
    let root = KeyPair::generate(&mut rng);
    let user = KeyPair::generate(&mut rng);
    let mut p = issue(&d, &root, &user.public, SID, policy(&d, 24, 2), &mut rng)
        .unwrap()
        .accept_root(&d, &user, &root.public, &mut rng)
        .unwrap();
    let mut a = p
        .delegate(&user.public, policy(&d, 8, 0), &mut rng)
        .unwrap()
        .accept(&d, &user, &root.public, &mut rng)
        .unwrap();
    assert_ne!(a.pseudonym(), p.pseudonym());
    let g = GatewayVerifier::new(d.clone(), &[root.public], extract).unwrap();
    call(&g, &mut a, &mut rng, &req(3, &[3]));
    let mut next = policy(&d, 8, 1);
    next.tools[5] = true;
    assert!(matches!(
        p.delegate(&user.public, next, &mut rng),
        Err(Error::Policy)
    ));
    assert_eq!(p.remaining(), 16);
}
#[test]
fn changed_first_request_fails_signature_before_mask_check() {
    let d = domain(4);
    let mut rng = test_rng(14, 10);
    let (_, mut leaf, g) = root(&d, 16, &mut rng);
    let nonzero = req(1, &[1, 0, 2, 0]);
    let zero = req(1, &[0; 4]);
    let packet = leaf.prove(&nonzero, extract, NOW, &mut rng).unwrap();
    assert_eq!(reject(&g, true, &packet.wire, &zero), Error::Signature);
    // A signed request still has to agree with the verifier's independent extraction.
    let different_rules =
        GatewayVerifier::new(d.clone(), &[leaf.issuer()], |_| Ok((1, vec![0; 4]))).unwrap();
    assert_eq!(
        reject(&different_rules, true, &packet.wire, &nonzero),
        Error::RangeProof
    );
    let mut extra = packet.wire.clone();
    extra.push(0);
    reject(&g, true, &extra, &nonzero);
    reject(&g, true, &packet.wire[..packet.wire.len() - 1], &nonzero);
    leaf.confirm(&g.verify_wire(true, &packet.wire, &nonzero, || NOW).unwrap())
        .unwrap();
    leaf.abort();
    assert_eq!(leaf.remaining(), 0);
}
#[test]
fn configured_tree_height_and_boundaries() {
    let mut rng = test_rng(15, 10);
    for (max, quota, height) in [(512, 512, 6), (2048, 1100, 8), (513, 513, 7)] {
        let mut d = domain(1);
        d.max_quota = max;
        assert_eq!(d.height(), height);
        let (_, mut c, g) = root(&d, quota, &mut rng);
        let (first, _) = call(&g, &mut c, &mut rng, &req(0, &[0]));
        assert_eq!(
            first.wire.len(),
            293 - 16 + 66 + 32 * 8 + 73 + 34 + height * 32 + 256
        );
    }
}

// Three leaves share a signed prefix. Two use one service domain and the
// third uses another service domain with independent rules.
#[test]
fn shared_tree_two_services_and_one_revocation_packet() {
    let mut rng = test_rng(601, 81);
    let mut a = domain(2);
    a.map_height = 2;
    let mut b = Domain::new([22; 16], 33, 3).unwrap();
    b.map_height = 2;
    b.block = 4;
    let issuer = KeyPair::generate(&mut rng);
    let first = KeyPair::generate(&mut rng);
    let second = KeyPair::generate(&mut rng);
    let a = a.publish(&[issuer.public], &[3; 128], extract).unwrap();
    let b = b.publish(&[issuer.public], &[7; 33], extract).unwrap();
    let domains = [a.clone(), b.clone()];
    let grants = |qa, qb, d| {
        [
            (a.clone(), policy(&a, qa, d)),
            (b.clone(), policy(&b, qb, d)),
        ]
    };
    let handoff = authorize(&grants(24, 8, 3), &issuer, &first.public, &mut rng).unwrap();
    let sid = handoff.sid();
    let mut p = handoff
        .accept_domains(&domains, &first, &issuer.public, &mut rng)
        .unwrap();
    let mut v1 = GatewayVerifier::from_domain(a.clone()).unwrap();
    let v2 = GatewayVerifier::from_domain(b.clone()).unwrap();
    let mut invalid = grants(8, 4, 2);
    invalid[1].1.upper[0] += 1;
    assert!(p
        .delegate_domains(&second.public, &invalid, &mut rng)
        .is_err());
    assert_eq!(
        (
            p.remaining_in(&a.id).unwrap(),
            p.remaining_in(&b.id).unwrap()
        ),
        (24, 8)
    );
    let mut q = p
        .delegate_domains(&second.public, &grants(16, 8, 2), &mut rng)
        .unwrap()
        .accept_domains(&domains, &second, &issuer.public, &mut rng)
        .unwrap();
    assert_eq!(
        (
            p.remaining_in(&a.id).unwrap(),
            p.remaining_in(&b.id).unwrap()
        ),
        (8, 0)
    );
    let read_path = |d: &Domain| {
        let bytes = q.path_for(&d.id).unwrap();
        let mut r = Reader::new(&bytes);
        let path = Chain::read(d, 2, &mut r).unwrap();
        r.finish().unwrap();
        path
    };
    let left = read_path(&a);
    let right = read_path(&b);
    assert_eq!(left.root_credential(), right.root_credential());
    assert_ne!(left.context(), right.context());
    for i in 0..2 {
        let h = &left.hops[i];
        let j = &right.hops[i];
        assert_eq!(h.map.root, j.map.root);
        assert_eq!(h.c.tree.tag, j.c.tree.tag);
        assert_eq!(h.key, j.key);
        assert_eq!(h.sig, j.sig);
        assert_ne!(h.map.position, j.map.position);
        assert_ne!(h.c.tree.root, j.c.tree.root);
        assert_eq!(h.map.siblings.len(), 2);
        assert_eq!(h.map.check(&b, &sid, &h.c), Err(Error::Domain));
        let mut msg = sid.to_vec();
        if i == 0 {
            msg.extend(h.exp.to_le_bytes());
            msg.push(h.depth);
            msg.extend(h.key);
        } else {
            msg.extend(issuer.public);
            msg.extend(h.key);
            msg.extend(h.exp.to_le_bytes());
            msg.push(h.depth);
        }
        msg.extend(h.c.tree.tag);
        msg.extend(h.map.root);
        assert_eq!(left.signing(i).1, msg);
        assert_eq!(right.signing(i).1, msg);
    }
    let mut sub = |d: &Domain| {
        let key = KeyPair::generate(&mut rng);
        q.delegate_domains(&key.public, &[(d.clone(), policy(d, 8, 0))], &mut rng)
            .unwrap()
            .accept(d, &key, &issuer.public, &mut rng)
            .unwrap()
    };
    let mut l1 = sub(&a);
    let mut l2 = sub(&a);
    let mut l3 = sub(&b);
    assert!(l1.path_for(&b.id).is_err());
    assert_eq!(q.remaining_in(&a.id), Ok(0));
    assert_eq!(q.remaining_in(&b.id), Ok(0));
    let ra = req(1, &[3, 4]);
    let rb = req(1, &[0, 5, 2]);
    let empty = v2.snapshot();
    assert_eq!(call(&v1, &mut l1, &mut rng, &ra).1.cached_hops, 0);
    assert_eq!(call(&v1, &mut l2, &mut rng, &ra).1.cached_hops, 2);
    assert_eq!(v2.snapshot(), empty);
    assert_eq!(call(&v2, &mut l3, &mut rng, &rb).1.cached_hops, 0);
    let packet = p.revoke_child(q.pseudonym(), &mut rng).unwrap();
    assert_eq!(
        &packet[..packet.len() - 64],
        &[
            b"REVOKESUBTREE".as_slice(),
            &issuer.public,
            &sid,
            &p.pseudonym(),
            &q.pseudonym()
        ]
        .concat()
    );
    assert!(v1.revoke(&packet, || NOW).unwrap().success());
    call(&v2, &mut l3, &mut rng, &rb);
    assert!(v2.revoke(&packet, || NOW).unwrap().success());
    for (g, leaf, body) in [
        (&v1, &mut l1, &ra),
        (&v1, &mut l2, &ra),
        (&v2, &mut l3, &rb),
    ] {
        let x = leaf.present(body, NOW, &mut rng).unwrap();
        assert_eq!(reject(g, false, &x.wire, body), Error::State);
    }
    let root_packet = revoke_root(&issuer, sid, NOW + 100, &mut rng);
    assert_eq!(
        &root_packet[..root_packet.len() - 64],
        &[
            b"REVOKEROOT".as_slice(),
            &issuer.public,
            &sid,
            &(NOW + 100).to_le_bytes()
        ]
        .concat()
    );
    assert!(v1.revoke(&root_packet, || NOW + 160).unwrap().success());
    v1.prune(NOW + 161).unwrap();
    let cleared = v1.snapshot();
    assert!(!v1.revoke(&root_packet, || NOW + 161).unwrap().success());
    assert_eq!(cleared, v1.snapshot());
}

#[test]
fn commit_clock_and_figure_three() {
    let mut rng = test_rng(602, 81);
    let d = domain(2);
    let (_, mut c, g) = root(&d, 16, &mut rng);
    for (i, (t, v, mask)) in [
        (0, [0, 0], 0),
        (1, [300, 2], 3),
        (1, [200, 2], 0),
        (1, [400, 2], 1),
    ]
    .into_iter()
    .chain(std::iter::repeat_n((1, [0, 0], 0), 5))
    .enumerate()
    {
        let request = req(t, &v);
        let p = c.prove(&request, extract, NOW, &mut rng).unwrap();
        assert_eq!(p.mask, mask);
        assert_eq!(p.switch, i % 8 == 0);
        let before = g.snapshot();
        let read = std::cell::Cell::new(false);
        assert_eq!(
            g.verify_wire(i == 0, &p.wire, &request, || if read.replace(true) {
                NOW + 61
            } else {
                NOW + 60
            }),
            Err(Error::Time)
        );
        assert_eq!(g.snapshot(), before);
        let ack = g
            .verify_wire(i == 0, &p.wire, &request, || NOW + 60)
            .unwrap();
        c.confirm(&ack).unwrap();
    }
}

#[test]
fn domain_height_zero_and_capacity() {
    let mut rng = test_rng(603, 81);
    let mut d = domain(1);
    d.map_height = 0;
    let (issuer, mut c, g) = root(&d, 8, &mut rng);
    let path = c.public_path();
    let chain = Chain::read(&d, 1, &mut Reader::new(&path)).unwrap();
    let h = chain.leaf();
    assert!(h.map.siblings.is_empty());
    assert_eq!(h.map.position, 0);
    let mut tuple = h.c.tools.to_vec();
    tuple.extend(h.c.tree.root);
    tuple.extend(h.c.upper[0]);
    assert_eq!(
        h.map.root,
        hash(&[
            b"DOM-LEAF",
            &SID,
            &h.c.tree.tag,
            &[0, 0],
            &d.id,
            &h.map.salt,
            &tuple
        ])
    );
    let mut second = d.clone();
    second.id = [99; 16];
    assert!(matches!(
        issue_domains(
            &[
                (d.clone(), policy(&d, 8, 1)),
                (second.clone(), policy(&second, 8, 1))
            ],
            &issuer,
            &issuer.public,
            SID,
            &mut rng
        ),
        Err(Error::Domain)
    ));
    call(&g, &mut c, &mut rng, &req(0, &[0]));
}

#[test]
fn tool_error_confirms_committed_call() {
    let mut rng = test_rng(605, 81);
    let d = domain(1);
    let (_, mut c, g) = root(&d, 2, &mut rng);
    let r = req(0, &[2]);
    let p = c.prove(&r, extract, NOW, &mut rng).unwrap();
    let (result, ack) = g
        .verify_and_forward(
            true,
            &p.wire,
            &r,
            || NOW,
            |body| {
                assert_eq!(body, r);
                Err::<(), _>("tool error")
            },
        )
        .unwrap();
    assert!(result.is_err());
    c.confirm(&ack).unwrap();
    assert_eq!(c.remaining(), 1);
    let next = call(&g, &mut c, &mut rng, &r).0;
    assert_eq!((next.sequence, next.mask), (2, 0));
    assert_eq!(c.remaining(), 0);
}
#[test]
fn pending_edges_follow_root_retention_and_parent_role() {
    let mut rng = test_rng(606, 81);
    let d = domain(1);
    let (issuer, mut root, mut g) = root(&d, 24, &mut rng);
    let user = KeyPair::generate(&mut rng);
    let mut pol = policy(&d, 16, 2);
    pol.exp = NOW + 10;
    let mut parent = root
        .delegate(&user.public, pol.clone(), &mut rng)
        .unwrap()
        .accept(&d, &user, &issuer.public, &mut rng)
        .unwrap();
    let mut leaf = |holder: &mut Credential| {
        let k = KeyPair::generate(&mut rng);
        holder
            .delegate(
                &k.public,
                Policy {
                    depth: 0,
                    quota: 8,
                    ..pol.clone()
                },
                &mut rng,
            )
            .unwrap()
            .accept(&d, &k, &issuer.public, &mut rng)
            .unwrap()
    };
    let mut a = leaf(&mut parent);
    let b = leaf(&mut parent);
    let mut sibling = leaf(&mut root);
    call(&g, &mut a, &mut rng, &req(0, &[0]));
    call(&g, &mut sibling, &mut rng, &req(0, &[0]));
    let wrong = parent.revoke_child(sibling.pseudonym(), &mut rng).unwrap();
    assert_eq!(
        g.revoke(&wrong, || NOW).unwrap().reason,
        Reason::ParentMismatch
    );
    let packet = parent.revoke_child(b.pseudonym(), &mut rng).unwrap();
    assert_eq!(g.revoke(&packet, || NOW).unwrap().reason, Reason::Ok);
    let saved = g.snapshot();
    g.prune(NOW + 160).unwrap();
    assert_eq!(saved, g.snapshot());
    assert_eq!(
        g.revoke(&packet, || NOW + 160).unwrap().reason,
        Reason::AlreadyRevoked
    );
    assert_eq!(
        g.revoke(&packet, || NOW + 161).unwrap().reason,
        Reason::InvalidContext
    );
    assert_eq!(saved, g.snapshot());
}

#[test]
fn authorization_requires_all_published_domains_and_samples_fresh_sid() {
    let mut rng = test_rng(701, 1);
    let user = KeyPair::generate(&mut rng);
    let agent = KeyPair::generate(&mut rng);
    let raw = Domain::new([1; 16], 16, 2).unwrap();
    let p = policy(&raw, 8, 1);
    let a = raw
        .clone()
        .publish(&[user.public], &[3; 16], extract)
        .unwrap();
    let b = Domain::new([2; 16], 16, 2)
        .unwrap()
        .publish(&[agent.public], &[3; 16], extract)
        .unwrap();
    let mut issue_for = |ds: &[Domain]| {
        let grants: Vec<_> = ds.iter().map(|d| (d.clone(), p.clone())).collect();
        authorize(&grants, &user, &agent.public, &mut rng)
    };
    assert!(matches!(issue_for(&[raw]), Err(Error::Domain)));
    assert!(matches!(issue_for(&[a.clone(), b]), Err(Error::Trust)));
    let first = issue_for(std::slice::from_ref(&a)).unwrap();
    let second = issue_for(std::slice::from_ref(&a)).unwrap();
    assert_ne!(first.sid(), second.sid());
    let sid = first.sid();
    let c = first
        .accept_root(&a, &agent, &user.public, &mut rng)
        .unwrap();
    assert_eq!(&c.public_path()[32..48], &sid);
}

#[test]
fn published_extractor_and_unused_dimensions_are_bound_to_domain() {
    let mut rng = test_rng(701, 2);
    let user = KeyPair::generate(&mut rng);
    let agent = KeyPair::generate(&mut rng);
    let raw = Domain::new([1; 16], 16, 2).unwrap();
    let publish = |m: &[u8]| raw.clone().publish(&[user.public], m, extract);
    assert!(matches!(publish(&[1; 15]), Err(Error::Domain)));
    assert!(matches!(publish(&[4; 16]), Err(Error::Domain)));
    let d = publish(&[1; 16]).unwrap();
    assert!(matches!(
        d.clone().with_limits(2, 8, 3, 10),
        Err(Error::Domain)
    ));
    let mut c = authorize(
        &[(d.clone(), policy(&d, 8, 1))],
        &user,
        &agent.public,
        &mut rng,
    )
    .unwrap()
    .accept_root(&d, &agent, &user.public, &mut rng)
    .unwrap();
    assert!(matches!(
        c.present(&req(0, &[3, 2]), NOW, &mut rng),
        Err(Error::Encoding)
    ));
    assert!(matches!(
        c.present(&req(0, &[3]), NOW, &mut rng),
        Err(Error::Encoding)
    ));
    let other = publish(&[3; 16]).unwrap();
    assert!(matches!(
        c.delegate_domains(&agent.public, &[(other, policy(&d, 1, 0))], &mut rng),
        Err(Error::Domain)
    ));
    let r = req(0, &[3, 0]);
    let p = c.present(&r, NOW, &mut rng).unwrap();
    let g = GatewayVerifier::from_domain(d).unwrap();
    c.confirm(&g.verify_wire(true, &p.wire, &r, || NOW).unwrap())
        .unwrap();
}

#[test]
fn verifier_extracts_after_signature_and_live_checks_only() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let mut rng = test_rng(701, 3);
    let user = KeyPair::generate(&mut rng);
    let agent = KeyPair::generate(&mut rng);
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let d = Domain::new([3; 16], 16, 2)
        .unwrap()
        .publish(&[user.public], &[3; 16], move |body| {
            calls.fetch_add(1, SeqCst);
            extract(body)
        })
        .unwrap();
    let h = authorize(
        &[(d.clone(), policy(&d, 8, 0))],
        &user,
        &agent.public,
        &mut rng,
    )
    .unwrap();
    let sid = h.sid();
    let mut c = h.accept_root(&d, &agent, &user.public, &mut rng).unwrap();
    let g = GatewayVerifier::from_domain(d).unwrap();
    let body = req(0, &[2, 3]);
    for seq in 1..=2 {
        let p = c.present(&body, NOW, &mut rng).unwrap();
        let first = seq == 1;
        let before = count.load(SeqCst);
        assert_eq!(reject(&g, first, &p.wire, &[]), Error::Signature);
        assert_eq!(
            g.verify_wire(first, &p.wire, &body, || NOW + 61),
            Err(Error::Time)
        );
        assert_eq!(count.load(SeqCst), before);
        let ack = g.verify_wire(first, &p.wire, &body, || NOW).unwrap();
        assert_eq!(count.load(SeqCst), before + 1);
        assert_eq!(
            ack.bytes().as_slice(),
            [p.context.as_slice(), &p.sequence.to_le_bytes()].concat()
        );
        c.confirm(&ack).unwrap();
    }
    let p = c.present(&body, NOW, &mut rng).unwrap();
    let rev = revoke_root(&user, sid, NOW + 100, &mut rng);
    assert!(g.revoke(&rev, || NOW).unwrap().success());
    assert_eq!(reject(&g, false, &p.wire, &body), Error::State);
    assert_eq!(count.load(SeqCst), 5);
}

#[test]
fn separate_rule_instances_bind_local_extractors() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let mut rng = test_rng(702, 1);
    let issuer = KeyPair::generate(&mut rng);
    let agent = KeyPair::generate(&mut rng);
    let leaf = KeyPair::generate(&mut rng);
    let roots = [issuer.public, agent.public];
    let base = Domain::new([17; 16], 16, 2).unwrap();
    let source = base
        .clone()
        .publish_versioned(7, &roots, &[3; 16], extract)
        .unwrap();
    let local_calls = Arc::new(AtomicUsize::new(0));
    let count = local_calls.clone();
    let local = base
        .clone()
        .publish_versioned(7, &[agent.public, issuer.public], &[3; 16], move |body| {
            count.fetch_add(1, SeqCst);
            extract(body)
        })
        .unwrap();
    let service = base
        .clone()
        .publish_versioned(7, &roots, &[3; 16], extract)
        .unwrap();
    assert_eq!(source, local);
    let grant = policy(&source, 8, 1);
    let mut parent = authorize(&[(source.clone(), grant)], &issuer, &agent.public, &mut rng)
        .unwrap()
        .accept_root(&local, &agent, &issuer.public, &mut rng)
        .unwrap();
    let child_policy = policy(&source, 8, 0);
    for other in [
        base.clone()
            .publish_versioned(8, &roots, &[3; 16], extract)
            .unwrap(),
        base.clone()
            .publish_versioned(7, &[issuer.public], &[3; 16], extract)
            .unwrap(),
        base.clone()
            .publish_versioned(7, &roots, &[1; 16], extract)
            .unwrap(),
        base.with_limits(4, 512, 8, 60)
            .unwrap()
            .publish_versioned(7, &roots, &[3; 16], extract)
            .unwrap(),
    ] {
        assert!(matches!(
            parent.delegate_domains(&leaf.public, &[(other, child_policy.clone())], &mut rng),
            Err(Error::Domain)
        ));
        assert_eq!(parent.remaining(), 8);
    }
    let mut c = parent
        .delegate_domains(&leaf.public, &[(source, child_policy)], &mut rng)
        .unwrap()
        .accept(&local, &leaf, &issuer.public, &mut rng)
        .unwrap();
    let g = GatewayVerifier::from_domain(service).unwrap();
    let body = req(0, &[2, 3]);
    let p = c.present(&body, NOW, &mut rng).unwrap();
    assert_eq!(local_calls.load(SeqCst), 1);
    let ack = g.verify_wire(true, &p.wire, &body, || NOW).unwrap();
    c.confirm(&ack).unwrap();
    assert_eq!(local_calls.load(SeqCst), 1);
}

#[test]
fn handoff_matches_rule_versions_by_domain_in_any_order() {
    let mut rng = test_rng(702, 2);
    let issuer = KeyPair::generate(&mut rng);
    let agent = KeyPair::generate(&mut rng);
    let published = |id, version| {
        Domain::new([id; 16], 16, 1)
            .unwrap()
            .publish_versioned(version, &[issuer.public], &[1; 16], extract)
            .unwrap()
    };
    let a = published(1, 1);
    let b = published(2, 2);
    let grants = [(a.clone(), policy(&a, 3, 0)), (b.clone(), policy(&b, 3, 0))];
    let h = authorize(&grants, &issuer, &agent.public, &mut rng).unwrap();
    assert!(matches!(
        h.accept_domains(
            &[published(2, 1), published(1, 1)],
            &agent,
            &issuer.public,
            &mut rng
        ),
        Err(Error::Domain)
    ));
    let mut c = authorize(&grants, &issuer, &agent.public, &mut rng)
        .unwrap()
        .accept_domains(
            &[published(2, 2), published(1, 1)],
            &agent,
            &issuer.public,
            &mut rng,
        )
        .unwrap();
    c.select_domain(b.id()).unwrap();
    let g = GatewayVerifier::from_domain(b).unwrap();
    let body = req(0, &[1]);
    let p = c.present(&body, NOW, &mut rng).unwrap();
    c.confirm(&g.verify_wire(true, &p.wire, &body, || NOW).unwrap())
        .unwrap();
}
