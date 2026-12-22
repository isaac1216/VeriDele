//! Deterministic E5 test cases compiled under cargo test.
use super::*;
use crate::v10::gateway::e5_state::{self as state, hex, State};
use rand_chacha::ChaCha20Rng as Rng;
use std::{
    fs::{self, File},
    io::Write,
    path::Path as FsPath,
    time::Instant,
};
const INPUT: &str = include_str!("../../../inputs/e5/cases.csv");
const NOW: u32 = 1_800_000_000;
type Row = BTreeMap<&'static str, &'static str>;
fn rows() -> Vec<Row> {
    let mut lines = INPUT.lines();
    let keys: Vec<_> = lines.next().unwrap().split(',').collect();
    lines
        .map(|line| {
            assert_eq!(line.split(',').count(), keys.len());
            let row: Row = keys.iter().copied().zip(line.split(',')).collect();
            assert_eq!(row.len(), keys.len());
            row
        })
        .collect()
}
fn n(x: &Row, k: &str) -> usize {
    x[k].parse().unwrap()
}
fn list(s: &str) -> Vec<u32> {
    s.split(':').map(|v| v.parse().unwrap()).collect()
}
fn req(t: u32, v: &[u32]) -> Vec<u8> {
    std::iter::once(&t)
        .chain(v)
        .flat_map(|x| x.to_le_bytes())
        .collect()
}
fn extract(b: &[u8]) -> Result<(u32, Vec<u32>)> {
    let mut r = Reader::new(b);
    let t = r.u32()?;
    let mut v = vec![];
    for _ in 1..b.len() / 4 {
        v.push(r.u32()?);
    }
    r.finish()?;
    Ok((t, v))
}
fn domain(x: &Row, index: usize, issuer: Bytes32) -> Domain {
    let l = n(x, "l");
    let mut used = vec![u8::MAX >> (8 - l); n(x, "n")];
    used[n(x, "unused_tool")] &= !(1 << (l - 1));
    Domain::new([11 + index as u8; 16], used.len(), l)
        .unwrap()
        .with_limits(
            n(x, "block") as u32,
            n(x, "max_quota") as u32,
            8,
            n(x, "freshness") as u32,
        )
        .unwrap()
        .publish(&[issuer], &used, extract)
        .unwrap()
}

fn policy(x: &Row, level: usize, q: u32) -> Policy {
    let last = level + 1 == n(x, "k");
    let width = if last {
        n(x, "leaf_tools")
    } else {
        n(x, "tools") + usize::from(level < n(x, "restrict"))
    };
    Policy {
        tools: (0..n(x, "n")).map(|i| i < width).collect(),
        upper: vec![n(x, if last { "leaf_upper" } else { "upper" }) as u32; n(x, "l")],
        quota: q,
        depth: (n(x, "k") - level - 1) as u8,
        exp: n(x, "expiry") as u32,
    }
}
fn child(x: &Row, p: &mut Credential, d: &Domain, q: u32, rng: &mut Rng) -> Credential {
    let owner = KeyPair::generate(rng);
    let pol = policy(x, p.m.chain.hops.len(), q);
    let old = p.m.policy.clone();
    let wider = pol.tools.iter().zip(&old.tools).any(|(&a, &b)| a && !b);
    let raised = pol.upper[0] > old.upper[0];
    // Only the synthetic last issuer is corrupt. Preserve the signed ancestors
    // and all their commitments. No additional opening is available to the leaf.
    if wider {
        p.m.policy.tools = pol.tools.clone();
    }
    if raised {
        p.m.policy.upper = pol.upper.clone();
    }
    let mut h = p
        .delegate_domains(&owner.public, &[(d.clone(), pol)], rng)
        .unwrap();
    p.m.policy = old;
    if wider {
        let mut m = h.items.pop().unwrap();
        let k = m.chain.hops.len();
        for i in 0..k - 1 {
            let t = n(x, "tool") as u32;
            let fallback = m.openings[i][&1].clone();
            m.openings[i].entry(t).or_insert(fallback);
        }
        return Credential {
            key: KeyPair::from_secret(owner.secret() + h.beta).unwrap(),
            ctx: m.chain.context(),
            history: History::new(d),
            m,
            others: BTreeMap::new(),
            pending: None,
            role: Role::Unused,
        };
    }
    if raised {
        return h.receive(&owner, rng).unwrap();
    }
    let mut c = h.accept(d, &owner, &p.issuer(), rng).unwrap();
    if c.m.chain.hops.len() == n(x, "k") {
        c.select_domain(d.id).unwrap();
        let i = c.m.chain.hops.len() - 1;
        if n(x, "depth") + 1 < n(x, "k") || x["mode"] == "expiry_order" {
            if x["mode"] == "expiry_order" {
                c.m.chain.hops[i].exp += 1;
            } else {
                c.m.chain.hops[i].depth = c.m.chain.hops[i - 1].depth;
            }
            let (tag, b) = c.m.chain.signing(i);
            c.m.chain.hops[i].sig = p.key.sign(tag, &b, rng);
        }
        c.ctx = c.m.chain.context();
    }
    c
}

struct Fixture {
    gateways: Vec<GatewayVerifier>,
    leaves: Vec<Credential>,
    parents: Vec<Credential>,
    issuer: KeyPair,
    rng: Rng,
}
impl Fixture {
    fn new(x: &Row) -> Self {
        let mut rng = crate::test_rng(500, n(x, "seed") as u64);
        let issuer = KeyPair::generate(&mut rng);
        let trusted = if n(x, "trusted") == 1 {
            issuer.public
        } else {
            KeyPair::generate(&mut rng).public
        };
        let domains: Vec<_> = (0..n(x, "domains"))
            .map(|i| domain(x, i, issuer.public))
            .collect();
        let gateways = (0..domains.len())
            .map(|i| GatewayVerifier::from_domain(domain(x, i, trusted)).unwrap())
            .collect();
        let mut leaves = vec![];
        let mut parents = vec![];
        let budgets = list(x["trunk"]);
        let quotas = list(x["quotas"]);
        let split = budgets.len();
        let f = n(x, "f");
        for root in 0..n(x, "roots") {
            let owner = KeyPair::generate(&mut rng);
            let policies: Vec<_> = domains
                .iter()
                .map(|d| (d.clone(), policy(x, 0, budgets[0])))
                .collect();
            let transfer = authorize(&policies, &issuer, &owner.public, &mut rng).unwrap();
            let mut p = transfer
                .accept_domains(&domains, &owner, &issuer.public, &mut rng)
                .unwrap();
            let mut spare = None;
            if domains.len() > 1 {
                assert_eq!(split, 1);
            }
            for (i, &q) in budgets.iter().enumerate().skip(1) {
                let next = child(x, &mut p, &domains[0], q, &mut rng);
                if i + 1 == split && budgets[i - 1] == q + 8 && f > 1 {
                    // Honest disjoint sibling S. Only S's unused ancestor slots may
                    // accompany the deliberately duplicated allocation below U.
                    let sibling = child(x, &mut p, &domains[0], 8, &mut rng);
                    spare = Some(sibling);
                }
                p = next;
            }
            let first = p.m.grants[split - 1][0].clone();
            for i in 0..f {
                let d = &domains[i % domains.len()];
                let conflict = x["collision"] == "1" && i + 1 == f;
                if conflict {
                    let last = &mut p.m.grants[split - 1];
                    last.truncate(1);
                    assert_eq!(last.len(), 1);
                    last.push(first.clone());
                    for j in 0..split - 1 {
                        p.m.grants[j].push(spare.as_ref().unwrap().m.grants[j][0].clone());
                    }
                }
                let q = quotas[root * f + i];
                let mut c = child(x, &mut p, d, q, &mut rng);
                while c.m.chain.hops.len() < n(x, "k") {
                    c = child(x, &mut c, d, q, &mut rng);
                }
                if conflict {
                    for j in 0..split {
                        let pos = if j + 1 == split {
                            first.pos
                        } else {
                            spare.as_ref().unwrap().m.grants[j][0].pos
                        };
                        let blocks = &mut c.m.grants[j];
                        if blocks[0].pos == pos {
                            blocks.swap(0, 1);
                        }
                        assert_eq!(blocks[1].pos, pos);
                        assert_ne!(blocks[0].pos, pos);
                    }
                }
                if root * f + i == n(x, "leaf")
                    && matches!(x["mode"], "prefix_root" | "hop_signature")
                {
                    let idx = if x["mode"] == "prefix_root" {
                        0
                    } else {
                        c.m.chain.hops.len() - 1
                    };
                    c.m.chain.hops[idx].sig.s = Scalar::ONE.to_bytes();
                    c.ctx = c.m.chain.context();
                }
                leaves.push(c);
            }
            parents.push(p);
        }
        if x["mode"] == "role" {
            // An already registered internal node attempts to activate as a leaf.
            let mut internal = parents.pop().unwrap();
            internal.role = Role::Unused;
            internal.m.policy.quota = 8;
            leaves[n(x, "leaf")] = internal;
        }
        Self {
            gateways,
            leaves,
            parents,
            issuer,
            rng,
        }
    }
}
// Preserve the packet format and unrelated fields in each negative test.
fn target(
    x: &Row,
    c: &mut Credential,
    body: &[u8],
    last: &[u8],
    rng: &mut Rng,
) -> (Vec<u8>, Option<Error>) {
    let ts = n(x, "ts") as u32;
    let (t, mut v) = extract(body).unwrap();
    let honest = c.present(body, ts, rng);
    let local = honest.as_ref().err().copied();
    let mode = x["mode"];
    if mode == "repeat" {
        return (last.to_vec(), local);
    }
    if mode == "register" {
        // Fresh first presentation on the existing path, with unused positions.
        honest.unwrap();
        c.pending = None;
        c.history = History::new(&c.m.domain);
        for g in &mut c.m.grants {
            g.swap(0, 1);
        }
        return (c.prove(body, extract, ts, rng).unwrap().wire, local);
    }
    let limit = c.m.policy.quota;
    let used = c.history.count;
    let exhausted = used == limit;
    let mut call = if exhausted {
        // C1/C2 concern the leaf's grant on every tree. A parent may still
        // have capacity. The last grant can be either full or truncated.
        let tail = used % c.m.domain.block;
        let mut slots = vec![];
        for (g, h) in c.m.grants.iter().zip(&c.m.chain.hops) {
            slots.push(if tail == 0 {
                g[0].reveal(&c.m.chain.sid, &c.m.domain, h.c.tree, 0)
                    .unwrap()
            } else {
                let last = g.last().unwrap();
                assert_eq!(last.steps, tail);
                Slot {
                    switch: None,
                    x: last.seed,
                }
            });
        }
        Call {
            seq: used + 1,
            ts,
            slots,
            mask: 0,
            tools: vec![],
            proof: vec![],
            signature: blank(),
        }
    } else {
        let p = match honest {
            Ok(p) => p,
            Err(Error::Time | Error::Policy | Error::Tool | Error::Encoding) => {
                if t as usize == n(x, "unused_tool") {
                    *v.last_mut().unwrap() = 0;
                }
                for (v, u) in v.iter_mut().zip(&c.m.policy.upper) {
                    *v = (*v).min(*u);
                }
                let tool = if c.m.policy.tools[t as usize] { t } else { 1 };
                c.prove(&req(tool, &v), extract, ts.min(c.m.policy.exp), rng)
                    .unwrap()
            }
            Err(e) => panic!("{e:?}"),
        };
        if local.is_none()
            && x["gap"] == "0"
            && !matches!(
                mode,
                "extra_mask"
                    | "missing_mask"
                    | "extra_tool"
                    | "missing_tool"
                    | "signature"
                    | "slot"
            )
        {
            return (p.wire, local);
        }
        parse(c, &p.wire, p.sequence == 1)
    };
    call.ts = ts;
    call.seq += n(x, "gap") as u32;
    if mode == "missing_mask" {
        call.mask = 0;
        call.proof.clear();
    }
    if mode == "extra_mask" {
        call.mask = 1;
        call.proof = Statement::new(
            &c.ctx,
            &c.m.chain.leaf().c.upper,
            &call,
            &c.history,
            &v,
            body,
        )
        .unwrap()
        .prove(&c.m.policy.upper, &v, &c.m.blinds, rng)
        .unwrap();
    }
    match mode {
        "extra_tool" => call.tools = c.m.openings.iter().map(|m| m[&t].clone()).collect(),
        "missing_tool" => call.tools.clear(),
        "slot" => call.slots[n(x, "slot")].x[0] ^= 1,
        _ => {}
    }
    call.signature = c.key.sign(b"INVOKE", &call.signed(&c.ctx, body), rng);
    if mode == "signature" {
        call.signature.s = Scalar::ONE.to_bytes();
    }
    (call.encode(&c.m.chain), local)
}
fn parse(c: &Credential, wire: &[u8], first: bool) -> Call {
    let head = if first { c.m.chain.bytes().len() } else { 32 };
    let mut rd = Reader::new(&wire[head..]);
    let call = Call::read(&c.m.domain, first, c.m.chain.hops.len(), &mut rd).unwrap();
    rd.finish().unwrap();
    call
}

fn dump(s: &State) -> String {
    s.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}
fn sha(b: &[u8]) -> String {
    hex(&hash(&[b]))
}
struct Evidence {
    path: std::path::PathBuf,
    targets: File,
    prefixes: File,
    client: File,
    retention: File,
}
impl Evidence {
    fn new(dir: &FsPath) -> Self {
        let path = dir.join("snapshots");
        fs::create_dir(&path).unwrap();
        let csv = |name: &str, header: &str| {
            let mut f = File::create_new(dir.join(name)).unwrap();
            writeln!(f, "{header}").unwrap();
            f
        };
        Self {
            path,
            targets: csv(
                "../decisions-final.csv",
                "case_id,actual,reject_at,reason_code,state_ok,before,after,expected_state,evidence,wire_sha,conflicts,delta,seq,mask,control_id,kind,violations,domain,forwards,confirmation,tool_result,counts,path_used"
            ),
            prefixes: csv(
                "prefix.csv",
                "case_id,step,operation,domain,actual,reason_code,request_id,state_ok,before,after,expected_state,evidence"
            ),
            retention: csv(
                "retention.csv",
                "case_id,endpoint,late,receipt,before,after_revoke,after_prune"
            ),
            client: csv(
                "client.csv",
                "case_id,reject_at,reason_code"
            )
        }
    }
    fn record(
        &mut self,
        id: &str,
        step: usize,
        before: &State,
        after: &State,
        expected: &State,
        details: &str,
    ) -> String {
        let name = format!("{id}-{step}.txt");
        let (a, b, c) = (dump(before), dump(after), dump(expected));
        let mut f = File::create_new(self.path.join(&name)).unwrap();
        write!(
            f,
            "[before]\n{a}[after]\n{b}[expected]\n{c}[evidence]\n{details}\n"
        )
        .unwrap();
        format!(
            "{},{},{},{},snapshots/{name}",
            u8::from(after == expected),
            sha(a.as_bytes()),
            sha(b.as_bytes()),
            sha(c.as_bytes())
        )
    }
}
fn combined(states: &[State]) -> State {
    states
        .iter()
        .enumerate()
        .flat_map(|(d, s)| {
            s.iter()
                .map(move |(key, v)| (format!("V{d}/{key}"), v.clone()))
        })
        .collect()
}
fn snapshots(gs: &[GatewayVerifier]) -> State {
    combined(&gs.iter().map(state::snapshot).collect::<Vec<_>>())
}
fn join(xs: impl Iterator<Item = impl ToString>) -> String {
    xs.map(|x| x.to_string()).collect::<Vec<_>>().join(":")
}
fn record_step(
    out: &mut Evidence,
    id: &str,
    step: usize,
    op: &str,
    d: usize,
    code: &str,
    request: &str,
    details: &str,
    before: &State,
    after: &State,
    want: &State,
) {
    let ev = out.record(id, step, before, after, want, details);
    let actual = if matches!(code, "-" | "Ok" | "AlreadyRevoked") {
        "accept"
    } else {
        "reject"
    };
    writeln!(
        out.prefixes,
        "{id},{step},{op},{d},{actual},{code},{request},{ev}"
    )
    .unwrap();
    out.prefixes.flush().unwrap();
    assert_eq!(after, want, "{id} prefix {step}");
    if actual == "reject" {
        assert_eq!(before, after);
    }
}
fn run(x: &Row, out: &mut Evidence) {
    let id = x["case_id"];
    let Fixture {
        mut gateways,
        mut leaves,
        parents,
        issuer,
        mut rng,
    } = Fixture::new(x);
    let domains = gateways.len();
    let mut expected = vec![State::new(); domains];
    let mut positions = vec![vec![]; leaves.len()];
    let mut last = vec![vec![]; leaves.len()];
    let mut packets = BTreeMap::new();
    let mut step = 0;
    let split = n(x, "split");
    let mut receipts = x["receipts"].split(':');
    for op in x["prefix"].split(';').filter(|&op| op != "-") {
        step += 1;
        let args: Vec<_> = op.split('/').collect();
        let i: usize = args[1].parse().unwrap();
        let d = i % domains;
        let g = &gateways[d];
        let c = &mut leaves[i];
        let before = snapshots(&gateways);
        assert_eq!(combined(&expected), before);
        let want = receipts.next().unwrap();
        let (code, request, details) = if matches!(args[0], "call" | "probe") {
            let probe = args[0] == "probe";
            let t = if probe { 1 } else { args[2].parse().unwrap() };
            let v = if probe {
                vec![0; n(x, "l")]
            } else {
                list(args[3])
            };
            let body = req(t, &v);
            let msg = c.present(&body, NOW, &mut rng).unwrap();
            let first = msg.sequence == 1;
            let call = parse(c, &msg.wire, first);
            if !probe {
                let (next, conflicts, pos) = state::advance(
                    &expected[d],
                    &c.m.chain,
                    &call,
                    &c.history,
                    &v,
                    t,
                    &positions[i],
                    &c.m.domain,
                );
                assert!(conflicts.is_empty());
                expected[d] = next;
                positions[i] = pos;
            }
            let effect = args.get(4).copied().unwrap_or("match");
            let mut forwarded = false;
            let result = g.verify_and_forward(
                first,
                &msg.wire,
                &body,
                || NOW,
                |b| {
                    assert_eq!(b, body);
                    forwarded = true;
                    if effect == "error" {
                        Err(())
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(forwarded, result.is_ok());
            let code = match result {
                Ok((tool, mut ack)) => {
                    assert_eq!(tool.is_err(), effect == "error");
                    match effect {
                        "lost" => c.abort(),
                        "wrong" => {
                            ack.sequence += 1;
                            assert_eq!(c.confirm(&ack), Err(Error::State));
                        }
                        "error" | "match" => c.confirm(&ack).unwrap(),
                        _ => panic!("unknown call effect"),
                    }
                    if matches!(effect, "lost" | "wrong") {
                        assert!(c.role == Role::Closed);
                        assert_eq!(c.history.count + 1, call.seq);
                    } else {
                        assert_eq!(c.history.count, call.seq);
                    }
                    "-".to_string()
                }
                Err(error) => {
                    c.abort();
                    format!("{error:?}")
                }
            };
            last[i] = msg.wire;
            (
                code,
                sha(&last[i]),
                format!("{op} positions={:?}", positions[i]),
            )
        } else {
            let path = &c.m.chain;
            let root = i / n(x, "f");
            let reserved = if args[0] == "reserve" {
                Some(KeyPair::generate(&mut rng).public)
            } else {
                None
            };
            let key = if args[0] == "root" {
                format!("root-{root}")
            } else {
                op.to_string()
            };
            let packet = packets.entry(key).or_insert_with(|| match args[0] {
                "root" | "badroot" => {
                    let mut bytes = revoke_root(&issuer, path.sid, path.hops[0].exp, &mut rng);
                    if args[0] == "badroot" {
                        *bytes.last_mut().unwrap() ^= 1;
                    }
                    bytes
                }
                "mismatch" => parents[root]
                    .revoke_child(path.hops[split + 1].key, &mut rng)
                    .unwrap(),
                "sub" | "reserve" => parents[root]
                    .revoke_child(reserved.unwrap_or(path.hops[split].key), &mut rng)
                    .unwrap(),
                _ => panic!("unknown op"),
            });
            if want == "Ok" {
                if let Some(child) = reserved {
                    state::reserve(&mut expected[d], path, split, &child)
                } else {
                    state::revoke(&mut expected[d], path, args[0] == "root", split)
                }
            }
            let receipt = g.revoke(packet, || NOW).unwrap();
            assert_eq!(
                Receipt::check(packet, &receipt.bytes()),
                Ok(receipt.clone())
            );
            (
                format!("{:?}", receipt.reason),
                hex(&receipt.request_id),
                format!("{op} receipt={}", hex(&receipt.bytes())),
            )
        };
        record_step(
            out,
            id,
            step,
            op,
            d,
            &code,
            &request,
            &details,
            &before,
            &snapshots(&gateways),
            &combined(&expected),
        );
        assert_eq!(code, want, "{id} prefix {step}");
    }
    let i = n(x, "leaf");
    let d = n(x, "destination");
    let mode = x["mode"];
    let mut before = snapshots(&gateways);
    assert_eq!(before, combined(&expected));
    if x["retain"] == "1" {
        gateways[d].prune(n(x, "now") as u32).unwrap();
        assert_eq!(before, snapshots(&gateways));
    }
    let c = &mut leaves[i];
    let t = n(x, "tool") as u32;
    let v = list(x["values"]);
    let body = req(t, &v);
    let first = c.history.count == 0 || matches!(mode, "register" | "repeat");
    let (wire, local) = target(x, c, &body, &last[i], &mut rng);
    if let Some(e) = local {
        writeln!(out.client, "{id},client,{e:?}").unwrap();
    }
    let call = parse(c, &wire, first);
    let path = &c.m.chain;
    let (next, conflicts, pos) = state::advance(
        &expected[i % domains],
        path,
        &call,
        &c.history,
        &v,
        t,
        &positions[i],
        &c.m.domain,
    );
    if x["collision"] == "1" {
        assert_eq!(conflicts, vec![split], "{id}");
        assert_eq!(call.seq, 9);
        assert!(call.switch() && call.mask == 0 && call.tools.is_empty());
        assert_eq!(c.remaining(), 8);
        call.signature
            .verify(&c.key.public, b"INVOKE", &call.signed(&c.ctx, &body))
            .unwrap();
    }
    let want = x["expected"] == "accept";
    if want {
        assert!(conflicts.is_empty());
        expected[d] = next.clone();
    }
    // Capture the competing operation separately. Only its own state change
    // belongs to the prefix. The losing call must leave that exact state intact.
    let barrier = std::rc::Rc::new(std::cell::RefCell::new(None));
    if matches!(mode, "race" | "cut") {
        let seen = barrier.clone();
        let request = body.clone();
        let packet = if mode == "race" {
            wire.clone()
        } else {
            revoke_root(&issuer, path.sid, path.hops[0].exp, &mut rng)
        };
        state::schedule(move |g| {
            let (request_id, detail) = if mode == "race" {
                let (_, ack) = g
                    .verify_and_forward(
                        false,
                        &packet,
                        &request,
                        || NOW,
                        |b| assert_eq!(b, request),
                    )
                    .unwrap();
                (sha(&packet), format!("race sequence={}", ack.sequence))
            } else {
                let ack = g.revoke(&packet, || NOW).unwrap();
                assert_eq!(ack.reason, Reason::Ok);
                assert_eq!(Receipt::check(&packet, &ack.bytes()), Ok(ack.clone()));
                (
                    hex(&ack.request_id),
                    format!("cut receipt={}", hex(&ack.bytes())),
                )
            };
            seen.replace(Some((state::snapshot(g), request_id, detail)));
        });
    }
    let forwards = std::cell::Cell::new(0u32);
    let clock = std::cell::Cell::new(n(x, "now") as u32);
    let verdict = gateways[d].verify_and_forward(
        first,
        &wire,
        &body,
        || clock.replace(n(x, "commit") as u32),
        |b| {
            assert_eq!(b, body);
            forwards.set(forwards.get() + 1);
            if x["tool_error"] == "1" {
                Err(())
            } else {
                Ok(())
            }
        },
    );
    let after = snapshots(&gateways);
    if matches!(mode, "race" | "cut") {
        step += 1;
        let (mid, request, detail) = barrier.take().expect("commit barrier not reached");
        let mut interim = expected.clone();
        interim[d] = mid;
        if mode == "race" {
            expected[d] = next;
        } else {
            state::revoke(&mut expected[d], path, true, split);
        }
        let actual = combined(&interim);
        record_step(
            out,
            id,
            step,
            mode,
            d,
            receipts.next().unwrap(),
            &request,
            &detail,
            &before,
            &actual,
            &combined(&expected),
        );
        before = actual;
    }
    let ok = verdict.is_ok();
    let reason = verdict
        .as_ref()
        .err()
        .map(|e| format!("{e:?}"))
        .unwrap_or_default();
    let delta = if ok {
        let mut opened = c.history.opened.clone();
        opened.insert(t);
        let max = join(c.history.max.iter().zip(&v).map(|(a, b)| a.max(b)));
        format!(
            "{}/{}/{max}/{}/{}",
            if first { "register" } else { "advance" },
            call.seq,
            join(opened.iter()),
            pos.len()
        )
    } else {
        "unchanged".into()
    };
    let mut confirmation = "-";
    let mut tool_result = "-";
    if let Ok((result, mut ack)) = verdict {
        tool_result = if result.is_err() { "error" } else { "ok" };
        confirmation = match x["ack"] {
            "lost" => {
                c.abort();
                "lost"
            }
            "wrong" => {
                ack.sequence += 1;
                if c.confirm(&ack).is_err() {
                    "wrong"
                } else {
                    "unexpected"
                }
            }
            _ => {
                if c.confirm(&ack).is_ok() {
                    "match"
                } else {
                    "failed"
                }
            }
        };
    }
    let counts: Vec<_> = leaves
        .iter()
        .enumerate()
        .map(|(j, l)| state::count(&gateways[j % domains], &l.m.chain))
        .collect();
    let path = &leaves[i].m.chain;
    let used = join(path.hops.iter().map(|h| {
        leaves
            .iter()
            .enumerate()
            .filter(|(j, l)| {
                j % domains == i % domains && l.m.chain.hops.iter().any(|a| a.key == h.key)
            })
            .map(|(j, _)| counts[j])
            .sum::<u32>()
    }));
    let counts = join(counts.iter());
    let ev = out.record(
        id,
        0,
        &before,
        &after,
        &combined(&expected),
        &format!(
            "input={} positions={pos:?} conflicts={conflicts:?}",
            x["input_sha"]
        ),
    );
    let overlap = join(conflicts.iter());
    let result = if ok { "accept," } else { "reject,V" };
    writeln!(out.targets,"{id},{result},{reason},{ev},{},{overlap},{delta},{},{},{},{},{},{d},{},{confirmation},{tool_result},{counts},{used}",
        sha(&wire),call.seq,call.mask,x["control_id"],x["kind"],x["violations"],forwards.get()).unwrap();
    out.targets.flush().unwrap();
    assert_eq!(step, n(x, "prefix_steps"));
    assert!(
        ok == want && after == combined(&expected) && (ok || before == after),
        "{id} {reason}"
    );
    assert_eq!(forwards.get(), u32::from(ok));
    assert_eq!(delta, x["delta"]);
    assert_eq!(counts, x["counts"]);
    assert_eq!(used, x["path_used"]);
    assert_eq!(call.seq as usize, n(x, "seq"));
    assert_eq!(call.mask as usize, n(x, "claimed"));
    if !ok {
        assert!(
            x["reasons"].split(':').any(|s| s == reason),
            "{id} {reason}"
        );
    } else {
        assert_eq!(confirmation, x["ack"]);
        if confirmation != "match" {
            assert!(leaves[i].role == Role::Closed);
            assert_eq!(leaves[i].history.count + 1, call.seq);
        } else {
            assert_eq!(leaves[i].history.count, call.seq);
        }
    }
    if x["retain"] == "1" {
        let late = n(x, "now") as u32 + 1;
        let packet = revoke_root(&issuer, path.sid, path.hops[0].exp, &mut rng);
        let receipt = gateways[d].revoke(&packet, || late).unwrap();
        assert_eq!(
            Receipt::check(&packet, &receipt.bytes()),
            Ok(receipt.clone())
        );
        assert_eq!(receipt.reason, Reason::InvalidContext);
        let post = snapshots(&gateways);
        assert_eq!(after, post);
        gateways[d].prune(late).unwrap();
        let final_state = snapshots(&gateways);
        writeln!(
            out.retention,
            "{id},{},{late},{},{},{},{}",
            late - 1,
            hex(&receipt.bytes()),
            sha(dump(&after).as_bytes()),
            sha(dump(&post).as_bytes()),
            sha(dump(&final_state).as_bytes())
        )
        .unwrap();
        out.retention.flush().unwrap();
        assert!(final_state.is_empty());
    }
}

#[test]
#[ignore = "explicit E5 only"]
fn paper_decisions() {
    execute(rows());
}

#[test]
#[ignore = "explicit smoke only"]
fn paper_smoke() {
    // First control of every scene and all its paired negative cases.
    execute(
        rows()
            .into_iter()
            .filter(|x| x["control_id"].split('-').nth(1) == Some("1")),
    );
}

fn execute(cases: impl IntoIterator<Item = Row>) {
    let base = std::path::PathBuf::from(std::env::var_os("VD_E5_BASE").unwrap());
    assert_eq!(
        fs::read(base.join("metadata/E5_manifest.csv")).unwrap(),
        INPUT.as_bytes()
    );
    let out = base.join("raw/decisions");
    let mut log = Evidence::new(&out);
    let start = Instant::now();
    initialize();
    let ns = start.elapsed().as_nanos();
    fs::write(
        out.join("initialization.ns"),
        format!("{} {ns}", std::process::id()),
    )
    .unwrap();
    for row in cases {
        run(&row, &mut log);
    }
}
