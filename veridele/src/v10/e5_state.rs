//! Test-only state projection. Expected policy decisions come from the frozen Python oracle.
use super::*;

pub(in crate::v10) type State = BTreeMap<String, String>;
pub(in crate::v10) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn commitment_hash(c: &Tuple) -> String {
    let mut b = c.tree.tag.to_vec();
    c.write(&mut b);
    hex(&hash(&[&b]))
}
fn slot_hash(b: &Bytes32) -> String {
    hex(&hash(&[b"E5-slot", b]))
}
fn root_id(id: &RootId) -> String {
    format!("{}/{}", hex(&id.0), hex(&id.1))
}
fn slot(root: &str, t: TreeId, pos: u16) -> String {
    format!("{root}/slot/{}/{}/{pos}", hex(&t.tag), hex(&t.root))
}
fn leaf(
    count: u32,
    max: &[u32],
    opened: &BTreeSet<u32>,
    positions: &[u16],
    ctx: Bytes32,
) -> String {
    format!("{} {count} {max:?} {opened:?} {positions:?}", hex(&ctx))
}
pub(in crate::v10) fn count(g: &GatewayVerifier, path: &Chain) -> u32 {
    let dir = g.directory.read().unwrap();
    let Some(r) = dir.roots.get(&(path.issuer, path.sid)) else {
        return 0;
    };
    let root = r.read().unwrap();
    root.leaves
        .get(&path.leaf().key)
        .map_or(0, |l| l.lock().unwrap().history.count)
}
pub(in crate::v10) fn snapshot(g: &GatewayVerifier) -> State {
    let dir = g.directory.read().unwrap();
    let mut state = State::new();
    for (pk, id) in &dir.owners {
        state.insert(format!("owner/{}", hex(pk)), root_id(id));
    }
    for (id, lock) in &dir.roots {
        let r = lock.read().unwrap();
        let root = root_id(id);
        state.insert(format!("{root}/expiry"), r.expires.to_string());
        if r.revoked {
            state.insert(format!("{root}/revoked"), "1".into());
        }
        if let Some(d) = r.digest {
            state.insert(format!("{root}/digest"), hex(&d));
        }
        for (pk, v) in &r.registered {
            state.insert(
                format!("{root}/reg/{}", hex(pk)),
                format!(
                    "{} {} {} {} {} {}",
                    hex(&v.parent),
                    hex(&v.digest),
                    v.exp,
                    v.leaf,
                    v.depth,
                    commitment_hash(&v.commitments)
                ),
            );
        }
        for pk in &r.revoked_keys {
            state.insert(format!("{root}/revoked/{}", hex(pk)), "1".into());
        }
        for ((p, c), exp) in &r.pending {
            state.insert(
                format!("{root}/pending/{}/{}", hex(p), hex(c)),
                exp.to_string(),
            );
        }
        for (pk, l) in &r.leaves {
            let l = l.lock().unwrap();
            let h = &l.history;
            state.insert(
                format!("{root}/leaf/{}", hex(pk)),
                leaf(h.count, &h.max, &h.opened, &l.positions, l.ctx),
            );
        }
        for ((tree, pos), x) in r.slots.read().unwrap().iter() {
            state.insert(slot(&root, *tree, *pos), slot_hash(&*x.lock().unwrap()));
        }
    }
    state
}

// Concrete evidence projection from a decoded call and the previously confirmed
// client history. An uncommitted position must not appear even on another leaf.
pub(in crate::v10) fn advance(
    before: &State,
    path: &Chain,
    call: &Call,
    history: &History,
    values: &[u32],
    tool: u32,
    old_positions: &[u16],
    d: &Domain,
) -> (State, Vec<usize>, Vec<u16>) {
    let root = root_id(&(path.issuer, path.sid));
    let mut next = before.clone();
    let mut conflicts = vec![];
    let mut positions = vec![];
    let mut parent = path.issuer;
    assert_eq!(call.slots.len(), path.hops.len());
    for (i, (h, s)) in path.hops.iter().zip(&call.slots).enumerate() {
        if call.seq == 1 {
            if i == 0 {
                next.insert(format!("{root}/expiry"), h.exp.to_string());
                next.insert(
                    format!("{root}/digest"),
                    hex(&hash(&[b"ROOT-DIGEST", &path.root_credential()])),
                );
            }
            if i + 1 == path.hops.len() {
                next.insert(format!("owner/{}", hex(&h.key)), root.clone());
            }
            next.insert(
                format!("{root}/reg/{}", hex(&h.key)),
                format!(
                    "{} {} {} {} {} {}",
                    hex(&parent),
                    hex(&hash(&[b"INCOMING", &path.hop_bytes(i)])),
                    h.exp,
                    i + 1 == path.hops.len(),
                    h.depth,
                    commitment_hash(&h.c)
                ),
            );
            parent = h.key;
        }
        let tree = h.c.tree;
        let pos = match &s.switch {
            Some((pos, proof)) => {
                let a = tree.step(&path.sid, &path.dom, *pos, s.x);
                tree.check(&path.sid, d, *pos, a, proof).unwrap();
                if before.contains_key(&slot(&root, tree, *pos)) {
                    conflicts.push(i + 1);
                }
                *pos
            }
            None => {
                let pos = old_positions[i];
                if before[&slot(&root, tree, pos)]
                    != slot_hash(&tree.step(&path.sid, &path.dom, pos, s.x))
                {
                    conflicts.push(i + 1);
                }
                pos
            }
        };
        positions.push(pos);
        next.insert(slot(&root, tree, pos), slot_hash(&s.x));
    }
    let mut opened = history.opened.clone();
    opened.insert(tool);
    let max: Vec<_> = history
        .max
        .iter()
        .zip(values)
        .map(|(a, b)| *a.max(b))
        .collect();
    next.insert(
        format!("{root}/leaf/{}", hex(&path.leaf().key)),
        leaf(history.count + 1, &max, &opened, &positions, path.context()),
    );
    (next, conflicts, positions)
}
pub(in crate::v10) fn revoke(state: &mut State, path: &Chain, whole: bool, split: usize) {
    let root = root_id(&(path.issuer, path.sid));
    if whole {
        state.insert(format!("{root}/expiry"), path.hops[0].exp.to_string());
        state.insert(format!("{root}/revoked"), "1".into());
    } else {
        let p = &path.hops[split - 1];
        let c = hex(&path.hops[split].key);
        if state.contains_key(&format!("{root}/reg/{c}")) {
            state.insert(format!("{root}/revoked/{c}"), "1".into());
        } else {
            state.insert(
                format!("{root}/pending/{}/{c}", hex(&p.key)),
                path.hops[0].exp.to_string(),
            );
        }
    }
}
pub(in crate::v10) fn reserve(state: &mut State, path: &Chain, split: usize, child: &Bytes32) {
    let root = root_id(&(path.issuer, path.sid));
    let p = hex(&path.hops[split - 1].key);
    state.insert(
        format!("{root}/pending/{p}/{}", hex(child)),
        path.hops[0].exp.to_string(),
    );
}

// One-shot deterministic linearization barrier, compiled only in the test crate.
type Hook = Box<dyn FnOnce(&GatewayVerifier)>;
thread_local! {
    static NEXT: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
}
pub(in crate::v10) fn schedule(f: impl FnOnce(&GatewayVerifier) + 'static) {
    NEXT.with(|cell| assert!(cell.replace(Some(Box::new(f))).is_none()));
}
pub(super) fn before_commit(g: &GatewayVerifier) {
    let op = NEXT.with(|cell| cell.take());
    if let Some(f) = op {
        f(g);
    }
}
