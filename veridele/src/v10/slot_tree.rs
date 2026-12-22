//! BCST. Only the union of occupied paths is materialized.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct TreeId {
    pub tag: Bytes32,
    pub root: Bytes32,
}
#[derive(Clone)]
pub(super) struct Block {
    pub pos: u16,
    pub seed: Bytes32,
    pub steps: u32,
    pub path: Vec<Bytes32>,
}
#[derive(Clone)]
pub(super) struct Slot {
    pub switch: Option<(u16, Vec<Bytes32>)>,
    pub x: Bytes32,
}

fn below(n: usize, rng: &mut (impl RngCore + CryptoRng)) -> usize {
    let n = n as u32;
    let threshold = n.wrapping_neg() % n;
    loop {
        let x = rng.next_u32();
        if x >= threshold {
            return (x % n) as usize;
        }
    }
}
fn shuffle<T>(items: &mut [T], rng: &mut (impl RngCore + CryptoRng)) {
    for i in (1..items.len()).rev() {
        items.swap(i, below(i + 1, rng))
    }
}
fn advance(sid: &Id, dom: &Id, tag: &Bytes32, pos: u16, mut x: Bytes32, n: u32) -> Bytes32 {
    for _ in 0..n {
        x = hash(&[b"QUOTA", sid, dom, tag, &pos.to_le_bytes(), &x]);
    }
    x
}
fn leaf(sid: &Id, dom: &Id, tag: &Bytes32, pos: u16, a: &Bytes32) -> Bytes32 {
    hash(&[b"SLOT-LEAF", sid, dom, tag, &pos.to_le_bytes(), a])
}
fn node(level: usize, l: &Bytes32, r: &Bytes32) -> Bytes32 {
    hash(&[b"SLOT-NODE", &[level as u8], l, r])
}
impl TreeId {
    pub fn step(&self, sid: &Id, dom: &Id, pos: u16, x: Bytes32) -> Bytes32 {
        advance(sid, dom, &self.tag, pos, x, 1)
    }
    pub fn check(
        &self,
        sid: &Id,
        d: &Domain,
        pos: u16,
        anchor: Bytes32,
        path: &[Bytes32],
    ) -> Result<()> {
        if path.len() != d.height() || pos as usize >= 1usize << d.height() {
            return Err(Error::Encoding);
        }
        let mut h = leaf(sid, &d.id, &self.tag, pos, &anchor);
        for (i, s) in path.iter().enumerate() {
            h = if pos >> i & 1 == 0 {
                node(i, &h, s)
            } else {
                node(i, s, &h)
            }
        }
        if h != self.root {
            return Err(Error::Policy);
        }
        Ok(())
    }
}
pub(super) fn sample_positions(
    n: usize,
    j: usize,
    rng: &mut (impl RngCore + CryptoRng),
) -> Vec<usize> {
    // Floyd sampling followed by a uniform permutation.
    let mut positions = BTreeSet::new();
    for i in n - j..n {
        if !positions.insert(below(i + 1, rng)) {
            positions.insert(i);
        }
    }
    let mut positions: Vec<_> = positions.into_iter().collect();
    shuffle(&mut positions, rng);
    positions
}
pub(super) fn build(
    sid: &Id,
    d: &Domain,
    tag: Bytes32,
    q: u32,
    rng: &mut (impl RngCore + CryptoRng),
) -> (TreeId, Vec<Block>) {
    let n = 1usize << d.height();
    let j = q.div_ceil(d.block) as usize;
    let mut level = BTreeMap::new();
    let mut blocks = Vec::with_capacity(j);
    let positions = sample_positions(n, j, rng);
    for (i, p) in positions.into_iter().enumerate() {
        let pos = p as u16;
        let steps = d.block.min(q - (i as u32) * d.block);
        let seed = advance(sid, &d.id, &tag, pos, random(rng), d.block - steps);
        let anchor = advance(sid, &d.id, &tag, pos, seed, steps);
        level.insert(p, leaf(sid, &d.id, &tag, pos, &anchor));
        blocks.push(Block {
            pos,
            seed,
            steps,
            path: Vec::with_capacity(d.height()),
        });
    }
    for h in 0..d.height() {
        for b in &mut blocks {
            let sibling = ((b.pos as usize) >> h) ^ 1;
            b.path
                .push(*level.entry(sibling).or_insert_with(|| random(rng)));
        }
        level = level
            .iter()
            .filter(|(p, _)| **p % 2 == 0)
            .map(|(&p, v)| (p / 2, node(h, v, &level[&(p + 1)])))
            .collect();
    }
    (
        TreeId {
            tag,
            root: level[&0],
        },
        blocks,
    )
}
pub(super) fn validate(sid: &Id, d: &Domain, tree: TreeId, grant: &[Block], q: u32) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut partial = false;
    if grant.len() != q.div_ceil(d.block) as usize {
        return Err(Error::Policy);
    }
    for b in grant {
        if !seen.insert(b.pos) || b.steps == 0 || b.steps > d.block {
            return Err(Error::Policy);
        }
        if b.steps < d.block {
            if partial || b.steps != q % d.block {
                return Err(Error::Policy);
            }
            partial = true;
        }
        tree.check(
            sid,
            d,
            b.pos,
            advance(sid, &d.id, &tree.tag, b.pos, b.seed, b.steps),
            &b.path,
        )?;
    }
    if partial != (q % d.block != 0) {
        return Err(Error::Policy);
    }
    Ok(())
}
/// Plan on private copies. Never return the unused tail of a truncated block.
pub(super) fn split(
    sid: &Id,
    d: &Domain,
    tree: TreeId,
    stock: &mut Vec<Block>,
    q: u32,
) -> Result<Vec<Block>> {
    let full = (q / d.block) as usize;
    let rem = q % d.block;
    let n = stock.iter().take_while(|b| b.steps == d.block).count();
    let use_partial = rem != 0 && stock.get(n).is_some_and(|b| b.steps >= rem);
    if full + usize::from(rem != 0 && !use_partial) > n {
        return Err(Error::Policy);
    }
    let tail = if rem > 0 {
        let mut b = stock.remove(if use_partial { n } else { full });
        b.seed = advance(sid, &d.id, &tree.tag, b.pos, b.seed, b.steps - rem);
        b.steps = rem;
        Some(b)
    } else {
        None
    };
    let mut grant: Vec<_> = stock.drain(..full).collect();
    grant.extend(tail);
    Ok(grant)
}
/// Shuffle full blocks independently on receipt. Only the last block can be short.
pub(super) fn order(grant: &mut [Block], size: u32, rng: &mut (impl RngCore + CryptoRng)) {
    let mut n = grant.len();
    if let Some(i) = grant.iter().position(|b| b.steps < size) {
        n -= 1;
        grant.swap(i, n);
    }
    shuffle(&mut grant[..n], rng)
}
impl Block {
    pub fn reveal(&self, sid: &Id, d: &Domain, tree: TreeId, used: u32) -> Result<Slot> {
        if used >= self.steps {
            return Err(Error::Policy);
        }
        Ok(Slot {
            switch: (used == 0).then(|| (self.pos, self.path.clone())),
            x: advance(
                sid,
                &d.id,
                &tree.tag,
                self.pos,
                self.seed,
                self.steps - used - 1,
            ),
        })
    }
}
