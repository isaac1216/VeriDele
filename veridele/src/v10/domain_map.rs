//! One signed sparse map per hop. Only the selected domain's opening is public.
use super::*;

#[derive(Clone, Debug, Default)]
pub(super) struct Opening {
    pub root: Bytes32,
    pub position: u16,
    pub salt: Bytes32,
    pub siblings: Vec<Bytes32>,
}
fn node(level: u8, left: &Bytes32, right: &Bytes32) -> Bytes32 {
    hash(&[b"DOM-NODE", &[level], left, right])
}
impl Opening {
    fn leaf(&self, sid: &Id, dom: &Id, c: &Tuple) -> Bytes32 {
        let mut tuple = Vec::new();
        c.write(&mut tuple);
        hash(&[
            b"DOM-LEAF",
            sid,
            &c.tree.tag,
            &self.position.to_le_bytes(),
            dom,
            &self.salt,
            &tuple,
        ])
    }
    pub fn check(&self, d: &Domain, sid: &Id, c: &Tuple) -> Result<()> {
        if self.siblings.len() != d.map_height as usize
            || usize::from(self.position) >= 1usize << d.map_height
            || c.upper.len() != d.dimensions
        {
            return Err(Error::Domain);
        }
        let mut v = self.leaf(sid, &d.id, c);
        for (level, s) in self.siblings.iter().enumerate() {
            v = if (self.position >> level) & 1 == 0 {
                node(level as u8, &v, s)
            } else {
                node(level as u8, s, &v)
            };
        }
        if v != self.root {
            return Err(Error::Domain);
        }
        Ok(())
    }
}
pub(super) fn build(
    height: u8,
    paths: &mut [&mut Chain],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<()> {
    if height > 16 || paths.is_empty() || paths.len() > 1usize << height {
        return Err(Error::Domain);
    }
    let positions = slot_tree::sample_positions(1usize << height, paths.len(), rng);
    let mut layer = BTreeMap::new();
    for (chain, &pos) in paths.iter_mut().zip(&positions) {
        let h = chain.hops.last_mut().ok_or(Error::Depth)?;
        h.map = Opening {
            position: pos as u16,
            salt: random(rng),
            ..Default::default()
        };
        layer.insert(pos, h.map.leaf(&chain.sid, &chain.dom, &h.c));
    }
    for level in 0..height {
        // Sample each maximal empty subtree once, even across shared prefixes.
        for (chain, pos) in paths.iter_mut().zip(&positions) {
            let sibling = (pos >> level) ^ 1;
            let digest = *layer.entry(sibling).or_insert_with(|| random(rng));
            chain.hops.last_mut().unwrap().map.siblings.push(digest);
        }
        layer = layer
            .iter()
            .filter(|(p, _)| **p % 2 == 0)
            .map(|(&p, v)| (p / 2, node(level, v, &layer[&(p + 1)])))
            .collect();
    }
    for chain in paths {
        chain.hops.last_mut().unwrap().map.root = layer[&0];
    }
    Ok(())
}
