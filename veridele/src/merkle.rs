use crate::{hash, Bytes32, Error, Result};
pub fn depth(n: usize) -> Result<usize> {
    if !(16..=256).contains(&n) {
        return Err(Error::Policy);
    }
    Ok(n.next_power_of_two().trailing_zeros() as usize)
}
pub fn node(level: usize, left: &Bytes32, right: &Bytes32) -> Bytes32 {
    hash(&[b"TOOL-NODE", &[level as u8], left, right])
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathOpening {
    pub salt: Bytes32,
    pub siblings: Vec<Bytes32>,
}
