use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::{
    collections::HashSet,
    sync::Mutex,
    time::Instant,
};
pub fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}
pub fn encode(v: &impl CanonicalSerialize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(v.compressed_size());
    v.serialize_compressed(&mut bytes).unwrap();
    bytes
}
pub fn decode<T: CanonicalDeserialize>(mut w: &[u8]) -> Option<T> {
    if w.len() > 131072 {
        return None;
    }
    let v = T::deserialize_compressed(&mut w).ok()?;
    w.is_empty().then_some(v)
}
#[derive(Default)]
pub struct Replay(Mutex<HashSet<Vec<u8>>>);
impl Replay {
    pub fn is_empty(&self) -> bool { self.0.lock().unwrap().is_empty() }
    pub fn len(&self) -> usize { self.0.lock().unwrap().len() }
    pub fn insert(&self, fp: &[u8]) -> bool {
        self.0.lock().unwrap().insert(fp.to_vec())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn atomic_insert() {
        let set = Replay::default();
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| set.insert(b"uid")))
                .collect();
            assert_eq!(
                workers
                    .into_iter()
                    .map(|w| w.join().unwrap() as usize)
                    .sum::<usize>(),
                1
            );
        });
    }
}
