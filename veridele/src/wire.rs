use crate::{Error, Result};
pub(crate) struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    pub fn slice(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Encoding)?;
        let b = self.b.get(self.pos..end).ok_or(Error::Encoding)?;
        self.pos = end;
        Ok(b)
    }
    pub fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.slice(N)?.try_into().unwrap())
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take()?))
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }
    pub fn finish(self) -> Result<()> {
        if self.pos == self.b.len() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
}
