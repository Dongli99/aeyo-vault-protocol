//! The reading side of format 2's variable layouts: each field is taken from the front, and bytes that run out are
//! the one error the caller names.

use crate::Error;

pub(crate) struct Cursor<'a> {
    /// What is not read yet.
    pub(crate) rest: &'a [u8],
    overrun: Error,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8], overrun: Error) -> Cursor<'a> {
        Cursor { rest: bytes, overrun }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (front, rest) = self.rest.split_at_checked(n).ok_or(self.overrun)?;
        self.rest = rest;
        Ok(front)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}
