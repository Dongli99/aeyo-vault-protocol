//! §13.3: the bodies the endpoints name. Each has one encoding and one strict parse, so a device and the service read
//! one another's bytes the same way. A parser refuses a body shorter than its structure and bytes after it, and
//! returns the entries and envelopes as slices of the body it was given.

use crate::Error;

/// A `head`: `u64 index ‖ hash 32`, the log's newest entry and `H` of its bytes.
pub const HEAD_LEN: usize = 8 + 32;
/// The most pairs one lookup names.
pub const LOOKUP_MAX: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub index: u64,
    pub hash: [u8; 32],
}

impl Head {
    pub fn encode(&self) -> [u8; HEAD_LEN] {
        let mut out = [0u8; HEAD_LEN];
        out[..8].copy_from_slice(&self.index.to_be_bytes());
        out[8..].copy_from_slice(&self.hash);
        out
    }

    /// The whole body is the head: shorter and longer are both refused.
    pub fn parse(body: &[u8]) -> Result<Head, Error> {
        let mut r = Reader { body };
        let head = r.head()?;
        r.finish()?;
        Ok(head)
    }
}

/// The reading side of every structure below: takes what it needs from the front of the body.
struct Reader<'a> {
    body: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (front, rest) = self.body.split_at_checked(n).ok_or(Error::WireTruncated)?;
        self.body = rest;
        Ok(front)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn head(&mut self) -> Result<Head, Error> {
        Ok(Head { index: self.u64()?, hash: self.array()? })
    }

    /// `u32 length ‖ bytes`.
    fn sized(&mut self) -> Result<&'a [u8], Error> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    fn finish(self) -> Result<(), Error> {
        if self.body.is_empty() { Ok(()) } else { Err(Error::WireTrailingBytes) }
    }
}

fn push_sized(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    out.extend_from_slice(&u32::try_from(bytes.len()).map_err(|_| Error::WireTooLarge)?.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// `entries`: `u32 count`, then each as `u32 length ‖ the entry's bytes`, in ascending index order.
pub fn encode_entries(entries: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let mut out = u32::try_from(entries.len()).map_err(|_| Error::WireTooLarge)?.to_be_bytes().to_vec();
    for entry in entries {
        push_sized(&mut out, entry)?;
    }
    Ok(out)
}

pub fn parse_entries(body: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut r = Reader { body };
    let count = r.u32()?;
    // Each entry takes at least its 4-byte length, so a count the body cannot hold fails at the first missing one,
    // and nothing is reserved for it.
    let entries = (0..count).map(|_| r.sized()).collect::<Result<Vec<_>, _>>()?;
    r.finish()?;
    Ok(entries)
}

/// `page`: the `head`, `u16 count`, then each as `u64 arrival sequence ‖ u32 length ‖ envelope`, in ascending
/// arrival sequence.
pub fn encode_page(head: &Head, batches: &[(u64, &[u8])]) -> Result<Vec<u8>, Error> {
    let mut out = head.encode().to_vec();
    out.extend_from_slice(&u16::try_from(batches.len()).map_err(|_| Error::WireTooLarge)?.to_be_bytes());
    for (seq, envelope) in batches {
        out.extend_from_slice(&seq.to_be_bytes());
        push_sized(&mut out, envelope)?;
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<'a> {
    pub head: Head,
    /// Each batch's arrival sequence and its envelope.
    pub batches: Vec<(u64, &'a [u8])>,
}

pub fn parse_page(body: &[u8]) -> Result<Page<'_>, Error> {
    let mut r = Reader { body };
    let head = r.head()?;
    let count = r.u16()?;
    let batches = (0..count).map(|_| Ok((r.u64()?, r.sized()?))).collect::<Result<Vec<_>, Error>>()?;
    r.finish()?;
    Ok(Page { head, batches })
}

/// Why a batch's `409` was answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// Reason `1`: the generation is not the current one. The body carries the head.
    Generation(Head),
    /// Reason `2`: `(d, n)` holds another envelope.
    Number,
    /// Reason `3`: an assistant's envelope names a `latest` too far ahead of the service's time (§10.1). The assistant
    /// keeps the envelope and sends it again later.
    Ahead,
}

/// A batch's `409` body: `u8` reason, then for reason `1` the `head`.
pub fn encode_conflict(conflict: &Conflict) -> Vec<u8> {
    match conflict {
        Conflict::Generation(head) => [&[1u8][..], &head.encode()].concat(),
        Conflict::Number => vec![2],
        Conflict::Ahead => vec![3],
    }
}

pub fn parse_conflict(body: &[u8]) -> Result<Conflict, Error> {
    let mut r = Reader { body };
    let conflict = match r.u8()? {
        1 => Conflict::Generation(r.head()?),
        2 => Conflict::Number,
        3 => Conflict::Ahead,
        _ => return Err(Error::WireReasonUnknown),
    };
    r.finish()?;
    Ok(conflict)
}

/// A `201`'s body: the `u64` index or arrival sequence.
pub fn encode_created(number: u64) -> [u8; 8] {
    number.to_be_bytes()
}

pub fn parse_created(body: &[u8]) -> Result<u64, Error> {
    let mut r = Reader { body };
    let number = r.u64()?;
    r.finish()?;
    Ok(number)
}

/// A lookup's request body: `u8` count, 1 to 64, then that many of `d` 16 `‖ u64 n`, strictly ascending by `d` then
/// `n` (§13.3), so one set of pairs has one encoding.
pub fn encode_lookup(pairs: &[([u8; 16], u64)]) -> Result<Vec<u8>, Error> {
    if !(1..=LOOKUP_MAX).contains(&pairs.len()) {
        return Err(Error::WireLookupCount);
    }
    check_ascending(pairs)?;
    let mut out = vec![pairs.len() as u8];
    for (d, n) in pairs {
        out.extend_from_slice(d);
        out.extend_from_slice(&n.to_be_bytes());
    }
    Ok(out)
}

pub fn parse_lookup(body: &[u8]) -> Result<Vec<([u8; 16], u64)>, Error> {
    let mut r = Reader { body };
    let count = usize::from(r.u8()?);
    if !(1..=LOOKUP_MAX).contains(&count) {
        return Err(Error::WireLookupCount);
    }
    let pairs = (0..count).map(|_| Ok((r.array()?, r.u64()?))).collect::<Result<Vec<_>, Error>>()?;
    r.finish()?;
    check_ascending(&pairs)?;
    Ok(pairs)
}

fn check_ascending(pairs: &[([u8; 16], u64)]) -> Result<(), Error> {
    if pairs.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::WireLookupOrder);
    }
    Ok(())
}
