//! §9.3: the one body that is format 2's own, a lookup's request. The head, the page, a batch's `409` and a `201`'s
//! number are format 1's (`crate::wire`).

use crate::{Error, cart::cursor::Cursor, wire::LOOKUP_MAX};

/// One batch a lookup names: its author's membership id and its lane tag (§4.5).
pub type Pair = ([u8; 16], [u8; 16]);

/// A lookup's request body: `u8` count, 1 to 64, then that many of `membership id` 16 `‖ tag` 16, strictly ascending
/// by membership id then tag, so one set of pairs has one encoding.
pub fn encode_lookup(pairs: &[Pair]) -> Result<Vec<u8>, Error> {
    check_count(pairs.len())?;
    check_ascending(pairs)?;
    let mut out = vec![pairs.len() as u8];
    for (membership_id, tag) in pairs {
        out.extend_from_slice(membership_id);
        out.extend_from_slice(tag);
    }
    Ok(out)
}

/// The pairs of a lookup's request body. A body shorter than its count says, and bytes
/// after its last pair, are refused.
pub fn parse_lookup(body: &[u8]) -> Result<Vec<Pair>, Error> {
    let mut c = Cursor::new(body, Error::WireTruncated);
    let count = usize::from(c.u8()?);
    check_count(count)?;
    let pairs = (0..count).map(|_| Ok((c.array()?, c.array()?))).collect::<Result<Vec<_>, Error>>()?;
    if !c.rest.is_empty() {
        return Err(Error::WireTrailingBytes);
    }
    check_ascending(&pairs)?;
    Ok(pairs)
}

fn check_count(count: usize) -> Result<(), Error> {
    if (1..=LOOKUP_MAX).contains(&count) { Ok(()) } else { Err(Error::WireLookupCount) }
}

fn check_ascending(pairs: &[Pair]) -> Result<(), Error> {
    if pairs.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::WireLookupOrder);
    }
    Ok(())
}
