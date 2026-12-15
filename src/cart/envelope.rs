//! §5: format 2's sealed batch envelope. Building `M`, the batch hash and the inner plaintext; signing and padding to
//! `SPEC.md` §5.4's class (F = 4096); sealing; and one verdict on an envelope that arrives: accept, refuse with its
//! reason, or hold.
//!
//! **A batch is signed each time it is sealed** (§5.2), so a queued batch survives a re-key: `M` carries no generation and
//! no signature, so its batch hash and lane tag do not change.

use crate::{
    Error, aead,
    cart::{
        cursor::Cursor,
        derive::{GenerationKeys, object_key},
        ids,
        keys::MemberKeys,
        snapshot::Snapshot,
    },
    eddsa,
    envelope::{Hold, MAX_ENVELOPE, hash, size_class},
};
use rand_core::CryptoRng;

pub const FORMAT_VERSION: u8 = 2;
/// The object kind of a batch.
pub const KIND_BATCH: u8 = 1;
pub const HEADER_LEN: usize = 86;
/// The inner kind of a batch of operations.
const INNER_BATCH: u8 = 1;
/// The inner kind of a snapshot part (§5.4).
const INNER_SNAPSHOT: u8 = 2;
const SIGNATURE_LEN: usize = 64;

/// The clear header (§5.1), which is the AEAD's associated data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub vault_id: [u8; 16],
    pub generation: u32,
    /// The author's membership id.
    pub membership_id: [u8; 16],
    /// The lane tag of the batch's `(lane, n)` (§4.5).
    pub tag: [u8; 16],
    /// The object key's salt.
    pub r: [u8; 32],
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = FORMAT_VERSION;
        out[1] = KIND_BATCH;
        out[2..18].copy_from_slice(&self.vault_id);
        out[18..22].copy_from_slice(&self.generation.to_be_bytes());
        out[22..38].copy_from_slice(&self.membership_id);
        out[38..54].copy_from_slice(&self.tag);
        out[54..86].copy_from_slice(&self.r);
        out
    }

    /// §5.1: reads the clear header of `envelope`, which must be vault `vault_id`'s. The first of these that holds is
    /// the reason it is not read: a version or kind this build does not know, bytes shorter than a header and its
    /// tag, another vault's id. Nothing past the header is read.
    pub fn parse(envelope: &[u8], vault_id: &[u8; 16]) -> Result<Header, HeaderStop> {
        if envelope.first().is_some_and(|&v| v != FORMAT_VERSION) {
            return Err(HeaderStop::Hold(Hold::UnknownFormatVersion));
        }
        if envelope.get(1).is_some_and(|&k| k != KIND_BATCH) {
            return Err(HeaderStop::Hold(Hold::UnknownObjectKind));
        }
        if envelope.len() < HEADER_LEN + aead::TAG_LEN {
            return Err(HeaderStop::Refuse(Error::EnvelopeFieldsOverrun));
        }
        let header = Header {
            vault_id: envelope[2..18].try_into().expect("16 bytes"),
            generation: u32::from_be_bytes(envelope[18..22].try_into().expect("4 bytes")),
            membership_id: envelope[22..38].try_into().expect("16 bytes"),
            tag: envelope[38..54].try_into().expect("16 bytes"),
            r: envelope[54..86].try_into().expect("32 bytes"),
        };
        if header.vault_id != *vault_id {
            return Err(HeaderStop::Refuse(Error::EnvelopeVaultMismatch));
        }
        Ok(header)
    }
}

/// Why `Header::parse` reads no header: a hold, which is no fault, or a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderStop {
    Hold(Hold),
    Refuse(Error),
}

/// What the merge layer hands this layer, with the author's lane, number and previous batch (§5.1).
#[derive(Clone)]
pub struct Batch<'a> {
    pub vault_id: [u8; 16],
    pub membership_id: [u8; 16],
    pub lane: [u8; 16],
    pub n: u64,
    /// The batch hash of the lane's batch `n − 1`; 32 zero bytes when `n = 1`.
    pub prev: [u8; 32],
    pub payload: &'a [u8],
    /// `Some` for a snapshot part, which its envelope's inner kind says.
    pub snapshot: Option<&'a Snapshot>,
}

impl core::fmt::Debug for Batch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Batch")
            .field("membership_id", &self.membership_id)
            .field("n", &self.n)
            .field("payload", &self.payload.len())
            .finish_non_exhaustive()
    }
}

impl Batch<'_> {
    /// The inner plaintext from the inner version up to the signature.
    pub fn inner_prefix(&self) -> Result<Vec<u8>, Error> {
        let len = u32::try_from(self.payload.len()).map_err(|_| Error::PayloadTooLong)?;
        let kind = if self.snapshot.is_some() { INNER_SNAPSHOT } else { INNER_BATCH };
        let mut out = vec![FORMAT_VERSION, kind];
        out.extend_from_slice(&self.lane);
        out.extend_from_slice(&self.n.to_be_bytes());
        out.extend_from_slice(&self.prev);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(self.payload);
        if let Some(snapshot) = self.snapshot {
            snapshot.encode(&mut out)?;
        }
        Ok(out)
    }

    /// §5.2: `M`, the bytes the membership's key signs at each seal.
    pub fn signed_message(&self) -> Result<Vec<u8>, Error> {
        Ok(signed_message(&self.vault_id, &self.membership_id, &self.inner_prefix()?))
    }

    /// §5.2: the batch hash, `H(M)`.
    pub fn hash(&self) -> Result<[u8; 32], Error> {
        Ok(hash(&self.signed_message()?))
    }

    /// §4.5: the lane tag its envelope carries.
    pub fn tag(&self) -> [u8; 16] {
        ids::lane_tag(&self.vault_id, &self.lane, self.n)
    }
}

/// §5.2: `"aeyo-cart/2 batch" ‖ vault_id ‖ membership id ‖ inner plaintext from inner version up to the signature`.
pub fn signed_message(vault_id: &[u8; 16], membership_id: &[u8; 16], inner_prefix: &[u8]) -> Vec<u8> {
    let mut m = b"aeyo-cart/2 batch".to_vec();
    m.extend_from_slice(vault_id);
    m.extend_from_slice(membership_id);
    m.extend_from_slice(inner_prefix);
    m
}

/// §5.1, §5.2: signs the batch with `signer`, the membership's key for `keys`' generation, pads it to its size class and
/// seals it under `keys`' `batch_root`, with 32 bytes `r` drawn afresh from `rng`. A reseal calls this again: a new
/// `r`, and a new signature under a new key, for the same batch hash and tag. Refuses keys of another vault, `n = 0`, a
/// first batch whose `prev` is not zeros, a snapshot part or coverage that breaks §5.4, and an envelope past 16 MiB once
/// padded.
pub fn seal_batch(
    batch: &Batch,
    keys: &GenerationKeys,
    signer: &MemberKeys,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    if keys.vault_id != batch.vault_id {
        return Err(Error::KeysOfAnotherVault);
    }
    if batch.n == 0 {
        return Err(Error::BatchNumberZero);
    }
    if batch.n == 1 && batch.prev != [0u8; 32] {
        return Err(Error::FirstBatchPrevNotZero);
    }
    let mut inner = batch.inner_prefix()?;
    let signature = eddsa::sign(&signer.0.sign_seed, &signed_message(&batch.vault_id, &batch.membership_id, &inner));
    inner.extend_from_slice(&signature);
    let unpadded = (HEADER_LEN + inner.len() + aead::TAG_LEN) as u64;
    let class = size_class(unpadded);
    if class > MAX_ENVELOPE {
        return Err(Error::EnvelopeTooLarge);
    }
    let mut r = [0u8; 32];
    rng.fill_bytes(&mut r);
    let header = Header {
        vault_id: batch.vault_id,
        generation: keys.generation,
        membership_id: batch.membership_id,
        tag: batch.tag(),
        r,
    }
    .encode();
    inner.resize(class as usize - HEADER_LEN - aead::TAG_LEN, 0);

    let sealed = aead::seal_object(&object_key(&keys.batch_root, &r), &header, &inner);
    let mut envelope = header.to_vec();
    envelope.extend_from_slice(&sealed);
    Ok(envelope)
}

/// The keys an envelope's header selects, from the log and the generation secrets the device holds.
pub enum Lookup {
    Keys {
        /// `batch_root` of the header's generation.
        batch_root: [u8; 32],
        /// The membership's Ed25519 key as the log lists it in the header's generation.
        author_key: [u8; 32],
    },
    /// The device cannot reach the header's generation yet: its log stopped at an entry it does not know.
    Unreachable,
    /// The log lists no such membership in that generation.
    NotMember,
}

/// An envelope that passed every check.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub header: Header,
    pub lane: [u8; 16],
    pub n: u64,
    pub prev: [u8; 32],
    pub payload: Vec<u8>,
    /// `Some` for a snapshot part.
    pub snapshot: Option<Snapshot>,
    pub signature: [u8; 64],
    /// §5.2: `H(M)`.
    pub batch_hash: [u8; 32],
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("header", &self.header)
            .field("n", &self.n)
            .field("payload", &format_args!("<{} bytes>", self.payload.len()))
            .field("batch_hash", &self.batch_hash)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept(Box<Opened>),
    Refuse(Error),
    Hold(Hold),
}

/// What the inner plaintext holds, and where it ends.
struct Inner<'a> {
    lane: [u8; 16],
    n: u64,
    prev: [u8; 32],
    payload: &'a [u8],
    snapshot: Option<Snapshot>,
    /// The length from the inner version up to the signature.
    signed_len: usize,
    signature: [u8; 64],
    padding: &'a [u8],
}

fn read_inner(inner: &[u8]) -> Result<Inner<'_>, Error> {
    let mut c = Cursor::new(inner, Error::EnvelopeFieldsOverrun);
    let kind = c.take(2)?[1]; // the version and the kind, already known
    let (lane, n, prev) = (c.array()?, c.u64()?, c.array()?);
    let payload_len = usize::try_from(c.u32()?).map_err(|_| Error::EnvelopeFieldsOverrun)?;
    let payload = c.take(payload_len)?;
    let snapshot = if kind == INNER_SNAPSHOT { Some(Snapshot::read(&mut c)?) } else { None };
    let signed_len = inner.len() - c.rest.len();
    let signature = c.array()?;
    Ok(Inner { lane, n, prev, payload, snapshot, signed_len, signature, padding: c.rest })
}

/// §5.1: the verdict on an envelope that arrived. `lookup` is called once, with the clear header, to select the keys.
/// **`seen_under` is the membership a member has seen a lane under,** `None` for a lane it has not seen: a batch whose
/// lane is under another membership is refused (§5.1).
///
/// A hold is decided from the bytes alone, wherever they are first known: a version or kind this build does not know is
/// held before anything else is read of it. Where an envelope breaks more than one rule, the first in this order is its
/// reason: vault id, seal, layout, `n` (0, or 1 with a `prev` that is not zeros), size class, padding, signature, lane
/// tag, lane's membership.
pub fn open_batch(
    envelope: &[u8],
    vault_id: &[u8; 16],
    lookup: impl FnOnce(&Header) -> Lookup,
    seen_under: impl FnOnce(&[u8; 16]) -> Option<[u8; 16]>,
) -> Verdict {
    let header = match Header::parse(envelope, vault_id) {
        Ok(header) => header,
        Err(HeaderStop::Hold(hold)) => return Verdict::Hold(hold),
        Err(HeaderStop::Refuse(why)) => return Verdict::Refuse(why),
    };
    let (batch_root, author_key) = match lookup(&header) {
        Lookup::Keys { batch_root, author_key } => (batch_root, author_key),
        Lookup::Unreachable => return Verdict::Hold(Hold::GenerationUnreachable),
        Lookup::NotMember => return Verdict::Refuse(Error::EnvelopeAuthorNotMember),
    };

    let key = object_key(&batch_root, &header.r);
    let Ok(plain) = aead::open_object(&key, &envelope[..HEADER_LEN], &envelope[HEADER_LEN..]) else {
        return Verdict::Refuse(Error::AeadOpenFailed);
    };
    if plain.first().is_some_and(|&v| v != FORMAT_VERSION) {
        return Verdict::Hold(Hold::UnknownInnerVersion);
    }
    if plain.get(1).is_some_and(|&k| k != INNER_BATCH && k != INNER_SNAPSHOT) {
        return Verdict::Hold(Hold::UnknownInnerKind);
    }
    let inner = match read_inner(&plain) {
        Ok(inner) => inner,
        Err(why) => return Verdict::Refuse(why),
    };
    if inner.n == 0 {
        return Verdict::Refuse(Error::BatchNumberZero);
    }
    if inner.n == 1 && inner.prev != [0u8; 32] {
        return Verdict::Refuse(Error::FirstBatchPrevNotZero);
    }
    let unpadded = (HEADER_LEN + inner.signed_len + SIGNATURE_LEN + aead::TAG_LEN) as u64;
    if envelope.len() as u64 != size_class(unpadded) {
        return Verdict::Refuse(Error::EnvelopeLengthNotClass);
    }
    if inner.padding.iter().any(|&b| b != 0) {
        return Verdict::Refuse(Error::EnvelopePaddingNotZero);
    }

    let m = signed_message(vault_id, &header.membership_id, &plain[..inner.signed_len]);
    if eddsa::verify(&author_key, &m, &inner.signature).is_err() {
        return Verdict::Refuse(Error::EnvelopeSignatureInvalid);
    }
    if header.tag != ids::lane_tag(vault_id, &inner.lane, inner.n) {
        return Verdict::Refuse(Error::LaneTagMismatch);
    }
    if seen_under(&inner.lane).is_some_and(|membership| membership != header.membership_id) {
        return Verdict::Refuse(Error::LaneOfAnotherMembership);
    }

    Verdict::Accept(Box::new(Opened {
        header,
        lane: inner.lane,
        n: inner.n,
        prev: inner.prev,
        payload: inner.payload.to_vec(),
        snapshot: inner.snapshot,
        signature: inner.signature,
        batch_hash: hash(&m),
    }))
}
