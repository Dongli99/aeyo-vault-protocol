//! §5: the sealed batch envelope. Building `M`, the batch hash and the inner plaintext; padding to §5.4's class;
//! sealing; and one verdict on an envelope that arrives: accept, refuse with its reason, or hold.

use crate::{Error, aead, derive, derive::GenerationKeys, ecdsa};
use rand_core::CryptoRng;
use ring::digest;

pub const FORMAT_VERSION: u8 = 1;
pub const KIND_BATCH: u8 = 1;
pub const HEADER_LEN: usize = 78;
/// The inner plaintext before its payload: version, kind, `prev`, payload length.
const INNER_PREFIX_LEN: usize = 1 + 1 + 32 + 4;
const SIGNATURE_LEN: usize = 64;
/// §5.4: below this, every envelope is this long.
pub const FLOOR: u64 = 4096;
/// §13.3: the service accepts every envelope up to 16 MiB, and a device writes none longer.
pub const MAX_ENVELOPE: u64 = 16 << 20;

/// §5.4: the length an envelope of unpadded length `l` is padded to. `l` is below `2^62`: a payload is a `u32`.
pub fn size_class(l: u64) -> u64 {
    if l <= FLOOR {
        return FLOOR;
    }
    // Padmé: E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, z = E − S, m = 2^z − 1, (L + m) & ~m.
    let e = u64::from(63 - l.leading_zeros());
    let s = u64::from(63 - e.leading_zeros()) + 1;
    let m = (1u64 << (e - s)) - 1;
    (l + m) & !m
}

/// The clear header (§5.1), which is the AEAD's associated data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub vault_id: [u8; 16],
    pub generation: u32,
    /// The author's device id.
    pub d: [u8; 16],
    /// The batch number, from 1.
    pub n: u64,
    /// The object key's salt (§4.3).
    pub r: [u8; 32],
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = FORMAT_VERSION;
        out[1] = KIND_BATCH;
        out[2..18].copy_from_slice(&self.vault_id);
        out[18..22].copy_from_slice(&self.generation.to_be_bytes());
        out[22..38].copy_from_slice(&self.d);
        out[38..46].copy_from_slice(&self.n.to_be_bytes());
        out[46..78].copy_from_slice(&self.r);
        out
    }

    /// §5.1: reads the clear header of `envelope`, which must be vault `vault_id`'s. The first of these that holds is
    /// the reason it is not read: a version or kind this build does not know, bytes shorter than a header and its
    /// tag, another vault's id, `n` of 0. Nothing past the header is read.
    pub fn parse(envelope: &[u8], vault_id: &[u8; 16]) -> Result<Header, HeaderStop> {
        if envelope.first().is_some_and(|&v| v != FORMAT_VERSION) {
            return Err(HeaderStop::Hold(Hold::UnknownFormatVersion));
        }
        if envelope.get(1).is_some_and(|&k| k != KIND_BATCH) {
            return Err(HeaderStop::Hold(Hold::UnknownObjectKind));
        }
        if envelope.len() < HEADER_LEN + aead::TAG_LEN {
            return Err(HeaderStop::Refuse(Refusal::FieldsOverrun));
        }
        let header = Header {
            vault_id: envelope[2..18].try_into().expect("16 bytes"),
            generation: u32::from_be_bytes(envelope[18..22].try_into().expect("4 bytes")),
            d: envelope[22..38].try_into().expect("16 bytes"),
            n: u64::from_be_bytes(envelope[38..46].try_into().expect("8 bytes")),
            r: envelope[46..78].try_into().expect("32 bytes"),
        };
        if header.vault_id != *vault_id {
            return Err(HeaderStop::Refuse(Refusal::VaultMismatch));
        }
        if header.n == 0 {
            return Err(HeaderStop::Refuse(Refusal::BatchNumberZero));
        }
        Ok(header)
    }
}

/// Why `Header::parse` reads no header: a hold, which is no fault, or a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderStop {
    Hold(Hold),
    Refuse(Refusal),
}

/// What the merge layer hands this layer, with the author's number and previous batch (§5.1).
#[derive(Clone)]
pub struct Batch<'a> {
    pub vault_id: [u8; 16],
    pub d: [u8; 16],
    pub n: u64,
    /// The batch hash of the author's batch `n − 1`; 32 zero bytes when `n = 1`.
    pub prev: [u8; 32],
    pub payload: &'a [u8],
}

impl core::fmt::Debug for Batch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Batch")
            .field("d", &self.d)
            .field("n", &self.n)
            .field("payload", &self.payload.len())
            .finish_non_exhaustive()
    }
}

impl Batch<'_> {
    /// The inner plaintext from the inner version through the payload.
    pub fn inner_prefix(&self) -> Result<Vec<u8>, Error> {
        let len = u32::try_from(self.payload.len()).map_err(|_| Error::PayloadTooLong)?;
        let mut out = Vec::with_capacity(INNER_PREFIX_LEN + self.payload.len());
        out.extend_from_slice(&[FORMAT_VERSION, KIND_BATCH]);
        out.extend_from_slice(&self.prev);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(self.payload);
        Ok(out)
    }

    /// §5.2: `M`, the bytes the author's signing key signs.
    pub fn signed_message(&self) -> Result<Vec<u8>, Error> {
        Ok(signed_message(&self.vault_id, &self.d, self.n, &self.inner_prefix()?))
    }

    /// §5.2: the batch hash, `H(M)`.
    pub fn hash(&self) -> Result<[u8; 32], Error> {
        Ok(hash(&self.signed_message()?))
    }
}

/// §5.2: `"aeyo-vault/1 batch" ‖ vault_id ‖ d ‖ u64(n) ‖ inner plaintext from inner version through payload`.
pub fn signed_message(vault_id: &[u8; 16], d: &[u8; 16], n: u64, inner_prefix: &[u8]) -> Vec<u8> {
    let mut m = b"aeyo-vault/1 batch".to_vec();
    m.extend_from_slice(vault_id);
    m.extend_from_slice(d);
    m.extend_from_slice(&n.to_be_bytes());
    m.extend_from_slice(inner_prefix);
    m
}

/// SHA-256.
pub fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, bytes).as_ref());
    out
}

/// §5.1, §5.3: pads a signed batch to its size class and seals it under `keys`' `batch_root`, with 32 bytes `r` drawn
/// afresh from `rng`. `signature` is the author's ECDSA P-256 `r ‖ s` over `Batch::signed_message`. Refuses keys of
/// another vault, `n = 0`, a first batch whose `prev` is not zeros, and an envelope past 16 MiB once padded.
pub fn seal_batch(
    batch: &Batch,
    keys: &GenerationKeys,
    signature: &[u8; 64],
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
    inner.extend_from_slice(signature);
    let unpadded = (HEADER_LEN + inner.len() + aead::TAG_LEN) as u64;
    let class = size_class(unpadded);
    if class > MAX_ENVELOPE {
        return Err(Error::EnvelopeTooLarge);
    }
    let mut r = [0u8; 32];
    rng.fill_bytes(&mut r);
    let header = Header { vault_id: batch.vault_id, generation: keys.generation, d: batch.d, n: batch.n, r }.encode();
    let padded_inner = class as usize - HEADER_LEN - aead::TAG_LEN;
    inner.resize(padded_inner, 0);

    let sealed = aead::seal_object(&derive::object_key(&keys.batch_root, &r), &header, &inner);
    let mut envelope = header.to_vec();
    envelope.extend_from_slice(&sealed);
    Ok(envelope)
}

/// The keys an envelope's header selects, from the log and the generation secrets the device holds.
pub enum Lookup {
    Keys {
        /// `batch_root` of the header's generation.
        batch_root: [u8; 32],
        /// The author's P-256 key as the log lists it, 65 bytes SEC1 uncompressed.
        author_key: [u8; 65],
    },
    /// The device cannot reach the header's generation yet (§10.2): its log stopped at an entry it does not know.
    Unreachable,
    /// The log lists no such member in that generation (§10.2).
    NotMember,
}

/// An envelope that passed every check.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub header: Header,
    pub prev: [u8; 32],
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
    /// §5.2: `H(M)`.
    pub batch_hash: [u8; 32],
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("header", &self.header)
            .field("payload", &format_args!("<{} bytes>", self.payload.len()))
            .field("batch_hash", &self.batch_hash)
            .finish_non_exhaustive()
    }
}

/// Why a member refuses an envelope: §5.1's list, then the checks §10.2 makes before accepting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The vault id is not this vault's.
    VaultMismatch,
    /// `n` is 0: batch numbers start at 1 (§5.1).
    BatchNumberZero,
    /// The envelope, or a field in it, is longer than the bytes it has.
    FieldsOverrun,
    /// The seal does not open under the generation's key, or a byte was changed (§4.3).
    AuthenticationFailed,
    /// The length is not the size class of the unpadded length (§5.4).
    LengthNotClass,
    /// A padding byte is not zero.
    PaddingNotZero,
    /// The author's signature does not verify under the key the log lists (§5.2).
    SignatureInvalid,
    /// The log lists no member `d` in that generation (§10.2).
    AuthorNotMember,
}

/// Why a member keeps an envelope unapplied, and reports nothing (§5.1, §10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    UnknownFormatVersion,
    UnknownObjectKind,
    UnknownInnerVersion,
    UnknownInnerKind,
    GenerationUnreachable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept(Box<Opened>),
    Refuse(Refusal),
    Hold(Hold),
}

/// §5.1: the verdict on an envelope that arrived. `lookup` is called once, with the clear header, to select the
/// keys. A hold is decided from the bytes alone, wherever they are first known: a version or kind this build does
/// not know is held before anything else is read of it. Where an envelope breaks more than one rule, the first
/// in this order is its reason: vault id, `n`, seal, overrun, size class, padding, signature.
pub fn open_batch(envelope: &[u8], vault_id: &[u8; 16], lookup: impl FnOnce(&Header) -> Lookup) -> Verdict {
    let header = match Header::parse(envelope, vault_id) {
        Ok(header) => header,
        Err(HeaderStop::Hold(hold)) => return Verdict::Hold(hold),
        Err(HeaderStop::Refuse(refusal)) => return Verdict::Refuse(refusal),
    };
    let (batch_root, author_key) = match lookup(&header) {
        Lookup::Keys { batch_root, author_key } => (batch_root, author_key),
        Lookup::Unreachable => return Verdict::Hold(Hold::GenerationUnreachable),
        Lookup::NotMember => return Verdict::Refuse(Refusal::AuthorNotMember),
    };

    let key = derive::object_key(&batch_root, &header.r);
    let Ok(inner) = aead::open_object(&key, &envelope[..HEADER_LEN], &envelope[HEADER_LEN..]) else {
        return Verdict::Refuse(Refusal::AuthenticationFailed);
    };

    if inner.first().is_some_and(|&v| v != FORMAT_VERSION) {
        return Verdict::Hold(Hold::UnknownInnerVersion);
    }
    if inner.get(1).is_some_and(|&k| k != KIND_BATCH) {
        return Verdict::Hold(Hold::UnknownInnerKind);
    }
    if inner.len() < INNER_PREFIX_LEN {
        return Verdict::Refuse(Refusal::FieldsOverrun);
    }
    let payload_len = u64::from(u32::from_be_bytes(inner[34..38].try_into().expect("4 bytes")));
    let signed_end = INNER_PREFIX_LEN as u64 + payload_len;
    let signature_end = signed_end + SIGNATURE_LEN as u64;
    if signature_end > inner.len() as u64 {
        return Verdict::Refuse(Refusal::FieldsOverrun);
    }
    let (signed_end, signature_end) = (signed_end as usize, signature_end as usize);

    let unpadded = (HEADER_LEN + signature_end + aead::TAG_LEN) as u64;
    if envelope.len() as u64 != size_class(unpadded) {
        return Verdict::Refuse(Refusal::LengthNotClass);
    }
    if inner[signature_end..].iter().any(|&b| b != 0) {
        return Verdict::Refuse(Refusal::PaddingNotZero);
    }

    let m = signed_message(vault_id, &header.d, header.n, &inner[..signed_end]);
    let signature: [u8; 64] = inner[signed_end..signature_end].try_into().expect("64 bytes");
    if ecdsa::verify_p256(&author_key, &m, &signature).is_err() {
        return Verdict::Refuse(Refusal::SignatureInvalid);
    }

    Verdict::Accept(Box::new(Opened {
        header,
        prev: inner[2..34].try_into().expect("32 bytes"),
        payload: inner[INNER_PREFIX_LEN..signed_end].to_vec(),
        signature,
        batch_hash: hash(&m),
    }))
}
