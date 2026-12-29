//! One variant per refusal the spec names.

use core::fmt;

/// A primitive, an encoding or the recovery code refused its input. `envelope::Refusal` is the envelope's own list,
/// `log::Reject` and `log::Broken` the log's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// §4.4: the 32 bytes' top bit is 1.
    X25519TopBitSet,
    /// §4.4: `u ≥ p = 2^255 − 19`.
    X25519NotBelowP,
    /// §4.4: `u` is 0, 1, `p − 1`, or one of the two points of order 8 libsodium lists.
    X25519LowOrder,

    /// §4.6: a SEC1 encoding of the wrong length or with the wrong tag byte.
    Sec1Encoding,
    /// §4.6: the point is off the curve, or its `x` has no `y`.
    P256PointInvalid,

    /// §4.5: a log entry's signature has `s > n/2`.
    EcdsaHighS,
    /// §4.5: FIPS 186-5 verification fails (this includes `r` or `s` out of range).
    EcdsaVerifyFailed,

    /// §4.5 rule 1: `S ≥ L`.
    Ed25519SNotReduced,
    /// §4.5 rule 2: `A` does not decode by RFC 8032 §5.1.3, or is not canonical.
    Ed25519KeyEncoding,
    /// §4.5 rule 2: `R` does not decode by RFC 8032 §5.1.3, or is not canonical.
    Ed25519REncoding,
    /// §4.5 rule 3: `A` is a point of small order.
    Ed25519SmallOrderKey,
    /// §4.5 rule 3: `R` is a point of small order.
    Ed25519SmallOrderR,
    /// §4.5 rule 4: `[S]B ≠ R + [k]A`.
    Ed25519EquationFails,

    /// An AEAD seal did not open: wrong key, nonce, associated data, or a changed byte.
    AeadOpenFailed,
    /// RFC 9180: encapsulation failed (a recipient key that gives an all-zero shared secret).
    HpkeEncapFailed,
    /// RFC 9180: decapsulation failed, or the HPKE seal did not open.
    HpkeOpenFailed,
    /// An HPKE key that does not parse.
    HpkeKeyInvalid,

    /// RFC 5869: more than `255 × 32` bytes asked of one HKDF-Expand.
    HkdfLengthTooLarge,

    /// §5.1: a payload longer than the envelope's `u32` length can hold.
    PayloadTooLong,
    /// §5.1: `n` is 0; batch numbers start at 1.
    BatchNumberZero,
    /// §5.1: an assistant's `latest` does not fit its six bytes.
    LatestTooLarge,
    /// §5.1: the author's first batch has `prev` of 32 zero bytes.
    FirstBatchPrevNotZero,
    /// §5.1: the keys given to seal belong to another vault than the batch's.
    KeysOfAnotherVault,
    /// §13.3: the padded envelope is longer than 16 MiB, or an assistant's than 1 MiB, which no device writes.
    EnvelopeTooLarge,

    /// §13.1: a base64url character outside the alphabet, which includes `=` padding.
    Base64Character,
    /// §13.1: a base64url string of the wrong length for the bytes it must hold.
    Base64Length,
    /// §13.1: the last base64url character carries bits that are not zero.
    Base64TrailingBits,
    /// §13.1: a decimal parameter with no digits.
    DecimalEmpty,
    /// §13.1: a decimal parameter with a character that is not an ASCII digit, a sign included.
    DecimalNotDigit,
    /// §13.1: a decimal parameter with a leading zero.
    DecimalLeadingZero,
    /// §13.1: a decimal parameter that does not fit a `u64`.
    DecimalOverflow,

    /// §6.2, §7: a device name outside its length (1 to 64 bytes in a log entry, 1 to 24 in a QR code).
    NameLength,
    /// §6.2, §7: a device name that is not UTF-8.
    NameNotUtf8,
    /// §6.2, §7: a device name with a zero byte in it.
    NameHasZeroByte,
    /// §6.2: the bytes after a sealed name's length are not zero.
    NamePaddingNotZero,

    /// §6.3: more than 15 members and the code: more than 16 slots.
    SlotsTooMany,
    /// §6.3: two slots with one label.
    SlotLabelRepeated,

    /// §7: a QR payload whose version is neither 1 nor 3.
    QrUnknownVersion,
    /// §7: a pasted text that is a full device's: only the app's own scanner adds one.
    QrPastedFullDevice,
    /// §7: a QR payload shorter than its fixed fields.
    QrTruncated,
    /// §7: a QR text that does not start with the link prefix.
    QrNoPrefix,
    /// §7: a QR payload's text, after the prefix, longer than the 122 bytes' 163 characters.
    QrTextTooLong,
    /// §7: the sealed pairing message is longer than 4096 bytes.
    PairingMessageTooLong,
    /// §7: shorter than an encapsulated key and a tag, or than the plaintext's fixed fields.
    PairingMessageTooShort,
    /// §7: the pairing message's version is not 1.
    PairingUnknownVersion,
    /// §7: the entry length overruns the plaintext.
    PairingEntryOverrun,
    /// §7: bytes after the member name.
    PairingTrailingBytes,

    /// §13.2: a method or target longer than a `u16` can count.
    RequestFieldTooLong,
    /// §13.2: the key given to verify a request is not the kind its authoriser names.
    AuthoriserKeyMismatch,
    /// §13.2: an authoriser that is neither `1`, a device, nor `2`, the code; `CART.md` §9.2: neither `1`, a
    /// membership, nor `3`, an invite.
    AuthoriserUnknown,
    /// §13.2: the code's authoriser carries a device id that is not zeros.
    CodeAuthDeviceIdNotZero,

    /// §13.3: a body shorter than its structure.
    WireTruncated,
    /// §13.3: bytes after the structure.
    WireTrailingBytes,
    /// §13.3: a count or a length that does not fit its field: a page's `u16`, a list's or a body's `u32`.
    WireTooLarge,
    /// §13.3: a lookup of no pair, or of more than 64; `CART.md` §9.3's likewise.
    WireLookupCount,
    /// §13.3: a lookup whose pairs do not strictly ascend by `d` then `n`; `CART.md` §9.3: by membership id then tag.
    WireLookupOrder,
    /// §13.3: a batch's `409` whose reason is not `1`, `2` or `3`.
    WireReasonUnknown,

    /// `CART.md` §7.4: the entry a link is made from is not an invite adding the keys of the link's secret.
    LinkNotItsInvite,
    /// `CART.md` §7.4: a link's text that does not start with the link prefix.
    LinkNoPrefix,
    /// `CART.md` §7.4: a link's text, after the prefix, longer than the 141 bytes' 188 characters.
    LinkTextTooLong,
    /// `CART.md` §7.4: a link whose version is not 2.
    LinkUnknownVersion,
    /// `CART.md` §7.4: a link shorter than its fields, or than the cart name its length names.
    LinkTruncated,

    /// `CART.md` §5.1: an envelope of another vault.
    EnvelopeVaultMismatch,
    /// `CART.md` §5.1: an envelope, or a field in it, longer than the bytes it has.
    EnvelopeFieldsOverrun,
    /// `CART.md` §5.1: an envelope whose length is not the size class of its unpadded length.
    EnvelopeLengthNotClass,
    /// `CART.md` §5.1: a padding byte that is not zero.
    EnvelopePaddingNotZero,
    /// `CART.md` §5.2: the signature does not verify under the key the log lists for the membership.
    EnvelopeSignatureInvalid,
    /// `CART.md` §5.2: the log lists no such membership, and no assistants, in the envelope's generation.
    EnvelopeAuthorNotMember,
    /// `CART.md` §5.1: the version is not the author's: 3 under an assistants' id, 2 under a membership's.
    EnvelopeVersionNotAuthorKind,
    /// `CART.md` §5.1: a snapshot part under an assistants' id, which an assistant writes none of.
    EnvelopeAssistantSnapshot,
    /// `CART.md` §5.1: the header's lane tag is not its `(lane, n)`'s.
    LaneTagMismatch,
    /// `CART.md` §5.1: the lane was seen under another membership, or an assistant's is not one of its assistants' id.
    LaneOfAnotherMembership,
    /// `CART.md` §5.4: a snapshot part numbered 0, or past its count of parts.
    SnapshotPartNumber,
    /// `CART.md` §5.4: coverage on a part that is not the last, or a last part without it.
    SnapshotCoveragePlace,
    /// `CART.md` §5.4: coverage records not strictly ascending by `(membership id, lane)`.
    CoverageRecordOrder,
    /// `CART.md` §5.4: one lane listed under two membership ids.
    CoverageLaneRepeated,
    /// `CART.md` §5.4: a coverage record with no range.
    CoverageNoRange,
    /// `CART.md` §5.4: a range that is not `1 ≤ first ≤ last`.
    CoverageRangeInvalid,
    /// `CART.md` §5.4: ranges not ascending, overlapping or touching.
    CoverageRangeOrder,
    /// `CART.md` §5.4: more lanes than a `u32`, or more ranges than a `u16`, can count.
    CoverageTooLarge,

    /// `CART.md` §6.2: an entry of a format version this build does not know.
    EntryUnknownVersion,
    /// `CART.md` §6.2: an entry of a kind this build does not know.
    EntryUnknownKind,
    /// `CART.md` §6.2: an entry shorter than its layout.
    EntryTruncated,
    /// `CART.md` §6.2: bytes after an entry.
    EntryTrailingBytes,
    /// `CART.md` §6.2: an actor byte that is neither `1` nor `2`.
    EntryActorUnknown,
    /// `CART.md` §6.2: an invite actor outside a join, or a membership actor in one.
    EntryActorNotAllowed,
    /// `CART.md` §6.2: an added member count the kind does not allow.
    EntryAddedMemberCount,
    /// `CART.md` §6.2: an added invite count the kind does not allow.
    EntryAddedInviteCount,
    /// `CART.md` §6.2: a new key count the kind does not allow.
    EntryNewKeyCount,
    /// `CART.md` §6.2: a removed member count the kind does not allow.
    EntryRemovedMemberCount,
    /// `CART.md` §6.2: a removed invite count the kind does not allow.
    EntryRemovedInviteCount,
    /// `CART.md` §6.2: a slot count the kind does not allow.
    EntrySlotCount,
    /// `CART.md` §6.2: removed ids not strictly ascending.
    EntryRemovedOrder,
    /// `CART.md` §6.3: slot labels not strictly ascending.
    EntrySlotOrder,
    /// `CART.md` §6.2: an answer byte that is neither `0` nor `1`.
    EntryAnswerUnknown,
    /// `CART.md` §6.2: a field that must be zero is not.
    EntryFieldNotZero,
    /// `CART.md` §6.2: a genesis whose generation is not 1.
    EntryGenesisGeneration,
    /// `CART.md` §6.2: an invite kind that is not `1` to `3`.
    EntryInviteKind,
    /// `CART.md` §6.2: an invite of no use.
    EntryInviteUses,
    /// `CART.md` §9.2: the body of `POST /v2/carts` is not a genesis.
    EntryNotGenesis,
    /// `CART.md` §6.2: the actor's signature does not verify under the key given.
    EntrySignatureInvalid,
    /// `CART.md` §6.2: a join's or a re-key's proof is missing or does not verify under its own key.
    EntryProofInvalid,
    /// `CART.md` §6.2: more removed ids than a `u8` counts.
    EntryRemovedTooMany,
    /// `CART.md` §6.2: the keys given to write an entry are not the current generation's.
    KeysNotCurrentGeneration,

    /// §8.1 Typing: a character that is not in the alphabet after folding.
    CodeInvalidCharacter,
    /// §8.1 Typing: not exactly 25 symbols.
    CodeWrongLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
