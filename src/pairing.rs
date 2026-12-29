//! §7: pairing by QR code. The QR payload the new device shows, the pairing message a member deposits, and what the
//! new device checks when it opens that message and joins: `join` folds the fetched log from the message's entry, which
//! is the anchor the device holds, and opens the entry's slot and sealed parts.

use crate::{
    Error, b64,
    entry::{self, AddedDevice, DeviceKind, Entry, Kind, ParseError},
    envelope::hash,
    hpke_seal, ids, keys,
    log::{Anchor, FoldStop, State},
    slot::{self, EntrySecrets, Reader, SecretRefusal},
};
use rand_core::CryptoRng;

pub const QR_VERSION: u8 = 1;
/// §7 step 2: the version of an assistant's code or link.
pub const QR_VERSION_ASSISTANT: u8 = 3;
/// §7 step 2: the text every QR code starts with, so a phone's camera opens the app.
pub const QR_PREFIX: &str = "https://aeyo.app/p#";
/// A device name in the QR code: 1 to 24 bytes.
pub const QR_NAME_MAX: usize = 24;
/// The fixed fields of the QR payload: version, P-256 key, HPKE key, `s`. The device id and `m` are not in it: a member
/// derives both from the keys (§7).
const QR_FIXED: usize = 1 + 33 + 32 + 32;
/// The longest QR payload: the fixed fields and a 24-byte name, 122 bytes.
const QR_MAX: usize = QR_FIXED + QR_NAME_MAX;
/// §7: a pairing message is at most this many bytes sealed.
pub const MESSAGE_MAX: usize = 4096;
const MESSAGE_VERSION: u8 = 1;

/// `name`, cut on a character boundary to at most `max` bytes.
pub fn cut_name(name: &str, max: usize) -> &str {
    let mut end = name.len().min(max);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// What the new device keeps while its QR code is shown: the pairing secret `s`, which the crate draws (§7 step 1).
/// The mailbox id is the device's (`NewDevice::mailbox`), derived from its HPKE key.
#[derive(Clone, PartialEq, Eq)]
pub struct Offer {
    pub(crate) s: [u8; 32],
}

impl core::fmt::Debug for Offer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Offer").finish_non_exhaustive()
    }
}

impl Offer {
    /// Draws `s`.
    pub fn draw(rng: &mut impl CryptoRng) -> Offer {
        let mut s = [0u8; 32];
        rng.fill_bytes(&mut s);
        Offer { s }
    }

    /// The device as it stored its offer: `s`, to `restore` itself with. §7: the new device keeps `s`, persisted, until
    /// it opens the message or a `GET` answers `410`.
    pub fn restore(s: &[u8; 32]) -> Offer {
        Offer { s: *s }
    }

    /// The pairing secret `s`, which the device stores to `restore` its offer.
    pub fn secret(&self) -> &[u8; 32] {
        &self.s
    }
}

/// §7 step 2: the QR payload for `me` and `offer`, of a full device. A name longer than 24 bytes is cut on a character
/// boundary; what remains must be 1 to 24 bytes with no zero byte.
pub fn encode_qr(me: &NewDevice, offer: &Offer, name: &str) -> Result<Vec<u8>, Error> {
    encode_payload(QR_VERSION, me, offer, name)
}

/// `encode_qr`'s payload for an assistant: version 3, and otherwise the same.
pub fn encode_assistant_qr(me: &NewDevice, offer: &Offer, name: &str) -> Result<Vec<u8>, Error> {
    encode_payload(QR_VERSION_ASSISTANT, me, offer, name)
}

fn encode_payload(version: u8, me: &NewDevice, offer: &Offer, name: &str) -> Result<Vec<u8>, Error> {
    let name = cut_name(name, QR_NAME_MAX).as_bytes();
    entry::check_name_bytes(name, QR_NAME_MAX)?;
    let mut out = vec![version];
    out.extend_from_slice(&keys::compress_p256(&me.p256)?);
    out.extend_from_slice(&me.hpke_public);
    out.extend_from_slice(&offer.s);
    out.extend_from_slice(name);
    Ok(out)
}

/// §7 step 2: the QR payload as text, which is what a scanner returns: `QR_PREFIX`, then base64url without padding of
/// `encode_qr`'s bytes, at most 182 characters.
pub fn qr_text(me: &NewDevice, offer: &Offer, name: &str) -> Result<String, Error> {
    Ok(format!("{QR_PREFIX}{}", b64::encode(&encode_qr(me, offer, name)?)))
}

/// §7 step 2: the link an assistant sends, since it may have no screen a phone can scan: `qr_text`'s text, of
/// `encode_assistant_qr`'s bytes. A screen may show it as a code.
pub fn assistant_text(me: &NewDevice, offer: &Offer, name: &str) -> Result<String, Error> {
    Ok(format!("{QR_PREFIX}{}", b64::encode(&encode_assistant_qr(me, offer, name)?)))
}

/// §7: the pairing check, six decimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingCheck(u32);

impl PairingCheck {
    /// The check as a number under 1,000,000, for tests that pin the padding.
    pub fn value(&self) -> u32 {
        self.0
    }
}

impl core::fmt::Display for PairingCheck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

/// §7: the pairing check both screens show: the first 8 bytes of `H("aeyo-vault/1 pairing check" ‖ s ‖ H(e))` read as a
/// `u64`, modulo 1,000,000, where `e` is the full bytes of the change entry that adds the new device, as the member
/// wrote it and the message carries it. The new device has `s` from its own offer; a member has it from the QR code it
/// scanned. A message from anyone but the member whose entry the screen shows carries another entry, so its check differs.
pub fn check(s: &[u8; 32], entry_bytes: &[u8]) -> PairingCheck {
    let digest = hash(&[b"aeyo-vault/1 pairing check".as_slice(), s, &hash(entry_bytes)].concat());
    let n = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
    PairingCheck(u32::try_from(n % 1_000_000).expect("under a million"))
}

/// What a member reads from a QR code it accepts. Made only by `parse_qr`, so its keys are the ones the screen showed,
/// and its device id and mailbox id the ones those keys derive (§4.1, §7).
#[derive(Clone, PartialEq, Eq)]
pub struct Qr {
    /// The kind the version says.
    pub(crate) kind: DeviceKind,
    pub(crate) device_id: [u8; 16],
    /// The key as the entry carries it, decompressed (§4.6).
    pub(crate) p256: [u8; 65],
    pub(crate) hpke: [u8; 32],
    pub(crate) s: [u8; 32],
    pub(crate) m: [u8; 16],
    pub(crate) name: String,
}

impl core::fmt::Debug for Qr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Qr").field("device_id", &self.device_id).field("name", &self.name).finish_non_exhaustive()
    }
}

impl Qr {
    /// §7 step 3: what the person is told before their authentication: for an assistant, that it will read everything
    /// in the vault, its past included, and that the name is only what the link says.
    pub fn kind(&self) -> DeviceKind {
        self.kind
    }

    pub fn device_id(&self) -> &[u8; 16] {
        &self.device_id
    }

    pub fn p256(&self) -> &[u8; 65] {
        &self.p256
    }

    pub fn hpke(&self) -> &[u8; 32] {
        &self.hpke
    }

    /// The device name the screen showed, for the person to confirm.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The mailbox id the pairing message is deposited under (§10).
    pub fn mailbox(&self) -> &[u8; 16] {
        &self.m
    }

    /// §7: the pairing check a member shows once its own deposit got `201`, from the `s` this code carried and the entry
    /// it wrote to add the device.
    pub fn check(&self, entry_bytes: &[u8]) -> PairingCheck {
        check(&self.s, entry_bytes)
    }
}

/// §7 step 3: refuses a payload of another version or too short, an HPKE key that is not a valid X25519 key, a P-256
/// key that does not decompress to a valid point, and a name that is not 1 to 24 bytes of UTF-8 with no zero byte.
pub fn parse_qr(bytes: &[u8]) -> Result<Qr, Error> {
    let kind = match bytes.first() {
        Some(&QR_VERSION) => DeviceKind::Full,
        Some(&QR_VERSION_ASSISTANT) => DeviceKind::Assistant,
        Some(_) => return Err(Error::QrUnknownVersion),
        None => return Err(Error::QrTruncated),
    };
    if bytes.len() < QR_FIXED {
        return Err(Error::QrTruncated);
    }
    let at = |from: usize, n: usize| &bytes[from..from + n];
    let hpke: [u8; 32] = at(34, 32).try_into().expect("32 bytes");
    keys::check_x25519_public(&hpke)?;
    let p256 = keys::decompress_p256(at(1, 33).try_into().expect("33 bytes"))?;
    let name = &bytes[QR_FIXED..];
    entry::check_name_bytes(name, QR_NAME_MAX)?;
    Ok(Qr {
        kind,
        device_id: ids::device_id(&p256),
        p256,
        hpke,
        s: at(66, 32).try_into().expect("32 bytes"),
        m: ids::mailbox_id(&hpke),
        name: String::from_utf8(name.to_vec()).expect("check_name_bytes checked UTF-8"),
    })
}

/// §7 step 3: `parse_qr` of the text a scanner returned. Refuses text that does not start with `QR_PREFIX`, text over
/// 182 characters, padding or any character after the prefix outside base64url's alphabet, and what `parse_qr` refuses
/// of the bytes.
pub fn parse_qr_text(text: &str) -> Result<Qr, Error> {
    let body = text.strip_prefix(QR_PREFIX).ok_or(Error::QrNoPrefix)?;
    if body.len() > b64::encoded_len(QR_MAX) {
        return Err(Error::QrTextTooLong);
    }
    parse_qr(&b64::decode(body)?)
}

/// §7 step 3: `parse_qr_text` of a text the person pasted, which takes only an assistant's link: **a full device is
/// added only by a code the app's own scanner reads,** so a pasted text of version 1 is refused.
pub fn parse_pasted_text(text: &str) -> Result<Qr, Error> {
    let qr = parse_qr_text(text)?;
    match qr.kind {
        DeviceKind::Assistant => Ok(qr),
        DeviceKind::Full => Err(Error::QrPastedFullDevice),
    }
}

/// §7: `"aeyo-vault/1 pairing" ‖ m`, the HPKE `info` and `psk_id` of the pairing message.
pub fn pairing_info(m: &[u8; 16]) -> Vec<u8> {
    [b"aeyo-vault/1 pairing".as_slice(), m].concat()
}

/// What the pairing message carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The change entry that adds the new device, all its bytes.
    pub entry: Vec<u8>,
    /// The depositing member's device name.
    pub member_name: Vec<u8>,
}

/// §7: the sealed pairing message, the 32-byte encapsulated key then the ciphertext: HPKE PSK mode, `info` and
/// `psk_id` both `pairing_info(m)`, an empty `aad`, `psk` = `s`. `qr` is the code the member scanned, which gives the
/// new device's HPKE key, `m` and `s`: the message goes to the screen's device and no other. Refuses a member name
/// outside 1 to 64 bytes of UTF-8 with no zero byte, and a sealed message over 4096 bytes. Draws the 32-byte ephemeral
/// seed.
pub fn seal_pairing(
    qr: &Qr,
    entry_bytes: &[u8],
    member_name: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    let name = entry::name_plaintext(member_name)?;
    let sealed_len = 32 + 1 + 2 + entry_bytes.len() + 65 + crate::aead::TAG_LEN;
    let entry_len = u16::try_from(entry_bytes.len()).ok().filter(|_| sealed_len <= MESSAGE_MAX);
    let Some(entry_len) = entry_len else { return Err(Error::PairingMessageTooLong) };
    let mut plain = vec![MESSAGE_VERSION];
    plain.extend_from_slice(&entry_len.to_be_bytes());
    plain.extend_from_slice(entry_bytes);
    plain.extend_from_slice(&name);
    let info = pairing_info(&qr.m);
    let sealed = hpke_seal::seal_psk(&qr.hpke, &info, &[], &plain, &qr.s, &info, rng)?;
    Ok([sealed.enc.as_slice(), &sealed.ciphertext].concat())
}

/// §7 step 5: opens the pairing message with the device's HPKE secret key and the offer's `s`, and reads its plaintext.
pub fn open_pairing(me: &NewDevice, offer: &Offer, message: &[u8]) -> Result<Message, Error> {
    if message.len() > MESSAGE_MAX {
        return Err(Error::PairingMessageTooLong);
    }
    if message.len() < 32 + crate::aead::TAG_LEN {
        return Err(Error::PairingMessageTooShort);
    }
    let info = pairing_info(&me.mailbox);
    let enc: [u8; 32] = message[..32].try_into().expect("32 bytes");
    let plain = hpke_seal::open_psk(&me.hpke_secret, &enc, &info, &[], &message[32..], &offer.s, &info)?;
    // version, entry length, then (after the entry) the member name's length and 64 bytes.
    if plain.len() < 1 + 2 + 65 {
        return Err(Error::PairingMessageTooShort);
    }
    if plain[0] != MESSAGE_VERSION {
        return Err(Error::PairingUnknownVersion);
    }
    let entry_len = usize::from(u16::from_be_bytes([plain[1], plain[2]]));
    let name_at = 3 + entry_len;
    if name_at + 65 > plain.len() {
        return Err(Error::PairingEntryOverrun);
    }
    if name_at + 65 != plain.len() {
        return Err(Error::PairingTrailingBytes);
    }
    let name: &[u8; 65] = plain[name_at..].try_into().expect("65 bytes");
    let member_name = entry::read_name(name)?.to_vec();
    Ok(Message { entry: plain[3..name_at].to_vec(), member_name })
}

/// The new device: its id and mailbox id, which its keys derive (§4.1, §7), both public keys, and the secret key of the
/// HPKE one. Made only by `generate`, or restored from the values the device stored.
#[derive(Clone)]
pub struct NewDevice {
    pub(crate) id: [u8; 16],
    pub(crate) mailbox: [u8; 16],
    /// SEC1 uncompressed.
    pub(crate) p256: [u8; 65],
    pub(crate) hpke_public: [u8; 32],
    pub(crate) hpke_secret: [u8; 32],
}

impl core::fmt::Debug for NewDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NewDevice")
            .field("id", &self.id)
            .field("hpke_public", &self.hpke_public)
            .finish_non_exhaustive()
    }
}

impl NewDevice {
    /// A new device around the platform's P-256 public key (SEC1 uncompressed): draws the 32 bytes its HPKE key derives
    /// from (§4.4). Its id and mailbox id follow from its keys. Refuses a key that is not a point of the curve.
    pub fn generate(p256: &[u8; 65], rng: &mut impl CryptoRng) -> Result<NewDevice, Error> {
        keys::validate_p256_uncompressed(p256)?;
        let mut ikm = [0u8; 32];
        rng.fill_bytes(&mut ikm);
        let (hpke_secret, hpke_public) = hpke_seal::derive_keypair(&ikm);
        Ok(NewDevice::from_keys(p256, hpke_public, hpke_secret))
    }

    /// The device as it stored itself: its P-256 public key and its HPKE secret key.
    pub fn restore(p256: &[u8; 65], hpke_secret: &[u8; 32]) -> Result<NewDevice, Error> {
        keys::validate_p256_uncompressed(p256)?;
        Ok(NewDevice::from_keys(p256, hpke_seal::public_from_secret(hpke_secret)?, *hpke_secret))
    }

    /// The one place a device's ids are derived from its keys.
    pub(crate) fn from_keys(p256: &[u8; 65], hpke_public: [u8; 32], hpke_secret: [u8; 32]) -> NewDevice {
        NewDevice {
            id: ids::device_id(p256),
            mailbox: ids::mailbox_id(&hpke_public),
            p256: *p256,
            hpke_public,
            hpke_secret,
        }
    }

    /// The id the P-256 key derives (§4.1).
    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    /// The mailbox id the HPKE key derives, which the QR code shows by its key and the new device polls (§7, §10).
    pub fn mailbox(&self) -> &[u8; 16] {
        &self.mailbox
    }

    pub fn p256(&self) -> &[u8; 65] {
        &self.p256
    }

    pub fn hpke_public(&self) -> &[u8; 32] {
        &self.hpke_public
    }

    /// What the device stores, with its P-256 key, to `restore` itself.
    pub fn hpke_secret(&self) -> &[u8; 32] {
        &self.hpke_secret
    }
}

/// Why the new device does not join on the entry the message carries (§7 step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinRefusal {
    EntryMalformed(ParseError),
    /// The entry is not a change.
    NotAChange,
    /// The entry adds no device.
    NoDeviceAdded,
    AddedP256Mismatch,
    AddedHpkeMismatch,
    /// The entry adds the device as another kind than the one its code said (§7 step 5).
    AddedKindMismatch,
    /// The fetched log does not fold up to the entry, or does not hold it at its index (§6.5).
    Log(FoldStop),
    Secret(SecretRefusal),
}

impl JoinRefusal {
    /// The variant's own name, the inner one where it wraps another.
    pub fn name(&self) -> String {
        match self {
            JoinRefusal::Secret(s) => format!("{s:?}"),
            JoinRefusal::EntryMalformed(p) => format!("{p:?}"),
            JoinRefusal::Log(stop) => format!("Log({:?})", stop.reason),
            other => format!("{other:?}"),
        }
    }
}

/// What a device that joined has: the log up to and including the entry that added it, and what the entry gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined {
    pub state: State,
    pub secrets: EntrySecrets,
}

/// §7 step 5: the device joins on the entry its pairing message carried. `log` is the fetched log from its first entry;
/// the entry is the anchor the device holds, so the log is trusted only if it folds through the entry at its index,
/// which checks that the entry's `prev` is the head before it and that a member signed it. Then the entry adds this
/// device, with both its public keys (its id follows from its P-256 key), and its slot opens and reproduces the
/// commitment, and the previous secret and the name open, by the code a member's verdict uses. Entries of `log` after the entry are the caller's to
/// take through `log::member_verdict`.
///
/// This is the join of a full device, whose code was version 1: an entry that adds it as an assistant is refused. An
/// assistant joins by `join_assistant`.
pub fn join(log: &[&[u8]], entry_bytes: &[u8], me: &NewDevice) -> Result<Joined, JoinRefusal> {
    join_as(DeviceKind::Full, log, entry_bytes, me)
}

/// `join` for an assistant, whose code or link was version 3: the entry must add it as an assistant, and its secrets hold
/// no upper keys.
pub fn join_assistant(log: &[&[u8]], entry_bytes: &[u8], me: &NewDevice) -> Result<Joined, JoinRefusal> {
    join_as(DeviceKind::Assistant, log, entry_bytes, me)
}

fn join_as(kind: DeviceKind, log: &[&[u8]], entry_bytes: &[u8], me: &NewDevice) -> Result<Joined, JoinRefusal> {
    let entry = Entry::parse(entry_bytes).map_err(JoinRefusal::EntryMalformed)?;
    if entry.head.kind != Kind::Change {
        return Err(JoinRefusal::NotAChange);
    }
    let Some(AddedDevice { kind: added_as, p256, hpke, .. }) = entry.head.added else {
        return Err(JoinRefusal::NoDeviceAdded);
    };
    if p256 != me.p256 {
        return Err(JoinRefusal::AddedP256Mismatch);
    }
    if hpke != me.hpke_public {
        return Err(JoinRefusal::AddedHpkeMismatch);
    }
    if added_as != kind {
        return Err(JoinRefusal::AddedKindMismatch);
    }
    let index = entry.head.index;
    let upto = usize::try_from(index).ok().and_then(|i| i.checked_add(1)).map_or(log.len(), |end| end.min(log.len()));
    let anchor = Anchor::Entry { index, hash: hash(entry_bytes) };
    let state = State::fold(entry.head.vault_id, &log[..upto], &anchor).map_err(JoinRefusal::Log)?;
    let previous_commitment = (entry.head.generation as usize).checked_sub(1).and_then(|i| state.commitments.get(i));
    match slot::open_entry_secrets(&entry, &Reader::device(me), kind, previous_commitment) {
        Ok(Some(secrets)) => Ok(Joined { state, secrets }),
        // The fold has checked that the entry has a slot for every member it leaves, this device included.
        Ok(None) => Err(JoinRefusal::Secret(SecretRefusal::SlotDoesNotOpen)),
        Err(e) => Err(JoinRefusal::Secret(e)),
    }
}
