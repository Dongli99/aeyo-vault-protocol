//! §7: pairing by QR code. The QR payload the new device shows, the pairing message a member deposits, and what the
//! new device checks when it opens that message. Fetching the log and checking the entries before this one is the
//! app's I/O and `log::State::fold`; the one comparison with the fetched log is `entry_in_log`.

use crate::{
    Error,
    entry::{self, AddedDevice, Entry, Kind, ParseError},
    envelope::hash,
    hpke_seal, keys,
    slot::{self, EntrySecrets, Reader, SecretRefusal},
};

pub const QR_VERSION: u8 = 1;
/// A device name in the QR code: 1 to 24 bytes.
pub const QR_NAME_MAX: usize = 24;
/// The fixed fields of the QR payload: version, id, P-256 key, HPKE key, `s`, `m`.
const QR_FIXED: usize = 1 + 16 + 33 + 32 + 32 + 16;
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

/// §7 step 2: the QR payload. A name longer than 24 bytes is cut on a character boundary; what remains must be 1 to 24
/// bytes with no zero byte.
pub fn encode_qr(
    device_id: &[u8; 16],
    p256_compressed: &[u8; 33],
    hpke_public: &[u8; 32],
    s: &[u8; 32],
    m: &[u8; 16],
    name: &str,
) -> Result<Vec<u8>, Error> {
    let name = cut_name(name, QR_NAME_MAX).as_bytes();
    entry::check_name_bytes(name, QR_NAME_MAX)?;
    let mut out = vec![QR_VERSION];
    out.extend_from_slice(device_id);
    out.extend_from_slice(p256_compressed);
    out.extend_from_slice(hpke_public);
    out.extend_from_slice(s);
    out.extend_from_slice(m);
    out.extend_from_slice(name);
    Ok(out)
}

/// What a member reads from a QR code it accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qr {
    pub device_id: [u8; 16],
    /// The key as the entry carries it, decompressed (§4.6).
    pub p256: [u8; 65],
    pub hpke: [u8; 32],
    pub s: [u8; 32],
    pub m: [u8; 16],
    pub name: String,
}

/// §7 step 3: refuses a payload of another version or too short, an HPKE key that is not a valid X25519 key, a P-256
/// key that does not decompress to a valid point, and a name that is not 1 to 24 bytes of UTF-8 with no zero byte.
pub fn parse_qr(bytes: &[u8]) -> Result<Qr, Error> {
    if bytes.first() != Some(&QR_VERSION) {
        return Err(if bytes.is_empty() { Error::QrTruncated } else { Error::QrUnknownVersion });
    }
    if bytes.len() < QR_FIXED {
        return Err(Error::QrTruncated);
    }
    let at = |from: usize, n: usize| &bytes[from..from + n];
    let hpke: [u8; 32] = at(50, 32).try_into().expect("32 bytes");
    keys::check_x25519_public(&hpke)?;
    let p256 = keys::decompress_p256(at(17, 33).try_into().expect("33 bytes"))?;
    let name = &bytes[QR_FIXED..];
    entry::check_name_bytes(name, QR_NAME_MAX)?;
    Ok(Qr {
        device_id: at(1, 16).try_into().expect("16 bytes"),
        p256,
        hpke,
        s: at(82, 32).try_into().expect("32 bytes"),
        m: at(114, 16).try_into().expect("16 bytes"),
        name: String::from_utf8(name.to_vec()).expect("check_name_bytes checked UTF-8"),
    })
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
/// outside 1 to 64 bytes of UTF-8 with no zero byte, and a sealed message over 4096 bytes.
pub fn seal_pairing(qr: &Qr, entry_bytes: &[u8], member_name: &[u8], ikm_e: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let name = entry::name_plaintext(member_name)?;
    let sealed_len = 32 + 1 + 2 + entry_bytes.len() + 65 + crate::aead::TAG_LEN;
    let entry_len = u16::try_from(entry_bytes.len()).ok().filter(|_| sealed_len <= MESSAGE_MAX);
    let Some(entry_len) = entry_len else { return Err(Error::PairingMessageTooLong) };
    let mut plain = vec![MESSAGE_VERSION];
    plain.extend_from_slice(&entry_len.to_be_bytes());
    plain.extend_from_slice(entry_bytes);
    plain.extend_from_slice(&name);
    let info = pairing_info(&qr.m);
    let sealed = hpke_seal::seal_psk(&qr.hpke, &info, &[], &plain, &qr.s, &info, ikm_e)?;
    Ok([sealed.enc.as_slice(), &sealed.ciphertext].concat())
}

/// §7 step 5: opens the pairing message with the device's HPKE secret key and `s`, and reads its plaintext.
pub fn open_pairing(sk_r: &[u8; 32], m: &[u8; 16], s: &[u8; 32], message: &[u8]) -> Result<Message, Error> {
    if message.len() > MESSAGE_MAX {
        return Err(Error::PairingMessageTooLong);
    }
    if message.len() < 32 + crate::aead::TAG_LEN {
        return Err(Error::PairingMessageTooShort);
    }
    let info = pairing_info(m);
    let enc: [u8; 32] = message[..32].try_into().expect("32 bytes");
    let plain = hpke_seal::open_psk(sk_r, &enc, &info, &[], &message[32..], s, &info)?;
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

/// The new device: its id, both public keys, and the secret key of the HPKE one.
#[derive(Clone, Copy, Debug)]
pub struct NewDevice {
    pub id: [u8; 16],
    /// SEC1 uncompressed.
    pub p256: [u8; 65],
    pub hpke_public: [u8; 32],
    pub hpke_secret: [u8; 32],
}

/// Why the new device does not join on the entry the message carries (§7 step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinRefusal {
    EntryMalformed(ParseError),
    /// The entry is not a change.
    NotAChange,
    /// The entry adds no device.
    NoDeviceAdded,
    AddedIdMismatch,
    AddedP256Mismatch,
    AddedHpkeMismatch,
    /// The entry has no slot with this device's label.
    SlotMissing,
    Secret(SecretRefusal),
    /// The entry's index is not the index the fetched log has the entry at.
    LogIndexMismatch,
    /// The entry's hash is not the hash of the log's entry at that index.
    LogHashMismatch,
}

impl JoinRefusal {
    /// The variant's own name, the inner one where it wraps another.
    pub fn name(&self) -> String {
        match self {
            JoinRefusal::Secret(s) => format!("{s:?}"),
            JoinRefusal::EntryMalformed(p) => format!("{p:?}"),
            other => format!("{other:?}"),
        }
    }
}

/// §7 step 5: the entry adds this device, with its own id and both public keys; the slot opens and reproduces the
/// commitment; the previous secret and the name open. (The previous secret's own commitment is checked when the log
/// is fetched and walked back.)
pub fn check_join_entry(entry_bytes: &[u8], me: &NewDevice) -> Result<EntrySecrets, JoinRefusal> {
    let entry = Entry::parse(entry_bytes).map_err(JoinRefusal::EntryMalformed)?;
    if entry.head.kind != Kind::Change {
        return Err(JoinRefusal::NotAChange);
    }
    let Some(AddedDevice { id, p256, hpke }) = entry.head.added else { return Err(JoinRefusal::NoDeviceAdded) };
    if id != me.id {
        return Err(JoinRefusal::AddedIdMismatch);
    }
    if p256 != me.p256 {
        return Err(JoinRefusal::AddedP256Mismatch);
    }
    if hpke != me.hpke_public {
        return Err(JoinRefusal::AddedHpkeMismatch);
    }
    let reader = Reader { label: me.id, hpke_secret: me.hpke_secret, held: None };
    match slot::open_entry_secrets(&entry, &reader, None) {
        Ok(Some(secrets)) => Ok(secrets),
        Ok(None) => Err(JoinRefusal::SlotMissing),
        Err(e) => Err(JoinRefusal::Secret(e)),
    }
}

/// §7 step 5: the entry is in the fetched log, at the index and hash its own bytes give. `log_hash` is `H` of the
/// bytes of the log's entry at `log_index`.
pub fn entry_in_log(entry_bytes: &[u8], log_index: u64, log_hash: &[u8; 32]) -> Result<(), JoinRefusal> {
    let entry = Entry::parse(entry_bytes).map_err(JoinRefusal::EntryMalformed)?;
    if entry.head.index != log_index {
        return Err(JoinRefusal::LogIndexMismatch);
    }
    if hash(entry_bytes) != *log_hash {
        return Err(JoinRefusal::LogHashMismatch);
    }
    Ok(())
}
