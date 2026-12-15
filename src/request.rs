//! §13.1, §13.2: how a request is signed and authenticated. Which endpoint admits whom is the service's.

use crate::{
    Error, b64, ecdsa, eddsa,
    entry::{Entry, ParseError},
    envelope::hash,
    recovery::Derived,
};

/// §13.1: the headers a request carries besides `Host`, `Aeyo-Auth`, `Content-Type`, `Content-Length` and the
/// transport's own `Connection`. Each value is a constant, the same on every install and platform; `Accept-Language`'s
/// is empty, because URLSession cannot leave the header out, and an empty value says nothing.
pub const HEADERS: &[(&str, &str)] =
    &[("User-Agent", "aeyo-vault/1"), ("Accept", "*/*"), ("Accept-Language", ""), ("Accept-Encoding", "identity")];

/// §13.2: `GET /recovery/…` signs a vault id of zeros, since the vault is not yet known.
pub const RECOVERY_VAULT_ID: [u8; 16] = [0; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authoriser {
    Device,
    Code,
}

impl Authoriser {
    pub fn code(self) -> u8 {
        match self {
            Authoriser::Device => 1,
            Authoriser::Code => 2,
        }
    }
}

/// What the `Aeyo-Auth` header holds: `authoriser ‖ device id ‖ signature`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth {
    pub authoriser: Authoriser,
    /// The device's id; zeros for the code.
    pub device_id: [u8; 16],
    pub signature: [u8; 64],
}

impl Auth {
    /// The header's value: base64url of the 81 bytes, 108 characters.
    pub fn encode(&self) -> String {
        let mut bytes = vec![self.authoriser.code()];
        bytes.extend_from_slice(&self.device_id);
        bytes.extend_from_slice(&self.signature);
        b64::encode(&bytes)
    }

    /// Refuses text that is not strict base64url of 81 bytes (§13.1), an authoriser other than `1` and `2`, and a
    /// code's authoriser with a device id that is not zeros.
    pub fn parse(text: &str) -> Result<Auth, Error> {
        let bytes: [u8; 81] = b64::decode_exact(text)?;
        let authoriser = match bytes[0] {
            1 => Authoriser::Device,
            2 => Authoriser::Code,
            _ => return Err(Error::AuthoriserUnknown),
        };
        let device_id: [u8; 16] = bytes[1..17].try_into().expect("16 bytes");
        if authoriser == Authoriser::Code && device_id != [0; 16] {
            return Err(Error::CodeAuthDeviceIdNotZero);
        }
        Ok(Auth { authoriser, device_id, signature: bytes[17..].try_into().expect("64 bytes") })
    }
}

/// §13.2: `"aeyo-vault/1 request" ‖ u16(len(method)) ‖ method ‖ u16(len(target)) ‖ target ‖ vault_id ‖ u8(authoriser)
/// ‖ device id ‖ H(body)`. `target` is the request target exactly as sent, `/v1/` and the query string included.
pub fn signed_bytes(
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    authoriser: Authoriser,
    device_id: &[u8; 16],
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    signed_layout(b"aeyo-vault/1 request", method, target, vault_id, authoriser.code(), device_id, body)
}

/// The layout of the signed bytes, which format 2 shares under its own label (`cart::request`).
pub(crate) fn signed_layout(
    label: &[u8],
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    authoriser: u8,
    id: &[u8; 16],
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    let len = |s: &str| u16::try_from(s.len()).map_err(|_| Error::RequestFieldTooLong);
    let mut out = label.to_vec();
    out.extend_from_slice(&len(method)?.to_be_bytes());
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(&len(target)?.to_be_bytes());
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(vault_id);
    out.push(authoriser);
    out.extend_from_slice(id);
    out.extend_from_slice(&hash(body));
    Ok(out)
}

/// §13.2: a device's `Aeyo-Auth`, from the signature its platform made over `signed_bytes` (a Secure Enclave or a
/// keystore signs; this crate holds no device key). The signature is made low-S (§4.5): either encoding verifies under
/// FIPS 186-5, so the device carries no bit of its own choosing, and `verify` refuses the high one.
pub fn device_auth(device_id: [u8; 16], platform_signature: &[u8; 64]) -> Auth {
    Auth { authoriser: Authoriser::Device, device_id, signature: ecdsa::normalize_low_s(platform_signature) }
}

/// §13.2: signs a request as the code: authoriser `2`, a device id of zeros, and the signature of `signed_bytes` by R.
/// `vault_id` is the path's, zeros for `GET /recovery/…`, and the genesis entry's for `POST /vaults`.
pub fn sign_code(code: &Derived, method: &str, target: &str, vault_id: &[u8; 16], body: &[u8]) -> Result<Auth, Error> {
    let device_id = [0; 16];
    let message = signed_bytes(method, target, vault_id, Authoriser::Code, &device_id, body)?;
    Ok(Auth { authoriser: Authoriser::Code, device_id, signature: eddsa::sign(&code.sign_seed, &message) })
}

/// The key a request's signature is verified under.
#[derive(Clone, Copy, Debug)]
pub enum VerifyKey {
    /// A device's P-256 key, SEC1 uncompressed.
    Device([u8; 65]),
    /// The code's R.
    Code([u8; 32]),
}

/// §13.2: verifies the request. A device's signature is FIPS 186-5's and low-S (§4.5), so it carries no bit the device
/// chooses; the code's is §4.5's one Ed25519 rule. `vault_id` is the path's, zeros for `GET /recovery/…`, and the genesis
/// entry's for `POST /vaults` (see `genesis_signer`).
pub fn verify(
    auth: &Auth,
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    body: &[u8],
    key: &VerifyKey,
) -> Result<(), Error> {
    let message = signed_bytes(method, target, vault_id, auth.authoriser, &auth.device_id, body)?;
    match (auth.authoriser, key) {
        (Authoriser::Device, VerifyKey::Device(k)) => ecdsa::verify_p256_low_s(k, &message, &auth.signature),
        (Authoriser::Code, VerifyKey::Code(r)) => eddsa::verify(r, &message, &auth.signature),
        _ => Err(Error::AuthoriserKeyMismatch),
    }
}

/// §13.2: `POST /vaults` signs the genesis entry's vault id, under the R that entry sets. Reads both from the body.
pub fn genesis_signer(body: &[u8]) -> Result<([u8; 16], VerifyKey), ParseError> {
    let entry = Entry::parse(body)?;
    Ok((entry.head.vault_id, VerifyKey::Code(entry.head.new_code_sign)))
}

/// §13.1: a query parameter is a decimal ASCII integer with no sign and no leading zeros.
pub fn decimal_param(text: &str) -> Result<u64, Error> {
    let digits = text.as_bytes();
    if digits.is_empty() {
        return Err(Error::DecimalEmpty);
    }
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(Error::DecimalNotDigit);
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return Err(Error::DecimalLeadingZero);
    }
    text.parse().map_err(|_| Error::DecimalOverflow)
}
