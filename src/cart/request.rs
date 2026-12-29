//! §9.2: how a request to a cart vault is signed and authenticated. Which authoriser may do what is the service's; a
//! signature proves only who signed. Format 2 has no code, so there is no code authoriser.

use crate::{
    Error, b64,
    cart::{
        entry::{Entry, Kind},
        ids,
        keys::{AssistantKeys, InviteKeys, MemberKeys},
    },
    eddsa,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authoriser {
    Membership,
    Invite,
}

impl Authoriser {
    pub fn code(self) -> u8 {
        match self {
            Authoriser::Membership => 1,
            Authoriser::Invite => 3,
        }
    }
}

/// What the `Aeyo-Auth` header holds: `authoriser ‖ principal id ‖ signature`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth {
    pub authoriser: Authoriser,
    /// The membership's id, its assistants' id, or the invite's.
    pub principal_id: [u8; 16],
    pub signature: [u8; 64],
}

impl Auth {
    /// The header's value: base64url of the 81 bytes, 108 characters.
    pub fn encode(&self) -> String {
        let mut bytes = vec![self.authoriser.code()];
        bytes.extend_from_slice(&self.principal_id);
        bytes.extend_from_slice(&self.signature);
        b64::encode(&bytes)
    }

    /// Refuses text that is not strict base64url of 81 bytes (`SPEC.md` §0), and an authoriser other than `1` and `3`.
    pub fn parse(text: &str) -> Result<Auth, Error> {
        let bytes: [u8; 81] = b64::decode_exact(text)?;
        let authoriser = match bytes[0] {
            1 => Authoriser::Membership,
            3 => Authoriser::Invite,
            _ => return Err(Error::AuthoriserUnknown),
        };
        Ok(Auth {
            authoriser,
            principal_id: bytes[1..17].try_into().expect("16 bytes"),
            signature: bytes[17..].try_into().expect("64 bytes"),
        })
    }
}

/// `"aeyo-cart/2 request" ‖ u16(len(method)) ‖ method ‖ u16(len(target)) ‖ target ‖ vault_id ‖ u8(authoriser) ‖
/// principal id ‖ H(body)`. `target` is the request target exactly as sent, `/v2/` and the query string included.
pub fn signed_bytes(
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    authoriser: Authoriser,
    principal_id: &[u8; 16],
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    let label = b"aeyo-cart/2 request";
    crate::request::signed_layout(label, method, target, vault_id, authoriser.code(), principal_id, body)
}

fn sign(
    seed: &[u8; 32],
    authoriser: Authoriser,
    principal_id: [u8; 16],
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    body: &[u8],
) -> Result<Auth, Error> {
    let message = signed_bytes(method, target, vault_id, authoriser, &principal_id, body)?;
    Ok(Auth { authoriser, principal_id, signature: eddsa::sign(seed, &message) })
}

/// A membership's `Aeyo-Auth`, under the key of the root that `keys` comes from. `member_id` is passed, since a
/// re-keyed membership's id is its first key's, not this one's.
pub fn sign_member(
    keys: &MemberKeys,
    member_id: [u8; 16],
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    body: &[u8],
) -> Result<Auth, Error> {
    sign(&keys.0.sign_seed, Authoriser::Membership, member_id, method, target, vault_id, body)
}

/// An assistant's `Aeyo-Auth` (§9.2): its assistants' id signs as a member does, under its assistants' key.
pub fn sign_assistant(
    keys: &AssistantKeys,
    assistants_id: [u8; 16],
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    body: &[u8],
) -> Result<Auth, Error> {
    sign(&keys.0.sign_seed, Authoriser::Membership, assistants_id, method, target, vault_id, body)
}

/// An invite's `Aeyo-Auth`: its id is the one its signing key and the vault give.
pub fn sign_invite(
    keys: &InviteKeys,
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    body: &[u8],
) -> Result<Auth, Error> {
    let id = ids::invite_id(vault_id, keys.signing_public());
    sign(&keys.0.sign_seed, Authoriser::Invite, id, method, target, vault_id, body)
}

/// `POST /v2/carts` signs the genesis entry's vault id, under the key that genesis adds (§9.2's founding authoriser).
/// Reads both from the body: the vault id the key derives (§4.4), and the key. The principal id is
/// `ids::member_id` of the two.
pub fn genesis_signer(body: &[u8]) -> Result<([u8; 16], [u8; 32]), Error> {
    let entry = Entry::parse(body)?;
    let Some(keys) = entry.head.added_member.filter(|_| entry.head.kind == Kind::Genesis) else {
        return Err(Error::EntryNotGenesis);
    };
    Ok((ids::vault_id(&keys.signing), keys.signing))
}

/// Verifies the request under `key`, the Ed25519 key the service holds for the principal, by `SPEC.md` §4.5's rule.
pub fn verify(
    auth: &Auth,
    method: &str,
    target: &str,
    vault_id: &[u8; 16],
    body: &[u8],
    key: &[u8; 32],
) -> Result<(), Error> {
    let message = signed_bytes(method, target, vault_id, auth.authoriser, &auth.principal_id, body)?;
    eddsa::verify(key, &message, &auth.signature)
}
