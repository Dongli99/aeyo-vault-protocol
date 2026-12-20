//! §7.4: the link, and the QR code's text, which are the same. It carries what a joiner needs before it has read
//! anything: the vault, the invite secret `s`, the anchor, and what the person is asked to confirm, the cart's colour and
//! name and the inviter's name, which a nameless inviter's link has none of. **A link is a key.**

use crate::{
    Error, b64,
    cart::{
        entry::Entry,
        keys::{InviteKeys, InviteSecret},
    },
    entry,
    envelope::hash,
    pairing::cut_name,
};

pub const LINK_VERSION: u8 = 2;
/// The text every link starts with. The bytes follow the `#`, which a browser never sends.
pub const LINK_PREFIX: &str = "https://aeyo.app/j#";
/// Each name, the cart's and the inviter's: at most 24 bytes.
pub const LINK_NAME_MAX: usize = 24;
/// Version, vault id, `s`, anchor index and hash, colour, the cart name's length.
const FIXED: usize = 1 + 16 + 32 + 8 + 32 + 3 + 1;
/// The longest link's bytes: 141.
pub const LINK_MAX: usize = FIXED + 2 * LINK_NAME_MAX;

/// What a link holds. A writer gives the names whole, and they are cut to fit; a reader gets them as the link holds them.
/// A nameless inviter's name is empty.
/// **Made only from the invite entry and its secret** (`Link::new`), or by parsing a link, so that no writer can pair a
/// secret with an anchor the joiner would refuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub(crate) vault_id: [u8; 16],
    pub(crate) secret: InviteSecret,
    pub(crate) anchor_index: u64,
    pub(crate) anchor_hash: [u8; 32],
    pub(crate) colour: [u8; 3],
    pub(crate) cart_name: String,
    pub(crate) inviter_name: String,
}

/// A name as a link holds it: cut on a character boundary to 24 bytes, then 1 to 24 bytes with no zero byte.
fn written(name: &str) -> Result<&[u8], Error> {
    let name = cut_name(name, LINK_NAME_MAX).as_bytes();
    entry::check_name_bytes(name, LINK_NAME_MAX)?;
    Ok(name)
}

fn read(name: &[u8]) -> Result<String, Error> {
    entry::check_name_bytes(name, LINK_NAME_MAX)?;
    Ok(String::from_utf8(name.to_vec()).expect("check_name_bytes checked UTF-8"))
}

impl Link {
    /// The link of the invite that `entry`, its bytes, added with `secret`: the vault and the anchor are the entry's.
    /// Refuses bytes that are no entry, and an entry that is not an invite adding the keys `secret` gives.
    pub fn new(
        entry: &[u8],
        secret: &InviteSecret,
        colour: [u8; 3],
        cart_name: &str,
        inviter_name: &str,
    ) -> Result<Link, Error> {
        let parsed = Entry::parse(entry)?;
        let keys = InviteKeys::derive(secret);
        let added = parsed.head.added_invite;
        if !added.is_some_and(|i| i.signing == *keys.signing_public() && i.hpke == *keys.hpke_public()) {
            return Err(Error::LinkNotItsInvite);
        }
        Ok(Link {
            vault_id: parsed.head.vault_id,
            secret: secret.clone(),
            anchor_index: parsed.head.index,
            anchor_hash: hash(entry),
            colour,
            cart_name: cart_name.into(),
            inviter_name: inviter_name.into(),
        })
    }

    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    pub fn secret(&self) -> &InviteSecret {
        &self.secret
    }

    /// The invite entry's index: with `anchor_hash`, the joiner's anchor (§7.5).
    pub fn anchor_index(&self) -> u64 {
        self.anchor_index
    }

    /// `H` of the invite entry's bytes.
    pub fn anchor_hash(&self) -> &[u8; 32] {
        &self.anchor_hash
    }

    /// Red, green, blue.
    pub fn colour(&self) -> [u8; 3] {
        self.colour
    }

    pub fn cart_name(&self) -> &str {
        &self.cart_name
    }

    pub fn inviter_name(&self) -> &str {
        &self.inviter_name
    }

    /// The link's bytes, at most 141. A name longer than 24 bytes is cut on a character boundary, and a nameless inviter
    /// is written as no bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let cart = written(&self.cart_name)?;
        let inviter = match self.inviter_name.as_str() {
            "" => &[][..],
            name => written(name)?,
        };
        let mut out = vec![LINK_VERSION];
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(self.secret.as_bytes());
        out.extend_from_slice(&self.anchor_index.to_be_bytes());
        out.extend_from_slice(&self.anchor_hash);
        out.extend_from_slice(&self.colour);
        out.push(cart.len() as u8);
        out.extend_from_slice(cart);
        out.extend_from_slice(inviter);
        Ok(out)
    }

    /// The link and QR code's text: the prefix, then base64url without padding of `encode`'s bytes, at most 207
    /// characters.
    pub fn text(&self) -> Result<String, Error> {
        Ok(format!("{LINK_PREFIX}{}", b64::encode(&self.encode()?)))
    }

    /// Refuses a version other than 2, a body shorter than its fields, a cart name that is not 1 to 24 bytes of UTF-8 with
    /// no zero byte, and an inviter's name over 24 bytes, not UTF-8 or holding a zero byte. The inviter's name is the rest
    /// of the body: bytes beyond 24 are a name too long, and none is a nameless inviter.
    pub fn parse(bytes: &[u8]) -> Result<Link, Error> {
        if bytes.first().is_some_and(|&v| v != LINK_VERSION) {
            return Err(Error::LinkUnknownVersion);
        }
        let fixed: &[u8; FIXED] = bytes.first_chunk().ok_or(Error::LinkTruncated)?;
        let at = |from: usize, n: usize| &fixed[from..from + n];
        let names = &bytes[FIXED..];
        let cart_len = usize::from(fixed[FIXED - 1]);
        let (cart, inviter) = names.split_at_checked(cart_len).ok_or(Error::LinkTruncated)?;
        Ok(Link {
            vault_id: at(1, 16).try_into().expect("16 bytes"),
            secret: InviteSecret::restore(at(17, 32).try_into().expect("32 bytes")),
            anchor_index: u64::from_be_bytes(at(49, 8).try_into().expect("8 bytes")),
            anchor_hash: at(57, 32).try_into().expect("32 bytes"),
            colour: at(89, 3).try_into().expect("3 bytes"),
            cart_name: read(cart)?,
            inviter_name: if inviter.is_empty() { String::new() } else { read(inviter)? },
        })
    }

    /// `parse` of the text. Refuses text that does not start with the prefix, text after it longer than 188 characters,
    /// text that is not canonical base64url, and what `parse` refuses of the bytes.
    pub fn parse_text(text: &str) -> Result<Link, Error> {
        let body = text.strip_prefix(LINK_PREFIX).ok_or(Error::LinkNoPrefix)?;
        if body.len() > b64::encoded_len(LINK_MAX) {
            return Err(Error::LinkTextTooLong);
        }
        Link::parse(&b64::decode(body)?)
    }
}
