//! §7.4: the link, and the QR code's text, which are the same. It carries what a joiner needs before it has read
//! anything: the vault, the invite secret `s`, the anchor, and what the person is asked to confirm, the cart's colour and
//! name and the inviter's name. **A link is a key.**

use crate::{Error, b64, cart::keys::InviteSecret, entry, pairing::cut_name};

pub const LINK_VERSION: u8 = 2;
/// The text every link starts with. The bytes follow the `#`, which a browser never sends.
pub const LINK_PREFIX: &str = "https://aeyo.app/j#";
/// Each name, the cart's and the inviter's: 1 to 24 bytes.
pub const LINK_NAME_MAX: usize = 24;
/// Version, vault id, `s`, anchor index and hash, colour, the cart name's length.
const FIXED: usize = 1 + 16 + 32 + 8 + 32 + 3 + 1;
/// The longest link's bytes: 141.
pub const LINK_MAX: usize = FIXED + 2 * LINK_NAME_MAX;

/// What a link holds. A writer gives the names whole, and they are cut to fit; a reader gets them as the link holds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub vault_id: [u8; 16],
    pub secret: InviteSecret,
    /// The invite entry's index and `H` of its bytes (§7.4): the log a joiner accepts holds it.
    pub anchor_index: u64,
    pub anchor_hash: [u8; 32],
    /// Red, green, blue.
    pub colour: [u8; 3],
    pub cart_name: String,
    pub inviter_name: String,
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
    /// The link's bytes, at most 141. A name longer than 24 bytes is cut on a character boundary.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (cart, inviter) = (written(&self.cart_name)?, written(&self.inviter_name)?);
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

    /// Refuses a version other than 2, a body shorter than its fields, and a name that is not 1 to 24 bytes of UTF-8 with
    /// no zero byte. The inviter's name is the rest of the body, so bytes beyond it are a name too long.
    pub fn parse(bytes: &[u8]) -> Result<Link, Error> {
        match bytes.first() {
            None => return Err(Error::LinkTruncated),
            Some(&LINK_VERSION) => {}
            Some(_) => return Err(Error::LinkUnknownVersion),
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
            inviter_name: read(inviter)?,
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
