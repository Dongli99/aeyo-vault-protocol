//! §8.1 and §8.2: the recovery code, as typed, and what it derives.

use crate::{Error, derive, eddsa, hpke_seal};
use rand_core::CryptoRng;

/// Crockford's Base32 (§8.1): I, L, O and U are left out.
pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const SYMBOLS: usize = 25;

/// The code: 25 symbols, each its index in the alphabet, 0 to 31. Made only by `generate` or `parse`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Code([u8; SYMBOLS]);

impl core::fmt::Debug for Code {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Code(<25 symbols>)")
    }
}

impl Code {
    /// A new code: 25 random bytes, the low 5 bits of each, which are uniform (§8.1: 125 bits from the CSPRNG).
    pub fn generate(rng: &mut impl CryptoRng) -> Code {
        let mut random = [0u8; SYMBOLS];
        rng.fill_bytes(&mut random);
        Code(random.map(|b| b & 31))
    }

    /// §8.1 Typing. ASCII hyphen-minus and ASCII whitespace are ignored; ASCII letters fold to upper case and
    /// nothing else folds; O reads as 0, and I and L as 1; exactly 25 symbols of the alphabet must remain.
    pub fn parse(input: &str) -> Result<Code, Error> {
        let mut symbols = Vec::with_capacity(SYMBOLS);
        for ch in input.chars() {
            if ch == '-' || ch.is_ascii_whitespace() {
                continue;
            }
            let folded = match ch.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let index = u8::try_from(folded).ok().and_then(|b| ALPHABET.iter().position(|&a| a == b));
            symbols.push(index.ok_or(Error::CodeInvalidCharacter)? as u8);
        }
        let symbols: [u8; SYMBOLS] = symbols.try_into().map_err(|_| Error::CodeWrongLength)?;
        Ok(Code(symbols))
    }

    /// §8.1 Stored form: the 25 symbols as upper-case ASCII, with no hyphens.
    pub fn stored_form(&self) -> [u8; SYMBOLS] {
        self.0.map(|i| ALPHABET[usize::from(i)])
    }

    /// §8.1 Shown: five groups of five, `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`.
    pub fn display(&self) -> String {
        self.stored_form()
            .chunks(5)
            .map(|g| g.iter().map(|&b| char::from(b)).collect::<String>())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// §8.1 Value, §8.2 `c`: the 125-bit number, first symbol most significant, as 16 big-endian bytes.
    pub fn value(&self) -> [u8; 16] {
        self.0.iter().fold(0u128, |acc, &i| (acc << 5) | u128::from(i)).to_be_bytes()
    }

    /// §8.2: what the code derives.
    pub fn derive(&self) -> Derived {
        let c = self.value();
        let prk = derive::hkdf_extract(b"aeyo-vault/1 recovery", &c);
        let sign_seed = derive::expand32(&prk, b"aeyo-vault/1 recovery signing");
        let hpke_ikm = derive::expand32(&prk, b"aeyo-vault/1 recovery hpke");
        let (rh_secret, rh_public) = hpke_seal::derive_keypair(&hpke_ikm);
        Derived { c, prk, sign_seed, r_public: eddsa::public_key(&sign_seed), hpke_ikm, rh_secret, rh_public }
    }
}

/// §8.2: the Ed25519 key pair R from `sign_seed`, and the X25519 key pair RH from `hpke_ikm`. Made only by a code's
/// derivation.
#[derive(Clone, PartialEq, Eq)]
pub struct Derived {
    pub(crate) c: [u8; 16],
    pub(crate) prk: [u8; 32],
    pub(crate) sign_seed: [u8; 32],
    pub(crate) r_public: [u8; 32],
    pub(crate) hpke_ikm: [u8; 32],
    pub(crate) rh_secret: [u8; 32],
    pub(crate) rh_public: [u8; 32],
}

impl Derived {
    /// R, the code's signing key.
    pub fn r_public(&self) -> &[u8; 32] {
        &self.r_public
    }

    /// RH, the code's HPKE key.
    pub fn rh_public(&self) -> &[u8; 32] {
        &self.rh_public
    }
}

impl core::fmt::Debug for Derived {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Derived")
            .field("r_public", &self.r_public)
            .field("rh_public", &self.rh_public)
            .finish_non_exhaustive()
    }
}
