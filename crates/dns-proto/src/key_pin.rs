//! [`KeyPin`]: the pin of a public key, the SHA-256 digest of the SubjectPublicKeyInfo (SPKI) of a
//! certificate, in the `pin-sha256` form of RFC 7469 that RFC 7858 section 4.2 names.
//!
//! The pin is 32 octets with an equality and a text form, and no crypto: the code that holds the
//! certificate makes the digest. The rules of a zone transfer and the entries of its primaries
//! name a client key or a primary by it.

use core::fmt;

/// The SHA-256 digest of the SPKI of a certificate: 32 octets. Its text form is 44 characters of
/// padded standard base64 (RFC 4648 section 4), as `openssl dgst -sha256 -binary | base64` writes
/// it. Each pin has one text, and [`KeyPin::from_text`] reads only that text.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyPin([u8; KeyPin::LEN]);

impl KeyPin {
    /// The octets of a SHA-256 digest.
    pub const LEN: usize = 32;

    /// The characters of the text form: 32 octets in base64, with one `=` of padding.
    pub const TEXT_LEN: usize = 44;

    /// The pin whose digest is `digest`.
    pub const fn new(digest: [u8; Self::LEN]) -> Self {
        Self(digest)
    }

    /// The octets of the digest.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The pin in `text`: 44 characters of padded standard base64 of 32 octets, with the two bits
    /// under the last octet zero. `None` for any other text, a space or the URL alphabet included.
    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() != Self::TEXT_LEN {
            return None;
        }
        crate::base64::read(text)?.try_into().ok().map(Self)
    }
}

impl fmt::Display for KeyPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::base64::write(f, &self.0)
    }
}

impl fmt::Debug for KeyPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPin({self})")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The octets 0 to 31, in base64 by another encoder.
    const COUNTING: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn counting() -> [u8; 32] {
        core::array::from_fn(|at| u8::try_from(at).unwrap())
    }

    /// The text of a pin is its digest in padded base64, and it reads back to the same pin.
    #[test]
    fn a_pin_writes_its_digest_in_base64_and_reads_it_back() {
        let pin = KeyPin::new(counting());
        assert_eq!(pin.to_string(), COUNTING);
        assert_eq!(KeyPin::from_text(COUNTING), Some(pin));
        assert_eq!(KeyPin::from_text(COUNTING).unwrap().as_bytes(), &counting());
        assert_eq!(format!("{pin:?}"), format!("KeyPin({COUNTING})"));
        assert_ne!(KeyPin::from_text(COUNTING), Some(KeyPin::new([0; 32])));
    }

    /// Each text but the one of a pin is refused: the wrong length, base64 of 31 or 33 octets,
    /// a bit set under the last octet, a space, the URL alphabet, and padding in the middle. Each
    /// of the 44-character ones reaches the decoder. Breaks: no check of the length; a decoder
    /// that drops the bits under the last octet.
    #[test]
    fn every_other_text_is_refused() {
        let replaced = |at: usize, with: &str| {
            let mut text = COUNTING.to_owned();
            text.replace_range(at..=at, with);
            text
        };
        let refused = [
            String::new(),
            COUNTING[..43].to_owned(),
            format!("{COUNTING}A"),
            format!("{COUNTING}===="),
            // 31 octets and 33 octets, each in valid base64.
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==".to_owned(),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g".to_owned(),
            // A bit set under the last octet: the same octets in a second text.
            replaced(42, "9"),
            replaced(0, " "),
            replaced(10, "-"),
            replaced(10, "_"),
            replaced(20, "="),
            format!(" {}", &COUNTING[..43]),
        ];
        for text in refused {
            assert_eq!(KeyPin::from_text(&text), None, "{text:?}");
        }
    }
}
