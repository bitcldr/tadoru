//! Secrets that do not leak into a log line.
//!
//! A password, a token, and the one-time setup token all pass through this type.
//! It prints as `<redacted>` in both `Debug` and `Display`, because the way a
//! secret escapes is a log line somebody added while debugging something else.
//!
//! Its drop overwrites the bytes before the memory goes back to the allocator
//! (`11-console-parity/07-web-service.md`, "The value"). That covers a value the
//! process lets go. It does not keep a value that is still held out of a core
//! dump, which is a policy of the process and not of this type.
//!
//! See `docs/03-config-store-and-api/10-auth-tokens.md`.

use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

/// A value that must not be printed, compared without a timing signal.
///
/// The comparison is constant time over the bytes, so a caller cannot learn a
/// secret one byte at a time from how long a mismatch takes. It is not constant
/// in the **length**: two secrets of different lengths are unequal at once, which
/// leaks a length and nothing else.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// A new random secret, as `bytes` bytes of randomness in hexadecimal.
    ///
    /// From the operating system's generator through `rand`, which is where every
    /// unpredictable value in this server comes from. Hexadecimal rather than
    /// base64 so that a token is one word to a shell, an editor and a log
    /// grep: no padding, no slashes, no case to get wrong.
    ///
    /// The random bytes and the text are wiped from the moment they are made, so an early return
    /// or an unwind leaves no copy, and the text is made at its final size, so no growth frees a
    /// part of it unwiped.
    pub fn generate(bytes: usize) -> Self {
        use rand::Rng as _;

        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut random = Zeroizing::new(vec![0u8; bytes]);
        rand::rng().fill(&mut random[..]);
        let mut text = Zeroizing::new(String::with_capacity(bytes.saturating_mul(2)));
        for byte in random.iter() {
            text.push(char::from(DIGITS[usize::from(byte >> 4)]));
            text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        Self(std::mem::take(&mut *text))
    }

    /// A secret from bytes that were read, such as a file, or `None` where they are not UTF-8.
    ///
    /// The buffer moves into the secret with no copy. Bytes that are not UTF-8 are wiped before
    /// the answer, and nothing of them is in it.
    pub fn from_utf8(mut bytes: Zeroizing<Vec<u8>>) -> Option<Self> {
        match String::from_utf8(std::mem::take(&mut *bytes)) {
            Ok(text) => Some(Self(text)),
            Err(refused) => {
                // Back under the guard, which wipes it at the end of this arm.
                *bytes = refused.into_bytes();
                None
            }
        }
    }

    /// A secret that came from somewhere else, such as a request header.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The value itself.
    ///
    /// Named `expose` rather than `as_str` on purpose: every call site says in one
    /// word that a secret is leaving the type, which is what makes a review of
    /// them possible.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

/// The whole capacity is overwritten, the spare part too, and then the text is empty. Every copy
/// that `Clone` made wipes its own buffer.
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for Secret {}

/// What every formatter prints instead of the value.
pub const REDACTED: &str = "<redacted>";

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(REDACTED)
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(REDACTED)
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for Secret {}

impl From<String> for Secret {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl From<&str> for Secret {
    fn from(text: &str) -> Self {
        Self(text.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Neither formatter prints the value. This is the test that keeps a secret
    /// out of a log line, and the reason the type exists.
    #[test]
    fn a_secret_does_not_print_itself() {
        let secret = Secret::new("the-actual-value");

        assert_eq!(format!("{secret:?}"), REDACTED);
        assert_eq!(format!("{secret}"), REDACTED);
        // Including inside something else that derives `Debug`.
        assert!(!format!("{:?}", Some(secret.clone())).contains("actual"));
        assert!(!format!("{:?}", vec![secret]).contains("actual"));
    }

    /// It is still readable when a caller asks for it in so many words.
    #[test]
    fn expose_is_the_only_way_to_read_one() {
        assert_eq!(Secret::new("value").expose(), "value");
    }

    /// A generated secret is as long as it was asked for, and not the same twice.
    #[test]
    fn a_generated_secret_is_random() {
        let first = Secret::generate(32);
        let second = Secret::generate(32);

        assert_eq!(first.len(), 64, "32 bytes is 64 hexadecimal characters");
        assert_ne!(first, second);
        assert!(first.expose().chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// UTF-8 makes a secret, and bytes that are not UTF-8 make none.
    /// Break: return a lossy string for the bytes that are not UTF-8.
    #[test]
    fn a_secret_from_bytes_takes_utf8_alone() {
        let made = Secret::from_utf8(Zeroizing::new("pässword".as_bytes().to_vec()));
        assert_eq!(made.as_ref().map(Secret::expose), Some("pässword"));
        assert!(Secret::from_utf8(Zeroizing::new(vec![b'a', 0xff, b'b'])).is_none());
        assert!(Secret::from_utf8(Zeroizing::new(vec![0xc3])).is_none());
    }

    /// Equality is by value, and a difference in length is not equal.
    #[test]
    fn secrets_compare_by_value() {
        assert_eq!(Secret::new("abc"), Secret::new("abc"));
        assert_ne!(Secret::new("abc"), Secret::new("abd"));
        assert_ne!(Secret::new("abc"), Secret::new("abcd"));
    }
}
