//! A private key that a person brings.

use std::io;

use zeroize::Zeroizing;

use crate::base64::{self, Undecoded};
use crate::error::ImportError;
use crate::input;
use crate::key::{KeyRole, SigningAlgorithm, SigningKey};
use crate::key_file::{RolloverState, StoredKey};
use crate::pkcs8::Pkcs8;

/// The first octet of a DER file, a SEQUENCE. No PEM file starts with it.
const SEQUENCE: u8 = 0x30;

const LINE_ENDS: &[u8] = b"\r\n";

const BEGIN: &[u8] = b"-----BEGIN ";
const DASHES: &[u8] = b"-----";
const END: &[u8] = b"-----END PRIVATE KEY-----";

/// A PKCS #8 file with no encryption, in PEM (RFC 7468) or DER, that nothing loaded yet.
pub struct Import(Pkcs8);

impl Import {
    /// The longest input. The PEM form of the longest key fits in it.
    pub const MAX_OCTETS: usize = 8 * 1024;

    /// Reads one key up to the end of `from`. PEM is one block `PRIVATE KEY`, with nothing but
    /// white space around it.
    ///
    /// The buffer of the input is wiped. A buffer that `from` has of its own is not, and
    /// `std::io::stdin` has one.
    pub fn read_from(from: &mut dyn io::Read) -> Result<Self, ImportError> {
        let octets = input::read(from, Self::MAX_OCTETS).map_err(ImportError::Unread)?;
        if octets.len() > Self::MAX_OCTETS {
            return Err(ImportError::TooLarge);
        }
        if octets.first() == Some(&SEQUENCE) {
            return match octets.len() > Pkcs8::MAX_OCTETS {
                true => Err(ImportError::TooLarge),
                false => Ok(Self(Pkcs8::new(octets))),
            };
        }
        pem(&octets).map(Self)
    }

    /// Loads the key, once, as a key of `algorithm`. The crypto library does not say why it refuses
    /// one, so a key of another algorithm gets the same error as each other.
    pub fn key(
        self,
        algorithm: SigningAlgorithm,
        role: KeyRole,
        state: RolloverState,
    ) -> Result<StoredKey, ImportError> {
        let key = SigningKey::from_pkcs8(algorithm, role, &self.0).map_err(ImportError::Key)?;
        Ok(StoredKey::of(key, self.0, state))
    }
}

/// The key of the one block that `text` is.
fn pem(text: &[u8]) -> Result<Pkcs8, ImportError> {
    let rest = text
        .trim_ascii()
        .strip_prefix(BEGIN)
        .ok_or(ImportError::NotAKey)?;
    let (label, rest) = split(rest, DASHES).ok_or(ImportError::NotAKey)?;
    match label {
        b"PRIVATE KEY" => {}
        _ if label.iter().any(|octet| LINE_ENDS.contains(octet)) => {
            return Err(ImportError::NotAKey);
        }
        b"ENCRYPTED PRIVATE KEY" => return Err(ImportError::Encrypted),
        _ => return Err(ImportError::OtherForm),
    }
    let (body, after) = split(rest, END).ok_or(ImportError::NotAKey)?;
    if !after.is_empty() {
        return Err(ImportError::MoreThanOne);
    }
    // A line ends with CR, LF or both, and blanks can follow the label (RFC 7468 section 3).
    let first = body.iter().find(|octet| !b" \t".contains(octet));
    if ![first, body.last()]
        .iter()
        .all(|octet| octet.is_some_and(|octet| LINE_ENDS.contains(octet)))
    {
        return Err(ImportError::NotAKey);
    }
    let mut squeezed = Zeroizing::new(Vec::with_capacity(body.len()));
    squeezed.extend(body.iter().filter(|octet| !octet.is_ascii_whitespace()));
    base64::decode(&squeezed).map_err(|error| match error {
        Undecoded::Malformed => ImportError::NotAKey,
        Undecoded::TooLong => ImportError::TooLarge,
    })
}

/// What is before the first `at` in `text`, and what is after it.
fn split<'a>(text: &'a [u8], at: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let place = text.windows(at.len()).position(|window| window == at)?;
    Some((&text[..place], &text[place + at.len()..]))
}
