//! Base64 of a private key (RFC 4648 section 4), into buffers that are wiped and never grow. The
//! decoder keeps the last octets of a key on the stack for a moment, and nothing wipes that.

use base64::engine::general_purpose::STANDARD;
use base64::{DecodeSliceError, Engine as _};
use zeroize::Zeroizing;

use crate::pkcs8::Pkcs8;

/// The most characters of the base64 of a key.
pub(crate) const MAX_TEXT: usize = Pkcs8::MAX_OCTETS.div_ceil(3) * 4;

/// The length of the base64 of `length` octets, with its padding.
pub(crate) const fn encoded_len(length: usize) -> usize {
    length.div_ceil(3) * 4
}

/// Why a text gives no key. Neither holds anything of the text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Undecoded {
    Malformed,
    TooLong,
}

/// The key that `text` holds: whole groups with their padding and no other octet, and at most
/// [`Pkcs8::MAX_OCTETS`].
///
/// The error of the decoder names a character of the text and its place, so it ends here.
pub(crate) fn decode(text: &[u8]) -> Result<Pkcs8, Undecoded> {
    if text.len() > MAX_TEXT {
        return Err(Undecoded::TooLong);
    }
    // Three lengths have a text of this many characters, so the buffer is what holds the bound.
    let room = base64::decoded_len_estimate(text.len()).min(Pkcs8::MAX_OCTETS);
    let mut octets = Zeroizing::new(vec![0; room]);
    let length = STANDARD
        .decode_slice(text, &mut octets[..])
        .map_err(|error| match error {
            DecodeSliceError::OutputSliceTooSmall => Undecoded::TooLong,
            DecodeSliceError::DecodeError(_) => Undecoded::Malformed,
        })?;
    octets.truncate(length);
    Ok(Pkcs8::new(octets))
}

/// Writes the base64 of `octets` at the end of `out`, whose capacity holds it.
pub(crate) fn encode(octets: &[u8], out: &mut Zeroizing<Vec<u8>>) {
    let start = out.len();
    out.resize(start + encoded_len(octets.len()), 0);
    // The room is the exact length, so the encoder never refuses it. If it did, the text is cut
    // here and no reader takes the file.
    let written = STANDARD
        .encode_slice(octets, &mut out[start..])
        .unwrap_or(0);
    out.truncate(start + written);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn text(octets: usize) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(encoded_len(octets)));
        encode(&vec![0xA5; octets], &mut out);
        out
    }

    /// 4096 and 4097 octets have a text of one length. Break: judge the length of the text alone.
    #[test]
    fn the_bound_is_on_the_decoded_octets() {
        assert_eq!(text(4096).len(), text(4097).len());
        assert_eq!(decode(&text(4096)).unwrap().octets(), vec![0xA5; 4096]);
        for long in [4097, 4098, 4099] {
            assert_eq!(decode(&text(long)).err(), Some(Undecoded::TooLong));
        }
    }

    /// Break: an engine that takes a text with no padding, or with bits after the last octet.
    #[test]
    fn another_spelling_is_refused() {
        assert_eq!(decode(b"Zg==").unwrap().octets(), b"f");
        for refused in ["Zg", "Zg=", "Zh==", "Z===", "Zg==\n", " Zg==", "Zm9v!mFy"] {
            assert_eq!(
                decode(refused.as_bytes()).err(),
                Some(Undecoded::Malformed),
                "{refused:?}"
            );
        }
    }

    /// The buffer of a key and of a text is the first one. Break: a `Vec` with no capacity.
    #[test]
    fn a_buffer_keeps_its_first_allocation() {
        let mut out = Zeroizing::new(Vec::with_capacity(encoded_len(100)));
        let (at, capacity) = (out.as_ptr(), out.capacity());
        encode(&[7; 100], &mut out);
        assert_eq!((out.as_ptr(), out.capacity()), (at, capacity));
    }
}
