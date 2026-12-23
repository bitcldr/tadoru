//! The reader of the body of `PUT /api/node/secrets/{name}`: one JSON object with one member,
//! `value`, whose value is a string.
//!
//! The body is read by hand, so the value is decoded once, into a buffer that is wiped at its drop
//! and moves into a [`Secret`]: no buffer of `serde_json` holds a copy of it. A body that is not an
//! object, such as `["value"]`, is refused. A refusal holds nothing of the input: no text of a
//! parser error is made, since such an error can repeat a member name or a string of the input.

use tadoru_core::{NodeSecret, Secret};

use crate::secret_decode::{Undecoded, decode};

/// The longest name of a member that the reader takes.
const NAME_LONGEST: usize = 16;

/// Why a body did not read. Neither holds a byte of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// The body is not `{"value": "<the secret>"}`.
    Unreadable,
    /// The value is longer than a secret of the node can be.
    TooLong,
}

/// The value of a body that reads, before the rule of a value (`NodeSecret::check`).
pub fn read(input: &[u8]) -> Result<Secret, Unread> {
    let mut place = blank(input, 0);
    expect(input, place, b'{')?;
    place = blank(input, place + 1);
    let (name, next) = decode(input, place, NAME_LONGEST).map_err(|_| Unread::Unreadable)?;
    if name.as_slice() != b"value" {
        return Err(Unread::Unreadable);
    }
    place = blank(input, next);
    expect(input, place, b':')?;
    place = blank(input, place + 1);
    // The text is decoded once, into a buffer that is wiped, and moves into the secret. One byte
    // past the longest secret, so that the rule of a value tells a long one from the rest.
    let (text, next) =
        decode(input, place, NodeSecret::LARGEST + 1).map_err(|undecoded| match undecoded {
            Undecoded::TooLong => Unread::TooLong,
            Undecoded::Malformed => Unread::Unreadable,
        })?;
    let value = Secret::from_utf8(text).ok_or(Unread::Unreadable)?;
    place = blank(input, next);
    expect(input, place, b'}')?;
    if blank(input, place + 1) != input.len() {
        return Err(Unread::Unreadable);
    }
    Ok(value)
}

/// The place of the first byte at or after `place` that is no blank of JSON.
fn blank(input: &[u8], mut place: usize) -> usize {
    while matches!(input.get(place), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        place += 1;
    }
    place
}

fn expect(input: &[u8], place: usize, byte: u8) -> Result<(), Unread> {
    match input.get(place) == Some(&byte) {
        true => Ok(()),
        false => Err(Unread::Unreadable),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Unread, read};

    /// Each body that is not the object, a value past 1,024 bytes, and text after the object are
    /// refused, the long one apart. Break: take a second member, or read an array.
    #[test]
    fn a_body_that_is_not_the_object_is_refused() {
        for body in [
            &br#"["value"]"#[..],
            br#"{"value":7}"#,
            br#"{"other":"x"}"#,
            br#"{"value":"x","value":"y"}"#,
            br#"{"value":"x","b":"y"}"#,
            br#"{"value":"x"} x"#,
            br#"{"value":"x""#,
            br#"{"a_name_of_17_byte":"x"}"#,
            br#"{"value_and_more_text":"x"}"#,
            br#"{"value":"\ud800"}"#,
            b"",
        ] {
            assert_eq!(read(body), Err(Unread::Unreadable), "{body:?}");
        }
        let long = format!(r#"{{"value":"{}"}}"#, "x".repeat(5000));
        assert_eq!(read(long.as_bytes()), Err(Unread::TooLong));
        let past = format!(r#"{{"value":"{}"}}"#, "x".repeat(1025));
        assert_eq!(read(past.as_bytes()).unwrap().len(), 1025);
        let largest = format!(r#"{{ "value" : "{}" }} "#, "x".repeat(1024));
        assert_eq!(read(largest.as_bytes()).unwrap().len(), 1024);
    }
}
