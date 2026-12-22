//! The decoder of one JSON string into a buffer that is wiped: the escapes of RFC 8259 section 7,
//! a surrogate pair included, into storage of a fixed size that never grows, so no copy of the
//! decoded text is left in memory that nothing wipes. A route that reads a secret from a body
//! calls it for the string of the secret alone.

use zeroize::Zeroizing;

/// Why a string did not decode. Neither holds a byte of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Undecoded {
    /// The input is not a JSON string at that place.
    Malformed,
    /// The decoded text is longer than the bound of the caller.
    TooLong,
}

/// Decode the JSON string whose opening quote is at `at` of `input` into a buffer of at most
/// `bound` bytes, allocated once and wiped at its drop. The answer is the text and the place right
/// past its closing quote. The text is UTF-8: a raw byte that is not, a control character, an
/// escape that JSON does not have, and a lone surrogate are refused.
pub(crate) fn decode(
    input: &[u8],
    at: usize,
    bound: usize,
) -> Result<(Zeroizing<Vec<u8>>, usize), Undecoded> {
    if input.get(at) != Some(&b'"') {
        return Err(Undecoded::Malformed);
    }
    let mut text = Zeroizing::new(Vec::with_capacity(bound));
    let mut place = at + 1;
    loop {
        let byte = *input.get(place).ok_or(Undecoded::Malformed)?;
        place += 1;
        match byte {
            b'"' => break,
            b'\\' => {
                let escape = *input.get(place).ok_or(Undecoded::Malformed)?;
                place += 1;
                let simple = match escape {
                    b'"' => Some(b'"'),
                    b'\\' => Some(b'\\'),
                    b'/' => Some(b'/'),
                    b'b' => Some(0x08),
                    b'f' => Some(0x0c),
                    b'n' => Some(b'\n'),
                    b'r' => Some(b'\r'),
                    b't' => Some(b'\t'),
                    b'u' => None,
                    _ => return Err(Undecoded::Malformed),
                };
                match simple {
                    Some(byte) => push(&mut text, &[byte], bound)?,
                    None => {
                        let (character, next) = unicode(input, place)?;
                        place = next;
                        let mut encoded = [0u8; 4];
                        push(
                            &mut text,
                            character.encode_utf8(&mut encoded).as_bytes(),
                            bound,
                        )?;
                    }
                }
            }
            0x00..=0x1f => return Err(Undecoded::Malformed),
            byte => push(&mut text, &[byte], bound)?,
        }
    }
    if std::str::from_utf8(&text).is_err() {
        return Err(Undecoded::Malformed);
    }
    Ok((text, place))
}

/// Add `bytes` to `text`, within `bound`, which its capacity holds, so it never moves.
fn push(text: &mut Zeroizing<Vec<u8>>, bytes: &[u8], bound: usize) -> Result<(), Undecoded> {
    if text.len() + bytes.len() > bound {
        return Err(Undecoded::TooLong);
    }
    text.extend_from_slice(bytes);
    Ok(())
}

/// The character of the escape `\uXXXX` whose four digits start at `place`, a surrogate pair
/// read as one, and the place after it.
fn unicode(input: &[u8], place: usize) -> Result<(char, usize), Undecoded> {
    let first = four(input, place)?;
    let place = place + 4;
    match first {
        0xd800..=0xdbff => {
            if input.get(place..place + 2) != Some(b"\\u") {
                return Err(Undecoded::Malformed);
            }
            let second = four(input, place + 2)?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err(Undecoded::Malformed);
            }
            let code = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
            char::from_u32(code)
                .map(|character| (character, place + 6))
                .ok_or(Undecoded::Malformed)
        }
        0xdc00..=0xdfff => Err(Undecoded::Malformed),
        code => char::from_u32(code)
            .map(|character| (character, place))
            .ok_or(Undecoded::Malformed),
    }
}

/// The four hex digits at `place`.
fn four(input: &[u8], place: usize) -> Result<u32, Undecoded> {
    let digits = input.get(place..place + 4).ok_or(Undecoded::Malformed)?;
    digits.iter().try_fold(0u32, |value, digit| {
        let digit = char::from(*digit)
            .to_digit(16)
            .ok_or(Undecoded::Malformed)?;
        Ok(value * 16 + digit)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Undecoded, decode};

    fn decoded(input: &str) -> Result<String, Undecoded> {
        decode(input.as_bytes(), 0, 64).map(|(text, _)| String::from_utf8(text.to_vec()).unwrap())
    }

    /// Each escape of JSON decodes, a surrogate pair as one character, and the text agrees with
    /// the decoder of `serde_json`. Break: read `\u` as one byte.
    #[test]
    fn each_escape_decodes_as_json_reads_it() {
        for input in [
            r#""plain""#,
            r#""a\"b\\c\/d""#,
            r#""\b\f\n\r\t""#,
            r#""\u00e9t\u00C9""#,
            r#""\ud83d\ude00!""#,
            "\"caf\u{e9}\"",
        ] {
            let ours = decoded(input).unwrap();
            let theirs: String = serde_json::from_str(input).unwrap();
            assert_eq!(ours, theirs, "{input}");
        }
    }

    /// A lone surrogate, a raw control character, an unknown escape, a string with no end, and a
    /// text past the bound are refused. Break: take a lone low surrogate.
    #[test]
    fn a_string_that_is_not_one_is_refused() {
        for input in [
            r#""\udc00""#,
            r#""\ud800x""#,
            "\"a\u{1}\"",
            r#""\q""#,
            r#""open"#,
        ] {
            assert_eq!(decoded(input), Err(Undecoded::Malformed), "{input:?}");
        }
        assert_eq!(
            decoded(&format!("\"{}\"", "x".repeat(65))),
            Err(Undecoded::TooLong)
        );
        assert!(decoded(&format!("\"{}\"", "x".repeat(64))).is_ok());
    }

    /// The buffer never grows past its first allocation. Break: allocate with no capacity.
    #[test]
    fn the_buffer_keeps_its_first_allocation() {
        let input = format!("\"{}\"", "\\u00e9".repeat(32));
        let (text, _) = decode(input.as_bytes(), 0, 64).unwrap();
        assert_eq!(text.len(), 64);
        assert_eq!(text.capacity(), 64);
    }
}
