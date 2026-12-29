//! The decoder of one JSON string into a buffer that is wiped: the escapes of RFC 8259 section 7,
//! a surrogate pair included, into storage of a fixed size that never grows, so no copy of the
//! decoded text is left in memory that nothing wipes. A route that reads a secret from a body
//! calls it for the string of the secret alone.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use tadoru_core::Secret;
use zeroize::Zeroizing;

/// Why a string did not decode. Neither holds a byte of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Undecoded {
    /// The input is not a JSON string at that place.
    Malformed,
    /// The decoded text is longer than the bound of the caller.
    TooLong,
}

/// The words of the refusal of a member that is no string, and of one that is a string JSON does not have. They hold
/// nothing of the value. The second one begins the error that [`is_malformed`] looks for.
const NOT_A_STRING: &str = "not a string";
const MALFORMED: &str = "malformed string";

/// The member of a body that holds a password, a code or a token: `#[serde(deserialize_with = …)]` on a field.
///
/// serde_json unescapes a string with an escape into a buffer of its own, which it frees unwiped, and a `String`
/// field that is dropped frees its text unwiped too. So this takes the text of the value as it stands in the body
/// and decodes it once, into a buffer that is wiped and moves into the [`Secret`]. It reads only from a body that is
/// whole in memory (`serde_json::from_slice`).
pub(crate) fn secret<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Secret, D::Error> {
    SecretText::deserialize(deserializer).map(|SecretText(secret)| secret)
}

/// [`secret`] for a member that can be left out or be `null`.
pub(crate) fn optional_secret<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Secret>, D::Error> {
    let member = Option::<SecretText>::deserialize(deserializer)?;
    Ok(member.map(|SecretText(secret)| secret))
}

/// The text of a member that is read as [`secret`] reads it, for a field that takes it as its type. An
/// `Option<SecretText>` needs no `default` on its field, so the field can be left out of an object and not of a list.
pub struct SecretText(pub Secret);

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&RawValue>::deserialize(deserializer)?.get().as_bytes();
        // The text is no longer than the value as it stands.
        match decode(raw, 0, raw.len()) {
            Ok((text, _)) => Secret::from_utf8(text)
                .map(Self)
                .ok_or_else(|| D::Error::custom(MALFORMED)),
            // serde_json passes over a string without a look at each escape, such as half of a surrogate pair.
            Err(_) if raw.first() == Some(&b'"') => Err(D::Error::custom(MALFORMED)),
            Err(_) => Err(D::Error::custom(NOT_A_STRING)),
        }
    }
}

/// Whether `error` is of a string that JSON does not have, which answers as a body that is no JSON does. It looks
/// at the start of the words of `error` and makes no copy of them, because the words of another error can hold a
/// value of the body.
pub(crate) fn is_malformed(error: &serde_json::Error) -> bool {
    struct Start(&'static [u8]);
    impl std::fmt::Write for Start {
        fn write_str(&mut self, part: &str) -> std::fmt::Result {
            let length = part.len().min(self.0.len());
            match (
                part.as_bytes().get(..length),
                self.0.split_at_checked(length),
            ) {
                (Some(part), Some((start, rest))) if part == start && !rest.is_empty() => {
                    self.0 = rest;
                    Ok(())
                }
                (Some(part), Some((start, rest))) if part == start => {
                    self.0 = rest;
                    Err(std::fmt::Error)
                }
                _ => Err(std::fmt::Error),
            }
        }
    }
    let mut start = Start(MALFORMED.as_bytes());
    let _stopped = std::fmt::write(&mut start, format_args!("{error}"));
    start.0.is_empty()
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
                        // A part of a password, so it is wiped too.
                        let mut encoded = Zeroizing::new([0u8; 4]);
                        push(
                            &mut text,
                            character.encode_utf8(&mut *encoded).as_bytes(),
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
    use axum::http::HeaderMap;
    use tadoru_core::Secret;

    use super::{Undecoded, decode};
    use crate::problem::{Problem, secret_json_of};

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

    #[derive(serde::Deserialize)]
    struct AsStrings {
        password: String,
        #[serde(default)]
        code: Option<String>,
    }

    #[derive(serde::Deserialize)]
    struct AsSecrets {
        #[serde(deserialize_with = "super::secret")]
        password: Secret,
        #[serde(default, deserialize_with = "super::optional_secret")]
        code: Option<Secret>,
    }

    /// A member that is read as a secret answers as a `String` member does: the same text for a body that reads,
    /// and the same status and words for one that does not. Break: answer half of a surrogate pair with 422, or
    /// take a `null` as a text.
    #[test]
    fn a_secret_member_reads_as_a_string_member_did() {
        let mut json = HeaderMap::new();
        json.insert("content-type", "application/json".parse().unwrap());
        let long = format!(
            r#"{{"password":"{}"}}"#,
            r#"a\n\u00e9\ud83d\ude00"#.repeat(700)
        );
        let bodies = [
            r#"{"password":"plain","code":"123 456"}"#,
            r#"{"password":"\" \\ \/ \b \f \n \r \t \u0000 é \u00e9 \ud83d\ude00","code":null}"#,
            r#"{"password" : "" }"#,
            long.as_str(),
            r#"{"password":null}"#,
            r#"{"password":7}"#,
            r#"{"password":["hunter2"]}"#,
            r#"{"password":{"a":"hunter2"}}"#,
            r#"{"password":"a","code":false}"#,
            r#"{"password":"a","password":"b"}"#,
            r#"{"password":"a","code":"1","code":"2"}"#,
            r#"{"password":"a","code":null,"code":"2"}"#,
            r#"{"code":"1"}"#,
            r#"{"password":"\ud800"}"#,
            r#"{"password":"\ud800 and more"}"#,
            r#"{"password":"\udc00"}"#,
            r#"{"password":"\x"}"#,
            r#"{"password":"\u12"}"#,
            r#"{"password":"a"#,
            r#"{"password":"a","code":"\ud800"}"#,
            "{\"password\":\"a\u{1}\"}",
            r#"{"password":}"#,
        ];
        let answer = |problem: Problem| (problem.status, problem.detail);
        for body in bodies {
            let body = body.as_bytes();
            let strings = secret_json_of::<AsStrings>(&json, body)
                .map(|read| (read.password, read.code))
                .map_err(answer);
            let secrets = secret_json_of::<AsSecrets>(&json, body)
                .map(|read| {
                    let code = read.code.map(|code| code.expose().to_owned());
                    (read.password.expose().to_owned(), code)
                })
                .map_err(answer);
            assert_eq!(secrets, strings, "{}", String::from_utf8_lossy(body));
        }
    }

    /// The values that answer another status than a `String` member did. Each is a value of the wrong type, which the
    /// read of the text passes over whole before it looks at its type: a number that no number type holds is then only
    /// of the wrong type, and a list that is no JSON inside is no JSON.
    #[test]
    fn three_values_of_the_wrong_type_answer_another_status() {
        let mut json = HeaderMap::new();
        json.insert("content-type", "application/json".parse().unwrap());
        let status = |read: Result<(), Problem>| read.err().map(|problem| problem.status);
        let both = |body: &str| {
            let body = body.as_bytes();
            (
                status(secret_json_of::<AsStrings>(&json, body).map(drop)),
                status(secret_json_of::<AsSecrets>(&json, body).map(drop)),
            )
        };
        assert_eq!(both(r#"{"password":1e400}"#), (Some(400), Some(422)));
        assert_eq!(both(r#"{"password":["#), (Some(422), Some(400)));
        assert_eq!(both(r#"{"password":[1,]}"#), (Some(422), Some(400)));
    }
}
