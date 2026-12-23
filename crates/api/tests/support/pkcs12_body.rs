//! The oracle of the fuzz target `pkcs12_body`: what `api::node_pkcs12::body::read`, the reader of
//! the body of `PUT /api/node/pkcs12`, must give for any bytes, read here again with a second
//! reader of `serde_json`. The target and `tests/regressions/pkcs12_body.rs` share this file, so a
//! replay under `cargo test` checks what the fuzzer checks.
//!
//! The bytes read exactly where they are one JSON value with whitespace alone after it, that value
//! is an object, and the object has the two members `file` and `password`, in either order, each a
//! string, each once, and no other. Then `read` gives both strings, byte for byte. A duplicate
//! member counts as a second member: this reader keeps each member, where a `serde_json::Map`
//! keeps the last.
//!
//! The reader refuses a path past 4,096 bytes or a password past 1,024 as too long, and names the
//! member, as soon as its text passes the bound. So it names the first member, in the order of the
//! body, whose text passes its bound before the first fault of the body, also where the rest of
//! the body is not the object. [`first_long`] finds that member: it walks the members of the part
//! of the body before the place where the second reader found its first fault, and counts the
//! bytes of each text as the escapes decode. The reader checks that a text is UTF-8 when the text
//! ends, so a byte that is not UTF-8 inside the text that passes its bound is no fault before the
//! bound: the walk takes the place of the first fault of the body with each byte past ASCII read as
//! the letter `z`, and a fault of the true body counts only where it comes before the opening quote of
//! that text. Every other body that the second reader refuses is refused as unreadable.
//!
//! No answer holds a byte of the input that the route does not take: a refusal prints as its name
//! alone, and a body that reads prints its path and `<redacted>` in place of the password.

use std::fmt;

use api::node_pkcs12::body::Unread;
use serde::de::{Deserializer as _, MapAccess, Visitor};

/// The longest path that the reader takes, in bytes.
pub const FILE_LONGEST: usize = 4096;
/// The longest password that the reader takes, in bytes: the longest secret of the node.
pub const PASSWORD_LONGEST: usize = 1024;

/// Each member of an object, in order, duplicates kept. A value of any other kind is an error of
/// the visitor, so it reads as no body.
struct Members;

impl<'de> Visitor<'de> for Members {
    type Value = Vec<(String, serde_json::Value)>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut members = Vec::new();
        while let Some(member) = map.next_entry::<String, serde_json::Value>()? {
            members.push(member);
        }
        Ok(members)
    }
}

/// The members of the second reader, or the place of its first fault: the bytes before that place
/// are a part of a body with no fault.
fn reference(bytes: &[u8]) -> Result<Vec<(String, serde_json::Value)>, usize> {
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let read = reader.deserialize_map(Members).and_then(|members| {
        reader.end()?;
        Ok(members)
    });
    read.map_err(|error| match error.is_eof() {
        true => bytes.len(),
        // `serde_json` counts the column from 1 at the byte of the fault, so the fault is the byte
        // before the place that line and column name. An error with no place is at the start.
        false => {
            let line_start = match error.line() {
                0 => return 0,
                1 => 0,
                line => bytes
                    .iter()
                    .enumerate()
                    .filter(|(_, byte)| **byte == b'\n')
                    .nth(line - 2)
                    .map_or(bytes.len(), |(at, _)| at + 1),
            };
            (line_start + error.column())
                .saturating_sub(1)
                .min(bytes.len())
        }
    })
}

/// The path and the password of `members`, where they are the two strings and nothing else.
fn two(members: &[(String, serde_json::Value)]) -> Option<(String, String)> {
    let (mut file, mut password) = (None, None);
    for (name, value) in members {
        let serde_json::Value::String(value) = value else {
            return None;
        };
        let slot = match name.as_str() {
            "file" => &mut file,
            "password" => &mut password,
            _ => return None,
        };
        if slot.replace(value.clone()).is_some() {
            return None;
        }
    }
    Some((file?, password?))
}

/// The refusal of the first member of `part` whose text passes its bound, and the place of the
/// opening quote of that text, where every byte of `part` holds no fault. The walk stops at a
/// member that the reader refuses by its name or its kind: one of another name, a second one of a
/// name, or a value that is not a string.
pub fn first_long(part: &[u8]) -> Option<(Unread, usize)> {
    let blank = |mut at: usize| {
        while matches!(part.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            at += 1;
        }
        at
    };
    let mut at = blank(0);
    if part.get(at) != Some(&b'{') {
        return None;
    }
    at = blank(at + 1);
    let (mut file, mut password) = (false, false);
    loop {
        let end = name_end(part, at)?;
        let name: String = serde_json::from_slice(&part[at..end]).ok()?;
        at = blank(end);
        if part.get(at) != Some(&b':') {
            return None;
        }
        at = blank(at + 1);
        let (seen, bound, refusal) = match name.as_str() {
            "file" => (&mut file, FILE_LONGEST, Unread::FileTooLong),
            "password" => (&mut password, PASSWORD_LONGEST, Unread::PasswordTooLong),
            _ => return None,
        };
        if std::mem::replace(seen, true) {
            return None;
        }
        match measure(part, at, bound)? {
            Measure::Passes => return Some((refusal, at)),
            Measure::Within(end) => at = blank(end),
        }
        if part.get(at) != Some(&b',') {
            return None;
        }
        at = blank(at + 1);
    }
}

/// The place right past the closing quote of the name whose opening quote is at `at`.
fn name_end(part: &[u8], at: usize) -> Option<usize> {
    if part.get(at) != Some(&b'"') {
        return None;
    }
    let mut place = at + 1;
    loop {
        match part.get(place)? {
            b'"' => return Some(place + 1),
            b'\\' => place += 2,
            _ => place += 1,
        }
    }
}

/// What the walk learns of the text of a member.
enum Measure {
    /// Its text passes the bound.
    Passes,
    /// Its text is within the bound, and the place right past its closing quote.
    Within(usize),
}

/// The text whose opening quote is at `at`, counted as its escapes decode, piece by piece as the
/// reader takes them: a byte, an escape of one byte, or `\u` with its four digits, a surrogate pair
/// as one character. `None` where the text is cut before the bound is passed, or holds a piece
/// that is no piece of JSON.
fn measure(part: &[u8], at: usize, bound: usize) -> Option<Measure> {
    if part.get(at) != Some(&b'"') {
        return None;
    }
    let digits = |place: usize| {
        let text = std::str::from_utf8(part.get(place..place + 4)?).ok()?;
        u32::from_str_radix(text, 16).ok()
    };
    let (mut length, mut place) = (0, at + 1);
    loop {
        let (bytes, next) = match *part.get(place)? {
            b'"' => return Some(Measure::Within(place + 1)),
            b'\\' => match *part.get(place + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => (1, place + 2),
                b'u' => match digits(place + 2)? {
                    0xd800..=0xdbff => {
                        let low = match part.get(place + 6..place + 8)? {
                            b"\\u" => digits(place + 8)?,
                            _ => return None,
                        };
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return None;
                        }
                        (4, place + 12)
                    }
                    0xdc00..=0xdfff => return None,
                    code => (char::from_u32(code)?.len_utf8(), place + 6),
                },
                _ => return None,
            },
            0x00..=0x1f => return None,
            _ => (1, place + 1),
        };
        if length + bytes > bound {
            return Some(Measure::Passes);
        }
        length += bytes;
        place = next;
    }
}

/// What `read` must give for `bytes`: the path and the password, or the refusal. An error names a
/// case where the two halves of the oracle disagree, never the bytes.
pub fn wanted(bytes: &[u8]) -> Result<Result<(String, String), Unread>, String> {
    let (read, fault) = match reference(bytes) {
        Ok(members) => (two(&members), bytes.len()),
        Err(fault) => (None, fault),
    };
    let ascii: Vec<u8> = bytes
        .iter()
        // `z` is no hex digit and no letter of a word of JSON, so each place where a byte past ASCII
        // is a fault, as a digit of `\\u` or out of a string, is still one.
        .map(|byte| if byte.is_ascii() { *byte } else { b'z' })
        .collect();
    let clean = reference(&ascii).map_or_else(|fault| fault, |_| ascii.len());
    let long = first_long(&ascii[..clean])
        .filter(|(_, text)| fault > *text)
        .map(|(refusal, _)| refusal);
    match (long, read) {
        // Where both are long, the walk names the first. The one that it names is long.
        (Some(refusal), Some((file, password)))
            if match refusal {
                Unread::FileTooLong => file.len() > FILE_LONGEST,
                Unread::PasswordTooLong => password.len() > PASSWORD_LONGEST,
                Unread::Unreadable => false,
            } =>
        {
            Ok(Err(refusal))
        }
        (Some(refusal), None) => Ok(Err(refusal)),
        (None, Some((file, password)))
            if file.len() <= FILE_LONGEST && password.len() <= PASSWORD_LONGEST =>
        {
            Ok(Ok((file, password)))
        }
        (None, None) => Ok(Err(Unread::Unreadable)),
        (Some(_), Some(_)) => Err(String::from(
            "the walk names a long member that the second reader holds within its bound",
        )),
        (None, Some(_)) => Err(String::from(
            "the second reader holds a long member that the walk does not find",
        )),
    }
}

/// Where the answer of `read` holds a byte of the input that the route does not take. An error
/// names the case, never the bytes.
pub fn holds_nothing(
    read: &Result<api::node_pkcs12::body::Body, api::node_pkcs12::body::Unread>,
) -> Result<(), String> {
    match read {
        Ok(body) => {
            let shown = format!("{body:?}");
            let wanted = format!("Body {{ file: {:?}, password: <redacted> }}", body.file);
            match shown == wanted {
                true => Ok(()),
                false => Err(String::from("a body that reads prints more than its path")),
            }
        }
        Err(unread) => match format!("{unread:?}").as_str() {
            "Unreadable" | "PasswordTooLong" | "FileTooLong" => Ok(()),
            _ => Err(String::from("a refusal prints more than its name")),
        },
    }
}

/// `read` on `bytes` against [`wanted`] and [`holds_nothing`]. An error names the case and the
/// refusals, never the bytes.
pub fn check(bytes: &[u8]) -> Result<(), String> {
    let read = api::node_pkcs12::body::read(bytes);
    holds_nothing(&read)?;
    let read = read.map(|body| (body.file.clone(), body.password.expose().to_owned()));
    match (wanted(bytes)?, read) {
        (Ok(wanted), Ok(read)) if wanted == read => Ok(()),
        (Ok(_), Ok(_)) => Err(String::from(
            "a member read to another string than the second reader's",
        )),
        (Ok(_), Err(refusal)) => Err(format!(
            "a body of the two strings within their bounds was refused as {refusal:?}"
        )),
        (Err(refusal), Ok(_)) => Err(format!("a body to refuse as {refusal:?} was read")),
        (Err(wanted), Err(refusal)) if wanted == refusal => Ok(()),
        (Err(wanted), Err(refusal)) => Err(format!(
            "a body to refuse as {wanted:?} was refused as {refusal:?}"
        )),
    }
}
