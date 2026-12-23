//! The oracle of the fuzz target `secret_body`: what `api::node_secrets::body::read` and
//! `api::tsig_keys::body::read` must give for any bytes, read here again with a second reader of
//! `serde_json`. The target and `tests/regressions/secret_body.rs` share this file, so a replay
//! under `cargo test` checks what the fuzzer checks.
//!
//! The bytes read, as `read` reads them, exactly where they are one JSON value with whitespace
//! alone after it, that value is an object, the object has one member and no other, its name is
//! `value`, and its value is a string. Then `read` gives that string, byte for byte. In every other
//! case `read` refuses, with the one `Unreadable` that holds nothing of the input. A duplicate
//! member counts as a second member: this reader keeps each member, where a `serde_json::Map`
//! keeps the last.
//!
//! The body of a new TSIG key reads where the value is an object of string members alone, each
//! named `name`, `algorithm`, `secret_base64` or `secret_text`, each at most once, with `name`.
//! Then each member reads to its string, byte for byte.

use std::fmt;

use serde::de::{Deserializer as _, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// What the second reader saw at the top of the input.
enum Top {
    /// An object, with each member in order, duplicates kept.
    Object(Vec<(String, serde_json::Value)>),
    Other,
}

struct TopVisitor;

impl<'de> Visitor<'de> for TopVisitor {
    type Value = Top;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Top, A::Error> {
        let mut members = Vec::new();
        while let Some(member) = map.next_entry::<String, serde_json::Value>()? {
            members.push(member);
        }
        Ok(Top::Object(members))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Top, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Top::Other)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Top, E> {
        Ok(Top::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Top, E> {
        Ok(Top::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Top, E> {
        Ok(Top::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Top, E> {
        Ok(Top::Other)
    }

    fn visit_str<E>(self, _: &str) -> Result<Top, E> {
        Ok(Top::Other)
    }

    fn visit_unit<E>(self) -> Result<Top, E> {
        Ok(Top::Other)
    }
}

/// The value that `read` must give for `bytes`, or `None` where it must refuse.
pub fn expected(bytes: &[u8]) -> Option<String> {
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let top = reader.deserialize_any(TopVisitor).ok()?;
    reader.end().ok()?;
    match top {
        Top::Object(members) => match members.as_slice() {
            [(name, serde_json::Value::String(value))] if name == "value" => Some(value.clone()),
            _ => None,
        },
        Top::Other => None,
    }
}

/// The four members of a new TSIG key, in the order `name`, `algorithm`, `secret_base64`,
/// `secret_text`.
pub type KeyMembers = [Option<String>; 4];

/// The members that the reader of a new TSIG key must give for `bytes`, or `None` where it must
/// refuse.
pub fn expected_key(bytes: &[u8]) -> Option<KeyMembers> {
    const NAMES: [&str; 4] = ["name", "algorithm", "secret_base64", "secret_text"];
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let top = reader.deserialize_any(TopVisitor).ok()?;
    reader.end().ok()?;
    let Top::Object(members) = top else {
        return None;
    };
    let mut read: KeyMembers = Default::default();
    for (name, value) in members {
        let at = NAMES.iter().position(|known| *known == name)?;
        let serde_json::Value::String(value) = value else {
            return None;
        };
        if read[at].replace(value).is_some() {
            return None;
        }
    }
    read[0].is_some().then_some(read)
}

/// The reader of a new TSIG key on `bytes` against [`expected_key`]. An error names the case,
/// never the bytes.
pub fn check_key(bytes: &[u8]) -> Result<(), String> {
    let read = api::tsig_keys::body::read(bytes).ok().map(|body| {
        [
            Some(String::clone(&body.name)),
            body.algorithm.as_deref().cloned(),
            body.secret_base64.as_deref().cloned(),
            body.secret_text.as_deref().cloned(),
        ]
    });
    match (expected_key(bytes), read) {
        (Some(wanted), Some(read)) if wanted == read => Ok(()),
        (Some(_), Some(_)) => Err(String::from("a member of a key read to another string")),
        (Some(_), None) => Err(String::from("a body of a key that reads was refused")),
        (None, Some(_)) => Err(String::from("a body that is not a body of a key was read")),
        (None, None) => Ok(()),
    }
}

/// Both readers on `bytes`, each against its oracle. An error names the case, never the bytes.
pub fn check(bytes: &[u8]) -> Result<(), String> {
    check_secret(bytes)?;
    check_key(bytes)
}

/// `read` on `bytes` against [`expected`]. An error names the case, never the bytes.
pub fn check_secret(bytes: &[u8]) -> Result<(), String> {
    let read = api::node_secrets::body::read(bytes);
    match (expected(bytes), read) {
        (Some(value), Ok(secret)) if secret.expose() == value => Ok(()),
        (Some(_), Ok(_)) => Err(String::from("the value read is not the string of the body")),
        // A value past one byte over the longest secret is refused as too long, for its rule.
        (Some(value), Err(api::node_secrets::body::Unread::TooLong)) if value.len() > 1025 => {
            Ok(())
        }
        (Some(_), Err(_)) => Err(String::from("a body of one member value was refused")),
        (None, Ok(_)) => Err(String::from("a body that is not one member value was read")),
        (None, Err(api::node_secrets::body::Unread::Unreadable)) => Ok(()),
        // A text past the bound is refused as soon as it passes it, so the rest of the body is not
        // read: a body that is not the object, too, is refused as too long.
        (None, Err(api::node_secrets::body::Unread::TooLong)) if bytes.len() > 1025 => Ok(()),
        (None, Err(api::node_secrets::body::Unread::TooLong)) => Err(String::from(
            "a body that is not one member value was too long, though it is short",
        )),
    }
}
