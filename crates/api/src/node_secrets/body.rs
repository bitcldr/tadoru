//! The reader of the body of `PUT /api/node/secrets/{name}`: one JSON object with one member,
//! `value`, whose value is a string (ADR-343 point 9, review SR-P-001).
//!
//! A visitor of a map alone reads it, so a body that is not an object, such as `["value"]`, never
//! reaches a visitor of a sequence. The value goes into a [`Secret`] at the first copy that this
//! code makes, so a refusal after it drops a buffer that its drop wipes. Every refusal is the one
//! [`Unreadable`], and no error of `serde_json` is ever made into text here: such an error can
//! repeat a member name or a string of the input.

use std::fmt;

use serde::de::{self, Deserializer as _, MapAccess, Visitor};
use tadoru_core::Secret;

/// The body is not `{"value": "<the secret>"}`. It holds nothing of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

/// The value of a body that reads, before the rule of a value (`NodeSecret::check`).
pub fn read(body: &[u8]) -> Result<Secret, Unreadable> {
    let mut reader = serde_json::Deserializer::from_slice(body);
    let value = reader.deserialize_map(Only).map_err(|_| Unreadable)?;
    // Whitespace alone may follow the object.
    reader.end().map_err(|_| Unreadable)?;
    Ok(value)
}

/// The visitor of the object: each key is `value`, once.
struct Only;

impl<'de> Visitor<'de> for Only {
    type Value = Secret;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object with one member, value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Secret, A::Error> {
        let mut found = None;
        while map.next_key::<Key>()?.is_some() {
            if found.is_some() {
                return Err(de::Error::custom("a second member value"));
            }
            found = Some(map.next_value::<Wiped>()?.0);
        }
        found.ok_or_else(|| de::Error::custom("no member value"))
    }
}

/// The one key that a body may hold.
struct Key;

impl<'de> serde::Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(KeyVisitor)
    }
}

struct KeyVisitor;

impl Visitor<'_> for KeyVisitor {
    type Value = Key;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the member value")
    }

    fn visit_str<E: de::Error>(self, key: &str) -> Result<Key, E> {
        // The text of the error names no key: a key can be the secret, sent in the wrong place.
        match key {
            "value" => Ok(Key),
            _ => Err(E::custom("a member other than value")),
        }
    }
}

/// A string, read straight into a [`Secret`].
struct Wiped(Secret);

impl<'de> serde::Deserialize<'de> for Wiped {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_string(WipedVisitor)
    }
}

struct WipedVisitor;

impl Visitor<'_> for WipedVisitor {
    type Value = Wiped;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Wiped, E> {
        Ok(Wiped(Secret::new(value)))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Wiped, E> {
        Ok(Wiped(Secret::from(value)))
    }
}
