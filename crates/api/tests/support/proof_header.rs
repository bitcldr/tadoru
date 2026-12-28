//! The oracle of the fuzz target `proof_header`: which values of the header `Tadoru-Proof`
//! `api::proof_header::read` must read, by a second reader. The target and
//! `tests/regressions/proof_header.rs` share this file, so a replay under `cargo test` checks what the fuzzer
//! checks.
//!
//! A value reads where it has 8,192 octets at most and is base64url with no padding and no loose bits, and what
//! it decodes to is one JSON object. The object has `password` with a text, and it can have `code` with a text or
//! `null`. It has each once and no other member. A refusal holds nothing of the value: its type has no field.

use std::fmt;

use serde::de::{Deserializer as _, MapAccess, Visitor};

/// The value of an input. Where the first octet is odd, the rest is the JSON, so that the fuzzer gets past the
/// base64. Else the rest is the value itself.
pub fn value(data: &[u8]) -> Option<Vec<u8>> {
    let (&control, rest) = data.split_first()?;
    Some(match control & 1 {
        1 => encode(rest),
        _ => rest.to_vec(),
    })
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode(octets: &[u8]) -> Vec<u8> {
    let mut text = Vec::new();
    for part in octets.chunks(3) {
        let at = |index: usize| u32::from(part.get(index).copied().unwrap_or(0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for place in 0..=part.len() {
            let six = bits >> (18 - 6 * place) & 63;
            text.push(ALPHABET[six as usize]);
        }
    }
    text
}

fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let (mut octets, mut bits, mut count) = (Vec::new(), 0u32, 0);
    for letter in text {
        let six = ALPHABET.iter().position(|one| one == letter)?;
        bits = bits << 6 | u32::try_from(six).ok()?;
        count += 6;
        if count >= 8 {
            count -= 8;
            octets.push(u8::try_from(bits >> count).ok()?);
            bits &= (1 << count) - 1;
        }
    }
    // Six loose bits are a letter of their own, and a bit that is set says something that nobody reads.
    (count < 6 && bits == 0).then_some(octets)
}

struct Members;

impl<'de> Visitor<'de> for Members {
    type Value = Vec<(String, serde_json::Value)>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut members = Vec::new();
        while let Some(member) = map.next_entry()? {
            members.push(member);
        }
        Ok(members)
    }
}

/// Whether the value must read.
pub fn expected(value: &[u8]) -> bool {
    if value.len() > 8192 {
        return false;
    }
    let Some(json) = decode(value) else {
        return false;
    };
    let mut reader = serde_json::Deserializer::from_slice(&json);
    let Ok(members) = reader.deserialize_map(Members) else {
        return false;
    };
    if reader.end().is_err() {
        return false;
    }
    let (mut passwords, mut codes) = (0, 0);
    for (name, value) in &members {
        match (name.as_str(), value) {
            ("password", serde_json::Value::String(_)) => passwords += 1,
            ("code", serde_json::Value::String(_) | serde_json::Value::Null) => codes += 1,
            _ => return false,
        }
    }
    passwords == 1 && codes <= 1
}

/// `read` on the input against [`expected`].
pub fn check(data: &[u8]) -> Result<(), String> {
    let Some(value) = value(data) else {
        return Ok(());
    };
    let (got, wanted) = (api::proof_header::read(&value).is_ok(), expected(&value));
    match got == wanted {
        true => Ok(()),
        false => Err(format!(
            "the value reads: {got}, and the second reader says {wanted}"
        )),
    }
}
