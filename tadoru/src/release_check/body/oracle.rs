//! The oracle of the fuzz target `feed_page` and of its replay under `cargo test`: what
//! [`page`] must answer for any bytes, held against a second reader.
//!
//! It names its items through `super`, which is `body` under `cargo test` and the root of the fuzz
//! target there. The bounds below are the ones that `09-update-check.md` states, and not the
//! constants of the reader, so a change of a constant fails here.
//!
//! The second reader takes the body as an array of raw elements with `serde_json`, and each
//! element as a list of its members, which keeps a member that comes twice. The reader of the
//! check keeps no list of members, and reads a duplicate as a skipped entry.

use std::fmt;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;
use serde_json::value::RawValue;
use tadoru_core::{Release, ReleaseFlags};

use super::{Page, Reason, page};

/// The most elements that a page holds.
const ELEMENTS: usize = 30;
/// The deepest nesting that a page holds.
const NESTING: usize = 32;

/// What [`check`] found: the versions that the reader gave, in order, or `None` where it refused
/// the body.
pub(super) type Found = Option<Vec<String>>;

/// Holds the rules of the reader against `bytes`.
///
/// - It never panics (the fuzzer finds a panic by itself).
/// - A refusal is of the reason `body`, and its message holds a kind of failure and numbers
///   alone, never a byte of the input.
/// - A body that is an array of at most 30 elements, nested at most 32 deep, is never refused.
/// - A body that is no array, or more than 30 elements, or deeper than 32, is always refused.
/// - The page counts every element, and holds the releases of the first 30 that read: an object
///   with one `tag_name` that is a string of the grammar, one `draft` and one `prerelease` that
///   are booleans, whatever else it holds.
///
/// # Errors
///
/// The rule that failed, in words.
pub(super) fn check(bytes: &[u8]) -> Result<Found, String> {
    let read = page(bytes);
    let reference = serde_json::from_slice::<Vec<Box<RawValue>>>(bytes);
    match (read, reference) {
        (Err(failure), reference) => {
            refusal(failure.reason(), failure.message())?;
            let Ok(elements) = reference else {
                return Ok(None);
            };
            // A refusal of a body that reads as an array needs one of the two bounds.
            let deep = std::str::from_utf8(bytes).is_ok_and(|text| depth(text) > NESTING);
            if elements.len() <= ELEMENTS && !deep {
                return Err(format!(
                    "refused an array of {} elements: {failure}",
                    elements.len()
                ));
            }
            Ok(None)
        }
        (Ok(_), Err(error)) => Err(format!("took a body that is no array: {error}")),
        (Ok(page), Ok(elements)) => {
            if elements.len() > ELEMENTS {
                return Err(format!("took {} elements", elements.len()));
            }
            let deep = std::str::from_utf8(bytes).map_or(0, depth);
            if deep > NESTING {
                return Err(format!("took a body nested {deep} deep"));
            }
            let Page {
                elements: counted,
                releases,
            } = page;
            if counted != elements.len() {
                return Err(format!("counted {counted} of {} elements", elements.len()));
            }
            let wanted: Vec<Release> = elements.iter().filter_map(|raw| release(raw)).collect();
            if releases != wanted {
                return Err(format!(
                    "read {releases:?}, and the second reader {wanted:?}"
                ));
            }
            Ok(Some(
                releases
                    .iter()
                    .map(|release| release.version().to_string())
                    .collect(),
            ))
        }
    }
}

/// The rules of a refusal: its reason, and the words of its message. The message of a failure to
/// read is a kind and a place, and never the text of the error, which can quote the body.
pub(super) fn refusal(reason: Reason, message: &str) -> Result<(), String> {
    if reason != Reason::Body {
        return Err(format!("refused with {reason:?}: {message}"));
    }
    let count = "the page holds ";
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let known = message == "the body nests more than 32 deep"
        || message
            .strip_prefix(count)
            .and_then(|rest| {
                rest.strip_suffix(" elements, and a page of the feed holds at most 30")
            })
            .is_some_and(digits)
        || message
            .strip_prefix("the body is not a JSON array: ")
            .is_some_and(|rest| {
                [
                    "a syntax error",
                    "a value of another type",
                    "an early end",
                    "a failure of the read",
                ]
                .iter()
                .any(|kind| {
                    rest.strip_prefix(kind)
                        .and_then(|rest| rest.strip_prefix(" at line "))
                        .and_then(|rest| rest.split_once(", column "))
                        .is_some_and(|(line, column)| digits(line) && digits(column))
                })
            });
    if known {
        Ok(())
    } else {
        Err(format!(
            "a message of a form that holds the input: {message:?}"
        ))
    }
}

/// The release of one element, as the second reader reads it, or `None` where it is skipped.
fn release(raw: &RawValue) -> Option<Release> {
    let Members(members) = serde_json::from_str(raw.get()).ok()?;
    let mut slots = [None, None, None];
    for (key, value) in &members {
        let slot = ["tag_name", "draft", "prerelease"]
            .iter()
            .position(|name| name == key);
        if let Some(slot) = slot {
            if slots[slot].is_some() {
                return None;
            }
            // A value that does not read, such as a number out of range, is of another type.
            slots[slot] = Some(serde_json::from_str::<Value>(value.get()).ok());
        }
    }
    let [Some(Some(tag)), Some(Some(draft)), Some(Some(prerelease))] = slots else {
        return None;
    };
    Release::new(
        tag.as_str()?,
        ReleaseFlags {
            draft: draft.as_bool()?,
            prerelease: prerelease.as_bool()?,
        },
    )
    .ok()
}

/// The members of an object, in order, with a member that comes twice kept twice.
struct Members(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Members;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(Object)
    }
}

/// The nesting of the arrays and objects of `text`, which `serde_json` has read as one value
/// already, counted down to [`NESTING`] + 1 and no further. It walks raw values, so a number out
/// of range or a lone surrogate in a string, which a value would not read, takes no part.
pub(super) fn depth(text: &str) -> usize {
    nesting(text, 0)
}

fn nesting(text: &str, level: usize) -> usize {
    if level > NESTING {
        return level;
    }
    let inner: Vec<&RawValue> = if let Ok(items) = serde_json::from_str::<Vec<&RawValue>>(text) {
        items
    } else if let Ok(Values(values)) = serde_json::from_str::<Values<'_>>(text) {
        values
    } else if text.starts_with('{') {
        // An object that a key which `serde_json` does not read, such as a lone surrogate, breaks:
        // its depth is counted on the text.
        return (level + scan(text)).min(NESTING + 1).max(level);
    } else {
        return level;
    };
    inner
        .into_iter()
        .map(|raw| nesting(raw.get(), level + 1))
        .max()
        .unwrap_or(level + 1)
}

/// The deepest nesting of the brackets of `text`, outside its strings.
fn scan(text: &str) -> usize {
    let (mut now, mut deepest, mut in_string, mut escaped) = (0usize, 0usize, false, false);
    for byte in text.bytes() {
        match (in_string, escaped, byte) {
            (true, true, _) => escaped = false,
            (true, false, b'\\') => escaped = true,
            (true, false, b'"') => in_string = false,
            (true, false, _) => {}
            (false, _, b'"') => in_string = true,
            (false, _, b'[' | b'{') => {
                now += 1;
                deepest = deepest.max(now);
            }
            (false, _, b']' | b'}') => now = now.saturating_sub(1),
            (false, _, _) => {}
        }
    }
    deepest
}

/// The values of an object, with their keys skipped.
struct Values<'a>(Vec<&'a RawValue>);

impl<'de> Deserialize<'de> for Values<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Values<'de>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Values<'de>, A::Error> {
                let mut values = Vec::new();
                while let Some((IgnoredAny, raw)) = map.next_entry::<IgnoredAny, &RawValue>()? {
                    values.push(raw);
                }
                Ok(Values(values))
            }
        }
        deserializer.deserialize_map(Object)
    }
}
