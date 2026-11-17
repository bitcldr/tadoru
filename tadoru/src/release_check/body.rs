//! The body of a page: its bounded read, and the reader of the releases in it.
//!
//! The reader keeps three fields of each release, `tag_name`, `draft` and `prerelease`, and
//! nothing else. It builds no tree of the body. A scan of the bytes bounds the nesting first,
//! because the skip of a value of `serde_json` has no bound of its own. Then `serde_json` reads
//! the array: each element is a borrowed `RawValue`, which it skips by the grammar alone, with no
//! number turned into a value, so `1e400` in a field that is not read is no failure. Each element
//! is then read again as an object of the three fields (`09-update-check.md`, "The request and
//! the answer", review UF-P-002).

use std::fmt;

use http_body_util::BodyExt as _;
use hyper::body::{Body, Bytes};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use tadoru_core::{Release, ReleaseFlags};

use super::answer::{BODY_MAX, Failure, Reason, too_large};

/// The most elements of a page, which the check asks for with `per_page`.
pub(crate) const PER_PAGE: usize = 30;

/// The deepest nesting of arrays and objects that a page can hold. A release of the feed nests
/// 5 deep: the page, the release, its assets, an asset, and its uploader.
pub(crate) const DEPTH_MAX: usize = 32;

/// The body, read frame by frame, and never past [`BODY_MAX`]: the read stops at the first frame
/// that passes it, and polls no frame after it. A body whose least size is past the bound, which
/// hyper sets from the length that it read, is refused before its first poll (review UF-001).
pub(super) async fn read<B: Body<Data = Bytes> + Unpin>(mut body: B) -> Result<Vec<u8>, Failure> {
    if body.size_hint().lower() > BODY_MAX {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            return Err(Failure::new(
                Reason::Body,
                "the body ended before its end, or broke its framing",
            ));
        };
        let Ok(data) = frame.into_data() else {
            // A frame of trailers, which the check does not read.
            continue;
        };
        let length = u64::try_from(bytes.len().saturating_add(data.len())).unwrap_or(u64::MAX);
        if length > BODY_MAX {
            return Err(too_large());
        }
        bytes.extend_from_slice(&data);
    }
    Ok(bytes)
}

/// What one page gave: the count of its elements, which says whether a next page comes, and the
/// releases whose tag passed the grammar, drafts included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Page {
    pub(super) elements: usize,
    pub(super) releases: Vec<Release>,
}

/// The releases of a body: a JSON array of at most [`PER_PAGE`] elements, nested at most
/// [`DEPTH_MAX`] deep.
///
/// An element that is not an object, that lacks one of the three fields, holds `null` or another
/// type in one, or names one twice, is skipped, and so is a tag outside the grammar. Each skipped
/// element counts in the bound of 30.
pub(super) fn page(bytes: &[u8]) -> Result<Page, Failure> {
    if too_deep(bytes) {
        return Err(Failure::new(
            Reason::Body,
            format!("the body nests more than {DEPTH_MAX} deep"),
        ));
    }
    let elements = serde_json::from_slice::<Elements<'_>>(bytes).map_err(|error| {
        Failure::new(
            Reason::Body,
            format!(
                "the body is not a JSON array: {} at line {}, column {}",
                kind(&error),
                error.line(),
                error.column()
            ),
        )
    })?;
    if elements.count > PER_PAGE {
        return Err(Failure::new(
            Reason::Body,
            format!(
                "the page holds {} elements, and a page of the feed holds at most {PER_PAGE}",
                elements.count
            ),
        ));
    }
    let releases = elements
        .kept
        .iter()
        .filter_map(|raw| serde_json::from_str::<Entry>(raw.get()).ok()?.release())
        .collect();
    Ok(Page {
        elements: elements.count,
        releases,
    })
}

/// The kind of an error of `serde_json`, never its text, which can quote the body.
fn kind(error: &serde_json::Error) -> &'static str {
    match error.classify() {
        serde_json::error::Category::Syntax => "a syntax error",
        serde_json::error::Category::Data => "a value of another type",
        serde_json::error::Category::Eof => "an early end",
        serde_json::error::Category::Io => "a failure of the read",
    }
}

/// Whether the arrays and objects of `bytes` nest past [`DEPTH_MAX`], outside strings. It checks
/// no other part of the grammar: `serde_json` does that next.
fn too_deep(bytes: &[u8]) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &byte in bytes {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                (false, _) => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > DEPTH_MAX {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The elements of the array: the count of all of them, and the first [`PER_PAGE`], unread.
struct Elements<'a> {
    count: usize,
    kept: Vec<&'a RawValue>,
}

impl<'de> Deserialize<'de> for Elements<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Array;
        impl<'de> Visitor<'de> for Array {
            type Value = Elements<'de>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("an array of releases")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut elements = Elements {
                    count: 0,
                    kept: Vec::with_capacity(PER_PAGE),
                };
                while let Some(raw) = seq.next_element::<&'de RawValue>()? {
                    elements.count += 1;
                    if elements.kept.len() < PER_PAGE {
                        elements.kept.push(raw);
                    }
                }
                Ok(elements)
            }
        }
        deserializer.deserialize_seq(Array)
    }
}

/// A field of an element: absent, read, or present and of another type.
#[derive(Debug, Default)]
enum Field<T> {
    #[default]
    Absent,
    Read(T),
    Unread,
}

/// The three fields of an element, and whether one of them came twice.
#[derive(Debug, Default)]
struct Entry {
    tag_name: Field<String>,
    draft: Field<bool>,
    prerelease: Field<bool>,
    twice: bool,
}

impl Entry {
    /// The release of a complete entry whose tag passed the grammar.
    fn release(self) -> Option<Release> {
        let (false, Field::Read(tag), Field::Read(draft), Field::Read(prerelease)) =
            (self.twice, self.tag_name, self.draft, self.prerelease)
        else {
            return None;
        };
        Release::new(&tag, ReleaseFlags { draft, prerelease }).ok()
    }
}

/// The value of `raw` as a `T`, or [`Field::Unread`] where it is of another type.
fn field<T: de::DeserializeOwned>(slot: &mut Field<T>, twice: &mut bool, raw: &RawValue) {
    if !matches!(slot, Field::Absent) {
        *twice = true;
    }
    *slot = match serde_json::from_str::<T>(raw.get()) {
        Ok(value) => Field::Read(value),
        Err(_) => Field::Unread,
    };
}

/// A key of an element: one of the three fields, or any other, which is skipped.
enum Key {
    TagName,
    Draft,
    Prerelease,
    Other,
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Name;
        impl Visitor<'_> for Name {
            type Value = Key;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a key")
            }

            fn visit_str<E: de::Error>(self, key: &str) -> Result<Key, E> {
                Ok(match key {
                    "tag_name" => Key::TagName,
                    "draft" => Key::Draft,
                    "prerelease" => Key::Prerelease,
                    _ => Key::Other,
                })
            }
        }
        deserializer.deserialize_identifier(Name)
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Entry;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a release")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entry, A::Error> {
                let mut entry = Entry::default();
                while let Some(key) = map.next_key::<Key>()? {
                    match key {
                        Key::TagName => {
                            let raw = map.next_value::<&RawValue>()?;
                            field(&mut entry.tag_name, &mut entry.twice, raw);
                        }
                        Key::Draft => {
                            let raw = map.next_value::<&RawValue>()?;
                            field(&mut entry.draft, &mut entry.twice, raw);
                        }
                        Key::Prerelease => {
                            let raw = map.next_value::<&RawValue>()?;
                            field(&mut entry.prerelease, &mut entry.twice, raw);
                        }
                        Key::Other => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(entry)
            }
        }
        deserializer.deserialize_map(Object)
    }
}

/// The rules that `page` must hold on any bytes, which the fuzz target `feed_page` and the replay
/// of its inputs check (`tadoru/fuzz/`).
#[cfg(test)]
mod oracle;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod regressions;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
