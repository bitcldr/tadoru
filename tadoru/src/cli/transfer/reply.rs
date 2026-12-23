//! The reader of an answer of the routes of the client identity of transfers.
//!
//! A success is read for its five fields alone, each checked to its shape, so a process that sends
//! back other text puts none of it on the screen. A problem is read for its `type`, which this
//! command words itself, and for its `detail` only where the command says the reason of a store, which is printed
//! escaped and cut ([`escaped`]).

use dns_proto::KeyPin;
use serde::Deserialize;

/// The most characters of a reason that the command prints.
pub(super) const REASON_MAX: usize = 512;

/// The kinds of problem of the routes of the identity that the command words itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Absent,
    Unreadable,
    Unopened,
    Busy,
    Exists,
    /// The identity in force is not the one that the replace names.
    Moved,
    Unwritten,
    Uncertain,
    Unavailable,
    /// An older server that has no such route: `not-found`.
    NotFound,
    /// A server that has the read and no make: `method-not-allowed`.
    MethodNotAllowed,
    /// The server refused the body: an older server that knows no `pin`.
    UnreadableBody,
    /// A problem of another kind.
    Other,
}

#[derive(Deserialize)]
struct RawProblem {
    #[serde(rename = "type")]
    kind: String,
    detail: Option<String>,
}

fn problem(body: &[u8]) -> Option<RawProblem> {
    serde_json::from_slice(body).ok()
}

/// The kind of a problem document, from its `type`, or `None` where the answer is no such document.
pub(super) fn kind(body: &[u8]) -> Option<Kind> {
    Some(match problem(body)?.kind.as_str() {
        "/problems/transfer-identity-absent" => Kind::Absent,
        "/problems/transfer-identity-unreadable" => Kind::Unreadable,
        "/problems/transfer-identity-unopened" => Kind::Unopened,
        "/problems/transfer-identity-busy" | "/problems/busy" => Kind::Busy,
        "/problems/transfer-identity-exists" => Kind::Exists,
        "/problems/transfer-identity-moved" => Kind::Moved,
        "/problems/unreadable-body" => Kind::UnreadableBody,
        "/problems/transfer-identity-unwritten" => Kind::Unwritten,
        "/problems/transfer-identity-uncertain" => Kind::Uncertain,
        "/problems/unavailable" => Kind::Unavailable,
        "/problems/not-found" => Kind::NotFound,
        "/problems/method-not-allowed" => Kind::MethodNotAllowed,
        _ => Kind::Other,
    })
}

/// The `detail` of a problem, escaped and cut: the reason that the server gives to a full view.
pub(super) fn reason(body: &[u8]) -> Option<String> {
    problem(body)?
        .detail
        .filter(|detail| !detail.trim().is_empty())
        .map(|detail| escaped(&detail))
}

/// `text` with each character outside printable ASCII written as `\u{..}`, a backslash doubled,
/// and at most [`REASON_MAX`] characters of that form, so no byte of it moves a terminal.
pub(super) fn escaped(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        let piece = match character {
            '\\' => String::from("\\\\"),
            ' '..='~' => character.to_string(),
            other => format!("\\u{{{:x}}}", u32::from(other)),
        };
        if out.len() + piece.len() > REASON_MAX {
            out.push_str("...");
            break;
        }
        out.push_str(&piece);
    }
    out
}

/// The five fields of an identity that the routes show, and `replaced` where a make gave it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Shown {
    pub(super) public_key_sha256: String,
    pub(super) certificate_sha256: String,
    pub(super) not_before: i64,
    pub(super) not_after: i64,
    pub(super) replaced: Option<bool>,
}

#[derive(Deserialize)]
struct RawShown {
    public_key_sha256: String,
    certificate_sha256: String,
    not_before: i64,
    not_after: i64,
    replaced: Option<bool>,
}

/// The identity of a `200` or a `201`, or `None` where a field is missing, doubled, or not in its
/// shape: the pin is 44 characters that read, and the fingerprint is 32 pairs of uppercase
/// hexadecimal digits split by colons. A make says `replaced`, a read does not.
pub(super) fn shown(body: &[u8], made: bool) -> Option<Shown> {
    let raw: RawShown = serde_json::from_slice(body).ok()?;
    if KeyPin::from_text(&raw.public_key_sha256).is_none() || !fingerprint(&raw.certificate_sha256)
    {
        return None;
    }
    if raw.replaced.is_some() != made {
        return None;
    }
    Some(Shown {
        public_key_sha256: raw.public_key_sha256,
        certificate_sha256: raw.certificate_sha256,
        not_before: raw.not_before,
        not_after: raw.not_after,
        replaced: raw.replaced,
    })
}

/// Whether `text` is 32 pairs of uppercase hexadecimal digits with a colon between each two.
pub(super) fn fingerprint(text: &str) -> bool {
    let pairs: Vec<&str> = text.split(':').collect();
    pairs.len() == 32
        && pairs.iter().all(|pair| {
            pair.len() == 2
                && pair
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
        })
}
