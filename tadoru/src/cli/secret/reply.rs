//! The reader of an answer of the routes of the secrets, for `online`.
//!
//! An answer can hold what a process on the socket was sent back, so no part of it may be copied
//! where nothing wipes it. The body is in a wiped buffer, and this reads it in place:
//!
//! - An answer that holds a backslash is refused whole, before anything parses it. So no string has
//!   an escape, and the parser of `serde_json` never copies one into its scratch.
//! - The parser sees only `&RawValue` fields, which take any value as it is. So the only errors it
//!   can make are of the syntax, or of a field that is missing or twice there, and none of them
//!   repeats a byte of the answer.
//! - Each closed word is read as a slice of the answer and matched here by hand, so a word that this
//!   command does not know is a fixed refusal, with no `unknown variant` that names it.
//! - The error of the parser is dropped unread, with `ok()`. Nothing builds its `Display`.

use api::secrets::{Listed, ListedFault, ListedSecret, ListedState};
use serde_json::value::RawValue;
use tadoru_core::{SecretFault, UnixSeconds};

/// The text of an answer, where it is UTF-8 and holds no backslash.
fn plain(body: &[u8]) -> Option<&str> {
    if body.contains(&b'\\') {
        return None;
    }
    std::str::from_utf8(body).ok()
}

/// A JSON string with no escape, as the slice between its quotes.
fn word(raw: &RawValue) -> Option<&str> {
    raw.get().strip_prefix('"')?.strip_suffix('"')
}

fn flag(raw: &RawValue) -> Option<bool> {
    match raw.get() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// The fields of one secret of the list, as the parser leaves them.
#[derive(serde::Deserialize)]
struct RawEntry<'a> {
    #[serde(borrow)]
    name: &'a RawValue,
    #[serde(borrow)]
    set: &'a RawValue,
    #[serde(borrow)]
    readable: &'a RawValue,
    #[serde(borrow, default)]
    changed_at: Option<&'a RawValue>,
    #[serde(borrow, default)]
    reason: Option<&'a RawValue>,
}

#[derive(serde::Deserialize)]
struct RawList<'a> {
    #[serde(borrow)]
    secrets: Vec<RawEntry<'a>>,
}

fn raw_list(body: &[u8]) -> Option<RawList<'_>> {
    serde_json::from_str::<RawList<'_>>(plain(body)?).ok()
}

/// The names of the list, each a plain word, also a name that this command does not know.
pub(super) fn names(body: &[u8]) -> Option<Vec<&str>> {
    raw_list(body)?
        .secrets
        .iter()
        .map(|entry| word(entry.name))
        .collect()
}

/// The list, in the kinds and the words of this command, or `None` where a field of it does not
/// read, holds a word that this command does not know, or does not fit the ones beside it.
pub(super) fn entries(body: &[u8]) -> Option<Vec<Listed>> {
    raw_list(body)?
        .secrets
        .iter()
        .map(|entry| {
            let name = word(entry.name)?;
            let secret = ListedSecret::ALL
                .into_iter()
                .find(|secret| secret.name() == name)?;
            let changed_at = match entry.changed_at {
                None => None,
                Some(at) => Some(UnixSeconds::new(at.get().parse().ok()?)),
            };
            let state = match (flag(entry.set)?, flag(entry.readable)?, entry.reason) {
                (false, true, None) => ListedState::Unset,
                (true, true, None) => ListedState::Set { changed_at },
                (true, false, Some(reason)) => ListedState::Unreadable(fault(word(reason)?)?),
                _ => return None,
            };
            Some(Listed { secret, state })
        })
        .collect()
}

/// Every word that the list gives as the reason of a secret that does not read.
const FAULTS: [ListedFault; 18] = [
    ListedFault::File(SecretFault::Link),
    ListedFault::File(SecretFault::HardLink),
    ListedFault::File(SecretFault::NotAFile),
    ListedFault::File(SecretFault::WrongOwner),
    ListedFault::File(SecretFault::WrongMode),
    ListedFault::File(SecretFault::Empty),
    ListedFault::File(SecretFault::TooLarge),
    ListedFault::File(SecretFault::NotUtf8),
    ListedFault::File(SecretFault::BadCharacter),
    ListedFault::File(SecretFault::Unread),
    ListedFault::File(SecretFault::DirectoryLink),
    ListedFault::File(SecretFault::DirectoryNotADirectory),
    ListedFault::File(SecretFault::DirectoryWrongOwner),
    ListedFault::File(SecretFault::DirectoryWrongMode),
    ListedFault::File(SecretFault::DirectoryUnread),
    ListedFault::File(SecretFault::Unsettled),
    ListedFault::Missing,
    ListedFault::Unfinished,
];

fn fault(word: &str) -> Option<ListedFault> {
    FAULTS.into_iter().find(|fault| fault.word() == word)
}

/// The kinds of problem of the routes of the secrets that this command words itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    NotFound,
    Busy,
    Refused,
    Invalid,
    TooLong,
    Unwritten,
    Uncertain,
    Unavailable,
    /// A staged password of a change of the PKCS #12 file waits for its settle.
    Pending,
    /// A problem of another kind.
    Other,
}

#[derive(serde::Deserialize)]
struct RawProblem<'a> {
    #[serde(borrow, rename = "type")]
    kind: &'a RawValue,
}

/// The kind of a problem document, from its `type` alone, or `None` where the answer is not one.
/// Its `detail` is never read.
pub(super) fn kind(body: &[u8]) -> Option<Kind> {
    let problem = serde_json::from_str::<RawProblem<'_>>(plain(body)?).ok()?;
    Some(match word(problem.kind)? {
        "/problems/not-found" => Kind::NotFound,
        "/problems/busy" => Kind::Busy,
        "/problems/secret-refused" => Kind::Refused,
        "/problems/invalid-secret" => Kind::Invalid,
        "/problems/secret-too-long" => Kind::TooLong,
        "/problems/secret-unwritten" => Kind::Unwritten,
        "/problems/secret-uncertain" => Kind::Uncertain,
        "/problems/pkcs12-pending" => Kind::Pending,
        "/problems/unavailable" => Kind::Unavailable,
        _ => Kind::Other,
    })
}

/// What the reload after a change did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reload {
    Served,
    Failed(Option<Failure>),
    NextRequest,
    None,
}

/// Why the reload after a change failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    DoesNotOpen,
    Refused,
    Moved,
}

#[derive(serde::Deserialize)]
struct RawChanged<'a> {
    #[serde(borrow)]
    reload: &'a RawValue,
    #[serde(borrow, default)]
    reason: Option<&'a RawValue>,
    #[serde(borrow, default)]
    bound: Option<&'a RawValue>,
    #[serde(borrow, default)]
    issuer: Option<&'a RawValue>,
    #[serde(borrow, default)]
    client_id: Option<&'a RawValue>,
}

/// The one parse of the answer of a change.
fn raw_changed(body: &[u8]) -> Option<RawChanged<'_>> {
    let changed = serde_json::from_str::<RawChanged<'_>>(plain(body)?).ok()?;
    Some(changed)
}

/// Whether the answer of a change says that the value is not set for a provider. An older server
/// says nothing of it.
pub(super) fn unbound(body: &[u8]) -> bool {
    raw_changed(body).and_then(|answer| answer.bound.and_then(flag)) == Some(false)
}

/// The provider that the answer of a change says the value is set for: the issuer, and the client id
/// where the server names it. Each is printable ASCII, as the server takes no other.
pub(super) fn provider(body: &[u8]) -> Option<(&str, Option<&str>)> {
    let answer = raw_changed(body)?;
    let text =
        |raw| word(raw).filter(|text| text.bytes().all(tadoru_core::login_provider::is_printable));
    Some((
        answer.issuer.and_then(text)?,
        answer.client_id.and_then(text),
    ))
}

/// The answer of a change, or `None` where it does not read or holds a word that this command does
/// not know.
pub(super) fn changed(body: &[u8]) -> Option<Reload> {
    let changed = raw_changed(body)?;
    let reason = match changed.reason {
        None => None,
        Some(reason) => Some(match word(reason)? {
            "does_not_open" => Failure::DoesNotOpen,
            "refused" => Failure::Refused,
            "moved" => Failure::Moved,
            _ => return None,
        }),
    };
    Some(match word(changed.reload)? {
        "served" => Reload::Served,
        "failed" => Reload::Failed(reason),
        "next_request" => Reload::NextRequest,
        "none" => Reload::None,
        _ => return None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../tests/secret_reply.rs"]
mod tests;
