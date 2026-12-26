//! Whether what the parent of a held name shows lets a step try to end the hold.
//!
//! No step of this build asks the parent and none ends a hold, so nothing here has a caller yet.

use signer::{KeyFile, KeyFileId, ParentEvidence};
use state::HoldWord;

use super::guard::{Kind, Named};
use super::key_read::Reads;

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;

/// Whether a step can try to end the hold of the name of `file` with no person. `word` is the word of
/// the hold, `served` is the key file with which the name was last served, and `zone` is what the files
/// say of the zone there. One that is off answers nothing, so it waits for the save that turns it on.
///
/// `true` ends nothing: that step still compares the version that it wants to serve with `seen`. The key
/// file has to be the one of the served version, and each DS of the parent has to be one of its keys.
/// No time is asked, because no hold ends only because it is old.
#[cfg_attr(not(all(test, debug_assertions)), allow(dead_code))]
pub(super) fn evidence_admits(
    word: HoldWord,
    (file, served): (&KeyFile, Option<KeyFileId>),
    zone: &Named,
    seen: &ParentEvidence,
) -> bool {
    let ParentEvidence::Names(set) = seen else {
        return false;
    };
    word == HoldWord::Node
        && served == Some(file.identity())
        && zone.kind == Kind::Primary
        && zone.enabled
        && zone
            .policy
            .as_ref()
            .is_some_and(|table| Reads::of(file).agrees(table))
        && set.is_of(file).unwrap_or(false)
}
