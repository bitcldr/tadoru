//! What becomes of a prepared key file that no change needs any more.
//!
//! It can be the last copy of the keys of a zone. So it goes only where no hold and no open change is
//! on its name, and where the key file in place is on the disk and is one that the zone goes on with,
//! or where no parent can name a key of the zone. Each doubt keeps it.

use std::ops::Deref;

use signer::{KeyFile, KeyFileError, KeyFileId};
use tadoru_core::SecretFault;
use zone::ZoneId;

use super::guard::Protected;
use super::lost::KEYS_DIR;
use crate::command::{KeyFileFault, KeyFiles, KeyStand};

/// The name of a prepared key file.
pub(in crate::command) const NEXT: &str = "keys.toml.next";

/// What became of the prepared key file of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NextFile {
    /// None is there, and no power cut brings one back.
    Gone,
    /// It stays until a person acts or a later look says more, with why.
    Stays(&'static str),
}

/// Delete the prepared key file of the zone `id` where nothing can need it. The one place of the
/// server that deletes one, and it can run twice.
///
/// The apex in the prepared file is the one to judge, because a later zone can have the id and
/// another name. `expected` holds the key files with which the zone goes on: the one of before and
/// the one of after for a change that ended, or `None` for the one with which the zone was last
/// served signed.
///
/// # Errors
///
/// A look, a delete or a sync that failed. The file can be there or not, so the caller asks again.
pub(super) fn drop_next(
    files: &dyn KeyFiles,
    facts: &Protected,
    id: &ZoneId,
    expected: Option<&[KeyFileId]>,
) -> Result<NextFile, KeyFileFault> {
    match files.read_next(id) {
        Ok(Some(next)) => judged(files, facts, (id, &next), expected),
        // An earlier call can have deleted it with no sync, so the sync of this one runs for it too.
        Ok(None) => files.discard(id).map(|_| NextFile::Gone),
        Err(fault) => stays_or(fault, "the prepared key file does not read"),
    }
}

fn judged(
    files: &dyn KeyFiles,
    facts: &Protected,
    (id, next): (&ZoneId, &KeyFile),
    expected: Option<&[KeyFileId]>,
) -> Result<NextFile, KeyFileFault> {
    if !facts.knows_each_name() {
        return Ok(NextFile::Stays("the facts of the signing are lost"));
    }
    let apex = next.apex();
    // A receipt of an old change can name the file in place, and says nothing of a later one.
    if !facts.is_settled(apex) {
        return Ok(NextFile::Stays(
            "its name is held, or a change of its signing did not end",
        ));
    }
    let current = match files.read(id, apex) {
        Ok(current) => current.map(|current| current.identity()),
        Err(fault) => {
            return stays_or(
                fault,
                "the key file in place does not read as one of its zone",
            );
        }
    };
    let served = facts.served_key(apex);
    let is_expected = |current| match expected {
        Some(expected) => expected.contains(&current),
        None => served == Some(current),
    };
    if facts.protects(apex) {
        let Some(current) = current else {
            return Ok(NextFile::Stays("the zone has no other key file"));
        };
        // A person can have put that file there, so nothing but this says that a power cut keeps it.
        let is_kept = is_expected(current)
            && match files.confirm(id, Some(current), current) {
                Ok(stand) => stand == KeyStand::To,
                Err(fault) => return stays_or(fault, "the key file in place was not synced"),
            };
        if !is_kept {
            return Ok(NextFile::Stays(
                "the key file in place is not the one that the zone goes on with",
            ));
        }
    }
    files.discard(id)?;
    Ok(NextFile::Gone)
}

/// Delete each prepared key file that nothing can need, at a start, once the changes that the last
/// run left were tried. A file that stays, and a look that failed, stop nothing: they are lines of
/// the log, and the next start looks again.
///
/// Where no name is served signed, it opens nothing and says nothing, so a node with held names alone
/// keeps each file with no line in the log. A change of keys asks [`drop_next`] itself before it
/// prepares its own file.
pub(super) fn sweep<'a, F: Deref<Target = dyn KeyFiles + 'a>>(
    open: impl FnOnce() -> Result<F, KeyFileFault>,
    facts: &Protected,
) {
    if !facts.knows_each_name() || !facts.serves_signed() {
        return;
    }
    let listed = open().and_then(|files| Ok((files.zones()?, files)));
    let (zones, files) = match listed {
        Ok(listed) => listed,
        Err(fault) => {
            tracing::warn!(%fault, "the prepared key files of the signed zones were not looked at");
            return;
        }
    };
    for id in zones {
        let swept = match files.read_next(&id) {
            Ok(None) => continue,
            Ok(Some(next)) => judged(&*files, facts, (&id, &next), None),
            Err(fault) => stays_or(fault, "the prepared key file does not read"),
        };
        say(&id, swept);
    }
}

/// Say what became of the prepared key file of `id`, where one is or can be there.
pub(super) fn say(id: &ZoneId, end: Result<NextFile, KeyFileFault>) {
    let file = format!("{KEYS_DIR}/{id}/{NEXT}");
    let file = file.as_str();
    match end {
        Ok(NextFile::Gone) => {
            tracing::info!(
                zone = id.as_str(),
                "deleted a prepared key file that no change needs"
            );
        }
        Ok(NextFile::Stays(why)) => tracing::warn!(
            zone = id.as_str(),
            file,
            why,
            "a prepared key file stays, and no key of the zone can change while it is there. It can \
             be the only copy of a key that the parent names. If nothing needs it, stop the server, \
             move the file out of the state directory, keep it, and start again"
        ),
        Err(fault) => {
            tracing::warn!(
                zone = id.as_str(),
                file,
                %fault,
                "the prepared key file of a zone was not settled, and the next start looks again"
            );
        }
    }
}

/// `fault` where it says nothing of the file, so a later look can work, and else that the file stays.
/// A directory that is refused stays refused until a person acts, so it is no reason to wait.
fn stays_or(fault: KeyFileFault, why: &'static str) -> Result<NextFile, KeyFileFault> {
    match fault {
        KeyFileFault::Step { .. }
        | KeyFileFault::Content(KeyFileError::Unread(_))
        | KeyFileFault::Refused(SecretFault::Unread | SecretFault::Unsettled) => Err(fault),
        _ => Ok(NextFile::Stays(why)),
    }
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;
