//! What becomes of a prepared key file that no change needs any more.
//!
//! It can be the last copy of the keys of a zone. So it goes only where no hold and no open change is
//! on its name, and where the key file in place is on the disk and is one that the zone goes on with,
//! or where no parent can name a key of the zone. Each doubt keeps it. The file of a change that
//! ended before its keys came into place was in no use, so it goes from a held name too. The file with
//! which the name was last served signed never goes. At a name that is neither served signed nor held
//! only the file of the change that just ended goes. Nothing says whose any other one is.
//!
//! That a file was in no use is a fact of a key that this server made. An imported key can be one that
//! the parent names, and with another revision its file has another identity, which no store knows. The
//! person who imports it has its source then.

use std::ops::Deref;

use signer::{KeyFile, KeyFileError, KeyFileId, KeyFileVerdict};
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

/// The key files of a change that ended, and of an attempt that made its file and no decision.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ended {
    /// The file of before, or `None` where the zone had none.
    pub(super) from: Option<KeyFileId>,
    /// The file of after, or `None` for a change that brings none.
    pub(super) to: Option<KeyFileId>,
}

/// Delete the prepared key file of the zone `id` where nothing can need it. It can run twice. No
/// other place of the server deletes one, but [`drop_undecided`] at a start.
///
/// The apex in the prepared file is the one to judge, because a later zone can have the id and
/// another name. `ended` is the change whose files the zone goes on with, or `None` for the file with
/// which the zone was last served signed.
///
/// # Errors
///
/// A look, a delete or a sync that failed. The file can be there or not, so the caller asks again.
pub(super) fn drop_next(
    files: &dyn KeyFiles,
    facts: &Protected,
    id: &ZoneId,
    ended: Option<Ended>,
) -> Result<NextFile, KeyFileFault> {
    match files.read_next(id) {
        Ok(Some(next)) => judged(files, facts, (id, &next), ended),
        // An earlier call can have deleted it with no sync, so the sync of this one runs for it too.
        Ok(None) => files.discard(id).map(|_| NextFile::Gone),
        Err(fault) => stays_or(fault, "the prepared key file does not read"),
    }
}

/// Delete the prepared key file of the zone `id` where it is `made`, the file of a change that the
/// last run recorded and never decided. The row of that change is the one thing that names the file,
/// and only the identity says that the file is the one that this server made for it. Then no version
/// was ever signed with it, so it goes from a held name too. So does a file that is damaged for good, such
/// as an empty one or a part of one.
///
/// The caller has asked that the facts of the signing are there and that no change of the name is open.
/// Each other file stays here for good, and [`sweep`] and a later change of the keys judge it.
///
/// # Errors
///
/// A look, a delete or a sync that failed. The file can be there or not, so the caller asks again.
pub(super) fn drop_undecided(
    files: &dyn KeyFiles,
    facts: &Protected,
    id: &ZoneId,
    made: KeyFileId,
) -> Result<NextFile, KeyFileFault> {
    let next = match files.read_next(id) {
        Ok(Some(next)) => next,
        // The last run can have deleted it with no sync.
        Ok(None) => return files.discard(id).map(|_| NextFile::Gone),
        // A stop in the middle of its write leaves a part of it. This server signs only with a file that
        // it wrote whole.
        Err(fault) if fault.verdict() == KeyFileVerdict::Damaged => {
            files.discard(id)?;
            return Ok(NextFile::Gone);
        }
        Err(fault) => return stays_or(fault, "the prepared key file does not read"),
    };
    if next.identity() != made {
        return Ok(NextFile::Stays(
            "it is not the one of the change that was not decided",
        ));
    }
    if facts.served_key(next.apex()) == Some(made) {
        return Ok(NextFile::Stays(
            "it is the key file with which its name was last served signed",
        ));
    }
    let current = match files.current(id) {
        Ok(current) => current,
        Err(fault) => return stays_or(fault, "the key file in place does not read"),
    };
    if !never_moved(files, id, current, made)? {
        return Ok(NextFile::Stays("the key file in place is the same one"));
    }
    files.discard(id)?;
    Ok(NextFile::Gone)
}

fn judged(
    files: &dyn KeyFiles,
    facts: &Protected,
    (id, next): (&ZoneId, &KeyFile),
    ended: Option<Ended>,
) -> Result<NextFile, KeyFileFault> {
    if !facts.knows_each_name() {
        return Ok(NextFile::Stays("the facts of the signing are lost"));
    }
    let apex = next.apex();
    // An imported key can be one that served before, so this file can be the last copy of it.
    if facts.served_key(apex) == Some(next.identity()) {
        return Ok(NextFile::Stays(
            "it is the key file with which its name was last served signed",
        ));
    }
    if let Some(ended) = ended
        && ended.to == Some(next.identity())
        && !facts.is_changing(apex)
        && never_moved(files, id, ended.from, next.identity())?
    {
        files.discard(id)?;
        return Ok(NextFile::Gone);
    }
    // A receipt of an old change can name the file in place, and says nothing of a later one.
    if !facts.is_settled(apex) {
        return Ok(NextFile::Stays(
            "its name is held, or a change of its signing did not end",
        ));
    }
    // No key file in place vouches for it here, as one does at a name that is served signed.
    if !facts.protects(apex) && ended.and_then(|ended| ended.to) != Some(next.identity()) {
        return Ok(NextFile::Stays(
            "no change of this server that ended names it",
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
    let is_expected = |current| match ended {
        Some(ended) => [ended.from, ended.to].contains(&Some(current)),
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

/// Whether the file `from` of an ended change is still in place, on the disk, so its new file `to`
/// never was. Then this server signed no version with that one, whatever the store says of the name and
/// whether the file in place reads. No parent can name a key that was made for it, and an imported one
/// has its source. Else its keys can be needed.
fn never_moved(
    files: &dyn KeyFiles,
    id: &ZoneId,
    from: Option<KeyFileId>,
    to: KeyFileId,
) -> Result<bool, KeyFileFault> {
    let stands = match files.current(id) {
        Ok(current) if current == from => files.confirm(id, from, to),
        Ok(_) => return Ok(false),
        Err(fault) => Err(fault),
    };
    match stands {
        Ok(stand) => Ok(stand == KeyStand::From),
        Err(fault) if is_temporary(fault) => Err(fault),
        // It has no identity, so it is not known to be the one of before.
        Err(_) => Ok(false),
    }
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
    match is_temporary(fault) {
        true => Err(fault),
        false => Ok(NextFile::Stays(why)),
    }
}

/// Whether `fault` says nothing of a file, so the same look can work later.
pub(super) fn is_temporary(fault: KeyFileFault) -> bool {
    matches!(
        fault,
        KeyFileFault::Step { .. }
            | KeyFileFault::Content(KeyFileError::Unread(_))
            | KeyFileFault::Refused(SecretFault::Unread | SecretFault::Unsettled)
    )
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
pub(super) mod tests;
