//! What the key file of a zone says to a change of signed zones that must go on with it.

use dns_proto::Name;
use signer::{KeyFileError, KeyFileId};
use tadoru_core::SecretFault;
use zone::ZoneId;

use super::key_swap::KeyChange;
use crate::command::{KeyFileFault, KeyFiles, KeyStand};

/// What one look at the key file of a target found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyLook {
    /// `keys.toml` is the file of after the change, and a power cut keeps it.
    There,
    /// `keys.toml` is the file of before, and the prepared one is that of after. Where the change
    /// retires the file of before, its retired name is free.
    Fits,
    /// The file of before has its retired name already, `keys.toml` is missing, and the prepared one
    /// is that of after: a cut between the two renames of the change.
    Moved,
    /// It stays so until a person acts, so the target fails.
    Conflict(KeyConflict),
    /// A look or a sync failed. It says nothing of the file, so the caller looks again later.
    Failed(KeyFileFault),
}

/// Why the key file of a target can never be the one of after.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum KeyConflict {
    #[error("the zone has no key file")]
    Missing,
    #[error("the new key file of this change is not there")]
    NotPrepared,
    #[error("the prepared key file is not the one of this change")]
    OtherPrepared,
    /// Nothing is written over, also where the file there has the same octets.
    #[error("another file has the name for the retired key file")]
    NameTaken,
    /// The prepared file was there when the first one moved, so it went in the same cut.
    #[error("the key file of before has its retired name, and the new one of this change is gone")]
    HalfMoved,
    /// Another key file that reads.
    #[error("the key file of the zone is not one that this change knows")]
    Another,
    #[error(transparent)]
    Refused(KeyFileFault),
}

impl KeyConflict {
    /// Whether the zone is held before the target fails: other keys can be the ones of the zone
    /// now, so nothing says which key the parent names. A file that is damaged or that was not read
    /// says nothing of other keys.
    pub(super) fn holds(self) -> bool {
        match self {
            Self::Another => true,
            Self::Missing
            | Self::NotPrepared
            | Self::OtherPrepared
            | Self::NameTaken
            | Self::HalfMoved => false,
            Self::Refused(fault) => can_be_good(fault),
        }
    }
}

/// Look at the key files of the zone `id` at `apex`, for a target with `change`. It moves nothing.
/// An answer that a change can end on stands over a power cut.
///
/// The identity decides first. It comes from the octets alone, so a file that no side names is then
/// read whole, which tells a damaged file from another good one.
pub(super) fn look(
    files: &dyn KeyFiles,
    id: &ZoneId,
    apex: &Name<'_>,
    change: &KeyChange,
) -> KeyLook {
    let (from, to) = (change.from, change.to);
    let current = match files.current(id) {
        Ok(current) => current,
        Err(fault) => return of_fault(fault),
    };
    if current == Some(to) {
        return match files.confirm(id, from, to) {
            Ok(KeyStand::To) => KeyLook::There,
            // It changed between the two looks.
            Ok(KeyStand::From | KeyStand::Other) => KeyLook::Failed(KeyFileFault::Other),
            Err(fault) => of_fault(fault),
        };
    }
    if current == from {
        if let Some((_, name)) = change.leaves() {
            // An earlier walk can have put this file back with no sync that worked. A change that
            // fails over it forgets the decision, and then nothing puts it back once more.
            match files.confirm(id, from, to) {
                Ok(KeyStand::From) => {}
                Ok(KeyStand::To | KeyStand::Other) => return KeyLook::Failed(KeyFileFault::Other),
                Err(fault) => return KeyLook::Failed(fault),
            }
            match files.is_retired_name_taken(id, name) {
                Ok(false) => {}
                Ok(true) => return KeyLook::Conflict(KeyConflict::NameTaken),
                Err(fault) => return KeyLook::Failed(fault),
            }
        }
        let absent = match current {
            None => KeyConflict::Missing,
            Some(_) => KeyConflict::NotPrepared,
        };
        return match prepared(files, id, to, absent) {
            Ok(()) => KeyLook::Fits,
            Err(look) => look,
        };
    }
    if current.is_none() {
        let Some((from, name)) = change.leaves() else {
            return KeyLook::Conflict(KeyConflict::Missing);
        };
        return match files.retired_as(id, name) {
            Ok(Some(retired)) if retired == from => {
                match prepared(files, id, to, KeyConflict::HalfMoved) {
                    Ok(()) => KeyLook::Moved,
                    Err(KeyLook::Conflict(_)) => KeyLook::Conflict(KeyConflict::HalfMoved),
                    Err(look) => look,
                }
            }
            Err(fault) if says_nothing(fault) => KeyLook::Failed(fault),
            Ok(_) | Err(_) => KeyLook::Conflict(KeyConflict::Missing),
        };
    }
    match files.read(id, apex) {
        Ok(Some(_)) => KeyLook::Conflict(KeyConflict::Another),
        // It went between the two looks.
        Ok(None) => KeyLook::Failed(KeyFileFault::Other),
        Err(fault) => of_fault(fault),
    }
}

/// Whether the prepared key file of `id` is `to`, or what its look says of the change. `absent` is
/// the conflict of a file that is not there.
fn prepared(
    files: &dyn KeyFiles,
    id: &ZoneId,
    to: KeyFileId,
    absent: KeyConflict,
) -> Result<(), KeyLook> {
    match files.next(id) {
        Ok(Some(next)) if next == to => Ok(()),
        Ok(None) => Err(KeyLook::Conflict(absent)),
        Err(fault) if says_nothing(fault) => Err(KeyLook::Failed(fault)),
        // The file of before is not lost, so no other keys are the ones of the zone.
        Ok(Some(_)) | Err(_) => Err(KeyLook::Conflict(KeyConflict::OtherPrepared)),
    }
}

fn of_fault(fault: KeyFileFault) -> KeyLook {
    match says_nothing(fault) {
        true => KeyLook::Failed(fault),
        false => KeyLook::Conflict(KeyConflict::Refused(fault)),
    }
}

/// Whether `fault` says nothing of the file, so a later look can work. Each variant is named here
/// and in [`can_be_good`], so a new one gets its place in both.
pub(super) fn says_nothing(fault: KeyFileFault) -> bool {
    match fault {
        KeyFileFault::Step { .. } => true,
        KeyFileFault::Refused(fault) => match fault {
            SecretFault::Unread
            | SecretFault::Unsettled
            // The look stopped at a directory, so nothing was read of the file behind it.
            | SecretFault::DirectoryUnread
            | SecretFault::DirectoryLink
            | SecretFault::DirectoryNotADirectory
            | SecretFault::DirectoryWrongOwner
            | SecretFault::DirectoryWrongMode => true,
            SecretFault::Link
            | SecretFault::HardLink
            | SecretFault::NotAFile
            | SecretFault::WrongOwner
            | SecretFault::WrongMode
            | SecretFault::Empty
            | SecretFault::TooLarge
            | SecretFault::NotUtf8
            | SecretFault::BadCharacter => false,
        },
        KeyFileFault::Linked | KeyFileFault::Spelling | KeyFileFault::TooManyNames => false,
        // Each is an answer of a write, and no look gives it.
        KeyFileFault::Other
        | KeyFileFault::NameTaken
        | KeyFileFault::NextThere
        | KeyFileFault::LastRevision => true,
        KeyFileFault::Content(error) => match error {
            KeyFileError::Unread(_) => true,
            KeyFileError::Version
            | KeyFileError::TooLarge
            | KeyFileError::NotTheForm
            | KeyFileError::OtherApex
            | KeyFileError::Set(_)
            | KeyFileError::Key(_)
            | KeyFileError::Tag => false,
        },
    }
}

/// Whether the file that gave `fault` was read and can be a good one: of a later build, of another
/// zone, or with a key that the library did not load.
fn can_be_good(fault: KeyFileFault) -> bool {
    match fault {
        KeyFileFault::Content(error) => match error {
            KeyFileError::Version | KeyFileError::OtherApex | KeyFileError::Key(_) => true,
            KeyFileError::Unread(_)
            | KeyFileError::TooLarge
            | KeyFileError::NotTheForm
            | KeyFileError::Set(_)
            | KeyFileError::Tag => false,
        },
        KeyFileFault::Step { .. }
        | KeyFileFault::Refused(_)
        | KeyFileFault::Linked
        | KeyFileFault::Spelling
        | KeyFileFault::Other
        | KeyFileFault::NameTaken
        | KeyFileFault::NextThere
        | KeyFileFault::TooManyNames
        | KeyFileFault::LastRevision => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
pub(super) mod tests;
