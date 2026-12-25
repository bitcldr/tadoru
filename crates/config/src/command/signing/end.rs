//! What goes when a change of signed zones ended or was dropped.

use std::path::Path;

use tadoru_core::CommandId;
use zone::ZoneId;
use zone::signed_file::{Change, FailureClass};
use zone_store::secondary_copies::PlaceError;
use zone_store::signed_zones::{SignedUnread, Which, discard_next, read_header};

/// What became of the prepared version of a zone.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Prepared {
    /// No prepared version is there, and no power cut brings one back.
    Gone,
    /// A file is there that this command did not provably make, so it stays, with why.
    Stays(String),
}

/// Whether `error` says that something which no server writes stands at the name of a version. A
/// later look finds the same, so the name does not hold the version.
pub(super) fn is_no_version(error: &SignedUnread) -> bool {
    matches!(
        error,
        SignedUnread::Place(
            PlaceError::Link(_) | PlaceError::NotRegular(_) | PlaceError::Directory(_)
        )
    )
}

/// Delete the version of the zone `id` that `command` prepared and that nothing will commit. The
/// caller knows that the decision of `command` ended, or that it made none.
///
/// Only a file whose header names `command` goes. A file of another command can belong to an open
/// decision, and one that is damaged or of a later build does not say whose it is. A command makes
/// one decision at most, so no other one names the file that goes. It can run twice.
///
/// # Errors
///
/// A read, a delete or a sync that failed. The file can be there or not, so the caller asks again.
pub(super) fn discard_own(
    state_root: &Path,
    id: &ZoneId,
    command: &CommandId,
) -> Result<Prepared, SignedUnread> {
    match read_header(state_root, id, Which::Next) {
        Ok(Some(header)) => match &header.made().change {
            Change::Decision { command: made } if made == command.as_str() => {}
            _ => return Ok(Prepared::Stays(String::from("another change made it"))),
        },
        // An earlier call can have deleted it with no sync, so the sync below runs for it too.
        Ok(None) => {}
        Err(error) if is_no_version(&error) => return Ok(Prepared::Stays(error.to_string())),
        Err(error) if error.class() == FailureClass::Temporary => return Err(error),
        Err(error) => return Ok(Prepared::Stays(error.to_string())),
    }
    discard_next(state_root, id)?;
    Ok(Prepared::Gone)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(super) mod tests;
