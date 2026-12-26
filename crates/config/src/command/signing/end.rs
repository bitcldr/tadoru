//! What goes when a change of signed zones ended or was dropped.

use std::path::Path;

use tadoru_core::CommandId;
use zone::ZoneId;
use zone::signed_file::{Change, FailureClass, Header};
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

/// Whether a later read can give the version that `error` kept back.
pub(super) fn can_read_later(error: &SignedUnread) -> bool {
    !is_no_version(error) && error.class() == FailureClass::Temporary
}

/// The header of the prepared version of the zone `id`, as [`read_header`] gives it.
pub(super) fn next_header(state_root: &Path, id: &ZoneId) -> Result<Option<Header>, SignedUnread> {
    #[cfg(test)]
    if let Some(error) = tests::unread(id) {
        return Err(error);
    }
    read_header(state_root, id, Which::Next)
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
    match next_header(state_root, id) {
        Ok(Some(header)) => match &header.made().change {
            Change::Decision { command: made } if made == command.as_str() => {}
            _ => return Ok(Prepared::Stays(String::from("another change made it"))),
        },
        // An earlier call can have deleted it with no sync, so the sync below runs for it too.
        Ok(None) => {}
        Err(error) if can_read_later(&error) => return Err(error),
        Err(error) => return Ok(Prepared::Stays(error.to_string())),
    }
    #[cfg(test)]
    if let Some(error) = tests::unsynced(state_root, id) {
        return Err(error);
    }
    discard_next(state_root, id)?;
    Ok(Prepared::Gone)
}

/// What a look at each prepared version found.
#[derive(Default)]
pub(super) struct Look {
    /// The header of each version that a decision was to name, with its zone.
    pub(super) prepared: Vec<(ZoneId, Header)>,
    /// Each zone whose version did not read, and that a later look or a later build can read, with
    /// why.
    pub(super) unread: Vec<(ZoneId, SignedUnread)>,
}

/// Look at each prepared version below `state_root`. A damaged file says no command, so it is left
/// out: the start of its zone says what it is.
///
/// # Errors
///
/// A directory that did not list.
pub(super) fn prepared_decisions(state_root: &Path) -> Result<Look, SignedUnread> {
    let zones = state_root.join(crate::ZONES_DIR);
    let failed = |source| {
        let path = zones.clone();
        SignedUnread::Place(PlaceError::Io { path, source })
    };
    let entries = match std::fs::read_dir(&zones) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Look::default()),
        Err(error) => return Err(failed(error)),
    };
    let mut look = Look::default();
    for entry in entries {
        let name = entry.map_err(failed)?.file_name();
        let Some(id) = name.to_str().and_then(|name| ZoneId::new(name).ok()) else {
            continue;
        };
        match next_header(state_root, &id) {
            Ok(Some(header)) if matches!(header.made().change, Change::Decision { .. }) => {
                look.prepared.push((id, header));
            }
            Ok(_) => {}
            Err(error) if can_read_later(&error) || error.class() == FailureClass::Foreign => {
                look.unread.push((id, error));
            }
            Err(_) => {}
        }
    }
    Ok(look)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(super) mod tests;
