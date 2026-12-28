//! The one step that puts the new key file of a zone in its place, and gives the old one its retired
//! name first where the change retires it.
//!
//! A key file is never written over where a change retires it: it can be the only copy of a key that
//! the parent names. The decision names both files and the retired name, so a start goes on from each
//! half with the same call. [`key_look::look`](super::key_look::look) says before that whether the
//! step can run.

use signer::KeyFileId;
use state::{SigningTarget, TargetRow};
use zone::ZoneId;

use crate::command::{KeyCommit, KeyFileFault, KeyFiles, KeyRetirement, RetiredName};

/// How a target changes the key file of its zone. An unchanged key has the same file twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KeyChange {
    /// The file of before, or `None` where the zone had none.
    pub(super) from: Option<KeyFileId>,
    pub(super) to: KeyFileId,
    /// The name of the file of before once the new one is in place, or `None` where the new one
    /// goes over it.
    pub(super) retires: Option<RetiredName>,
}

impl KeyChange {
    /// The key file that `target` needs: that of a signed target, and that of one whose row stays
    /// where it brings another key file. `None` where it needs none.
    ///
    /// # Errors
    ///
    /// Words for a retired name that no build of this form writes, and the change with no name, for a
    /// look that says which file is in place.
    pub(super) fn of(target: &SigningTarget) -> Result<Option<Self>, (Self, &'static str)> {
        let Some(to) = target.key_after else {
            return Ok(None);
        };
        let needs = match target.row {
            TargetRow::Signed(_) => true,
            TargetRow::Stays => target.key_before != Some(to),
            TargetRow::Unsigned(_) => false,
        };
        if !needs {
            return Ok(None);
        }
        let mut change = Self {
            from: target.key_before.map(KeyFileId::from_octets),
            to: KeyFileId::from_octets(to),
            retires: None,
        };
        if let Some(name) = &target.retired_name {
            change.retires = RetiredName::new(name);
            if change.retires.is_none() {
                return Err((change, "the record of the change names no retired key file"));
            }
        }
        Ok(Some(change))
    }

    /// The file that gets a retired name, with that name.
    pub(super) fn leaves(&self) -> Option<(KeyFileId, &RetiredName)> {
        self.from.zip(self.retires.as_ref())
    }
}

/// Put the prepared key file of `change` in its place, after the old one has its retired name where
/// the change retires it. The caller looked at the three files under the same lock.
///
/// The retirement can wait for the disk. So `stands` says right before the new file moves whether the
/// change still stands. `false` is one that does not: the new file is not in place, and the old one has
/// its retired name where the change retires it.
///
/// # Errors
///
/// Each step whose end is not known, or that found something else than the look did. The caller looks
/// again before it says anything of the change.
pub(super) fn swap_keys(
    files: &dyn KeyFiles,
    id: &ZoneId,
    change: &KeyChange,
    stands: &dyn Fn() -> bool,
) -> Result<bool, KeyFileFault> {
    let from = match change.leaves() {
        None => change.from,
        Some((from, name)) => {
            match files.retire(id, from, name) {
                KeyRetirement::Done => {}
                KeyRetirement::Missing => return Err(KeyFileFault::Other),
                KeyRetirement::NotRetired(fault) | KeyRetirement::Unknown(fault) => {
                    return Err(fault);
                }
            }
            // So the rename of the new one replaces nothing.
            None
        }
    };
    if !stands() {
        return Ok(false);
    }
    match files.commit(id, from, change.to) {
        KeyCommit::Written => Ok(true),
        KeyCommit::NotWritten(fault) | KeyCommit::Unknown(fault) => Err(fault),
    }
}

/// Give the old key file of `change` the name `keys.toml` again, before a change fails whose old file
/// has its retired name already and whose new one is not in place.
///
/// # Errors
///
/// Each step that did not work. The change does not fail then, and the caller tries again later.
pub(super) fn put_back(
    files: &dyn KeyFiles,
    id: &ZoneId,
    change: &KeyChange,
) -> Result<(), KeyFileFault> {
    match change.leaves() {
        None => Ok(()),
        Some((from, name)) => files.put_back(id, from, name),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
pub(super) mod tests;
