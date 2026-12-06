//! The parts of the state file in an archive: each is a database of its own under `parts/`, which
//! a restore reads through the copy of a part, and never puts in place as a file.

use std::path::{Path, PathBuf};

use super::Message;
use crate::error::StoreError;

/// The directory of the archive that holds each part of the state file as a database of its own.
/// A restore reads such a database through the copy of a part alone, and puts no entry under it
/// in place, so [`super::put_in_place`] and [`super::would_replace`] skip every such entry.
pub(super) const PARTS_DIRECTORY: &str = "parts";

/// The manifest path of the part `auth`, the accounts: `parts/auth.sqlite`.
pub fn accounts_entry() -> PathBuf {
    Path::new(PARTS_DIRECTORY).join(crate::state_file::ACCOUNTS_ENTRY_NAME)
}

/// Whether the manifest path `path` lies under the directory of the parts of the state file.
pub(super) fn under_parts(path: &Path) -> bool {
    path.starts_with(PARTS_DIRECTORY)
}

/// Refuse an entry `path` under `parts/` that is not a part that a backup of this build writes,
/// the accounts alone, and the file of the accounts of an older build, which kept them in a file
/// of their own: no code of this build reads an archive of such a build.
pub(super) fn written_part(path: &Path) -> Result<(), StoreError> {
    if path == Path::new(crate::auth::FILE) {
        return Err(StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} is the file of the accounts of an older build, which kept them in a file of \
                 their own, so this archive comes from an older build, and this build restores \
                 none. Restore it with the build that wrote it, or make a new backup",
                path.display()
            )),
        ));
    }
    if !under_parts(path) || path == accounts_entry() {
        return Ok(());
    }
    Err(StoreError::failed(
        "checking the archive",
        &Message(format!(
            "{} is a part of the state file that no backup of this build writes, so the archive \
             is not one to restore",
            path.display()
        )),
    ))
}
