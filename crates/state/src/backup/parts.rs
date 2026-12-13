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

/// The manifest path of the part `control`, the ledger: `parts/control.sqlite`.
pub fn ledger_entry() -> PathBuf {
    Path::new(PARTS_DIRECTORY).join(crate::state_file::LEDGER_ENTRY_NAME)
}

/// The manifest path of the part `serials`, the serial witness: `parts/serials.sqlite`.
pub fn witness_entry() -> PathBuf {
    Path::new(PARTS_DIRECTORY).join(crate::state_file::WITNESS_ENTRY_NAME)
}

/// The manifest path of the part `query_log`, the small state of the query log:
/// `parts/query_log.sqlite`.
pub fn query_log_entry() -> PathBuf {
    Path::new(PARTS_DIRECTORY).join(crate::state_file::QUERY_LOG_ENTRY_NAME)
}

/// The third snapshot of the state file of `state_root` in a backup, into the staging folder
/// `staging`, after the copy of the tree: the entry of the part `query_log` and its staged copy, or
/// why the part stays out, which a line of the log says too.
///
/// # Errors
///
/// The errors of the snapshot that are no damage of the part.
pub(super) fn query_log_carried(
    state_root: &Path,
    staging: &Path,
) -> Result<Result<(PathBuf, PathBuf), String>, StoreError> {
    use crate::state_file::QueryLogSnapshot;
    match crate::state_file::query_log_snapshot(state_root, &staging.join(PARTS_DIRECTORY))? {
        QueryLogSnapshot::Copied(copy) => Ok(Ok((query_log_entry(), copy))),
        QueryLogSnapshot::LeftOut(problem) => {
            tracing::warn!(
                state_root = %state_root.display(),
                %problem,
                "the archive carries the tree of the query log and no copy of its part, so a \
                 restore of it makes the part empty"
            );
            Ok(Err(problem))
        }
    }
}

impl super::Staged {
    /// The staged database of the part `query_log`, `parts/query_log.sqlite`, for the build of a
    /// restore that places the tree of the archive, or `None` where the manifest names none.
    pub fn query_log_part(&self) -> Option<PathBuf> {
        let entry = query_log_entry();
        self.manifest
            .entries
            .iter()
            .any(|found| found.path == entry)
            .then(|| self.directory.path().join(super::inside(&entry)))
    }
}

/// The manifest path of the part of the query log that an older build wrote, which kept it in a
/// file of its own in the tree of the log.
fn older_query_log_part() -> PathBuf {
    Path::new(::query_log::backup::TREE).join(sqlite_base::part::FILE)
}

/// The manifest path of the copy of the serial witness that an older build wrote, which kept the
/// witness in a file of its own.
fn older_witness_copy() -> PathBuf {
    Path::new("witness-copy").join(crate::older_build::SERIALS)
}

/// Whether the manifest path `path` lies under the directory of the parts of the state file.
pub(super) fn under_parts(path: &Path) -> bool {
    path.starts_with(PARTS_DIRECTORY)
}

/// Refuse an entry `path` under `parts/` that is not a part that a backup of this build writes,
/// the accounts, the ledger, the serial witness and the part of the query log. Refuse also the file
/// of the accounts, the file of the ledger, the copy of the witness and the part of the query log
/// in its tree of an older build, which kept each in a file of its own: no code of this build reads
/// an archive of such a build.
pub(super) fn written_part(path: &Path) -> Result<(), StoreError> {
    if path == older_query_log_part() {
        return Err(StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} is the part of the query log of an older build, which kept it in a file of its \
                 own in the tree of the log, so this archive comes from an older build, and this \
                 build restores none. Restore it with the build that wrote it, or make a new \
                 backup",
                path.display()
            )),
        ));
    }
    if path == older_witness_copy() {
        return Err(StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} is the copy of the serial witness of an older build, which kept it in a file \
                 of its own, so this archive comes from an older build, and this build restores \
                 none. Restore it with the build that wrote it, or make a new backup",
                path.display()
            )),
        ));
    }
    if path == Path::new(crate::older_build::AUTH) {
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
    if path == Path::new(crate::older_build::CONTROL) {
        return Err(StoreError::failed(
            "checking the archive",
            &Message(format!(
                "{} is the file of the ledger of an older build, which kept it in a file of its \
                 own, so this archive comes from an older build, and this build restores none. \
                 Restore it with the build that wrote it, or make a new backup",
                path.display()
            )),
        ));
    }
    if !under_parts(path)
        || path == accounts_entry()
        || path == ledger_entry()
        || path == witness_entry()
        || path == query_log_entry()
    {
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
