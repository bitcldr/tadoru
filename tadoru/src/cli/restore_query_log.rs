//! What `tadoru restore` says of the query log of an archive that does not open in the staging
//! directory. The restore goes on, because the server starts without its log, and the note says what
//! the restored server does with the file.

use std::path::Path;

/// What a restore says of the query log in the staged `state_root`, where it does not open.
///
/// `Ok(None)` where there is no query log, or where it opens, which includes an upgrade that ran.
/// The probe can leave frames in the write-ahead log of the staged file, and the install copies the
/// main file alone. So the frames are folded in after the probe, whatever its outcome, and where
/// some remain this refuses: the restore must not install a file that mixes versions.
pub(super) fn query_log_warning(state_root: &Path) -> Result<Option<String>, String> {
    if !state_root.join(query_log::FILE).exists() {
        return Ok(None);
    }
    let note = query_log::TelemetryStore::open(state_root, query_log::Retention::default())
        .err()
        .map(|error| query_log_note(&error));
    query_log::settle(state_root).map_err(|error| {
        format!(
            "the query log of this archive could not be written whole in the staging directory, \
             a folder under TMPDIR that the restore removes ({error}). Nothing was replaced. Free \
             space on the disk of TMPDIR, or run the restore with TMPDIR on a larger disk, and run \
             it again"
        )
    })?;
    Ok(note)
}

/// What a restore says of a query log in the archive that did not open.
///
/// A query log of an older build is upgraded at this open. The open runs on the staged copy, in a
/// temporary directory under `TMPDIR` that the restore removes, so the room it measures is the
/// room there. A step that fails leaves the archive's file whole at the last step that committed.
/// Six cases differ in what the operator does next:
///
/// - No room for a step that writes much of the log, the copy, the fold of the names or the index
///   of the sort: the restored server needs the room on the state root at its start.
/// - A step that did not finish: the restored server tries again at its start.
/// - A step that found a schema that is not its own: a retry fails again, so the file is replaced.
/// - A file that the check before a copy found damaged: the restored server sets it aside at its
///   start, and records into a new log.
/// - A file this build cannot read: a newer schema, not a database, or damaged.
/// - Any other failure of the open: it is said to be a failure of the open, not a verdict.
pub(super) fn query_log_note(error: &state::StoreError) -> String {
    let staging = |path: &Path| path.parent().unwrap_or(path).display().to_string();
    match error {
        state::StoreError::NoRoom { path, needed, free } => format!(
            "this archive's query log comes from an older build, and its upgrade writes much of \
             it: it copies the log, writes its names in lower case, or builds an index. The \
             upgrade needs {needed} bytes free and had {free} in the staging directory {}, \
             a folder under TMPDIR that the restore removes, so it did not run here. The \
             restored server upgrades it at its start, and needs that space free on the state \
             root then. Until it does, it records no queries",
            staging(path)
        ),
        state::StoreError::MigrationFailed {
            path,
            version,
            schema: true,
            ..
        } => format!(
            "the upgrade of this archive's query log to version {version} found a schema that is \
             not the one its version names, in the staging directory {}: {error}. A new try \
             fails the same way, so the restored server records no queries until you replace \
             that file",
            staging(path)
        ),
        state::StoreError::MigrationFailed { path, version, .. } => format!(
            "the upgrade of this archive's query log did not finish in the staging directory {}, \
             a folder under TMPDIR that the restore removes: {error}. The file is whole at the \
             last step that committed, version {}. The restored server tries the upgrade again \
             at its start, and records no queries until an upgrade succeeds",
            staging(path),
            version.saturating_sub(1)
        ),
        state::StoreError::Unopenable { path, .. } => format!(
            "the open of this archive's query log failed in the staging directory {}, a folder \
             under TMPDIR that the restore removes: {error}. The restored server tries to open \
             it at its start, and records no queries until it does",
            staging(path)
        ),
        state::StoreError::NotADatabase { problem, .. } if query_log::found_damaged(error) => {
            format!(
                "this archive's query log {problem}. The restored server sets this file aside at \
                 its start and records into a new log"
            )
        }
        error => format!(
            "this archive's query log is not one this build can read, so the restored \
             server records no queries until that file is replaced: {error}"
        ),
    }
}
