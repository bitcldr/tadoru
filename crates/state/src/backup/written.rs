//! The write of an archive around its copies: the place and the room of its staging, the staging
//! folder and its removal, and the tar of the staged files.

use std::path::{Path, PathBuf};

use super::state_file_names;
use super::{
    Backed, MANIFEST, MANIFEST_MAC, Report, StoreError, What, inside, packed, staging, tree,
};

/// The report of [`super::write_reporting`]: the wait for the certificate alone.
pub(super) struct Waits<'a>(pub(super) &'a mut dyn FnMut(&Path));

impl Report for Waits<'_> {
    fn certificate_waits(&mut self, lock: &Path) {
        (self.0)(lock);
    }
}

/// [`super::write()`], with each event of the run said in `report` as it happens.
///
/// It stages beside the archive where the real path of the folder of the archive is safe, else in
/// `TMPDIR` ([`staging::Place::for_backup`]). First it removes the stale staging of a backup that
/// stopped there, and checks the room of the peak. A failure removes the staging folder and the
/// partial archive, and its error names each removal that failed.
pub fn write_with(
    what: &What,
    archive: &Path,
    report: &mut dyn Report,
) -> Result<Backed, StoreError> {
    written(what, archive, report, None)
}

/// The lock that the caller of [`write_with_held`] holds.
#[derive(Debug, Clone, Copy)]
pub enum RunHold<'a> {
    /// The share of the lock of the prune, beside a running server, from before the first look of
    /// the caller at the state root to after it closed every database of it. The backup then takes
    /// no share of its own, and the hold covers the revisions that the caller found, every
    /// snapshot, every copy and the rename.
    Share(&'a crate::prune_lock::PruneLock),
    /// The lock of the state root, with the server stopped.
    Owner(&'a crate::Owner),
}

impl<'a> RunHold<'a> {
    /// The device and the inode of the state root whose lock this is.
    fn root(self) -> (u64, u64) {
        match self {
            Self::Share(share) => share.root(),
            Self::Owner(owner) => owner.root(),
        }
    }

    fn share(self) -> Option<&'a crate::prune_lock::PruneLock> {
        match self {
            Self::Share(share) => Some(share),
            Self::Owner(_) => None,
        }
    }
}

/// [`write_with`] where the caller holds `held`, a lock of the state root. Where another directory
/// took the path of that state root since, it refuses before it removes or makes anything.
pub fn write_with_held(
    what: &What,
    archive: &Path,
    report: &mut dyn Report,
    held: RunHold<'_>,
) -> Result<Backed, StoreError> {
    written(what, archive, report, Some(held))
}

/// The write of [`write_with`], with the hold of the caller where one came in.
fn written(
    what: &What,
    archive: &Path,
    report: &mut dyn Report,
    held: Option<RunHold<'_>>,
) -> Result<Backed, StoreError> {
    let root = staging::HeldRoot::open(&what.state_root, held.map(RunHold::root))?;
    staging::outside(&what.state_root, archive)?;
    let folder = match archive.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let place = staging::Place::for_backup(folder)?;
    root.outside_place(&place, archive)?;
    for stale in staging::stale(&place, staging::BACKUP_PREFIX, true)? {
        report.stale(&stale);
    }
    // The query log only where `telemetry.place` names the state root, or is missing. Where it
    // names the runtime root, the file of the state root is an old copy of a change, and no archive
    // carries it as the log.
    let telemetry_left_out = match what.telemetry {
        false => None,
        true => match ::query_log::place_file::query_log_root(&what.state_root) {
            ::query_log::place_file::QueryLogRoot::State => None,
            ::query_log::place_file::QueryLogRoot::Runtime => Some(String::from(
                "the query log is in memory, and a backup carries only a query log in the state \
                 root",
            )),
            ::query_log::place_file::QueryLogRoot::Unknown(unread) => Some(format!(
                "{unread}, so where the query log is cannot be known"
            )),
        },
    };
    let telemetry = what.telemetry && telemetry_left_out.is_none();

    // The room, before any lock and any copy: the state file by its size with its `-wal`. The file
    // of the old query log is never copied, so it takes no room.
    let [state_file, wal, ..] = state_file_names();
    let with_wal = |folder: &Path| {
        let size = |name: &str| std::fs::metadata(folder.join(name)).map_or(0, |found| found.len());
        size(&state_file).saturating_add(size(&wal))
    };
    // The part of the query log is a snapshot of the state file, inside the bound of its size.
    let sealed = what.passphrase.is_some();
    tree::sizes(
        &what.state_root,
        &what.carry,
        with_wal(&what.state_root),
        sealed,
        telemetry,
    )?
    .room(&place, archive)?;
    let staging = staging::Folder::make(&place, staging::BACKUP_PREFIX, true)?;
    report.staging(staging.path(), place.fell_back(), staging.unclaimed());
    let written = packed(
        what,
        archive,
        (&place, &staging, &root),
        telemetry_left_out,
        (report, held.and_then(RunHold::share)),
    );
    let shown = staging.path().display().to_string();
    match (written, staging.remove()) {
        (Ok(backed), Ok(())) => Ok(backed),
        (Ok(backed), Err(left)) => Err(StoreError::failed(
            "writing the backup",
            &format!(
                "the archive {} is written, and {left}. Remove {shown} by hand",
                backed.archive.display()
            ),
        )),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(left)) => Err(StoreError::failed(
            "writing the backup",
            &format!("{error}. The staging folder {shown} stays: {left}"),
        )),
    }
}

/// The archive, written into `file`: the manifest `text`, its `mac`, and each of `files`, then the
/// gzip end and the sync.
pub(super) fn tarred(
    file: std::fs::File,
    text: &[u8],
    mac: Option<&str>,
    files: &[(PathBuf, PathBuf)],
) -> Result<std::fs::File, StoreError> {
    let compressed = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut writing = tar::Builder::new(compressed);
    let mut header = tar::Header::new_gnu();
    header.set_size(text.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    writing
        .append_data(&mut header, MANIFEST, text)
        .map_err(|error| StoreError::failed("writing the manifest", &error))?;
    // The MAC of those bytes, right after them.
    if let Some(signed) = mac {
        let mut header = tar::Header::new_gnu();
        header.set_size(signed.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        writing
            .append_data(&mut header, MANIFEST_MAC, signed.as_bytes())
            .map_err(|error| StoreError::failed("writing the MAC of the manifest", &error))?;
    }
    for (relative, full) in files {
        writing
            .append_path_with_name(full, inside(relative))
            .map_err(|error| StoreError::failed("adding a file to the archive", &error))?;
    }
    let file = writing
        .into_inner()
        .and_then(flate2::write::GzEncoder::finish)
        .map_err(|error| StoreError::failed("finishing the archive", &error))?;
    file.sync_all()
        .map_err(|error| StoreError::failed("flushing the archive", &error))?;
    Ok(file)
}
