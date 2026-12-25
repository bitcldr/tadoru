//! The tree of the query log, `telemetry/`, in an archive: the room that a backup stages at its
//! peak, and the copy of the tree under the holds of the backup.

use std::os::fd::OwnedFd;
use std::path::Path;

use ::query_log::backup::{Copied, CopyError, CutHold, ROLLUPS_LOCK, TREE};
use rustix::fs::{FlockOperation, Mode, OFlags};

use super::keys::OnDisk;
use super::listed::entries_of;
use super::staging::{Place, SLACK};
use super::{Carry, Report, SECRET_DIRECTORIES, SLACK_PER_ENTRY, StoreError};

/// Why an entry under `telemetry/` refuses an archive, after its name.
pub(super) const NO_KIND: &str = "is under telemetry/ and is no segment, no month file and no job \
     file, which are all that a backup writes there";

/// The entries of `manifest` under the tree of the query log.
pub(super) fn entries(manifest: &super::Manifest) -> Vec<std::path::PathBuf> {
    manifest
        .entries
        .iter()
        .filter(|entry| entry.path.starts_with(TREE))
        .map(|entry| entry.path.clone())
        .collect()
}

/// The bytes that the seal of one file adds: its nonce and its tag.
const SEAL_BYTES: u64 = 24 + 16;

/// What a backup stages at its peak, read before any copy and any lock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Sizes {
    /// The state file with its `-wal`: the bound of each snapshot of its parts.
    pub(super) state_file: u64,
    /// Whether a passphrase seals the accounts: their sealed copy stands beside the clear snapshot
    /// until the clear one goes.
    pub(super) sealed: bool,
    /// The generations, the secrets and the tree, with the seal of each secret.
    pub(super) files: u64,
    /// How many files the archive can hold.
    pub(super) count: u64,
}

impl Sizes {
    /// The most bytes that the staging folder holds at once, before the archive.
    pub(super) fn peak(&self) -> u64 {
        let accounts = match self.sealed {
            true => self.state_file.saturating_add(SEAL_BYTES),
            false => 0,
        };
        self.state_file
            .saturating_add(accounts)
            .saturating_add(self.files)
    }

    /// The most bytes of the archive: the staged files and the slack of each entry.
    pub(super) fn archive(&self) -> u64 {
        self.peak()
            .saturating_add(self.count.saturating_mul(SLACK_PER_ENTRY))
            .saturating_add(super::MAX_MANIFEST_BYTES)
    }

    /// Refuse where the place of the staging, or the folder of the archive where the staging is in
    /// `TMPDIR`, has too little room for the backup. Where the two are on one file system, the
    /// staged copies and the archive stand there together, so that one place needs both.
    pub(super) fn room(&self, place: &Place, archive: &Path) -> Result<(), StoreError> {
        let folder = match archive.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        if place.beside() || place.shares_file_system(folder)? {
            let needed = self
                .peak()
                .saturating_add(self.archive())
                .saturating_add(SLACK);
            return place.room(needed, "the backup, with its staged copies and its archive");
        }
        place.room(
            self.peak().saturating_add(SLACK),
            "the staged copies of the backup",
        )?;
        super::staging::room_at(
            folder,
            self.archive().saturating_add(SLACK),
            "the archive of the backup",
        )
    }
}

/// The sizes of a backup of `state_root`, with `state_file` the bytes of the state file and its
/// `-wal`, `sealed` where a passphrase seals the accounts, and `telemetry` where it carries the
/// tree. `carry` names the generations, which are measured by the paths that their copy uses.
pub(super) fn sizes(
    state_root: &Path,
    carry: &Carry,
    state_file: u64,
    sealed: bool,
    telemetry: bool,
) -> Result<Sizes, StoreError> {
    let mut sizes = Sizes {
        state_file,
        sealed,
        files: 0,
        count: 8,
    };
    let generations = state_root.join("generations");
    let carried = match carry {
        Carry::Everything => vec![generations],
        Carry::These(revisions) => revisions
            .iter()
            .map(|wanted| generations.join(wanted.revision.to_string()))
            .collect(),
    };
    for folder in carried {
        let (bytes, count) = under(&folder, 0, &OnDisk::default())?;
        sizes.files = sizes.files.saturating_add(bytes);
        sizes.count = sizes.count.saturating_add(count);
    }
    let keys = OnDisk::at(state_root)?;
    for name in SECRET_DIRECTORIES {
        let (bytes, count) = under(&state_root.join(name), SEAL_BYTES, &keys)?;
        sizes.files = sizes.files.saturating_add(bytes);
        sizes.count = sizes.count.saturating_add(count);
    }
    if telemetry {
        let bytes = ::query_log::backup::tree_bytes(state_root).map_err(|error| {
            StoreError::failed("measuring the query log for the backup", &error)
        })?;
        sizes.files = sizes.files.saturating_add(bytes);
        let (_, count) = under(&state_root.join(TREE), 0, &OnDisk::default())?;
        sizes.count = sizes.count.saturating_add(count);
    }
    Ok(sizes)
}

/// The bytes of the files below `folder`, each with `more` bytes, and how many, by a walk of the
/// path with no link followed below `folder`, and none at its last part. A `folder` that is not there
/// holds none, and one that does not read is an error. Below it, what does not read counts as
/// nothing: the copy refuses it later with its reason, and a prune can delete there while this
/// walks. The directory `keys`, which no backup writes, is not opened.
fn under(folder: &Path, more: u64, keys: &OnDisk) -> Result<(u64, u64), StoreError> {
    let mut found = (0u64, 0u64);
    let mut waiting = vec![folder.to_path_buf()];
    while let Some(next) = waiting.pop() {
        let entries = match entries_of(&next, keys, "measuring a directory for the backup") {
            Ok(Some(entries)) => entries,
            Ok(None) => continue,
            // Looked at after the open, so a folder that a prune deleted before it is none.
            Err(error) if next == folder && !gone(folder) => return Err(error),
            Err(_) => continue,
        };
        for (path, _) in entries {
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                waiting.push(path);
            } else if metadata.is_file() {
                found.0 = found.0.saturating_add(metadata.len()).saturating_add(more);
                found.1 = found.1.saturating_add(1);
            }
        }
    }
    Ok(found)
}

/// Whether nothing is at `path`.
fn gone(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Copy the tree of `state_root` into the staging folder `staging`. The caller holds `prune.lock`
/// shared from before this to after the copy of the part, so the hold of the copy is no new one.
/// The cut of the month files takes `rollups.lock` exclusive, and says first where a writer holds
/// it. Beside a running server (`Carry::These`), a missing lock file refuses, since the writer
/// makes it at its start. With the state root held, no writer runs.
pub(super) fn copy(
    state_root: &Path,
    staging: &Path,
    carry: &Carry,
    report: &mut dyn Report,
) -> Result<Copied, StoreError> {
    let months = |tree: &Path| -> Result<Option<Box<dyn CutHold>>, CopyError> {
        probe(tree, report);
        match (::query_log::backup::hold_cut(tree)?, carry) {
            (Some(lock), _) => Ok(Some(Box::new(lock))),
            (None, Carry::These(_)) => Err(CopyError::NoLock(tree.join(ROLLUPS_LOCK))),
            (None, Carry::Everything) => Ok(None),
        }
    };
    ::query_log::backup::copy_tree(state_root, staging, || Ok(()), months)
        .map_err(|error| StoreError::failed("copying the query log", &error))
}

/// Say in `report` that a writer holds `rollups.lock` of the tree `tree`, where a try of the lock
/// with no wait finds it so. The open of the try closes before the hold of the cut opens the file
/// again, since two opens of one file in one process exclude each other.
fn probe(tree: &Path, report: &mut dyn Report) {
    let opened = |path: &Path| -> rustix::io::Result<OwnedFd> {
        let folder = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        rustix::fs::openat(
            &folder,
            ROLLUPS_LOCK,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    let Ok(file) = opened(tree) else {
        return;
    };
    if rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive)
        == Err(rustix::io::Errno::WOULDBLOCK)
    {
        report.months_wait(&tree.join(ROLLUPS_LOCK));
    }
    drop(file);
}

/// The point between the copy of the tree and the copy of its part, where a test steps in. Nothing
/// happens there outside the tests.
pub(super) fn after_tree() {
    hooks::after_tree();
}

#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn after_tree() {}
}

#[cfg(test)]
pub(super) use hooks::AFTER_TREE;

/// Whether a restore of `staged` puts an entry of the tree in place, so it owns `telemetry/` and
/// sweeps it: the tree of the archive then goes in place of the tree here.
pub(super) fn placed(staged: &super::Staged) -> bool {
    staged
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path.starts_with(TREE) && !staged.left_in_archive(&entry.path))
}

/// Whether the sweep of a tree that a restore owns leaves `relative`, a path from the state root:
/// `telemetry/rollups.lock`, whose inode a holder holds.
pub(super) fn stays(relative: &Path) -> bool {
    relative == Path::new(TREE).join(ROLLUPS_LOCK)
}

/// The point between the copy of the tree and the copy of its part. Outside the tests nothing runs
/// there.
#[cfg(test)]
mod hooks {
    thread_local! {
        /// What a test runs after the copy of the tree and before the copy of its part.
        pub(in crate::backup) static AFTER_TREE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn after_tree() {
        AFTER_TREE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }
}
