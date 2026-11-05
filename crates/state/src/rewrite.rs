//! The rewrite of a state store with the server stopped (ADR-330,
//! `docs/03-config-store-and-api/08-state-stores.md`, "The rewrite with the server stopped").
//!
//! A store is copied whole by `VACUUM INTO` to `<store>.rewrite`, checked, flushed, and put at the
//! name of the store by an exchange of the two names, which holds the old file aside until it is
//! known to be the held store (`hold.rs`). The copy holds the rows of the store and nothing else: no free page, no unused
//! space inside a page with an old value, no write-ahead log. So the stale copies of deleted and
//! cleared values that every build leaves in pages still in use go with the old file (ADR-324
//! point 6, ADR-328 point 5).
//!
//! One connection holds the source from before the copy to after the rename, with a real
//! `EXCLUSIVE` lock: `locking_mode = EXCLUSIVE` is set on it before its first read, so no other
//! process can read the source, write it, open a journal of it or switch it to write-ahead logging
//! until the rename has published the copy. The copy is checked on that connection, row by row.
//! The order of the flushes is the fold of the write-ahead log into the source (SQLite, with
//! `synchronous = FULL`), the flush of the directory once the log and the side files of the source
//! are gone, the flush of the copy, the rename, and the flush of the directory, so a power cut
//! leaves the old file or the new one, each whole, with no log of the old one beside the new.
//!
//! The source runs in `journal_mode = TRUNCATE` while it is held, and its journal of 0 bytes is
//! unlinked before the copy. In `DELETE` mode the close after the rename deletes the journal by its
//! name, and the name is then the journal of the new file, which a writer that opened the new file
//! can be using. The probe of the lane found that a close in `DELETE` mode deleted that writer's
//! journal, and its commit failed.
//!
//! The command trusts its own process and the folders of the state root and above it (ADR-330,
//! decision 191). The checks of the identities of the root, the source and the copy find an
//! accident and another command of this server, and refuse. A hostile process that can write those
//! folders, the user of the service or root (ADR-172), is outside the promise.

// What the next commits build calls what is here.
#![allow(dead_code)]

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags};

use crate::error::StoreError;

#[cfg(test)]
mod fixture;
#[cfg(test)]
pub(crate) mod hooks;
#[cfg(test)]
mod root_tests;

/// What the name of a copy adds to the name of its store.
pub const COPY_SUFFIX: &str = ".rewrite";

/// The files of a copy that a rewrite which stopped can leave: the copy, and each side file that
/// SQLite can make beside it.
const COPY_SIDES: [&str; 4] = ["", "-journal", "-wal", "-shm"];

/// What a rewrite that refused or stopped left of its store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// It refused before it held the store: every byte of the store is as it was.
    Unchanged,
    /// It refused while it held the store, before the rename. The store is the old file. SQLite
    /// folded its write-ahead log into it and put it in rollback-journal mode, which the next
    /// open sets back.
    SameRows,
    /// The name of the store points at a file that the rewrite did not check. Only a writer of the
    /// state root does this, between the check and the rename.
    Unchecked,
    /// The store is the new file, and the flush of the directory failed. A power cut can bring
    /// back the old file, which holds the same rows.
    Unflushed,
    /// The rename ran, and the name could not be read after it, so the rewrite does not know
    /// which file the name points at.
    Unknown,
}

impl std::fmt::Display for Left {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unchanged => "It is not replaced, and it is unchanged",
            Self::SameRows => "It is not replaced, and it holds the same rows",
            Self::Unchecked => {
                "Its name now points at a file that this rewrite did not check. Stop, and restore \
                 it from an archive"
            }
            Self::Unknown => {
                "The rename ran, and its name could not be read after it. Run the rewrite again, \
                 which reads the file again"
            }
            Self::Unflushed => {
                "It was replaced, and a power cut can still bring back the old file, which holds \
                 the same rows. Run the rewrite again"
            }
        })
    }
}

/// The state root, opened once with no link followed, and the path with no link in it that SQLite
/// opens its files under.
#[derive(Debug)]
pub struct Root {
    handle: OwnedFd,
    /// The path that the operator gave, for the messages.
    path: PathBuf,
    /// The path of the directory with no link in it (`open::resolved`).
    resolved: PathBuf,
    identity: (u64, u64),
}

impl Root {
    /// Open the state root at `state_root`, or `None` where nothing is there. A root that is a
    /// link, or no directory, is refused.
    pub fn open(state_root: &Path) -> Result<Option<Self>, StoreError> {
        if std::fs::symlink_metadata(state_root)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(None);
        }
        let refused = |problem: String| StoreError::Failed {
            operation: "opening the state root for a rewrite",
            problem,
        };
        let handle = rustix::fs::openat(
            rustix::fs::CWD,
            state_root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| match error {
            rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP => refused(format!(
                "{} is a link or no directory, and the rewrite follows no link",
                state_root.display()
            )),
            error => refused(format!(
                "{}: {}",
                state_root.display(),
                std::io::Error::from(error)
            )),
        })?;
        let held = rustix::fs::fstat(&handle).map_err(|error| {
            refused(format!(
                "{}: {}",
                state_root.display(),
                std::io::Error::from(error)
            ))
        })?;
        // Before any lock or sweep, as a restore does: a lock file that root made here would be
        // root's, and the user of the server could not open it again (RW-003).
        let euid = euid();
        if euid == 0 && held.st_uid != 0 {
            return Err(refused(format!(
                "{} belongs to user {}, and a rewrite that runs as root makes files that user \
                 cannot open. Run it as that user, with the server stopped, as in `sudo -u tadoru \
                 tadoru rewrite`",
                state_root.display(),
                held.st_uid
            )));
        }
        let identity = identity_of(&held);
        let resolved = std::fs::canonicalize(state_root)
            .map_err(|error| refused(format!("{}: {error}", state_root.display())))?;
        let root = Self {
            handle,
            path: state_root.to_path_buf(),
            resolved,
            identity,
        };
        root.still().map_err(refused)?;
        Ok(Some(root))
    }

    /// The path that the state root was opened at.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A path that names the opened directory through its descriptor, `/proc/self/fd/N`. The
    /// kernel follows it to the directory that the descriptor holds, wherever that directory went,
    /// so a lock file opened under it is the one in the pinned root (RW-R2-002). Linux, as the
    /// server is.
    pub fn descriptor_path(&self) -> PathBuf {
        use std::os::fd::AsRawFd as _;
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }

    /// Refuse where the path that the operator gave, or the path with no link in it, no longer
    /// names the directory that was opened: for the command, after its locks.
    pub fn still_here(&self) -> Result<(), StoreError> {
        self.still().map_err(|problem| StoreError::Failed {
            operation: "taking the state root for a rewrite",
            problem,
        })
    }

    /// The path of `name` in the root, with no link in the directory, for SQLite.
    fn sqlite_path(&self, name: &str) -> Result<String, String> {
        let path = self.resolved.join(name);
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{} is no UTF-8 path, which SQLite takes", path.display()))
    }

    /// Whether the path with no link in it, and the path that the operator gave with its links
    /// followed, still name the directory that was opened.
    fn still(&self) -> Result<(), String> {
        let named = |path: &Path, flags: AtFlags| {
            rustix::fs::statat(rustix::fs::CWD, path, flags)
                .is_ok_and(|now| identity_of(&now) == self.identity)
        };
        match named(&self.resolved, AtFlags::SYMLINK_NOFOLLOW)
            && named(&self.path, AtFlags::empty())
        {
            true => Ok(()),
            false => Err(format!(
                "{} is no longer the directory that the rewrite opened",
                self.path.display()
            )),
        }
    }

    /// `name` in the root, with no link followed, or `None` where nothing has the name.
    fn stat(&self, name: &str) -> Result<Option<rustix::fs::Stat>, String> {
        match rustix::fs::statat(&self.handle, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => Err(format!("{name}: {}", std::io::Error::from(error))),
        }
    }

    /// The identity of what `name` names, or `None`.
    fn identity_at(&self, name: &str) -> Result<Option<(u64, u64)>, String> {
        Ok(self.stat(name)?.map(|stat| identity_of(&stat)))
    }

    /// Remove `name`, a link as a link. Whether there was one.
    fn unlink(&self, name: &str) -> Result<bool, String> {
        match rustix::fs::unlinkat(&self.handle, name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(format!("deleting {name}: {}", std::io::Error::from(error))),
        }
    }

    /// Flush the directory, so a rename or an unlink in it outlives a power cut, after `after`.
    fn flush(&self, after: Flush) -> Result<(), String> {
        let (name, at, words) = match after {
            Flush::Sweep => ("sync-sweep", Fault::SyncSweep, "deleting the copies"),
            Flush::Source => ("sync-source", Fault::SyncSource, "the fold of the store"),
            Flush::Rename => ("sync-directory", Fault::SyncDirectory, "the rename"),
        };
        step(name);
        fault(at)
            .and_then(|()| rustix::fs::fsync(&self.handle))
            .map_err(|error| {
                format!(
                    "flushing the state root after {words}: {}",
                    std::io::Error::from(error)
                )
            })
    }

    /// The free space of the file system of the root, for the user of this process.
    pub fn free_bytes(&self) -> Result<u64, StoreError> {
        #[cfg(test)]
        if let Some(free) = hooks::free() {
            return free.ok_or_else(|| StoreError::Failed {
                operation: "reading the free space of the state root",
                problem: String::from("a test made it fail"),
            });
        }
        let measured = rustix::fs::fstatvfs(&self.handle).map_err(|error| StoreError::Failed {
            operation: "reading the free space of the state root",
            problem: std::io::Error::from(error).to_string(),
        })?;
        Ok(measured.f_bavail.saturating_mul(measured.f_frsize))
    }
}

/// Which flush of the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flush {
    /// After the sweep of the copies that a rewrite left.
    Sweep,
    /// After the fold of the log of the store and the unlink of its side files, before the copy:
    /// SQLite deletes the log with no flush of the directory of its own, and a log that a power cut
    /// brings back beside the new file would be read over it (RW-004).
    Source,
    /// After the rename.
    Rename,
}

/// The effective user of this process. A test, and a test build of the binary through
/// `TADORU_TEST_REWRITE_EUID`, can give another.
fn euid() -> u32 {
    #[cfg(test)]
    if let Some(euid) = hooks::euid() {
        return euid;
    }
    #[cfg(all(debug_assertions, feature = "test-support"))]
    if let Some(euid) = std::env::var("TADORU_TEST_REWRITE_EUID")
        .ok()
        .and_then(|text| text.parse().ok())
    {
        return euid;
    }
    rustix::process::geteuid().as_raw()
}

/// The device and the inode of a file.
#[allow(
    clippy::unnecessary_cast,
    reason = "the types differ between platforms"
)]
fn identity_of(stat: &rustix::fs::Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// The refusal of `file`, which leaves it as `left`.
fn refusal(file: &'static str, left: Left, problem: impl Into<String>) -> StoreError {
    StoreError::NotRewritten {
        file,
        left,
        problem: problem.into(),
    }
}

/// What the sweep did with a file that a rewrite which stopped left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Swept {
    /// It deleted the file, a copy or the old file of a store: the name of the store holds the
    /// same rows.
    Deleted(String),
    /// The file was a file that another process put at the name of the store while the rewrite
    /// published, which the exchange moved aside: the sweep put it back at the name of the store,
    /// and deleted the copy, under this name.
    PutBack(String),
    /// A file under a name that a rewrite moves aside to, which is neither the old file nor the
    /// copy of that rewrite, or a copy that somebody may have written since, beside the file that it
    /// replaced. The sweep left both, and the look refuses the store while it is there.
    Kept(String),
    /// The sweep could not sort out a file held aside, for the reason given. The look refuses the
    /// store, and the start of the server does not open it.
    Unresolved(String, String),
    /// A copy or a flush that the sweep could not delete or do, for the reason given. Nothing
    /// depends on it: the copy is not the store.
    Failed(String, String),
}

impl Swept {
    /// Whether the store waits for a person, or for a sweep that succeeds: the start does not open
    /// it, and a rewrite refuses it.
    pub fn unresolved(&self) -> bool {
        matches!(self, Self::Kept(_) | Self::Unresolved(..))
    }
}

impl std::fmt::Display for Swept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deleted(name) => {
                write!(
                    formatter,
                    "deleted a copy that an earlier rewrite left, {name}"
                )
            }
            Self::PutBack(name) => write!(
                formatter,
                "put back the file that another process wrote while an earlier rewrite \
                 published its copy, and deleted that copy, {name}"
            ),
            Self::Kept(name) => write!(
                formatter,
                "left {name}, which an earlier rewrite moved aside and which is neither its old \
                 file nor a copy that nobody wrote since"
            ),
            Self::Unresolved(name, problem) => write!(
                formatter,
                "could not sort out {name}, which an earlier rewrite moved aside: {problem}"
            ),
            Self::Failed(name, problem) => {
                write!(formatter, "could not delete {name}: {problem}")
            }
        }
    }
}

/// Delete what a rewrite of `file` that stopped left: the copy and its side files, each a link as
/// a link, and a file that its publication held aside. A copy of `auth.sqlite` holds verifiers, so
/// this runs whether the store is there or not (RW-P-005).
///
/// A file held aside is the old file of the store, which goes; the copy, which goes where nobody
/// wrote it since; or a file that another process put at the name of the store while the rewrite
/// published, which the exchange moved aside. That one goes back to the name of the store where
/// the published copy holds nothing new, and the copy goes (RW-R2-001, RW-R3-002). Anything else
/// stays, unresolved, and the look refuses the store. A failure to delete a copy is harmless and is
/// said apart from a publication that is unresolved (RW-R3-001).
pub(crate) fn sweep_copies(root: &Root, file: &'static str) -> Result<Vec<Swept>, StoreError> {
    let mut swept = Vec::new();
    for side in COPY_SIDES {
        let name = format!("{file}{COPY_SUFFIX}{side}");
        match root.unlink(&name) {
            Ok(true) => swept.push(Swept::Deleted(name)),
            Ok(false) => {}
            Err(problem) => swept.push(Swept::Failed(name, problem)),
        }
    }
    if swept
        .iter()
        .any(|done| matches!(done, Swept::Deleted(_) | Swept::PutBack(_)))
        && let Err(problem) = root.flush(Flush::Sweep)
    {
        swept.push(Swept::Failed(String::from(file), problem));
    }
    Ok(swept)
}

/// A place of the rewrite of one store, past a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gate {
    /// The source is held.
    Held,
    /// The copy is written.
    Copied,
    /// The copy is checked and closed.
    Checked,
    /// The copy is flushed.
    Synced,
    /// Every check passed, right before the copy is moved aside for its exchange.
    Publishing,
    /// The exchange ran: the copy has the name of the store, and the file that had it is aside.
    Exchanged,
    /// The copy has the name of the store.
    Renamed,
}

/// A step whose system call a test makes fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    SyncSweep,
    SyncSource,
    SyncOutput,
    Rename,
    StatAfterRename,
    PutBack,
    SyncDirectory,
}

fn gate(gate: Gate, root: &Root) {
    #[cfg(test)]
    hooks::reach(gate, &root.path);
    let _ = (gate, root);
}

fn step(name: &'static str) {
    #[cfg(test)]
    hooks::record(name);
    let _ = name;
}

fn fault(fault: Fault) -> rustix::io::Result<()> {
    #[cfg(test)]
    if hooks::fails(fault) {
        return Err(rustix::io::Errno::IO);
    }
    // A test build of the binary, for the tests of the start: `TADORU_TEST_REWRITE_FAULT` names
    // the step, as `PutBack`.
    #[cfg(all(debug_assertions, feature = "test-support"))]
    if std::env::var("TADORU_TEST_REWRITE_FAULT").is_ok_and(|name| name == format!("{fault:?}")) {
        return Err(rustix::io::Errno::IO);
    }
    let _ = fault;
    Ok(())
}
