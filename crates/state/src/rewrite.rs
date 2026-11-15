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

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags};

use crate::error::StoreError;

#[cfg(test)]
mod aside_tests;
mod check;
#[cfg(test)]
mod check_tests;
#[cfg(test)]
mod claim_tests;
#[cfg(test)]
mod fixture;
mod hold;
#[cfg(test)]
pub(crate) mod hooks;
#[cfg(test)]
mod look_tests;
#[cfg(test)]
mod root_tests;
#[cfg(test)]
mod store_tests;
mod stores;
#[cfg(test)]
mod tests;

pub(crate) use hold::rewrite_spec;
pub use stores::{LEFT, Store, look, rewrite, sweep, sweep_all};

/// What the name of a copy adds to the name of its store.
pub const COPY_SUFFIX: &str = ".rewrite";

/// The files of a copy that a rewrite which stopped can leave: the copy, and each side file that
/// SQLite can make beside it.
const COPY_SIDES: [&str; 4] = ["", "-journal", "-wal", "-shm"];

/// Free space past the copy of a store, for the schema, the pointer map, a page of a forget and its
/// journal, and rounding.
const MARGIN: u64 = 16 * 1024 * 1024;

/// The size of the header of a database file.
const HEADER: usize = 100;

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

/// How a store is checked after its copy (maintainer decision 152).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// `PRAGMA integrity_check`: every page, and each index against its table.
    Integrity,
    /// `PRAGMA quick_check`: every page, and no index against its table. For the query log,
    /// where the full check reads each index once per row. The row comparison holds the rows.
    Quick,
}

/// What the rewrite knows of one store.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Spec {
    /// The name of the store under the state root.
    pub(crate) file: &'static str,
    /// The newest schema version of this build. A store at another refuses.
    pub(crate) newest: u32,
    /// The tables that the store holds at that version, so a database of another kind under its
    /// name refuses.
    pub(crate) tables: &'static [&'static str],
    /// The `application_id` that the store writes.
    pub(crate) application_id: i64,
    pub(crate) check: Check,
    /// Whether the copy forgets the count of the pages of the hourly lists (`telemetry.sqlite`,
    /// ADR-323): the copy packs their trees into fewer pages than the count says.
    pub(crate) lists: bool,
    /// The files of a start that did not finish with the store. Each refuses the store.
    pub(crate) blockers: &'static [&'static str],
}

/// The auto-vacuum mode of a file, as its header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoVacuum {
    None,
    Full,
    Incremental,
}

/// What the look at a store before any write found: its figures, and the identity of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// The name of the store under the state root.
    pub file: &'static str,
    /// The bytes of the main file.
    pub main_bytes: u64,
    /// The bytes of its write-ahead log, 0 where there is none.
    pub wal_bytes: u64,
    /// The bytes of the free pages that the header counts.
    pub free_bytes: u64,
    /// About the bytes of the copy: the pages in use.
    pub after_bytes: u64,
    /// About the free space that the rewrite of this store needs at its peak.
    pub needed_bytes: u64,
    pub auto_vacuum: AutoVacuum,
    identity: (u64, u64),
}

/// What the rewrite of a store did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewritten {
    /// The name of the store under the state root.
    pub file: &'static str,
    /// The bytes of the main file and its write-ahead log before.
    pub before_bytes: u64,
    /// The bytes of the new file.
    pub after_bytes: u64,
    /// The auto-vacuum mode that the old file had. The new one has `Incremental`.
    pub auto_vacuum: AutoVacuum,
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

    /// A path that names the opened directory through its descriptor, `/proc/self/fd/N`, for
    /// SQLite, which opens a file by a path. The kernel follows it to the directory that the
    /// descriptor holds, wherever that directory went, so the file opened under it is the one in
    /// the pinned root (RW-R2-002). Linux, as the server is. Nothing else uses it: a lock file is
    /// opened under the descriptor itself ([`Self::take_accounts_waiting`]), because the open of
    /// this path with nothing under it was refused in some runs (decision 621).
    pub fn descriptor_path(&self) -> PathBuf {
        use std::os::fd::AsRawFd as _;
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }

    /// Take the gate and the lock of the accounts, exclusive, in the pinned root: each file is
    /// made and held with `openat` under the descriptor of the root, with no link followed, so no
    /// directory that moved above the root sends one to another root. `waiting` runs once where
    /// an account command holds either, before the wait. See [`crate::auth_lock::AuthLock`].
    pub fn take_accounts_waiting(
        &self,
        waiting: impl FnMut(),
    ) -> Result<crate::auth_lock::AuthLock, StoreError> {
        use std::os::fd::AsFd as _;
        crate::auth_lock::AuthLock::take_waiting_in(
            crate::flock::Place {
                directory: self.handle.as_fd(),
                shown: &self.path,
            },
            waiting,
        )
    }

    /// Whether the pinned root holds the mark of a restore that did not finish, read through its
    /// descriptor.
    pub fn unfinished_restore(&self) -> Result<bool, StoreError> {
        self.stat(crate::backup::UNFINISHED)
            .map(|found| found.is_some())
            .map_err(|problem| StoreError::Failed {
                operation: "reading the mark of a restore",
                problem,
            })
    }

    /// Take the lock of the pinned root, `owner.sqlite`, as `Owner::take` does, bound to the
    /// directory of the descriptor (RW-R2-002). The file is made through the descriptor where it is
    /// missing, and opened with no create, so no other directory gets one. SQLite opens a file by a
    /// path, and resolves each link of it itself, so after the open the claim must be on the file
    /// of the pinned root: this process must hold that file open, which only the open of the claim
    /// does.
    pub fn claim(&self) -> Result<crate::Owner, StoreError> {
        let shown = self.path.join(crate::owner::FILE);
        let failed = |problem: String| StoreError::Unopenable {
            path: shown.clone(),
            problem,
        };
        match rustix::fs::openat(
            &self.handle,
            crate::owner::FILE,
            OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            crate::open::rustix_mode(0o644),
        ) {
            Ok(_) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(failed(std::io::Error::from(error).to_string())),
        }
        let owner =
            crate::Owner::take_existing(&self.descriptor_path()).map_err(|error| match error {
                StoreError::Owned { .. } => StoreError::Owned {
                    path: shown.clone(),
                },
                StoreError::Unopenable { problem, .. }
                | StoreError::NotADatabase { problem, .. } => failed(problem),
                other => other,
            })?;
        match self.holds_open(crate::owner::FILE).map_err(failed)? {
            true => Ok(owner),
            false => Err(failed(String::from(
                "the lock that this took is not the one in the state root that the rewrite \
                 opened, because a directory above it moved. Put it back, and run this again",
            ))),
        }
    }

    /// Whether this process holds the file `name` of the pinned root open, as `/proc/self/fd`
    /// lists the open files.
    fn holds_open(&self, name: &str) -> Result<bool, String> {
        let Some(wanted) = self.identity_at(name)? else {
            return Ok(false);
        };
        let listed = |error: rustix::io::Errno| {
            format!("listing the open files: {}", std::io::Error::from(error))
        };
        let directory = rustix::fs::open(
            "/proc/self/fd",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(listed)?;
        for entry in rustix::fs::Dir::read_from(&directory).map_err(listed)? {
            let entry = entry.map_err(listed)?;
            match rustix::fs::statat(&directory, entry.file_name(), AtFlags::empty()) {
                Ok(open) if identity_of(&open) == wanted => return Ok(true),
                Ok(_) => {}
                // A descriptor that another thread closed between the listing and the look. Any
                // other refusal means that the list is not complete, and "not held" would be a
                // guess (RW-A-001).
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::BADF) => {}
                Err(error) => return Err(listed(error)),
            }
        }
        Ok(false)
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

/// The prefix of the name under which the publication of `file` holds a file aside (see `hold`).
/// The name ends with the device and the inode of the held store, the inode of the copy and the
/// digest of the copy as it was checked, so a sweep after a crash tells the old file, the copy and
/// a file of another process apart, and finds a copy that somebody wrote since (RW-R3-002).
fn aside_prefix(file: &str) -> String {
    format!("{file}{COPY_SUFFIX}-aside-")
}

/// The name under which the publication of `file` holds a file aside.
fn aside_name(file: &str, source: (u64, u64), copy: (u64, u64), digest: &str) -> String {
    format!(
        "{}{}-{}-{}-{digest}",
        aside_prefix(file),
        source.0,
        source.1,
        copy.1
    )
}

/// [`aside_name`], with the digest of the file at `copy_path`, for the tests of the start of the
/// binary, which make the files that a publication that stopped leaves. Only a test build has it.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub fn aside_name_for_tests(
    file: &str,
    source: (u64, u64),
    copy: (u64, u64),
    copy_path: &Path,
) -> std::io::Result<String> {
    let digest = blake3::hash(&std::fs::read(copy_path)?)
        .to_hex()
        .to_string();
    Ok(aside_name(file, source, copy, &digest))
}

/// What an aside name holds.
struct Aside {
    /// The device and the inode of the held store.
    source: (u64, u64),
    /// The device and the inode of the copy.
    copy: (u64, u64),
    /// The digest of the copy as it was checked.
    digest: String,
}

/// What an aside name of `file` holds: the held store, the copy on its device, and the digest of
/// the copy.
fn aside_identities(file: &str, name: &str) -> Option<Aside> {
    let rest = name.strip_prefix(&aside_prefix(file))?;
    let mut parts = rest.split('-');
    let mut number = || parts.next().and_then(|part| part.parse::<u64>().ok());
    let (Some(dev), Some(source), Some(copy)) = (number(), number(), number()) else {
        return None;
    };
    let digest = parts.next()?;
    if parts.next().is_some()
        || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(Aside {
        source: (dev, source),
        copy: (dev, copy),
        digest: digest.to_owned(),
    })
}

/// The digest of the whole file that `file` holds open: BLAKE3, in hexadecimal.
fn digest_of(file: &OwnedFd) -> Result<String, String> {
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut offset = 0u64;
    loop {
        let read = rustix::io::pread(file, &mut buffer[..], offset)
            .map_err(|error| format!("reading the copy: {}", std::io::Error::from(error)))?;
        if read == 0 {
            return Ok(hasher.finalize().to_hex().to_string());
        }
        hasher.update(&buffer[..read]);
        offset += read as u64;
    }
}

/// The copy at `name`, held with an exclusive lock of SQLite, where it is still the copy that the
/// rewrite checked: in rollback-journal mode, with no journal or log beside it, and of the digest
/// `digest`. `None` where any of that does not hold, or another connection has it: the copy may
/// hold changes that somebody committed since, so it must not be discarded (RW-R3-002).
fn untouched(
    root: &Root,
    name: &str,
    digest: &str,
) -> Result<Option<rusqlite::Connection>, String> {
    for side in ["-wal", "-journal"] {
        if root.stat(&format!("{name}{side}"))?.is_some() {
            return Ok(None);
        }
    }
    let opened = rustix::fs::openat(
        &root.handle,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| format!("{name}: {}", std::io::Error::from(error)))?;
    let mut header = [0u8; 20];
    if rustix::io::pread(&opened, &mut header[..], 0).map_err(|error| error.to_string())? < 20
        || header[18] != 1
        || header[19] != 1
    {
        return Ok(None);
    }
    let connection = rusqlite::Connection::open_with_flags(
        root.sqlite_path(name)?,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| format!("opening {name}: {error}"))?;
    let locked = connection
        .execute_batch("PRAGMA main.locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT;")
        .and_then(|()| connection.busy_timeout(std::time::Duration::ZERO));
    if locked.is_err() {
        return Ok(None);
    }
    // The name still names the file whose digest is read, under the lock.
    let same = root.identity_at(name)?
        == Some(identity_of(
            &rustix::fs::fstat(&opened).map_err(|error| error.to_string())?,
        ));
    match same && digest_of(&opened)? == digest {
        true => Ok(Some(connection)),
        false => Ok(None),
    }
}

/// The names in the root that start with the aside prefix of `file`.
fn aside_names(root: &Root, file: &str) -> Result<Vec<String>, String> {
    let prefix = aside_prefix(file);
    let listing = rustix::fs::Dir::read_from(&root.handle)
        .map_err(|error| format!("listing the state root: {}", std::io::Error::from(error)))?;
    let mut names = Vec::new();
    for entry in listing {
        let entry = entry
            .map_err(|error| format!("listing the state root: {}", std::io::Error::from(error)))?;
        let name = entry.file_name().to_bytes();
        if name.starts_with(prefix.as_bytes()) {
            names.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    names.sort();
    Ok(names)
}

impl Root {
    /// Whether the root holds a file that a publication of `file` held aside.
    pub(crate) fn holds_aside(&self, file: &str) -> Result<bool, StoreError> {
        aside_names(self, file)
            .map(|names| !names.is_empty())
            .map_err(|problem| StoreError::Failed {
                operation: "listing the state root",
                problem,
            })
    }
}

/// Sort out one file that the publication of `file` held aside, under `name`.
fn sort_out(root: &Root, file: &str, name: String) -> Result<Swept, String> {
    let Some(Aside {
        source,
        copy,
        digest,
    }) = aside_identities(file, &name)
    else {
        return Ok(Swept::Kept(name));
    };
    let held = root.identity_at(&name)?;
    if held == Some(source) {
        // The old file of the store: the copy took its name.
        root.unlink(&name)?;
        return Ok(Swept::Deleted(name));
    }
    if held == Some(copy) {
        // The copy, before the exchange or after a put back: it goes only where nobody wrote it,
        // since it may have had the name of the store for a moment.
        let Some(lock) = untouched(root, &name, &digest)? else {
            return Ok(Swept::Kept(name));
        };
        root.unlink(&name)?;
        drop(lock);
        return Ok(Swept::Deleted(name));
    }
    if root.identity_at(file)? != Some(copy) {
        return Ok(Swept::Kept(name));
    }
    // A file of another process beside the published copy. It goes back only where the copy holds
    // nothing that anybody committed since, and the copy stays locked until it is deleted.
    for side in ["-wal", "-journal"] {
        if root.stat(&format!("{name}{side}"))?.is_some() {
            return Ok(Swept::Kept(name));
        }
    }
    let Some(lock) = untouched(root, file, &digest)? else {
        return Ok(Swept::Kept(name));
    };
    fault(Fault::PutBack)
        .and_then(|()| {
            rustix::fs::renameat_with(
                &root.handle,
                name.as_str(),
                &root.handle,
                file,
                rustix::fs::RenameFlags::EXCHANGE,
            )
        })
        .map_err(|error| format!("putting back {file}: {}", std::io::Error::from(error)))?;
    if root.identity_at(&name)? == Some(copy) {
        root.unlink(&name)?;
    }
    drop(lock);
    Ok(Swept::PutBack(name))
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
    match aside_names(root, file) {
        Ok(names) => {
            for name in names {
                let shown = name.clone();
                swept.push(
                    sort_out(root, file, name)
                        .unwrap_or_else(|problem| Swept::Unresolved(shown, problem)),
                );
            }
        }
        Err(problem) => swept.push(Swept::Unresolved(String::from(file), problem)),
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

/// Look at the store of `spec` before any write, with no SQLite connection, so a refusal here
/// leaves every byte as it was (RW-P-004). `None` where it has no file.
pub(crate) fn look_at(root: &Root, spec: &Spec) -> Result<Option<Look>, StoreError> {
    let file = spec.file;
    let unchanged = |problem: String| refusal(file, Left::Unchanged, problem);
    for blocker in spec.blockers {
        if root.stat(blocker).map_err(unchanged)?.is_some() {
            return Err(unchanged(format!(
                "a start of the server did not finish with it, and left {blocker}. Start the \
                 server once, stop it, and run this again"
            )));
        }
    }
    if let Some(name) = aside_names(root, file).map_err(unchanged)?.first() {
        return Err(unchanged(format!(
            "{name} is there, which an earlier rewrite moved aside and which is neither its old \
             file nor a copy that nobody wrote since. Look at it and at {file}: keep the one \
             that holds the rows you need under the name {file}, delete the other, and run this \
             again"
        )));
    }
    let Some(stat) = root.stat(file).map_err(unchanged)? else {
        return Ok(None);
    };
    let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
    match kind {
        rustix::fs::FileType::RegularFile => {}
        rustix::fs::FileType::Symlink => {
            return Err(unchanged(String::from(
                "it is a link, and the rewrite follows none",
            )));
        }
        _ => return Err(unchanged(String::from("it is not a regular file"))),
    }
    let euid = euid();
    if stat.st_uid != euid {
        return Err(unchanged(format!(
            "it belongs to user {}, and this runs as user {euid}. Run the rewrite as the user of \
             the server, as in `sudo -u tadoru tadoru rewrite`",
            stat.st_uid
        )));
    }
    let opened = rustix::fs::openat(
        &root.handle,
        file,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| unchanged(std::io::Error::from(error).to_string()))?;
    let held = rustix::fs::fstat(&opened)
        .map_err(|error| unchanged(std::io::Error::from(error).to_string()))?;
    let identity = identity_of(&held);
    if identity != identity_of(&stat) {
        return Err(unchanged(String::from(
            "it was replaced while the rewrite looked at it",
        )));
    }
    let main_bytes = u64::try_from(held.st_size).unwrap_or(0);
    let mut bytes = [0u8; HEADER];
    std::fs::File::from(opened)
        .read_exact(&mut bytes)
        .map_err(|_| unchanged(String::from("it is not a database of this server")))?;
    let header = Header::read(&bytes)
        .ok_or_else(|| unchanged(String::from("it is not a database of this server")))?;
    let mut wal_bytes = 0;
    for side in ["-wal", "-shm"] {
        let name = format!("{file}{side}");
        let Some(stat) = root.stat(&name).map_err(unchanged)? else {
            continue;
        };
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(unchanged(format!(
                "{name} is not a regular file, and the rewrite follows no link"
            )));
        }
        if side == "-wal" {
            wal_bytes = u64::try_from(stat.st_size).unwrap_or(0);
        }
    }
    let pages = header
        .page_count
        .unwrap_or(0)
        .max(main_bytes / header.page_size);
    let free = header.freelist.min(pages);
    let after_bytes = (pages - free).saturating_mul(header.page_size);
    // The frames of the log past the end of the file can add pages, and the size of the log
    // bounds them. The fold grows the file by up to the log while the log is still there, and the
    // log goes before the copy begins, so this bound covers the fold too.
    Ok(Some(Look {
        file,
        main_bytes,
        wal_bytes,
        free_bytes: free.saturating_mul(header.page_size),
        after_bytes,
        needed_bytes: copy_needed(after_bytes.saturating_add(wal_bytes)),
        auto_vacuum: header.auto_vacuum,
        identity,
    }))
}

/// About the free space that a copy of `live` bytes of pages needs: the pages, one pointer-map page
/// for every 64 at most, and [`MARGIN`].
fn copy_needed(live: u64) -> u64 {
    live.saturating_add(live / 64).saturating_add(MARGIN)
}

/// What the header of a database file says (sqlite.org/fileformat.html, section 1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    page_size: u64,
    /// The count of pages in the header, where the header says that it is valid.
    page_count: Option<u64>,
    freelist: u64,
    auto_vacuum: AutoVacuum,
}

impl Header {
    /// The header of a database file, or `None` where `bytes` is no such header.
    fn read(bytes: &[u8; HEADER]) -> Option<Self> {
        if &bytes[..16] != b"SQLite format 3\0" {
            return None;
        }
        let word = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let page_size = match u16::from_be_bytes([bytes[16], bytes[17]]) {
            1 => 65_536,
            size if size >= 512 && size.is_power_of_two() => u64::from(size),
            _ => return None,
        };
        // Bytes 28 to 31 are valid where the version at 92 equals the change counter at 24.
        let page_count = (word(24) == word(92) && word(28) > 0).then(|| u64::from(word(28)));
        let auto_vacuum = match (word(52), word(64)) {
            (0, _) => AutoVacuum::None,
            (_, 0) => AutoVacuum::Full,
            _ => AutoVacuum::Incremental,
        };
        Some(Self {
            page_size,
            page_count,
            freelist: u64::from(word(36)),
            auto_vacuum,
        })
    }
}

/// Bytes as a person reads them, for the figures of the rewrite, which are estimates.
pub fn size_in_words(bytes: u64) -> String {
    #[allow(
        clippy::cast_precision_loss,
        reason = "a figure for a person, to one decimal"
    )]
    let at = |unit: u32| bytes as f64 / f64::from(1u32 << unit);
    match bytes {
        small if small < 1024 => format!("{small} bytes"),
        small if small < 1 << 20 => format!("{:.1} KiB", at(10)),
        small if small < 1 << 30 => format!("{:.1} MiB", at(20)),
        _ => format!("{:.1} GiB", at(30)),
    }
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
