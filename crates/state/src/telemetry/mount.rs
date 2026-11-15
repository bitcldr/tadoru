//! The start of the telemetry store at its place: the checks of a memory mount, the directory
//! `telemetry-<id>`, and the held directory that every open of the store goes through (ADR-340,
//! `11-console-parity/04-logs-and-stats.md`, "The memory mount", task 15).

#![allow(
    dead_code,
    reason = "task 15a4 starts the store at its place, which calls these"
)]

use std::fmt;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{FILE, Retention, Room, Storage, StoreId, Unfit};

#[cfg(target_os = "linux")]
mod memory;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use memory::fake::AfterMake;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use memory::{Entry, Figures, credit, fake, untrusted};

/// Where a start asks the store to run, read from the running revision (`node.toml` and the
/// retention of `server.toml`), with the two roots.
#[derive(Debug, Clone)]
pub struct Asked {
    pub storage: Storage,
    pub room: Room,
    /// The id of `telemetry-<id>`. `None` until `telemetry.place` keeps one (task 16), so the
    /// binary cannot run in memory before that.
    pub id: Option<StoreId>,
    pub retention: Retention,
    pub state_root: PathBuf,
    pub runtime_root: PathBuf,
}

impl Asked {
    /// The store on the disk, in `state_root`, as before ADR-340. The disk reads no runtime root,
    /// so the state root stands in for it.
    pub fn disk(state_root: &Path, retention: Retention) -> Self {
        Self {
            storage: Storage::Disk,
            room: Room::DEFAULT,
            id: None,
            retention,
            state_root: state_root.to_path_buf(),
            runtime_root: state_root.to_path_buf(),
        }
    }
}

/// Why telemetry is off: no query log and no statistics, while DNS runs. The health of task 19
/// gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Off {
    /// A store in memory needs the tmpfs of Linux.
    NotLinux,
    /// A store in memory needs the id that `telemetry.place` keeps, which this build does not.
    NoStoreId,
    /// The counts of `stats_retention_days` do not fit the room.
    Unfit(Unfit),
    /// A root did not open, or a call that reads it failed.
    Unreachable { path: PathBuf, problem: String },
    /// The file system is not a tmpfs. `magic` is its number from `statfs`.
    NotMemory { path: PathBuf, magic: u64 },
    /// The file system is ramfs, which has no size, so nothing bounds a store on it.
    Ramfs { path: PathBuf },
    /// The tmpfs has no size limit, so nothing bounds a store on it.
    Unbounded { path: PathBuf },
    /// The store would be in the state root: the runtime root is the state root, or the
    /// directory of the store is.
    OneDirectory { path: PathBuf },
    /// A directory on the path to the runtime root can be changed by another user.
    OpenPath { path: PathBuf, problem: String },
    /// The directory of the store is not one that this server can use.
    Directory { path: PathBuf, problem: String },
    /// A file of the store is not one that this server can count or use.
    StoreFile { path: PathBuf, problem: String },
    /// The mount does not have the room, with the store that it holds already.
    NoRoom {
        path: PathBuf,
        free: u64,
        held: u64,
        room: Room,
    },
    /// The directory of the store is no longer the one that the start checked.
    Moved { path: PathBuf },
    /// The store did not open, at a place that passed its checks.
    Unopenable { problem: String },
    /// The thread of the writer did not start.
    NoThread { problem: String },
    /// The writer panicked before the store opened.
    Panicked,
}

impl fmt::Display for Off {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLinux => f.write_str("a store in memory needs the tmpfs of Linux"),
            Self::NoStoreId => f.write_str(
                "a store in memory needs the id of its directory that telemetry.place keeps, and \
                 this build keeps none",
            ),
            Self::Unfit(unfit) => write!(f, "{unfit}"),
            Self::Unreachable { path, problem } => write!(f, "{}: {problem}", path.display()),
            Self::NotMemory { path, magic } => write!(
                f,
                "{} is not on a tmpfs (its file system is {magic:#x}), and a store in memory \
                 needs one",
                path.display()
            ),
            Self::Ramfs { path } => write!(
                f,
                "{} is on ramfs, which has no size, so nothing would bound the store. Mount a \
                 tmpfs with a size there",
                path.display()
            ),
            Self::Unbounded { path } => write!(
                f,
                "{} is on a tmpfs with no size limit, so nothing would bound the store. Mount it \
                 with a size",
                path.display()
            ),
            Self::OneDirectory { path } => write!(
                f,
                "{} is the state root, and a store in memory needs a directory of its own on \
                 the runtime root",
                path.display()
            ),
            Self::OpenPath { path, problem } | Self::Directory { path, problem } => {
                write!(f, "{}: {problem}", path.display())
            }
            Self::StoreFile { path, problem } => write!(f, "{}: {problem}", path.display()),
            Self::NoRoom {
                path,
                free,
                held,
                room,
            } => write!(
                f,
                "{} has {free} octets free and the store holds {held}, less than the {} MiB of \
                 telemetry_memory_mib",
                path.display(),
                room.mib()
            ),
            Self::Moved { path } => write!(
                f,
                "{} is no longer the directory that the start checked",
                path.display()
            ),
            Self::Unopenable { problem } => write!(f, "the store did not open: {problem}"),
            Self::NoThread { problem } => write!(f, "its writer did not start: {problem}"),
            Self::Panicked => f.write_str("its writer stopped on a fault before the store opened"),
        }
    }
}

/// The directory of a store in memory, held from its checks for as long as the store lives.
#[derive(Debug)]
pub(crate) struct Held {
    directory: OwnedFd,
    /// The canonical path of the directory, with no link in it, which SQLite opens under.
    path: PathBuf,
    identity: (u64, u64),
}

/// The file of a store and, in memory, the directory held for it: what the writer, the readers,
/// the fold and the recount open.
#[derive(Debug, Clone)]
pub(crate) struct StoreFile {
    path: PathBuf,
    held: Option<Arc<Held>>,
}

impl StoreFile {
    /// A store at `path`, with no directory held: on the disk, as before ADR-340.
    pub(crate) fn at(path: PathBuf) -> Self {
        Self { path, held: None }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn held(&self) -> Option<&Held> {
        self.held.as_deref()
    }
}

/// A place that passed its checks: the file of the store, and in memory the room that bounds its
/// data.
#[derive(Debug)]
pub(crate) struct Placed {
    pub(crate) file: StoreFile,
    pub(crate) room: Option<Room>,
}

/// Settle where the store runs, as [`Asked`] says, or why telemetry is off.
///
/// On the disk, the state root, with no check: the start of before ADR-340. In memory, the checks
/// of "The memory mount", in order: the system, the id, the counts, both roots held, the kind and
/// the size limit of the mount, the identities and the trusted path, the directory of the store
/// and its files, the room, and the directory made last. A refusal before the make makes nothing.
/// The room is a measure and not a reservation: another writer of the mount can take it after.
pub(crate) fn settle(asked: &Asked) -> Result<Placed, Off> {
    match asked.storage {
        Storage::Disk => Ok(Placed {
            file: StoreFile::at(asked.state_root.join(FILE)),
            room: None,
        }),
        Storage::Memory => settle_memory(asked),
    }
}

/// Memory mode needs the tmpfs of Linux, so elsewhere it is refused before any call.
#[cfg(not(target_os = "linux"))]
fn settle_memory(_: &Asked) -> Result<Placed, Off> {
    Err(Off::NotLinux)
}

#[cfg(target_os = "linux")]
fn settle_memory(asked: &Asked) -> Result<Placed, Off> {
    memory::settle(asked)
}

/// The device and the inode of a file.
#[allow(
    clippy::unnecessary_cast,
    reason = "the types differ between platforms"
)]
pub(crate) fn identity_of(stat: &rustix::fs::Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}
