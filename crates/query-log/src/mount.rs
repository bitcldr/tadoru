//! The start of the log of segments at its place: the checks of a memory mount, the directory
//! `telemetry-<id>`, and the held directory that the tree of the log is made in.
//!
//! In memory, [`settle_tree`] checks the directory of the tree and keeps a descriptor of it, with
//! its identity, in a [`Held`]. The [`PlacedTree`] of the start holds it until the start ends. The
//! path to the runtime root must be a trusted path, which only root or the account of the server
//! can change. [`PlacedTree::make`] checks that the name is still the held directory before the
//! make, and that the root that the make opened is that directory after it.
//!
//! What the checks do not hold against. The runtime root is trusted to the account of the server
//! and to root, as the state root is. Between the first check and the make, either can swap the
//! directory, and the make can then leave an empty folder at the name before it refuses. The
//! checks catch a mistake, such as a remount or a directory moved by hand. They are no wall
//! against those two accounts.

use std::fmt;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{Retention, Room, Storage, StoreId, Unfit};
pub(crate) use crate::open::identity_of;

#[cfg(test)]
pub(crate) mod hooks;
#[cfg(target_os = "linux")]
mod memory;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use memory::fake::AfterMake;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use memory::untrusted;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use memory::{Figures, MOST_ENTRIES, fake};
#[cfg(all(test, target_os = "linux"))]
mod tree_tests;

#[cfg(test)]
mod bounds_figures_tests;
#[cfg(test)]
mod bounds_peak_tests;
#[cfg(test)]
mod bounds_reads_tests;
#[cfg(test)]
mod bounds_rollup_tests;
#[cfg(test)]
mod bounds_tests;
#[cfg(all(test, target_os = "linux"))]
mod flood_tests;
#[cfg(all(test, target_os = "linux"))]
mod peak_tests;

/// Where a start asks the store to run, read from the running revision (`node.toml` and the
/// retention of `server.toml`), with the two roots.
#[derive(Debug, Clone)]
pub struct Asked {
    pub storage: Storage,
    pub room: Room,
    /// Where the id of `telemetry-<id>` comes from.
    pub id: IdFrom,
    pub retention: Retention,
    pub state_root: PathBuf,
    pub runtime_root: PathBuf,
}

/// Where a start takes the id of the directory of a store in memory, and whether it keeps the
/// place in `telemetry.place`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdFrom {
    /// The server: the id and the effective place come from `STATE_ROOT/telemetry.place`, which
    /// the start reads, and writes where the place changes.
    PlaceFile,
    /// An id that the caller gives, with no file: the tests of a store in memory.
    Given(StoreId),
    /// No id and no file: a store on the disk, whose place is the state root ([`Asked::disk`]).
    None,
}

impl Asked {
    /// The store on the disk, in `state_root`, as before a store could live in memory. The disk
    /// reads no runtime root, so the state root stands in for it.
    pub fn disk(state_root: &Path, retention: Retention) -> Self {
        Self {
            storage: Storage::Disk,
            room: Room::DEFAULT,
            id: IdFrom::None,
            retention,
            state_root: state_root.to_path_buf(),
            runtime_root: state_root.to_path_buf(),
        }
    }
}

/// Why telemetry is off: no query log and no statistics, while DNS runs. The field `telemetry` of
/// the health gives it as `off`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Off {
    /// A store in memory needs the tmpfs of Linux.
    NotLinux,
    /// A store in memory needs an id of its directory, and this start was given none.
    NoStoreId,
    /// `telemetry.place` does not read, so a store in memory has no id, and the place of an older
    /// copy is not known. Nothing is made or deleted.
    PlaceUnread { problem: String },
    /// `telemetry.place` was missing and could not be written, so a store in memory has no id that
    /// a later start can find.
    PlaceUnwritten { problem: String },
    /// `telemetry.place` does not durably name the store that opened: its write or its sync
    /// failed where the place, the identity or the boot changes, or the sync after its read failed.
    /// The log is off at this start, so every store that took rows is at the place that the file
    /// names or at its pending record.
    PlaceUnrecorded { problem: String },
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
    /// The room of a store in memory could not be measured before a step of its migration, so the
    /// step did not run, and every row stays.
    Unmeasured { problem: String },
    /// The thread of the writer did not start.
    NoThread { problem: String },
    /// The writer panicked before the store opened.
    Panicked,
    /// The room of a store in memory is under the least that the log needs, so it does not
    /// start. Nothing was made.
    BelowLeast { room: Room },
    /// The tree is still held by an earlier run in this process that did not end its stop.
    Busy { problem: String },
}

impl fmt::Display for Off {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLinux => f.write_str("a store in memory needs the tmpfs of Linux"),
            Self::NoStoreId => f.write_str("a store in memory needs the id of its directory"),
            Self::PlaceUnread { problem } => write!(
                f,
                "{problem}, so the store in memory has no id, and nothing is made or deleted. \
                 Stop the server and delete telemetry.place to start a new store"
            ),
            Self::PlaceUnwritten { problem } => write!(
                f,
                "telemetry.place could not be written ({problem}), so a later start cannot find \
                 the id of a store in memory"
            ),
            Self::PlaceUnrecorded { problem } => write!(
                f,
                "telemetry.place could not record where the query log runs ({problem}), so the \
                 log is off at this start. The next start tries again"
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
            Self::Unmeasured { problem } => write!(
                f,
                "the room of the store in memory could not be measured for its upgrade, so it \
                 runs no step and keeps every row: {problem}"
            ),
            Self::NoThread { problem } => write!(f, "its writer did not start: {problem}"),
            Self::Panicked => f.write_str("its writer stopped on a fault before the store opened"),
            Self::BelowLeast { room } => write!(
                f,
                "a query log in memory needs telemetry_memory_mib of {least} MiB or more, and it \
                 has {room} MiB. Raise telemetry_memory_mib, or set telemetry_storage to disk",
                least = Room::LEAST_IN_MEMORY,
                room = room.mib(),
            ),
            Self::Busy { problem } => write!(f, "the tree of the log did not start: {problem}"),
        }
    }
}

/// The directory of a store in memory, held from its checks to the end of the start.
#[derive(Debug)]
pub(crate) struct Held {
    /// The descriptor of the checked directory, held while the start runs, so that its inode
    /// cannot go back to the system and come again at its name: the identity checks of the make of
    /// the tree compare with it.
    #[expect(dead_code, reason = "held, never read: the hold is what it gives")]
    directory: OwnedFd,
    /// The canonical path of the directory, with no link in it, which the tree of the log is made
    /// in.
    path: PathBuf,
    identity: (u64, u64),
    /// The device and the inode of the runtime root, from the descriptor that the checks held.
    runtime_root: (u64, u64),
    /// The room of the store, `telemetry_memory_mib`.
    room: Room,
}

impl Held {
    /// The device and the inode of the directory, as the checks saw it.
    pub(crate) fn identity(&self) -> (u64, u64) {
        self.identity
    }

    /// The device and the inode of the runtime root that holds the directory, as the checks saw
    /// it.
    pub(crate) fn runtime_root(&self) -> (u64, u64) {
        self.runtime_root
    }

    pub(crate) fn room(&self) -> Room {
        self.room
    }

    /// The canonical path of the directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// The name of the tree of the segment log in the state root.
pub(crate) const TREE: &str = "telemetry";

/// What the files of a tree of the segment log may take: the files of the log, the size at which
/// a segment seals, and in memory the half of the room for the month files of the rollups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budget {
    pub(crate) log_bytes: u64,
    pub(crate) size_bound: u64,
    pub(crate) rollups_bytes: Option<u64>,
}

impl Budget {
    fn of(log_bytes: u64, rollups_bytes: Option<u64>) -> Self {
        Self {
            log_bytes,
            size_bound: crate::segment::segment_bytes(log_bytes >> 20),
            rollups_bytes,
        }
    }
}

/// A tree of the segment log whose place passed its checks: the folder `name` in `parent`, which
/// [`PlacedTree::make`] makes and opens, with its budget, and in memory the directory held for it.
#[derive(Debug)]
pub(crate) struct PlacedTree {
    pub(crate) parent: PathBuf,
    pub(crate) name: String,
    pub(crate) held: Option<Arc<Held>>,
    pub(crate) budget: Budget,
    /// Whether this start made the directory of the tree in memory.
    pub(crate) made: bool,
}

impl PlacedTree {
    /// The folder of the tree.
    pub(crate) fn path(&self) -> PathBuf {
        self.parent.join(&self.name)
    }

    /// The view of the place for the record of `telemetry.place`: the state root on the disk, as
    /// the store of before recorded it, and in memory the held directory of the tree.
    pub(crate) fn at(&self) -> crate::placing::At<'_> {
        crate::placing::At {
            held: self.held.as_deref(),
            directory: self.held.as_deref().map_or(&self.parent, Held::path),
            made: self.made,
        }
    }

    /// Where the store runs, for the health once it is ready: the folder of the tree, and in
    /// memory its room.
    pub(crate) fn effective(&self) -> crate::Effective {
        let directory = self.path();
        match &self.held {
            Some(held) => crate::Effective::Memory {
                directory,
                room: held.room(),
            },
            None => crate::Effective::Disk { directory },
        }
    }

    /// Make and open the tree of this place. On the disk this is `durable::Tree::make`.
    ///
    /// In memory, the name must first still be the held directory, by `lstat`. So a name that is
    /// already missing refuses, and the make makes no folder for it. The check narrows the race
    /// with another process but does not close it: a name that goes between the check and the make
    /// can still get an empty folder from the make. The root that the make opened must then be the
    /// held directory, by its device and inode, so any directory at the name other than the held
    /// one refuses. The tree drops before the refusal returns. Where the make fails, and the name
    /// is no longer the held directory, the refusal says so too.
    ///
    /// # Errors
    ///
    /// [`Off::Moved`] where the name or the opened root is not the held directory, also after a
    /// make that failed, and [`Off::Unopenable`] where the make failed at the held directory.
    pub(crate) fn make(
        &self,
        keep_out: Arc<dyn crate::keep_out::KeepBackupsOut>,
    ) -> Result<crate::durable::Tree, TreeOff> {
        let path = self.parent.join(&self.name);
        let moved = || TreeOff::Off(Off::Moved { path: path.clone() });
        let held_at_name = |held: &Held| {
            rustix::fs::lstat(&path)
                .is_ok_and(|stat| is_directory(&stat) && identity_of(&stat) == held.identity())
        };
        if let Some(held) = &self.held {
            if !held_at_name(held) {
                return Err(moved());
            }
            #[cfg(test)]
            hooks::run(&path);
        }
        let tree = match crate::durable::Tree::make(&self.parent, &self.name, keep_out) {
            Ok(tree) => tree,
            Err(_) if self.held.as_deref().is_some_and(|held| !held_at_name(held)) => {
                return Err(moved());
            }
            Err(error) => {
                return Err(TreeOff::Off(Off::Unopenable {
                    problem: error.to_string(),
                }));
            }
        };
        match &self.held {
            Some(held) if tree.root_identity() != held.identity() => Err(moved()),
            _ => Ok(tree),
        }
    }
}

/// Why a tree of the segment log does not start at its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TreeOff {
    /// The room of memory mode is under [`Room::LEAST_IN_MEMORY`], which the half of the log needs
    /// for its reserve and two segments of rows. Nothing was called or made.
    BelowLeast { room: Room },
    /// A check of the place refused.
    Off(Off),
}

impl From<Off> for TreeOff {
    fn from(off: Off) -> Self {
        Self::Off(off)
    }
}

impl fmt::Display for TreeOff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BelowLeast { room } => write!(
                f,
                "a query log in memory needs telemetry_memory_mib of {least} MiB or more, and it \
                 has {room} MiB",
                least = Room::LEAST_IN_MEMORY,
                room = room.mib(),
            ),
            Self::Off(off) => off.fmt(f),
        }
    }
}

/// Settle where the tree of the segment log runs, as [`Asked`] says, or why it does not.
///
/// On the disk, the folder `telemetry` of the state root, with no check, and a log of
/// `retention_mib`. In memory, a room under [`Room::LEAST_IN_MEMORY`] refuses first. Then the checks
/// of [`settle`] run in their order, and the room counts each file of the tree once. The log takes
/// [`Room::log_bytes`], and the rollups [`Room::rollups_bytes`].
pub(crate) fn settle_tree(asked: &Asked) -> Result<PlacedTree, TreeOff> {
    match asked.storage {
        Storage::Disk => Ok(PlacedTree {
            parent: asked.state_root.clone(),
            name: TREE.to_owned(),
            held: None,
            budget: Budget::of(asked.retention.max_bytes, None),
            made: false,
        }),
        Storage::Memory => {
            let room = asked.room;
            if room.mib() < Room::LEAST_IN_MEMORY {
                return Err(TreeOff::BelowLeast { room });
            }
            let (held, parent, name, made) = settle_tree_memory(asked)?;
            let log_bytes = room.log_bytes(asked.retention.max_bytes >> 20);
            Ok(PlacedTree {
                parent,
                name,
                held: Some(held),
                budget: Budget::of(log_bytes, Some(room.rollups_bytes())),
                made,
            })
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn settle_tree_memory(_: &Asked) -> Result<(Arc<Held>, PathBuf, String, bool), Off> {
    Err(Off::NotLinux)
}

#[cfg(target_os = "linux")]
fn settle_tree_memory(asked: &Asked) -> Result<(Arc<Held>, PathBuf, String, bool), Off> {
    memory::settle_tree(asked)
}

fn is_directory(stat: &rustix::fs::Stat) -> bool {
    rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory
}
