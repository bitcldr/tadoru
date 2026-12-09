//! The checks of a store in memory, on Linux alone. [`settle`] runs them in order and makes
//! `telemetry-<id>` last. [`settle_tree`] runs the same checks for a tree of the segment log, and
//! counts the files of the tree in place of the files of `telemetry.sqlite`.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{AtFlags, Mode, OFlags};

use super::{Asked, FILE, Held, Off, Placed, Room, Storage, StoreFile, identity_of};

/// The files of a store that the room counts, and that a store in memory may hold.
const STORE_FILES: [&str; 4] = [
    FILE,
    "telemetry.sqlite-wal",
    "telemetry.sqlite-shm",
    "telemetry.sqlite-journal",
];

/// The mode of the directory of a store in memory.
const DIRECTORY_MODE: u32 = 0o700;

/// The magic numbers of `statfs`, as `linux/magic.h` gives them.
const TMPFS_MAGIC: u64 = 0x0102_1994;
const RAMFS_MAGIC: u64 = 0x8584_58f6;

/// The checks of a store in memory, in order, and its directory made last.
pub(super) fn settle(asked: &Asked) -> Result<Placed, Off> {
    let (found, path, runtime) = checked(asked, Files::Store)?;
    Ok(placed(found, &path, &runtime, asked.room))
}

/// The checks of [`settle`], in its order, for a tree of the segment log: the directory held, the
/// canonical path of the runtime root, its name in it, and whether this start made it.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "only the tests settle a tree until the switch to the new store"
    )
)]
pub(super) fn settle_tree(asked: &Asked) -> Result<(Arc<Held>, PathBuf, String, bool), Off> {
    let (found, path, runtime) = checked(asked, Files::Tree)?;
    let made = found.made;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let held = held(found, &path, &runtime, asked.room);
    Ok((Arc::new(held), runtime.path, name, made))
}

/// The files of the directory that the room counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Files {
    /// `telemetry.sqlite` and the files beside it.
    Store,
    /// The files of a tree of the segment log, by a walk of the tree.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "only the tests settle a tree until the switch to the new store"
        )
    )]
    Tree,
}

/// The checks, in order, and the directory made last: the directory found or made, its path, and
/// the runtime root.
fn checked(asked: &Asked, files: Files) -> Result<(Found, PathBuf, Root), Off> {
    let super::IdFrom::Given(id) = asked.id else {
        return Err(Off::NoStoreId);
    };
    asked
        .retention
        .at(Storage::Memory, asked.room)
        .map_err(Off::Unfit)?;
    let state = hold_root(&asked.state_root)?;
    let runtime = hold_root(&asked.runtime_root)?;
    let fake = fake::of(&runtime.path);
    let unreachable = |problem: rustix::io::Errno| Off::Unreachable {
        path: runtime.path.clone(),
        problem: std::io::Error::from(problem).to_string(),
    };
    memory_kind(&runtime.fd, &runtime.path, fake.as_ref())?;
    let figures = figures_of(&runtime.fd, fake.as_ref()).map_err(unreachable)?;
    if figures.blocks == 0 {
        return Err(Off::Unbounded {
            path: runtime.path.clone(),
        });
    }
    if runtime.identity == state.identity {
        return Err(Off::OneDirectory {
            path: runtime.path.clone(),
        });
    }
    trusted(&runtime.path)?;
    let name = id.directory_name();
    let path = runtime.path.join(&name);
    let euid = rustix::process::geteuid().as_raw();
    let checks = Checks {
        runtime: &runtime,
        state: &state,
        path: &path,
        euid,
        room: asked.room,
        files,
        fake: fake.as_ref(),
    };
    // A directory that a race made between the look and the make is checked as one that was
    // there, once. A second race gives up.
    for _ in 0..2 {
        if let Some(found) = checks.found(&name)? {
            checks.room(figures, found.bytes)?;
            return Ok((found, path, runtime));
        }
        checks.room(figures, 0)?;
        match rustix::fs::mkdirat(&runtime.fd, &name, crate::open::rustix_mode(DIRECTORY_MODE)) {
            Ok(()) => {
                let made = checks.made(&name)?;
                return Ok((made, path, runtime));
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(error) => {
                return Err(Off::Directory {
                    path,
                    problem: format!("making it: {}", std::io::Error::from(error)),
                });
            }
        }
    }
    Err(Off::Directory {
        path,
        problem: String::from("something else makes and removes it"),
    })
}

/// A root, held by a descriptor, with its canonical path and its identity.
#[derive(Debug)]
struct Root {
    fd: OwnedFd,
    path: PathBuf,
    identity: (u64, u64),
}

/// Open a root, following the links of its path as every root does, and bind its canonical path
/// to the descriptor.
fn hold_root(path: &Path) -> Result<Root, Off> {
    let unreachable = |problem: String| Off::Unreachable {
        path: path.to_path_buf(),
        problem,
    };
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| unreachable(std::io::Error::from(error).to_string()))?;
    let identity = rustix::fs::fstat(&fd)
        .map(|stat| identity_of(&stat))
        .map_err(|error| unreachable(std::io::Error::from(error).to_string()))?;
    let canonical = std::fs::canonicalize(path).map_err(|error| unreachable(error.to_string()))?;
    match rustix::fs::lstat(&canonical) {
        Ok(stat) if identity_of(&stat) == identity => Ok(Root {
            fd,
            path: canonical,
            identity,
        }),
        _ => Err(unreachable(String::from(
            "it moved while the start read it",
        ))),
    }
}

/// The figures of `fstatvfs` that the checks read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Figures {
    /// The blocks of the mount. 0 is a mount with no size limit.
    pub(crate) blocks: u64,
    /// The octets free for this user.
    pub(crate) free: u64,
}

fn figures_of(fd: &OwnedFd, fake: Option<&fake::Faked>) -> Result<Figures, rustix::io::Errno> {
    if let Some(figures) = fake.and_then(|fake| fake.figures) {
        return Ok(figures);
    }
    let measured = rustix::fs::fstatvfs(fd)?;
    Ok(Figures {
        blocks: measured.f_blocks,
        free: measured.f_bavail.saturating_mul(measured.f_frsize),
    })
}

/// Refuse a file system that is not a tmpfs.
fn memory_kind(fd: &OwnedFd, path: &Path, fake: Option<&fake::Faked>) -> Result<(), Off> {
    let magic = match fake.and_then(|fake| fake.magic) {
        Some(magic) => magic,
        None => magic_of(fd).map_err(|error| Off::Unreachable {
            path: path.to_path_buf(),
            problem: std::io::Error::from(error).to_string(),
        })?,
    };
    match magic {
        TMPFS_MAGIC => Ok(()),
        RAMFS_MAGIC => Err(Off::Ramfs {
            path: path.to_path_buf(),
        }),
        magic => Err(Off::NotMemory {
            path: path.to_path_buf(),
            magic,
        }),
    }
}

/// The magic number of the file system of `fd`. The kernel's numbers are 32 bits, and the field is
/// signed on some targets, so the low 32 bits are the number.
#[allow(
    clippy::cast_sign_loss,
    clippy::unnecessary_cast,
    reason = "the type of the field differs between targets"
)]
fn magic_of(fd: &OwnedFd) -> Result<u64, rustix::io::Errno> {
    rustix::fs::fstatfs(fd).map(|stat| stat.f_type as u64 & 0xffff_ffff)
}

/// Refuse a path to the runtime root that a user other than root and this one can change: a
/// directory of another owner, or one that a group or others can write and that is not sticky.
fn trusted(runtime: &Path) -> Result<(), Off> {
    let euid = rustix::process::geteuid().as_raw();
    for directory in runtime.ancestors() {
        let stat = rustix::fs::lstat(directory).map_err(|error| Off::Unreachable {
            path: directory.to_path_buf(),
            problem: std::io::Error::from(error).to_string(),
        })?;
        let mode = crate::open::std_mode(stat.st_mode);
        if let Some(problem) = untrusted(stat.st_uid, mode, euid) {
            return Err(Off::OpenPath {
                path: directory.to_path_buf(),
                problem,
            });
        }
    }
    Ok(())
}

/// Why a directory of the path to the runtime root is not trusted, from its owner and its mode.
pub(crate) fn untrusted(owner: u32, mode: u32, euid: u32) -> Option<String> {
    const STICKY: u32 = 0o1000;
    if owner != 0 && owner != euid {
        return Some(format!(
            "it belongs to user {owner}, who could swap the directory of the store"
        ));
    }
    if mode & 0o022 != 0 && mode & STICKY == 0 {
        return Some(format!(
            "its mode {:o} lets another user swap the directory of the store",
            mode & 0o7777
        ));
    }
    None
}

/// What one start checks a directory of the store against.
struct Checks<'a> {
    runtime: &'a Root,
    state: &'a Root,
    path: &'a Path,
    euid: u32,
    room: Room,
    files: Files,
    fake: Option<&'a fake::Faked>,
}

/// A directory of a store that passed its checks, the octets that its files hold, and whether
/// this start made it.
struct Found {
    fd: OwnedFd,
    identity: (u64, u64),
    bytes: u64,
    made: bool,
}

impl Checks<'_> {
    fn refused(&self, problem: impl Into<String>) -> Off {
        Off::Directory {
            path: self.path.to_path_buf(),
            problem: problem.into(),
        }
    }

    /// The directory of the store where it is there, checked, with the octets of its files, or
    /// `None` where it is not.
    fn found(&self, name: &str) -> Result<Option<Found>, Off> {
        let fd = match rustix::fs::openat(
            &self.runtime.fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
                return Err(self.refused("it is a link or not a directory, and is left as it is"));
            }
            Err(error) => return Err(self.refused(std::io::Error::from(error).to_string())),
        };
        let stat = rustix::fs::fstat(&fd)
            .map_err(|error| self.refused(std::io::Error::from(error).to_string()))?;
        let identity = identity_of(&stat);
        if identity == self.state.identity {
            return Err(Off::OneDirectory {
                path: self.path.to_path_buf(),
            });
        }
        if stat.st_uid != self.euid {
            return Err(self.refused(format!(
                "it belongs to user {}, not to this server, and is left as it is",
                stat.st_uid
            )));
        }
        let mode = crate::open::std_mode(stat.st_mode);
        if mode & 0o022 != 0 {
            return Err(self.refused(format!(
                "its mode {:o} lets another user write it, and it is left as it is",
                mode & 0o7777
            )));
        }
        if device_of(&stat) != self.runtime.identity.0 {
            return Err(self.refused("it is a mount of its own, apart from the runtime root"));
        }
        memory_kind(&fd, self.path, self.fake)?;
        let bytes = match self.files {
            Files::Store => self.held_bytes(&fd, device_of(&stat))?,
            Files::Tree => tree::held_bytes(&fd, self.path, device_of(&stat), self.euid)?,
        };
        Ok(Some(Found {
            fd,
            identity,
            bytes,
            made: false,
        }))
    }

    /// The octets that the files of the store take on the mount. A file is counted only where it
    /// is a regular file of this user with one link, on the device of the directory. Anything
    /// else refuses, rather than read as missing.
    fn held_bytes(&self, directory: &OwnedFd, device: u64) -> Result<u64, Off> {
        let mut total: u64 = 0;
        for name in STORE_FILES {
            let refused = |problem: String| Off::StoreFile {
                path: self.path.join(name),
                problem,
            };
            let stat = match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(error) => return Err(refused(std::io::Error::from(error).to_string())),
            };
            let bytes = credit(&Entry::of(&stat), device, self.euid).map_err(refused)?;
            total = total.saturating_add(bytes);
        }
        Ok(total)
    }

    /// Refuse a mount whose free room and the store it holds do not reach the room asked. An
    /// overflow of the sum is more than any room.
    fn room(&self, figures: Figures, held: u64) -> Result<(), Off> {
        match figures
            .free
            .checked_add(held)
            .is_none_or(|have| have >= self.room.bytes())
        {
            true => Ok(()),
            false => Err(Off::NoRoom {
                path: self.runtime.path.clone(),
                free: figures.free,
                held,
                room: self.room,
            }),
        }
    }

    /// The directory that this attempt made: opened, checked, and the room measured again. Where
    /// any of that fails, the directory is left as it is. Nothing proves that what has the name now
    /// is the directory that was made, so no start removes a directory by its name. An empty
    /// `telemetry-<id>` costs no room, and the next start with this id takes it.
    fn made(&self, name: &str) -> Result<Found, Off> {
        fake::after_make(self.fake, &self.runtime.fd, name)
            .map_err(|problem| self.refused(problem))?;
        let Some(found) = self.found(name)? else {
            return Err(self.refused("it went right after it was made"));
        };
        let figures = figures_of(&self.runtime.fd, self.fake).map_err(|error| {
            self.refused(format!(
                "measuring the room again: {}",
                std::io::Error::from(error)
            ))
        })?;
        self.room(figures, found.bytes)?;
        Ok(Found {
            made: true,
            ..found
        })
    }
}

fn placed(found: Found, path: &Path, runtime: &Root, room: Room) -> Placed {
    let made = found.made;
    Placed {
        file: StoreFile {
            path: path.join(FILE),
            held: Some(Arc::new(held(found, path, runtime, room))),
        },
        room: Some(room),
        made,
    }
}

fn held(found: Found, path: &Path, runtime: &Root, room: Room) -> Held {
    Held {
        directory: found.fd,
        path: path.to_path_buf(),
        identity: found.identity,
        runtime_root: runtime.identity,
        room,
        readers: Arc::default(),
    }
}

/// What the credit of a file reads of its `stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) regular: bool,
    pub(crate) link: bool,
    pub(crate) device: u64,
    pub(crate) owner: u32,
    pub(crate) links: u64,
    pub(crate) blocks: u64,
}

impl Entry {
    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_sign_loss,
        reason = "the types differ between platforms, and a count of blocks is never negative"
    )]
    fn of(stat: &rustix::fs::Stat) -> Self {
        let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
        Self {
            regular: kind == rustix::fs::FileType::RegularFile,
            link: kind == rustix::fs::FileType::Symlink,
            device: device_of(stat),
            owner: stat.st_uid,
            links: stat.st_nlink as u64,
            blocks: stat.st_blocks.max(0) as u64,
        }
    }
}

/// The octets that a file of the store takes, where it is one that the room may count: a regular
/// file of `euid`, with one link, on `device`. A link to another store, or a second name of one
/// file, would lend room that is not this store's.
pub(crate) fn credit(entry: &Entry, device: u64, euid: u32) -> Result<u64, String> {
    let bytes = owned_bytes(entry, device, euid)?;
    match entry.links {
        1 => Ok(bytes),
        links => Err(format!(
            "it has {links} names, so its room may be another file's"
        )),
    }
}

/// The octets of a regular file of `euid` on `device`, whatever its count of names: the walk of a
/// tree checks the names of each file itself.
pub(crate) fn owned_bytes(entry: &Entry, device: u64, euid: u32) -> Result<u64, String> {
    if entry.link {
        return Err(String::from("it is a link, and a store follows none"));
    }
    if !entry.regular {
        return Err(String::from("it is not a regular file"));
    }
    if entry.owner != euid {
        return Err(format!(
            "it belongs to user {}, not to this server",
            entry.owner
        ));
    }
    if entry.device != device {
        return Err(String::from("it is on another device than its directory"));
    }
    entry
        .blocks
        .checked_mul(512)
        .ok_or_else(|| String::from("its size does not fit 64 bits"))
}

#[allow(
    clippy::unnecessary_cast,
    reason = "the types differ between platforms"
)]
fn device_of(stat: &rustix::fs::Stat) -> u64 {
    stat.st_dev as u64
}

/// What a test gives in place of the file system: the kind, the figures of `fstatvfs`, and a step
/// right after the make (`mount/fake.rs`). The file system is a dependency of its own, as the clock
/// is.
#[cfg(test)]
#[path = "fake.rs"]
pub(crate) mod fake;

/// The walk of a tree of the segment log, for its held bytes.
#[path = "tree.rs"]
mod tree;
#[cfg(test)]
pub(crate) use tree::MOST_ENTRIES;

/// Outside the tests nothing gives a fake, and the file system answers.
#[cfg(not(test))]
pub(crate) mod fake {
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use super::Figures;

    #[derive(Debug, Clone)]
    #[allow(dead_code, reason = "only a test makes one")]
    pub(crate) struct Faked {
        pub(crate) magic: Option<u64>,
        pub(crate) figures: Option<Figures>,
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the fake of the tests, which gives a value"
    )]
    pub(super) fn of(_: &Path) -> Option<Faked> {
        None
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the step of the tests, which can fail"
    )]
    pub(super) fn after_make(_: Option<&Faked>, _: &OwnedFd, _: &str) -> Result<(), String> {
        Ok(())
    }
}
