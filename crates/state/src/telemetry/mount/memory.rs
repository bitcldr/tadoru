//! The checks of a store in memory, on Linux alone (`11-console-parity/04-logs-and-stats.md`, "The
//! memory mount", task 15a1). [`settle`] runs them in order and makes `telemetry-<id>` last.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};

use super::{Asked, FILE, Held, Off, Placed, Room, Storage, StoreFile, identity_of};

/// The mode of the directory of a store in memory (`05-storage-layout.md`).
const DIRECTORY_MODE: u32 = 0o700;

/// The magic numbers of `statfs`, as `linux/magic.h` gives them.
const TMPFS_MAGIC: u64 = 0x0102_1994;
const RAMFS_MAGIC: u64 = 0x8584_58f6;

/// The checks of a store in memory, in order, and its directory made last.
pub(super) fn settle(asked: &Asked) -> Result<Placed, Off> {
    let id = asked.id.ok_or(Off::NoStoreId)?;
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
    let name = id.directory_name();
    let path = runtime.path.join(&name);
    let euid = rustix::process::geteuid().as_raw();
    let checks = Checks {
        runtime: &runtime,
        state: &state,
        path: &path,
        euid,
        room: asked.room,
        fake: fake.as_ref(),
    };
    // A directory that a race made between the look and the make is checked as one that was
    // there, once. A second race gives up.
    for _ in 0..2 {
        if let Some(held) = checks.found(&name)? {
            checks.room(figures, held.bytes)?;
            return Ok(placed(held, &path, asked.room));
        }
        checks.room(figures, 0)?;
        match rustix::fs::mkdirat(&runtime.fd, &name, crate::open::rustix_mode(DIRECTORY_MODE)) {
            Ok(()) => return checks.made(&name),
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

/// What one start checks a directory of the store against.
struct Checks<'a> {
    runtime: &'a Root,
    state: &'a Root,
    path: &'a Path,
    euid: u32,
    room: Room,
    fake: Option<&'a fake::Faked>,
}

/// A directory of a store that passed its checks, and the octets that its files hold.
struct Found {
    fd: OwnedFd,
    identity: (u64, u64),
    bytes: u64,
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
        // The files that the store holds count as room from task 15a2 on.
        let bytes = 0;
        Ok(Some(Found {
            fd,
            identity,
            bytes,
        }))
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
    /// any of that fails, the directory is left as it is. Nothing proves that what has the name
    /// now is the directory that was made, so no start removes a directory by its name (decision
    /// 610, review SS-C-003). An empty `telemetry-<id>` costs no room, and the next start with this
    /// id takes it.
    fn made(&self, name: &str) -> Result<Placed, Off> {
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
        Ok(placed(found, self.path, self.room))
    }
}

fn placed(found: Found, path: &Path, room: Room) -> Placed {
    Placed {
        file: StoreFile {
            path: path.join(FILE),
            held: Some(Arc::new(Held {
                directory: found.fd,
                path: path.to_path_buf(),
                identity: found.identity,
            })),
        },
        room: Some(room),
    }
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
/// is (`06-rust-style.md`).
#[cfg(test)]
#[path = "fake.rs"]
pub(crate) mod fake;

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
