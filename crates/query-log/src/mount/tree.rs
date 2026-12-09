//! The octets that a tree of the segment log in memory holds on its mount: a walk of
//! `telemetry-<id>/` at the depths of the tree alone, each file counted once by its device and its
//! inode.
//!
//! The walk credits the files of `log/YYYY/MM/DD/` and of `rollups/`. The files of `set-aside/`
//! and the files at the top of the tree are read for the names of each inode, and credited to
//! nothing. A file with a name in `set-aside/` is credited to nothing either, also where it has a
//! name in `log/` too, as after a cut between the link and the unlink of a set aside: the store
//! cannot get its blocks back. So the check of the room is the stricter one. A folder at a depth
//! that the tree does not have is not read.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags};

use super::{Entry, Off, device_of, owned_bytes};
use crate::open::identity_of;

/// The longest that the log and the stats keep, in days: the top of the range of both settings.
const LONGEST_DAYS: u64 = 3_650;

/// The entries of the tree past the names of the segments at the longest retention, each count
/// rounded up: the folders of each day, month and year, the three folders at the top, and a month
/// file with its `.new` for each month of the stats. Also 64 files at the top and in `set-aside/`.
const PAST_SEGMENTS: u64 = {
    let months = LONGEST_DAYS / 28 + 1;
    let folders = (LONGEST_DAYS + 1) + months + (LONGEST_DAYS / 365 + 2) + 3;
    folders + 2 * months + 64
};

/// The most entries that the walk reads: a name for each segment that retention keeps, and twice
/// the other entries at the longest retention.
pub(crate) const MOST_ENTRIES: u64 = crate::retention::MAX_SEGMENTS + 2 * PAST_SEGMENTS;

/// A folder of the tree, by what its depth holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// `telemetry-<id>/`: the three folders, and files that are not credited.
    Top,
    /// `log/`, `log/YYYY/` and `log/YYYY/MM/`, with the levels below each.
    Above(Below),
    /// `log/YYYY/MM/DD/` and `rollups/`: the files that the room credits.
    Credited,
    /// `set-aside/`: files read for their names alone.
    Named,
}

/// What the folders of a level of `log/` hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Below {
    Years,
    Months,
    Days,
}

impl Level {
    /// The level of the folder `name` in a folder of this level, or `None` where the tree has no
    /// folder there.
    fn below(self, name: &str) -> Option<Self> {
        match (self, name) {
            (Self::Top, "log") => Some(Self::Above(Below::Years)),
            (Self::Top, "rollups") => Some(Self::Credited),
            (Self::Top, "set-aside") => Some(Self::Named),
            (Self::Above(Below::Years), _) => Some(Self::Above(Below::Months)),
            (Self::Above(Below::Months), _) => Some(Self::Above(Below::Days)),
            (Self::Above(Below::Days), _) => Some(Self::Credited),
            _ => None,
        }
    }
}

/// One inode that the walk found: its names in the tree, the names that it has, its octets where
/// the room credits it, its first credited path, and whether it has a name in `set-aside/`.
#[derive(Debug)]
struct Inode {
    found: u64,
    links: u64,
    credited: Option<(u64, PathBuf)>,
    aside: bool,
}

/// The walk of one tree.
struct Walk<'a> {
    device: u64,
    euid: u32,
    entries: u64,
    inodes: BTreeMap<(u64, u64), Inode>,
    top: &'a Path,
}

/// The octets that the files of the tree at `directory`, the folder `path`, take on the device
/// `device`. A credited file must be a regular file of `euid` on that device. A file with more than
/// one name is credited once, and only where the walk found every one of its names in the tree and
/// none of them is in `set-aside/`.
/// A link, an entry that is neither a file nor a folder, and a tree past [`MOST_ENTRIES`] refuse.
pub(super) fn held_bytes(
    directory: &OwnedFd,
    path: &Path,
    device: u64,
    euid: u32,
) -> Result<u64, Off> {
    let mut walk = Walk {
        device,
        euid,
        entries: 0,
        inodes: BTreeMap::new(),
        top: path,
    };
    walk.folder(directory, path, Level::Top)?;
    let mut total: u64 = 0;
    for inode in walk.inodes.values() {
        let Some((bytes, credited)) = &inode.credited else {
            continue;
        };
        if inode.aside {
            continue;
        }
        if inode.found != inode.links {
            return Err(Off::StoreFile {
                path: credited.clone(),
                problem: format!(
                    "it has {} names, and the tree holds {} of them, so its room may be another \
                     file's",
                    inode.links, inode.found
                ),
            });
        }
        total = total.saturating_add(*bytes);
    }
    Ok(total)
}

impl Walk<'_> {
    fn folder(&mut self, folder: &OwnedFd, path: &Path, level: Level) -> Result<(), Off> {
        let refused = |path: &Path, error: rustix::io::Errno| Off::StoreFile {
            path: path.to_path_buf(),
            problem: std::io::Error::from(error).to_string(),
        };
        let listing = rustix::fs::Dir::read_from(folder).map_err(|error| refused(path, error))?;
        for entry in listing {
            let entry = entry.map_err(|error| refused(path, error))?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            self.entries += 1;
            if self.entries > MOST_ENTRIES {
                return Err(Off::StoreFile {
                    path: self.top.to_path_buf(),
                    problem: format!(
                        "it holds more than {MOST_ENTRIES} entries, more than a tree of the log \
                         holds"
                    ),
                });
            }
            let text = name.to_string_lossy();
            let at = path.join(&*text);
            let stat = match rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(error) => return Err(refused(&at, error)),
            };
            let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
            if kind == rustix::fs::FileType::Directory {
                if let Some(below) = level.below(&text) {
                    self.enter(folder, name, &at, &stat, below)?;
                }
                continue;
            }
            self.file(&at, &stat, level)?;
        }
        Ok(())
    }

    /// Open the folder `name`, with no link followed, check that it is the one that the walk saw
    /// on this device, and walk it.
    fn enter(
        &mut self,
        folder: &OwnedFd,
        name: &std::ffi::CStr,
        at: &Path,
        seen: &rustix::fs::Stat,
        level: Level,
    ) -> Result<(), Off> {
        let refused = |problem: String| Off::StoreFile {
            path: at.to_path_buf(),
            problem,
        };
        let opened = rustix::fs::openat(
            folder,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| refused(std::io::Error::from(error).to_string()))?;
        let stat = rustix::fs::fstat(&opened)
            .map_err(|error| refused(std::io::Error::from(error).to_string()))?;
        if identity_of(&stat) != identity_of(seen) {
            return Err(refused(String::from("it moved while the start read it")));
        }
        if device_of(&stat) != self.device {
            return Err(refused(String::from(
                "it is a mount of its own, apart from the directory of the store",
            )));
        }
        self.folder(&opened, at, level)
    }

    /// Count a name of a file in a folder of `level`, and credit its octets once where the level
    /// is credited.
    fn file(&mut self, at: &Path, stat: &rustix::fs::Stat, level: Level) -> Result<(), Off> {
        let entry = Entry::of(stat);
        let refused = |problem: String| Off::StoreFile {
            path: at.to_path_buf(),
            problem,
        };
        if entry.link {
            return Err(refused(String::from(
                "it is a link, and a store follows none",
            )));
        }
        if !entry.regular {
            return Err(refused(String::from("it is not a regular file")));
        }
        let inode = self
            .inodes
            .entry(identity_of(stat))
            .or_insert_with(|| Inode {
                found: 0,
                links: entry.links,
                credited: None,
                aside: false,
            });
        inode.found += 1;
        inode.aside |= level == Level::Named;
        if level == Level::Credited && inode.credited.is_none() {
            let bytes = owned_bytes(&entry, self.device, self.euid).map_err(refused)?;
            inode.credited = Some((bytes, at.to_path_buf()));
        }
        Ok(())
    }
}
