//! The configuration files of a root, for a report of a bug. A file that no rule of a configuration
//! names is counted and never opened, because a person can keep a key or a password beside the
//! configuration.
//!
//! The walk of a command stops at the first file that it refuses, because it takes a set whole or
//! not at all. This one goes on and says of each file why it did not read, because a report matters
//! most where a file is wrong.

use std::ffi::OsStr;
use std::path::Path;

use settings::error::ConfigError;
use settings::zones::{Placement, placement_of};
use tadoru_core::zone_folder::DIR;

use crate::command::{MAX_FILES_READ, MAX_TOTAL_BYTES};
use crate::walk::{Directory, Kind, Refused};

/// Why the bytes of a file are not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// It is at a place under `zones/` where no file of a zone belongs, so it was not opened.
    Stray,
    /// A symbolic link, which the server refuses too.
    Link,
    /// A pipe, a socket, a device or a directory.
    NotRegular,
    /// Past the bound of its kind, or past the bound of the set.
    TooLarge,
    /// The system refused the read.
    Unreadable,
}

/// One file by its path from the root, with `/` between the steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownFile {
    pub path: String,
    pub bytes: Result<Vec<u8>, Unread>,
}

/// What a root holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownFiles {
    /// The configuration files, in the order of their paths.
    pub files: Vec<KnownFile>,
    /// How many other names stand at the top of the root: files and folders that this did not open.
    pub others: usize,
}

/// The configuration files under `root`: `node.toml`, `server.toml`, `blocking.toml` and
/// `clients.toml` at its top, and each file under `zones/`. A name that the walk of a command skips,
/// such as `bootstrap.toml`, is left out. It opens each file with no link followed and writes
/// nothing.
///
/// # Errors
///
/// Where the root itself does not open or list, or holds more files than any set.
pub fn read(root: &Path) -> Result<KnownFiles, ConfigError> {
    let refused = |refused: Refused| refused.into_config("configuration");
    let mut walk = Walk {
        root,
        found: KnownFiles::default(),
        bytes: 0,
    };
    let top = Directory::root(root).map_err(refused)?;
    for name in top.names().map_err(refused)? {
        let name = name.map_err(refused)?;
        let path = Path::new(&name);
        if settings::skipped::skipped(path).is_some() {
            continue;
        }
        if name == DIR {
            walk.folder(&top, &name, DIR)?;
        } else if TOP.iter().any(|known| name == *known) {
            walk.take(&top, &name, &name.to_string_lossy())?;
        } else if placement_of(path).is_err() {
            walk.push(&name.to_string_lossy(), Err(Unread::Stray))?;
        } else {
            walk.found.others += 1;
        }
    }
    walk.found.files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(walk.found)
}

/// The files that stand at the top of a root.
const TOP: [&str; 4] = [
    settings::node::FILE,
    settings::server::FILE,
    settings::blocking::FILE,
    settings::clients::FILE,
];

struct Walk<'r> {
    root: &'r Path,
    found: KnownFiles,
    /// The bytes that `found` holds.
    bytes: u64,
}

impl Walk<'_> {
    fn push(&mut self, path: &str, bytes: Result<Vec<u8>, Unread>) -> Result<(), ConfigError> {
        if self.found.files.len() >= MAX_FILES_READ {
            return Err(ConfigError::invalid(
                self.root,
                "configuration",
                format!("holds more than {MAX_FILES_READ} files"),
            ));
        }
        self.found.files.push(KnownFile {
            path: path.to_owned(),
            bytes,
        });
        Ok(())
    }

    /// Everything below the folder `name` of `above`, which is `zones/` or one folder in it.
    fn folder(&mut self, above: &Directory, name: &OsStr, shown: &str) -> Result<(), ConfigError> {
        let listed = above.open(name).and_then(|folder| {
            let names = folder.names()?.collect::<Result<Vec<_>, _>>()?;
            Ok((folder, names))
        });
        let (folder, names) = match listed {
            Ok(listed) => listed,
            Err(Refused::Missing(_)) => return Ok(()),
            Err(refused) => return self.push(shown, Err(unread(&refused))),
        };
        for name in names {
            let path = format!("{shown}/{}", name.to_string_lossy());
            if settings::skipped::skipped(Path::new(&path)).is_some() {
                continue;
            }
            let is_folder = matches!(folder.kind(&name), Ok(Kind::Directory));
            if is_folder && shown == DIR {
                self.folder(&folder, &name, &path)?;
            } else if matches!(placement_of(Path::new(&path)), Ok(Placement::Part(..))) {
                self.take(&folder, &name, &path)?;
            } else {
                self.push(&path, Err(Unread::Stray))?;
            }
        }
        Ok(())
    }

    /// Read one file that a configuration names.
    fn take(&mut self, folder: &Directory, name: &OsStr, path: &str) -> Result<(), ConfigError> {
        let room = MAX_TOTAL_BYTES.saturating_sub(self.bytes);
        let limit = settings::max_bytes_of(Path::new(path)).min(room);
        let bytes = match folder.read_file(name, limit) {
            // It went between the listing and the open, so the root does not hold it.
            Err(Refused::Missing(_)) => return Ok(()),
            Err(refused) => Err(unread(&refused)),
            Ok(bytes) => {
                self.bytes = self.bytes.saturating_add(bytes.len() as u64);
                Ok(bytes)
            }
        };
        self.push(path, bytes)
    }
}

fn unread(refused: &Refused) -> Unread {
    match refused {
        Refused::Link(_) => Unread::Link,
        Refused::NotRegular(_) | Refused::NotDirectory(_) => Unread::NotRegular,
        Refused::TooLarge { .. } => Unread::TooLarge,
        Refused::Missing(_) | Refused::Changed(_) | Refused::NotInside(_) | Refused::Io(..) => {
            Unread::Unreadable
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
