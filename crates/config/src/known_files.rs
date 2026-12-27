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
    /// It was listed and was gone at the open.
    Gone,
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
    /// Whether the root holds more names than the walk looks at, so that some are left out.
    pub cut: bool,
}

/// The most names that one walk looks at. Each file of a set can stand in a folder of its own, so a
/// root that holds the largest set still fits.
const MAX_NAMES: usize = 2 * MAX_FILES_READ;

/// The configuration files under `root`: `node.toml`, `server.toml`, `blocking.toml` and
/// `clients.toml` at its top, and each file under `zones/`. A name that the walk of a command skips,
/// such as `bootstrap.toml`, is left out. It opens each file with no link followed and writes
/// nothing. It ends after 20,000 names, and `cut` then says so.
///
/// # Errors
///
/// Where the root itself does not open or list.
pub fn read(root: &Path) -> Result<KnownFiles, ConfigError> {
    read_up_to(root, MAX_NAMES)
}

/// [`read`] with `names` as the most names that it looks at, so a test can reach the bound.
fn read_up_to(root: &Path, names: usize) -> Result<KnownFiles, ConfigError> {
    let refused = |refused: Refused| refused.into_config("configuration");
    let mut walk = Walk {
        found: KnownFiles::default(),
        bytes: 0,
        names,
    };
    let top = Directory::root(root).map_err(refused)?;
    for name in top.names().map_err(refused)? {
        let name = name.map_err(refused)?;
        if !walk.count() {
            break;
        }
        let path = Path::new(&name);
        if settings::skipped::skipped(path).is_some() {
            continue;
        }
        if name == DIR {
            walk.folder(&top, &name, DIR);
        } else if TOP.iter().any(|known| name == *known) {
            walk.take(&top, &name, &name.to_string_lossy());
        } else if placement_of(path).is_err() {
            walk.push(&name.to_string_lossy(), Err(Unread::Stray));
        } else {
            walk.found.others += 1;
        }
    }
    walk.found.files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(walk.found)
}

/// The files that stand at the top of a root.
const TOP: [&str; 5] = [
    settings::node::FILE,
    settings::server::FILE,
    settings::blocking::FILE,
    settings::clients::FILE,
    settings::sign_in::FILE,
];

struct Walk {
    found: KnownFiles,
    /// The bytes that `found` holds.
    bytes: u64,
    /// How many names this can still look at.
    names: usize,
}

impl Walk {
    /// Count one name of a listing, whatever it is. Where no more fit, the walk is cut.
    fn count(&mut self) -> bool {
        match self.names.checked_sub(1) {
            Some(left) => self.names = left,
            None => self.found.cut = true,
        }
        !self.found.cut
    }

    fn push(&mut self, path: &str, bytes: Result<Vec<u8>, Unread>) {
        self.found.files.push(KnownFile {
            path: path.to_owned(),
            bytes,
        });
    }

    /// Everything below the folder `name` of `above`, which is `zones/` or one folder in it.
    fn folder(&mut self, above: &Directory, name: &OsStr, shown: &str) {
        let listed = above
            .open(name)
            .and_then(|folder| folder.names().map(|names| (folder, names)));
        let (folder, names) = match listed {
            Ok(listed) => listed,
            Err(refused) => return self.push(shown, Err(unread(&refused))),
        };
        for name in names {
            let name = match name {
                Ok(name) => name,
                // The rest of the folder is not known, so the folder itself did not read.
                Err(refused) => return self.push(shown, Err(unread(&refused))),
            };
            if !self.count() {
                return;
            }
            let path = format!("{shown}/{}", name.to_string_lossy());
            if settings::skipped::skipped(Path::new(&path)).is_some() {
                continue;
            }
            let is_folder = matches!(folder.kind(&name), Ok(Kind::Directory));
            if is_folder && shown == DIR {
                self.folder(&folder, &name, &path);
            } else if matches!(placement_of(Path::new(&path)), Ok(Placement::Part(..))) {
                self.take(&folder, &name, &path);
            } else {
                self.push(&path, Err(Unread::Stray));
            }
        }
    }

    /// Read one file that a configuration names.
    fn take(&mut self, folder: &Directory, name: &OsStr, path: &str) {
        let room = MAX_TOTAL_BYTES.saturating_sub(self.bytes);
        let limit = settings::max_bytes_of(Path::new(path)).min(room);
        let bytes = folder
            .read_file(name, limit)
            .map_err(|refused| unread(&refused));
        if let Ok(bytes) = &bytes {
            self.bytes = self.bytes.saturating_add(bytes.len() as u64);
        }
        self.push(path, bytes);
    }
}

/// The text of the regular file at `path`, of `limit` bytes at most. A link is followed, as the start
/// of the server follows one, and nothing at its end makes this wait.
///
/// It looks at the end of the link before the open, because an open of a device can act on it, such as
/// one that starts a watchdog. Something can still change the path between the look and the open, and
/// the look at the open file then refuses it after the open.
pub(crate) fn text_of(path: &Path, limit: u64) -> std::io::Result<String> {
    let regular = |found: std::fs::Metadata| match found.is_file() {
        true => Ok(()),
        false => Err(std::io::Error::other("it is not a regular file")),
    };
    regular(std::fs::metadata(path)?)?;
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};

        // The open of a pipe then ends at once. The flag does nothing to a regular file.
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        std::fs::File::from(rustix::fs::open(path, flags, Mode::empty())?)
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;
    regular(file.metadata()?)?;
    text_up_to(&file, limit)
}

/// The text of `file`, or an error where it holds more than `limit` bytes.
pub(crate) fn text_up_to(file: &std::fs::File, limit: u64) -> std::io::Result<String> {
    use std::io::Read as _;

    let mut text = String::new();
    file.take(limit.saturating_add(1))
        .read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        let problem = format!("it holds more than {limit} bytes");
        return Err(std::io::Error::other(problem));
    }
    Ok(text)
}

fn unread(refused: &Refused) -> Unread {
    match refused {
        Refused::Link(_) => Unread::Link,
        Refused::NotRegular(_) | Refused::NotDirectory(_) => Unread::NotRegular,
        Refused::TooLarge { .. } => Unread::TooLarge,
        Refused::Missing(_) => Unread::Gone,
        Refused::Changed(_) | Refused::NotInside(_) | Refused::Io(..) | Refused::Unkept { .. } => {
            Unread::Unreadable
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
