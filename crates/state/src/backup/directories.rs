//! The directories on the way to a file that a restore places: each is looked at, repaired and
//! opened as one directory, whatever a program puts at its name in between.

use std::collections::BTreeSet;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::{
    Message, PinnedRoot, RESTORED_DIRECTORY_MODE, SECRET_DIRECTORY_MODE, Staged, TREE, failed_at,
    hooks, in_secret_directory, left, server_secrets,
};
use crate::error::StoreError;

const FOLDER: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// What stands at a name, with no link followed. On Linux it is held by a descriptor that needs no
/// permission on it, so a change of its mode reaches this one and no other.
struct There {
    stat: Stat,
    #[cfg(target_os = "linux")]
    handle: OwnedFd,
}

impl There {
    /// What stands at `name` in `parent`, or `None` where nothing does.
    fn look(parent: &OwnedFd, name: &Path) -> Result<Option<Self>, Errno> {
        #[cfg(target_os = "linux")]
        let looked = {
            let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            rustix::fs::openat(parent, name, flags, Mode::empty()).and_then(|handle| {
                Ok(Self {
                    stat: rustix::fs::fstat(&handle)?,
                    handle,
                })
            })
        };
        #[cfg(not(target_os = "linux"))]
        let looked = rustix::fs::statat(parent, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .map(|stat| Self { stat });
        match looked {
            Ok(there) => Ok(Some(there)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn kind(&self) -> FileType {
        FileType::from_raw_mode(self.stat.st_mode)
    }

    /// The bits of the mode, with set-user, set-group and sticky.
    fn mode(&self) -> u32 {
        crate::open::std_mode(self.stat.st_mode) & 0o7777
    }

    /// Give this directory the mode `mode`. A directory that does not open for its owner takes it
    /// through the link of the descriptor.
    #[cfg(target_os = "linux")]
    fn set_mode(&self, _: &OwnedFd, _: &Path, mode: u32) -> Result<(), Errno> {
        use std::os::fd::AsRawFd as _;
        let mode = crate::open::rustix_mode(mode);
        match rustix::fs::openat(&self.handle, ".", FOLDER, Mode::empty()) {
            Ok(opened) => rustix::fs::fchmod(opened, mode),
            Err(Errno::ACCESS) => {
                rustix::fs::chmod(format!("/proc/self/fd/{}", self.handle.as_raw_fd()), mode)
            }
            Err(error) => Err(error),
        }
    }

    /// Give the directory at `name` in `parent` the mode `mode`. A link there changes itself alone,
    /// and [`There::open`] then finds another entry at the name. The name is not held, so another
    /// directory that took it gets the mode. No node is at risk: `tadoru restore` refuses to run on
    /// a system other than Linux, and only a test comes here.
    #[cfg(not(target_os = "linux"))]
    fn set_mode(&self, parent: &OwnedFd, name: &Path, mode: u32) -> Result<(), Errno> {
        let mode = crate::open::rustix_mode(mode);
        rustix::fs::chmodat(parent, name, mode, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
    }

    /// Open this directory by its name `name` in `parent`, or `None` where the name holds another
    /// entry by now.
    fn open(&self, parent: &OwnedFd, name: &Path) -> Result<Option<OwnedFd>, Errno> {
        let opened = match rustix::fs::openat(parent, name, FOLDER, Mode::empty()) {
            Ok(opened) => opened,
            Err(Errno::NOTDIR | Errno::LOOP | Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error),
        };
        let found = rustix::fs::fstat(&opened)?;
        let same = (found.st_dev, found.st_ino) == (self.stat.st_dev, self.stat.st_ino);
        Ok(same.then_some(opened))
    }
}

/// What a walk down to a directory does on its way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Act {
    /// It changes nothing, and refuses a directory that its owner cannot pass.
    Look,
    /// It gives each directory its mode, and stops where one is missing.
    Repair,
    /// It makes each directory that is missing too.
    Make,
}

/// The directory that holds `relative`, for the placement of that file: each directory on the way is
/// made where it is missing, and gets its mode whether this run made it or found it, so a rerun
/// repairs a directory that a run before made and did not finish.
pub(super) fn restored_directory(
    root: &PinnedRoot,
    relative: &Path,
) -> Result<OwnedFd, StoreError> {
    let directory = relative.parent().unwrap_or(Path::new(""));
    let missing = || refused(&root.path().join(directory), MOVED);
    walked(root, directory, Act::Make)?.ok_or_else(missing)
}

/// Look at each directory of secrets that the restore of `staged` writes into, and at each one above
/// it, and refuse a link, another kind of entry and another owner there: the sweep would leave it,
/// and the placement would stop at it with other secrets gone. It looks at the name of each shared
/// secret and of each secret of the node that the restore places too. With `repair`, each of these directories gets its mode, one
/// before the ones in it, so a restore that stopped between a `mkdir` and its mode goes on. A
/// directory that the restore does not write into keeps its mode, since the secret in it stays as it
/// is.
///
/// A caller asks with no `repair` before its mark. It asks with `repair` under a mark that it
/// matched to the archive, or that it replaces.
///
/// # Errors
///
/// The refusal, a directory that its owner cannot pass where `repair` is not set, or one that does
/// not read.
pub fn places_checked(staged: &Staged, root: &PinnedRoot, repair: bool) -> Result<(), StoreError> {
    let act = match repair {
        true => Act::Repair,
        false => Act::Look,
    };
    let entries = staged.manifest.entries.iter().map(|entry| &*entry.path);
    let written = entries.filter(|path| in_secret_directory(path) && left::placed(staged, path));
    let directories: BTreeSet<&Path> = written.filter_map(Path::parent).collect();
    for directory in directories {
        walked(root, directory, act)?;
    }
    server_secrets::files_checked(staged, root)
}

/// Walk from the handle of `root` down to `directory`, one component at a time, with no link
/// followed, and open it. `None` where a component is missing. The mode is 0700 for a directory of
/// secrets and 0750 for any other. The owner and the mode are of the directory that the look found
/// ([`There`]), and the mode is set before the directory is opened, so a umask that takes the bits of
/// the owner away cannot stop the open. A component that is a link stops the restore, and so does one
/// that is no directory, or another one than the look found. A plain join and `create_dir_all` follow
/// whatever is on the disk, so a link planted inside a root sent the write outside the root. Found by
/// review, and it was the worst defect in this file's third review.
fn walked(root: &PinnedRoot, directory: &Path, act: Act) -> Result<Option<OwnedFd>, StoreError> {
    let secret = in_secret_directory(directory);
    let mode = match secret || directory.starts_with(TREE) {
        true => SECRET_DIRECTORY_MODE,
        false => RESTORED_DIRECTORY_MODE,
    };
    let mut opened = rustix::fs::openat(root.handle(), ".", FOLDER, Mode::empty())
        .map_err(|error| failed_at("opening the state root", root.path(), error))?;
    let mut at = root.path().to_path_buf();
    let mut below = PathBuf::new();
    for component in directory.components() {
        let component = Path::new(component.as_os_str());
        at.push(component);
        below.push(component);
        let look = |opened: &OwnedFd| {
            There::look(opened, component)
                .map_err(|error| failed_at("reading a restore destination", &at, error))
        };
        let (there, made) = match look(&opened)? {
            Some(there) => (there, false),
            None if act != Act::Make => return Ok(None),
            None => {
                rustix::fs::mkdirat(&opened, component, crate::open::rustix_mode(mode)).map_err(
                    |error| failed_at("making a directory for a restored file", &at, error),
                )?;
                hooks::stops::reached(&below, hooks::stops::Side::After)?;
                let there = look(&opened)?;
                (there.ok_or_else(|| refused(&at, MOVED))?, true)
            }
        };
        match there.kind() {
            FileType::Directory => {}
            FileType::Symlink => return Err(refused(&at, LINK)),
            _ => return Err(refused(&at, IN_THE_WAY)),
        }
        if secret {
            server_secrets::owner_checked(&at, there.stat.st_uid, server_secrets::me())?;
        }
        if act == Act::Look && there.mode() & 0o500 != 0o500 {
            return Err(refused(&at, CLOSED));
        }
        hooks::judged(&below);
        // `mkdir` takes the umask off whatever it was asked for, and a run before can have stopped
        // between its `mkdir` and this. A restore is not the place where a mode comes from the shell
        // that ran it. Found by review.
        let wanted = left::directory_mode_left(&below, there.mode(), mode);
        let changed = made || (act != Act::Look && wanted != there.mode());
        if changed {
            there.set_mode(&opened, component, mode).map_err(|error| {
                failed_at("setting the mode of a restored directory", &at, error)
            })?;
            flushed(&opened, &at)?;
        }
        let next = there
            .open(&opened, component)
            .map_err(|error| failed_at("opening a restored directory", &at, error))?
            .ok_or_else(|| refused(&at, MOVED))?;
        if changed {
            flushed(&next, &at)?;
        }
        opened = next;
    }
    Ok(Some(opened))
}

pub(super) fn refused(at: &Path, why: &str) -> StoreError {
    StoreError::failed(
        "restoring a file",
        &Message(format!("{} {why}", at.display())),
    )
}

pub(super) const LINK: &str = "is a link, and a restore does not write through links. Remove it by \
     hand, and run the restore again";
pub(super) const IN_THE_WAY: &str = "is in the way of a restored file or directory. Remove it by \
     hand, and run the restore again";
const CLOSED: &str = "does not open for its owner, so nothing below it reads. If a restore of this \
     archive did not finish here, run it again with --yes, which sets the mode. If not, give the \
     directory the mode 0700, and run the restore again";
const MOVED: &str =
    "changed while the restore opened it, and a restore does not write through links";

fn flushed(directory: impl AsFd, at: &Path) -> Result<(), StoreError> {
    file_io::sync::full(directory)
        .map_err(|error| failed_at("flushing a directory for a restored file", at, error))
}
