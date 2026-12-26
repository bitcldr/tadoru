//! The check that no access control list of macOS opens a secret of the state root to another
//! account.
//!
//! On macOS the mode of a file and its list are two things: an allow entry gives a right although
//! the mode is 0600, and `chmod 600` leaves the list as it is. A new file takes the entries of its
//! directory that carry an inherit flag, so a secret can get a list that nobody gave to it. And on
//! a volume mounted with no owners each account counts as the owner of each file, so a mode
//! protects nothing.
//!
//! [`check`] looks once, at each take of the state root and at each account command, before the
//! holder reads or writes a secret. A backup beside a running server takes no state root, so it
//! looks for itself ([`check_at`]). A server that runs looks no more: a new file takes entries only
//! from its directory, and the check found each directory clean. An owner who adds a list while the
//! server runs is found at the next start.
//!
//! It reads each name of the state root but the few of `LEFT_OUT`, so a new kind of secret is
//! covered with no change here. A key of TLS that `node.toml` names inside one of those few has a
//! look of its own at each read ([`check_key`]). It does not judge the directories above the state
//! root. On a system other than macOS each function here does nothing and asks the system for
//! nothing. On Linux, an entry of a POSIX list that grants a right sets the bits of the group, which
//! the mode of each secret has not.

use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use crate::backup::SafePathError;
use crate::error::StoreError;

/// Refuse the state root `root`, shown as `shown`, where an entry of an access control list lets an
/// account read or change a secret, and where a volume that holds a secret ignores owners.
///
/// # Errors
///
/// [`StoreError::Unopenable`], with the first path that has such an entry and the command that
/// removes each list of the state root, or with the folder on the volume and the two ways out. Also
/// where a list or a folder does not read, and where the tree is past the bounds of the walk.
pub(crate) fn check(root: BorrowedFd<'_>, shown: &Path) -> Result<(), StoreError> {
    #[cfg(target_os = "macos")]
    walk::check(root, shown, &mut mac::reads())?;
    hooks::reads::check(root, shown)
}

/// [`check`] for a caller that has the path of the state root, and with `held` the device and the
/// inode that the path must still name. It opens the root only on a system where the check looks.
///
/// # Errors
///
/// As [`check`], and where the path names another folder than `held`.
pub(crate) fn check_at(state_root: &Path, held: Option<(u64, u64)>) -> Result<(), StoreError> {
    #[cfg(target_os = "macos")]
    walk::check_at(state_root, held, &mut mac::reads())?;
    hooks::reads::check_at(state_root, held)?;
    hooks::elsewhere::check(state_root)
}

/// Refuse the key file `key` of TLS, which the reader of `node.toml` opened and is about to read,
/// where it is in the state root `state_root` and an entry of its list opens it, or its volume
/// ignores owners. It judges that open file, so no other file fits between the look and the read. A
/// key outside the state root passes.
///
/// # Errors
///
/// As [`check`], with the real path of the key.
pub fn check_key(state_root: &Path, key: BorrowedFd<'_>) -> Result<KeyLook, StoreError> {
    #[cfg(target_os = "macos")]
    if walk::check_key(state_root, key, &mut mac::reads())? == KeyLook::Replaced {
        return Ok(KeyLook::Replaced);
    }
    if hooks::reads::check_key(state_root, key)? == KeyLook::Replaced {
        return Ok(KeyLook::Replaced);
    }
    hooks::elsewhere::check_key(state_root, key)
}

/// What a look at an open key gave, where nothing opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLook {
    /// The key is read from the open file.
    Passes,
    /// No path leads to the open key, so its list cannot be read: another file took its name, or its
    /// volume gives no path. Or its owner or mode changed during the look. The reader opens the name
    /// again.
    Replaced,
}

/// Whether the open folder `folder`, whose real path is `path`, keeps what a backup stages in it to
/// this user: its volume counts owners, and its list gives no new file an entry that opens it.
///
/// # Errors
///
/// The reason that the folder is no place for a staging.
pub(crate) fn place(folder: BorrowedFd<'_>, path: &Path) -> Result<(), SafePathError> {
    #[cfg(target_os = "macos")]
    walk::place(folder, path, &mut mac::reads())?;
    hooks::reads::place(folder, path)
}

/// What lets another account at the new archive `file` at `path`.
pub(crate) fn exposed(file: BorrowedFd<'_>, path: &Path) -> Vec<Exposed> {
    #[cfg(target_os = "macos")]
    let found = walk::exposed(file, path, &mut mac::reads());
    #[cfg(not(target_os = "macos"))]
    let found = Vec::new();
    hooks::reads::exposed(file, path).unwrap_or(found)
}

/// What can let another account of this machine at the archive of a backup, on macOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exposed {
    /// The volume mounted here ignores the owners of files.
    Volume(PathBuf),
    /// The archive has a list with an entry that opens it.
    List,
    /// The list of the archive, or the state of its volume, does not read, with the error.
    Unread(String),
}

/// An entry of an access control list.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// An allow entry, and not a deny entry.
    pub(crate) allow: bool,
    /// Its rights, with the bits of `sys/acl.h`.
    pub(crate) rights: u32,
    /// Whether a new file or a new folder in the folder of the list takes it.
    pub(crate) heirs: bool,
}

#[cfg(any(target_os = "macos", test))]
impl Entry {
    /// Whether the entry opens a secret at a file or a folder, which `folder` tells: an allow entry
    /// with a right to read or to change it, or to search a folder. An entry that only an heir gets
    /// counts too, because the next file takes it. The owner's own entry counts, as no safe call
    /// tells a principal of the list from the owner. A right on attributes alone gives no content.
    pub(crate) fn opens(self, folder: bool) -> bool {
        const READ: u32 = 1 << 1;
        const SEARCH: u32 = 1 << 3;
        let search = if folder { SEARCH } else { 0 };
        self.allow && self.rights & (READ | search | crate::backup::CHANGE_RIGHTS) != 0
    }
}

#[cfg(any(target_os = "macos", test))]
mod walk;

/// How a check reads the system.
#[cfg(any(target_os = "macos", test))]
pub(crate) struct Reads {
    /// The list of the file at a path, with no link followed.
    pub(crate) list: Box<List>,
    /// Where the volume of an open file or folder, whose path is given too, is mounted, where it
    /// ignores owners.
    pub(crate) volume: Box<Volume>,
    /// The wait before the next look at a name that changed.
    pub(crate) pause: Box<dyn FnMut(std::time::Duration)>,
}

#[cfg(any(target_os = "macos", test))]
type List = dyn FnMut(&Path) -> std::io::Result<Vec<Entry>>;

#[cfg(any(target_os = "macos", test))]
type Volume = dyn FnMut(BorrowedFd<'_>, &Path) -> std::io::Result<Option<PathBuf>>;

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::OsString;
    use std::os::fd::BorrowedFd;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::{Path, PathBuf};

    use super::{Entry, Reads};

    /// The reads of the system itself.
    pub(super) fn reads() -> Reads {
        Reads {
            list: Box::new(list),
            volume: Box::new(|open, _| volume(open)),
            pause: Box::new(std::thread::sleep),
        }
    }

    fn list(path: &Path) -> std::io::Result<Vec<Entry>> {
        let heirs = exacl::Flag::FILE_INHERIT | exacl::Flag::DIRECTORY_INHERIT;
        let entries = exacl::getfacl(path, exacl::AclOption::SYMLINK_ACL)?;
        Ok(entries
            .iter()
            .map(|entry| Entry {
                allow: entry.allow,
                rights: entry.perms.bits(),
                heirs: entry.flags.intersects(heirs),
            })
            .collect())
    }

    /// Where the volume of `open` is mounted, where it ignores owners, by `fstatfs`.
    fn volume(open: BorrowedFd<'_>) -> std::io::Result<Option<PathBuf>> {
        let volume = rustix::fs::fstatfs(open)?;
        if u64::from(volume.f_flags) & crate::backup::MNT_IGNORE_OWNERSHIP == 0 {
            return Ok(None);
        }
        let name = volume
            .f_mntonname
            .iter()
            .take_while(|byte| **byte != 0)
            .map(|byte| byte.cast_unsigned())
            .collect();
        Ok(Some(PathBuf::from(OsString::from_vec(name))))
    }
}

/// Where a test gives a check its reads, or its answer.
pub(crate) mod hooks;

#[cfg(test)]
#[path = "access_lists_tests.rs"]
mod tests;
