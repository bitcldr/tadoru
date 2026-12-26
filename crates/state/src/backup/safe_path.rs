//! The walk that tells whether a folder is safe for staging: no other user can rename or replace
//! any folder on its real path. The walk gives that real path, with no link and no `..` in it. Only
//! that path is safe for a write by path: a file that a backup or a restore writes there stays
//! where the walk found the folder. The path that the caller gave can hold a link, which the walk
//! read once and which says nothing of a later read.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

use rustix::fd::AsFd;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use rustix::io::Errno;

/// The most links that one walk follows. The kernel bounds one lookup by the same number.
const MOST_LINKS: usize = 40;

/// How the walk opens each part. `O_NOFOLLOW` makes a link fail at its open, so the walk reads the
/// link and tests each part of its target. On Linux, `O_PATH` also opens a folder that this user
/// can pass but not list, such as one of mode 0311.
#[cfg(target_os = "linux")]
const OPEN: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
#[cfg(not(target_os = "linux"))]
const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The rights of an entry of an access control list of macOS that let a user change the names in a
/// folder or the folder itself: add a file, delete, add a folder, delete a child, write the list,
/// and change the owner. The bits are those of `sys/acl.h`. A user who can write the list or change
/// the owner can give itself the rest.
#[cfg(any(target_os = "macos", test))]
pub(crate) const CHANGE_RIGHTS: u32 = 1 << 2 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 12 | 1 << 13;

#[cfg(target_os = "macos")]
const _: () = assert!(
    exacl::Perm::WRITE.bits()
        | exacl::Perm::DELETE.bits()
        | exacl::Perm::APPEND.bits()
        | exacl::Perm::DELETE_CHILD.bits()
        | exacl::Perm::WRITESECURITY.bits()
        | exacl::Perm::CHOWN.bits()
        == CHANGE_RIGHTS
);

/// Why a folder is not safe for staging, with the first part of its real path that failed.
#[derive(Debug)]
pub(crate) enum SafePathError {
    /// The path does not start at `/`. The caller makes it absolute first.
    Relative { path: PathBuf },
    /// A part, or a link on the path, is owned by a user that is not this user or root.
    Owner { path: PathBuf, owner: u32 },
    /// Group or other can write a part that has no sticky bit. `mode` holds the bits of 0o7777.
    Writable { path: PathBuf, mode: u32 },
    /// A part has the sticky bit, on macOS. `mode` holds the bits of 0o7777.
    #[cfg(any(target_os = "macos", test))]
    Sticky { path: PathBuf, mode: u32 },
    /// An allow entry of the access control list of a part lets a user change it, on macOS.
    #[cfg(any(target_os = "macos", test))]
    Acl { path: PathBuf },
    /// An allow entry of the access control list of the folder goes to each new file in it, and lets
    /// a user read or change the file, on macOS.
    #[cfg(any(target_os = "macos", test))]
    Heirs { path: PathBuf },
    /// The volume of the folder ignores the owners of files, on macOS. `enable` is the command that
    /// turns them on.
    #[cfg(any(target_os = "macos", test))]
    NoOwners { path: PathBuf, enable: String },
    /// The name of a part named another folder around the read of its access control list, or the
    /// owner or the mode of the part changed during that read.
    #[cfg(any(target_os = "macos", test))]
    Moved { path: PathBuf },
    /// A part is a file or another thing that is not a folder.
    NotFolder { path: PathBuf },
    /// The walk met its link past the first 40 links of the path.
    Links { path: PathBuf },
    /// A part did not open, or its link or its access control list did not read.
    Open {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for SafePathError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Relative { path } => {
                write!(formatter, "{} is not an absolute path", path.display())
            }
            Self::Owner { path, owner } => write!(
                formatter,
                "{} is not safe: user {owner} owns it, and it is not this user or root",
                path.display()
            ),
            Self::Writable { path, mode } => write!(
                formatter,
                "{} is not safe: group or other can write it (mode {mode:04o}), and it has no \
                 sticky bit",
                path.display()
            ),
            #[cfg(any(target_os = "macos", test))]
            Self::Sticky { path, mode } => write!(
                formatter,
                "{} is not safe on macOS: it has the sticky bit (mode {mode:04o}), so the access \
                 control list of a folder in it can let another user swap that folder",
                path.display()
            ),
            #[cfg(any(target_os = "macos", test))]
            Self::Acl { path } => write!(
                formatter,
                "{} is not safe: an entry of its access control list lets a user change it, which \
                 ls -le shows",
                path.display()
            ),
            #[cfg(any(target_os = "macos", test))]
            Self::Heirs { path } => write!(
                formatter,
                "{} is not safe: an entry of its access control list goes to each new file in it \
                 and lets a user read or change the file, which ls -le shows",
                path.display()
            ),
            #[cfg(any(target_os = "macos", test))]
            Self::NoOwners { path, enable } => write!(
                formatter,
                "{} is not safe: its volume ignores the owners of files, so each account of this \
                 machine can read a file in it. {enable} turns the owners on",
                path.display()
            ),
            #[cfg(any(target_os = "macos", test))]
            Self::Moved { path } => write!(
                formatter,
                "{} is not safe: it changed during the walk",
                path.display()
            ),
            Self::NotFolder { path } => write!(formatter, "{} is not a folder", path.display()),
            Self::Links { path } => write!(
                formatter,
                "the path through {} follows more than {MOST_LINKS} links",
                path.display()
            ),
            Self::Open { path, source } => {
                write!(formatter, "cannot open {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for SafePathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Walk `path` from `/`, and give a descriptor of the folder for the `*at` calls with its real
/// path, or the first part of its real path that is not safe.
pub(crate) fn safe_path(path: &Path) -> Result<(OwnedFd, PathBuf), SafePathError> {
    walk(path, rustix::process::geteuid().as_raw())
}

/// Refuse the folder `path` where an entry of its list, `list`, goes to the new files in it and
/// opens them. Such an entry on a file of the staging would open the secrets that it holds.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn test_heirs(
    path: &Path,
    list: std::io::Result<Vec<crate::access_lists::Entry>>,
) -> Result<(), SafePathError> {
    let entries = list.map_err(|source| SafePathError::Open {
        path: path.to_owned(),
        source,
    })?;
    match entries.iter().any(|entry| entry.heirs && entry.opens(true)) {
        true => Err(SafePathError::Heirs {
            path: path.to_owned(),
        }),
        false => Ok(()),
    }
}

/// The walk of [`safe_path`] for the user `me`. A test passes another user, so a folder of this
/// user stands for a folder of another one.
pub(super) fn walk(path: &Path, me: u32) -> Result<(OwnedFd, PathBuf), SafePathError> {
    if !path.is_absolute() {
        return Err(SafePathError::Relative {
            path: path.to_owned(),
        });
    }
    let root = PathBuf::from("/");
    let folder =
        rustix::fs::openat(CWD, "/", OPEN, Mode::empty()).map_err(|error| opened(&root, error))?;
    let mut here = (folder, root);
    test(CWD, Path::new("/"), &here, me)?;
    // The folders from `/` down to the parent of `here`. A part `..` goes back to the last of them,
    // and stays at `/` where none is left, as the kernel does.
    let mut above: Vec<(OwnedFd, PathBuf)> = Vec::new();
    let mut parts = names(path);
    let mut links = 0;
    while let Some(part) = parts.pop_front() {
        if part == ".." {
            if let Some(parent) = above.pop() {
                here = parent;
            }
            continue;
        }
        let at = here.1.join(&part);
        let name = Path::new(&part);
        match rustix::fs::openat(&here.0, name, OPEN, Mode::empty()) {
            Ok(folder) => {
                let child = (folder, at);
                test(&here.0, name, &child, me)?;
                above.push(std::mem::replace(&mut here, child));
            }
            Err(Errno::LOOP | Errno::NOTDIR) => {
                // The owner of a link can point it elsewhere after the walk, even in a folder with
                // the sticky bit, so it must be this user or root.
                let stat = rustix::fs::statat(&here.0, name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|error| opened(&at, error))?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink {
                    return Err(SafePathError::NotFolder { path: at });
                }
                if stat.st_uid != me && stat.st_uid != 0 {
                    return Err(SafePathError::Owner {
                        path: at,
                        owner: stat.st_uid,
                    });
                }
                let target = match rustix::fs::readlinkat(&here.0, name, Vec::new()) {
                    Ok(target) => link_target(target.into_bytes(), &at)?,
                    Err(Errno::INVAL) => return Err(SafePathError::NotFolder { path: at }),
                    Err(error) => return Err(opened(&at, error)),
                };
                links += 1;
                if links > MOST_LINKS {
                    return Err(SafePathError::Links { path: at });
                }
                // An absolute target walks again from `/`, and a relative one from the parent.
                if target.is_absolute()
                    && let Some(root) = above.drain(..).next()
                {
                    here = root;
                }
                for name in names(&target).into_iter().rev() {
                    parts.push_front(name);
                }
            }
            Err(error) => return Err(opened(&at, error)),
        }
    }
    Ok(here)
}

/// The target of the link at `path`, from the bytes that `readlinkat` gave. An empty target names
/// no file, as the kernel says.
pub(super) fn link_target(target: Vec<u8>, path: &Path) -> Result<PathBuf, SafePathError> {
    if target.is_empty() {
        return Err(opened(path, Errno::NOENT));
    }
    Ok(PathBuf::from(OsString::from_vec(target)))
}

/// The names of the parts of `path` in order, with `..` kept and `/` and `.` left out.
fn names(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

/// The refusal of a part at `path` that did not open or read.
fn opened(path: &Path, error: Errno) -> SafePathError {
    SafePathError::Open {
        path: path.to_owned(),
        source: error.into(),
    }
}

/// Test one part, the folder `name` of `parent`: a folder, owned by `me` or root, with no write for
/// group or other without the sticky bit. On macOS, also no sticky bit, and no allow entry of its
/// access control list that grants a change. On Linux, an entry of a POSIX list that grants a
/// write sets the group bits, so the test of the mode refuses it.
fn test(
    parent: impl AsFd,
    name: &Path,
    (folder, path): &(OwnedFd, PathBuf),
    me: u32,
) -> Result<(), SafePathError> {
    let stat = rustix::fs::fstat(folder).map_err(|error| opened(path, error))?;
    test_stat(&stat, path, me)?;
    #[cfg(target_os = "macos")]
    test_acl(parent, name, folder, path, &stat, me)?;
    #[cfg(not(target_os = "macos"))]
    let _ = (parent, name);
    Ok(())
}

/// The rules of the type, the owner and the mode of one part, on its `stat`.
fn test_stat(stat: &rustix::fs::Stat, path: &Path, me: u32) -> Result<(), SafePathError> {
    #[allow(
        clippy::useless_conversion,
        reason = "the type of the mode differs by platform"
    )]
    let mode = u32::from(stat.st_mode);
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(SafePathError::NotFolder {
            path: path.to_owned(),
        });
    }
    if stat.st_uid != me && stat.st_uid != 0 {
        return Err(SafePathError::Owner {
            path: path.to_owned(),
            owner: stat.st_uid,
        });
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(SafePathError::Writable {
            path: path.to_owned(),
            mode: mode & 0o7777,
        });
    }
    #[cfg(target_os = "macos")]
    if sticky_refuses(mode) {
        return Err(SafePathError::Sticky {
            path: path.to_owned(),
            mode: mode & 0o7777,
        });
    }
    Ok(())
}

/// Whether a part kept the device, the inode, the owner and the mode that its test checked. Its
/// other fields can move in a safe walk, as a child that another process adds moves the size and
/// the times.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn kept_owner_and_mode(checked: &rustix::fs::Stat, again: &rustix::fs::Stat) -> bool {
    (
        checked.st_dev,
        checked.st_ino,
        checked.st_uid,
        checked.st_mode,
    ) == (again.st_dev, again.st_ino, again.st_uid, again.st_mode)
}

/// Whether an entry of an access control list lets a user change a folder: an allow entry with a
/// right of [`CHANGE_RIGHTS`]. A deny entry only takes rights away. The owner's own entry counts
/// too, as no safe call tells a principal of the list from the owner.
#[cfg(any(target_os = "macos", test))]
pub(super) fn grants_a_change(allow: bool, rights: u32) -> bool {
    allow && rights & CHANGE_RIGHTS != 0
}

/// Whether a part with `mode` refuses on macOS, where the sticky bit waives nothing. In a folder
/// with the sticky bit, another user can add a name, and an entry of the list of a folder there can
/// let that user rename the folder. So the user can swap the folder away and back around the read
/// of its list. With no sticky part on the path, and no part that another user can write by its
/// mode or its list, no other user can put a name in any part, from `/` down.
#[cfg(any(target_os = "macos", test))]
pub(super) fn sticky_refuses(mode: u32) -> bool {
    mode & 0o1000 != 0
}

/// Refuse a folder whose access control list lets a user change it. No safe call reads the list
/// from a descriptor, so the read goes by the real path with no link followed. A decoy at that path
/// needs another user to put a name in the parent, and no part above lets another user do that:
/// see [`sticky_refuses`]. A user whom the list of this folder grants a delete can still move the
/// folder away, but not back. So around the read the name must give the device and inode of the
/// open folder. A user whom the list grants a write of the list or a change of the owner can open
/// the folder by its mode or take it after `checked`, then drop the entry before the read. So
/// after the read the open folder must still have the owner and the mode that `checked` gave.
#[cfg(target_os = "macos")]
fn test_acl(
    parent: impl AsFd,
    name: &Path,
    folder: &OwnedFd,
    path: &Path,
    checked: &rustix::fs::Stat,
    me: u32,
) -> Result<(), SafePathError> {
    let same = || -> Result<(), SafePathError> {
        let named = rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| opened(path, error))?;
        if (named.st_dev, named.st_ino) == (checked.st_dev, checked.st_ino) {
            Ok(())
        } else {
            Err(SafePathError::Moved {
                path: path.to_owned(),
            })
        }
    };
    same()?;
    let entries = exacl::getfacl(path, exacl::AclOption::SYMLINK_ACL).map_err(|source| {
        SafePathError::Open {
            path: path.to_owned(),
            source,
        }
    })?;
    same()?;
    let again = rustix::fs::fstat(folder).map_err(|error| opened(path, error))?;
    if !kept_owner_and_mode(checked, &again) {
        // Name the rule that the new owner or mode breaks, else the change itself.
        test_stat(&again, path, me)?;
        return Err(SafePathError::Moved {
            path: path.to_owned(),
        });
    }
    if entries
        .iter()
        .any(|entry| grants_a_change(entry.allow, entry.perms.bits()))
    {
        return Err(SafePathError::Acl {
            path: path.to_owned(),
        });
    }
    Ok(())
}
