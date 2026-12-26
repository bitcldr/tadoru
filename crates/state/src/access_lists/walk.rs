//! The walk of the state root that judges the access control list of each file and folder that can
//! hold a secret, and the looks at a key of TLS, at the place of a staging and at an archive. macOS
//! runs them, and the tests of each system run them with reads that they give.
//!
//! No safe call reads a list from a descriptor, so each read goes by the path that the kernel gives
//! the open root. The walk goes from the root down, and it refuses a folder whose list lets another
//! account change it before it looks into it. So nobody but the owner can swap a name below it. It
//! asks the volume of each folder whether it counts owners, on the open folder and before it goes
//! down, so a volume mounted anywhere below the state root is asked too.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::Path;
use std::time::Duration;

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::{Entry, Exposed, KeyLook, Reads};
use crate::backup::{SafePathError, kept_owner_and_mode, kernel_path, test_heirs};
use crate::error::StoreError;
use crate::open::identity_of;

/// The names of the state root that hold no secret and can hold many files. Each other name is
/// judged.
pub(super) const LEFT_OUT: [&str; 7] = [
    "blocklists",
    "cache",
    "generations",
    "logs",
    "overwritten",
    "telemetry",
    "zones",
];

/// The most names that one check judges.
pub(super) const MOST: usize = 100_000;

/// The most folders below each other that one check goes down, with the state root as the first.
pub(super) const DEEPEST: usize = 16;

/// The waits between the looks at a name that changes under the check, about a third of a second in
/// all. Beside an account command the server goes on, and a writer puts a new file at a name in one
/// rename, so a name that changes again and again settles soon.
pub(super) const PAUSES: [Duration; 6] = [
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(40),
    Duration::from_millis(80),
    Duration::from_millis(160),
];

/// The most that one whole check waits, for all its names together. The holder of the state root
/// waits here, so names that change one after the other hold it no longer than this.
pub(super) const WAITS: Duration = Duration::from_secs(2);

/// The waits that are left for one name.
struct Waits(std::slice::Iter<'static, Duration>);

impl Waits {
    fn new() -> Self {
        Self(PAUSES.iter())
    }

    /// Wait before the next look at `path`, or refuse it where it never settled, or where `left`,
    /// what is left of [`WAITS`], is too short for the wait.
    fn next(
        &mut self,
        left: &mut Duration,
        reads: &mut Reads,
        path: &Path,
    ) -> Result<(), StoreError> {
        let next = self
            .0
            .next()
            .map(|pause| (*pause, left.checked_sub(*pause)));
        let Some((pause, Some(rest))) = next else {
            return Err(changed(path));
        };
        *left = rest;
        (reads.pause)(pause);
        Ok(())
    }
}

/// Judge the state root `root`, shown as `shown`, by `reads`.
pub(super) fn check(
    root: BorrowedFd<'_>,
    shown: &Path,
    reads: &mut Reads,
) -> Result<(), StoreError> {
    let failed = |error: Errno| StoreError::unopenable(shown, &std::io::Error::from(error));
    let identity = identity_of(&rustix::fs::fstat(root).map_err(failed)?);
    let path =
        kernel_path(root, identity).map_err(|error| StoreError::unopenable(shown, &error))?;
    owners_count(root, &path, "the state root", reads)?;
    let mut walk = Walk {
        root: &path,
        reads,
        judged: 0,
        waits: WAITS,
    };
    let mut waits = Waits::new();
    loop {
        match walk.look(CWD, path.as_os_str(), &path)? {
            Look::Folder(folder) => {
                let found = identity_of(&rustix::fs::fstat(&folder).map_err(failed)?);
                if found == identity {
                    return walk.within(&folder, &path, 0);
                }
            }
            Look::Changed => {}
            Look::Done => {
                return Err(refused(
                    &path,
                    "does not open, so the access control lists in it do not read",
                ));
            }
        }
        waits.next(&mut walk.waits, walk.reads, &path)?;
    }
}

/// [`check`] of the state root at the path `state_root`, which must be the folder `held` where the
/// caller gives one.
pub(super) fn check_at(
    state_root: &Path,
    held: Option<(u64, u64)>,
    reads: &mut Reads,
) -> Result<(), StoreError> {
    let root = crate::flock::directory(state_root)?;
    let found = rustix::fs::fstat(&root)
        .map_err(|error| StoreError::unopenable(state_root, &std::io::Error::from(error)))?;
    if held.is_some_and(|held| held != identity_of(&found)) {
        return Err(refused(
            state_root,
            "is no longer the directory whose lock this holds: it was moved, and another put at its \
             path. Put the state root back at its path, and run this again",
        ));
    }
    check(root.as_fd(), state_root, reads)
}

/// Judge the open key file `key` where it is in the state root `state_root`. The names left out of
/// the walk do not count here. The list is read by the path that the kernel gives the open file,
/// and around that read the path must name that file, with one owner and mode.
pub(super) fn check_key(
    state_root: &Path,
    key: BorrowedFd<'_>,
    reads: &mut Reads,
) -> Result<KeyLook, StoreError> {
    let identity = |path: &Path| rustix::fs::stat(path).ok().map(|stat| identity_of(&stat));
    let failed = |error: Errno| StoreError::unopenable(state_root, &std::io::Error::from(error));
    let root = identity_of(&rustix::fs::stat(state_root).map_err(failed)?);
    let judged = rustix::fs::fstat(key).map_err(failed)?;
    let Ok(path) = kernel_path(key, identity_of(&judged)) else {
        return Ok(KeyLook::Replaced);
    };
    // By what the folders are, so a second spelling of the state root hides no key.
    let Some(root) = path
        .ancestors()
        .skip(1)
        .find(|folder| identity(folder) == Some(root))
    else {
        return Ok(KeyLook::Passes);
    };
    owners_count(key, &path, "the key", reads)?;
    let entries = (reads.list)(&path);
    let kept = rustix::fs::lstat(&path).is_ok_and(|again| kept_owner_and_mode(&judged, &again));
    if !kept {
        return Ok(KeyLook::Replaced);
    }
    judged_list(entries, false, &path, root).map(|()| KeyLook::Passes)
}

/// Whether the open folder `folder`, whose real path is `path`, is a place for a staging: first its
/// volume, then the entries that a new file takes.
pub(super) fn place(
    folder: BorrowedFd<'_>,
    path: &Path,
    reads: &mut Reads,
) -> Result<(), SafePathError> {
    match (reads.volume)(folder, path) {
        Ok(None) => test_heirs(path, (reads.list)(path)),
        Ok(Some(volume)) => Err(SafePathError::NoOwners {
            path: path.to_owned(),
            enable: format!("sudo diskutil enableOwnership {}", quoted(&volume)),
        }),
        Err(source) => Err(SafePathError::Open {
            path: path.to_owned(),
            source,
        }),
    }
}

/// What lets another account at the new archive `file` at `path`.
pub(super) fn exposed(file: BorrowedFd<'_>, path: &Path, reads: &mut Reads) -> Vec<Exposed> {
    let volume = match (reads.volume)(file, path) {
        Ok(volume) => volume.map(Exposed::Volume),
        Err(error) => Some(Exposed::Unread(error.to_string())),
    };
    let list = match (reads.list)(path) {
        Ok(entries) => entries
            .iter()
            .any(|entry| entry.opens(false))
            .then_some(Exposed::List),
        Err(error) => Some(Exposed::Unread(error.to_string())),
    };
    volume.into_iter().chain(list).collect()
}

/// Refuse `path` on the volume of the open file or folder `open` where that volume ignores owners.
/// `what` names it in the words.
fn owners_count(
    open: BorrowedFd<'_>,
    path: &Path,
    what: &str,
    reads: &mut Reads,
) -> Result<(), StoreError> {
    match (reads.volume)(open, path) {
        Ok(None) => Ok(()),
        Ok(Some(volume)) => Err(no_owners(path, what, &volume)),
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// Refuse the file or folder `path` of the state root `root` where its list did not read, or where
/// an entry of it opens the path.
fn judged_list(
    entries: std::io::Result<Vec<Entry>>,
    folder: bool,
    path: &Path,
    root: &Path,
) -> Result<(), StoreError> {
    let entries = entries.map_err(|error| {
        refused(
            path,
            &format!("has an access control list that does not read: {error}"),
        )
    })?;
    match entries.iter().any(|entry| entry.opens(folder)) {
        true => Err(opened(path, root)),
        false => Ok(()),
    }
}

/// What one look at a name gave.
pub(super) enum Look {
    /// Nothing is left to judge there: a file with no entry that opens it, a link, or a name that
    /// went.
    Done,
    /// A folder with no entry that opens it, to go down into.
    Folder(OwnedFd),
    /// The name took another file, or the file another owner or mode, during the look.
    Changed,
}

struct Walk<'a> {
    /// The real path of the state root, for the command in a refusal.
    root: &'a Path,
    reads: &'a mut Reads,
    judged: usize,
    /// What is left of [`WAITS`].
    waits: Duration,
}

impl Walk<'_> {
    /// Judge each name in `folder`, which is `depth` folders below the state root.
    fn within(&mut self, folder: &OwnedFd, path: &Path, depth: usize) -> Result<(), StoreError> {
        if depth >= DEEPEST {
            return Err(refused(
                path,
                &format!(
                    "is {depth} folders below the state root, and the server makes none so deep. \
                     Move it away"
                ),
            ));
        }
        let failed = |error: Errno| StoreError::unopenable(path, &std::io::Error::from(error));
        for entry in rustix::fs::Dir::read_from(folder).map_err(failed)? {
            let name = OsString::from_vec(entry.map_err(failed)?.file_name().to_bytes().to_vec());
            let left_out = depth == 0 && LEFT_OUT.iter().any(|left| name == *left);
            if name == "." || name == ".." || left_out {
                continue;
            }
            self.judged += 1;
            if self.judged > MOST {
                return Err(refused(
                    self.root,
                    &format!(
                        "holds more than {MOST} files that can be secrets, so the server does not \
                         judge their access control lists. Move the files that are not of the \
                         server away"
                    ),
                ));
            }
            self.judge(folder, &name, &path.join(&name), depth)?;
        }
        Ok(())
    }

    /// Judge the name `name` of `parent`, and each name below it.
    fn judge(
        &mut self,
        parent: &OwnedFd,
        name: &OsStr,
        path: &Path,
        depth: usize,
    ) -> Result<(), StoreError> {
        let mut waits = Waits::new();
        loop {
            match self.look(parent.as_fd(), name, path)? {
                Look::Done => return Ok(()),
                Look::Folder(folder) => {
                    owners_count(folder.as_fd(), path, "this folder", self.reads)?;
                    return self.within(&folder, path, depth + 1);
                }
                Look::Changed => waits.next(&mut self.waits, self.reads, path)?,
            }
        }
    }

    /// One look at the name `name` of `parent`. Around the read of the list by `path`, the name
    /// must give the same file with the same owner and mode.
    fn look(
        &mut self,
        parent: BorrowedFd<'_>,
        name: &OsStr,
        path: &Path,
    ) -> Result<Look, StoreError> {
        let failed = |error: Errno| StoreError::unopenable(path, &std::io::Error::from(error));
        let stat = || match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(failed(error)),
        };
        let Some(before) = stat()? else {
            return Ok(Look::Done);
        };
        let kind = FileType::from_raw_mode(before.st_mode);
        if kind == FileType::Symlink {
            return Ok(Look::Done);
        }
        let entries = (self.reads.list)(path);
        let Some(after) = stat()? else {
            return Ok(Look::Done);
        };
        if !kept_owner_and_mode(&before, &after) {
            return Ok(Look::Changed);
        }
        let folder = kind == FileType::Directory;
        judged_list(entries, folder, path, self.root)?;
        match folder {
            true => entered(parent, name, path, &before),
            false => Ok(Look::Done),
        }
    }
}

/// The refusal of an entry on `path` that opens it, with the command that repairs the state root
/// `root`.
fn opened(path: &Path, root: &Path) -> StoreError {
    refused(
        path,
        &format!(
            "has an access control list with an entry that can let another account of this machine \
             read or change the secrets of the server. ls -led {} shows it. Remove each list of the \
             state root with chmod -RN {}, then run this again",
            quoted(path),
            quoted(root)
        ),
    )
}

/// Open the folder `name` of `parent`, which `judged` describes. A folder that this process cannot
/// open is refused, whoever owns it: a mode can let it reach a known name in a folder that it
/// cannot list, so a secret there would go unjudged.
pub(super) fn entered(
    parent: BorrowedFd<'_>,
    name: &OsStr,
    path: &Path,
    judged: &Stat,
) -> Result<Look, StoreError> {
    const FOLDER: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    let failed = |error: Errno| StoreError::unopenable(path, &std::io::Error::from(error));
    let folder = match rustix::fs::openat(parent, name, FOLDER, Mode::empty()) {
        Ok(folder) => folder,
        Err(Errno::NOENT) => return Ok(Look::Done),
        Err(Errno::NOTDIR | Errno::LOOP) => return Ok(Look::Changed),
        Err(error @ (Errno::ACCESS | Errno::PERM)) => {
            return Err(refused(
                path,
                &format!(
                    "does not open, so the access control lists in it do not read: {}. Give the \
                     folder to the account of the server, or move it out of the state root. If the \
                     state root is the top of a volume, use a folder below the top as the state root",
                    std::io::Error::from(error)
                ),
            ));
        }
        Err(error) => return Err(failed(error)),
    };
    match kept_owner_and_mode(judged, &rustix::fs::fstat(&folder).map_err(failed)?) {
        true => Ok(Look::Folder(folder)),
        false => Ok(Look::Changed),
    }
}

fn changed(path: &Path) -> StoreError {
    refused(
        path,
        "changed each time that its access control list was read. Find what changes the state \
         root, then run this again",
    )
}

fn refused(path: &Path, problem: &str) -> StoreError {
    StoreError::Unopenable {
        path: path.to_path_buf(),
        problem: String::from(problem),
    }
}

/// `path` as one argument for a shell, which takes it as it is.
fn quoted(path: &Path) -> String {
    let text = path.to_string_lossy();
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte);
    match !text.is_empty() && text.bytes().all(plain) {
        true => text.into_owned(),
        false => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// The refusal of `path` on the volume at `volume`, which ignores owners. `what` names the path in
/// the words, as `the state root`.
pub(super) fn no_owners(path: &Path, what: &str, volume: &Path) -> StoreError {
    refused(
        path,
        &format!(
            "is on the volume {}, which ignores the owners of files, so each account of this \
             machine can read the secrets of the server there. Move {what} to the internal disk, or \
             turn the owners on with sudo diskutil enableOwnership {}. After that command, the \
             account of the server must own {what} and each file in it, which ls -ln shows. Then run \
             this again",
            volume.display(),
            quoted(volume)
        ),
    )
}
