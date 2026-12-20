//! The `flock` of an empty lock file in the state root, which `owner.lock`, `prune.lock`,
//! `auth.gate` and `auth.lock` share. A backup takes the lock of the store of the certificate that
//! the node makes, `pki/self-signed/lock`, and of the client identity of transfers,
//! `pki/transfer-client/lock`, through it too, each in the directory of its store
//! ([`crate::backup::self_signed`]). The server makes and holds each of those in `tadoru`.
//!
//! The kernel lets a hold go when the last open file description of it closes. That is the end of
//! the process that holds it, by any means, unless the process forked after it took the hold: a
//! child keeps the description open, and with it the lock, until the child ends or runs another
//! program. Each open is `O_CLOEXEC`, which helps only at an exec. So no code that holds one of
//! these locks starts another process while it holds it.
//!
//! A `flock` holds an inode and not a name, so the file is never replaced while it is in use:
//!
//! - each open follows no link, and refuses a file that is not a regular one;
//! - a hold that waited checks that the name still names the inode it locked, and opens the name
//!   again where it does not, up to [`TRIES`] times. A take with no wait in one try, as the lock
//!   of the state root is taken, refuses where it does not ([`take_now_in`]);
//! - no archive holds one of these files, and no backup writes its archive into the state root.
//!
//! The file is empty, and it is opened read only, which a `flock` needs and nothing more. So the
//! user of the server and root can both lock it, whoever made it.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::Path;

use crate::error::StoreError;

/// The mode of a lock file: readable by all, because a `flock` needs a file that is open, and
/// nothing more.
const MODE: u32 = 0o644;

/// How many times a hold opens the file again where another file took its name while it waited.
const TRIES: usize = 3;

/// A lock file, by its name in the state root and the words that its errors use.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LockFile {
    /// The name of the file in the state root.
    pub(crate) name: &'static str,
    /// What the lock is, as an error names it: "the lock of the prune".
    pub(crate) noun: &'static str,
    /// The operation of a failed `flock`, as an error names it: "taking the lock of the prune".
    pub(crate) taking: &'static str,
    /// What an error says of a file that replaced it while a hold waited: who makes it.
    pub(crate) made_by: &'static str,
}

/// How a hold takes the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold {
    /// Shared, waiting for an exclusive hold.
    Shared,
    /// Shared, with no wait.
    SharedNow,
    /// Exclusive, waiting for every hold.
    Exclusive,
    /// Exclusive, with no wait.
    ExclusiveNow,
}

/// What a hold found.
#[derive(Debug)]
pub(crate) enum Found {
    /// The open file whose `flock` is the hold.
    Held(OwnedFd),
    /// Another process holds the lock, and this hold does not wait.
    Busy,
    /// The file is not there.
    Missing,
}

/// The state root that a lock file is made and opened in: the descriptor of its directory, and the
/// path that an error shows.
///
/// A caller that opened the root once and keeps it, as `tadoru rewrite` does, gives its own
/// descriptor, so every lock file is the one in that directory, wherever the directory has gone
/// since. A caller with a path only gives [`directory`] of it. Each lock file is opened with
/// `openat` under the descriptor, with no link followed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Place<'a> {
    /// The directory that each lock file is opened in.
    pub(crate) directory: BorrowedFd<'a>,
    /// The path of the directory, for the words of an error.
    pub(crate) shown: &'a Path,
}

/// Make the lock file where it is missing, with mode 0644 whatever the umask. A file that this
/// user owns with another mode gets mode 0644 again. A link in its place, and a file that is not a
/// regular one, are refused. Two makers at once make one file: the name is never replaced.
///
/// A file made under the name and given its mode after would be there with the mode of the umask
/// until then, and for good where its maker dies in between: a file of root with mode 0600, which
/// the user of the server cannot open, so no account command and no restore could run. So a new
/// file is made under a name of its own, gets its mode, and is then linked to the name. A maker
/// that dies leaves the new file under its own name, empty, and deleting it costs nothing. Found by
/// review.
pub(crate) fn make(state_root: &Path, lock: LockFile) -> Result<(), StoreError> {
    let directory = directory(state_root)?;
    make_in(
        Place {
            directory: directory.as_fd(),
            shown: state_root,
        },
        lock,
    )
}

/// [`make`] in a state root that is already open.
pub(crate) fn make_in(place: Place<'_>, lock: LockFile) -> Result<(), StoreError> {
    let Place { directory, shown } = place;
    let path = shown.join(lock.name);
    if there(directory, &path, lock)? {
        return Ok(());
    }
    publish(directory, &path, lock)?;
    if there(directory, &path, lock)? {
        return Ok(());
    }
    Err(StoreError::Unopenable {
        path,
        problem: format!(
            "went right after this made it. Something removes {}, which {}",
            lock.noun, lock.made_by
        ),
    })
}

/// Whether the lock file is there, a regular file, with mode 0644 where this user owns it.
fn there(directory: BorrowedFd<'_>, path: &Path, lock: LockFile) -> Result<bool, StoreError> {
    use rustix::fs::{Mode, OFlags};
    let file = match rustix::fs::openat(
        directory,
        lock.name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(file) => file,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(error) => return Err(refused_open(path, lock, error)),
    };
    let stat = regular(&file, path, lock)?;
    // Only where the mode differs: a change of mode changes the time of the inode too, and a take
    // of a lock file that stands changes nothing of it.
    #[allow(
        clippy::unnecessary_cast,
        reason = "the type differs between platforms"
    )]
    let mode = stat.st_mode as u32 & 0o7777;
    if stat.st_uid == rustix::process::geteuid().as_raw() && mode != MODE {
        rustix::fs::fchmod(&file, crate::open::rustix_mode(MODE))
            .map_err(|error| StoreError::unopenable(path, &error))?;
    }
    Ok(true)
}

/// Counts the new files of this process, so two threads that make one lock at once use two names.
static MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Put a new lock file with mode 0644 under the name, where nothing took the name first.
fn publish(directory: BorrowedFd<'_>, path: &Path, lock: LockFile) -> Result<(), StoreError> {
    use rustix::fs::{AtFlags, OFlags};
    let fresh = format!(
        "{}.{}-{}.new",
        lock.name,
        std::process::id(),
        MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let create = || {
        rustix::fs::openat(
            directory,
            fresh.as_str(),
            OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            crate::open::rustix_mode(MODE),
        )
    };
    // A name of this one is left only by a process that had the same number and died, and no one
    // locks a new file, so it goes.
    let file = match create() {
        Err(rustix::io::Errno::EXIST) => {
            let _ = rustix::fs::unlinkat(directory, fresh.as_str(), AtFlags::empty());
            create()
        }
        made => made,
    }
    .map_err(|error| refused_open(path, lock, error))?;
    hooks::stopped(&file)?;
    rustix::fs::fchmod(&file, crate::open::rustix_mode(MODE))
        .map_err(|error| StoreError::unopenable(path, &error))?;
    drop(file);
    let linked = hooks::link().and_then(|()| {
        rustix::fs::linkat(
            directory,
            fresh.as_str(),
            directory,
            lock.name,
            AtFlags::empty(),
        )
    });
    // Gone whether the link took or not: the name holds the file now, or another maker's.
    let _ = rustix::fs::unlinkat(directory, fresh.as_str(), AtFlags::empty());
    match linked {
        // Another maker linked its file first, which has the same mode.
        Ok(()) | Err(rustix::io::Errno::EXIST) => Ok(()),
        // A file system with no hard links. A make under the name would leave a file of the mode of
        // the umask there where its maker dies before its mode is set, which is the defect this
        // rule removes, so the make fails and says why. Review found the fallback.
        Err(
            error @ (rustix::io::Errno::PERM
            | rustix::io::Errno::OPNOTSUPP
            | rustix::io::Errno::NOSYS),
        ) => Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!(
                "is made by a hard link, and the file system of the state root refuses one \
                 ({error}). {} needs a file system that allows hard links, so put the state root \
                 on one",
                capitalized(lock.noun)
            ),
        }),
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// `noun` with its first letter in upper case, to start a sentence.
fn capitalized(noun: &str) -> String {
    let mut letters = noun.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
}

/// The state root, opened as a directory to open the lock file in.
pub(crate) fn directory(state_root: &Path) -> Result<OwnedFd, StoreError> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        state_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| StoreError::unopenable(state_root, &error))
}

/// Take `lock` as `how` says. A hold that waits runs `waiting` first.
pub(crate) fn hold(
    state_root: &Path,
    lock: LockFile,
    how: Hold,
    waiting: &mut dyn FnMut(),
) -> Result<Found, StoreError> {
    let directory = directory(state_root)?;
    hold_in(
        Place {
            directory: directory.as_fd(),
            shown: state_root,
        },
        lock,
        how,
        waiting,
    )
}

/// [`hold`] in a state root that is already open.
pub(crate) fn hold_in(
    place: Place<'_>,
    lock: LockFile,
    how: Hold,
    waiting: &mut dyn FnMut(),
) -> Result<Found, StoreError> {
    let path = place.shown.join(lock.name);
    for _ in 0..TRIES {
        match attempt(place, &path, lock, how, waiting)? {
            Attempt::Found(found) => return Ok(found),
            Attempt::Replaced => {}
        }
    }
    Err(StoreError::Unopenable {
        path,
        problem: format!(
            "took another file under its name {TRIES} times while this waited for its lock. \
             Something replaces {}, which {}",
            lock.noun, lock.made_by
        ),
    })
}

/// Take `lock` exclusive with no wait, in one try, as the lock of the state root is taken. Unlike
/// [`hold_in`], a name that names another file after the take is refused, and not opened again: the
/// take waited for nothing, so a file put in its place came while this ran, and another process
/// can hold that one.
pub(crate) fn take_now_in(place: Place<'_>, lock: LockFile) -> Result<Found, StoreError> {
    let path = place.shown.join(lock.name);
    match attempt(place, &path, lock, Hold::ExclusiveNow, &mut || {})? {
        Attempt::Found(found) => Ok(found),
        Attempt::Replaced => Err(StoreError::Unopenable {
            path,
            problem: format!(
                "was replaced under its name while this took its lock, so the file that this \
                 locked is no longer {}. Something replaces or deletes it, which {}. Replace or \
                 delete it only with every process stopped",
                lock.noun, lock.made_by
            ),
        }),
    }
}

/// What one open and `flock` of a lock file found.
enum Attempt {
    /// The hold, a busy lock or a missing file.
    Found(Found),
    /// The name named another file after the `flock`, or none.
    Replaced,
}

/// One open of `lock`, its `flock` as `how` says, and the check that the name still names the file
/// that it locked.
fn attempt(
    place: Place<'_>,
    path: &Path,
    lock: LockFile,
    how: Hold,
    waiting: &mut dyn FnMut(),
) -> Result<Attempt, StoreError> {
    use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
    let Place { directory, .. } = place;
    let file = match rustix::fs::openat(
        directory,
        lock.name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(file) => file,
        Err(rustix::io::Errno::NOENT) => return Ok(Attempt::Found(Found::Missing)),
        Err(error) => return Err(refused_open(path, lock, error)),
    };
    let locked = regular(&file, path, lock)?;
    let operation = match how {
        Hold::Shared | Hold::SharedNow => FlockOperation::NonBlockingLockShared,
        Hold::Exclusive | Hold::ExclusiveNow => FlockOperation::NonBlockingLockExclusive,
    };
    match hooks::flock().and_then(|()| rustix::fs::flock(&file, operation)) {
        Ok(()) => {}
        Err(rustix::io::Errno::WOULDBLOCK)
            if matches!(how, Hold::SharedNow | Hold::ExclusiveNow) =>
        {
            return Ok(Attempt::Found(Found::Busy));
        }
        Err(rustix::io::Errno::WOULDBLOCK) => {
            hooks::blocked();
            waiting();
            tracing::info!(
                path = %path.display(),
                "waiting for {}, which another process holds",
                lock.noun
            );
            let blocking = match how {
                Hold::Shared | Hold::SharedNow => FlockOperation::LockShared,
                Hold::Exclusive | Hold::ExclusiveNow => FlockOperation::LockExclusive,
            };
            rustix::fs::flock(&file, blocking).map_err(|error| refused_lock(path, lock, error))?;
        }
        Err(error) => return Err(refused_lock(path, lock, error)),
    }
    hooks::after_the_lock();
    // The name has to name the inode that this locked. A file put in its place meanwhile is
    // another lock, which another process can hold at the same time.
    match rustix::fs::statat(directory, lock.name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(named) if (named.st_dev, named.st_ino) == (locked.st_dev, locked.st_ino) => {
            Ok(Attempt::Found(Found::Held(file)))
        }
        Ok(_) | Err(rustix::io::Errno::NOENT) => Ok(Attempt::Replaced),
        Err(error) => Err(StoreError::unopenable(path, &error)),
    }
}

/// The refusal of a failed `flock`. A file system that cannot lock a file, as a network volume can
/// be, says so, because no retry and no other process changes that: the state root belongs on
/// local storage.
fn refused_lock(path: &Path, lock: LockFile, error: rustix::io::Errno) -> StoreError {
    use rustix::io::Errno;
    if error == Errno::NOTSUP || error == Errno::OPNOTSUPP || error == Errno::NOLCK {
        return StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!(
                "cannot be locked, because its file system refuses a lock of a file ({error}). \
                 {} needs one, as a network volume may not give it, so put the state root on \
                 local storage",
                capitalized(lock.noun)
            ),
        };
    }
    StoreError::failed(lock.taking, &error)
}

/// The `fstat` of `file`, or a refusal where it is not a regular file.
fn regular(file: &OwnedFd, path: &Path, lock: LockFile) -> Result<rustix::fs::Stat, StoreError> {
    use rustix::fs::FileType;
    let stat = rustix::fs::fstat(file).map_err(|error| StoreError::unopenable(path, &error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("is not a regular file, and {} needs one", lock.noun),
        });
    }
    Ok(stat)
}

/// The refusal of an open of the lock file.
fn refused_open(path: &Path, lock: LockFile, error: rustix::io::Errno) -> StoreError {
    match error {
        rustix::io::Errno::LOOP => StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("is a link, and {} follows none", lock.noun),
        },
        // The create of a make opens a directory for writing no more than for reading, and says
        // so this way.
        rustix::io::Errno::ISDIR => StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("is not a regular file, and {} needs one", lock.noun),
        },
        error => StoreError::unopenable(path, &error),
    }
}

/// Outside the tests of this crate, no make stops, every link and `flock` runs, and no hold tells
/// a test or runs its hook.
#[cfg(not(test))]
mod hooks {
    use std::os::fd::OwnedFd;

    use crate::error::StoreError;

    #[inline(always)]
    pub(super) fn stopped(_: &OwnedFd) -> Result<(), StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn link() -> rustix::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn flock() -> rustix::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn blocked() {}

    #[inline(always)]
    pub(super) fn after_the_lock() {}
}

#[cfg(test)]
pub(crate) use hooks::{AFTER_THE_LOCK, BLOCKED, FLOCK_FAILS, NO_LINK, STOP_AFTER_CREATE};

/// The hooks of the tests of this crate in a make and a hold of a lock file: a make that stops
/// right after its new file, a link or a `flock` that fails, and a hook where a hold finds the
/// lock busy and right after its `flock`.
#[cfg(test)]
mod hooks {
    use std::os::fd::OwnedFd;

    use crate::error::StoreError;

    thread_local! {
        /// Told once, where a test set it, when a hold of this thread finds the lock busy and is
        /// about to wait for it.
        pub(crate) static BLOCKED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
            const { std::cell::RefCell::new(None) };
        /// Where a test set it, a make of this thread stops right after it made its new file, with
        /// mode 0600 as a umask of 077 gives, as a maker killed there would.
        pub(crate) static STOP_AFTER_CREATE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Where a test set it, the link of a make of this thread fails, as on a file system with
        /// no hard links.
        pub(crate) static NO_LINK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Where a test set it, run once by a hold of this thread right after its `flock` took the
        /// lock, before it checks the name: as another process that replaces the file then would.
        pub(crate) static AFTER_THE_LOCK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            std::cell::RefCell::new(None);
        /// Where a test set it, the `flock` of a hold of this thread fails once with this error,
        /// as on a file system that cannot lock a file.
        pub(crate) static FLOCK_FAILS: std::cell::Cell<Option<rustix::io::Errno>> =
            const { std::cell::Cell::new(None) };
    }

    /// The stop of a test right after the new file of a make.
    pub(super) fn stopped(file: &OwnedFd) -> Result<(), StoreError> {
        if !STOP_AFTER_CREATE.with(std::cell::Cell::get) {
            return Ok(());
        }
        let _ = rustix::fs::fchmod(file, crate::open::rustix_mode(0o600));
        Err(StoreError::failed(
            "making a lock file",
            &std::io::Error::other("a test stopped the make"),
        ))
    }

    /// The link of a make, which a test can fail.
    pub(super) fn link() -> rustix::io::Result<()> {
        if NO_LINK.with(std::cell::Cell::get) {
            return Err(rustix::io::Errno::PERM);
        }
        Ok(())
    }

    /// The `flock` of a hold, which a test can fail.
    pub(super) fn flock() -> rustix::io::Result<()> {
        if let Some(error) = FLOCK_FAILS.with(std::cell::Cell::take) {
            return Err(error);
        }
        Ok(())
    }

    /// A hold of this thread found the lock busy and is about to wait for it.
    pub(super) fn blocked() {
        BLOCKED.with(|blocked| {
            if let Some(blocked) = blocked.borrow_mut().take() {
                let _ = blocked.send(());
            }
        });
    }

    /// A hold of this thread took the lock, and has not yet checked the name.
    pub(super) fn after_the_lock() {
        AFTER_THE_LOCK.with(|hook| {
            if let Some(mut hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const TEST: LockFile = LockFile {
        name: "test.lock",
        noun: "the lock of the test",
        taking: "taking the lock of the test",
        made_by: "the test makes",
    };

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The mode of the file of the lock in `dir`.
    fn mode(dir: &Path) -> u32 {
        std::fs::symlink_metadata(dir.join(TEST.name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    /// A maker that dies right after it made its file, with the mode that a umask of 077 gives,
    /// leaves no file under the name, so the next maker makes it with mode 0644. Made under the
    /// name, a file of root stayed there with mode 0600, which the user of the server could not
    /// open.
    #[test]
    fn a_maker_that_dies_leaves_no_file_under_the_name() {
        let dir = tempfile::tempdir().unwrap();
        STOP_AFTER_CREATE.with(|stop| stop.set(true));
        let stopped = make(dir.path(), TEST);
        STOP_AFTER_CREATE.with(|stop| stop.set(false));
        let stopped = stopped.expect_err("the make stopped");
        assert!(
            stopped.to_string().contains("stopped the make"),
            "{stopped}"
        );
        assert!(
            !dir.path().join(TEST.name).exists(),
            "the name holds the file"
        );
        let left = names(dir.path());
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].starts_with("test.lock.") && left[0].ends_with(".new"));

        make(dir.path(), TEST).unwrap();
        assert_eq!(mode(dir.path()), 0o644);
        assert_eq!(names(dir.path()).len(), 2, "the next make left a file");
        assert!(matches!(
            hold(dir.path(), TEST, Hold::ExclusiveNow, &mut || {}).unwrap(),
            Found::Held(_)
        ));
    }

    /// A make keeps the file that is there, and leaves no other file. On a file system with no hard
    /// links the make fails, says why, and leaves no file: a make under the name would bring back
    /// the file of the umask that a maker killed in between leaves.
    #[test]
    fn a_make_keeps_the_file_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        make(dir.path(), TEST).unwrap();
        let inode = |dir: &Path| {
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(dir.join(TEST.name)).unwrap())
        };
        let before = inode(dir.path());
        make(dir.path(), TEST).unwrap();
        assert_eq!(inode(dir.path()), before);
        assert_eq!(names(dir.path()), [TEST.name]);

        let dir = tempfile::tempdir().unwrap();
        NO_LINK.with(|no| no.set(true));
        let made = make(dir.path(), TEST);
        NO_LINK.with(|no| no.set(false));
        let refused = made.expect_err("no hard links");
        let text = refused.to_string();
        assert!(
            text.contains("test.lock")
                && text.contains("refuses one")
                && text.contains("The lock of the test needs a file system that allows hard links"),
            "{text}"
        );
        assert!(names(dir.path()).is_empty(), "{:?}", names(dir.path()));
    }
}
