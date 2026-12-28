//! Which process owns the state root.
//!
//! Two processes writing one state root would each allocate revision numbers and
//! stage generations without seeing the other, whatever the single write path
//! says inside one process. So one of them owns it, and this is how it says so.
//!
//! The lock is an exclusive `flock` of an empty file, `owner.lock`, held for as long as the owner
//! runs, with the rules of the other lock files of the state root ([`crate::flock`]). The kernel
//! lets it go at the close of the last descriptor of its open file, which is the end of the
//! process, by any means, a `kill -9` included. So a crash leaves nothing to detect and nothing to
//! clean up. A close of another descriptor of the same file does not let it go, and a second take
//! in the same process opens another description of the file, so it is refused as a second
//! process is.
//!
//! A forked child keeps the lock until it ends or runs another program, so no holder starts
//! another process while it holds it. The server starts none.
//!
//! What was tried first was a Unix domain socket, and review took it apart. A
//! socket has to be looked for and then created, which is two steps and a race
//! between two starts. A live one looks dead once its accept queue fills, because
//! nothing accepts. It needs the state root to be on a filesystem that holds
//! socket nodes, and a path short enough for `sockaddr_un`.
//!
//! A build before this one held a write transaction of SQLite open on `owner.sqlite` in its
//! place. It knows nothing of `owner.lock`, and this build cannot see its lock, so every take
//! refuses while `owner.sqlite` stands, held or not ([`OLDER`]).

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::error::StoreError;
use crate::flock::{Found, LockFile, Place};

/// The lock file whose `flock` is the claim.
pub const FILE: &str = "owner.lock";

/// The lock of the state root of a build before this one: a SQLite database whose open write
/// transaction was the claim. Its holder does not see the lock of this build, so no take of this
/// build goes on while the file stands.
pub const OLDER: &str = "owner.sqlite";

/// Both names of the lock of the state root, of this build and of an older one.
pub const NAMES: [&str; 2] = [FILE, OLDER];

/// The lock file, as the shared `flock` code names it.
const LOCK: LockFile = LockFile {
    name: FILE,
    noun: "the lock of the state root",
    taking: "taking the lock of the state root",
    made_by: "only the start of the server and a restore make",
};

/// The state root, owned by this process.
///
/// Dropping it gives the state root up. So does ending the process, by any means:
/// the lock lives in the operating system rather than in a file this program has
/// to remember to delete.
#[derive(Debug)]
pub struct Owner {
    path: PathBuf,
    /// The open file whose `flock` is the claim. Never read: what it holds is the point. The
    /// kernel lists its lock in `/proc/<pid>/fdinfo` of this descriptor, which is how `tadoru
    /// secret` finds that the server on the socket holds the state root.
    _file: OwnedFd,
    /// The device and the inode of the directory whose lock file this holds.
    root: (u64, u64),
}

impl Owner {
    /// Take the state root, or say that somebody has it, and make its lock file where it is
    /// missing: for the start of the server and a restore, the two that make it.
    ///
    /// One attempt and no waiting. A caller that finds it taken has something to
    /// tell an operator, and waiting would turn that into a command that hangs.
    pub fn take(state_root: &Path) -> Result<Self, StoreError> {
        let directory = crate::flock::directory(state_root)?;
        Self::take_in(place(directory.as_fd(), state_root), Make::Missing)
    }

    /// Take the state root as [`Owner::take`] does, where its lock file exists, and make no file:
    /// for every command other than the start and a restore. Run as root, a lock file that the
    /// command made would be root's, and only a start and a restore make one. A missing lock file
    /// is refused: nothing took this state root yet.
    pub fn take_existing(state_root: &Path) -> Result<Self, StoreError> {
        let directory = crate::flock::directory(state_root)?;
        Self::take_in(place(directory.as_fd(), state_root), Make::Never)
    }

    /// [`Owner::take_existing`] in a state root that is already open, for a caller that pinned its
    /// directory: the file is opened under that descriptor, so a path above the directory that
    /// moved after the open cannot send the claim to another root.
    pub(crate) fn take_existing_in(place: Place<'_>) -> Result<Self, StoreError> {
        Self::take_in(place, Make::Never)
    }

    /// The take: the refusal of a lock of an older build, the make where `make` says so, the
    /// `flock` with no wait and the check of its name, the refusal of an older build again, and on
    /// macOS the check of the access control lists of the secrets.
    fn take_in(place: Place<'_>, make: Make) -> Result<Self, StoreError> {
        let path = place.shown.join(FILE);
        refuse_older_in(place.directory, place.shown)?;
        if make == Make::Missing {
            crate::flock::make_in(place, LOCK)?;
        }
        let file = match crate::flock::take_now_in(place, LOCK)? {
            Found::Held(file) => file,
            Found::Busy => return Err(StoreError::Owned { path }),
            Found::Missing => return Err(missing(path, make)),
        };
        // An older build that started between the first look and the take made its file and
        // took it, and runs beside this one. The look again sees it, and lets the lock go.
        refuse_older_in(place.directory, place.shown)?;
        // Each reader and writer of a secret needs an owner, so none runs before this look.
        crate::access_lists::check(place.directory, place.shown)?;
        let root = rustix::fs::fstat(place.directory)
            .map_err(|error| StoreError::unopenable(place.shown, &std::io::Error::from(error)))?;
        Ok(Self {
            path,
            _file: file,
            root: sqlite_base::open::identity_of(&root),
        })
    }

    /// The device and the inode of the state root that this holds, whatever its path names now. A
    /// caller that opens the root itself compares them with those of its descriptor.
    pub fn root(&self) -> (u64, u64) {
        self.root
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Whether a take makes the lock file where it is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Make {
    /// The start of the server and a restore.
    Missing,
    /// Every other command.
    Never,
}

fn place<'a>(directory: BorrowedFd<'a>, shown: &'a Path) -> Place<'a> {
    Place { directory, shown }
}

/// The refusal of a lock file that is not there.
fn missing(path: PathBuf, make: Make) -> StoreError {
    let problem = match make {
        Make::Never => {
            "does not exist, so no server took this state root yet, and this command \
             makes no file in it. Start the server once"
        }
        Make::Missing => {
            "went right after this made it. Something removes the lock of the state root, which \
             only the start of the server and a restore make"
        }
    };
    StoreError::Unopenable {
        path,
        problem: String::from(problem),
    }
}

/// Refuse a state root that holds [`OLDER`], held or not, in the directory `root`, shown as
/// `shown`. A link or a directory under the name is refused the same way: only an older build
/// puts anything there.
pub fn refuse_older_in(root: BorrowedFd<'_>, shown: &Path) -> Result<(), StoreError> {
    use rustix::fs::AtFlags;
    let path = shown.join(OLDER);
    match rustix::fs::statat(root, OLDER, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Ok(_) => Err(StoreError::Unopenable {
            path,
            problem: format!(
                "is the lock of the state root of an older build of Tadoru, which does not see \
                 the lock of this build, {FILE}. So this build takes no state root that holds it, \
                 and nothing was changed. Stop every process of the older build, delete {OLDER} \
                 with every process stopped, and run this again"
            ),
        }),
        Err(error) => Err(StoreError::unopenable(&path, &error)),
    }
}

/// [`refuse_older_in`] by the path of a state root, for a command that looks before it makes a root
/// or narrows its mode, so a refusal changes nothing. A state root that is missing passes, and one
/// that does not open as a directory is refused with why, before any root changes. The take looks
/// again under its claim.
pub fn refuse_older(state_root: &Path) -> Result<(), StoreError> {
    match crate::flock::directory(state_root) {
        Ok(directory) => refuse_older_in(directory.as_fd(), state_root),
        // No state root yet: nothing of an older build stands, and the command makes it.
        Err(_)
            if std::fs::symlink_metadata(state_root)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Whether `state_root` holds neither [`FILE`] nor [`OLDER`]: no server of any build took it yet.
/// For a caller that words the refusal of a missing lock file its own way, and must not word so
/// the refusal of a lock of an older build.
pub fn never_taken(state_root: &Path) -> bool {
    NAMES
        .iter()
        .all(|name| std::fs::symlink_metadata(state_root.join(name)).is_err())
}

/// Takes of the state root for tests, which try again for a moment while another process holds
/// the lock. A test process forks a program now and then, and the child holds each `flock` of the
/// process until it runs that program, so a take of one test can find the lock held for a moment
/// after another test let it go. A test of a take that must be refused at once does not use them.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::Owner;
    use crate::error::StoreError;

    /// How long a take tries again.
    const AGAIN_FOR: Duration = Duration::from_secs(2);

    /// `attempt`, run again for up to 2 seconds while it is refused with words that say another
    /// process holds the lock of the state root.
    pub fn retried<T, E: std::fmt::Display>(
        mut attempt: impl FnMut() -> Result<T, E>,
    ) -> Result<T, E> {
        let began = Instant::now();
        loop {
            match attempt() {
                Err(error)
                    if error.to_string().contains("is locked by another process")
                        && began.elapsed() < AGAIN_FOR =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                done => return done,
            }
        }
    }

    /// [`Owner::take`], tried again as [`retried`] says, and one time alone where this thread holds
    /// the root with a [`Held`].
    pub fn take(state_root: &Path) -> Result<Owner, StoreError> {
        match hooks::held_here(state_root) {
            true => Owner::take(state_root),
            false => retried(|| Owner::take(state_root)),
        }
    }

    /// [`Owner::take_existing`], tried again as [`take`] says.
    pub fn take_existing(state_root: &Path) -> Result<Owner, StoreError> {
        match hooks::held_here(state_root) {
            true => Owner::take_existing(state_root),
            false => retried(|| Owner::take_existing(state_root)),
        }
    }

    /// The claim of a state root that a test holds in place of a running server, while a command
    /// that must be refused runs on the same thread. A take of this thread on the same path is
    /// refused at once, because no other try can end in another way. It stays on its thread, and a
    /// take of another thread tries again as always.
    #[derive(Debug)]
    pub struct Held {
        // First, so no take sees the mark once the claim is free.
        _mark: hooks::Mark,
        _owner: Owner,
    }

    /// Take the claim of `state_root`, and hold it as [`Held`] says.
    ///
    /// # Errors
    ///
    /// The errors of [`take`].
    pub fn hold(state_root: &Path) -> Result<Held, StoreError> {
        let owner = take(state_root)?;
        Ok(Held {
            _mark: hooks::marked(state_root),
            _owner: owner,
        })
    }

    /// The marks of the state roots that a thread holds with a [`Held`].
    #[cfg(any(test, debug_assertions))]
    pub(crate) mod hooks {
        use std::cell::RefCell;
        use std::marker::PhantomData;
        use std::path::{Path, PathBuf};

        thread_local! {
            /// The state roots that this thread holds.
            static HELD: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        }

        /// The mark of one held state root. It goes with its value, on the thread that made it.
        #[derive(Debug)]
        pub(crate) struct Mark {
            path: PathBuf,
            _thread: PhantomData<*const ()>,
        }

        /// Mark `state_root` as held by this thread.
        pub(crate) fn marked(state_root: &Path) -> Mark {
            let path = state_root.to_path_buf();
            HELD.with_borrow_mut(|held| held.push(path.clone()));
            Mark {
                path,
                _thread: PhantomData,
            }
        }

        impl Drop for Mark {
            fn drop(&mut self) {
                HELD.with_borrow_mut(|held| {
                    if let Some(at) = held.iter().position(|path| *path == self.path) {
                        held.swap_remove(at);
                    }
                });
            }
        }

        /// Whether this thread holds `state_root`.
        pub(crate) fn held_here(state_root: &Path) -> bool {
            HELD.with_borrow(|held| held.iter().any(|path| path == state_root))
        }
    }

    /// The fallback of the hooks: with no debug assertions nothing is marked, and each take tries
    /// again as always.
    #[cfg(not(any(test, debug_assertions)))]
    mod hooks {
        use std::path::Path;

        /// No mark.
        #[derive(Debug)]
        pub(super) struct Mark;

        /// Mark nothing.
        pub(super) fn marked(_: &Path) -> Mark {
            Mark
        }

        /// No take is refused at once.
        pub(super) fn held_here(_: &Path) -> bool {
            false
        }
    }
}

#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;
