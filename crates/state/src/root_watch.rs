//! The watch of the state root of one run of a command: whether the directory that the command
//! started with, or a directory above it, was moved while the command ran.
//!
//! A command that reads or writes the state root by its path works in another directory where
//! somebody moves the state root away and puts another at its path. A look at the path finds that
//! only while the other directory stands there. So the kernel also tells of each move: a rename of
//! the state root or of a directory above it leaves an event, however short it is and even where
//! the directory is back at its path.
//!
//! The watch finds a move and does not prevent it. It covers the run from [`RootWatch::begin`] to
//! the last [`RootWatch::look`]. Some moves leave no event: a mount put over a directory of the path
//! and taken off, a mount moved or taken off and put back, a rename below the place of a mount
//! from another mount namespace, and a rename that another host makes on a network file system. The
//! first three need the rights of root.
//!
//! Where this user or this system cannot have the watch of a directory, the run goes on with the
//! looks at the path of that directory alone, and [`RootWatch::unwatched`] says why. On a system
//! that is neither Linux nor macOS that is so for each of them.

use std::cell::OnceCell;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD, Mode, OFlags};
use rustix::io::Errno;
use sqlite_base::open::identity_of;

/// How each directory opens. On Linux, `O_PATH` also opens one that this user can pass but not
/// list, such as one of mode 0311.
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

/// A move of the state root, or the loss of the events that would tell of one. Its words say what
/// is known and nothing of what the command did, which the caller adds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Moved {
    /// The path of `directory`, the state root `root` or a directory above it, names another
    /// directory or nothing.
    Elsewhere { root: PathBuf, directory: PathBuf },
    /// The kernel told of a move of `directory`, the state root `root` or a directory above it.
    Event { root: PathBuf, directory: PathBuf },
    /// The kernel dropped events or ended a watch, or the events or the path do not read, so nothing
    /// tells of a move of `root`.
    Lost { root: PathBuf, why: String },
}

impl std::fmt::Display for Moved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let named = |directory: &Path, root: &Path| match directory == root {
            true => format!("the state root {}", root.display()),
            false => format!(
                "{}, a directory above the state root {},",
                directory.display(),
                root.display()
            ),
        };
        const OTHER: &str =
            "so a part of what this run read or changed can be of another directory";
        match self {
            Self::Elsewhere { root, directory } => write!(
                f,
                "{} is no longer the directory that this run started with, {OTHER}",
                named(directory, root)
            ),
            Self::Event { root, directory } => {
                write!(
                    f,
                    "{} was moved while this ran, {OTHER}",
                    named(directory, root)
                )
            }
            Self::Lost { root, why } => write!(
                f,
                "the system no longer tells of a move of the state root {} ({why}), so this run \
                 cannot tell whether what it read or changed was in that directory",
                root.display()
            ),
        }
    }
}

impl std::error::Error for Moved {}

/// Why the watch of a state root did not begin.
#[derive(Debug)]
pub enum BeginError {
    /// The path names no directory, or a link, or it changed again and again while the watch began.
    Unsteady {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A step failed for a reason that is no limit and no missing right.
    Failed {
        doing: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for BeginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsteady { path, source } => write!(
                f,
                "{} is no directory that stays at its path, or it is a link: {source}. Make sure \
                 that nothing moves it, and run this again",
                path.display()
            ),
            Self::Failed {
                doing,
                path,
                source,
            } => write!(f, "{doing} {}: {source}", path.display()),
        }
    }
}

impl std::error::Error for BeginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unsteady { source, .. } | Self::Failed { source, .. } => Some(source),
        }
    }
}

/// The directories that have no watch, each with the reason. The looks at their paths still run, and
/// a move of one of them away and back between two looks stays unseen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unwatched {
    /// These have none, and each other directory has one.
    Part(String),
    /// Neither the state root nor a directory above it has one.
    All(String),
}

/// One directory from `/` down to the state root.
#[derive(Debug)]
struct Step {
    path: PathBuf,
    /// Its device and its inode when the watch began.
    identity: (u64, u64),
}

/// The state root of a run and each directory above it, watched for a move.
#[derive(Debug)]
pub struct RootWatch {
    /// The real path of the state root, with no link in it.
    path: PathBuf,
    /// From `/` down to the state root.
    steps: Vec<Step>,
    /// The state root, held open so that no other directory gets its inode.
    _root: OwnedFd,
    events: events::Events,
    unwatched: Option<Unwatched>,
    /// The first move that a look found. It stands for the rest of the run.
    moved: OnceCell<Moved>,
}

/// What stops one try to begin.
enum Stop {
    /// The path changed under the try, or it names no directory: one more try can go.
    Changed(std::io::Error),
    Failed(BeginError),
}

impl RootWatch {
    /// Begin the watch of the state root at `state_root`, which must be a directory and no link. A
    /// link above it is followed once, here: the run then uses [`RootWatch::path`] alone, which
    /// has no link in it, so a later change of that link moves the run nowhere.
    ///
    /// Call it before the first lock and the first read that the run rests on. The watch covers what
    /// comes after it returns.
    ///
    /// # Errors
    ///
    /// [`BeginError::Unsteady`] where the path does not name one directory in two tries. A watch
    /// that this user or this system cannot have is no error ([`RootWatch::unwatched`]).
    pub fn begin(state_root: &Path) -> Result<Self, BeginError> {
        let mut last = match Self::tried(state_root) {
            Ok(watch) => return Ok(watch),
            Err(stop) => stop,
        };
        if matches!(last, Stop::Changed(_)) {
            last = match Self::tried(state_root) {
                Ok(watch) => return Ok(watch),
                Err(stop) => stop,
            };
        }
        Err(match last {
            Stop::Changed(source) => BeginError::Unsteady {
                path: state_root.to_path_buf(),
                source,
            },
            Stop::Failed(error) => error,
        })
    }

    fn tried(state_root: &Path) -> Result<Self, Stop> {
        // Opened by the path that was given and with no link followed, so a link that takes the
        // place of the state root before the next line does not choose the directory. The path goes
        // without a slash or a `/.` at its end, since the system follows a link before either.
        let named: PathBuf = state_root.components().collect();
        let root = rustix::fs::openat(CWD, &named, OPEN, Mode::empty())
            .map_err(|error| stopped("opening the state root", state_root, error))?;
        let identity = identity_of(
            &rustix::fs::fstat(&root)
                .map_err(|error| stopped("reading the state root", state_root, error))?,
        );
        let path = state_root.canonicalize().map_err(Stop::Changed)?;
        hooks::resolved();

        let mut events = events::Events::begin(&path)?;
        let mut steps = Vec::new();
        let mut above: Vec<&Path> = path.ancestors().collect();
        above.reverse();
        for at in above {
            let step = events.add(at, steps.len())?;
            steps.push(Step {
                path: at.to_path_buf(),
                identity: step,
            });
        }
        if steps.last().map(|step| step.identity) != Some(identity) {
            return Err(changed("another directory took its place"));
        }
        hooks::added();
        let watch = Self {
            unwatched: events.unwatched(),
            path,
            steps,
            _root: root,
            events,
            moved: OnceCell::new(),
        };
        // Each directory is watched now, and the path still leads through the same ones.
        match watch.look() {
            Ok(()) => Ok(watch),
            Err(moved) => Err(changed(&moved.to_string())),
        }
    }

    /// The real path of the state root, with no link in it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directories that have no watch, where one has none.
    pub fn unwatched(&self) -> Option<&Unwatched> {
        self.unwatched.as_ref()
    }

    /// Whether the state root was at its path since the watch began, as far as the watch can tell.
    /// It never waits. A move that one look finds stands for every later look.
    ///
    /// # Errors
    ///
    /// [`Moved`] says what the look found.
    pub fn look(&self) -> Result<(), Moved> {
        if let Some(moved) = self.moved.get() {
            return Err(moved.clone());
        }
        let found = self.elsewhere().or_else(|| self.told());
        match found {
            Some(moved) => Err(self.moved.get_or_init(|| moved).clone()),
            None => Ok(()),
        }
    }

    /// Whether `opened` is the state root of this watch, and that root stayed at its path so far.
    ///
    /// # Errors
    ///
    /// [`Moved`] says what is known.
    pub(crate) fn is_of(&self, opened: &OwnedFd) -> Result<(), Moved> {
        let root = self.steps.last().map(|step| step.identity);
        let found = rustix::fs::fstat(opened).map(|found| identity_of(&found));
        let other = match found {
            Ok(found) if Some(found) == root => return self.look(),
            Ok(_) => Moved::Elsewhere {
                root: self.path.clone(),
                directory: self.path.clone(),
            },
            Err(error) => Moved::Lost {
                root: self.path.clone(),
                why: std::io::Error::from(error).to_string(),
            },
        };
        Err(self.moved.get_or_init(|| other).clone())
    }

    /// The first directory whose path names something else now, or does not tell.
    fn elsewhere(&self) -> Option<Moved> {
        self.steps.iter().find_map(|step| {
            let now = rustix::fs::statat(CWD, &step.path, AtFlags::SYMLINK_NOFOLLOW);
            match now.map(|now| identity_of(&now)) {
                Ok(now) if now == step.identity => None,
                Ok(_) | Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Some(Moved::Elsewhere {
                    root: self.path.clone(),
                    directory: step.path.clone(),
                }),
                // Such as a directory above that lets this user pass no more. Nothing says that it
                // moved.
                Err(error) => Some(Moved::Lost {
                    root: self.path.clone(),
                    why: format!("{}: {}", step.path.display(), std::io::Error::from(error)),
                }),
            }
        })
    }

    /// What the kernel told since the last look.
    fn told(&self) -> Option<Moved> {
        match self.events.next()? {
            events::Told::Moved(at) => Some(Moved::Event {
                root: self.path.clone(),
                directory: self
                    .steps
                    .get(at)
                    .map_or_else(|| self.path.clone(), |step| step.path.clone()),
            }),
            events::Told::Lost(why) => Some(Moved::Lost {
                root: self.path.clone(),
                why,
            }),
        }
    }
}

/// The stop of a try at `path` by `error`: a name that is gone, a link and a file are a change of the
/// path, and every other error is a failure.
fn stopped(doing: &'static str, path: &Path, error: Errno) -> Stop {
    match error {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP => Stop::Changed(error.into()),
        error => Stop::Failed(BeginError::Failed {
            doing,
            path: path.to_path_buf(),
            source: error.into(),
        }),
    }
}

fn changed(why: &str) -> Stop {
    Stop::Changed(std::io::Error::other(why.to_owned()))
}

/// Whether `error` is a right that this user lacks, a limit of the system or a call that is not
/// there, so the run goes on without the watch.
fn cannot_have(error: Errno) -> bool {
    matches!(
        error,
        Errno::ACCESS
            | Errno::PERM
            | Errno::MFILE
            | Errno::NFILE
            | Errno::NOMEM
            | Errno::NOSPC
            | Errno::NOSYS
    )
}

/// The device and the inode of a directory, with the open directory or why it does not open.
type Opened = ((u64, u64), Result<OwnedFd, Errno>);

/// The directory at `at`, opened with no link followed.
fn opened(at: &Path) -> Result<Opened, Stop> {
    let doing = "opening a directory above the state root";
    match rustix::fs::openat(CWD, at, OPEN, Mode::empty()) {
        Ok(folder) => {
            let stat = rustix::fs::fstat(&folder).map_err(|error| stopped(doing, at, error))?;
            Ok((identity_of(&stat), Ok(folder)))
        }
        Err(error) if cannot_have(error) => {
            let stat = rustix::fs::statat(CWD, at, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|error| stopped(doing, at, error))?;
            Ok((identity_of(&stat), Err(error)))
        }
        Err(error) => Err(stopped(doing, at, error)),
    }
}

/// The events of the kernel on Linux, by inotify.
#[cfg(target_os = "linux")]
mod events {
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::path::Path;

    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, Reader, WatchFlags};
    use rustix::io::Errno;

    use super::{BeginError, Stop, Unwatched, cannot_have, hooks, opened};

    /// What the kernel told of the watched directories.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Told {
        /// The step at this place was moved.
        Moved(usize),
        /// Events are gone or do not read.
        Lost(String),
    }

    #[derive(Debug)]
    pub(super) struct Events {
        queue: Option<OwnedFd>,
        /// Each watch with the place of its step.
        pub(super) watches: Vec<(i32, usize)>,
        unwatched: Vec<String>,
    }

    impl Events {
        /// The queue for the watches of the state root at `root`.
        pub(super) fn begin(root: &Path) -> Result<Self, Stop> {
            let made = match hooks::no_queue() {
                Some(error) => Err(error),
                // A read of an empty queue answers at once, and no program that this process
                // starts keeps the queue.
                None => inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC),
            };
            let (queue, unwatched) = match made {
                Ok(queue) => (Some(queue), Vec::new()),
                Err(error) if cannot_have(error) => (
                    None,
                    vec![format!(
                        "the system gives no queue of events: {}",
                        std::io::Error::from(error)
                    )],
                ),
                Err(error) => {
                    return Err(Stop::Failed(BeginError::Failed {
                        doing: "making the queue of events for",
                        path: root.to_path_buf(),
                        source: error.into(),
                    }));
                }
            };
            Ok(Self {
                queue,
                watches: Vec::new(),
                unwatched,
            })
        }

        /// Watch the directory at `at`, the step at `place`, and give its identity.
        pub(super) fn add(&mut self, at: &Path, place: usize) -> Result<(u64, u64), Stop> {
            let (identity, folder) = opened(at)?;
            let Some(queue) = &self.queue else {
                return Ok(identity);
            };
            // Through its descriptor, so the watch is on the directory that was opened, whatever
            // its path names now. The descriptor closes here, and the watch keeps the inode.
            let added = folder.and_then(|folder| {
                let link = format!("/proc/self/fd/{}", folder.as_raw_fd());
                let flags = WatchFlags::MOVE_SELF | WatchFlags::DELETE_SELF | WatchFlags::ONLYDIR;
                inotify::add_watch(queue, link, flags)
            });
            match added {
                Ok(watch) => self.watches.push((watch, place)),
                // `/proc` is not mounted. The directory itself is open, so it is not gone.
                Err(error @ (Errno::NOENT | Errno::NOTDIR)) => self.missed(at, error),
                Err(error) if cannot_have(error) => self.missed(at, error),
                Err(error) => {
                    return Err(Stop::Failed(BeginError::Failed {
                        doing: "watching",
                        path: at.to_path_buf(),
                        source: error.into(),
                    }));
                }
            }
            Ok(identity)
        }

        fn missed(&mut self, at: &Path, error: Errno) {
            self.unwatched
                .push(format!("{}: {}", at.display(), std::io::Error::from(error)));
        }

        pub(super) fn unwatched(&self) -> Option<Unwatched> {
            let why = self.unwatched.join(", ");
            match (self.unwatched.is_empty(), self.watches.is_empty()) {
                (true, _) => None,
                (false, false) => Some(Unwatched::Part(why)),
                (false, true) => Some(Unwatched::All(why)),
            }
        }

        /// The next event, or none where the queue is empty.
        pub(super) fn next(&self) -> Option<Told> {
            let queue = self.queue.as_ref()?;
            // Room for the largest event, one with a name of 255 bytes.
            let mut room = [MaybeUninit::uninit(); 1024];
            let mut reader = Reader::new(queue, &mut room);
            loop {
                match reader.next() {
                    Ok(event) => return Some(self.of(event.wd(), event.events())),
                    Err(Errno::INTR) => {}
                    Err(Errno::AGAIN) => return None,
                    Err(error) => return Some(Told::Lost(std::io::Error::from(error).to_string())),
                }
            }
        }

        /// What an event of `watch` with `flags` says. A move, a deletion and an unmount of the
        /// directory are a move of it. A watch that ended for no such reason tells nothing of the
        /// directory any more.
        pub(super) fn of(&self, watch: i32, flags: ReadFlags) -> Told {
            if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
                return Told::Lost(String::from("its queue of events was full"));
            }
            let moves = ReadFlags::MOVE_SELF | ReadFlags::DELETE_SELF | ReadFlags::UNMOUNT;
            match self.watches.iter().find(|(known, _)| *known == watch) {
                Some((_, place)) if flags.intersects(moves) => Told::Moved(*place),
                Some(_) => Told::Lost(String::from("its watch of a directory ended")),
                None => Told::Lost(String::from(
                    "it named a directory that this run does not know",
                )),
            }
        }
    }
}

/// The events of the kernel on macOS, by kqueue.
#[cfg(target_os = "macos")]
mod events {
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::path::Path;

    use kqueue::{EventData, EventFilter, FilterFlag, Vnode, Watcher};
    use rustix::io::Errno;

    use super::{BeginError, Stop, Unwatched, cannot_have, hooks, opened};

    /// What the kernel told of the watched directories.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Told {
        /// The step at this place was moved.
        Moved(usize),
        /// Events are gone or do not read.
        Lost(String),
    }

    /// The watch of one directory. The kernel holds the watch by the descriptor and ends it with no
    /// word where that closes, so the two live together.
    #[derive(Debug)]
    struct Watch {
        queue: Watcher,
        _folder: OwnedFd,
        /// The place of its step.
        place: usize,
    }

    /// One queue for each directory. A `Watcher` registers every watch of its queue again with each
    /// new one, so with one queue a new directory would touch the watches that stand and the events
    /// that wait in them. The library sets no close-on-exec, and macOS gives no queue to a child
    /// that `fork` makes.
    #[derive(Debug)]
    pub(super) struct Events {
        watches: Vec<Watch>,
        unwatched: Vec<String>,
    }

    impl Events {
        pub(super) fn begin(_: &Path) -> Result<Self, Stop> {
            Ok(Self {
                watches: Vec::new(),
                unwatched: Vec::new(),
            })
        }

        /// Watch the directory at `at`, the step at `place`, and give its identity.
        pub(super) fn add(&mut self, at: &Path, place: usize) -> Result<(u64, u64), Stop> {
            let (identity, folder) = opened(at)?;
            let made = match folder {
                Ok(folder) => watched(folder, place),
                Err(error) => Err(error.into()),
            };
            match made {
                Ok(watch) => self.watches.push(watch),
                Err(error) if missing(&error) => {
                    self.unwatched.push(format!("{}: {error}", at.display()));
                }
                Err(source) => {
                    return Err(Stop::Failed(BeginError::Failed {
                        doing: "watching",
                        path: at.to_path_buf(),
                        source,
                    }));
                }
            }
            Ok(identity)
        }

        pub(super) fn unwatched(&self) -> Option<Unwatched> {
            let why = self.unwatched.join(", ");
            match (self.unwatched.is_empty(), self.watches.is_empty()) {
                (true, _) => None,
                (false, false) => Some(Unwatched::Part(why)),
                (false, true) => Some(Unwatched::All(why)),
            }
        }

        /// The next event, or none where every queue is empty.
        pub(super) fn next(&self) -> Option<Told> {
            self.watches.iter().find_map(|watch| {
                loop {
                    // With no time to wait, an empty queue answers at once.
                    match watch.queue.poll(None)?.data {
                        EventData::Vnode(Vnode::Rename | Vnode::Delete | Vnode::Revoke) => {
                            return Some(Told::Moved(watch.place));
                        }
                        EventData::Error(error)
                            if error.kind() == std::io::ErrorKind::Interrupted => {}
                        EventData::Error(error) => return Some(Told::Lost(error.to_string())),
                        // The watch asks for no other event.
                        other => return Some(Told::Lost(format!("it told of {other:?}"))),
                    }
                }
            })
        }
    }

    /// The watch of `folder`: a rename, a deletion, and the end of its volume.
    fn watched(folder: OwnedFd, place: usize) -> std::io::Result<Watch> {
        if let Some(error) = hooks::no_queue() {
            return Err(error.into());
        }
        let mut queue = Watcher::new()?;
        let moves = FilterFlag::NOTE_RENAME | FilterFlag::NOTE_DELETE | FilterFlag::NOTE_REVOKE;
        queue.add_fd(folder.as_raw_fd(), EventFilter::EVFILT_VNODE, moves)?;
        queue.watch()?;
        Ok(Watch {
            queue,
            _folder: folder,
            place,
        })
    }

    /// Whether the run goes on without a watch after `error`. A file system can also have no such
    /// watch at all.
    fn missing(error: &std::io::Error) -> bool {
        Errno::from_io_error(error)
            .is_some_and(|error| cannot_have(error) || error == Errno::NOTSUP)
    }
}

/// No events on another system: the looks at the path alone remain.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod events {
    use std::path::Path;

    use super::{Stop, Unwatched, opened};

    #[derive(Debug)]
    pub(super) enum Told {
        #[allow(dead_code, reason = "no event comes on this system")]
        Moved(usize),
        #[allow(dead_code, reason = "no event comes on this system")]
        Lost(String),
    }

    #[derive(Debug)]
    pub(super) struct Events;

    impl Events {
        pub(super) fn begin(_: &Path) -> Result<Self, Stop> {
            Ok(Self)
        }

        pub(super) fn add(&mut self, at: &Path, _: usize) -> Result<(u64, u64), Stop> {
            opened(at).map(|(identity, _)| identity)
        }

        pub(super) fn unwatched(&self) -> Option<Unwatched> {
            Some(Unwatched::All(String::from(
                "this build watches no directory on this system",
            )))
        }

        pub(super) fn next(&self) -> Option<Told> {
            None
        }
    }
}

/// The fallback of the hooks of the tests.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn resolved() {}

    #[inline(always)]
    pub(super) fn added() {}

    #[inline(always)]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn no_queue() -> Option<rustix::io::Errno> {
        None
    }
}

/// The points where a test steps into the begin of a watch.
#[cfg(test)]
mod hooks {
    use std::cell::RefCell;

    /// What a test runs at a point, each time that the begin passes it.
    pub(super) type Run = Option<Box<dyn FnMut()>>;

    thread_local! {
        /// Runs after the path is resolved and before the first directory opens.
        pub(super) static RESOLVED: RefCell<Run> = const { RefCell::new(None) };
        /// Runs after the last watch is made and before the first look.
        pub(super) static ADDED: RefCell<Run> = const { RefCell::new(None) };
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    thread_local! {
        /// The error of the make of the queue.
        pub(super) static NO_QUEUE: std::cell::Cell<Option<rustix::io::Errno>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn resolved() {
        RESOLVED.with(|run| run.borrow_mut().as_mut().map(|run| run()));
    }

    pub(super) fn added() {
        ADDED.with(|run| run.borrow_mut().as_mut().map(|run| run()));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn no_queue() -> Option<rustix::io::Errno> {
        NO_QUEUE.with(std::cell::Cell::get)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
