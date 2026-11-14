//! The file sink of the log: the thread `log-file`, which writes each line it is given to the file
//! of the day, `STATE_ROOT/logs/tadoru-YYYY-MM-DD.log` (`11-console-parity/04-logs-and-stats.md`,
//! "The log file", task 9, ADR-339). Its module `room` keeps the files within the cap, the days to
//! keep and the floor of free room (task 10).
//!
//! `log_file_days` of `node.toml` turns the sink on (task 11): `logging::FileSwitch` starts this
//! worker at the first revision that wants the file, and the distributor hands it each line, with
//! its claim in the budget of the queue, which the worker settles once.
//!
//! The trust boundary (review LF9-P-006). The state root has the owner and the mode that the start
//! of the binary checked. One worker of the process writes the log files. Root and each process of
//! the service's uid are trusted: the checks below keep a link, a FIFO or a file of another owner
//! from being followed or written, and do not keep the same uid from changing the files. A mode that
//! the worker narrows does not take back a descriptor that another process opened before.

use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::mpsc::Sender;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

use super::pipe::{Barrier, Loss, Out, ReplayLine, Share};
pub(super) use room::Limits;

/// The days since 1970-01-01 of 9999-12-31, the last day whose name has four digits of year.
const LAST_DAY: i64 = 2_932_896;

/// A day in UTC, or in the zone of the log lines, as the days since 1970-01-01.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Day(i64);

impl Day {
    /// The day of `at` in UTC. A moment before 1970 is day 0.
    #[cfg(test)]
    pub(super) fn of(at: SystemTime) -> Self {
        Self::in_zone(at, None)
    }

    /// The day of `at` in the zone that is `offset` seconds east of UTC, or in UTC for `None`. A
    /// moment before 1970 is day 0.
    pub(super) fn in_zone(at: SystemTime, offset: Option<i32>) -> Self {
        let seconds = at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let seconds = i64::try_from(seconds)
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(offset.unwrap_or(0)));
        Self(seconds.max(0) / 86_400)
    }

    /// The day before, for a test that runs across midnight.
    #[cfg(test)]
    pub(super) fn before(self) -> Self {
        Self(self.0 - 1)
    }

    /// The name of the file of this day, `tadoru-YYYY-MM-DD.log`, where the day is from 1970-01-01
    /// to 9999-12-31 (review LF9-P-007).
    pub(super) fn name(self) -> Option<String> {
        if !(0..=LAST_DAY).contains(&self.0) {
            return None;
        }
        let (year, month, day) = tadoru_core::retry::civil_from_days(self.0);
        Some(format!("tadoru-{year:04}-{month:02}-{day:02}.log"))
    }
}

/// Where the worker reads the day and the time that passed: the clocks of the system, or the counts
/// of a test. The day follows the wall clock, for the names of the files. The time that passed
/// follows a monotonic clock, for the days that this run keeps, the pauses and the warnings, so a
/// step of the wall clock does not move them (review LC10-P-004). An enum, and no trait, because
/// only a test has a second source (ADR-006).
pub(super) enum Today {
    /// The monotonic start of the worker, and the zone whose day the files follow.
    System(std::time::Instant, super::zone::Zone),
    #[cfg(test)]
    Test(Arc<TestClock>),
}

/// The clocks of a test: the day, and the milliseconds of the monotonic clock.
#[cfg(test)]
pub(super) struct TestClock {
    pub(super) days: std::sync::atomic::AtomicI64,
    /// The day in UTC where it differs from `days`, as a setting of `log_local_time` makes it.
    /// `i64::MIN` is the same day as `days`.
    pub(super) utc: std::sync::atomic::AtomicI64,
    pub(super) ms: AtomicU64,
}

impl Today {
    /// The clocks of the system, with the time that passed counted from now, and the day in UTC.
    #[cfg(test)]
    pub(super) fn system() -> Self {
        Self::in_zone(super::zone::Zone::default())
    }

    /// The same, with the day in the zone of the log lines (`log_local_time`).
    pub(super) fn in_zone(zone: super::zone::Zone) -> Self {
        Self::System(std::time::Instant::now(), zone)
    }

    /// The time that passed since the worker started, by the monotonic clock.
    fn since(&self) -> std::time::Duration {
        match self {
            Self::System(start, _) => start.elapsed(),
            #[cfg(test)]
            Self::Test(clock) => std::time::Duration::from_millis(clock.ms.load(Ordering::SeqCst)),
        }
    }

    /// The day in UTC now, which is the day of the clock unless the setting `log_local_time` moved
    /// the files to the day of the zone. The cap and the prune keep the file of this day too, so a
    /// change of the setting never deletes the file of a day that still runs in UTC.
    pub(super) fn utc_day(&self) -> Day {
        match self {
            Self::System(..) => Day::in_zone(SystemTime::now(), None),
            #[cfg(test)]
            Self::Test(clock) => match clock.utc.load(Ordering::SeqCst) {
                i64::MIN => Day(clock.days.load(Ordering::SeqCst)),
                days => Day(days),
            },
        }
    }

    /// The day of the moment at which the worker takes a line, in UTC or in the zone of the log
    /// lines: the time of the write, and not of the event, so a line of an event just before midnight can land in the next day's file
    /// (review LF9-P-008).
    fn day(&self) -> Day {
        match self {
            Self::System(_, zone) => Day::in_zone(SystemTime::now(), zone.offset()),
            #[cfg(test)]
            Self::Test(clock) => Day(clock.days.load(Ordering::SeqCst)),
        }
    }
}

/// Why the directory or the file of a day cannot be used, in the words of the server. The worker
/// leaves the thing as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum Refused {
    #[error("it is a symbolic link")]
    Link,
    #[error("it is not a directory")]
    NotDirectory,
    #[error("it is not a regular file")]
    NotRegular,
    #[error("another user owns it")]
    Owner,
    #[error("it has {0} hard links, and a log file has one")]
    Links(u64),
    #[error("its mode could not be narrowed: {0}")]
    Mode(io::ErrorKind),
    #[error("its name moved to another file while it was opened")]
    Replaced,
    #[error("its last octet could not be read")]
    Tail,
    #[error("the day is past 9999-12-31")]
    OutOfRange,
    #[error("it could not be opened: {0}")]
    Io(io::ErrorKind),
}

impl Refused {
    fn io(errno: Errno) -> Self {
        Self::Io(io::Error::from(errno).kind())
    }
}

/// What the checks read of a `stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Facts {
    pub(super) kind: FileType,
    pub(super) owner: u32,
    pub(super) links: u64,
    pub(super) mode: u32,
}

impl Facts {
    #[allow(
        clippy::useless_conversion,
        reason = "st_mode and st_nlink are u16 on macOS and wider on Linux"
    )]
    fn of(stat: &rustix::fs::Stat) -> Self {
        let mode = u32::from(stat.st_mode);
        Self {
            kind: FileType::from_raw_mode(stat.st_mode),
            owner: stat.st_uid,
            links: u64::from(stat.st_nlink),
            mode: mode & 0o7777,
        }
    }

    /// Whether the mode gives the group or others a bit, which the worker narrows.
    fn open_to_others(self) -> bool {
        self.mode & 0o077 != 0
    }
}

/// The rules of the directory `logs` and of a log file, as pure functions of a `stat` and of the
/// user of the server. `Ok(true)` asks the caller to narrow the mode.
pub(super) struct Checked;

impl Checked {
    pub(super) fn directory(facts: Facts, euid: u32) -> Result<bool, Refused> {
        if facts.kind != FileType::Directory {
            return Err(Refused::NotDirectory);
        }
        if facts.owner != euid {
            return Err(Refused::Owner);
        }
        Ok(facts.open_to_others())
    }

    pub(super) fn file(facts: Facts, euid: u32) -> Result<bool, Refused> {
        if facts.kind != FileType::RegularFile {
            return Err(Refused::NotRegular);
        }
        if facts.owner != euid {
            return Err(Refused::Owner);
        }
        if facts.links != 1 {
            return Err(Refused::Links(facts.links));
        }
        Ok(facts.open_to_others())
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Call `call` again where a signal cut it (review LF9-A-003).
fn retried<T>(mut call: impl FnMut() -> rustix::io::Result<T>) -> rustix::io::Result<T> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            done => return done,
        }
    }
}

/// Narrow the mode of `fd` to `mode`, or refuse. The mode is the raw type of the system, which is
/// `u16` on macOS and `u32` on Linux, and both callers pass a literal.
fn narrow(
    fd: &OwnedFd,
    mode: rustix::fs::RawMode,
    #[cfg(test)] hooks: &tests::Hooks,
) -> Result<(), Refused> {
    #[cfg(test)]
    if hooks.fchmod_fails() {
        return Err(Refused::Mode(io::ErrorKind::PermissionDenied));
    }
    rustix::fs::fchmod(fd, Mode::from_raw_mode(mode))
        .map_err(|errno| Refused::Mode(io::Error::from(errno).kind()))
}

/// The directory `STATE_ROOT/logs`, held open, so each file is opened relative to it (ADR-030).
pub(super) struct LogDir {
    fd: OwnedFd,
}

impl LogDir {
    /// Make the directory 0700 where it is not there, open it without following a link, and check
    /// it through the held descriptor. A mode open to others is narrowed to 0700 there (decision
    /// 531).
    fn open(state_root: &Path, #[cfg(test)] hooks: &tests::Hooks) -> Result<Self, Refused> {
        let root = retried(|| {
            rustix::fs::open(
                state_root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
        .map_err(Refused::io)?;
        match retried(|| rustix::fs::mkdirat(&root, "logs", Mode::from_raw_mode(0o700))) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => return Err(Refused::io(errno)),
        }
        let fd = retried(|| {
            rustix::fs::openat(
                &root,
                "logs",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
        .map_err(|errno| match errno {
            Errno::LOOP => Refused::Link,
            Errno::NOTDIR => Refused::NotDirectory,
            errno => Refused::io(errno),
        })?;
        let stat = rustix::fs::fstat(&fd).map_err(Refused::io)?;
        let me = euid();
        #[cfg(test)]
        let me = hooks.directory_owner().unwrap_or(me);
        if Checked::directory(Facts::of(&stat), me)? {
            narrow(
                &fd,
                0o700,
                #[cfg(test)]
                hooks,
            )?;
        }
        Ok(Self { fd })
    }
}

/// The file of one day, open to append.
pub(super) struct DayFile {
    fd: OwnedFd,
    #[cfg(test)]
    hooks: Arc<tests::Hooks>,
}

impl DayFile {
    /// Open the file `name` of the held directory to append, with its checks, and say whether its
    /// last octet is no line end, so the next write starts with one.
    fn open(
        dir: &LogDir,
        name: &str,
        #[cfg(test)] hooks: &Arc<tests::Hooks>,
    ) -> Result<(Self, bool), Refused> {
        let fd = retried(|| {
            rustix::fs::openat(
                &dir.fd,
                name,
                OFlags::WRONLY
                    | OFlags::APPEND
                    | OFlags::CREATE
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
        })
        .map_err(|errno| match errno {
            Errno::LOOP => Refused::Link,
            Errno::NXIO | Errno::ISDIR => Refused::NotRegular,
            errno => Refused::io(errno),
        })?;
        let stat = rustix::fs::fstat(&fd).map_err(Refused::io)?;
        let me = euid();
        #[cfg(test)]
        let me = hooks.file_owner().unwrap_or(me);
        if Checked::file(Facts::of(&stat), me)? {
            narrow(
                &fd,
                0o600,
                #[cfg(test)]
                hooks,
            )?;
        }
        let size = u64::try_from(stat.st_size).unwrap_or(0);
        let needs_end = match size {
            0 => false,
            size => {
                #[cfg(test)]
                hooks.between_opens(dir, name);
                last_octet(
                    dir,
                    name,
                    &stat,
                    size,
                    #[cfg(test)]
                    hooks,
                )? != b'\n'
            }
        };
        Ok((
            Self {
                fd,
                #[cfg(test)]
                hooks: Arc::clone(hooks),
            },
            needs_end,
        ))
    }
}

/// The last octet of the file `name` of `size` octets, read through a second descriptor, which must
/// name the same inode as `stat`. Exactly one octet is needed: an end of file at that offset or an
/// error refuses the file (review LF9-P-005).
fn last_octet(
    dir: &LogDir,
    name: &str,
    stat: &rustix::fs::Stat,
    size: u64,
    #[cfg(test)] hooks: &Arc<tests::Hooks>,
) -> Result<u8, Refused> {
    let reader = retried(|| {
        rustix::fs::openat(
            &dir.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })
    // A link or no file at the name is a name that moved since the first open. Any other error is
    // its own (review LF9-A-002).
    .map_err(|errno| match errno {
        Errno::LOOP | Errno::NOENT => Refused::Replaced,
        errno => Refused::io(errno),
    })?;
    let seen = rustix::fs::fstat(&reader).map_err(Refused::io)?;
    if (seen.st_dev, seen.st_ino) != (stat.st_dev, stat.st_ino) {
        return Err(Refused::Replaced);
    }
    let mut octet = [0_u8; 1];
    loop {
        #[cfg(test)]
        let read = hooks
            .pread()
            .unwrap_or_else(|| rustix::io::pread(&reader, &mut octet, size - 1));
        #[cfg(not(test))]
        let read = rustix::io::pread(&reader, &mut octet, size - 1);
        match read {
            Ok(1) => return Ok(octet[0]),
            Err(Errno::INTR) => {}
            Ok(_) | Err(_) => return Err(Refused::Tail),
        }
    }
}

impl Write for DayFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        if let Some(answer) = self.hooks.write(&self.fd, bytes) {
            return answer;
        }
        rustix::io::write(&self.fd, bytes).map_err(io::Error::from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One item of the queue of the thread `log-file`. Each line holds its claim in the budget of this
/// queue, which the worker settles once, with the outcome of its write (review LF9-P-001, task 11).
pub(super) enum FileItem {
    /// A line of the log, with its line end.
    Line(Lined),
    /// Answer whether every line since the last barrier was written.
    Barrier(Answer),
    /// Read the latest command in the cell, which the distributor wrote in the order of the lines
    /// (review LF11-P-002). At most one waits in the queue, in a slot of its own.
    Command(Arc<Commands>),
    /// The lines of the ring that the file did not get, as it turns on, in a slot of its own
    /// (task 11, review LG-C-006).
    Replay(Replayed),
}

/// The replay of the ring, as the file turns on, and the counts of its summary (review
/// LF11-P-009).
pub(super) struct Replayed {
    /// The lines, oldest first, each with its claim.
    pub(super) lines: Vec<ReplayLine>,
    /// The lines of the range that the ring no longer held. They reached standard output before
    /// the file was on, so they are no loss of the file.
    pub(super) unavailable: u64,
    /// The lines of the range that the room of the queue left out, each lost as
    /// `file_queue_full`.
    pub(super) excluded: u64,
    /// Whether the file was on before in this run, so the replay covers the time since it turned
    /// off, and not the start.
    pub(super) since_off: bool,
    /// The count in the queue of a replay with no line, which goes with the item.
    pub(super) _summary: Option<super::pipe::Permit>,
}

/// A line of the queue of `log-file`.
pub(super) enum Lined {
    /// A line of the pipe, with its claim in the budget of the queue.
    Shared(Share),
    /// The bytes of a line alone, which a test of the worker sends.
    #[cfg(test)]
    Bare(Arc<Vec<u8>>),
}

impl Lined {
    fn line(&self) -> &[u8] {
        match self {
            Self::Shared(share) => share.line(),
            #[cfg(test)]
            Self::Bare(line) => line,
        }
    }
}

/// Where the worker answers a barrier.
pub(super) enum Answer {
    /// A copy of the barrier of a drain of the pipe.
    Barrier(Barrier),
    /// The answer of a test of the worker.
    #[cfg(test)]
    Bare(Sender<bool>),
}

impl Answer {
    pub(super) fn send(self, written: bool) {
        match self {
            Self::Barrier(barrier) => barrier.answer(written),
            #[cfg(test)]
            Self::Bare(answer) => {
                let _ = answer.send(written);
            }
        }
    }
}

/// What a revision wants of the worker. The latest one wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Wish {
    /// Write the files with these limits. A revision with the same limits still clears a refusal
    /// of the day, so a repaired file opens again (review LF11-P-007).
    Open(Limits),
    /// Write no file: close the file of the day and the directory, and wait (decision 546).
    /// `kept` carries the limits of an Open that this Closed coalesced with, so the queued lines
    /// before the close see them (decision 550, review LF11-002).
    Closed { kept: Option<Limits> },
}

/// One command of the worker, with the revision that wants it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Command {
    pub(super) revision: u64,
    pub(super) wish: Wish,
}

/// The cell of the commands of the worker: the latest command, and whether a
/// [`FileItem::Command`] waits in the queue to read it (review LF11-P-003).
#[derive(Debug, Default)]
pub(super) struct Commands {
    wanted: arc_swap::ArcSwapOption<Command>,
    queued: std::sync::atomic::AtomicBool,
}

impl Commands {
    /// Put `command` in the cell, and say whether a [`FileItem::Command`] must go into the queue,
    /// because none waits there. Where a `Closed` coalesces with an `Open` already in the cell,
    /// the limits of that `Open` move into `Closed::kept`, so the queued lines before the close
    /// see them (decision 550, review LF11-002).
    pub(super) fn want(&self, command: Command) -> bool {
        let Command { revision, wish } = command;
        let wish = match (wish, self.wanted.load_full().as_deref()) {
            (
                Wish::Closed { kept: None },
                Some(Command {
                    wish: Wish::Open(limits),
                    ..
                }),
            ) => Wish::Closed {
                kept: Some(*limits),
            },
            (wish, _) => wish,
        };
        self.wanted
            .store(Some(Arc::new(Command { revision, wish })));
        !self.queued.swap(true, Ordering::SeqCst)
    }

    /// The latest command, with no change to the flag, for a test.
    #[cfg(test)]
    pub(super) fn latest(&self) -> Option<Command> {
        self.wanted.load_full().map(|command| *command)
    }

    /// Say that no [`FileItem::Command`] waits, after a send that failed.
    pub(super) fn unqueue(&self) {
        self.queued.store(false, Ordering::SeqCst);
    }

    /// The latest command, as the worker takes its item. The flag goes first, so a command that a
    /// later revision writes after this read sends an item of its own.
    pub(super) fn take(&self) -> Option<Command> {
        self.queued.store(false, Ordering::SeqCst);
        self.wanted.load_full().map(|command| *command)
    }
}

/// What the worker did with each line, each line once, for the tests. The reasons of the metric
/// come from the claim of each line, which the worker settles (task 11, review LF11-P-008).
#[derive(Debug, Default)]
pub(super) struct Counts {
    pub(super) written: AtomicU64,
    /// A line of a day whose file was refused.
    pub(super) refused: AtomicU64,
    /// A line whose write failed.
    pub(super) failed: AtomicU64,
    /// A warning that a day's file was refused.
    pub(super) warnings: AtomicU64,
    /// A line that the cap, the floor of free room or unknown sizes kept out (task 10).
    pub(super) full: AtomicU64,
    /// A line too large for the room above the floor, counted apart from `full` (decision 540).
    pub(super) too_large: AtomicU64,
    /// A file that the cap or the prune by days deleted.
    pub(super) deleted: AtomicU64,
    /// A warning of the cap, the floor or the sizes, at one a minute.
    pub(super) notices: AtomicU64,
}

/// The worker of the file sink. In production nobody joins it, so a shutdown never waits on a
/// write that stalls, and the lines still in its queue at the exit are lost with no count, as
/// ADR-326 says. One worker per process writes the files, so no two of them append to one file or
/// repair its tail at once (review LF9-P-003).
pub(super) struct FileWorker {
    /// The counts of the worker, which the tests read. The metric counts come from the claims.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the tests read the counts of the worker")
    )]
    pub(super) counts: Arc<Counts>,
    #[cfg(test)]
    pub(super) handle: std::thread::JoinHandle<()>,
}

/// Start the thread `log-file`, which opens `STATE_ROOT/logs` and each file of a day on its own
/// thread, and writes each line of `receiver`. A thread that cannot start gives its error, and the
/// receiver drops (review LF9-P-004).
pub(super) fn spawn_file(
    state_root: PathBuf,
    receiver: Receiver<FileItem>,
    today: Today,
    limits: Limits,
) -> io::Result<FileWorker> {
    spawn(
        state_root,
        receiver,
        today,
        limits,
        #[cfg(test)]
        Arc::default(),
    )
}

fn spawn(
    state_root: PathBuf,
    receiver: Receiver<FileItem>,
    today: Today,
    limits: Limits,
    #[cfg(test)] hooks: Arc<tests::Hooks>,
) -> io::Result<FileWorker> {
    let counts = Arc::new(Counts::default());
    #[cfg(test)]
    let fails = hooks.spawn_fails();
    let worker = Worker {
        dir: None,
        state_root,
        today,
        held: None,
        refused: None,
        failed_since: false,
        room: room::Room::new(limits),
        applied: 0,
        closed: false,
        counts: Arc::clone(&counts),
        #[cfg(test)]
        hooks,
    };
    let run = move || worker.run(&receiver);
    let builder = std::thread::Builder::new().name(String::from("log-file"));
    // A spawn that a test makes fail takes the same path as one that fails for real: the error
    // goes back, and the closure, with the receiver and the worker, drops (review LF9-004).
    #[cfg(test)]
    let spawned = if fails {
        drop(run);
        Err(io::Error::other("a test made the spawn fail"))
    } else {
        builder.spawn(run)
    };
    #[cfg(not(test))]
    let spawned = builder.spawn(run);
    let _handle = spawned?;
    Ok(FileWorker {
        counts,
        #[cfg(test)]
        handle: _handle,
    })
}

/// The state of the thread `log-file`.
struct Worker {
    /// The held directory, opened at the first line and opened again at each new day while it is
    /// none, so a short failure does not turn the file off for the life of the process (review
    /// LF9-A-001).
    dir: Option<LogDir>,
    state_root: PathBuf,
    today: Today,
    /// The file of the day that is open, and its writer.
    held: Option<(Day, Out<DayFile>)>,
    /// The day whose file was refused, which takes no line until the day changes.
    refused: Option<Day>,
    /// A line since the last barrier was refused or failed. Apart from any `Out`, so a new day
    /// keeps it (review LF9-P-002).
    failed_since: bool,
    /// The cap, the prune and the floor of free room (task 10).
    room: room::Room,
    /// The revision of the last command that the worker applied.
    applied: u64,
    /// The last command said `Closed`. A line queued before the close is still written, and the
    /// descriptors go once the queue is empty, since the latest command can be read ahead of the
    /// lines before it (review LF11-P-002).
    closed: bool,
    counts: Arc<Counts>,
    #[cfg(test)]
    hooks: Arc<tests::Hooks>,
}

impl Worker {
    fn run(mut self, receiver: &Receiver<FileItem>) {
        #[cfg(test)]
        let _ended = self.hooks.ended();
        #[cfg(test)]
        let _trace = self.hooks.capture();
        loop {
            let item = match receiver.try_recv() {
                Ok(item) => item,
                Err(TryRecvError::Disconnected) => break,
                Err(TryRecvError::Empty) => {
                    // Closed, and the lines before the close are written: the descriptors go now,
                    // so none stays open on a file that nothing writes (decision 546).
                    if self.closed && (self.held.is_some() || self.dir.is_some()) {
                        self.close();
                    }
                    #[cfg(test)]
                    self.hooks.idle();
                    // A warning that waits for its minute goes out when the minute passes, also
                    // in a quiet log (review LC10-P-011).
                    match self.notice_due() {
                        Some(wait) => match receiver.recv_timeout(wait) {
                            Ok(item) => item,
                            Err(RecvTimeoutError::Timeout) => {
                                self.flush_notice();
                                continue;
                            }
                            Err(RecvTimeoutError::Disconnected) => break,
                        },
                        None => match receiver.recv() {
                            Ok(item) => item,
                            Err(_) => break,
                        },
                    }
                }
            };
            self.flush_notice();
            match item {
                FileItem::Line(line) => self.take(line),
                FileItem::Command(commands) => self.obey(&commands),
                FileItem::Replay(replayed) => self.replay(replayed),
                FileItem::Barrier(answer) => {
                    let failed = std::mem::take(&mut self.failed_since)
                        | self
                            .held
                            .as_mut()
                            .is_some_and(|(_, out)| std::mem::take(&mut out.failed));
                    #[cfg(test)]
                    self.hooks
                        .total(self.room.files.as_ref().map(room::Files::total));
                    answer.send(!failed);
                }
            }
            self.flush_notice();
            #[cfg(test)]
            self.hooks.took();
        }
    }

    /// Write one line of the queue, and settle its claim once with the outcome: the one place
    /// where a line of the file is counted in the metric (review LF11-P-008).
    fn take(&mut self, mut line: Lined) {
        match &mut line {
            Lined::Shared(share) => share.received(),
            #[cfg(test)]
            Lined::Bare(_) => {}
        }
        let loss = self.write(line.line());
        match line {
            Lined::Shared(share) => share.settle(loss),
            #[cfg(test)]
            Lined::Bare(_) => {}
        }
    }

    /// Write one line, and give the reason where it is lost (decision 546).
    fn write(&mut self, line: &[u8]) -> Option<Loss> {
        let day = self.today.day();
        self.turn_to(day);
        let Some(cut) = self.held.as_ref().map(|(_, out)| out.cut) else {
            self.counts.refused.fetch_add(1, Ordering::Relaxed);
            self.failed_since = true;
            return Some(Loss::FileWriteFailed);
        };
        // The octets of the write: a pending line end, then the line with its own.
        let needed = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::from(cut));
        if !self.admit(day, needed) {
            self.failed_since = true;
            return Some(Loss::FileFull);
        }
        let Some((_, out)) = self.held.as_mut() else {
            return Some(Loss::FileWriteFailed);
        };
        let written = out.write(line).is_ok();
        match written {
            true => self.counts.written.fetch_add(1, Ordering::Relaxed),
            false => self.counts.failed.fetch_add(1, Ordering::Relaxed),
        };
        self.account(day, written);
        (!written).then_some(Loss::FileWriteFailed)
    }

    /// Write the lines of a replay, each settled once as a live line is, then say in one event what
    /// the file got: at `info` where no line of the range is missing, and at `warn` where some are
    /// (decision 546, review LF11-P-009). The event obeys the level of the log, and is best effort:
    /// live lines can come before it, and a full queue can drop it.
    fn replay(&mut self, replayed: Replayed) {
        let Replayed {
            lines,
            unavailable,
            excluded,
            since_off,
            _summary,
        } = replayed;
        drop(_summary);
        let (mut written, mut failed) = (0_u64, 0_u64);
        for mut line in lines {
            line.received();
            let loss = self.write(line.line());
            match loss {
                None => written += 1,
                Some(_) => failed += 1,
            }
            line.settle(loss);
        }
        let missing = unavailable + excluded + failed;
        match (missing, since_off) {
            (0, false) => tracing::info!(
                written,
                "the log file starts with the lines that the ring held since the start"
            ),
            (0, true) => tracing::info!(
                written,
                "the log file goes on with the lines that the ring held since it turned off"
            ),
            (_, false) => tracing::warn!(
                written,
                unavailable,
                excluded,
                failed,
                "the log file starts with the lines that the ring held since the start, and some \
                 of them are missing"
            ),
            (_, true) => tracing::warn!(
                written,
                unavailable,
                excluded,
                failed,
                "the log file goes on with the lines that the ring held since it turned off, and \
                 some of them are missing"
            ),
        }
    }

    /// Apply the latest command of the cell, where it is newer than the last one applied.
    fn obey(&mut self, commands: &Commands) {
        let Some(command) = commands.take() else {
            return;
        };
        if command.revision <= self.applied {
            return;
        }
        self.applied = command.revision;
        match command.wish {
            Wish::Open(limits) => {
                self.closed = false;
                self.refused = None;
                self.set_limits(limits);
            }
            Wish::Closed { kept } => {
                if let Some(limits) = kept {
                    // Apply the limits of the Open that this Closed coalesced with, so the queued
                    // lines before the close see them (decision 550, review LF11-002). The close
                    // after drops the file, and a later Open opens it again with these limits.
                    self.closed = false;
                    self.refused = None;
                    self.set_limits(limits);
                }
                self.closed = true;
                self.close();
            }
        }
    }

    /// Close the file of the day and the directory. A write that failed before still fails the
    /// next barrier, and the state of the room, the days of this run with it, stays, so an Off and
    /// an On cannot get round decision 542 (review LF11-P-007).
    fn close(&mut self) {
        #[cfg(test)]
        self.hooks.closed(self.held.is_some() || self.dir.is_some());
        if let Some((_, out)) = self.held.take() {
            self.failed_since |= out.failed;
        }
        self.dir = None;
        self.refused = None;
    }

    /// Hold the file of `day`: keep the one that is open where it is that day, or close it, keep
    /// its failures, and open the file of `day`. A day already refused stays refused until the day
    /// changes.
    fn turn_to(&mut self, day: Day) {
        if self.held.as_ref().is_some_and(|(open, _)| *open == day) || self.refused == Some(day) {
            return;
        }
        if let Some((_, out)) = self.held.take() {
            self.failed_since |= out.failed;
        }
        self.refused = None;
        if self.dir.is_none() {
            match LogDir::open(
                &self.state_root,
                #[cfg(test)]
                &self.hooks,
            ) {
                Ok(dir) => {
                    self.dir = Some(dir);
                    // The inventory and the prune of a start come before the file of the day
                    // opens, so they count from the newest file of an earlier run (review
                    // LC10-P-008).
                    self.reckon(day, true);
                }
                Err(refused) => {
                    self.refused = Some(day);
                    self.counts.warnings.fetch_add(1, Ordering::Relaxed);
                    #[cfg(test)]
                    self.hooks.refused(refused);
                    tracing::warn!(
                        %refused,
                        "the directory logs of the state root cannot be used, so the lines of \
                         this day are not written to a file"
                    );
                    return;
                }
            }
        }
        let opened = match (&self.dir, day.name()) {
            (_, None) => Err(Refused::OutOfRange),
            (None, Some(_)) => return,
            (Some(dir), Some(name)) => DayFile::open(
                dir,
                &name,
                #[cfg(test)]
                &self.hooks,
            ),
        };
        match opened {
            Ok((file, needs_end)) => {
                self.held = Some((
                    day,
                    Out {
                        sink: file,
                        cut: needs_end,
                        failed: false,
                    },
                ));
                // A new day reads the inventory, with its own file, and prunes. The file of the
                // day of the start joins the inventory alone, since its prune ran at the open of
                // the directory.
                let due = self.room.last_prune != Some(day);
                self.reckon(day, due);
            }
            Err(refused) => {
                self.refused = Some(day);
                self.counts.warnings.fetch_add(1, Ordering::Relaxed);
                #[cfg(test)]
                self.hooks.refused(refused);
                tracing::warn!(
                    file = day.name().as_deref().unwrap_or("tadoru-(a day past 9999).log"),
                    %refused,
                    "the log file of the day cannot be used, so the lines of this day are not written to a file"
                );
            }
        }
    }
}

mod room;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
