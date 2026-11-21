//! The file of the zone clock, `STATE_ROOT/aging.clock`, at version 1 (ADR-156 point 10).
//!
//! It holds the time of the file, the running mark and the hold. The time is the start of an open
//! outage of expiry, and otherwise the last time of the clock (ADR-355). The server writes it whole:
//! `aging.clock.new`, a sync, a rename over the file and a sync of the directory. The name of the
//! `.new` is fixed, because a start reads one that it finds as a crash during a write. The graces of
//! aging add their fields as version 2 (task A6a of `10-dynamic-updates-later.md`).

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::file_error::FileError;

/// The name of the file in the state root.
pub const FILE: &str = "aging.clock";

/// The name of a write that has not reached its rename yet.
pub const NEW: &str = "aging.clock.new";

/// The name of a file that did not read, which the resume keeps for a person. One copy: a later
/// one replaces it.
pub const DAMAGED: &str = "aging.clock.damaged";

/// The one version that this build reads and writes.
const VERSION: i64 = 1;

/// The mode of the file: no secret is in it (`05-storage-layout.md`).
const MODE: u32 = 0o644;

/// The longest file that reads. A file of version 1 is about 200 bytes.
const LONGEST: u64 = 64 * 1024;

/// The first line of the file.
const HEADER: &str =
    "# The state of the zone clock of this node (ADR-156, ADR-334). The server writes this file.\n";

/// What ends a hold of the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HoldEnd {
    /// One quiet hour of boot time with the clock gate `Synchronized`, or the resume.
    Quiet,
    /// The resume alone.
    Resume,
}

impl HoldEnd {
    /// The word of the file.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quiet => "quiet",
            Self::Resume => "resume",
        }
    }
}

/// A hold of the clock: no record expires while it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    pub(super) since: SystemTime,
    pub(super) steps: Duration,
    pub(super) ends: HoldEnd,
}

impl Hold {
    /// A hold that began at the clock time `since`, with the forward steps `steps` since then.
    pub fn new(since: SystemTime, steps: Duration, ends: HoldEnd) -> Self {
        Self { since, steps, ends }
    }

    /// The clock time where the hold began.
    pub fn since(&self) -> SystemTime {
        self.since
    }

    /// The sum of the forward steps of the wall clock since the hold began.
    pub fn steps(&self) -> Duration {
        self.steps
    }

    /// What ends the hold.
    pub fn ends(&self) -> HoldEnd {
        self.ends
    }
}

/// The state that the file holds, in the whole seconds that it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    time: SystemTime,
    running: bool,
    hold: Option<Hold>,
}

impl Stored {
    /// The state at the clock time `time`. The times round down to a whole second, inside
    /// 1970-01-01 to 9999-12-31, and the steps round up, so the file says no more than the clock
    /// knows.
    pub fn new(time: SystemTime, running: bool, hold: Option<Hold>) -> Self {
        Self {
            time: whole(time),
            running,
            hold: hold.map(|hold| Hold {
                since: whole(hold.since),
                steps: Duration::from_secs(steps_up(hold.steps)),
                ends: hold.ends,
            }),
        }
    }

    /// The last time of the clock.
    pub fn time(&self) -> SystemTime {
        self.time
    }

    /// The running mark: a server ran the clock on this file and has not stopped cleanly.
    pub fn running(&self) -> bool {
        self.running
    }

    /// The hold, where the clock is held.
    pub fn hold(&self) -> Option<&Hold> {
        self.hold.as_ref()
    }

    /// The text of the file. `held` repeats whether the table `[hold]` follows, so a file cut
    /// before its hold does not read as a clock that is not held.
    pub fn to_text(&self) -> String {
        let mut text = String::from(HEADER);
        let _ = write!(
            text,
            "version = {VERSION}\ntime = {}\nrunning = {}\nheld = {}\n",
            crate::moment::to_datetime(self.time),
            self.running,
            self.hold.is_some()
        );
        if let Some(hold) = &self.hold {
            let _ = write!(
                text,
                "\n[hold]\nsince = {}\nsteps = {}\nends = \"{}\"\n",
                crate::moment::to_datetime(hold.since),
                steps_up(hold.steps),
                hold.ends.as_str()
            );
        }
        text
    }
}

/// What a read of the file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClockFile {
    /// No file.
    Missing,
    /// A file of version 1.
    Read(Stored),
    /// A file that is there and does not read.
    Unread(ClockUnread),
}

/// Why the file does not read. The text of the file stays out of the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClockUnread {
    /// It is no file of version 1: the reason names the part that does not read.
    #[error("aging.clock is damaged: {0}")]
    Damaged(&'static str),
    /// It names a version that this build does not read.
    #[error("aging.clock has version {0}, and this build reads version 1")]
    Version(i64),
    /// The system refused the read.
    #[error("aging.clock cannot be read: {0}")]
    Io(String),
}

/// Read the file of the clock in `state_root`.
pub fn read(state_root: &Path) -> ClockFile {
    let file = match File::open(state_root.join(FILE)) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return ClockFile::Missing,
        Err(error) => return ClockFile::Unread(ClockUnread::Io(error.to_string())),
    };
    let mut bytes = Vec::new();
    if let Err(error) = file.take(LONGEST + 1).read_to_end(&mut bytes) {
        return ClockFile::Unread(ClockUnread::Io(error.to_string()));
    }
    match parse(&bytes) {
        Ok(stored) => ClockFile::Read(stored),
        Err(why) => ClockFile::Unread(why),
    }
}

/// The keys of version 1, each one required.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[allow(dead_code)]
    version: i64,
    time: toml::value::Datetime,
    running: bool,
    held: bool,
    hold: Option<RawHold>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHold {
    since: toml::value::Datetime,
    steps: i64,
    ends: HoldEnd,
}

/// The state of a text of the file. The version comes first, from the first line that names it,
/// so a later version is named as one and not as damage, whatever its size or its form.
fn parse(bytes: &[u8]) -> Result<Stored, ClockUnread> {
    match version_line(bytes) {
        Some(other) if other != VERSION => return Err(ClockUnread::Version(other)),
        _ => {}
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > LONGEST {
        return Err(ClockUnread::Damaged("it is longer than 64 KiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ClockUnread::Damaged("it is not UTF-8"))?;
    let table: toml::Table = text
        .parse()
        .map_err(|_| ClockUnread::Damaged("it is not TOML"))?;
    match table.get("version") {
        Some(toml::Value::Integer(VERSION)) => {}
        Some(toml::Value::Integer(other)) => return Err(ClockUnread::Version(*other)),
        _ => return Err(ClockUnread::Damaged("it has no version")),
    }
    let raw: Raw = toml::from_str(text)
        .map_err(|_| ClockUnread::Damaged("a key is missing, unknown or of another type"))?;
    if raw.held != raw.hold.is_some() {
        return Err(ClockUnread::Damaged("held does not match the table [hold]"));
    }
    let moment = |datetime: &toml::value::Datetime| {
        crate::moment::from_datetime(datetime)
            .map_err(|_| ClockUnread::Damaged("a time does not read"))
    };
    let hold = match raw.hold {
        None => None,
        Some(hold) => Some(Hold {
            since: moment(&hold.since)?,
            steps: Duration::from_secs(
                u64::try_from(hold.steps)
                    .map_err(|_| ClockUnread::Damaged("the steps are negative"))?,
            ),
            ends: hold.ends,
        }),
    };
    Ok(Stored::new(moment(&raw.time)?, raw.running, hold))
}

/// The version that the first line `version = <integer>` names, read before the file is TOML.
fn version_line(bytes: &[u8]) -> Option<i64> {
    let text = String::from_utf8_lossy(bytes);
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("version"))?;
    let value = line
        .strip_prefix("version")?
        .trim_start()
        .strip_prefix('=')?;
    value.trim().parse().ok()
}

/// Write `stored` into the file of the clock in `state_root`: `aging.clock.new`, a sync, a rename
/// and a sync of the directory.
///
/// `Ok` means that each step is done, the sync of the directory included. A failure before the
/// rename removes the `.new` and leaves the file as it was. A failure of the sync of the directory
/// comes after the rename: the file then holds `stored`, and a power loss can bring back the file
/// before it. Either way the caller holds the clock (ADR-156 point 10: "cannot be written or
/// synced").
pub fn write(state_root: &Path, stored: &Stored) -> Result<(), Unwritten> {
    let path = state_root.join(FILE);
    let new = state_root.join(NEW);
    let staged = stage(state_root, &new, stored.to_text().as_bytes()).and_then(|()| {
        step(WriteStep::Rename, state_root)
            .and_then(|()| std::fs::rename(&new, &path))
            .map_err(|error| FileError::unwritable(&path, &error))?;
        hook::after(WriteStep::Rename, &path)
    });
    if let Err(error) = staged {
        if !hook::crashed() {
            let _ = std::fs::remove_file(&new);
        }
        return Err(Unwritten::new(Failed::BeforeRename, error));
    }
    step(WriteStep::SyncDirectory, state_root)
        .and_then(|()| File::open(state_root)?.sync_all())
        .map_err(|error| {
            let why = format!(
                "aging.clock is written, and the directory could not be synced, so a power loss \
                 can bring back the file before it: {error}"
            );
            FileError::unwritable(state_root, &std::io::Error::new(error.kind(), why))
        })
        .and_then(|()| hook::after(WriteStep::SyncDirectory, state_root))
        .map_err(|error| Unwritten::new(Failed::DirectorySync, error))
}

/// A write of the file of the clock that failed, and the step where it failed (review ZC3-P-004).
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct Unwritten {
    failed: Failed,
    error: FileError,
}

/// Where a write of the file of the clock failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// Before the rename: the file is as it was.
    BeforeRename,
    /// At the sync of the directory, after the rename: the file is written, and a power loss can
    /// bring back the file before it.
    DirectorySync,
    /// The move aside of a file that did not read: the rename failed, and the file stays.
    AsideRename,
    /// The move aside: the file is at `aging.clock.damaged`, and the sync of the directory failed,
    /// so a power loss can bring it back (review ZC3-004).
    AsideSync,
}

impl Failed {
    /// What failed, in the words of this server and with no text of the system, for the answer of
    /// a route, the health report and a log line (task 22, review ES22-P-002).
    pub fn detail(self) -> &'static str {
        match self {
            Failed::BeforeRename => {
                "aging.clock could not be written, and the file before it stays"
            }
            Failed::DirectorySync => {
                "aging.clock is written, and the directory of the state root could not be synced, \
                 so a power loss can bring back the file before it. Some mounts refuse the sync of \
                 a directory, and then every write of the file fails"
            }
            Failed::AsideRename => {
                "aging.clock could not be moved to aging.clock.damaged, and it stays where it is"
            }
            Failed::AsideSync => {
                "aging.clock is moved to aging.clock.damaged, and the directory of the state root \
                 could not be synced, so a power loss can bring back the file that did not read. \
                 Some mounts refuse the sync of a directory"
            }
        }
    }

    /// What to change before `tadoru zone clock resume`, for the way out of a failed write: a
    /// resume on a mount that refuses the sync of a directory fails again (review ES22-005).
    pub fn fix(self) -> &'static str {
        match self {
            Failed::DirectorySync | Failed::AsideSync => {
                "put the state root on a file system that syncs a directory, such as ext4, XFS or \
                 Btrfs on a local disk"
            }
            Failed::BeforeRename | Failed::AsideRename => {
                "make sure that the state root has room and takes writes"
            }
        }
    }
}

impl Unwritten {
    fn new(failed: Failed, error: FileError) -> Self {
        Self { failed, error }
    }

    /// Where the write failed.
    pub fn failed(&self) -> Failed {
        self.failed
    }

    /// The error, with the text of the system, for the log through [`FileError::logged`].
    pub fn error(&self) -> &FileError {
        &self.error
    }

    /// The sentence of a refused resume, the same in the answer of the route and in the command
    /// with the server stopped (review ZC3-A-007).
    pub fn still_held(&self) -> String {
        format!(
            "{}, so the zone clock still holds until a resume",
            self.detail()
        )
    }

    /// What a failed clear of the running mark leaves, for the stop of a server and the resume with
    /// the server stopped (review ZC3-003).
    pub fn clear_detail(&self) -> &'static str {
        match self.failed {
            Failed::DirectorySync => {
                "the clear of the running mark is written and not synced, so a power loss can bring \
                 the mark back, and the next start then holds the zone clock for one quiet hour"
            }
            _ => {
                "the running mark stays, so the next start holds the zone clock for one quiet hour"
            }
        }
    }

    /// What failed, in the words of this server and with no text of the system, for the answer of
    /// a route and a log line.
    pub fn detail(&self) -> &'static str {
        self.failed.detail()
    }
}

/// Steps 1 and 2: the text in a new `.new`, synced. A `.new` that a crash left goes first, and
/// `create_new` follows no link.
fn stage(state_root: &Path, new: &Path, bytes: &[u8]) -> Result<(), FileError> {
    let unwritable = |error: std::io::Error| FileError::unwritable(new, &error);
    let file = step(WriteStep::Write, state_root)
        .and_then(|()| {
            std::fs::remove_file(new).or_else(|error| match error.kind() {
                ErrorKind::NotFound => Ok(()),
                _ => Err(error),
            })?;
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(MODE);
            }
            let mut file = options.open(new)?;
            // The mode of `open` goes through the umask, and the mode of the handle does not
            // (`journal.rs`, `file_mode`).
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(MODE))?;
            }
            file.write_all(bytes)?;
            Ok(file)
        })
        .map_err(unwritable)?;
    hook::after(WriteStep::Write, new)?;
    step(WriteStep::Sync, state_root)
        .and_then(|()| file.sync_all())
        .map_err(unwritable)?;
    hook::after(WriteStep::Sync, new)
}

/// Move a file that did not read to `aging.clock.damaged`, replacing an older copy, and sync the
/// directory. A file that is already gone has nothing to move, so the sync and the write go on
/// (review ZC2-A-001). A failure of the rename moves nothing, and names the copy where the copy is
/// in the way. A failure of the sync comes after the rename: the file is then aside, and a power
/// loss can bring it back.
pub(super) fn set_aside(state_root: &Path) -> Result<(), Aside> {
    let path = state_root.join(FILE);
    let damaged = state_root.join(DAMAGED);
    step(WriteStep::Aside, state_root)
        .and_then(|()| std::fs::rename(&path, &damaged))
        .or_else(|error| match error.kind() {
            ErrorKind::NotFound if std::fs::symlink_metadata(&path).is_err() => Ok(()),
            _ => Err(error),
        })
        .map_err(|error| {
            let in_the_way = std::fs::symlink_metadata(&damaged).is_ok_and(|meta| meta.is_dir());
            let named = match in_the_way {
                true => &damaged,
                false => &path,
            };
            Aside::Unmoved(Unwritten::new(
                Failed::AsideRename,
                FileError::unwritable(named, &error),
            ))
        })?;
    hook::after(WriteStep::Aside, &path)
        .map_err(|error| Aside::Unsynced(Unwritten::new(Failed::AsideSync, error)))?;
    step(WriteStep::AsideSync, state_root)
        .and_then(|()| File::open(state_root)?.sync_all())
        .map_err(|error| {
            let why = format!(
                "aging.clock is moved to aging.clock.damaged, and the directory could not be \
                 synced, so a power loss can bring it back: {error}"
            );
            Aside::Unsynced(Unwritten::new(
                Failed::AsideSync,
                FileError::unwritable(state_root, &std::io::Error::new(error.kind(), why)),
            ))
        })?;
    hook::after(WriteStep::AsideSync, state_root)
        .map_err(|error| Aside::Unsynced(Unwritten::new(Failed::AsideSync, error)))
}

/// Why a move aside failed.
#[derive(Debug)]
pub(super) enum Aside {
    /// The rename failed, and the file is where it was.
    Unmoved(Unwritten),
    /// The file is aside, and the sync of the directory failed.
    Unsynced(Unwritten),
}

/// The steps of a write, and of the move aside, for the hooks of the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteStep {
    Write,
    Sync,
    Rename,
    SyncDirectory,
    Aside,
    AsideSync,
}

/// A whole second inside the range of the file, rounded down.
fn whole(at: SystemTime) -> SystemTime {
    let last = u64::try_from(crate::moment::MOMENTS.end * 86_400 - 1).unwrap_or(0);
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
        .min(last);
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or(UNIX_EPOCH)
}

/// The steps in whole seconds, rounded up, inside what a TOML integer holds.
fn steps_up(steps: Duration) -> u64 {
    let up = steps
        .as_secs()
        .saturating_add(u64::from(steps.subsec_nanos() > 0));
    up.min(i64::MAX.unsigned_abs())
}

/// The result of `step` of a write in `state_root`, where a hook of a test fails it, in place of
/// the result of the system.
fn step(step: WriteStep, state_root: &Path) -> std::io::Result<()> {
    hook::io(step)?;
    match by_root::take(state_root, step) {
        true => Err(std::io::Error::other("a step failed in a test")),
        false => Ok(()),
    }
}

/// The failures of a test that hold for one state root alone, so a write on another thread, such
/// as the blocking pool of a route, meets them, and a test beside it does not (review ZC3-P-006).
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(super) mod by_root {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::WriteStep;

    static FAILS: Mutex<Vec<(PathBuf, WriteStep)>> = Mutex::new(Vec::new());

    /// The next write in `state_root` that reaches `step` fails there.
    pub(in crate::zone_clock) fn arm(state_root: &Path, step: WriteStep) {
        if let Ok(mut fails) = FAILS.lock() {
            fails.push((state_root.to_path_buf(), step));
        }
    }

    /// Whether a failure of `state_root` waits at `step`, and takes it.
    pub(super) fn take(state_root: &Path, step: WriteStep) -> bool {
        let Ok(mut fails) = FAILS.lock() else {
            return false;
        };
        let Some(at) = fails.iter().position(|(root, _)| root == state_root) else {
            return false;
        };
        let fails_here = fails.get(at).is_some_and(|(_, waiting)| *waiting == step);
        if fails_here {
            fails.remove(at);
        }
        fails_here
    }

    /// The failures of `state_root` that no write met.
    pub(in crate::zone_clock) fn left(state_root: &Path) -> usize {
        FAILS.lock().map_or(0, |fails| {
            fails.iter().filter(|(root, _)| root == state_root).count()
        })
    }
}

#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod by_root {
    use std::path::Path;

    use super::WriteStep;

    pub(super) fn take(_: &Path, _: WriteStep) -> bool {
        false
    }
}

/// The hooks that make a step of a write fail, or stop a write as a crash stops it. Nothing in a
/// build that is not a test.
#[cfg(test)]
pub(crate) mod hook {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::path::Path;

    use super::WriteStep;
    use crate::file_error::FileError;

    thread_local! {
        static FAIL: RefCell<VecDeque<WriteStep>> = const { RefCell::new(VecDeque::new()) };
        static STOP: Cell<Option<WriteStep>> = const { Cell::new(None) };
        static SKIP: Cell<u32> = const { Cell::new(0) };
        static PASS: Cell<u32> = const { Cell::new(0) };
        static PASSING: Cell<bool> = const { Cell::new(false) };
        static DEAD: Cell<bool> = const { Cell::new(false) };
    }

    /// The next writes fail, one for each step of `steps`, each at its step.
    pub(crate) fn fail(steps: &[WriteStep]) {
        FAIL.with(|fail| fail.borrow_mut().extend(steps));
    }

    /// The next write stops after `step`, and no write touches the disk after it, as after a
    /// crash, until [`revive`].
    pub(crate) fn crash_after(step: WriteStep) {
        crash_after_skipping(step, 0);
    }

    /// The crash of [`crash_after`], at the write that comes after `skip` writes that reach `step`.
    pub(crate) fn crash_after_skipping(step: WriteStep, skip: u32) {
        SKIP.with(|left| left.set(skip));
        STOP.with(|stop| stop.set(Some(step)));
    }

    /// The failures of [`fail`], for the writes that come after `writes` writes that pass.
    pub(crate) fn fail_after(writes: u32, steps: &[WriteStep]) {
        PASS.with(|pass| pass.set(writes));
        fail(steps);
    }

    /// The failures that no write has met yet.
    pub(crate) fn fails_left() -> usize {
        FAIL.with(|fail| fail.borrow().len())
    }

    /// The process lives again, for the start after a crash.
    pub(crate) fn revive() {
        STOP.with(|stop| stop.set(None));
        DEAD.with(|dead| dead.set(false));
    }

    pub(crate) fn crashed() -> bool {
        DEAD.with(Cell::get)
    }

    fn refused(path: &Path, why: &str) -> FileError {
        FileError::unwritable(path, &std::io::Error::other(why.to_owned()))
    }

    /// The result of `step` where a test fails it, in place of the result of the system.
    pub(super) fn io(step: WriteStep) -> std::io::Result<()> {
        if crashed() {
            return Err(std::io::Error::other("the process crashed in a test"));
        }
        // Each write starts at the step `Write`, and a move aside at `Aside`.
        match step {
            WriteStep::Write => {
                let passes = PASS.with(|pass| pass.replace(pass.get().saturating_sub(1))) > 0;
                PASSING.with(|passing| passing.set(passes));
            }
            WriteStep::Aside => PASSING.with(|passing| passing.set(false)),
            _ => {}
        }
        if PASSING.with(Cell::get) {
            return Ok(());
        }
        let fails = FAIL.with(|fail| {
            let mut fail = fail.borrow_mut();
            let fails = fail.front() == Some(&step);
            if fails {
                fail.pop_front();
            }
            fails
        });
        match fails {
            true => Err(std::io::Error::other("a step failed in a test")),
            false => Ok(()),
        }
    }

    pub(super) fn after(step: WriteStep, path: &Path) -> Result<(), FileError> {
        if STOP.with(Cell::get) == Some(step)
            && SKIP.with(|left| left.replace(left.get().saturating_sub(1))) > 0
        {
            return Ok(());
        }
        if STOP.with(Cell::get) == Some(step) {
            DEAD.with(|dead| dead.set(true));
            return Err(refused(path, "the process crashed in a test"));
        }
        Ok(())
    }
}

#[cfg(not(test))]
mod hook {
    use std::path::Path;

    use super::WriteStep;
    use crate::file_error::FileError;

    pub(super) fn io(_: WriteStep) -> std::io::Result<()> {
        Ok(())
    }

    pub(super) fn after(_: WriteStep, _: &Path) -> Result<(), FileError> {
        Ok(())
    }

    pub(super) fn crashed() -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
