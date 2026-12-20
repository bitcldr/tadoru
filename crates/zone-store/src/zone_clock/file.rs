//! The file of the zone clock, `STATE_ROOT/aging.clock`, at version 1.
//!
//! It holds the time of the file, the running mark and the hold. The time is the start of an open
//! outage of expiry, and otherwise the last time of the clock. The server writes it whole:
//! `aging.clock.new`, a sync, a rename over the file and a sync of the directory. The name of the
//! `.new` is fixed, because a start reads one that it finds as a crash during a write. The graces
//! of aging add their fields as version 2.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use file_io::file_error::FileError;
use serde::Deserialize;

/// The name of the file in the state root.
pub const FILE: &str = "aging.clock";

/// The name of a write that has not reached its rename yet.
pub const NEW: &str = "aging.clock.new";

/// The name of a file that did not read, which the resume keeps for a person. One copy: a later
/// one replaces it.
pub const DAMAGED: &str = "aging.clock.damaged";

/// The one version that this build reads and writes.
const VERSION: i64 = 1;

/// The mode of the file: no secret is in it.
const MODE: u32 = 0o644;

/// The longest file that reads. A file of version 1 is about 200 bytes.
const LONGEST: u64 = 64 * 1024;

/// The first line of the file.
const HEADER: &str = "# The state of the zone clock of this node. The server writes this file.\n";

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
            file_io::moment::to_datetime(self.time),
            self.running,
            self.hold.is_some()
        );
        if let Some(hold) = &self.hold {
            let _ = write!(
                text,
                "\n[hold]\nsince = {}\nsteps = {}\nends = \"{}\"\n",
                file_io::moment::to_datetime(hold.since),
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
        file_io::moment::from_datetime(datetime)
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
/// before it. Either way the caller holds the clock.
pub fn write(state_root: &Path, stored: &Stored) -> Result<(), Unwritten> {
    let path = state_root.join(FILE);
    let new = state_root.join(NEW);
    let staged = stage(state_root, &new, stored.to_text().as_bytes()).and_then(|()| {
        step(WriteStep::Rename, state_root)
            .and_then(|()| std::fs::rename(&new, &path))
            .map_err(|error| FileError::unwritable(&path, &error))?;
        hooks::after(WriteStep::Rename, &path)
    });
    if let Err(error) = staged {
        if !hooks::crashed() {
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
        .and_then(|()| hooks::after(WriteStep::SyncDirectory, state_root))
        .map_err(|error| Unwritten::new(Failed::DirectorySync, error))
}

/// A write of the file of the clock that failed, and the step where it failed.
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
    /// so a power loss can bring it back.
    AsideSync,
}

impl Failed {
    /// What failed, in the words of this server and with no text of the system, for the answer of a
    /// route, the health report and a log line.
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
    /// resume on a mount that refuses the sync of a directory fails again.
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
    /// with the server stopped.
    pub fn still_held(&self) -> String {
        format!(
            "{}, so the zone clock still holds until a resume",
            self.detail()
        )
    }

    /// What a failed clear of the running mark leaves, for the stop of a server and the resume with
    /// the server stopped.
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
    hooks::after(WriteStep::Write, new)?;
    step(WriteStep::Sync, state_root)
        .and_then(|()| file.sync_all())
        .map_err(unwritable)?;
    hooks::after(WriteStep::Sync, new)
}

/// Move a file that did not read to `aging.clock.damaged`, replacing an older copy, and sync the
/// directory. A file that is already gone has nothing to move, so the sync and the write go on.
/// A failure of the rename moves nothing, and names the copy where the copy is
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
    hooks::after(WriteStep::Aside, &path)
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
    hooks::after(WriteStep::AsideSync, state_root)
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
    let last = u64::try_from(file_io::moment::MOMENTS.end * 86_400 - 1).unwrap_or(0);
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
    hooks::io(step)?;
    hooks::by_root(state_root, step)
}

/// The failures of a test that hold for one state root alone, so a write on another thread, such
/// as the blocking pool of a route, meets them, and a test beside it does not.
/// A build without the hooks of the tests has their fallbacks: no step of a write fails or stops
/// for a test.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use std::path::Path;

    use file_io::file_error::FileError;

    use super::WriteStep;

    #[inline(always)]
    pub(super) fn io(_: WriteStep) -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn by_root(_: &Path, _: WriteStep) -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn after(_: WriteStep, _: &Path) -> Result<(), FileError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn crashed() -> bool {
        false
    }
}

/// The hooks of the tests in a write of the clock, which only a test build and a debug build with
/// the feature `test-support` hold.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(super) mod hooks;

#[cfg(test)]
mod tests;
