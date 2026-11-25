//! A store in memory whose migration does not fit its room starts empty.
//!
//! The store in memory is volatile, and a migration that never fits is a store that stays off for
//! good, so a start drops it and starts it empty at the new version. In order:
//!
//! 1. The marker `telemetry.reset` is written in the held directory, with the migration, its
//!    figures and `removed = false`: a `.new`, a sync, a rename and a sync of the directory. So a
//!    crash at any later point leaves the intent and its reason.
//! 2. The files of the store go, by name under the held descriptor, the main file first: each only
//!    where it is a regular file of this user with one name, and each under the lock of the stage,
//!    so no removal comes after a stop gave up on the open.
//! 3. The marker is written again with `removed = true`, the same way, before anything is made.
//! 4. The empty store is made and migrated, the line says why, and the marker goes, before the log
//!    is `Ready`. So a store that reached `Ready` never has a marker, and no row of it is ever
//!    removed by a reset.
//!
//! A start that finds a marker reads what the reset did. A main file beside `removed = false` is
//! the store of before, since the main file goes first and its replacement is made only after
//! `removed = true`: nothing was removed, so the marker goes and the open measures the migration
//! again, which keeps the rows where they fit now. A main file gone, or `removed = true`, is a
//! reset that began: the start finishes it. A marker of version 1, which says nothing of the
//! removals, or one that does not read, beside a main file, cannot tell the store from its
//! replacement, so the start finishes that reset too, and says so.
//!
//! The disk never resets: a migration that does not fit there turns the log off for the start,
//! and keeps every row.

use std::io::{Read as _, Write as _};

use rustix::fs::{AtFlags, Mode, OFlags};

use super::FILE;
use super::mount::{Held, Off};

/// The name of the marker in the directory of the store.
pub const MARKER: &str = "telemetry.reset";

/// The name of a marker that has not reached its rename yet.
const MARKER_NEW: &str = "telemetry.reset.new";

/// The files of the store, in the order that they go: the main file first, so a crash between two
/// removals leaves side files with no main file, which no open reads.
const STORE_FILES: [&str; 4] = [
    FILE,
    "telemetry.sqlite-journal",
    "telemetry.sqlite-wal",
    "telemetry.sqlite-shm",
];

/// Why a store in memory started empty at this start: the field `telemetry` of the health gives it
/// as `emptied`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emptied {
    /// The migration that did not fit, the octets that it needed, and those that the room had.
    Room {
        migration: u32,
        needed: u64,
        free: u64,
    },
    /// A reset that a stop or a crash left, whose marker did not read: its figures are not known.
    MarkerUnread,
}

impl std::fmt::Display for Emptied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Room {
                migration,
                needed,
                free,
            } => write!(
                f,
                "the upgrade of the query log in memory to version {migration} needs {needed} \
                 octets, and the room has {free}"
            ),
            Self::MarkerUnread => f.write_str(
                "a reset of the query log in memory that a stop left, whose figures did not read",
            ),
        }
    }
}

impl Emptied {
    /// The text of a marker of version 2, with its figures and whether the removals are done.
    /// `None` for a reason with no figures.
    fn to_text(self, removed: bool) -> Option<String> {
        match self {
            Self::Room {
                migration,
                needed,
                free,
            } => Some(format!(
                "version = 2\nmigration = {migration}\nneeded = {needed}\nfree = {free}\n\
                 removed = {removed}\ncomplete = true\n"
            )),
            Self::MarkerUnread => None,
        }
    }

    /// The text of version 1, which a build before version 2 of the marker wrote, with no word of
    /// the removals.
    fn to_text_of_version_1(self) -> Option<String> {
        match self {
            Self::Room {
                migration,
                needed,
                free,
            } => Some(format!(
                "version = 1\nmigration = {migration}\nneeded = {needed}\nfree = {free}\n\
                 complete = true\n"
            )),
            Self::MarkerUnread => None,
        }
    }

    /// The figures of a marker and what it says of the removals, in the one form that each
    /// version writes: `Some(removed)` for version 2, `None` for version 1.
    fn parse(bytes: &[u8]) -> Option<(Self, Option<bool>)> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.lines();
        let mut value = |key: &str| -> Option<u64> {
            let value = lines.next()?.strip_prefix(key)?.strip_prefix(" = ")?;
            match value.bytes().all(|byte| byte.is_ascii_digit()) {
                true => value.parse().ok(),
                false => None,
            }
        };
        let version = value("version")?;
        let emptied = Self::Room {
            migration: u32::try_from(value("migration")?).ok()?,
            needed: value("needed")?,
            free: value("free")?,
        };
        let known = |text: Option<String>| text.is_some_and(|text| text.as_bytes() == bytes);
        match version {
            1 if known(emptied.to_text_of_version_1()) => Some((emptied, None)),
            2 => [false, true]
                .into_iter()
                .find(|removed| known(emptied.to_text(*removed)))
                .map(|removed| (emptied, Some(removed))),
            _ => None,
        }
    }
}

/// What a marker that a start found says of the reset that left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Found {
    /// The reason of the reset, from the marker.
    pub(crate) emptied: Emptied,
    pub(crate) removal: Removal,
}

/// How far the removals of a reset that a stop or a crash left went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Removal {
    /// Nothing was removed: the main file beside the marker is the store of before.
    NotBegun,
    /// The removals began, and the start finishes them.
    Begun,
    /// A main file is there, and the marker cannot tell whether it is the store of before or its
    /// replacement: a marker of version 1, or one that does not read. The start finishes the reset.
    NotKnown,
}

/// One removal of a reset.
pub(crate) type Step<'a> = &'a dyn Fn() -> Result<(), Stopped>;

/// What runs each removal: [`Stage::remove_unless_given_up`](super::Stage) on the writer.
pub(crate) type Remove<'a> = &'a dyn Fn(Step<'_>) -> Result<(), Stopped>;

/// Why a reset did not run to its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// A stop gave up on the open first. Nothing more is removed.
    GivenUp,
    /// A file of the store is not one that a reset removes, or a call failed.
    Refused { name: &'static str, problem: String },
}

/// The marker that a reset left in `held`, and how far its removals went, or `None`. A `.new` that
/// a crash left before its rename is no intent yet, and goes. A marker that does not read is still
/// an intent.
///
/// The error is a main file whose check failed with another error than a missing name: the start
/// cannot tell whether the removals began, so it keeps the marker and every file, and refuses the
/// store with the cause.
pub(crate) fn found(held: &Held) -> Result<Option<Found>, String> {
    let Some(read) = marker_of(held) else {
        return Ok(None);
    };
    let checked = hook::fail(held.path(), "check").and_then(|()| {
        match rustix::fs::statat(held.directory(), FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(std::io::Error::from(error).to_string()),
        }
    });
    let main = checked.map_err(|problem| format!("checking {FILE} beside {MARKER}: {problem}"))?;
    let (emptied, removal) = match read {
        None => (Emptied::MarkerUnread, Removal::NotKnown),
        Some((emptied, Some(true))) => (emptied, Removal::Begun),
        Some((emptied, Some(false))) => (emptied, Removal::NotBegun),
        Some((emptied, None)) => (emptied, Removal::NotKnown),
    };
    let removal = match (main, removal) {
        (false, _) => Removal::Begun,
        (true, removal) => removal,
    };
    Ok(Some(Found { emptied, removal }))
}

/// The marker in `held`: `None` where there is none, `Some(None)` where it does not read.
#[allow(
    clippy::option_option,
    reason = "a marker that is missing and one that does not read are two answers"
)]
fn marker_of(held: &Held) -> Option<Option<(Emptied, Option<bool>)>> {
    let _ = rustix::fs::unlinkat(held.directory(), MARKER_NEW, AtFlags::empty());
    let fd = match rustix::fs::openat(
        held.directory(),
        MARKER,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return None,
        Err(_) => return Some(None),
    };
    let mut bytes = Vec::new();
    match std::fs::File::from(fd).take(1024).read_to_end(&mut bytes) {
        Ok(_) => Some(Emptied::parse(&bytes)),
        Err(_) => Some(None),
    }
}

/// Write the marker of a reset for `emptied`, durably, before the first removal.
pub(crate) fn begin(held: &Held, emptied: Emptied) -> Result<(), String> {
    write_marker(held, emptied, false)
}

/// Write the marker again with `removed = true`, durably, after the last removal and before the
/// new file is made, so a start can tell that file from the store of before. A reason with no
/// figures keeps the marker as it is: it does not read, so a start finishes the reset anyway.
pub(crate) fn mark_removed(held: &Held, emptied: Emptied) -> Result<(), String> {
    match emptied {
        Emptied::Room { .. } => write_marker(held, emptied, true),
        Emptied::MarkerUnread => Ok(()),
    }
}

/// Write the marker for `emptied`: a `.new`, a sync, a rename and a sync of the directory.
fn write_marker(held: &Held, emptied: Emptied, removed: bool) -> Result<(), String> {
    let text = emptied.to_text(removed).unwrap_or_default();
    let directory = held.directory();
    let failed = |what: &str, error: std::io::Error| format!("{what} {MARKER}: {error}");
    let _ = rustix::fs::unlinkat(directory, MARKER_NEW, AtFlags::empty());
    let fd = rustix::fs::openat(
        directory,
        MARKER_NEW,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        crate::open::rustix_mode(crate::open::DATABASE_MODE),
    )
    .map_err(|error| failed("making", error.into()))?;
    let mut file = std::fs::File::from(fd);
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| failed("writing", error))?;
    rustix::fs::renameat(directory, MARKER_NEW, directory, MARKER)
        .map_err(|error| failed("renaming", error.into()))?;
    rustix::fs::fsync(directory).map_err(|error| failed("syncing the directory of", error.into()))
}

/// Remove the files of the store in `held`, the main file first, each under `remove`, which runs it
/// only where no stop gave up. The connection to the store is closed already: a file of it that
/// this process still holds refuses the reset.
pub(crate) fn remove_store(held: &Held, remove: Remove<'_>) -> Result<(), Stopped> {
    let directory = held.directory();
    let euid = rustix::process::geteuid().as_raw();
    if let Ok(stat) = rustix::fs::statat(directory, FILE, AtFlags::SYMLINK_NOFOLLOW)
        && crate::open::process_holds(super::mount::identity_of(&stat)).unwrap_or(true)
    {
        return Err(Stopped::Refused {
            name: FILE,
            problem: String::from("this process still holds it open"),
        });
    }
    let path = held.path().join(FILE);
    super::gate::reach(super::gate::Point::BeforeReset, &path);
    for (at, name) in STORE_FILES.into_iter().enumerate() {
        if at == 1 {
            super::gate::reach(super::gate::Point::BetweenRemovals, &path);
        }
        remove(&|| remove_one(held, name, euid))?;
    }
    rustix::fs::fsync(directory).map_err(|error| Stopped::Refused {
        name: FILE,
        problem: format!("syncing the directory: {}", std::io::Error::from(error)),
    })
}

/// Remove `name` under the held descriptor where it is a regular file of `euid` with one name.
/// A missing name is done.
fn remove_one(held: &Held, name: &'static str, euid: u32) -> Result<(), Stopped> {
    let refused = |problem: String| Stopped::Refused { name, problem };
    let stat = match rustix::fs::statat(held.directory(), name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(refused(std::io::Error::from(error).to_string())),
    };
    let regular =
        rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile;
    #[allow(
        clippy::unnecessary_cast,
        reason = "the type of the field differs between platforms"
    )]
    let links = stat.st_nlink as u64;
    if !regular || stat.st_uid != euid || links != 1 {
        return Err(refused(String::from(
            "it is not a regular file of this server with one name, so the reset leaves it",
        )));
    }
    rustix::fs::unlinkat(held.directory(), name, AtFlags::empty())
        .map_err(|error| refused(std::io::Error::from(error).to_string()))
}

/// Remove the marker once the empty store is migrated, before the log is ready.
pub(crate) fn end(held: &Held) -> Result<(), String> {
    hook::fail(held.path(), "unlink")?;
    match rustix::fs::unlinkat(held.directory(), MARKER, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(std::io::Error::from(error).to_string()),
    }
    hook::fail(held.path(), "sync")?;
    rustix::fs::fsync(held.directory()).map_err(|error| std::io::Error::from(error).to_string())
}

/// Remove the files of the store in `held`, and write the marker again with `removed = true`, each
/// step under the lock that a stop takes to give up.
pub(super) fn removed_and_marked(
    stage: &super::Stage,
    held: &Held,
    emptied: Emptied,
) -> Result<(), Stopped> {
    remove_store(held, &|step| stage.remove_unless_given_up(step))?;
    stage.remove_unless_given_up(&|| {
        mark_removed(held, emptied).map_err(|problem| Stopped::Refused {
            name: MARKER,
            problem,
        })
    })
}

/// Why the log is off where the marker of a reset could not be removed: a store that reaches
/// `Ready` never has a marker, since the next start would read it.
pub(super) fn marker_stays(held: &Held, problem: &str) -> Off {
    Off::StoreFile {
        path: held.path().join(MARKER),
        problem: format!(
            "the marker of the reset could not be removed, so the store does not open: {problem}"
        ),
    }
}

/// The steps that a test fails, keyed by the directory of the store: `unlink` and `sync` of
/// [`end`], and `check` of the main file in [`found`].
#[cfg(test)]
pub(crate) mod hook {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static FAILED: Mutex<Vec<(PathBuf, &'static str)>> = Mutex::new(Vec::new());

    pub(crate) fn fail_step(directory: &Path, step: &'static str) {
        FAILED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((directory.to_path_buf(), step));
    }

    pub(crate) fn clear(directory: &Path) {
        FAILED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(armed, _)| armed != directory);
    }

    pub(super) fn fail(directory: &Path, step: &'static str) -> Result<(), String> {
        let failed = FAILED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(armed, armed_step)| armed == directory && *armed_step == step);
        match failed {
            true => Err(format!("a test fails the {step} of the marker")),
            false => Ok(()),
        }
    }
}

/// Outside the tests no step of [`end`] fails on purpose.
#[cfg(not(test))]
mod hook {
    use std::path::Path;

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the hook of the tests, which can fail"
    )]
    pub(super) fn fail(_: &Path, _: &'static str) -> Result<(), String> {
        Ok(())
    }
}
