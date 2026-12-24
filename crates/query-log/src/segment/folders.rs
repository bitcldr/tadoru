//! The delete of a segment, and the removal of the folders of `log/` that a delete or a cut left
//! empty, from the day up.
//!
//! Each step is form 5: one `unlink` or one `rmdir`, then an `fsync` of the folder that changed.
//! An `rmdir` refuses a folder that holds an entry, so no removal of a folder ever takes a segment.
//! No folder on the path of the open segment ever goes, so the writer always finds the folders of
//! the file that it appends to. Each step takes the hold that keeps a backup out.
//!
//! The set aside of a segment with no valid frame is form 5 too: a hard link into `set-aside/`, a
//! sync of `set-aside/`, an unlink, then a sync of the day folder. `set-aside/` holds
//! [`SET_ASIDE_FILES`] files at most, and an eighth of the bytes of the log.

use std::collections::BTreeMap;

use super::damaged::{Aside, Damaged, Stayed};
use super::{Place, two_digits, year_of};
use crate::durable::{BackupsOut, DurableError, Removal, SetAside, Tree};
use crate::retention;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::segment::folders";

/// Delete the segment `place` by form 5, then its day folder where it is now empty, then its month
/// folder, then its year folder, each by form 5. It stops at the first folder that is not empty,
/// and never removes a folder on the path of `open`, the open segment.
///
/// # Errors
///
/// [`DurableError::BadPath`] for the open segment itself, or the step of the durable layer that
/// failed. A cut after any step leaves the segment, or an empty folder that the next turn of the
/// prune removes.
pub fn remove_segment(
    tree: &Tree,
    out: &BackupsOut,
    place: Place,
    open: Option<Place>,
) -> Result<(), DurableError> {
    if open == Some(place) {
        return Err(DurableError::BadPath { path: place.path() });
    }
    tree.remove(out, &place.path())?;
    let day = place.folder();
    let month = format!("log/{:04}/{:02}", place.year, place.month);
    let year = format!("log/{:04}", place.year);
    for folder in [day, month, year] {
        if open.is_some_and(|open| open.on_path(&folder)) {
            break;
        }
        if tree.remove_folder(out, &folder)? == Removal::NotEmpty {
            break;
        }
        tracing::debug!(target: TARGET, %folder, "an empty folder of the log is removed");
    }
    Ok(())
}

/// Remove each empty folder of `log/` by form 5, each day folder before its month and each month
/// before its year, at each turn of the prune. A folder on the path of `open`, and a folder whose
/// name is no year, month or date of its month, are never touched. The folders that went.
///
/// # Errors
///
/// The step of the durable layer that failed, or the list of a folder that failed.
pub fn remove_empty_folders(
    tree: &Tree,
    out: &BackupsOut,
    open: Option<Place>,
) -> Result<usize, DurableError> {
    let mut removed = 0;
    let mut remove = |folder: &str| -> Result<bool, DurableError> {
        if open.is_some_and(|open| open.on_path(folder)) {
            return Ok(false);
        }
        let gone = tree.remove_folder(out, folder)? == Removal::Removed;
        if gone {
            removed += 1;
            tracing::debug!(target: TARGET, %folder, "an empty folder of the log is removed");
        }
        Ok(gone)
    };
    for year_name in folders_of(tree, "log", |name| year_of(name).is_some())? {
        let year = format!("log/{year_name}");
        let months = folders_of(tree, &year, |name| {
            two_digits(name).is_some_and(|month| (1..=12).contains(&month))
        })?;
        for month_name in months {
            let month = format!("{year}/{month_name}");
            // A day folder names a date of its month: `30` in `02` is no folder of the store.
            let date = |day: &str| {
                let (Some(year), Some(month), Some(day)) = (
                    year_of(&year_name),
                    two_digits(&month_name),
                    two_digits(day),
                ) else {
                    return false;
                };
                tadoru_core::retry::days_from_civil(year.into(), month.into(), day.into()).is_some()
            };
            let days = folders_of(tree, &month, date)?;
            for day in days {
                remove(&format!("{month}/{day}"))?;
            }
            remove(&month)?;
        }
        remove(&year)?;
    }
    Ok(removed)
}

/// The names of the folders in `folder`, below the root of the tree, that `shaped` takes, in their
/// order. None where `folder` is missing.
fn folders_of(
    tree: &Tree,
    folder: &str,
    shaped: impl Fn(&str) -> bool,
) -> Result<Vec<String>, DurableError> {
    let listed = super::files::list(tree, folder)?;
    let mut names: Vec<String> = listed
        .into_iter()
        .filter(|(name, kind)| *kind == super::files::FolderEntry::Folder && shaped(name))
        .map(|(name, _)| name)
        .collect();
    names.sort_unstable();
    Ok(names)
}

/// The folder of the files that the store set aside.
pub const SET_ASIDE: &str = "set-aside";

/// The most files that `set-aside/` holds. Past them, a segment with no valid frame stays in
/// `log/`.
pub const SET_ASIDE_FILES: usize = 16;

/// The most bytes that the files of `set-aside/` take, for a log of `log_bytes`: an eighth.
#[must_use]
pub const fn set_aside_bytes(log_bytes: u64) -> u64 {
    log_bytes / 8
}

/// The least half of the log in memory holds the reserve of the account, two segments of rows,
/// and the bytes of `set-aside/`.
const LEAST_LOG: u64 = crate::place::Room::LEAST_IN_MEMORY as u64 * (1 << 20) / 2;
const _: () = assert!(
    7 * super::segment_bytes(0) + set_aside_bytes(LEAST_LOG) <= LEAST_LOG,
    "the least half of the log in memory holds its reserve, two segments and set-aside/"
);

/// The UTC second of `now`, in milliseconds since the Unix epoch, as `YYYYMMDDTHHMMSSZ`.
#[must_use]
pub fn stamp(now: i64) -> String {
    let seconds = now.div_euclid(1_000);
    let days = seconds.div_euclid(86_400);
    let second = seconds.rem_euclid(86_400);
    let (year, month, day) = tadoru_core::retry::civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

/// The name in `set-aside/` of the segment at `path` set aside at `now`: its whole path with each
/// `/` as `-`, then `.damaged-` and the second. The `n`th name, from 1, adds `.n` past the first.
fn aside_name(path: &str, now: i64, n: usize) -> String {
    let base = format!(
        "{SET_ASIDE}/{}.damaged-{}",
        path.replace('/', "-"),
        stamp(now)
    );
    match n {
        1 => base,
        n => format!("{base}.{n}"),
    }
}

/// The number of files in `set-aside/` that a set aside of a segment named: a name of `log/` with
/// each `/` as `-`, and `.damaged-` in it. Each is a segment that the log held before, so it is
/// evidence of the log past the start that moved it. Nothing where the folder is missing. A list
/// that fails, as of a link, a file or a folder that the layer does not trust, warns and counts
/// one: what the folder holds is not known, so the start takes it as evidence.
///
/// # Errors
///
/// Only [`DurableError::Stopped`]: a tree that stopped fails the start.
pub fn segments_aside(tree: &Tree) -> Result<u64, DurableError> {
    let prefix = format!("{}-", retention::LOG);
    let listed = match super::files::list(tree, SET_ASIDE) {
        Ok(listed) => listed,
        Err(error) => {
            tree.live()?;
            tracing::warn!(target: TARGET, %error, "set-aside/ of the query log does not list, so the start takes it as evidence of an earlier log");
            return Ok(1);
        }
    };
    let count = listed
        .iter()
        .filter(|(name, kind)| {
            *kind == super::files::FolderEntry::File
                && name.starts_with(&prefix)
                && name.contains(".damaged-")
        })
        .count();
    Ok(u64::try_from(count).unwrap_or(u64::MAX))
}

/// The file that a set aside moves: its identity and the bytes that it takes.
#[derive(Debug, Clone, Copy)]
pub struct Source {
    pub identity: (u64, u64),
    pub bytes: u64,
}

impl Source {
    /// The source of the file of `stat`. It takes the larger of its size and its blocks.
    #[must_use]
    pub fn of(stat: &rustix::fs::Stat) -> Self {
        Self {
            identity: retention::identity(stat),
            bytes: taken(stat),
        }
    }
}

/// The bytes that the file of `stat` takes: the larger of its size and its blocks.
fn taken(stat: &rustix::fs::Stat) -> u64 {
    u64::try_from(stat.st_size)
        .unwrap_or(0)
        .max(retention::blocks(stat))
}

/// What a set aside does with the file: a segment leaves `log/` by form 5, and a month file takes
/// a second name in `set-aside/` alone, so that its repair can replace the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Move,
    Link,
}

/// Set aside the segment at `path`, the file `source`, into `set-aside/` by form 5, under the hold
/// `out`. `bytes` is the bound of the bytes of `set-aside/`, where the log has an account.
///
/// Where `set-aside/` holds a name of the same file, as after a cut between the link and the
/// unlink, the move ends at that name. Else at [`SET_ASIDE_FILES`] files, or past `bytes`, the file
/// stays. Else it takes the name of [`aside_name`], or the next of `.2` to `.16` where a name is
/// taken. `sink` takes the act before the link, and then its end. A step that fails and leaves the
/// tree live keeps the file in `log/`, with the reason, and one warning names it.
///
/// # Errors
///
/// Only [`DurableError::Stopped`]: a tree that stopped, also one that a failed sync of this move
/// stopped, fails the start. The file can then have both names, and the next start ends the move.
pub fn set_aside(
    tree: &Tree,
    out: &BackupsOut,
    path: &str,
    source: Source,
    now: i64,
    bytes: Option<u64>,
    sink: &Damaged,
) -> Result<Aside, DurableError> {
    aside(tree, out, (path, source), now, bytes, sink, Act::Move)
}

/// Give the month file at `path`, the file `source`, a second name in `set-aside/` by
/// [`Tree::link_aside`], under the hold `out`, by the bounds and the names of [`set_aside`]. The
/// file keeps its name, for its repair. Where `set-aside/` holds a name of the same file, the link
/// ends at that name.
///
/// # Errors
///
/// As [`set_aside`]: only [`DurableError::Stopped`].
pub fn link_aside(
    tree: &Tree,
    out: &BackupsOut,
    path: &str,
    source: Source,
    now: i64,
    bytes: Option<u64>,
    sink: &Damaged,
) -> Result<Aside, DurableError> {
    aside(tree, out, (path, source), now, bytes, sink, Act::Link)
}

fn aside(
    tree: &Tree,
    out: &BackupsOut,
    (path, source): (&str, Source),
    now: i64,
    bytes: Option<u64>,
    sink: &Damaged,
    act: Act,
) -> Result<Aside, DurableError> {
    let aside = match move_aside(tree, out, (path, source), now, bytes, sink, act) {
        Err((error, to)) => {
            // A tree that stopped fails the start, also one that a sync of this move stopped
            // after the link: the move is not done.
            tree.live()?;
            Aside {
                path: path.to_owned(),
                to,
                stayed: Some(Stayed::Failed(error.to_string())),
            }
        }
        Ok(aside) => aside,
    };
    match (act, &aside.to, &aside.stayed) {
        (Act::Move, Some(to), None) => {
            tracing::warn!(target: TARGET, segment = %path, to = %to, "a segment of the query log with no valid frame is set aside");
        }
        (Act::Move, to, stayed) => {
            tracing::warn!(target: TARGET, segment = %path, to = ?to, why = ?stayed, "a segment of the query log with no valid frame stays in log/");
        }
        (Act::Link, Some(to), None) => {
            tracing::warn!(target: TARGET, file = %path, to = %to, "a month file of the rollups with no valid frame is set aside");
        }
        (Act::Link, to, stayed) => {
            tracing::warn!(target: TARGET, file = %path, to = ?to, why = ?stayed, "a month file of the rollups with no valid frame is not set aside, and keeps its bytes until a write of its month");
        }
    }
    sink.aside(aside.clone());
    Ok(aside)
}

/// The steps of [`set_aside`] and [`link_aside`]. An error comes with the name that the act
/// tried, where it tried one: the file can have both names.
fn move_aside(
    tree: &Tree,
    out: &BackupsOut,
    (path, source): (&str, Source),
    now: i64,
    bytes: Option<u64>,
    sink: &Damaged,
    act: Act,
) -> Result<Aside, (DurableError, Option<String>)> {
    let stayed = |stayed, to: Option<String>| Aside {
        path: path.to_owned(),
        to,
        stayed: Some(stayed),
    };
    // Each file of `set-aside/` once, by its identity.
    let mut files = BTreeMap::new();
    let mut same = None;
    let listed = super::files::stat_files(tree, SET_ASIDE).map_err(|error| (error, None))?;
    for (name, stat) in listed {
        let identity = retention::identity(&stat);
        if identity == source.identity {
            same.get_or_insert(name);
        }
        files.entry(identity).or_insert_with(|| taken(&stat));
    }
    let names: Vec<String> = match same {
        Some(name) => vec![name],
        None if files.len() >= SET_ASIDE_FILES => return Ok(stayed(Stayed::Full, None)),
        None if bytes.is_some_and(|bound| {
            files.values().sum::<u64>().saturating_add(source.bytes) > bound
        }) =>
        {
            return Ok(stayed(Stayed::Bytes, None));
        }
        None => (1..=SET_ASIDE_FILES)
            .map(|n| aside_name(path, now, n))
            .collect(),
    };
    for to in names {
        sink.aside(stayed(Stayed::Unfinished, Some(to.clone())));
        let done = match act {
            Act::Move => tree.set_aside(out, path, &to),
            Act::Link => tree.link_aside(out, path, &to),
        };
        match done {
            Ok(SetAside::Moved) => {
                return Ok(Aside {
                    path: path.to_owned(),
                    to: Some(to),
                    stayed: None,
                });
            }
            Ok(SetAside::Taken) => {}
            Err(error) => return Err((error, Some(to))),
        }
    }
    Ok(stayed(Stayed::Names, None))
}
