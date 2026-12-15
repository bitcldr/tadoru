//! The month files of the rollups: `rollups/YYYY-MM.rollup`, one for each UTC month, a sequence of
//! frames of the magic `TQR1`: the seals of the hours, the daily lists of the days, and the marks
//! of the days and of the month that are not exact.
//!
//! A month file takes appends of whole frames alone. The writer keeps `durable_end`, the end of
//! the last frame that a sync covered, and `written_end`, the end of the last frame that it wrote.
//! A write that fails is cut back to `written_end`. A sync that fails is cut back to
//! `durable_end`, the frames since then are written again from memory, and synced again. A step of
//! that which fails leaves the file broken: it takes no more writes until a restart.
//!
//! A start never cuts a month file. A torn tail can be a mark that damage made look torn, so the
//! start writes the file again by form 2: its valid frames, and a mark of the whole month in place
//! of the tail. The marks of its days go, as the mark of the month says the same of each day. A
//! frame that does not read can be a mark too, so a file with one is not exact in any of its days.
//! A file with a frame of a later version takes no write.
//!
//! A file with no valid frame whose bytes do not read as a cut is damage: before it writes the file
//! again, the start gives it a second name in `set-aside/`, so its bytes stay. Where that link
//! does not happen, the start leaves the file as it is, and the open of its month writes it again
//! as any torn file, with no copy of its bytes.
//!
//! A start that meets a hole, where retention deleted frames that only a lost seal covered, can
//! also find a month with no file where a fault deleted the file whole, and its marks with it.
//! It makes that file again by form 2 with one mark of its month alone, before any seal.

use std::collections::BTreeSet;

use crate::durable::{Appending, BackupsOut, DurableError, Tree};
use crate::frame::{
    self, After, Before, Body, Budget, Kind, Magic, Mark, Position, Seal, State, Unwritable,
};
use crate::segment::{
    self, Aside, Damaged, FileEntry, Reading, SegmentError, Source, Stayed, list_files,
};

use super::DAY_MS;
use super::lists::OwnedLists;
use super::room::MonthRoom;

/// The folder of the month files, below the root of the store.
pub const FOLDER: &str = "rollups";

/// The most ranges of frames that do not read that the read of one month file keeps.
pub const DAMAGED_KEPT: usize = 16;

/// Why a step of a month file did not end.
#[derive(Debug, thiserror::Error)]
pub enum MonthError {
    #[error(transparent)]
    Durable(#[from] DurableError),
    #[error("the frame cannot be written: {0}")]
    Unwritable(#[from] Unwritable),
    #[error(transparent)]
    Read(#[from] SegmentError),
    #[error("{0} takes no more writes after a step that failed and its repair")]
    Broken(String),
    #[error("{0} takes no write: {1}")]
    Kept(String, &'static str),
    /// The hold of the backups out of the store did not take.
    #[error("the backups of the store: {0}")]
    Backups(String),
    /// In memory, the write of `need` octets more does not fit the half of the room, `half`
    /// octets, for the month files of the rollups. Nothing was written.
    #[error(
        "{path} takes no write: the month files of the rollups need {need} octets more, past \
         the {half} octets of their half of telemetry_memory_mib"
    )]
    NoRoom { path: String, need: u64, half: u64 },
}

impl MonthError {
    /// Whether the step failed as the file system had no room, or the quota of the store ran
    /// out.
    #[must_use]
    pub fn no_space(&self) -> bool {
        let errno = |error: &std::io::Error| {
            error.raw_os_error().is_some_and(|code| {
                code == rustix::io::Errno::NOSPC.raw_os_error()
                    || code == rustix::io::Errno::DQUOT.raw_os_error()
            })
        };
        match self {
            Self::Durable(DurableError::Failed { source, .. }) => errno(source),
            Self::NoRoom { .. } => true,
            _ => false,
        }
    }
}

/// The year and the month of the UTC day of `at`, in milliseconds since the Unix epoch.
#[must_use]
pub fn month_of(at: i64) -> (i32, u8) {
    let (year, month, _) = tadoru_core::retry::civil_from_days(at.div_euclid(DAY_MS));
    (
        i32::try_from(year).unwrap_or(i32::MAX),
        u8::try_from(month).unwrap_or(1),
    )
}

/// The path of the month file of `year` and `month`, below the root of the store.
#[must_use]
pub fn month_path(year: i32, month: u8) -> String {
    format!("{FOLDER}/{year:04}-{month:02}.rollup")
}

/// The year and the month that the name of a month file says, in its one written form.
#[must_use]
pub fn parse_month(name: &str) -> Option<(i32, u8)> {
    let stem = name.strip_suffix(".rollup")?;
    let (year, month) = stem.split_once('-')?;
    let digits = |text: &str, count: usize| {
        (text.len() == count && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse::<u32>().ok())
            .flatten()
    };
    let (year, month) = (digits(year, 4)?, digits(month, 2)?);
    let month = u8::try_from(month)
        .ok()
        .filter(|month| (1..=12).contains(month))?;
    let year = i32::try_from(year).ok().filter(|year| *year >= 1970)?;
    Some((year, month))
}

/// The start of the first day of `year` and `month`, and of the month after it.
#[must_use]
pub fn month_days(year: i32, month: u8) -> (i64, i64) {
    let day = |year: i32, month: u8| {
        tadoru_core::retry::days_from_civil(year.into(), month.into(), 1)
            .map_or(i64::MIN, |days| days.saturating_mul(DAY_MS))
    };
    let (next_year, next_month) = match month {
        12 => (year.saturating_add(1), 1),
        month => (year, month + 1),
    };
    (day(year, month), day(next_year, next_month))
}

/// A daily list that a month file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyRead {
    pub number: u32,
    pub day: i64,
    pub missing: u32,
    pub named: [u32; 3],
    /// The first hour of the store that the frame holds: the start reads it.
    pub origin: Option<i64>,
    pub lists: OwnedLists,
}

/// The key of a seal in the order of the log: the position that it covers, a seal that covers none
/// first, then the end of its hours, an early seal of an hour before its close, then its first
/// hour. A seal that a crash made the writer write twice has the key of the first: the same hours
/// at the same position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SealKey {
    pub covers: Option<Position>,
    pub end: i64,
    pub ordinary: bool,
    pub hour: i64,
}

impl SealKey {
    #[must_use]
    pub fn of(seal: &Seal) -> Self {
        SealSummary::of(seal).key()
    }
}

/// What a start keeps of a seal: its hours, whether it is early, whether it counts a question,
/// the first hour of the store that it repeats, the position that it covers and the frame of its
/// hourly lists. Nothing else of a seal is read at a start, and the summaries of five years of
/// seals stay in memory through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealSummary {
    pub hour: i64,
    pub hours: u32,
    pub early: bool,
    /// The seal counts a question: its count of questions is more than 0.
    pub asked: bool,
    pub origin: Option<i64>,
    pub covers: Option<Position>,
    pub lists: Option<Position>,
}

// A start keeps one summary for each seal of the month files, so this holds its size, the figure
// of the bound of the memory of a start.
const _: () = assert!(size_of::<SealSummary>() == 80);

impl SealSummary {
    #[must_use]
    pub const fn of(seal: &Seal) -> Self {
        Self {
            hour: seal.hour,
            hours: seal.hours,
            early: seal.early,
            asked: seal.counters.queries > 0,
            origin: seal.origin,
            covers: seal.covers,
            lists: seal.lists,
        }
    }

    /// The end of its hours.
    fn end(&self) -> i64 {
        self.hour
            .saturating_add(i64::from(self.hours).saturating_mul(super::HOUR_MS))
    }

    /// The key of the seal in the order of the log.
    #[must_use]
    pub fn key(&self) -> SealKey {
        SealKey {
            covers: self.covers,
            end: self.end(),
            ordinary: !self.early,
            hour: self.hour,
        }
    }

    /// The open hour after the seal: the hour after its hours, or its own hour where it is early,
    /// as an early seal leaves its hour open.
    #[must_use]
    pub fn open_after(&self) -> i64 {
        match self.early {
            true => self.hour,
            false => self.end(),
        }
    }
}

/// What the read of a month file found.
#[derive(Debug)]
pub struct MonthRead {
    pub path: String,
    pub year: i32,
    pub month: u8,
    /// Each valid seal, with its number, in the order of the file. A read for a start keeps
    /// none: it keeps only their summaries.
    pub seals: Vec<(u32, Seal)>,
    /// The summary of each valid seal, in the order of the file, in either read.
    pub summaries: Vec<SealSummary>,
    pub daily: Vec<DailyRead>,
    /// The days that a mark says are not exact, and whether a mark says it of the whole month.
    pub marked_days: BTreeSet<i64>,
    pub month_marked: bool,
    /// A frame between valid frames does not read, or is no frame of a month file.
    pub damaged: bool,
    /// The file ends in a torn tail.
    pub torn: bool,
    /// The torn tail reads as a cut: an append that the power cut, as `frame::state` reads it.
    pub cut: bool,
    /// The place and the end of each frame that does not read and is no cut, in the order of
    /// the file, [`DAMAGED_KEPT`] at most.
    pub damaged_at: Vec<(u64, u64)>,
    /// The file holds a frame of a later version.
    pub later: bool,
    /// The budget of the scan ran out: nothing past that place is known.
    pub unknown: bool,
    /// The number after the largest number of a valid frame.
    pub next_number: u32,
    /// The bytes that the corrections of the seals of each day add to their frames, by the day of
    /// the hour of each seal.
    pub correction_bytes: std::collections::BTreeMap<i64, usize>,
    /// The bytes of the file, and the place and length of each valid frame of a month file. A
    /// read for a start keeps them only where the file needs a repair.
    bytes: Vec<u8>,
    frames: Vec<(usize, usize, Kind, u32)>,
}

impl MonthRead {
    /// Whether no day of the month is exact by this file: a mark of the month, a frame that does
    /// not read, which can be a mark, or a torn tail.
    #[must_use]
    pub const fn month_not_exact(&self) -> bool {
        self.month_marked || self.damaged || self.torn || self.unknown
    }

    /// Whether the day that starts at `day` is not exact by this file.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn day_not_exact(&self, day: i64) -> bool {
        self.month_not_exact() || self.marked_days.contains(&day)
    }

    /// Whether the file holds no valid frame, and its bytes do not read as a cut: damage, which a
    /// start sets aside before it writes the file again.
    #[must_use]
    pub const fn no_valid_frame(&self) -> bool {
        self.torn && !self.cut && self.next_number == 0
    }

    /// Whether a start writes the file again: it ends in a torn tail, and holds no frame of a
    /// later version.
    #[must_use]
    pub const fn needs_repair(&self) -> bool {
        self.torn && !self.later && !self.unknown
    }

    /// The bytes of the file and the frames that the read keeps.
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> usize {
        self.bytes.len() + self.frames.len()
    }

    /// The end of the last valid frame of the file, where the read kept its frames: a torn tail
    /// or damage past it is not counted.
    #[must_use]
    pub(super) fn valid_end(&self) -> u64 {
        self.frames
            .iter()
            .map(|(at, len, _, _)| (*at + *len) as u64)
            .max()
            .unwrap_or(0)
    }

    /// Each valid frame of the file, in its order: its bytes and its kind. Empty where the read
    /// kept no bytes.
    pub(crate) fn valid_frames(&self) -> impl Iterator<Item = (&[u8], Kind)> {
        self.frames
            .iter()
            .filter_map(|(at, len, kind, _)| Some((self.bytes.get(*at..*at + *len)?, *kind)))
    }

    /// The place and the number of the valid frame of the file whose bytes are `bytes`, where it
    /// holds one: the last one, as a write that is tried again writes the same frame.
    #[must_use]
    pub fn frame_of(&self, bytes: &[u8]) -> Option<(u64, u32)> {
        self.frames
            .iter()
            .rev()
            .find(|(at, len, _, _)| self.bytes.get(*at..*at + *len) == Some(bytes))
            .map(|(at, _, _, number)| (*at as u64, *number))
    }
}

/// Read the month file of `year` and `month` of `tree`. `None` where it is missing.
///
/// # Errors
///
/// A folder or a file that the layer does not trust, or a read that failed.
pub fn read_month(tree: &Tree, year: i32, month: u8) -> Result<Option<MonthRead>, MonthError> {
    read_month_as(tree, year, month, false)
}

/// Read the month file of `year` and `month` of `tree`, as [`read_month`] does. Where `summary`,
/// the read keeps only what a start uses: a [`SealSummary`] of each seal and no seal, the bytes of
/// the corrections of each day, the days of the daily lists with no lists, and the bytes of the
/// file only where it needs a repair.
fn read_month_as(
    tree: &Tree,
    year: i32,
    month: u8,
    summary: bool,
) -> Result<Option<MonthRead>, MonthError> {
    let path = month_path(year, month);
    let Some(reading) = Reading::open(tree, &path)? else {
        return Ok(None);
    };
    let bytes = reading.all()?;
    let mut read = MonthRead {
        path,
        year,
        month,
        seals: Vec::new(),
        summaries: Vec::new(),
        daily: Vec::new(),
        marked_days: BTreeSet::new(),
        month_marked: false,
        damaged: false,
        torn: false,
        cut: false,
        damaged_at: Vec::new(),
        later: false,
        unknown: false,
        next_number: 0,
        correction_bytes: std::collections::BTreeMap::new(),
        bytes: Vec::new(),
        frames: Vec::new(),
    };
    scan(&bytes, &mut read, summary);
    if summary {
        read.summaries.shrink_to_fit();
    }
    if summary && !read.needs_repair() {
        read.frames = Vec::new();
    } else {
        read.bytes = bytes;
    }
    Ok(Some(read))
}

/// Read the frames of `file` into `read`, by the rules of the scan of a segment.
fn scan(file: &[u8], read: &mut MonthRead, summary: bool) {
    let mut budget = Budget::of_file(file);
    let mut before = Before::default();
    let mut at = 0;
    while at < file.len() {
        let mut unpacked = Vec::new();
        match frame::state(file, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, body } => {
                before.number = Some(header.number);
                read.next_number = header.number.saturating_add(1);
                let len = header.frame_len();
                match (header.kind.magic(), body) {
                    (Magic::Rollups, body) => {
                        read.frames.push((at, len, header.kind, header.number));
                        take(read, header.number, body, summary);
                    }
                    // A frame of the log has no place here.
                    (Magic::Log | Magic::Job, _) => read.damaged = true,
                }
                at += len;
            }
            State::Unsupported(_) => {
                read.later = true;
                return;
            }
            State::Corrupt {
                after: After::Frame(next),
                ..
            } => {
                read.damaged = true;
                keep_damaged(read, at, next);
                at = next;
            }
            State::Corrupt {
                after: After::Unknown,
                ..
            } => {
                read.unknown = true;
                return;
            }
            State::TornTail => {
                read.torn = true;
                read.cut = true;
                return;
            }
            State::Corrupt {
                after: After::Nothing,
                ..
            } => {
                read.torn = true;
                keep_damaged(read, at, file.len());
                return;
            }
        }
    }
}

/// Keep the range from `at` to `end` of a frame that does not read, within [`DAMAGED_KEPT`].
fn keep_damaged(read: &mut MonthRead, at: usize, end: usize) {
    if read.damaged_at.len() < DAMAGED_KEPT {
        read.damaged_at.push((at as u64, end as u64));
    }
}

/// Keep what a valid frame of a month file says, or only what a start uses where `summary`: of a
/// seal, its summary and the bytes of its corrections.
fn take(read: &mut MonthRead, number: u32, body: Body<'_>, summary: bool) {
    match body {
        Body::Seal(seal) => {
            if !seal.corrections.is_empty() {
                *read
                    .correction_bytes
                    .entry(seal.hour.div_euclid(DAY_MS) * DAY_MS)
                    .or_default() += corrections_len(&seal);
            }
            read.summaries.push(SealSummary::of(&seal));
            if !summary {
                read.seals.push((number, *seal));
            }
        }
        Body::DailyLists(lists) => read.daily.push(DailyRead {
            number,
            day: lists.day,
            missing: lists.missing,
            named: lists.named,
            origin: lists.origin,
            lists: match summary {
                true => OwnedLists::default(),
                false => OwnedLists::of(&lists.lists),
            },
        }),
        Body::Mark(Mark::Day(day)) => {
            read.marked_days.insert(day);
        }
        Body::Mark(Mark::Month { year, month }) => {
            read.month_marked |= (year, month) == (read.year, read.month);
        }
        _ => read.damaged = true,
    }
}

/// The bytes that the corrections of `seal` add to its frame.
#[must_use]
pub fn corrections_len(seal: &Seal) -> usize {
    let len =
        |seal: Seal| frame::write(0, &Body::Seal(Box::new(seal))).map_or(0, |bytes| bytes.len());
    let bare = Seal {
        corrections: Vec::new(),
        ..seal.clone()
    };
    len(seal.clone()).saturating_sub(len(bare))
}

/// Write the month file of `read` again by form 2, under `out`: each valid frame at its number,
/// but for the marks of its days, then one mark of the whole month, where it holds none. So a
/// torn tail leaves the month not exact, and repeated repairs keep one mark of the month.
///
/// # Errors
///
/// A file of a later version, or a step of the rewrite that failed. The old file stays until
/// the rename.
pub fn repair(
    tree: &Tree,
    out: &BackupsOut,
    read: &MonthRead,
    room: Option<&MonthRoom>,
) -> Result<(), MonthError> {
    if read.later || read.unknown {
        return Err(MonthError::Kept(
            read.path.clone(),
            "it holds frames that this build does not know",
        ));
    }
    if let Some(room) = room {
        rewrite_room(tree, room, &read.path, read.valid_end())?;
    }
    let mut rewrite = tree.rewrite(&read.path)?;
    let mut month_mark = false;
    for (at, len, kind, _) in &read.frames {
        let bytes = &read.bytes[*at..*at + *len];
        if *kind == Kind::Mark {
            let mut unpacked = Vec::new();
            match frame::read(bytes, 0, Before::default(), &mut unpacked) {
                Ok(frame::Read::Valid {
                    body: Body::Mark(Mark::Month { .. }),
                    ..
                }) if !month_mark => month_mark = true,
                _ => continue,
            }
        }
        rewrite.write(bytes)?;
    }
    if !month_mark {
        let mark = Body::Mark(Mark::Month {
            year: read.year,
            month: read.month,
        });
        rewrite.write(&frame::write(read.next_number, &mark)?)?;
    }
    if let Some(room) = room {
        room.retire(tree, &read.path)?;
    }
    rewrite.finish(out)?;
    Ok(())
}

/// Make the month file of `month` again, which is not on the disk, by form 2 under `out`: one mark
/// of the whole month alone. A fault deleted the file, and its marks of days that miss counts with
/// it, so no day of the month is exact. A file that stands is left as it is: an earlier try made
/// it, as the rename of form 2 makes the file whole or not at all.
///
/// # Errors
///
/// A step of the write that failed, or no room for it in memory mode.
pub fn mark_lost(
    tree: &Tree,
    out: &BackupsOut,
    month: (i32, u8),
    room: Option<&MonthRoom>,
) -> Result<(), MonthError> {
    let path = month_path(month.0, month.1);
    if super::room::stat_of(tree, &path)?.is_some() {
        return Ok(());
    }
    if let Some(room) = room {
        rewrite_room(tree, room, &path, 0)?;
    }
    tree.make_folders(FOLDER)?;
    let mut rewrite = tree.rewrite(&path)?;
    let mark = Body::Mark(Mark::Month {
        year: month.0,
        month: month.1,
    });
    rewrite.write(&frame::write(0, &mark)?)?;
    rewrite.finish(out)?;
    Ok(())
}

/// The check of the room of a rewrite of the month file at `path` whose valid frames end at
/// `valid` in memory mode, `U - S(name) + c <= H`, and the place of its charge c for its `.new`,
/// in place of a charge that stands. A retry of the same name takes the charge over.
///
/// # Errors
///
/// [`MonthError::NoRoom`] where it does not fit, or a measure that failed.
pub(crate) fn rewrite_room(
    tree: &Tree,
    room: &MonthRoom,
    path: &str,
    valid: u64,
) -> Result<(), MonthError> {
    let measure = room.measure(tree)?;
    let charge = room.rewrite_charge(valid);
    room.rewrite_fits(path, &measure, charge)?;
    room.charge(path, charge);
    Ok(())
}

/// Set aside each month file of `months` with no valid frame, under the hold `out`, at `now`: a
/// second name in `set-aside/` by [`segment::link_aside`], with its bounds and its names, then a
/// write of the file again by [`repair`], and a read of it again into `months`. Where the link does
/// not happen, the file keeps its bytes and its read, and `sink` holds the reason. With no `copy`,
/// as in a start while a job of a redaction is in work, no file goes to `set-aside/`: the job
/// empties that folder only in its step 1, and its purge can still grow after it, so a copy there
/// could keep the values that it purges. Each file is then written again with no copy, and `sink`
/// says why. A repair that fails leaves the file and its read as they were, with a warning: the
/// next open of its month, or the next start, writes it again.
///
/// # Errors
///
/// A tree that stopped, or a read again that failed.
pub fn set_aside_unreadable(
    tree: &Tree,
    out: &BackupsOut,
    room: Option<&MonthRoom>,
    months: &mut Months,
    now: i64,
    copy: bool,
    sink: &Damaged,
) -> Result<(), MonthError> {
    let bytes = tree
        .account()
        .map(|account| segment::set_aside_bytes(account.policy().limit));
    for file in &mut months.files {
        if !file.no_valid_frame() {
            continue;
        }
        match copy {
            true => {
                if !link_unreadable(tree, out, file, (now, bytes), sink)? {
                    continue;
                }
            }
            false => sink.aside(Aside {
                path: file.path.clone(),
                to: None,
                stayed: Some(Stayed::Failed(NO_COPY.to_owned())),
            }),
        }
        if let Err(error) = repair(tree, out, file, room) {
            tree.live()?;
            tracing::warn!(target: TARGET, file = %file.path, %error, "a month file of the rollups with no valid frame is not written again yet");
            continue;
        }
        match copy {
            true => {
                tracing::info!(target: TARGET, file = %file.path, "a month file of the rollups that is set aside is written again with a mark of its month");
            }
            false => {
                tracing::warn!(target: TARGET, file = %file.path, "a month file of the rollups with no valid frame is written again with a mark of its month and no copy, as a redaction is in progress");
            }
        }
        if let Some(again) = read_month_as(tree, file.year, file.month, true)? {
            *file = again;
        }
    }
    Ok(())
}

/// The reason in the sink of a month file that a start writes again with no copy.
pub(crate) const NO_COPY: &str = "a redaction is in progress, so no copy is kept";

/// Give the month file of `file` its second name in `set-aside/`, at `now` and within `bytes`.
/// Whether it has that name: where it does not, the sink holds the reason.
fn link_unreadable(
    tree: &Tree,
    out: &BackupsOut,
    file: &MonthRead,
    (now, bytes): (i64, Option<u64>),
    sink: &Damaged,
) -> Result<bool, MonthError> {
    let stat = match Reading::open(tree, &file.path) {
        Ok(Some(reading)) => reading.fstat().map(Some),
        Ok(None) => Ok(None),
        Err(error) => Err(SegmentError::from(error)),
    };
    let source = match stat {
        Ok(Some(stat)) => Source::of(&stat),
        Ok(None) => return Ok(false),
        Err(error) => {
            tracing::warn!(target: TARGET, file = %file.path, %error, "a month file of the rollups with no valid frame is not set aside, as its stat failed");
            sink.aside(Aside {
                path: file.path.clone(),
                to: None,
                stayed: Some(Stayed::Failed(error.to_string())),
            });
            return Ok(false);
        }
    };
    Ok(segment::link_aside(tree, out, &file.path, source, now, bytes, sink)?.moved())
}

/// A month file that takes appends.
#[derive(Debug)]
pub struct MonthFile {
    path: String,
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    year: i32,
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    month: u8,
    file: Appending,
    durable_end: u64,
    written_end: u64,
    next_number: u32,
    /// The frames since the last sync, for a repair of a sync that failed.
    unsynced: Vec<Vec<u8>>,
    /// The last frame whose write was tried and that no sync covers, where the file can hold it.
    doubt: Option<Vec<u8>>,
    broken: bool,
    marked_days: BTreeSet<i64>,
    month_marked: bool,
    /// The days whose daily lists the file holds.
    daily_days: BTreeSet<i64>,
}

impl MonthFile {
    /// The month file of `year` and `month`, as `read` found it, or a new one where it is missing.
    /// A new file is made by form 4.
    ///
    /// # Errors
    ///
    /// A file that a start must write again first, a file of a later version, or a step that
    /// failed.
    pub fn open(
        tree: &Tree,
        year: i32,
        month: u8,
        read: Option<&MonthRead>,
    ) -> Result<Self, MonthError> {
        let path = month_path(year, month);
        let (file, end, next_number, marked_days, month_marked, daily_days) = match read {
            None => (
                tree.create(&path)?,
                0,
                0,
                BTreeSet::new(),
                false,
                BTreeSet::new(),
            ),
            Some(read) if read.later || read.unknown || read.torn => {
                return Err(MonthError::Kept(
                    path,
                    "it holds frames that do not read at its end",
                ));
            }
            Some(read) => (
                tree.reopen(&path)?,
                read.bytes.len() as u64,
                read.next_number,
                read.marked_days.clone(),
                read.month_not_exact(),
                read.daily.iter().map(|daily| daily.day).collect(),
            ),
        };
        Ok(Self {
            path,
            year,
            month,
            file,
            durable_end: end,
            written_end: end,
            next_number,
            unsynced: Vec::new(),
            doubt: None,
            broken: false,
            marked_days,
            month_marked,
            daily_days,
        })
    }

    /// The year and the month of the file.
    #[must_use]
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    pub const fn month(&self) -> (i32, u8) {
        (self.year, self.month)
    }

    #[must_use]
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub const fn durable_end(&self) -> u64 {
        self.durable_end
    }

    #[must_use]
    pub const fn written_end(&self) -> u64 {
        self.written_end
    }

    /// The number of the next frame: 0 where the file holds no valid frame.
    #[must_use]
    pub const fn next_number(&self) -> u32 {
        self.next_number
    }

    /// Whether the day that starts at `day` takes a mark: it has none, and the month has none.
    #[must_use]
    pub fn takes_mark(&self, day: i64) -> bool {
        !self.month_marked && !self.marked_days.contains(&day)
    }

    /// Whether the file holds the daily lists of the day that starts at `day`.
    #[must_use]
    pub fn holds_daily(&self, day: i64) -> bool {
        self.daily_days.contains(&day)
    }

    /// Append `body` as the next frame. A write that fails is cut back, and the file takes the
    /// frame again later. The number of the frame.
    ///
    /// # Errors
    ///
    /// A body that cannot be written, a write that failed, or a broken file.
    pub fn append(&mut self, body: &Body<'_>) -> Result<u32, MonthError> {
        if self.broken {
            return Err(MonthError::Broken(self.path.clone()));
        }
        let number = self.next_number;
        let frame = frame::write(number, body)?;
        self.doubt = Some(frame.clone());
        if let Err(error) = self.file.write_at(self.written_end, &frame) {
            match self.file.cut(self.written_end) {
                Ok(()) => self.doubt = None,
                Err(_) => self.broken = true,
            }
            return Err(error.into());
        }
        self.written_end += frame.len() as u64;
        self.next_number += 1;
        self.unsynced.push(frame);
        if let Body::Mark(Mark::Day(day)) = body {
            self.marked_days.insert(*day);
        }
        if let Body::Mark(Mark::Month { .. }) = body {
            self.month_marked = true;
        }
        if let Body::DailyLists(lists) = body {
            self.daily_days.insert(lists.day);
        }
        Ok(number)
    }

    /// Put the frames since the last sync on the disk. A sync that fails is cut back to the last
    /// sync, and its frames are written again and synced once more.
    ///
    /// # Errors
    ///
    /// A sync and its repair that failed, which leave the file broken.
    pub fn sync(&mut self) -> Result<(), MonthError> {
        if self.broken {
            return Err(MonthError::Broken(self.path.clone()));
        }
        if self.durable_end == self.written_end {
            return Ok(());
        }
        if let Err(error) = self.file.sync_data() {
            tracing::warn!(target: TARGET, path = %self.path, %error, "a sync of a month file failed, and is repaired");
            if let Err(again) = self.repair() {
                self.broken = true;
                return Err(again);
            }
        }
        self.durable_end = self.written_end;
        self.unsynced.clear();
        self.doubt = None;
        Ok(())
    }

    /// The last frame whose write was tried and that no sync covers: the file can hold it, as a
    /// step that failed after its write leaves it in doubt.
    #[must_use]
    pub fn in_doubt(&self) -> Option<&[u8]> {
        self.doubt.as_deref()
    }

    /// Write the frame `frame` again at `at`, where the file holds it already, and sync it: the
    /// frame of a write in doubt is on the disk after this, and needs no copy.
    ///
    /// # Errors
    ///
    /// A write or a sync that failed, or a broken file.
    pub fn write_again(&mut self, at: u64, frame: &[u8]) -> Result<(), MonthError> {
        if self.broken {
            return Err(MonthError::Broken(self.path.clone()));
        }
        self.file.write_at(at, frame)?;
        self.file.sync_data()?;
        Ok(())
    }

    /// The repair of a sync that failed: the cut back to the last sync, the frames since then
    /// written again, and a sync.
    fn repair(&self) -> Result<(), MonthError> {
        self.file.cut(self.durable_end)?;
        let mut at = self.durable_end;
        for frame in &self.unsynced {
            self.file.write_at(at, frame)?;
            at += frame.len() as u64;
        }
        self.file.sync_data()?;
        Ok(())
    }
}

/// The month files of a store, as a start reads them.
#[derive(Debug, Default)]
pub struct Months {
    /// Each month file, the months rising.
    pub files: Vec<MonthRead>,
}

impl Months {
    /// Read every month file of `tree`.
    ///
    /// # Errors
    ///
    /// A file or a folder that the layer does not trust, or a read that failed.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn read(tree: &Tree) -> Result<Self, MonthError> {
        Self::read_as(tree, false)
    }

    /// Read every month file of `tree` for a start: only what it uses, as [`read_month_as`] keeps
    /// it. Each file holds the summaries of its seals and no seal.
    ///
    /// # Errors
    ///
    /// A file or a folder that the layer does not trust, or a read that failed.
    pub fn summary(tree: &Tree) -> Result<Self, MonthError> {
        Self::read_as(tree, true)
    }

    fn read_as(tree: &Tree, summary: bool) -> Result<Self, MonthError> {
        let mut files = Vec::new();
        for (year, month) in months(tree)? {
            files.extend(read_month_as(tree, year, month, summary)?);
        }
        Ok(Self { files })
    }

    /// The path of a month file that holds a frame of a later version, where one does.
    #[must_use]
    pub fn later(&self) -> Option<&str> {
        self.files
            .iter()
            .find(|file| file.later)
            .map(|file| file.path.as_str())
    }

    /// Every valid seal of every month file, in the order of the log: by the position that it
    /// covers, a seal that covers none first, then by the end of its hours, an early seal of an
    /// hour before its close. A seal that a crash made the writer write twice comes once: the same
    /// hours at the same position. Empty after [`Months::summary`], which keeps no seal.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn seals(&self) -> Vec<&Seal> {
        let mut seals: Vec<&Seal> = self
            .files
            .iter()
            .flat_map(|file| file.seals.iter().map(|(_, seal)| seal))
            .collect();
        seals.sort_by_key(|seal| SealKey::of(seal));
        seals.dedup_by_key(|seal| SealKey::of(seal));
        seals
    }

    /// The summary of every valid seal of every month file, in the order of the log, as
    /// [`Months::seals`] gives the seals, after either read.
    #[must_use]
    pub fn summaries(&self) -> Vec<&SealSummary> {
        let mut seals: Vec<&SealSummary> =
            self.files.iter().flat_map(|file| &file.summaries).collect();
        seals.sort_by_key(|seal| seal.key());
        seals.dedup_by_key(|seal| seal.key());
        seals
    }

    /// The summary of the last seal in the order of the log.
    #[must_use]
    pub fn last(&self) -> Option<&SealSummary> {
        self.summaries().pop()
    }

    /// The year and the month of the file that holds the last seal in the order of the log. After
    /// a step of the clock back it can be older than the newest file. Where a crash left that seal
    /// in two files, the later month.
    #[must_use]
    pub fn last_file(&self) -> Option<(i32, u8)> {
        let last = self.last()?.key();
        self.files
            .iter()
            .rev()
            .find(|file| file.summaries.iter().any(|seal| seal.key() == last))
            .map(|file| (file.year, file.month))
    }

    /// Whether the day that starts at `day` is not exact by the month file of its own month: a
    /// mark of the day or of the month, or a frame of that file that does not read.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn day_not_exact(&self, day: i64) -> bool {
        let (year, month) = month_of(day);
        self.files
            .iter()
            .find(|file| (file.year, file.month) == (year, month))
            .is_some_and(|file| file.day_not_exact(day))
    }
}

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::rollup::month";

/// The month files of `tree`, the months rising. A name that reads as no month file is passed
/// over.
///
/// # Errors
///
/// A folder that the layer does not trust, or a list that failed.
pub fn months(tree: &Tree) -> Result<Vec<(i32, u8)>, MonthError> {
    let mut found: Vec<(i32, u8)> = list_files(tree, FOLDER)?
        .iter()
        .filter(|(_, entry)| *entry == FileEntry::File)
        .filter_map(|(name, _)| parse_month(name))
        .collect();
    found.sort_unstable();
    Ok(found)
}
