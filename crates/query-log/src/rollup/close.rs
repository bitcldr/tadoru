//! The close of an hour: its hourly lists into the log, the marks of the days of its corrections,
//! and its seal into the month file of the current UTC month, or of the month of its first try
//! where the seal waited. Then the daily lists of each day that is past.
//!
//! The close runs in that order, each step synced before the next. The seal is the one commit of
//! the close: a cut before it leaves nothing counted twice, and the start counts the frames past
//! the seal before again. A seal holds the position in the log that it covers, the last frame of
//! rows or counts that it counted. A close through a later hour seals each hour that counted
//! questions alone, and the empty hours between them as one seal of a run, all at that position.
//!
//! A seal that finds no room, or whose month file failed, waits: the close says so, and the writer
//! appends nothing more to the log until it passes. The close that waits keeps its target, so a
//! clock that steps back does not end it before its seal is on the disk, and its seal: the next try
//! writes the same frame into the same month file before it plans more, though the hour of the
//! clock or its month moved on. The hourly lists of the hour stay where the first try wrote them. A
//! frame of a month file whose sync failed can still be in the file: the next open of the file
//! writes it again and syncs it, and the append of the same frame after that, whatever the file
//! takes first, appends no copy of it. A file holds the daily lists of a day once. A list that
//! finds no room drops: the seal then says that the hour has no list. The corrections of the seals
//! of a day hold `DAY_CORRECTION_BYTES` at most: past that, the questions of a correction drop
//! under `late_dropped`, and their days take a mark. A day more than `LATER_MARK_DAYS` after the
//! day of the open hour takes no mark: its corrections go in the seal as the others do, and its
//! questions that drop count under `late_dropped`.
//!
//! A day whose daily lists fail stays owed, and the days after it go on. Once its lists failed
//! to read `OWED_TRIES` times, they are written with the hours whose lists do not read missing.
//! A debt or a list of a day before the days of the stats goes, and the hourly lists in memory
//! hold `HOURLY_KEPT` hours at most: the others are read again from the log.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use crate::backup::{BUSY_AGAIN, BUSY_MOST, MonthsHold, Took};
use crate::durable::{BackupsOut, DurableError, NEW, Tree};
use crate::frame::{
    self, Body, Correction, Gone, HeadBound, HourlyLists, MAX_EARLY_PARTS, Mark, Position,
    Sampling, Seal, UNKNOWN_PARTS,
};

use super::bound::Latest;
use super::count::{Counting, Plan};
use super::frames::{Segment, hourly_lists};
use super::lists::{DayHours, OwnedLists, daily, daily_body, fit_daily, fit_hourly};
use super::month::{
    MonthError, MonthFile, SealKey, SealSummary, month_days, month_of, month_path, read_month,
    repair,
};
use super::room::{Hold, MonthRoom};
use super::runs::Runs;
use super::start::{Replay, StartError, seal_end};
use super::{DAY_CORRECTION_BYTES, DAY_MS, HOUR_MS, day_of, hour_of};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::rollup::close";

/// The tries of the daily lists of a day whose hourly lists do not read, before they are written
/// with those hours missing.
pub const OWED_TRIES: u32 = 3;

/// The most hours whose hourly lists the rollups keep in memory for the daily lists.
pub const HOURLY_KEPT: usize = 48;

/// Why the repair of a torn month file waits: a backup holds the lock that keeps it out.
pub(super) const BACKUP_HOLDS: &str = "a backup holds the month files";

/// Why a try of a close stopped for a backup, as the health says it.
const BACKUP_READS: &str = "a backup reads the month files";

/// What stopped a try of a close before its end, for a backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stall {
    /// A backup holds `rollups.lock` for its cut of the month files.
    Busy,
    /// A month file needs a repair, and a backup holds the lock that keeps it out.
    Kept,
    /// `rollups.lock` does not open or does not lock, for this reason.
    Lock(String),
}

/// What the tries of a close met of a backup.
#[derive(Debug, Default)]
pub(super) struct Tries {
    /// What stopped the last try, where a backup did.
    stalled: Option<Stall>,
    /// A seal that is not committed yet wrote a frame that it depends on: its hourly lists, a
    /// mark, a frame of a month file, a repair or a write again. The counting state of the open
    /// hour then must not change before the seal.
    wrote: bool,
    /// A seal runs, so the writes of the month files count as its writes.
    sealing: bool,
    /// The wait to the next try after a stall that is no busy lock, which doubles at each one.
    backoff: Option<Duration>,
    /// The reason of the last failed open or lock of `rollups.lock` that the log named, so that a
    /// run of the same failure warns once.
    warned: Option<String>,
    /// The log named a write that a backup kept out, and no write worked since: a run of such
    /// stalls warns once.
    kept_warned: bool,
}

/// Why a step of the log did not end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFault {
    /// The step can go again later: a write was cut back.
    Again,
    /// The writes of the log stop, for this reason.
    Stop(String),
}

/// The log that a close writes its hourly lists to: the open segment of the writer.
pub trait Log {
    /// Append `body` to the open segment, with a seal of the segment first where a rule says so.
    /// Its position.
    ///
    /// # Errors
    ///
    /// A write that was cut back, or one that stopped the writes.
    fn append(&mut self, body: &Body<'_>) -> Result<Position, LogFault>;

    /// Put the frames of the open segment on the disk.
    ///
    /// # Errors
    ///
    /// A sync that failed and whose repair failed too.
    fn sync(&mut self) -> Result<(), LogFault>;

    /// The tree of the store, for the month files.
    fn tree(&self) -> &Tree;

    /// The open segment, where one is open.
    fn segment(&self) -> Option<Segment>;

    /// The numbers of the segments that retention deleted since the last call, which an append
    /// can delete to free a slot of the count. The rollups forget each one.
    fn forgotten(&mut self) -> Vec<u64> {
        Vec::new()
    }

    /// The hold that keeps a backup out, where the caller holds one now: a write of a month file
    /// in a close then goes under it, as the lock cannot be taken twice in one process.
    fn held(&self) -> Option<&BackupsOut> {
        None
    }

    /// The account of the month files where the store keeps them in memory. None on the disk,
    /// where no check of the room runs.
    fn room(&self) -> Option<&Arc<MonthRoom>> {
        None
    }

    /// What the holds of the purges keep now. A store on the disk holds none.
    fn hold(&self) -> Hold {
        Hold::default()
    }
}

/// What a close did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closed {
    /// Every hour before the target of the close is sealed.
    Done,
    /// A seal waits, for this reason: the log takes no append until it passes.
    Waits(String),
    /// The writes of the log stop, for this reason.
    Stop(String),
    /// The rollups write nothing more in this run, for this reason: the rest of the frames of a
    /// start did not read. The log goes on.
    Off(String),
}

/// What the rollups know of the first hour of the store, which each seal and each daily lists
/// frame repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The store is new on the disk: its first seal gives the origin, its own first hour.
    Owed,
    /// The first hour of the store.
    At(i64),
    /// The start found no proof of it: the frames hold none, and the coverage of the store
    /// starts at the floor of the stats.
    Unknown,
}

/// The rollups that the writer keeps: the counting, the month files that it opened, and what a
/// close and the daily lists need.
#[derive(Debug)]
pub struct Rollups {
    pub(super) counting: Counting,
    pub(super) months: BTreeMap<(i32, u8), MonthFile>,
    /// The hourly lists that a close appended for the open hour, where its seal waits: their hour,
    /// their place or none where they found no room, and the lists.
    pub(super) lists: Option<(i64, Option<Position>, OwnedLists)>,
    /// The bytes of the corrections that the seals of a day hold: the day and its bytes.
    pub(super) share: (i64, usize),
    /// The days whose daily lists are not written yet, each with the seals that meet it.
    pub(super) owed: BTreeMap<i64, Owed>,
    /// The hourly lists that the seals of this run name, by their position, each with its hour,
    /// for the daily lists of their days. An hour of an early seal has a list for each part.
    pub(super) hourly: BTreeMap<Position, (i64, OwnedLists)>,
    /// The segments of the log that the start found, for the hourly lists of an earlier run.
    pub(super) segments: Vec<Segment>,
    pub(super) stats_days: u32,
    /// The lists that found no room in this run.
    pub(super) lists_dropped: u64,
    /// Whether the last close found no room on the disk for a seal or for daily lists.
    pub(super) full: bool,
    /// The target of a close whose seal waits: the next close goes at least that far.
    pub(super) waiting: Option<i64>,
    /// The seal whose commit waits, with its plan and its month file.
    pub(super) pending: Option<Pending>,
    /// The last frame of each month file whose write was tried and that no sync covers.
    pub(super) doubt: BTreeMap<(i32, u8), Vec<u8>>,
    /// The frame in doubt of each month file that its open found, wrote again and synced, with
    /// its number: the append of the same frame takes it in place of a copy. It stays until then,
    /// whatever else the file takes first. A later open of the file puts its own frame in its
    /// place: a seal waits for no other frame of its file, and the frame that goes is a mark or
    /// daily lists, which the file says that it holds.
    pub(super) settled: BTreeMap<(i32, u8), (u32, Vec<u8>)>,
    /// The frames that the start has left to count, after a close before one of them waited.
    pub(super) replay: Option<Replay>,
    /// The closes of the start run now: those frames count, on the first start or on a later
    /// close. The check of the room takes no Kr of the current job meanwhile.
    pub(super) replay_runs: bool,
    /// The run of the rows at the end of the segment that the start read last, with its number.
    pub(super) runs: Option<(u64, Runs)>,
    pub(super) origin: Origin,
    /// The early seals of the open hour that this run committed, or [`UNKNOWN_PARTS`] where the
    /// start found one on the disk.
    pub(super) early_parts: u8,
    /// The key of the last seal on the disk, in the order of the log.
    pub(super) last_sealed: Option<SealKey>,
    /// Each seal that this run committed and that the writer did not take yet: the hour after its
    /// hours, and the position that it covers.
    pub(super) committed: Vec<(i64, Option<Position>)>,
    /// The entries of the record of a job of a redaction that these rollups hold.
    pub(super) gone: super::gone::Held,
    /// The position that the last early seal of the open hour covers, where one is on the disk.
    pub(super) early_covers: Option<Position>,
    /// The early seals of each UTC day that the month files and this run hold, by the day of the
    /// hour that each seals.
    pub(super) early_days: BTreeMap<i64, u8>,
    /// A purge runs: no daily lists are written, as the hourly lists can still hold its keys.
    pub(super) purging: bool,
    /// The hours that a purge of the clients took keys from: their next seal says so.
    pub(super) purged_hours: BTreeSet<i64>,
    /// The error of the month file that held a seal or a mark at the last close, where one did.
    pub(super) waits_on: Option<MonthError>,
    /// What the tries of a close met of a backup.
    pub(super) tries: Tries,
    /// The account of the month files in memory mode, from the log at the start. None on the disk.
    pub(super) room: Option<Arc<MonthRoom>>,
    /// What the holds of the purges keep, as the log or the writer last gave it.
    pub(super) hold: Hold,
    /// The wall clock of the last close, for the file of the step-3 seal.
    pub(super) now: i64,
    /// The month of the file that holds the newest seal of the log: set at each commit, and from
    /// the files at a start.
    pub(super) last_sealed_file: Option<(i32, u8)>,
    /// The newest month that a prune by room deleted in this run.
    pub(super) pruned_through: Option<(i32, u8)>,
    /// The oldest month file that is kept after a prune by room in this run.
    pub(super) kept_from: Option<(i32, u8)>,
}

/// What a delete of a month file did: whether its file is gone, and the error that stopped it,
/// where one did.
#[derive(Debug)]
pub(super) struct Deleted {
    pub(super) gone: bool,
    pub(super) error: Option<DurableError>,
}

/// A seal whose commit was tried and waits. It goes again as it is, into the same month file,
/// before any other seal: a seal that a later try planned longer, or put into the file of a
/// later month, would hold its hours a second time where the file still holds the first.
#[derive(Debug)]
pub struct Pending {
    plan: Plan,
    pub(super) month: (i32, u8),
    seal: Seal,
    /// The questions of the corrections that the seal had no room for, by hour.
    dropped: Vec<(i64, u64)>,
    /// The bytes of the corrections that the seal holds.
    bytes: usize,
}

/// What a pass over the days that owe their daily lists came to.
#[derive(Debug)]
pub enum Owing {
    /// A purge runs, and holds the daily lists: nothing is written.
    Purging,
    /// A seal waits for its commit, or frames of the start wait for their count: a day can still
    /// take a seal, so the end of a purge writes nothing yet.
    Waits,
    /// Every day before the day of the open hour that owed its lists has them now.
    Written,
    /// A backup holds `rollups.lock` for its cut, or the lock for the repair of a month file: the
    /// days that wait stay owed, and no step failed.
    Backup,
    /// A day stays owed, for the first reason that a step of the pass failed.
    Left(Left),
}

/// Why a day stays owed after a pass.
#[derive(Debug)]
pub enum Left {
    /// `rollups.lock` did not open.
    Lock(String),
    /// The hourly lists of a day did not read.
    Read(String),
    /// The write of the daily lists of a day failed.
    Write(MonthError),
}

impl Owing {
    /// Whether the close that ran the pass waits for its next try: a backup held it, or the lock
    /// of the month files did not open.
    #[must_use]
    pub const fn stalls(&self) -> bool {
        matches!(self, Self::Backup | Self::Left(Left::Lock(_)))
    }
}

impl std::fmt::Display for Left {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lock(why) => write!(f, "the lock of the month files: {why}"),
            Self::Read(why) => write!(f, "the hourly lists did not read: {why}"),
            Self::Write(error) => write!(f, "the write of the daily lists: {error}"),
        }
    }
}

/// The daily lists that a day owes: the summaries of the seals that meet it, and the reads of its
/// hourly lists that failed.
#[derive(Debug, Default)]
pub struct Owed {
    pub(super) seals: Vec<SealSummary>,
    pub(super) tries: u32,
}

impl Rollups {
    /// Each day that owes its daily lists, and the summaries of the seals that it holds.
    #[cfg(test)]
    pub(crate) fn owed_copies(&self) -> Vec<(i64, usize)> {
        self.owed
            .iter()
            .map(|(day, owed)| (*day, owed.seals.len()))
            .collect()
    }

    #[must_use]
    pub const fn counting(&self) -> &Counting {
        &self.counting
    }

    /// The counting, to count more frames into. Nothing counts while a seal waits: the seal that
    /// goes again holds what the counting held at its first try.
    pub const fn counting_mut(&mut self) -> &mut Counting {
        debug_assert!(self.pending.is_none(), "a count while a seal waits");
        &mut self.counting
    }

    /// The questions that dropped in this run, past the days of the stats, past the bound of the
    /// corrections in memory, or past the share of corrections of a day.
    #[must_use]
    pub const fn late_dropped(&self) -> u64 {
        self.counting.late_dropped()
    }

    /// Whether the last close found no room on the disk for a seal or for daily lists.
    #[must_use]
    pub const fn full(&self) -> bool {
        self.full
    }

    /// Whether the last close waits for a backup, and no step failed: a backup holds
    /// `rollups.lock` for its cut, or the lock for the repair of a month file.
    #[must_use]
    pub fn waits_for_backup(&self) -> bool {
        matches!(self.tries.stalled, Some(Stall::Busy | Stall::Kept))
            || matches!(&self.waits_on, Some(MonthError::Kept(_, why)) if *why == BACKUP_HOLDS)
    }

    /// Whether the last try of a close stopped for a backup with nothing of it on the disk and
    /// nothing below the open hour that depends on the counting state: it wrote nothing for a
    /// seal, no seal waits for its commit, and no frame of the start waits for its count. The log
    /// then goes on, and the close goes again soon.
    #[must_use]
    pub const fn busy(&self) -> bool {
        self.tries.stalled.is_some()
            && !self.tries.wrote
            && self.pending.is_none()
            && self.replay.is_none()
    }

    /// Whether the last try of a close stopped for a backup, and the log must wait for the next
    /// try: the try wrote for its seal, a seal waits for its commit, or frames of the start wait.
    #[must_use]
    pub const fn stalled_barrier(&self) -> bool {
        self.tries.stalled.is_some() && !self.busy()
    }

    /// The wait to the next try after the stall of the last try, where it stalled: [`BUSY_AGAIN`]
    /// after a busy `rollups.lock`, else a wait from [`BUSY_AGAIN`] that doubles at each such
    /// stall in a row, up to [`BUSY_MOST`].
    pub fn stall_again(&mut self) -> Option<Duration> {
        match self.tries.stalled {
            None => {
                self.tries.backoff = None;
                None
            }
            Some(Stall::Busy) => {
                self.tries.backoff = None;
                Some(BUSY_AGAIN)
            }
            Some(Stall::Kept | Stall::Lock(_)) => {
                let again = self.tries.backoff.unwrap_or(BUSY_AGAIN);
                self.tries.backoff = Some(again.saturating_mul(2).min(BUSY_MOST));
                Some(again)
            }
        }
    }

    /// Record the stall of a month file that failed with `error`, where a backup keeps its repair
    /// out. Whether it did.
    fn note(&mut self, error: &MonthError) -> bool {
        let kept = matches!(error, MonthError::Kept(_, why) if *why == BACKUP_HOLDS);
        if kept {
            self.tries.stalled = Some(Stall::Kept);
        }
        kept
    }

    /// Whether the log warns of a failed write of a month file, a stall for a backup where `kept`.
    /// A run of such stalls warns at its first try only, as a backup can hold them for minutes
    /// at one try a second. Each other failure warns, and ends the run.
    fn warns(&mut self, kept: bool) -> bool {
        match kept {
            true => !std::mem::replace(&mut self.tries.kept_warned, true),
            false => {
                self.tries.kept_warned = false;
                true
            }
        }
    }

    /// The shared hold of `rollups.lock` of `tree`, with no wait. A busy lock, or one that does
    /// not open, stalls the try.
    fn hold_months(&mut self, tree: &Tree) -> Option<MonthsHold> {
        match MonthsHold::take(tree.path()) {
            Took::Held(hold) => {
                self.tries.warned = None;
                Some(hold)
            }
            Took::Busy => {
                self.tries.stalled = Some(Stall::Busy);
                None
            }
            Took::Failed(why) => {
                if self.tries.warned.as_ref() != Some(&why) {
                    tracing::warn!(target: TARGET, %why, "the lock of the month files did not open, and the close goes again");
                    self.tries.warned = Some(why.clone());
                }
                self.tries.stalled = Some(Stall::Lock(why));
                None
            }
        }
    }

    /// The reason that a try which stalled waits.
    fn stall_why(&self) -> String {
        match &self.tries.stalled {
            Some(Stall::Lock(why)) => why.clone(),
            _ => BACKUP_READS.to_owned(),
        }
    }

    /// The error of the layer of files that holds the seal that waits after the last close, where
    /// one does.
    #[must_use]
    pub const fn waits_on_files(&self) -> Option<&DurableError> {
        match &self.waits_on {
            Some(
                MonthError::Durable(error)
                | MonthError::Read(crate::segment::SegmentError::Durable(error)),
            ) => Some(error),
            _ => None,
        }
    }

    /// Whether a seal waits.
    #[must_use]
    pub const fn waits(&self) -> bool {
        self.waiting.is_some()
    }

    /// The lists that found no room in this run.
    #[must_use]
    pub const fn lists_dropped(&self) -> u64 {
        self.lists_dropped
    }

    /// What the rollups know of the first hour of the store.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// The early seals of the open hour that this run committed, or [`UNKNOWN_PARTS`].
    #[must_use]
    pub const fn early_parts(&self) -> u8 {
        self.early_parts
    }

    /// The key of the last seal on the disk, in the order of the log.
    #[must_use]
    pub const fn last_sealed(&self) -> Option<SealKey> {
        self.last_sealed
    }

    /// The `origin` of the next seal, whose first hour is `hour`.
    const fn origin_for(&self, hour: i64) -> Option<i64> {
        match self.origin {
            Origin::Owed => Some(hour),
            Origin::At(origin) => Some(origin),
            Origin::Unknown => None,
        }
    }

    /// Forget the month `month` whose file goes: its open file, its frame in doubt, its settled
    /// frame, the debts of its days, the hourly lists of its hours, the marks of the late questions
    /// of its days, and the hourly lists of a close that waits where their hour is in it. The share
    /// of the corrections of a day and the early seals of each day stay: they count what the seals
    /// of the other files hold.
    pub(super) fn forget_month(&mut self, month: (i32, u8)) {
        let (from, to) = month_days(month.0, month.1);
        let within = |at: i64| (from..to).contains(&at);
        self.months.remove(&month);
        self.doubt.remove(&month);
        self.settled.remove(&month);
        self.owed.retain(|day, _| !within(*day));
        self.hourly.retain(|_, (hour, _)| !within(*hour));
        self.counting.forget_late_days(from, to);
        if self
            .lists
            .as_ref()
            .is_some_and(|(hour, _, _)| within(*hour))
        {
            self.lists = None;
        }
    }

    /// Delete the month file of `month` by the form of a delete under `out`. The month leaves
    /// memory first, so a delete that fails leaves nothing in memory of a file that can be gone,
    /// and the next turn deletes it again. Then its `.new` goes, by a remove that passes where no
    /// `.new` stands, and then the file. An unlink that failed counts as a delete only where the
    /// held root shows the file gone. A stat that fails there counts as a file that stays.
    pub(super) fn delete_month(
        &mut self,
        tree: &Tree,
        out: &BackupsOut,
        month: (i32, u8),
    ) -> Deleted {
        self.forget_month(month);
        let path = month_path(month.0, month.1);
        // A reader can still hold the file: its blocks count until it ends.
        if let Some(room) = self.room.as_deref()
            && let Err(error) = room
                .retire(tree, &path)
                .and_then(|()| room.retire(tree, &format!("{path}{NEW}")))
        {
            return Deleted {
                gone: false,
                error: Some(error),
            };
        }
        let removed = tree
            .remove(out, &format!("{path}{NEW}"))
            .and_then(|()| tree.remove(out, &path));
        match removed {
            Ok(()) => Deleted {
                gone: true,
                error: None,
            },
            Err(error) => Deleted {
                gone: matches!(super::room::stat_of(tree, &path), Ok(None)),
                error: Some(error),
            },
        }
    }

    /// Delete each month file whose last day is before the first day of the stats, by the form of
    /// a delete under `out`. Never the file of the UTC month of `now`, nor of a seal that waits.
    /// The list of the month files goes through the held root, as the deletes do. Each one goes by
    /// [`Self::delete_month`], which forgets it first. An unlink whose sync of the
    /// folder failed counts as a delete. The months that went, and the error that stopped the
    /// turn, where one did; the next turn tries again.
    pub fn prune_months(
        &mut self,
        tree: &Tree,
        out: &BackupsOut,
        now: i64,
    ) -> (Vec<(i32, u8)>, Option<DurableError>) {
        let first = self.first_day();
        let waits = self.pending.as_ref().map(|pending| pending.month);
        let found = match super::room::months_held(tree) {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the list of the month files for the prune failed");
                return (Vec::new(), None);
            }
        };
        let mut gone = Vec::new();
        for month in found {
            let (_, end) = month_days(month.0, month.1);
            if end > first || month == month_of(now) || Some(month) == waits {
                continue;
            }
            let path = month_path(month.0, month.1);
            match self.delete_month(tree, out, month) {
                Deleted { error: None, .. } => {
                    tracing::info!(target: TARGET, path, "a month file of the rollups went past the days of the stats");
                    gone.push(month);
                }
                Deleted {
                    gone: unlinked,
                    error: Some(error),
                } => {
                    tracing::warn!(target: TARGET, path, %error, unlinked, "a delete of a month file failed, and goes again at the next prune");
                    if unlinked {
                        gone.push(month);
                    }
                    return (gone, Some(error));
                }
            }
        }
        (gone, None)
    }

    /// Forget the segment `number`, which retention deleted: the hourly lists that it holds leave
    /// memory too, so the daily lists of their days miss those hours, the same as after a restart.
    pub fn forget_segment(&mut self, number: u64) {
        self.segments.retain(|segment| segment.number != number);
        let held = |at: &Option<Position>| at.is_some_and(|at| at.segment == number);
        if self.lists.as_ref().is_some_and(|(_, at, _)| held(at)) {
            self.lists = None;
        }
        self.hourly.retain(|at, _| at.segment != number);
    }

    /// Whether the segment `number` is one that these rollups read.
    #[must_use]
    pub fn reads_segment(&self, number: u64) -> bool {
        self.segments.iter().any(|segment| segment.number == number)
    }

    /// Whether these rollups account for `entry` of the record of a redaction: they took it live at
    /// their start, hold it, or found it below their floor. An entry that grew since does not count.
    #[must_use]
    pub fn accounts_gone(&self, entry: &Gone) -> bool {
        self.gone.accounts(entry)
    }

    /// Each entry of the record that these rollups hold, with the hour that a seal must pass.
    #[must_use]
    pub fn gone_hours(&self) -> Vec<(Gone, i64)> {
        self.gone.hours()
    }

    /// These rollups, of a start again in the same job, take the hours `old` that the rollups
    /// before them held: an entry that holds the numbers of one of them waits for the later hour.
    pub fn carry_gone(&mut self, old: &[(Gone, i64)]) {
        self.gone.carry(old);
    }

    /// A job deleted a file of `entry` that these rollups counted in full, as their replay is
    /// done: they hold its entry with no dark hour. A seal past its latest hour, or past the hour
    /// after the open hour where a question of it can be past its hours, makes the loss durable.
    pub fn hold_gone(&mut self, entry: &Gone) {
        let after_open = self.counting.open().start().saturating_add(HOUR_MS);
        let hour = match (entry.unknown, entry.hours) {
            (false, Some((_, latest))) => latest,
            (_, hours) => hours.map_or(after_open, |(_, latest)| latest.max(after_open)),
        };
        self.gone.hold(entry, hour, false);
    }

    /// Whether the loss of `entry` of the record of a redaction is durable for these rollups.
    #[must_use]
    pub fn gone_settled(&self, entry: &Gone) -> bool {
        self.gone.settled(entry)
    }

    /// The numbers of the segments that the rollups read hourly lists from, for the tests.
    #[cfg(test)]
    pub(crate) fn segment_numbers(&self) -> Vec<u64> {
        self.segments.iter().map(|segment| segment.number).collect()
    }

    /// Forget each segment that `log` deleted since it last said.
    pub(super) fn forget_all(&mut self, log: &mut dyn Log) {
        for number in log.forgotten() {
            self.forget_segment(number);
        }
    }

    /// The bound that the head of a segment opened now takes: the open hour, where the start
    /// counted every frame of the log. A frame counts right after its append, and the open hour
    /// only rises. So every frame before the head counted with an open hour of that hour at most.
    /// `Unknown` while the frames of the start still wait for their count.
    #[must_use]
    pub fn open_bound(&self) -> HeadBound {
        let hour = self.counting.open().start();
        match self.replay.is_none() && hour.rem_euclid(HOUR_MS) == 0 {
            true => HeadBound::Open {
                hour,
                policy: self.counting.policy_mark(),
            },
            false => HeadBound::Unknown,
        }
    }

    /// [`Self::open_bound`], or while the frames of the start wait for their count, the later of
    /// the open hour and the hour before `latest`, the latest question of the frames past the last
    /// valid seal of the start. Each such frame counts its questions into their own hours, and
    /// each frame before it into hours of the open hour and the next hour at most. `Unknown` where
    /// `latest` is not known.
    #[must_use]
    pub(crate) fn open_bound_with(&self, latest: Latest) -> HeadBound {
        let hour = self.counting.open().start();
        match (self.replay.is_some(), hour.rem_euclid(HOUR_MS) == 0) {
            (false, _) => self.open_bound(),
            (true, true) => latest
                .bound(Some(hour), self.counting.policy_mark())
                .unwrap_or(HeadBound::Unknown),
            (true, false) => HeadBound::Unknown,
        }
    }

    /// Whether a close is due at `now`: the open hour is before the hour of the clock, or a seal
    /// waits.
    #[must_use]
    pub fn due(&self, now: i64) -> bool {
        self.waiting.is_some() || self.counting.open().start() < hour_of(now)
    }

    /// Close every hour before the hour of `now`, then write the daily lists of each day that is
    /// past.
    pub fn close(&mut self, log: &mut dyn Log, now: i64) -> Closed {
        self.close_to(log, now, hour_of(now))
    }

    /// The hour past which a row or a count group of a frame waits for the close of the hours
    /// before it, at `now`: the next hour, where the clock is past the open hour. None where it is
    /// not: a question past the next hour then counts into a correction.
    #[must_use]
    pub fn split_hour(&self, now: i64) -> Option<i64> {
        (hour_of(now) > self.counting.open().start()).then(|| self.counting.next().start())
    }

    /// Whether the clock at `now` is in a later UTC day than the open hour: a day ended, and its
    /// close, which makes it owe its daily lists, has not run yet.
    #[must_use]
    pub fn day_unclosed(&self, now: i64) -> bool {
        day_of(hour_of(now)) > day_of(self.counting.open().start())
    }

    /// Why the last close stalled on `rollups.lock`, which did not open or did not lock, where it
    /// did.
    #[must_use]
    pub fn lock_failed(&self) -> Option<&str> {
        match &self.tries.stalled {
            Some(Stall::Lock(why)) => Some(why),
            _ => None,
        }
    }

    /// Close every hour before the hour `target`, or before the target of a close that waits
    /// where that is later, then write the daily lists of each day that is past. A new seal goes
    /// into the month file of the UTC month of `now`, and a seal that waits goes again into the
    /// month file of its first try. Where the start has frames left to count, they count first,
    /// and the close goes on only once they did. While a try of the window of a purge runs, no
    /// close goes past [`Counting::try_target`].
    pub fn close_to(&mut self, log: &mut dyn Log, now: i64, target: i64) -> Closed {
        self.hold = log.hold();
        self.now = now;
        self.waits_on = None;
        self.tries.stalled = None;
        if self.replay.is_some() {
            match self.replay_on(log, now) {
                Ok(Closed::Done) => {}
                Ok(closed) => return closed,
                Err(StartError::Stop(why)) => return Closed::Stop(why),
                Err(error) => return Closed::Off(format!("the start of the rollups: {error}")),
            }
        }
        self.close_plain(log, now, target)
    }

    /// [`Self::close_to`] with no frame of the start left to count.
    pub(super) fn close_plain(&mut self, log: &mut dyn Log, now: i64, target: i64) -> Closed {
        let target = self.waiting.map_or(target, |waiting| waiting.max(target));
        // While a try of the window of a purge runs, its closes keep the open hour within
        // `TRY_DAYS` days after the day where the try began, so the marks of the try stay within
        // the days that its room counts. The hours after that wait for a later try.
        let target = self
            .counting
            .try_target()
            .map_or(target, |most| target.min(most));
        self.full = false;
        while let Some(plan) = self
            .pending
            .as_ref()
            .map(|pending| pending.plan)
            .or_else(|| self.plan(target))
        {
            if let Err(closed) = self.seal(log, now, plan, false) {
                if matches!(closed, Closed::Waits(_)) {
                    self.waiting = Some(target);
                }
                return closed;
            }
        }
        self.waiting = None;
        // The daily lists read no list of a segment that went.
        self.forget_all(log);
        if self.write_owed(log.tree(), log.held()).stalls() {
            return Closed::Waits(self.stall_why());
        }
        Closed::Done
    }

    /// The next seal of a close through the hour `target`. An open hour with an early seal ends
    /// with a seal of its own, even with no question since: a run of empty hours from it would
    /// hide its parts from a read of the seals of one hour.
    fn plan(&self, target: i64) -> Option<Plan> {
        let parted = self.early_parts != 0 || self.early_covers.is_some();
        match self.counting.plan(target)? {
            Plan::Run { start, .. } if parted => Some(Plan::Hour(start)),
            plan => Some(plan),
        }
    }

    /// Write the seal of `plan`, early where `early`, with the hourly lists and the marks before
    /// it. A seal whose commit waits goes again as it is, into the same month file, before any
    /// other seal. It all runs under one shared hold of `rollups.lock`, taken with no wait before
    /// anything else, so a backup that holds it stalls the seal before its first step.
    pub(super) fn seal(
        &mut self,
        log: &mut dyn Log,
        now: i64,
        plan: Plan,
        early: bool,
    ) -> Result<(), Closed> {
        let Some(hold) = self.hold_months(log.tree()) else {
            return Err(Closed::Waits(self.stall_why()));
        };
        self.tries.sealing = true;
        let sealed = self.seal_held(log, now, plan, early);
        self.tries.sealing = false;
        drop(hold);
        sealed
    }

    /// [`Self::seal`] under the hold of `rollups.lock`.
    fn seal_held(
        &mut self,
        log: &mut dyn Log,
        now: i64,
        plan: Plan,
        early: bool,
    ) -> Result<(), Closed> {
        self.now = now;
        let retry = self.pending.is_some();
        let pending = match self.pending.take() {
            Some(pending) => {
                // Nothing counted while the seal waited: it still holds what the counting holds.
                debug_assert_eq!(self.counting.covers(), pending.seal.covers);
                debug_assert_eq!(self.counting.open().start(), pending.plan.start());
                pending
            }
            None => self.prepare(log, now, plan, early)?,
        };
        let body = Body::Seal(Box::new(pending.seal.clone()));
        if let Err(error) = self.commit(log.tree(), log.held(), pending.month, &body, retry) {
            self.full |= error.no_space();
            let kept = self.note(&error);
            if self.warns(kept) {
                tracing::warn!(target: TARGET, hour = pending.seal.hour, %error, "the seal of an hour was not written, and waits");
            }
            self.pending = Some(pending);
            let why = error.to_string();
            self.waits_on = Some(error);
            return Err(Closed::Waits(why));
        }
        // The lists and the marks of the seal now belong to a sealed hour.
        self.tries.wrote = false;
        self.tries.kept_warned = false;
        let Pending {
            plan,
            month,
            seal,
            dropped,
            bytes,
        } = pending;
        self.counting.dropped(dropped);
        self.purged_hours.remove(&seal.hour);
        match seal.early {
            true => {
                self.counting.sealed_early();
                self.early_covers = seal.covers;
                let day = self.early_days.entry(day_of(seal.hour)).or_default();
                *day = day.saturating_add(1);
            }
            false => {
                self.counting.sealed(plan);
                self.early_covers = None;
            }
        }
        if self.origin == Origin::Owed
            && let Some(origin) = seal.origin
        {
            self.origin = Origin::At(origin);
        }
        self.early_parts = parts_after(seal.early, self.early_parts);
        self.last_sealed = Some(SealKey::of(&seal));
        self.last_sealed_file = Some(month);
        self.committed.push((seal_end(&seal), seal.covers));
        self.gone.sealed(seal_end(&seal));
        let day = day_of(seal.hour);
        self.share = match self.share.0 == day {
            true => (day, self.share.1 + bytes),
            false => (day, bytes),
        };
        if let Some((hour, Some(at), lists)) = self.lists.take() {
            self.hourly.insert(at, (hour, lists));
            while self.hourly.len() > HOURLY_KEPT {
                self.hourly.pop_first();
            }
        }
        self.owe(&seal);
        Ok(())
    }

    /// The seal of `plan` and its month file, with the hourly lists and the marks before it on the
    /// disk.
    fn prepare(
        &mut self,
        log: &mut dyn Log,
        now: i64,
        plan: Plan,
        early: bool,
    ) -> Result<Pending, Closed> {
        // An early seal holds no count of early parts: the seal that ends the hour does.
        let mut seal = Seal {
            hour: plan.start(),
            hours: plan.hours(),
            counters: frame::Counters::default(),
            devices: 0,
            percentiles: None,
            devices_estimated: false,
            times_estimated: false,
            early,
            purged: self.purged_hours.contains(&plan.start()),
            lists: None,
            covers: self.counting.covers(),
            corrections: Vec::new(),
            sampling: Sampling::default(),
            origin: self.origin_for(plan.start()),
            early_parts: if early { 0 } else { self.early_parts },
        };
        // The month file of the seal opens first, so a backup that keeps out its repair stalls
        // the seal before any append.
        let month = month_of(now.max(0));
        if let Err(error) = self.open_under(log.tree(), month, log.held()) {
            return Err(self.month_waits(error));
        }
        if let Plan::Hour(start) = plan {
            seal.lists = self.lists_of(log, start)?;
            let figures = self.counting.open_mut().figures();
            seal.counters = figures.counters;
            seal.devices = figures.devices;
            seal.percentiles = figures.percentiles;
            seal.devices_estimated = figures.devices_estimated;
            seal.times_estimated = figures.times_estimated;
            seal.sampling = figures.sampling;
        }
        let (kept, dropped, bytes) = self.fit(&seal);
        seal.corrections = kept;
        // Only the days of the mark range take a mark: from the first day of the stats to a few
        // days after the day of the open hour. So the marks of one close stay within a count of
        // days. A correction of a day past the range still goes in the seal, with no mark.
        // In memory mode, the mark of a question that drops is cut off where its month has no file
        // and a prune by room deleted it: the question counts under `late_dropped` alone. The
        // marks of the corrections that the seal holds are never cut off.
        let (first_day, last_day) = self.counting.mark_range();
        let in_range = |day: &i64| (first_day..=last_day).contains(day);
        let held: BTreeSet<i64> = seal
            .corrections
            .iter()
            .map(|correction| day_of(correction.hour))
            .filter(in_range)
            .collect();
        let late: BTreeSet<i64> = dropped
            .iter()
            .map(|(hour, _)| day_of(*hour))
            .filter(in_range)
            .chain(self.counting.late_days().iter().copied())
            .filter(|day| !held.contains(day) && !self.cut_off(log.tree(), month_of(*day)))
            .collect();
        let days: BTreeSet<i64> = held.into_iter().chain(late).collect();
        for day in days {
            if let Err(closed) = self.mark(log.tree(), log.held(), day) {
                // The hour of an early seal stays open and counts on, so its lists of now would
                // miss what comes before its next try: that try writes them again.
                if early {
                    self.lists = None;
                }
                return Err(closed);
            }
        }
        Ok(Pending {
            plan,
            month,
            seal,
            dropped,
            bytes,
        })
    }

    /// The hourly lists of the open hour, `start`, appended and synced: where a close that waits
    /// wrote them already, their place then. None where they find no room.
    fn lists_of(&mut self, log: &mut dyn Log, start: i64) -> Result<Option<Position>, Closed> {
        if let Some((hour, at, _)) = &self.lists
            && *hour == start
        {
            return Ok(*at);
        }
        let lists = fit_hourly(start, self.counting.open().lists());
        let body = Body::HourlyLists(Box::new(HourlyLists {
            hour: start,
            lists: lists.view(),
        }));
        let at = log.append(&body).and_then(|at| log.sync().map(|()| at));
        // The append can seal the open segment, and the open of the next one delete a segment
        // for a slot of the count.
        self.forget_all(log);
        let at = match at {
            Ok(at) => {
                self.tries.wrote = true;
                Some(at)
            }
            Err(LogFault::Stop(why)) => return Err(Closed::Stop(why)),
            Err(LogFault::Again) => {
                tracing::warn!(target: TARGET, hour = start, "the hourly lists of an hour were not written, and are dropped");
                self.lists_dropped += 1;
                None
            }
        };
        // A later read of the lists, for the daily lists, finds the segment that holds them.
        if let Some(segment) = log.segment()
            && !self
                .segments
                .iter()
                .any(|known| known.number == segment.number)
        {
            self.segments.push(segment);
        }
        self.lists = Some((start, at, lists));
        Ok(at)
    }

    /// The corrections that the seal takes within the share of its day, those that drop with
    /// their hours and questions, and the bytes that the kept ones add to the seal.
    fn fit(&self, seal: &Seal) -> (Vec<Correction>, Vec<(i64, u64)>, usize) {
        let all: Vec<Correction> = self
            .counting
            .corrections()
            .iter()
            .map(|(hour, counters)| Correction {
                hour: *hour,
                counters: counters.clone(),
                sampling: self.counting.sampling_of(*hour),
            })
            .collect();
        if all.is_empty() {
            return (all, Vec::new(), 0);
        }
        let used = match self.share.0 == day_of(seal.hour) {
            true => self.share.1,
            false => 0,
        };
        let room = DAY_CORRECTION_BYTES.saturating_sub(used);
        let base = seal_len(seal, &[]);
        let added = |count: usize| seal_len(seal, &all[..count]).saturating_sub(base);
        let kept = match added(all.len()) <= room {
            true => all.len(),
            false => {
                let (mut fits, mut over) = (0, all.len());
                while over - fits > 1 {
                    let mid = fits + (over - fits) / 2;
                    match added(mid) <= room {
                        true => fits = mid,
                        false => over = mid,
                    }
                }
                fits
            }
        };
        let bytes = added(kept);
        let dropped = all[kept..]
            .iter()
            .map(|correction| (correction.hour, correction.counters.queries))
            .collect();
        let mut kept_ones = all;
        kept_ones.truncate(kept);
        (kept_ones, dropped, bytes)
    }

    /// The first day that the stats keep, from the day of the open hour.
    pub(super) fn first_day(&self) -> i64 {
        day_of(self.counting.open().start())
            .saturating_sub(i64::from(self.stats_days).saturating_mul(DAY_MS))
    }

    /// A mark of the day `day` in the month file of that day, synced, where the day takes one.
    fn mark(&mut self, tree: &Tree, out: Option<&BackupsOut>, day: i64) -> Result<(), Closed> {
        let month = month_of(day);
        let marked = self.open_under(tree, month, out).and_then(|()| {
            match self
                .months
                .get(&month)
                .is_some_and(|file| file.takes_mark(day))
            {
                true => self.append_synced(tree, out, month, &Body::Mark(Mark::Day(day)), false),
                false => Ok(()),
            }
        });
        marked.map_err(|error| self.month_waits(error))
    }

    /// The wait of a seal whose month file failed with `error` before its commit.
    fn month_waits(&mut self, error: MonthError) -> Closed {
        self.full |= error.no_space();
        let why = error.to_string();
        let _ = self.note(&error);
        self.waits_on = Some(error);
        Closed::Waits(why)
    }

    /// Append `body` to the month file of `month`, and sync it. Where the file holds the same
    /// frame from a try whose sync failed, that frame is on the disk once the file opened again,
    /// and no copy is appended.
    fn commit(
        &mut self,
        tree: &Tree,
        out: Option<&BackupsOut>,
        month: (i32, u8),
        body: &Body<'_>,
        retry: bool,
    ) -> Result<(), MonthError> {
        self.open_under(tree, month, out)?;
        self.append_synced(tree, out, month, body, retry)
    }

    /// The step of [`Self::commit`] after the open. Where the open wrote again the frame in doubt
    /// of the file and it is `body`, the append takes it. Daily lists of a day that the file holds
    /// already append nothing. A step that fails closes the file, and keeps its last frame in
    /// doubt for the next open. In memory mode the check of the room comes before the append, with
    /// the prune by room where it does not fit; `retry` says that `body` is a seal that waits.
    fn append_synced(
        &mut self,
        tree: &Tree,
        out: Option<&BackupsOut>,
        month: (i32, u8),
        body: &Body<'_>,
        retry: bool,
    ) -> Result<(), MonthError> {
        if let Some((number, frame)) = self.settled.get(&month)
            && frame::write(*number, body).is_ok_and(|bytes| bytes == *frame)
        {
            self.settled.remove(&month);
            self.tries.wrote |= self.tries.sealing;
            return Ok(());
        }
        let Some(file) = self.months.get_mut(&month) else {
            return Err(MonthError::Broken(super::month_path(month.0, month.1)));
        };
        if let Body::DailyLists(lists) = body
            && file.holds_daily(lists.day)
        {
            return Ok(());
        }
        if self.room.is_some() {
            let frame = frame::write(file.next_number(), body)?.len() as u64;
            self.fits_append(tree, out, month, frame, retry)?;
        }
        let Some(file) = self.months.get_mut(&month) else {
            return Err(MonthError::Broken(super::month_path(month.0, month.1)));
        };
        self.tries.wrote |= self.tries.sealing;
        let written = file.append(body).map(drop).and_then(|()| file.sync());
        if written.is_err() {
            let doubt = self
                .months
                .remove(&month)
                .and_then(|file| file.in_doubt().map(<[u8]>::to_vec));
            if let Some(frame) = doubt {
                self.doubt.insert(month, frame);
            }
        }
        written
    }

    /// Open the month file of `month` where it is not open: read first, written again where a
    /// cut tore its tail, and with the frame in doubt of an earlier try written again and synced
    /// where the file holds it. That frame and its number then wait in `settled` for the append
    /// that takes them. Where the caller holds `out`, the hold that keeps a backup out, a repair
    /// of a torn tail writes under it, as the lock cannot be taken twice. With none, the repair
    /// takes the lock itself.
    pub(super) fn open_under(
        &mut self,
        tree: &Tree,
        month: (i32, u8),
        out: Option<&BackupsOut>,
    ) -> Result<(), MonthError> {
        if self.months.contains_key(&month) {
            return Ok(());
        }
        let doubt = self.doubt.remove(&month);
        match self.open_fit(tree, month, doubt.as_deref(), out) {
            Ok((file, held, wrote)) => {
                self.tries.wrote |= wrote && self.tries.sealing;
                let marks = file.next_number() == 0 && self.made_takes_mark(tree, month);
                self.months.insert(month, file);
                if let Some(settled) = held.zip(doubt) {
                    self.settled.insert(month, settled);
                }
                // A month file that the open made, or found with no valid frame, takes the mark of
                // its whole month first where a later month file or the newest seal says that it
                // can miss counts. A mark that is refused leaves the open failed, and the next
                // open tries again.
                if marks {
                    let mark = Body::Mark(Mark::Month {
                        year: month.0,
                        month: month.1,
                    });
                    if let Err(error) = self.append_synced(tree, out, month, &mark, false) {
                        self.months.remove(&month);
                        return Err(error);
                    }
                }
                Ok(())
            }
            Err(error) => {
                if let Some(frame) = doubt {
                    self.doubt.insert(month, frame);
                }
                Err(error)
            }
        }
    }

    /// [`open_month`], where in memory mode a repair that the room refuses runs the prune by
    /// room, with the file of `month` and every other protected file kept, and goes again.
    fn open_fit(
        &mut self,
        tree: &Tree,
        month: (i32, u8),
        doubt: Option<&[u8]>,
        out: Option<&BackupsOut>,
    ) -> Result<(MonthFile, Option<u32>, bool), MonthError> {
        loop {
            let refused = match open_month(tree, month, doubt, out, self.room.as_deref()) {
                Err(refused @ MonthError::NoRoom { .. }) => refused,
                opened => return opened,
            };
            self.prune_for(tree, out, month, refused)?;
        }
    }

    /// Each day that `seal` meets owes its daily lists, within the days of the stats.
    fn owe(&mut self, seal: &Seal) {
        let first_day = self.first_day();
        let end = seal
            .hour
            .saturating_add(i64::from(seal.hours).saturating_mul(HOUR_MS));
        let mut day = day_of(seal.hour).max(first_day);
        while day < end {
            self.owed
                .entry(day)
                .or_default()
                .seals
                .push(SealSummary::of(seal));
            day += DAY_MS;
        }
    }

    /// Write the daily lists of each day before the day of the open hour that owes them. A day
    /// whose lists fail stays owed, for the next close, and the days after it go on. A debt or a
    /// list of a day before the days of the stats goes first. The pass runs under one shared hold
    /// of `rollups.lock`, taken with no wait. What it came to: where a backup stalled it, or a step
    /// failed, the days that it did not write stay owed.
    pub(super) fn write_owed(&mut self, tree: &Tree, out: Option<&BackupsOut>) -> Owing {
        // While the hold of the current job of a purge stands, no daily lists take room: they go
        // after its step 4. A hold of a queued purge alone holds none, so the current job pays.
        if self.holds_lists() {
            return Owing::Purging;
        }
        let first_day = self.first_day();
        self.owed.retain(|day, _| *day >= first_day);
        self.hourly
            .retain(|_, (hour, _)| day_of(*hour) >= first_day);
        self.early_days.retain(|day, _| *day >= first_day);
        let today = day_of(self.counting.open().start());
        let days: Vec<i64> = self.owed.range(..today).map(|(day, _)| *day).collect();
        if days.is_empty() {
            return Owing::Written;
        }
        let Some(_hold) = self.hold_months(tree) else {
            return match &self.tries.stalled {
                Some(Stall::Lock(why)) => Owing::Left(Left::Lock(why.clone())),
                _ => Owing::Backup,
            };
        };
        let mut stalled = false;
        let mut left: Option<Left> = None;
        for day in days {
            let tries = self.owed.get(&day).map_or(0, |owed| owed.tries);
            let (mut hours, lists) = match self.day_lists(tree, day, tries >= OWED_TRIES) {
                Ok(found) => found,
                Err(why) => {
                    tracing::warn!(target: TARGET, day, %why, "the daily lists of a day did not read, and go at the next close");
                    if let Some(owed) = self.owed.get_mut(&day) {
                        owed.tries = owed.tries.saturating_add(1);
                    }
                    left.get_or_insert(Left::Read(why));
                    continue;
                }
            };
            // A store that still owes its origin writes none here: only its first seal gives it.
            hours.origin = match self.origin {
                Origin::At(origin) => Some(origin),
                Origin::Owed | Origin::Unknown => None,
            };
            if self.cut_off(tree, month_of(day)) {
                tracing::info!(target: TARGET, day, "the daily lists of a day of a month that went for room drop");
                self.drop_lists(day);
                continue;
            }
            let lists = fit_daily(day, hours, lists);
            let body = daily_body(day, hours, &lists);
            if let Err(error) = self.commit(tree, out, month_of(day), &body, false) {
                self.full |= error.no_space();
                // In memory mode, daily lists that the room refuses after the prune by room drop,
                // and the day leaves the debt: it reads as missing its lists.
                if self.room.is_some() && matches!(error, MonthError::NoRoom { .. }) {
                    tracing::warn!(target: TARGET, day, %error, "the daily lists of a day found no room in memory, and drop");
                    self.drop_lists(day);
                    continue;
                }
                let kept = self.note(&error);
                stalled |= kept;
                if self.warns(kept) {
                    tracing::warn!(target: TARGET, day, %error, "the daily lists of a day were not written, and go at the next close");
                }
                if !kept {
                    left.get_or_insert(Left::Write(error));
                }
                continue;
            }
            self.tries.kept_warned = false;
            self.owed.remove(&day);
            self.hourly.retain(|_, (hour, _)| day_of(*hour) != day);
        }
        // A backup that held a day goes first, as the close that ran the pass waits for it.
        match (stalled, left) {
            (true, _) => Owing::Backup,
            (false, Some(left)) => Owing::Left(left),
            (false, None) => Owing::Written,
        }
    }

    /// The daily lists of `day` drop under `lists_dropped`, and the day leaves the debt.
    fn drop_lists(&mut self, day: i64) {
        self.lists_dropped = self.lists_dropped.saturating_add(1);
        self.owed.remove(&day);
        self.hourly.retain(|_, (hour, _)| day_of(*hour) != day);
    }

    /// The hours of `day` that its lists miss and that they name, and the sum of the lists of its
    /// other hours. An hour of a run of empty hours is empty. An hour with no seal is missing, and
    /// so is one whose seal names no list, or a list that the log no longer holds. An hour whose
    /// list of names, of clients or of blocked names holds a key is named in that list. Where
    /// `tolerant`, a segment that does not read leaves the hours of its lists missing.
    fn day_lists(
        &self,
        tree: &Tree,
        day: i64,
        tolerant: bool,
    ) -> Result<(DayHours, OwnedLists), String> {
        let seals = self
            .owed
            .get(&day)
            .map_or(&[][..], |owed| owed.seals.as_slice());
        let mut wanted = Vec::new();
        for seal in seals.iter().filter(|seal| seal.hours == 1) {
            if let Some(at) = seal.lists
                && !self.hourly.contains_key(&at)
            {
                wanted.push((at, seal.hour));
            }
        }
        let read = hourly_lists(tree, &self.segments, &wanted, tolerant)
            .map_err(|error| error.to_string())?;
        let mut hours = DayHours::default();
        let mut parts: Vec<&OwnedLists> = Vec::new();
        for slot in 0..24 {
            let hour = day + slot * HOUR_MS;
            let empty = seals.iter().any(|seal| {
                seal.hours > 1
                    && seal.hour <= hour
                    && hour < seal.hour + i64::from(seal.hours) * HOUR_MS
            });
            let own: Vec<&SealSummary> = seals
                .iter()
                .filter(|seal| seal.hours == 1 && seal.hour == hour)
                .collect();
            if empty && own.is_empty() {
                continue;
            }
            let mut whole = !own.is_empty();
            for seal in own {
                let lists = seal.lists.and_then(|at| {
                    self.hourly
                        .get(&at)
                        .map(|(_, lists)| lists)
                        .or_else(|| read.get(&at))
                });
                match lists {
                    Some(lists) => {
                        for (mask, list) in hours.named.iter_mut().zip([
                            &lists.names,
                            &lists.clients,
                            &lists.blocked,
                        ]) {
                            if !list.entries.is_empty() {
                                *mask |= 1 << slot;
                            }
                        }
                        parts.push(lists);
                    }
                    None if !seal.asked => {}
                    None => whole = false,
                }
            }
            if !whole {
                hours.missing |= 1 << slot;
            }
        }
        Ok((hours, daily(&parts)))
    }
}

/// The count of the early parts of the open hour after the commit of a seal, from `parts` before
/// it. A seal that is not early ends its hour, and an early seal adds a part. Past
/// [`MAX_EARLY_PARTS`] parts, the count is unknown, as a seal cannot hold more.
pub(super) const fn parts_after(early: bool, parts: u8) -> u8 {
    match (early, parts) {
        (false, _) => 0,
        (true, parts) if parts >= MAX_EARLY_PARTS => UNKNOWN_PARTS,
        (true, parts) => parts + 1,
    }
}

/// The month file of `month`, read first, and written again where a cut tore its tail: under
/// `held`, where the caller holds the lock that keeps a backup out, else under a hold of its own.
/// Where it holds the frame `doubt`, that frame is written again and synced, and its number comes
/// back. Last, whether the open wrote the file: a repair, or the write again.
fn open_month(
    tree: &Tree,
    month: (i32, u8),
    doubt: Option<&[u8]>,
    held: Option<&BackupsOut>,
    room: Option<&MonthRoom>,
) -> Result<(MonthFile, Option<u32>, bool), MonthError> {
    let (year, number) = month;
    let mut read = read_month(tree, year, number)?;
    let repaired = read.as_ref().is_some_and(|found| found.needs_repair());
    if let Some(found) = read.as_ref().filter(|found| found.needs_repair()) {
        match held {
            Some(out) => repair(tree, out, found, room)?,
            None => {
                let out = tree
                    .backups_out()
                    .map_err(|error| MonthError::Backups(error.to_string()))?
                    .ok_or_else(|| MonthError::Kept(found.path.clone(), BACKUP_HOLDS))?;
                repair(tree, &out, found, room)?;
            }
        }
        read = read_month(tree, year, number)?;
    }
    let mut file = MonthFile::open(tree, year, number, read.as_ref())?;
    let held = doubt
        .zip(read.as_ref())
        .and_then(|(frame, read)| read.frame_of(frame).map(|(at, number)| (at, number, frame)));
    match held {
        Some((at, number, frame)) => {
            file.write_again(at, frame)?;
            Ok((file, Some(number), true))
        }
        None => Ok((file, None, repaired)),
    }
}

/// The target of the close before a question of `hour`, past the hour where the frames split:
/// the hour before it, or the hour of the clock where that is earlier.
#[must_use]
pub fn target_before(hour: i64, now: i64) -> i64 {
    hour.saturating_sub(HOUR_MS).min(hour_of(now))
}

/// The bytes of the frame of `seal` with `corrections` in place of its own.
fn seal_len(seal: &Seal, corrections: &[Correction]) -> usize {
    let mut seal = seal.clone();
    seal.corrections = corrections.to_vec();
    frame::write(0, &Body::Seal(Box::new(seal))).map_or(usize::MAX, |bytes| bytes.len())
}
