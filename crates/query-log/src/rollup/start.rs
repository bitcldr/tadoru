//! The start of the rollups: the month files read before the log, and the counting rebuilt from
//! the frames of the log past the seals.
//!
//! The open hour after a start is the hour after the last seal, by the order of the log. The
//! start counts each frame of rows or counts past the last seal into the open hour, the next hour
//! and the corrections, as the writer does. Before a frame that holds a question past the next
//! hour, where the clock is past the open hour, it closes the hours before the hour before that
//! question, or before the hour of the clock where that is earlier, at the position of the frame
//! before, as the writer does too: so after a run that wrote no seal, each hour of its frames
//! still has its own seal, with its devices and its lists. A close of these that waits leaves the
//! rest of the frames to the close that goes again.
//!
//! A seal leaves the questions of the hour after it, that the frames up to its position hold, in
//! the next hour, and only the seal of that hour holds them. So the start also counts again, of
//! each frame up to the last seal, the questions that the open hour or the next hour held when the
//! writer counted the frame. The start finds that hour from the seals before the frame: the hour
//! after the last of them, or for a frame before every seal the hour of the first seal, as the
//! first close of a store seals from the open hour of its first start. The open hour and the next
//! hour are then as the writer held them, devices, times and lists too, but for what a crash lost.
//!
//! A store with no seal opens at the start of the UTC day of its first question, and with no
//! question at the start of the UTC day of the clock, but never before the days of the stats. Its
//! first close seals the hours of the day before the first question as one run of empty hours.
//! The start also reads the share of corrections of the day of the open hour, and the days past
//! that owe their daily lists.
//!
//! The first hour of the store, its origin, comes from the frames of the month files: each seal and
//! each daily lists frame repeat it. Where they hold one, that is the origin, and where they hold
//! two, it is unknown. Where they hold none, the store owes its origin only where it is new on the
//! disk: no month file, and a log of one segment, number 1, with no frame of a question or of a
//! gap, no frame passed over and no torn tail. A log that held a question could have lost it,
//! and what a start repaired of the log is not kept for the next start, so every other store has
//! no origin. An early seal last on the disk, as the early seals of the open hour come, leaves the
//! count of the early parts unknown, as the start cannot know whether one went.
//!
//! An early seal keeps its hour open: the open hour after it is its own hour. The start counts
//! into that hour only the frames past the position of its last early seal, as the questions of
//! the hour up to there are in that seal. The questions of the next hour in those frames count
//! again, as for any seal.
//!
//! A start with a job of a redaction that purges takes its columns and its boundary, the number of
//! the segment that the job sealed, or none where the job has no boundary yet. No daily lists are
//! written until the job ends its purge. The replay purges the counting before each close of a
//! frame up to the boundary, or of any frame where there is no boundary, also in each later run
//! after a close that waited. It purges once more after the last such frame, so a frame past the
//! boundary counts with its keys. So no close of the start writes a key of such a column that a
//! frame up to the line put in.
//!
//! A segment whose read ends before its end, at a frame of a later version or past the budget of
//! its scan, can hold questions that no seal holds: the rollups then write nothing more in the
//! run, and the log goes on. The seals that the closes of the start wrote before that frame
//! cover only positions before it.
//!
//! A start meets a hole where the segment of the floor is not in the log, or where with no floor
//! the first segment is not segment 1: retention can have deleted frames that only a lost seal
//! covered. The head of each segment bounds the hours of the questions of the frames before it, so
//! the first head past the gap whose bound is known bounds the hours of those frames: the hour
//! after it. A head of a start takes its bound from the seals and the frames on the disk, as the
//! module `bound` says. Where no head past the gap holds one, the clock bounds them, with the
//! latest hour of a head or a question of the frames that are left. The hours from the open hour through that bound are dark: no seal
//! holds them, and each question of them counts in the dark range alone. The counting opens at the
//! hour after them. Before any seal, the start makes the file of each month again that a fault
//! deleted whole, with a mark of its month, as the marks of its days went with it.

use std::collections::BTreeSet;
use std::ops::ControlFlow;

use crate::durable::{NEW, Tree};
use crate::frame::{Body, Gone, HeadBound, Position, Seal, UNKNOWN_PARTS};
use crate::segment::{
    Aside, Damaged, DarkBound, Evidence, Frames, SegmentError, Stayed, Uncounted,
};
use crate::{Column, Kind};

use super::close::{Closed, Log, Origin, Rollups, target_before};
use super::count::Counting;
use super::frames::{Scan, Segment, walk_frames};
use super::hour::Bounds;
use super::month::{self, MonthError, Months, SealSummary, month_of};
use super::room::Hold;
use super::runs::Runs;
use super::{DAY_MS, HOUR_MS, day_of, hour_of};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::rollup::start";

/// The month files as the start reads them, before the log.
#[derive(Debug)]
pub struct Found {
    pub months: Months,
    /// The last position that a seal covers: the start of the log writes no frame at it or
    /// before it.
    pub covered: Option<Position>,
    /// The record of the files that a job of a redaction deleted, from the job in work. The read
    /// of the month files gives none: the writer sets it before each start of the rollups.
    pub gone: Vec<Gone>,
}

impl Found {
    /// Read every month file of `tree`, keeping only what a start uses of them.
    ///
    /// # Errors
    ///
    /// A file or a folder that the layer does not trust, or a read that failed.
    pub fn read(tree: &Tree) -> Result<Self, MonthError> {
        let months = Months::summary(tree)?;
        let covered = months
            .summaries()
            .iter()
            .filter_map(|seal| seal.covers)
            .max();
        Ok(Self {
            months,
            covered,
            gone: Vec::new(),
        })
    }

    /// Each seal of the month files in the order of the log: the open hour after it, and the
    /// position that it covers.
    #[must_use]
    pub fn seal_ends(&self) -> Vec<(i64, Option<Position>)> {
        self.months
            .summaries()
            .iter()
            .map(|seal| (seal.open_after(), seal.covers))
            .collect()
    }

    /// The floor of coverage of the seals `ends` with the open hour `open`, by the rule of the
    /// start of the rollups. The writer keeps its floor in a run by it.
    pub fn floor_rule(
        ends: impl IntoIterator<Item = (i64, Option<Position>)>,
        open: i64,
    ) -> Option<Position> {
        floor_of(ends, open)
    }

    /// Why a month file takes no write, where one does not: it holds a frame of a later version,
    /// or a scan of it ran out of its budget. The rollups then write nothing in the run, as a seal
    /// can then never be written.
    #[must_use]
    pub fn kept(&self) -> Option<String> {
        if let Some(path) = self.months.later() {
            return Some(format!("{path} holds a frame of a later version"));
        }
        self.months
            .files
            .iter()
            .find(|file| file.unknown)
            .map(|file| format!("{} holds frames past the budget of its scan", file.path))
    }
}

/// Why the rollups do not start, or stop in the run.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Read(#[from] SegmentError),
    /// A segment holds frames that the start could not read, which can hold questions that no
    /// seal holds.
    #[error("{0}")]
    Incomplete(String),
    /// The writes of the log stop, for this reason.
    #[error("{0}")]
    Stop(String),
}

/// In memory mode, delete each stray `.new` of the month files under the hold of the caller, or
/// a hold of its own with no wait, before any month file opens. Where a backup holds the lock, or
/// a delete fails, each stray counts at its blocks as the charge of its name, which a later prune
/// or rewrite takes over. On the disk it does nothing.
fn clear_strays(log: &dyn Log) {
    let Some(room) = log.room() else {
        return;
    };
    let tree = log.tree();
    let strays: Vec<(String, u64)> = match room.measure(tree) {
        Ok(measure) => measure.news.into_iter().collect(),
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "the stray .new files of the rollups did not list at the start");
            return;
        }
    };
    if strays.is_empty() {
        return;
    }
    let own;
    let out = match log.held() {
        Some(out) => Some(out),
        None => match tree.backups_out() {
            Ok(Some(out)) => {
                own = out;
                Some(&own)
            }
            Ok(None) => None,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the hold of the backups for the stray .new files of the rollups did not take");
                None
            }
        },
    };
    for (path, blocks) in strays {
        let removed = out.map(|out| tree.remove(out, &path));
        match removed {
            Some(Ok(())) => {
                tracing::info!(target: TARGET, path, "a stray .new of the rollups went at the start");
            }
            Some(Err(error)) => {
                tracing::warn!(target: TARGET, path, %error, "a stray .new of the rollups did not go at the start, and counts at its blocks");
                room.charge(path.trim_end_matches(NEW), blocks);
            }
            None => {
                tracing::info!(target: TARGET, path, "a backup holds the lock, so a stray .new of the rollups stays and counts at its blocks");
                room.charge(path.trim_end_matches(NEW), blocks);
            }
        }
    }
}

/// Set aside each month file of `months` with no valid frame, under the hold of `log` or a hold
/// of its own, with a copy where `copy`, which is false while a job of a redaction is in work.
/// A backup that holds the lock, or a hold that does not take, leaves each file as it is, with a
/// warning that names it and its reason in `sink`. A write of its month later in the run writes
/// it again with no copy, and else the next start tries again. A step that fails and leaves the
/// tree live leaves the start going.
fn set_aside_unreadable(
    months: &mut Months,
    now: i64,
    log: &dyn Log,
    copy: bool,
    sink: &Damaged,
) -> Result<(), StartError> {
    if !months.files.iter().any(month::MonthRead::no_valid_frame) {
        return Ok(());
    }
    let tree = log.tree();
    let held = |why: String| {
        for file in months.files.iter().filter(|file| file.no_valid_frame()) {
            tracing::warn!(target: TARGET, file = %file.path, %why, "a month file of the rollups with no valid frame is not set aside in this start, and keeps its bytes until a write of its month");
            sink.aside(Aside {
                path: file.path.clone(),
                to: None,
                stayed: Some(Stayed::Failed(why.clone())),
            });
        }
    };
    let own;
    let out = match log.held() {
        Some(out) => out,
        None => match tree.backups_out() {
            Ok(Some(out)) => {
                own = out;
                &own
            }
            Ok(None) => {
                held(HELD.to_owned());
                return Ok(());
            }
            Err(error) => {
                held(format!("the hold of the backups did not take: {error}"));
                return Ok(());
            }
        },
    };
    match month::set_aside_unreadable(
        tree,
        out,
        log.room().map(|room| &**room),
        months,
        now,
        copy,
        sink,
    ) {
        Err(error) if tree.live().is_err() => Err(StartError::Stop(format!(
            "the set aside of a month file: {error}"
        ))),
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "a month file of the rollups is not set aside in this start");
            Ok(())
        }
        Ok(()) => Ok(()),
    }
}

/// The reason in the sink of a month file that a start leaves as it is, as a backup holds the
/// lock.
pub(crate) const HELD: &str = "a backup holds the lock";

/// The floor of coverage of the seals `ends`, each the hour after its hours and the position that
/// it covers, where `open` is the open hour: the last position that a seal covers whose hours end
/// before the hour before the open hour. A start counts again from there, so each frame at or
/// before it is in a durable seal.
fn floor_of(
    ends: impl IntoIterator<Item = (i64, Option<Position>)>,
    open: i64,
) -> Option<Position> {
    ends.into_iter()
        .filter(|(end, _)| *end < open.saturating_sub(HOUR_MS))
        .filter_map(|(_, covers)| covers)
        .max()
}

/// The open hour after `seal`: the hour after its hours, or its own hour where it is early, as
/// an early seal leaves its hour open.
pub(super) fn seal_end(seal: &Seal) -> i64 {
    SealSummary::of(seal).open_after()
}

/// The place in `segments`, the segments of the log in its order, of the first one past the gap,
/// where a start meets a hole: the segment of the floor `skip` is not in the log, or with no floor
/// the first segment is not segment 1. A segment that the start set aside is not in the log.
fn gap_of(skip: Option<Position>, segments: &[Segment]) -> Option<usize> {
    let numbers: Vec<u64> = segments.iter().map(|segment| segment.number).collect();
    gap_of_numbers(skip, &numbers)
}

/// [`gap_of`] over the numbers of the segments of the log, in its order.
pub(super) fn gap_of_numbers(skip: Option<Position>, numbers: &[u64]) -> Option<usize> {
    match skip {
        Some(floor) => (!numbers.contains(&floor.segment))
            .then(|| numbers.partition_point(|number| *number < floor.segment)),
        None => numbers
            .first()
            .is_some_and(|number| *number != 1)
            .then_some(0),
    }
}

/// What a start that met a hole reads of the segments past the gap, each frame once.
#[derive(Debug, Default)]
struct Past {
    /// The bound of the first head that holds one, in the order of the log.
    bound: Option<HeadBound>,
    /// The latest open of a head.
    opened: Option<i64>,
    /// The least hour of a question of the first frame that holds one.
    first: Option<i64>,
    /// The latest hour of a question.
    latest: Option<i64>,
}

impl Past {
    /// Read every frame of `segments`: the heads, the questions of the frames of rows and the
    /// groups of the counts frames.
    fn read(tree: &Tree, segments: &[Segment]) -> Result<Self, StartError> {
        let mut past = Self::default();
        for segment in segments {
            let Some(mut frames) = Frames::open(tree, &segment.path)? else {
                continue;
            };
            let read = walk_frames(&mut frames, &mut |_, body| {
                if let Body::Head(head) = body {
                    past.opened = past.opened.max(Some(head.opened_at));
                    if past.bound.is_none() && head.bound.is_known() {
                        past.bound = Some(head.bound);
                    }
                } else if let Some((least, latest)) = hours_of(body) {
                    past.first.get_or_insert(least);
                    past.latest = past.latest.max(Some(latest));
                }
                ControlFlow::Continue(())
            })?;
            if let Scan::Incomplete(why) = read.scan {
                return Err(StartError::Incomplete(format!("{}: {why}", segment.path)));
            }
        }
        Ok(past)
    }
}

/// The bound of the clock of a hole whose heads past the gap hold none: the latest of the hour
/// of the clock, the latest open of a head and the latest hour of a question of `past`.
fn clock_bound(past: &Past, now: i64) -> i64 {
    [past.opened.map(hour_of), past.latest]
        .into_iter()
        .flatten()
        .fold(hour_of(now), i64::max)
}

/// The later of the bound `one`, where there is one, and `two`. Where a part of either rests on
/// the clock, the word of the clock stays, so the heads of the run carry the mark of the policy.
fn later_bound(one: Option<(i64, DarkBound)>, two: (i64, DarkBound)) -> (i64, DarkBound) {
    let Some(one) = one else {
        return two;
    };
    let through = one.0.max(two.0);
    let clock = |bound: DarkBound| matches!(bound, DarkBound::Clock | DarkBound::ClockBefore);
    let bound = match (one.1, two.1) {
        (DarkBound::Clock, _) | (_, DarkBound::Clock) => DarkBound::Clock,
        (one_bound, two_bound) if clock(one_bound) || clock(two_bound) => DarkBound::ClockBefore,
        _ if one.0 >= two.0 => one.1,
        _ => two.1,
    };
    (through, bound)
}

/// The months with no month file in `months` that a start that met a hole marks: from the month
/// of the oldest month file, or of `first` where that is older, to the latest month of `through`,
/// `reopen`, the clock `now` and the latest question `latest`. None before the first day of the
/// stats at `reopen`, and no more than the months of the stats, so a clock far ahead makes no
/// long run of files.
fn lost_months(
    months: &Months,
    (first, through, reopen): (i64, i64, i64),
    (now, latest): (i64, Option<i64>),
    stats_days: u32,
) -> Vec<(i32, u8)> {
    let held: BTreeSet<(i32, u8)> = months
        .files
        .iter()
        .map(|file| (file.year, file.month))
        .collect();
    let stats_from = day_of(reopen).saturating_sub(i64::from(stats_days).saturating_mul(DAY_MS));
    let oldest = held.first().copied().unwrap_or_else(|| month_of(first));
    let from = oldest.min(month_of(first)).max(month_of(stats_from));
    let to = [through, reopen, now]
        .into_iter()
        .chain(latest)
        .map(month_of)
        .fold(from, Ord::max);
    let most = usize::try_from(stats_days / 28 + 3).unwrap_or(usize::MAX);
    let mut lost = Vec::new();
    let mut at = from;
    for _ in 0..most {
        if at > to {
            break;
        }
        if !held.contains(&at) {
            lost.push(at);
        }
        at = match at {
            (year, 12) => (year.saturating_add(1), 1),
            (year, month) => (year, month + 1),
        };
    }
    lost
}

/// The least and the largest hour of the questions of a frame of rows or counts.
pub(super) fn hours_of(body: &Body<'_>) -> Option<(i64, i64)> {
    let hours: Box<dyn Iterator<Item = i64> + '_> = match body {
        Body::Rows(rows) => Box::new(
            rows.iter()
                .filter(|row| row.kind == Kind::Query)
                .map(|row| hour_of(row.at)),
        ),
        Body::Counts(groups) => Box::new(
            groups
                .iter()
                .filter(|group| group.counters.queries > 0)
                .map(|group| hour_of(group.hour)),
        ),
        _ => return None,
    };
    hours.fold(None, |span, hour| match span {
        None => Some((hour, hour)),
        Some((least, most)) => Some((least.min(hour), most.max(hour))),
    })
}

/// What the start knows of the seals, for the frames up to the last one.
#[derive(Debug)]
struct Seals {
    /// Each seal in the order of the log: the position that it covers, and the most hour after
    /// the hours of it and of each seal before it.
    then: Vec<(Option<Position>, i64)>,
    /// The hour of the first seal.
    first: Option<i64>,
}

impl Seals {
    /// The open hour of the writer when it counted the frame at `at`: the hour after the seals
    /// that it wrote before, or the hour of the first seal where it wrote none.
    fn open_at(&self, at: Position) -> Option<i64> {
        let before = self.then.partition_point(|(covers, _)| *covers < Some(at));
        match before {
            0 => self.first,
            count => Some(self.then[count - 1].1),
        }
    }
}

/// The frames of the log past the seals that a start counts, and what it knows to count them. A
/// close before a frame that waits leaves the rest for the close that goes again.
#[derive(Debug)]
pub(super) struct Replay {
    known: Seals,
    /// The frames up to here hold no question that no seal holds.
    skip: Option<Position>,
    /// The last position that a seal covers.
    covered: Option<Position>,
    /// The last position that an early seal of the open hour covers: the questions of that hour
    /// in the frames up to it are in that seal.
    early: Option<Position>,
    /// The first day of the stats at the start: a store with no seal opens no earlier.
    floor: i64,
    /// Whether the counting has its open hour: a seal was found, or a frame past them counted.
    opened: bool,
    /// The first frame not counted yet, where a close before it waited.
    from: Option<Position>,
    /// The store can still be new on the disk: no frame of the month files holds an origin, and
    /// no file and no frame read so far says that it held a question.
    new_store: bool,
    /// The purge of a job: its columns, and the number of the segment of its boundary, or none
    /// where it has none, so each frame on the disk is up to its line.
    purge: Option<(Vec<Column>, Option<u64>)>,
    /// The replay purged after the last frame up to the boundary.
    purged_past: bool,
    /// The months whose file a fault deleted, at a start that met a hole, that wait for the mark
    /// of their month: no seal goes before it.
    lost: Vec<(i32, u8)>,
}

/// The purge of a start: the columns of a job that purges, and the segment of its boundary.
pub type StartPurge<'a> = Option<(&'a [Column], Option<u64>)>;

/// Where a purge of the replay found a seal that waits, it waits as a close that waits.
fn purge_waits() -> Closed {
    Closed::Waits("a seal waits, and goes before the purge of a redaction".to_owned())
}

impl Rollups {
    /// The rollups after a start at `now`, from the month files of `found` and the frames of
    /// `segments`, the segments of the log in its order with the open one last. The closes before
    /// a frame of a later hour write to `log`. Where one of them waits, the rollups count the
    /// rest of the frames once it passes, at the next close. The run of the rows of the open
    /// segment comes from [`Rollups::take_runs`]. The close of the hours that are past comes next,
    /// by [`Rollups::close`].
    ///
    /// # Errors
    ///
    /// A segment that did not read, or whose read ended before its end, or a close that stopped
    /// the writes.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn start(
        found: Found,
        segments: Vec<Segment>,
        now: i64,
        bounds: Bounds,
        stats_days: u32,
        log: &mut dyn Log,
    ) -> Result<Self, StartError> {
        Self::start_purging(found, segments, (now, bounds, stats_days), None, log)
    }

    /// [`Self::start`], with the purge of a job of a redaction: its columns and the segment of
    /// its boundary. The replay purges before each close of a frame up to the boundary, and once
    /// after the last such frame. No daily lists are written until [`Self::purged`]. A purge means
    /// that a job is in work, so the start keeps no copy in `set-aside/`. A caller with a job in
    /// work that does not purge calls [`Self::start_into`] with no copy.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn start_purging(
        found: Found,
        segments: Vec<Segment>,
        at: (i64, Bounds, u32),
        purge: StartPurge<'_>,
        log: &mut dyn Log,
    ) -> Result<Self, StartError> {
        Self::start_into(
            found,
            segments,
            at,
            (purge, purge.is_none()),
            log,
            &Damaged::new(),
        )
    }

    /// [`Self::start_purging`], with the evidence of damage of the month files into `sink`: each
    /// frame that does not read and is no cut. Before it reads the seals, under a hold that keeps a
    /// backup out, it sets aside each month file with no valid frame, and writes it again with a
    /// mark of its month, with a copy in `set-aside/` only where `copy`. The caller gives no copy
    /// while a job of a redaction is in work, with a purge or not: a request that purges can still
    /// join the job after its step 1 emptied that folder. With no hold, the file keeps its bytes,
    /// with a warning: a write of its month later in the run writes it again with no copy, and else
    /// the next start tries again.
    ///
    /// # Errors
    ///
    /// As [`Self::start`], and a tree that stopped in a set aside.
    pub fn start_into(
        found: Found,
        segments: Vec<Segment>,
        at: (i64, Bounds, u32),
        (purge, copy): (StartPurge<'_>, bool),
        log: &mut dyn Log,
        sink: &Damaged,
    ) -> Result<Self, StartError> {
        let (now, bounds, stats_days) = at;
        let Found {
            mut months,
            covered,
            gone,
        } = found;
        for file in &months.files {
            for (from, to) in &file.damaged_at {
                let evidence = Evidence::MonthFrame {
                    from: *from,
                    to: *to,
                };
                sink.record(&file.path, None, evidence, None);
            }
        }
        clear_strays(&*log);
        set_aside_unreadable(&mut months, now, &*log, copy, sink)?;
        let seals = months.summaries();
        let sealed = seals.iter().map(|seal| seal.open_after()).max();
        let floor = day_of(now).saturating_sub(i64::from(stats_days).saturating_mul(DAY_MS));
        let open = sealed.unwrap_or_else(|| day_of(now));
        let mut most = i64::MIN;
        let known = Seals {
            then: seals
                .iter()
                .map(|seal| {
                    most = most.max(seal.open_after());
                    (seal.covers, most)
                })
                .collect(),
            first: seals.first().map(|seal| seal.hour),
        };
        // The writer counted each frame up to here while an hour before the hour before the open
        // one was open.
        let skip = floor_of(
            seals.iter().map(|seal| (seal.open_after(), seal.covers)),
            open,
        );
        // Every frame of every month file, before the seals that a crash wrote twice come once:
        // two seals of one key can hold two origins.
        let origins: BTreeSet<i64> = months
            .files
            .iter()
            .flat_map(|file| {
                let seals = file.summaries.iter().filter_map(|seal| seal.origin);
                seals.chain(file.daily.iter().filter_map(|lists| lists.origin))
            })
            .collect();
        let new_store = origins.is_empty()
            && months.files.is_empty()
            && matches!(segments.as_slice(), [only] if only.number == 1);
        let mut rollups = Self::of(
            Counting::new(open, bounds, stats_days),
            segments,
            stats_days,
        );
        rollups.purging = purge.is_some();
        rollups.origin = match (origins.len(), origins.first()) {
            (1, Some(origin)) => Origin::At(*origin),
            _ => Origin::Unknown,
        };
        // The early seals of the open hour come last in the order of the log, as each seal of a
        // later hour comes after the seal of that hour that is not early.
        if seals.last().is_some_and(|seal| seal.early) {
            rollups.early_parts = UNKNOWN_PARTS;
        }
        let early = seals
            .iter()
            .filter(|seal| seal.early && seal.hour == open)
            .filter_map(|seal| seal.covers)
            .max();
        rollups.early_covers = early;
        for seal in seals.iter().filter(|seal| seal.early) {
            let day = rollups.early_days.entry(day_of(seal.hour)).or_default();
            *day = day.saturating_add(1);
        }
        // So the first view after the start holds every seal on the disk.
        rollups.last_sealed = seals.last().map(|seal| seal.key());
        rollups.last_sealed_file = months.last_file();
        rollups.room = log.room().cloned();
        rollups.hold = log.hold();
        rollups.now = now;
        rollups.owe_found(&months, &seals);
        rollups.replay = Some(Replay {
            known,
            skip,
            covered,
            early,
            floor,
            opened: sealed.is_some(),
            from: None,
            new_store,
            purge: purge.map(|(columns, boundary)| (columns.to_vec(), boundary)),
            purged_past: false,
            lost: Vec::new(),
        });
        rollups.meet_hole(log.tree(), &months, (now, open, sealed.is_some()), &gone)?;
        drop(seals);
        drop(months);
        let replayed = rollups.replay_on(log, now)?;
        sink.note_uncounted(rollups.uncounted());
        match replayed {
            Closed::Stop(why) | Closed::Off(why) => Err(StartError::Stop(why)),
            Closed::Done | Closed::Waits(_) => Ok(rollups),
        }
    }

    /// The hours that the start left dark, with the questions of them that the run took so far.
    #[must_use]
    pub const fn uncounted(&self) -> Option<Uncounted> {
        self.counting.dark()
    }

    /// The rule of a hole and the record of a redaction, before the replay. The start meets a
    /// hole where the segment of the floor is gone, and each live entry of `gone` is a loss of
    /// its own. The two give the dark hours, the counting from the hour after them, the months that
    /// lost their file, and the days of the lost corrections. `open` is the open hour of the start,
    /// after a valid seal where `sealed`.
    fn meet_hole(
        &mut self,
        tree: &Tree,
        months: &Months,
        (now, open, sealed): (i64, i64, bool),
        gone: &[Gone],
    ) -> Result<(), StartError> {
        let Some(replay) = self.replay.as_ref() else {
            return Ok(());
        };
        let (skip, floor) = (replay.skip, replay.floor);
        let hole = match gap_of(skip, &self.segments) {
            Some(gap) => Some(Past::read(tree, &self.segments[gap..])?),
            None => None,
        };
        // The part of the hole: none where its first head past the gap is `Empty`.
        let hole_part = hole.as_ref().and_then(|past| match past.bound {
            Some(HeadBound::Empty) => None,
            Some(HeadBound::Open { hour, policy }) => Some((
                hour.saturating_add(HOUR_MS),
                match policy {
                    true => DarkBound::ClockBefore,
                    false => DarkBound::Head,
                },
            )),
            Some(HeadBound::Unknown) | None => Some((clock_bound(past, now), DarkBound::Clock)),
        });
        // The part of the record: each live entry.
        let numbers: BTreeSet<u64> = self.segments.iter().map(|segment| segment.number).collect();
        let mut live = Vec::new();
        for entry in gone {
            if skip.is_some_and(|floor| floor.segment > entry.last) {
                self.gone.below_floor(entry);
                continue;
            }
            let missing = (entry.first..=entry.last).any(|number| !numbers.contains(&number));
            if missing {
                live.push(*entry);
            }
        }
        let mut record_part: Option<(i64, DarkBound)> = None;
        let mut bounds_of = Vec::with_capacity(live.len());
        for entry in &live {
            let mut part = entry.hours.map(|(_, latest)| (latest, DarkBound::Deleted));
            if entry.unknown {
                let past = Past::read(tree, self.segments_past(entry.last))?;
                let head = match past.bound {
                    Some(HeadBound::Open { hour, policy }) => (
                        hour.saturating_add(HOUR_MS),
                        match policy {
                            true => DarkBound::ClockBefore,
                            false => DarkBound::Head,
                        },
                    ),
                    _ => (clock_bound(&past, now), DarkBound::Clock),
                };
                part = Some(later_bound(part, head));
            }
            if let Some(part) = part {
                bounds_of.push((*entry, part.0));
                record_part = Some(later_bound(record_part, part));
            }
        }
        let (through, bound) = match (hole_part, record_part) {
            (None, None) => return Ok(()),
            (Some(part), None) | (None, Some(part)) => part,
            (Some(one), Some(two)) => later_bound(Some(one), two),
        };
        // With no valid seal, the counting opens at the day of the first question, of the frames
        // left or of a live entry.
        let first = match sealed {
            true => open,
            false => {
                let left = match &hole {
                    Some(past) => past.first,
                    None if !live.is_empty() => Past::read(tree, &self.segments)?.first,
                    None => None,
                };
                let least = live
                    .iter()
                    .filter_map(|entry| entry.hours.map(|(least, _)| least))
                    .chain(left)
                    .min();
                least.map_or(open, |least| day_of(least).max(floor))
            }
        };
        let reopen = through.saturating_add(HOUR_MS).max(first);
        let dark = Uncounted {
            from: first,
            through,
            questions: 0,
            bound,
        };
        let bounds = self.counting.bounds();
        if through < first {
            // No hour is dark, as the bound is before the open hour: no frame that went reaches an
            // hour that the run counts. A bound of the clock still marks the heads of the run.
            tracing::info!(target: TARGET, first, through, ?bound, "the start meets a hole or a record of a redaction whose bound is before its open hour, so no hour is dark");
            if !bound.known() {
                self.counting =
                    Counting::new_dark(self.counting.open().start(), bounds, self.stats_days, dark);
            }
        } else {
            tracing::warn!(target: TARGET, first, through, ?bound, "the start meets a lost seal whose frames retention deleted, or a file that a redaction deleted: the hours from the first through the bound have no count");
            if let Some(past) = hole.as_ref().filter(|_| hole_part.is_some()) {
                let lost = lost_months(
                    months,
                    (first, through, reopen),
                    (now, past.latest),
                    self.stats_days,
                );
                if !lost.is_empty() {
                    tracing::warn!(target: TARGET, ?lost, "the files of these months of the rollups went whole with their marks, and are made again with a mark of their month");
                }
                if let Some(replay) = self.replay.as_mut() {
                    replay.lost = lost;
                }
            }
            self.counting = Counting::new_dark(reopen, bounds, self.stats_days, dark);
            let day = day_of(reopen);
            let bytes = months
                .files
                .iter()
                .filter_map(|file| file.correction_bytes.get(&day))
                .sum();
            self.share = (day, bytes);
            // The early seals of the first hour leave it open, and it is dark now.
            self.early_parts = 0;
            self.early_covers = None;
            if let Some(replay) = self.replay.as_mut() {
                replay.early = None;
                replay.opened = true;
            }
        }
        // The days of the corrections that the deleted files can have held take a mark at the
        // next close, before its seal: from the day of the least hour to the day of the latest,
        // or each day of the range of the marks where a question can be past the hours.
        let (from, to) = self.counting.mark_range();
        let mut marks_of = Vec::with_capacity(live.len());
        for entry in &live {
            let days = match (entry.unknown, entry.hours) {
                (false, Some((least, latest))) => (day_of(least).max(from), day_of(latest).min(to)),
                _ => (from, to),
            };
            let marked: Vec<i64> = std::iter::successors(Some(days.0), |day| {
                day.checked_add(DAY_MS).filter(|next| *next <= days.1)
            })
            .take_while(|day| *day <= days.1)
            .collect();
            if !marked.is_empty() {
                tracing::warn!(target: TARGET, first = entry.first, last = entry.last, days = marked.len(), "the days of the corrections of a file that a redaction deleted take a mark");
            }
            let months = marked
                .first()
                .zip(marked.last())
                .map(|(first, last)| (month_of(*first), month_of(*last)));
            marks_of.push((*entry, months));
            self.counting.mark_days(marked);
        }
        // An entry needs no seal of this run only where a valid seal on the disk passed its hour
        // and it adds no mark: the marks of this start are in memory until the next close writes
        // them before its seal.
        for (entry, bound) in bounds_of {
            let marks = marks_of
                .iter()
                .find(|(marked, _)| *marked == entry)
                .and_then(|(_, months)| *months);
            let passed = sealed && open > bound && marks.is_none();
            self.gone
                .take_live(&entry, bound.max(through), passed, marks);
        }
        Ok(())
    }

    /// The segments of the log past the number `number`.
    fn segments_past(&self, number: u64) -> &[Segment] {
        let at = self
            .segments
            .partition_point(|segment| segment.number <= number);
        &self.segments[at..]
    }

    /// Make the file of each month of `lost` again, with a mark of its month, under the hold of
    /// `log` or a hold of its own. Each one that is made leaves `lost`. Where one does not, the
    /// rest wait, and so does each seal: a backup that holds the lock, or a step that failed.
    fn mark_lost(&mut self, log: &dyn Log, lost: &mut Vec<(i32, u8)>) -> Closed {
        // Each try says again whether it waits for room, so a wait for room of an earlier try does
        // not stay where this one waits for another cause.
        self.full = false;
        let tree = log.tree();
        let waits =
            |why: String| Closed::Waits(format!("the mark of a month whose file went: {why}"));
        let own;
        let out = match log.held() {
            Some(out) => out,
            None => match tree.backups_out() {
                Ok(Some(out)) => {
                    own = out;
                    &own
                }
                Ok(None) => return waits(HELD.to_owned()),
                Err(error) => {
                    return waits(format!("the hold of the backups did not take: {error}"));
                }
            },
        };
        while let Some(&(year, number)) = lost.first() {
            match month::mark_lost(tree, out, (year, number), self.room.as_deref()) {
                Ok(()) => {
                    lost.remove(0);
                }
                Err(error) if tree.live().is_err() => {
                    return Closed::Stop(format!("the mark of a month whose file went: {error}"));
                }
                Err(error) => {
                    self.full = error.no_space();
                    tracing::warn!(target: TARGET, year, month = number, %error, "the file of a month whose file went is not made again yet, and the seals wait");
                    return waits(error.to_string());
                }
            }
        }
        Closed::Done
    }

    /// Whether the start still has frames to count, after a close before one of them waited.
    #[must_use]
    pub const fn replaying(&self) -> bool {
        self.replay.is_some()
    }

    /// The run of the rows at the end of the segment that the start read last, with its number,
    /// once the start counted every frame: the next frame of rows of that segment takes it.
    pub const fn take_runs(&mut self) -> Option<(u64, Runs)> {
        self.runs.take()
    }

    /// Each seal that the run committed since the last call, in its order: the hour after its
    /// hours, and the position that it covers, the same as [`Found::seal_ends`] reads at a start.
    pub fn take_committed(&mut self) -> Vec<(i64, Option<Position>)> {
        std::mem::take(&mut self.committed)
    }

    /// Count the frames that the start has left, from the first one not counted yet: the close
    /// that waited goes first. A close of them that waits again leaves the rest for the next one.
    ///
    /// # Errors
    ///
    /// A segment that did not read, or whose read ended before its end.
    pub(super) fn replay_on(&mut self, log: &mut dyn Log, now: i64) -> Result<Closed, StartError> {
        if self.replay.is_none() {
            return Ok(Closed::Done);
        }
        self.replay_runs = true;
        let replayed = self.replay_frames(log, now);
        self.replay_runs = false;
        replayed
    }

    /// [`Self::replay_on`] once the closes of the start run. Where a try of the window of a purge
    /// pins the closes and a frame needs a close past the pin, the frames from it wait for the
    /// next try, as after a close that waits, and the closes so far are done.
    fn replay_frames(&mut self, log: &mut dyn Log, now: i64) -> Result<Closed, StartError> {
        let Some(mut replay) = self.replay.take() else {
            return Ok(Closed::Done);
        };
        if !replay.lost.is_empty() {
            let mut lost = std::mem::take(&mut replay.lost);
            let marked = self.mark_lost(&*log, &mut lost);
            replay.lost = lost;
            if marked != Closed::Done {
                self.replay = Some(replay);
                return Ok(marked);
            }
        }
        if let Some(waiting) = self.waiting {
            let closed = self.close_plain(log, now, waiting);
            if closed != Closed::Done {
                self.replay = Some(replay);
                return Ok(closed);
            }
        }
        let segments = self.segments.clone();
        let last = segments.len().saturating_sub(1);
        let mut runs = Runs::new();
        for (n, segment) in segments.iter().enumerate() {
            let before = |position: Option<Position>| {
                position.is_some_and(|position| segment.number < position.segment)
            };
            if n != last && (before(replay.skip) || before(replay.from)) {
                continue;
            }
            runs = Runs::new();
            let number = segment.number;
            let Some(mut frames) = Frames::open(log.tree(), &segment.path)? else {
                replay.new_store = false;
                continue;
            };
            let mut stopped = None;
            let mut pinned = None;
            // The read ends at the frame where a close waits or stops, so no read after it can
            // hide that close behind an error of its own.
            let read = walk_frames(&mut frames, &mut |frame, body| {
                let at = Position {
                    segment: number,
                    frame,
                };
                if !matches!(body, Body::Head(_) | Body::Run(_) | Body::Start(_)) {
                    replay.new_store = false;
                }
                if let Body::Run(run) = body {
                    runs.apply(run);
                    return ControlFlow::Continue(());
                }
                let counted =
                    |position: Option<Position>| position.is_some_and(|known| at <= known);
                if counted(replay.skip) || replay.from.is_some_and(|from| at < from) {
                    return ControlFlow::Continue(());
                }
                let Some((least, latest)) = hours_of(body) else {
                    return ControlFlow::Continue(());
                };
                // A frame past the boundary keeps its keys: the purge of the frames up to the
                // boundary comes before it counts, in either of the two ways below.
                let past = replay
                    .purge
                    .as_ref()
                    .and_then(|(_, boundary)| *boundary)
                    .is_some_and(|boundary| number > boundary);
                if past && !self.purge_past(&mut replay) {
                    stopped = Some((at, purge_waits()));
                    return ControlFlow::Break(());
                }
                if Some(at) <= replay.covered {
                    // The hours that the writer held open as it counted the frame, by the open
                    // hour of the start: a dark one counts in the dark range.
                    let open = self
                        .counting
                        .dark()
                        .filter(|dark| dark.from <= dark.through)
                        .map_or_else(|| self.counting.open().start(), |dark| dark.from);
                    let mut hours = match replay.known.open_at(at) {
                        Some(then) if then == open => vec![open, open + HOUR_MS],
                        Some(then) if then == open - HOUR_MS => vec![open],
                        _ => Vec::new(),
                    };
                    // An early seal of the open hour holds its questions up to its position.
                    if Some(at) <= replay.early {
                        hours.retain(|hour| *hour != open);
                    }
                    self.recount(at, body, &runs, Some(&hours));
                    return ControlFlow::Continue(());
                }
                if !replay.opened {
                    replay.opened = true;
                    self.reopen(day_of(least).max(replay.floor));
                }
                if self.split_hour(now).is_some_and(|split| latest > split) {
                    if !past && !self.purge_replay(&replay) {
                        stopped = Some((at, purge_waits()));
                        return ControlFlow::Break(());
                    }
                    let target = target_before(latest, now);
                    let closed = self.close_plain(log, now, target);
                    if closed != Closed::Done {
                        stopped = Some((at, closed));
                        return ControlFlow::Break(());
                    }
                    if self.counting.try_target().is_some() && self.counting.open().start() < target
                    {
                        pinned = Some(at);
                        return ControlFlow::Break(());
                    }
                }
                self.recount(at, body, &runs, None);
                ControlFlow::Continue(())
            });
            if let Some(at) = pinned {
                replay.from = Some(at);
                self.replay = Some(replay);
                return Ok(Closed::Done);
            }
            match stopped {
                Some((at, Closed::Waits(why))) => {
                    replay.from = Some(at);
                    self.replay = Some(replay);
                    return Ok(Closed::Waits(why));
                }
                Some((_, closed)) => return Ok(closed),
                None => {}
            }
            let checked = read?;
            replay.new_store &= checked.passed == 0 && !checked.torn;
            if let Scan::Incomplete(why) = checked.scan {
                return Err(StartError::Incomplete(format!("{}: {why}", segment.path)));
            }
        }
        // The last frame up to the boundary counted: one purge more. A seal that waits here
        // leaves the replay with every frame counted, so its next run only purges.
        if !self.purge_past(&mut replay) {
            replay.from = Some(Position {
                segment: u64::MAX,
                frame: u32::MAX,
            });
            self.replay = Some(replay);
            return Ok(purge_waits());
        }
        if replay.new_store {
            self.origin = Origin::Owed;
        }
        self.counting.covers_at_least(replay.covered);
        self.runs = segments.last().map(|segment| (segment.number, runs));
        Ok(Closed::Done)
    }

    /// Purge the counting by the columns of the job of `replay`, before a close of a frame up to
    /// its boundary. False where a seal waits.
    fn purge_replay(&mut self, replay: &Replay) -> bool {
        match &replay.purge {
            Some((columns, _)) => self.purge(columns).is_ok(),
            None => true,
        }
    }

    /// The purge after the last frame up to the boundary, once. False where a seal waits.
    fn purge_past(&mut self, replay: &mut Replay) -> bool {
        if replay.purged_past || replay.purge.is_none() {
            return true;
        }
        if !self.purge_replay(replay) {
            return false;
        }
        replay.purged_past = true;
        true
    }

    /// The rollups of a start, with the counting `counting` and nothing else known yet.
    fn of(counting: Counting, segments: Vec<Segment>, stats_days: u32) -> Self {
        Self {
            share: (day_of(counting.open().start()), 0),
            counting,
            months: Default::default(),
            lists: None,
            owed: Default::default(),
            hourly: Default::default(),
            segments,
            stats_days,
            lists_dropped: 0,
            full: false,
            waiting: None,
            pending: None,
            doubt: Default::default(),
            settled: Default::default(),
            replay: None,
            replay_runs: false,
            runs: None,
            origin: Origin::Unknown,
            early_parts: 0,
            last_sealed: None,
            committed: Vec::new(),
            gone: Default::default(),
            early_covers: None,
            early_days: Default::default(),
            purging: false,
            purged_hours: Default::default(),
            waits_on: None,
            tries: Default::default(),
            room: None,
            hold: Hold::default(),
            now: 0,
            last_sealed_file: None,
            pruned_through: None,
            kept_from: None,
        }
    }

    /// The counting of a store with no seal opens at `open`, the start of a day. It keeps the mark
    /// of a hole whose bound came from the clock.
    fn reopen(&mut self, open: i64) {
        let bounds = self.counting.bounds();
        self.counting = match self.counting.dark() {
            Some(dark) => Counting::new_dark(open, bounds, self.stats_days, dark),
            None => Counting::new(open, bounds, self.stats_days),
        };
        self.share = (day_of(open), 0);
    }

    /// Count the frame `body` at `at`, of the run `runs`: of `hours` alone, where they are given.
    fn recount(&mut self, at: Position, body: &Body<'_>, runs: &Runs, hours: Option<&[i64]>) {
        let counting = &mut self.counting;
        match (body, hours) {
            (Body::Rows(rows), None) => counting.count_rows(at, rows, runs),
            (Body::Counts(groups), None) => counting.count_groups(at, groups),
            (Body::Rows(rows), Some(hours)) => counting.recount_rows(at, rows, runs, hours),
            (Body::Counts(groups), Some(hours)) => counting.recount_groups(at, groups, hours),
            _ => {}
        }
    }

    /// The days that the seals of `months` meet within the days of the stats, and that hold no
    /// daily lists, owe them. The share of corrections of the day of the open hour.
    fn owe_found(&mut self, months: &Months, seals: &[&SealSummary]) {
        let open = self.counting.open().start();
        let first_day =
            day_of(open).saturating_sub(i64::from(self.stats_days).saturating_mul(DAY_MS));
        let listed: BTreeSet<i64> = months
            .files
            .iter()
            .flat_map(|file| file.daily.iter().map(|lists| lists.day))
            .collect();
        for seal in seals {
            let end = seal
                .hour
                .saturating_add(i64::from(seal.hours).saturating_mul(HOUR_MS));
            let mut day = day_of(seal.hour).max(first_day);
            while day < end {
                if !listed.contains(&day) {
                    let owed = self.owed.entry(day).or_default();
                    owed.seals.push(**seal);
                }
                day += DAY_MS;
            }
        }
        self.share.1 = months
            .files
            .iter()
            .filter_map(|file| file.correction_bytes.get(&self.share.0))
            .sum();
    }
}
