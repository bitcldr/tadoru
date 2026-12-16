//! A bench for the tests of the rollups: a store with a recorder, the segment log with its open
//! segment, and the rollups that count each frame after its append and close the hours after a
//! sync, as the writer does. As the writer, it also closes the hours before a question past the
//! next hour, after a sync, before the frame of that question; the raw appends do not. A start
//! reads the month files, starts the log, and starts the rollups, as the start of a run does.
//! Also the two counts that the tests compare: of every question that the frames of the log hold,
//! and of what the seals and their corrections hold.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use super::close::{Closed, Log, LogFault, Rollups, target_before};
use super::frames::{Segment, each_frame};
use super::hour::{Bounds, OPEN_HOUR, add_counters, add_row};
use super::hour_of;
use super::month::Months;
use super::room::{Hold as PurgeHold, MonthRoom};
use super::runs::{Runs, is_transfer};
use super::start::{Found, StartError};
use crate::Kind;
use crate::OneIn;
use crate::durable::Tree;
use crate::frame::{Body, CountGroup, Counters, Position, Row, Run, Sampling};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::segment::{self, AppendError, Damaged, OpenSegment, Start, segment_bytes};

/// The store of the bench.
pub(crate) const STORE: [u8; 16] = [9; 16];

fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// A lock that keeps a backup out and that one process cannot take twice, as the lock of the
/// store: a second take while the first is held finds it held.
pub(crate) fn once() -> Arc<dyn KeepBackupsOut> {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Taken(Arc<AtomicBool>);
    impl Drop for Taken {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let held = Arc::new(AtomicBool::new(false));
    Arc::new(move || {
        Ok((!held.swap(true, Ordering::SeqCst)).then(|| Box::new(Taken(held.clone())) as Hold))
    })
}

/// The segment log of the bench, as the log of a close.
pub(crate) struct Segments {
    pub(crate) tree: Tree,
    pub(crate) open: Option<OpenSegment>,
    next_number: u64,
    /// The run of the rows of the open segment.
    pub(crate) runs: Runs,
    /// The wall clock, for the day of a new segment.
    pub(crate) now: i64,
    /// The account of the month files where the bench runs in memory mode.
    pub(crate) room: Option<Arc<MonthRoom>>,
    /// What the holds of the purges keep, as a test sets it.
    pub(crate) hold: PurgeHold,
}

impl Segments {
    /// Seal the open segment by `rule`, and open the next one.
    fn roll(&mut self, rule: segment::Rule) -> Result<(), LogFault> {
        let open = self.open.take().ok_or(LogFault::Again)?;
        let number = open.number();
        open.seal(rule)
            .map_err(|error| LogFault::Stop(error.to_string()))?;
        self.next_number = number + 1;
        let next = segment::open_next(
            &self.tree,
            STORE,
            self.next_number,
            self.now,
            segment_bytes(1024),
        )
        .map_err(|error| LogFault::Stop(error.to_string()))?;
        self.open = Some(next);
        self.runs = Runs::new();
        Ok(())
    }

    /// Seal the open segment by the rule of a redaction, and open the next one, as step 3 of a
    /// job does.
    pub(crate) fn seal_for_redaction(&mut self) {
        Log::sync(self).unwrap();
        self.roll(segment::Rule::Redaction).unwrap();
    }

    /// Append a frame of rows kept as one in `one_in`, with the run frame that the open segment
    /// needs before it.
    fn append_rows(&mut self, body: &Body<'_>, one_in: OneIn) -> Result<Position, LogFault> {
        for _ in 0..3 {
            let open = self.open.as_mut().ok_or(LogFault::Again)?;
            if self.runs.one_in() != one_in
                && let Body::Rows(rows) = body
            {
                let run = Run {
                    first_id: rows[0].id,
                    one_in,
                };
                match open.append(&Body::Run(run)) {
                    Ok(_) => self.runs = Runs::of(one_in),
                    Err(AppendError::SealFirst(rule)) => {
                        self.roll(rule)?;
                        continue;
                    }
                    Err(_) => return self.repaired(),
                }
            }
            let open = self.open.as_mut().ok_or(LogFault::Again)?;
            match open.append(body) {
                Ok(at) => return Ok(at),
                Err(AppendError::SealFirst(rule)) => self.roll(rule)?,
                Err(_) => return self.repaired(),
            }
        }
        Err(LogFault::Stop("a new segment refused a frame".to_owned()))
    }

    /// The run of the rows at the end of the segment that the start of `rollups` read last, where
    /// that segment is still the open one.
    pub(crate) fn take_runs(&mut self, rollups: &mut Rollups) {
        if let Some((number, runs)) = rollups.take_runs()
            && self
                .open
                .as_ref()
                .is_some_and(|open| open.number() == number)
        {
            self.runs = runs;
        }
    }

    fn repaired<T>(&mut self) -> Result<T, LogFault> {
        let open = self.open.as_mut().ok_or(LogFault::Again)?;
        match open.repair() {
            Ok(()) => Err(LogFault::Again),
            Err(error) => Err(LogFault::Stop(error.to_string())),
        }
    }
}

impl Log for Segments {
    fn append(&mut self, body: &Body<'_>) -> Result<Position, LogFault> {
        for _ in 0..2 {
            let open = self.open.as_mut().ok_or(LogFault::Again)?;
            match open.append(body) {
                Ok(at) => return Ok(at),
                Err(AppendError::SealFirst(rule)) => self.roll(rule)?,
                Err(_) => return self.repaired(),
            }
        }
        Err(LogFault::Stop("a new segment refused a frame".to_owned()))
    }

    fn sync(&mut self) -> Result<(), LogFault> {
        let open = self.open.as_mut().ok_or(LogFault::Again)?;
        if open.sync().is_err() {
            open.repair()
                .map_err(|error| LogFault::Stop(error.to_string()))?;
        }
        Ok(())
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn segment(&self) -> Option<Segment> {
        self.open.as_ref().map(|open| Segment {
            number: open.number(),
            path: open.place().path(),
        })
    }

    fn room(&self) -> Option<&Arc<MonthRoom>> {
        self.room.as_ref()
    }

    fn hold(&self) -> PurgeHold {
        self.hold
    }
}

/// The purge of a job of a redaction that a start of the bench takes: its columns and the
/// segment of its boundary.
pub(crate) type Purge<'a> = Option<(&'a [crate::Column], Option<u64>)>;

/// A run of the bench: the log and the rollups, on the store at `root`.
pub(crate) struct Bench {
    pub(crate) log: Segments,
    pub(crate) rollups: Rollups,
    pub(crate) next_id: u64,
}

impl Bench {
    /// The start of a run at `now` on the store under `root`, within `bounds`, keeping
    /// `stats_days` days: the month files, the log, and the rollups with the close of the hours
    /// that are past. Its close.
    pub(crate) fn start(root: &Path, now: i64, bounds: Bounds, stats_days: u32) -> (Self, Closed) {
        Self::try_start(root, now, bounds, stats_days).unwrap()
    }

    /// The start of a run, as [`Self::start`], or why the rollups do not start.
    pub(crate) fn try_start(
        root: &Path,
        now: i64,
        bounds: Bounds,
        stats_days: u32,
    ) -> Result<(Self, Closed), StartError> {
        Self::try_start_with(root, now, bounds, stats_days, free())
    }

    /// The start of a run, as [`Self::try_start`], with `keep_out` as the lock that keeps a backup
    /// out.
    pub(crate) fn try_start_with(
        root: &Path,
        now: i64,
        bounds: Bounds,
        stats_days: u32,
        keep_out: Arc<dyn KeepBackupsOut>,
    ) -> Result<(Self, Closed), StartError> {
        Self::try_start_purging(root, (now, bounds, stats_days), keep_out, None)
    }

    /// The start of a run, as [`Self::try_start_with`], with the purge of a job of a redaction:
    /// its columns and the segment of its boundary.
    pub(crate) fn try_start_purging(
        root: &Path,
        at: (i64, Bounds, u32),
        keep_out: Arc<dyn KeepBackupsOut>,
        purge: Purge<'_>,
    ) -> Result<(Self, Closed), StartError> {
        Self::try_start_into(root, at, keep_out, purge, &Damaged::new())
    }

    /// The start of a run, as [`Self::try_start_purging`], with the evidence of damage of the
    /// rollups into `sink`.
    pub(crate) fn try_start_into(
        root: &Path,
        at: (i64, Bounds, u32),
        keep_out: Arc<dyn KeepBackupsOut>,
        purge: Purge<'_>,
        sink: &Damaged,
    ) -> Result<(Self, Closed), StartError> {
        Self::try_start_in(root, at, keep_out, (purge, sink), None)
    }

    /// The start of a run in memory mode, with the month files in the half `half`, on the pages
    /// of the tree, at `now` and with `stats_days` days of the stats.
    pub(crate) fn in_memory(root: &Path, now: i64, stats_days: u32, half: u64) -> (Self, Closed) {
        Self::try_start_in(
            root,
            (now, OPEN_HOUR, stats_days),
            free(),
            (None, &Damaged::new()),
            Some(half),
        )
        .unwrap()
    }

    /// The start of a run, as [`Self::try_start_into`], in memory mode where `half` is some.
    pub(crate) fn try_start_in(
        root: &Path,
        at: (i64, Bounds, u32),
        keep_out: Arc<dyn KeepBackupsOut>,
        purge: (Purge<'_>, &Damaged),
        half: Option<u64>,
    ) -> Result<(Self, Closed), StartError> {
        Self::try_start_gone(root, at, keep_out, purge, (half, Vec::new()))
    }

    /// The start of a run at `now`, as [`Self::start`], with the record `gone` of a job of a
    /// redaction.
    pub(crate) fn start_gone(
        root: &Path,
        now: i64,
        gone: Vec<crate::frame::Gone>,
    ) -> (Self, Closed) {
        Self::try_start_gone(
            root,
            (now, OPEN_HOUR, 400),
            free(),
            (None, &Damaged::new()),
            (None, gone),
        )
        .unwrap()
    }

    /// The start of a run, as [`Self::try_start_in`], with the record `gone` of a job of a
    /// redaction.
    pub(crate) fn try_start_gone(
        root: &Path,
        (now, bounds, stats_days): (i64, Bounds, u32),
        keep_out: Arc<dyn KeepBackupsOut>,
        (purge, sink): (Purge<'_>, &Damaged),
        (half, gone): (Option<u64>, Vec<crate::frame::Gone>),
    ) -> Result<(Self, Closed), StartError> {
        let tree = Tree::make(root, "telemetry", keep_out).unwrap();
        let mut found = Found::read(&tree).unwrap();
        found.gone = gone;
        assert_eq!(
            found.kept(),
            None,
            "the bench takes no month file of a later version"
        );
        let begin = Start {
            store: STORE,
            now,
            covered: found.covered,
            size_bound: segment_bytes(1024),
            bound: crate::frame::HeadBound::Unknown,
        };
        let started = segment::start(&tree, &begin).unwrap();
        let open = started.open;
        let mut segments: Vec<Segment> = started
            .segments
            .iter()
            .filter_map(|known| {
                known.number.map(|number| Segment {
                    number,
                    path: known.place.path(),
                })
            })
            .collect();
        segments.push(Segment {
            number: open.number(),
            path: open.place().path(),
        });
        let next_id = started.report.newest().map_or(1, |newest| newest + 1);
        let room = half.map(|half| Arc::new(MonthRoom::new(half, tree.block_size().unwrap())));
        let mut log = Segments {
            next_number: open.number() + 1,
            tree,
            open: Some(open),
            runs: Runs::new(),
            now,
            room,
            hold: PurgeHold::default(),
        };
        let mut rollups = Rollups::start_into(
            found,
            segments,
            (now, bounds, stats_days),
            (purge, purge.is_none()),
            &mut log,
            sink,
        )?;
        log.take_runs(&mut rollups);
        let mut bench = Self {
            log,
            rollups,
            next_id,
        };
        let closed = bench.close(now);
        Ok((bench, closed))
    }

    /// A run on an empty store, at `now`.
    pub(crate) fn fresh(root: &Path, now: i64) -> Self {
        Self::start(root, now, OPEN_HOUR, 400).0
    }

    /// Append the frames of `rows`, kept as one in `one_in`, each row with the next id, and count
    /// each: a row past the next hour ends the frame before it, and the hours before its hour
    /// close first, as the writer does. The position of the last frame.
    pub(crate) fn rows(&mut self, rows: Vec<Row<'static>>, one_in: OneIn) -> Position {
        let mut frame = Vec::new();
        let mut last = None;
        for row in rows {
            let hour = hour_of(row.at);
            if self
                .rollups
                .split_hour(self.log.now)
                .is_some_and(|split| hour > split)
            {
                if !frame.is_empty() {
                    last = Some(self.rows_raw(std::mem::take(&mut frame), one_in));
                }
                self.close_before(hour);
            }
            frame.push(row);
        }
        match frame.is_empty() {
            true => last.expect("a row"),
            false => self.rows_raw(frame, one_in),
        }
    }

    /// Append one frame of `rows`, kept as one in `one_in`, each with the next id, and sync it,
    /// with no count of it: as a run whose rollups are off writes it.
    pub(crate) fn rows_unseen(&mut self, mut rows: Vec<Row<'static>>, one_in: OneIn) -> Position {
        for row in &mut rows {
            row.id = self.next_id;
            self.next_id += 1;
        }
        let at = self.log.append_rows(&Body::Rows(rows), one_in).unwrap();
        Log::sync(&mut self.log).unwrap();
        at
    }

    /// Append one counts frame of `groups`, and sync it, with no count of it.
    pub(crate) fn counts_unseen(&mut self, groups: Vec<CountGroup>) -> Position {
        let at = Log::append(&mut self.log, &Body::Counts(groups)).unwrap();
        Log::sync(&mut self.log).unwrap();
        at
    }

    /// Append one frame of `rows`, kept as one in `one_in`, each with the next id, and count it,
    /// with no close before it.
    pub(crate) fn rows_raw(&mut self, mut rows: Vec<Row<'static>>, one_in: OneIn) -> Position {
        for row in &mut rows {
            row.id = self.next_id;
            self.next_id += 1;
        }
        let body = Body::Rows(rows);
        let at = self.log.append_rows(&body, one_in).unwrap();
        if let Body::Rows(rows) = &body {
            self.rollups
                .counting_mut()
                .count_rows(at, rows, &Runs::of(one_in));
        }
        at
    }

    /// Append the counts frames of `groups` and count each: a group past the next hour ends the
    /// frame before it, and the hours before its hour close first, as the writer does. The
    /// position of the last frame.
    pub(crate) fn counts(&mut self, groups: Vec<CountGroup>) -> Position {
        let mut frame = Vec::new();
        let mut last = None;
        for group in groups {
            let hour = hour_of(group.hour);
            if self
                .rollups
                .split_hour(self.log.now)
                .is_some_and(|split| hour > split)
            {
                if !frame.is_empty() {
                    last = Some(self.counts_raw(std::mem::take(&mut frame)));
                }
                self.close_before(hour);
            }
            frame.push(group);
        }
        match frame.is_empty() {
            true => last.expect("a group"),
            false => self.counts_raw(frame),
        }
    }

    /// Append one counts frame of `groups`, and count it, with no close before it.
    pub(crate) fn counts_raw(&mut self, groups: Vec<CountGroup>) -> Position {
        let body = Body::Counts(groups);
        let at = Log::append(&mut self.log, &body).unwrap();
        if let Body::Counts(groups) = &body {
            self.rollups.counting_mut().count_groups(at, groups);
        }
        at
    }

    /// The sync, and the close of the hours before the hour before `hour`, so that `hour` is the
    /// next hour, or before the hour of the clock where that is earlier.
    fn close_before(&mut self, hour: i64) {
        Log::sync(&mut self.log).unwrap();
        let now = self.log.now;
        self.rollups
            .close_to(&mut self.log, now, target_before(hour, now));
        self.log.take_runs(&mut self.rollups);
    }

    /// The end of a flush at `now`: the roll of a day, the sync, and the close of the hours before
    /// the hour of `now`.
    pub(crate) fn flush(&mut self, now: i64) -> Closed {
        self.log.now = now;
        if let Some(rule) = self.log.open.as_ref().and_then(|open| open.due(now)) {
            self.log.roll(rule).unwrap();
        }
        Log::sync(&mut self.log).unwrap();
        self.close(now)
    }

    /// The close of the hours before the hour of `now`.
    pub(crate) fn close(&mut self, now: i64) -> Closed {
        self.log.now = now;
        let closed = self.rollups.close(&mut self.log, now);
        self.log.take_runs(&mut self.rollups);
        closed
    }
}

/// The questions of every frame of rows and every counts frame of the log under `root`, by hour.
pub(crate) fn in_the_log(root: &Path) -> BTreeMap<i64, Counters> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    let mut by_hour: BTreeMap<i64, Counters> = BTreeMap::new();
    for path in segment_paths(&root.join("telemetry")) {
        each_frame(&tree, &path, &mut |_, body| match body {
            Body::Rows(rows) => {
                for row in rows.iter().filter(|row| row.kind == Kind::Query) {
                    add_row(by_hour.entry(hour_of(row.at)).or_default(), row);
                }
            }
            Body::Counts(groups) => {
                for group in groups {
                    add_counters(by_hour.entry(group.hour).or_default(), &group.counters);
                }
            }
            _ => {}
        })
        .unwrap();
    }
    by_hour.retain(|_, counters| counters.queries > 0);
    by_hour
}

/// How the log under `root` kept the questions of each hour: the N of the run of each row of a
/// question that is not a transfer, and whether a counts group holds one. An hour of none is not
/// there.
pub(crate) fn sampling_in_the_log(root: &Path) -> BTreeMap<i64, Sampling> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    let mut by_hour: BTreeMap<i64, Sampling> = BTreeMap::new();
    for path in segment_paths(&root.join("telemetry")) {
        let mut runs = Runs::new();
        each_frame(&tree, &path, &mut |_, body| match body {
            Body::Run(run) => runs.apply(run),
            Body::Rows(rows) => {
                for row in rows
                    .iter()
                    .filter(|row| row.kind == Kind::Query && !is_transfer(row.qtype))
                {
                    by_hour
                        .entry(hour_of(row.at))
                        .or_default()
                        .add_n(runs.one_in().get());
                }
            }
            Body::Counts(groups) => {
                for group in groups.iter().filter(|group| group.counters.queries > 0) {
                    by_hour.entry(group.hour).or_default().counts = true;
                }
            }
            _ => {}
        })
        .unwrap();
    }
    by_hour
}

/// How the seals and their corrections of the month files under `root` say that the questions
/// of each hour were kept. An hour of none is not there.
pub(crate) fn sampling_in_the_seals(root: &Path) -> BTreeMap<i64, Sampling> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    let months = Months::read(&tree).unwrap();
    let mut by_hour: BTreeMap<i64, Sampling> = BTreeMap::new();
    for seal in months.seals() {
        by_hour.entry(seal.hour).or_default().add(seal.sampling);
        for correction in &seal.corrections {
            by_hour
                .entry(correction.hour)
                .or_default()
                .add(correction.sampling);
        }
    }
    by_hour.retain(|_, sampling| *sampling != Sampling::default());
    by_hour
}

/// The path of each segment file under `telemetry`, below it.
pub(crate) fn segment_paths(telemetry: &Path) -> Vec<String> {
    let mut paths = Vec::new();
    let mut walk = vec![telemetry.join("log")];
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
            } else if path.extension().is_some_and(|extension| extension == "seg") {
                let below = path.strip_prefix(telemetry).unwrap();
                paths.push(below.to_string_lossy().into_owned());
            }
        }
    }
    paths.sort();
    paths
}

/// The questions that the seals and their corrections of the month files under `root` hold, by
/// hour.
pub(crate) fn in_the_seals(root: &Path) -> BTreeMap<i64, Counters> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    let months = Months::read(&tree).unwrap();
    let mut by_hour: BTreeMap<i64, Counters> = BTreeMap::new();
    for seal in months.seals() {
        if seal.counters.queries > 0 {
            add_counters(by_hour.entry(seal.hour).or_default(), &seal.counters);
        }
        for correction in &seal.corrections {
            add_counters(
                by_hour.entry(correction.hour).or_default(),
                &correction.counters,
            );
        }
    }
    by_hour
}

/// `counters` with its types and codes in the order of their keys, so two counts of the same
/// questions in another order compare equal.
pub(crate) fn sorted(mut counters: Counters) -> Counters {
    counters.types.sort_unstable();
    counters.rcodes.sort_unstable();
    counters
}

/// Whether the two counts by hour hold the same questions, each hour alike.
pub(crate) fn same(one: &BTreeMap<i64, Counters>, two: &BTreeMap<i64, Counters>) -> bool {
    let norm = |counts: &BTreeMap<i64, Counters>| -> BTreeMap<i64, Counters> {
        counts
            .iter()
            .filter(|(_, counters)| counters.queries > 0)
            .map(|(hour, counters)| (*hour, sorted(counters.clone())))
            .collect()
    };
    norm(one) == norm(two)
}

/// The questions of the counts by hour.
pub(crate) fn questions(counts: &BTreeMap<i64, Counters>) -> u64 {
    counts.values().map(|counters| counters.queries).sum()
}
