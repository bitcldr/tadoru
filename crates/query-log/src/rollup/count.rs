//! The counting of the rollups: the open hour, the next hour and the corrections of the other
//! hours, from each frame of rows or counts in the order of the log.
//!
//! The writer counts each frame after its append. A question of the open hour counts into it, and
//! one of the hour after it into the next hour, so the questions that come just before a close
//! stay out of a correction. A question of any other hour counts into a correction of that hour,
//! which the next seal holds. A correction of an hour past the days of the stats drops, and so
//! does one past the bound of the corrections in memory: each counts under `late_dropped`.
//!
//! The counting is the same at a start: the start counts the frames past the last seal again by
//! these rules, and the frames before it whose questions the seals left in the next hour.
//!
//! The writer and the start close the hours before a frame that holds a question past the next
//! hour, so that the question counts into the next hour of its own. So a seal holds corrections
//! of the hours before its own alone, and no seal of a run of empty hours holds an hour that a
//! correction holds. Only the frames of a stop can count a question past the next hour into a
//! correction, and no seal holds that correction: the close comes at no stop, and the next start
//! counts those frames again.
//!
//! A start that met a hole, where retention deleted frames that only a lost seal covered, leaves
//! a range of hours dark. A question of a dark hour counts in no hour and no correction: it counts
//! in [`Uncounted`] alone, before every other rule.

use std::collections::{BTreeMap, BTreeSet};

use crate::Kind;
use crate::frame::{CountGroup, Counters, Position, Row, Sampling};
use crate::segment::{DarkBound, Uncounted};

use super::hour::{Bounds, Hour, add_counters, add_row};
use super::runs::{Runs, is_transfer};
use super::{DAY_MS, HOUR_MS, day_of, hour_of};

/// The most hours that the corrections in memory hold: the most corrections that one seal holds.
pub const MAX_CORRECTIONS: usize = 1024;

/// The days after the day of the open hour that a mark can still take. A question of a later day
/// counts into a correction all the same, and its day takes no mark: the marks of one close stay
/// within a bound that the room of a purge can count.
pub const LATER_MARK_DAYS: u32 = 7;

/// The most UTC days that the open hour moves on in one try of the window of a purge. The try
/// pins the day of its open hour as it begins, and no close of the try moves the open hour more
/// than these days past that day, through a drain of a backlog or a step of the clock forward. A
/// close that goes further stops at that hour, and its rest waits for a later try. So the marks of
/// one try stay within the mark ranges of two days in a row, a bound that the room of a purge
/// counts.
pub const TRY_DAYS: u32 = 1;

/// The last day that a mark can take with the open hour at `open`: [`LATER_MARK_DAYS`] after its
/// day.
#[must_use]
pub fn last_mark_day(open: i64) -> i64 {
    day_of(open).saturating_add(i64::from(LATER_MARK_DAYS).saturating_mul(DAY_MS))
}

/// Where the questions of an hour go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Into {
    Open,
    Next,
    Correction,
    Late,
    Dark,
}

/// The next seal of a close: of the open hour, or of a run of empty hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// The open hour, which counted questions.
    Hour(i64),
    /// The empty hours from `start` to `end`, the end not in it.
    Run { start: i64, end: i64 },
}

impl Plan {
    /// The start of the first hour that the seal holds.
    #[must_use]
    pub const fn start(&self) -> i64 {
        match *self {
            Self::Hour(start) | Self::Run { start, .. } => start,
        }
    }

    /// The hours that the seal holds.
    #[must_use]
    pub fn hours(&self) -> u32 {
        match *self {
            Self::Hour(_) => 1,
            Self::Run { start, end } => u32::try_from((end - start) / HOUR_MS).unwrap_or(u32::MAX),
        }
    }
}

/// The counts of the rollups that no seal holds yet.
#[derive(Debug)]
pub struct Counting {
    bounds: Bounds,
    open: Hour,
    next: Hour,
    corrections: BTreeMap<i64, Counters>,
    /// How the questions of each correction were kept, by its hour.
    sampling: BTreeMap<i64, Sampling>,
    /// The last frame of rows or counts that was counted.
    covers: Option<Position>,
    /// The days of the questions that dropped since the last seal, for their marks.
    late_days: BTreeSet<i64>,
    /// The questions that dropped in this run.
    late_dropped: u64,
    stats_days: u32,
    /// The day of the open hour as the try of the window that runs began, where one runs.
    try_day: Option<i64>,
    /// The hours that the start left dark, with the questions of them that the run took.
    dark: Option<Uncounted>,
}

impl Counting {
    /// The counting from the open hour `open`, with nothing counted, within `bounds` for each of
    /// the two hours, and with corrections for `stats_days` days back.
    #[must_use]
    pub fn new(open: i64, bounds: Bounds, stats_days: u32) -> Self {
        let open = hour_of(open);
        Self {
            bounds,
            open: Hour::new(open, bounds),
            next: Hour::new(open + HOUR_MS, bounds),
            corrections: BTreeMap::new(),
            sampling: BTreeMap::new(),
            covers: None,
            late_days: BTreeSet::new(),
            late_dropped: 0,
            stats_days,
            try_day: None,
            dark: None,
        }
    }

    /// The counting from the open hour `open`, as [`Self::new`], with the hours of `dark` left
    /// dark: each question of them counts in it alone.
    #[must_use]
    pub(super) fn new_dark(open: i64, bounds: Bounds, stats_days: u32, dark: Uncounted) -> Self {
        Self {
            dark: Some(dark),
            ..Self::new(open, bounds, stats_days)
        }
    }

    /// The hours that the start left dark, with the questions of them that the run took.
    #[must_use]
    pub const fn dark(&self) -> Option<Uncounted> {
        self.dark
    }

    /// Whether the bound of the dark hours came from the clock, so each head that the run writes
    /// carries the mark of the policy.
    #[must_use]
    pub const fn policy_mark(&self) -> bool {
        matches!(
            self.dark,
            Some(Uncounted {
                bound: DarkBound::Clock | DarkBound::ClockBefore,
                ..
            })
        )
    }

    #[must_use]
    pub const fn open(&self) -> &Hour {
        &self.open
    }

    /// The bounds of each of the two hours.
    #[must_use]
    pub const fn bounds(&self) -> Bounds {
        self.bounds
    }

    pub const fn open_mut(&mut self) -> &mut Hour {
        &mut self.open
    }

    #[must_use]
    pub const fn next(&self) -> &Hour {
        &self.next
    }

    pub const fn next_mut(&mut self) -> &mut Hour {
        &mut self.next
    }

    /// The corrections that the next seal holds, their hours rising.
    #[must_use]
    pub const fn corrections(&self) -> &BTreeMap<i64, Counters> {
        &self.corrections
    }

    /// How the questions of the correction of `hour` were kept.
    #[must_use]
    pub fn sampling_of(&self, hour: i64) -> Sampling {
        self.sampling.get(&hour).copied().unwrap_or_default()
    }

    /// The days of the questions that dropped since the last seal.
    #[must_use]
    pub const fn late_days(&self) -> &BTreeSet<i64> {
        &self.late_days
    }

    /// The questions that dropped in this run.
    #[must_use]
    pub const fn late_dropped(&self) -> u64 {
        self.late_dropped
    }

    /// The last frame of rows or counts that was counted.
    #[must_use]
    pub const fn covers(&self) -> Option<Position> {
        self.covers
    }

    /// The last frame counted is at least `at`: a start that counted none past the last seal
    /// goes on from the position of that seal.
    pub fn covers_at_least(&mut self, at: Option<Position>) {
        self.covers = self.covers.max(at);
    }

    /// The days that a mark can take, the first and the last: from the first day of the stats to
    /// [`LATER_MARK_DAYS`] after the day of the open hour.
    #[must_use]
    pub fn mark_range(&self) -> (i64, i64) {
        (self.first_day(), last_mark_day(self.open.start()))
    }

    /// A try of the window of a purge begins: the day of the open hour stays pinned until
    /// [`Self::end_try`], and [`Self::try_target`] bounds each close until then.
    pub fn begin_try(&mut self) {
        self.try_day = Some(day_of(self.open.start()));
    }

    /// The try of the window that runs ended, or went back: a close goes as far as it is due.
    pub fn end_try(&mut self) {
        self.try_day = None;
    }

    /// The latest target of a close while a try of the window runs: the last hour of the day
    /// [`TRY_DAYS`] after the pinned day, so the open hour stays on one of those days. None where
    /// no try runs.
    #[must_use]
    pub fn try_target(&self) -> Option<i64> {
        self.try_day.map(|day| {
            day.saturating_add(i64::from(TRY_DAYS + 1).saturating_mul(DAY_MS))
                .saturating_sub(HOUR_MS)
        })
    }

    /// The first day that a correction can reach: `stats_days` before the day of the open hour.
    fn first_day(&self) -> i64 {
        day_of(self.open.start()).saturating_sub(i64::from(self.stats_days).saturating_mul(DAY_MS))
    }

    fn route(&self, hour: i64) -> Into {
        if self
            .dark
            .is_some_and(|dark| (dark.from..=dark.through).contains(&hour))
        {
            Into::Dark
        } else if hour == self.open.start() {
            Into::Open
        } else if hour == self.next.start() {
            Into::Next
        } else if hour < self.first_day()
            || (self.corrections.len() >= MAX_CORRECTIONS && !self.corrections.contains_key(&hour))
        {
            Into::Late
        } else {
            Into::Correction
        }
    }

    /// A question of `hour` that drops: `questions` count under `late_dropped`, and its day takes
    /// a mark where it is in [`Self::mark_range`].
    fn drop_late(&mut self, hour: i64, questions: u64) {
        self.late_dropped = self.late_dropped.saturating_add(questions);
        let (first, last) = self.mark_range();
        let day = day_of(hour);
        if hour >= first && day <= last {
            self.late_days.insert(day);
        }
    }

    /// `questions` of a dark hour count in the dark range alone.
    fn count_dark(&mut self, questions: u64) {
        if let Some(dark) = self.dark.as_mut() {
            dark.questions = dark.questions.saturating_add(questions);
        }
    }

    /// Count the frame of rows at `at`, of the run `runs`.
    pub fn count_rows(&mut self, at: Position, rows: &[Row<'_>], runs: &Runs) {
        for row in rows {
            self.count_row(row, runs, None);
        }
        self.covers = self.covers.max(Some(at));
    }

    /// Count the counts frame at `at`.
    pub fn count_groups(&mut self, at: Position, groups: &[CountGroup]) {
        for group in groups {
            self.count_group(group, None);
        }
        self.covers = self.covers.max(Some(at));
    }

    /// Count again, of the frame of rows at `at`, only the questions of the hours in `hours`,
    /// each of them the open or the next hour: the questions that the seals before left in the
    /// next hour.
    pub fn recount_rows(&mut self, at: Position, rows: &[Row<'_>], runs: &Runs, hours: &[i64]) {
        for row in rows {
            self.count_row(row, runs, Some(hours));
        }
        self.covers = self.covers.max(Some(at));
    }

    /// Count again, of the counts frame at `at`, only the groups of the hours in `hours`.
    pub fn recount_groups(&mut self, at: Position, groups: &[CountGroup], hours: &[i64]) {
        for group in groups {
            self.count_group(group, Some(hours));
        }
        self.covers = self.covers.max(Some(at));
    }

    fn count_row(&mut self, row: &Row<'_>, runs: &Runs, only: Option<&[i64]>) {
        if row.kind != Kind::Query {
            return;
        }
        let hour = hour_of(row.at);
        if only.is_some_and(|hours| !hours.contains(&hour)) {
            return;
        }
        let weight = runs.weight(row);
        match (self.route(hour), only) {
            (Into::Dark, _) => self.count_dark(1),
            (Into::Open, _) => self.open.count_row(row, weight),
            (Into::Next, _) => self.next.count_row(row, weight),
            (_, Some(_)) => {}
            (Into::Correction, None) => {
                add_row(self.corrections.entry(hour).or_default(), row);
                let sampling = self.sampling.entry(hour).or_default();
                if !is_transfer(row.qtype) {
                    sampling.add_n(u32::try_from(weight).unwrap_or(u32::MAX));
                }
            }
            (Into::Late, None) => self.drop_late(hour, 1),
        }
    }

    fn count_group(&mut self, group: &CountGroup, only: Option<&[i64]>) {
        let hour = hour_of(group.hour);
        if only.is_some_and(|hours| !hours.contains(&hour)) {
            return;
        }
        match (self.route(hour), only) {
            (Into::Dark, _) => self.count_dark(group.counters.queries),
            (Into::Open, _) => self.open.count_group(&group.counters),
            (Into::Next, _) => self.next.count_group(&group.counters),
            (_, Some(_)) => {}
            (Into::Correction, None) => {
                add_counters(self.corrections.entry(hour).or_default(), &group.counters);
                self.sampling.entry(hour).or_default().counts |= group.counters.queries > 0;
            }
            (Into::Late, None) => self.drop_late(hour, group.counters.queries),
        }
    }

    /// The next seal of a close through the hour `target`, where the open hour is before it.
    #[must_use]
    pub fn plan(&self, target: i64) -> Option<Plan> {
        let start = self.open.start();
        if start >= target {
            return None;
        }
        if !self.open.is_empty() {
            return Some(Plan::Hour(start));
        }
        let end = match self.next.is_empty() {
            true => target,
            false => self.next.start().min(target),
        };
        Some(Plan::Run { start, end })
    }

    /// The seal of `plan` is on the disk: the hours that it holds leave, and the corrections and
    /// the marks of the late questions with them.
    pub fn sealed(&mut self, plan: Plan) {
        let end = match plan {
            Plan::Hour(start) => start + HOUR_MS,
            Plan::Run { end, .. } => end,
        };
        let next = std::mem::replace(&mut self.next, Hour::new(end + HOUR_MS, self.bounds));
        match next.start() == end {
            true => {
                self.open = next;
            }
            false => {
                self.open = Hour::new(end, self.bounds);
                self.next = Hour::new(end + HOUR_MS, self.bounds);
            }
        }
        self.corrections.clear();
        self.sampling.clear();
        self.late_days.clear();
    }

    /// The early seal of the open hour is on the disk: the hour stays open from the same start,
    /// with nothing counted, so its next part holds only what comes after. The next hour stays as
    /// it is, and the corrections and the marks of the late questions leave with the seal.
    pub fn sealed_early(&mut self) {
        self.open = Hour::new(self.open.start(), self.bounds);
        self.corrections.clear();
        self.sampling.clear();
        self.late_days.clear();
    }

    /// The days `days` take a mark at the next close, before its seal, as the days of a late
    /// question do: the days of the corrections that a deleted file can have held.
    pub fn mark_days(&mut self, days: impl IntoIterator<Item = i64>) {
        self.late_days.extend(days);
    }

    /// Forget the marks of the late questions of the days from `from` up to `to`: the month file
    /// of those days went, and the next one of that month says what it holds.
    pub fn forget_late_days(&mut self, from: i64, to: i64) {
        self.late_days.retain(|day| !(from..to).contains(day));
    }

    /// Count `questions` more under `late_dropped`, for the corrections that a seal had no room
    /// for, and mark their days.
    pub fn dropped(&mut self, hours: impl IntoIterator<Item = (i64, u64)>) {
        for (hour, questions) in hours {
            self.drop_late(hour, questions);
        }
    }
}
