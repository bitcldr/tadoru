//! The partition of a top read: what it knows of each hour, and how each UTC day of its range is
//! judged. A day takes the hourly lists of its hours where each hour of it is outside, open, or
//! whole with no question or with a list that reads. Else it takes its daily lists frame whole,
//! where it has one that the cutoff of the view allows. Else it takes the hourly lists that it
//! has.
//!
//! The totals and `kept` come from the known counters of the hours that a day takes, never from
//! the weights of its lists: the hours of the range for hourly lists, and all 24 hours of a day
//! for daily lists.

use std::sync::Arc;

use crate::frame::{Position, Sampling, Seal};
use crate::kept::HourKept;
use crate::rollup::{DAY_MS, HOUR_MS};

use super::catalog::{DailyEntry, SealEntry, Summary};
use super::span::{Parts, State};
use super::view::ViewHour;

/// What a top read knows of one hour: its known counters, its sampling, its parts and its flags.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct HourTop {
    pub(super) queries: u64,
    pub(super) blocked: u64,
    pub(super) sampling: Sampling,
    pub(super) found: Parts,
    flags: u8,
}

const NO_LIST: u8 = 1;
const PURGED: u8 = 2;
const CORRECTIONS: u8 = 4;

impl HourTop {
    fn add(&mut self, queries: u64, blocked: u64, sampling: Sampling) {
        self.queries = self.queries.saturating_add(queries);
        self.blocked = self.blocked.saturating_add(blocked);
        self.sampling.add(sampling);
    }

    const fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// A seal of it names no list.
    pub(super) const fn no_list(&self) -> bool {
        self.has(NO_LIST)
    }

    pub(super) const fn purged(&self) -> bool {
        self.has(PURGED)
    }

    pub(super) const fn corrections(&self) -> bool {
        self.has(CORRECTIONS)
    }

    /// Whether it holds a question that the read knows of.
    pub(super) const fn questions(&self) -> bool {
        self.queries > 0
    }

    /// What the rows of its questions were kept as.
    pub(super) fn kept(&self) -> HourKept {
        HourKept::of_hour(
            self.sampling.n.map(|(low, high)| (low.into(), high.into())),
            self.sampling.counts,
        )
    }

    /// Whether a sampled log or counts alone gave it questions: its lists then stand for
    /// questions that no row holds.
    pub(super) fn sampled(&self) -> bool {
        self.sampling.counts || self.sampling.n.is_some_and(|(_, high)| high > 1)
    }
}

/// The place of the list of a seal, and the blocked questions of that seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ListPlace {
    pub(super) segment: u64,
    pub(super) blocked: u64,
    pub(super) frame: u32,
    /// The place of its hour in the hours of the read.
    index: u32,
}

impl ListPlace {
    pub(super) const fn position(&self) -> Position {
        Position {
            segment: self.segment,
            frame: self.frame,
        }
    }
}

/// The hours of a top read, one entry for each hour from `base` on, and the places of the lists
/// of their seals, by the place of their hours.
#[derive(Debug)]
pub(super) struct Places {
    base: i64,
    hours: Vec<HourTop>,
    lists: Vec<ListPlace>,
}

impl Places {
    /// The `count` hours from `base` on, with nothing known of them.
    pub(super) fn new(base: i64, count: usize) -> Self {
        Self {
            base,
            hours: vec![HourTop::default(); count],
            lists: Vec::new(),
        }
    }

    fn index(&self, hour: i64) -> Option<usize> {
        let offset = hour.checked_sub(self.base)?;
        if offset < 0 {
            return None;
        }
        usize::try_from(offset / HOUR_MS)
            .ok()
            .filter(|index| *index < self.hours.len())
    }

    /// What the read knows of `hour`.
    pub(super) fn of(&self, hour: i64) -> HourTop {
        self.index(hour)
            .map_or_else(HourTop::default, |index| self.hours[index])
    }

    pub(super) fn add_correction(
        &mut self,
        hour: i64,
        queries: u64,
        blocked: u64,
        sampling: Sampling,
    ) {
        if let Some(index) = self.index(hour) {
            let sum = &mut self.hours[index];
            sum.add(queries, blocked, sampling);
            sum.flags |= CORRECTIONS;
            sum.found.corrections = true;
        }
    }

    pub(super) fn add_view(&mut self, hour: &ViewHour) {
        if let Some(index) = self.index(hour.start) {
            let counters = &hour.figures.counters;
            self.hours[index].add(counters.queries, counters.blocked, hour.figures.sampling);
        }
    }

    /// Count `seal` of `entry` in each of its hours that the read holds, as the hours of `hourly`
    /// count it.
    pub(super) fn add_seal(&mut self, entry: &SealEntry, seal: &Seal) {
        let last = self.hours.len();
        let Some(first) = self.index(entry.hour().max(self.base)) else {
            return;
        };
        let hours = usize::try_from(entry.hours).unwrap_or(usize::MAX);
        let skipped = usize::try_from((entry.hour().max(self.base) - entry.hour()) / HOUR_MS)
            .unwrap_or(usize::MAX);
        let end = first
            .saturating_add(hours.saturating_sub(skipped))
            .min(last);
        for index in first..end {
            let sum = &mut self.hours[index];
            match (index == first && skipped == 0, entry.early()) {
                (true, true) => sum.found.early = sum.found.early.saturating_add(1),
                (true, false) => sum.found.ordinary = Some(entry.early_parts()),
                (false, _) => sum.found.ordinary = Some(0),
            }
            if seal.hours == 1 {
                sum.add(seal.counters.queries, seal.counters.blocked, seal.sampling);
                if seal.purged {
                    sum.flags |= PURGED;
                }
                match entry.lists() {
                    None => sum.flags |= NO_LIST,
                    Some(at) => self.lists.push(ListPlace {
                        segment: at.segment,
                        blocked: seal.counters.blocked,
                        frame: at.frame,
                        index: u32::try_from(index).unwrap_or(u32::MAX),
                    }),
                }
            }
        }
    }

    /// Order the places of the lists by their hours, once every seal is in.
    pub(super) fn sort(&mut self) {
        self.lists.sort_by_key(|place| place.index);
        self.lists.shrink_to_fit();
    }

    /// The places of the lists of the seals of `hour`, after [`Self::sort`].
    pub(super) fn lists_of(&self, hour: i64) -> &[ListPlace] {
        let Some(index) = self.index(hour).and_then(|index| u32::try_from(index).ok()) else {
            return &[];
        };
        let from = self.lists.partition_point(|place| place.index < index);
        let to = self.lists.partition_point(|place| place.index <= index);
        &self.lists[from..to]
    }

    /// The places of the lists that it holds.
    #[cfg(test)]
    pub(super) fn list_count(&self) -> usize {
        self.lists.len()
    }

    /// The bytes that it holds.
    pub(super) fn bytes(&self) -> usize {
        self.hours.capacity() * size_of::<HourTop>()
            + self.lists.capacity() * size_of::<ListPlace>()
    }
}

/// Whether an hour in `state` that the read knows as `sum` can be exact by its counters and its
/// parts: no part of it went, no correction, no purge and no sampling.
pub(super) fn hour_exact(state: State, sum: &HourTop) -> bool {
    !matches!(
        state,
        State::Missing | State::PartMissing | State::Corrections
    ) && !sum.corrections()
        && !sum.purged()
        && !sum.sampled()
}

/// Whether an hour in `state` lets its day take its hourly lists: outside, open, or whole with
/// no question or with a list that reads. A missing hour or a part that went has no known count,
/// so its day takes its daily lists where it can.
pub(super) fn takes_hourly(state: State, sum: &HourTop, has_list: bool) -> bool {
    match state {
        State::Outside | State::Open => true,
        State::Whole => !sum.questions() || has_list,
        State::Missing | State::PartMissing | State::Corrections => false,
    }
}

/// The daily lists frame of the day that starts at `day`, and the place of its file, where the
/// cutoff of the view allows it: the day ends at or before the open hour of the view, or no view
/// is there. The daily lists of a later day can sum seals that the view still counts.
pub(super) fn daily_of(
    files: &[Arc<Summary>],
    day: i64,
    open: Option<i64>,
) -> Option<(usize, DailyEntry)> {
    if open.is_some_and(|open| day.saturating_add(DAY_MS) > open) {
        return None;
    }
    files.iter().enumerate().find_map(|(file, summary)| {
        summary
            .daily
            .iter()
            .find(|entry| entry.day() == day)
            .map(|entry| (file, *entry))
    })
}

/// What the hours that one day takes add to a top read, past `kept`, which the read takes once
/// the day has its source.
#[derive(Debug, Clone, Copy)]
pub(super) struct Tally {
    pub(super) queries: u64,
    pub(super) blocked: u64,
    pub(super) exact: bool,
    /// The oldest hour that names a key.
    pub(super) named: Option<i64>,
    /// The hours of the range with questions that name no key: the oldest and the newest.
    pub(super) unnamed: Option<(i64, i64)>,
}

impl Default for Tally {
    fn default() -> Self {
        Self {
            queries: 0,
            blocked: 0,
            exact: true,
            named: None,
            unnamed: None,
        }
    }
}

impl Tally {
    /// Take `hour`, known as `sum`: `questions` says whether it holds the questions that its
    /// list counts, `named` whether a list of it names a key, and `within` whether it is an hour
    /// of the range.
    pub(super) fn hour(
        &mut self,
        hour: i64,
        sum: &HourTop,
        questions: bool,
        named: bool,
        within: bool,
    ) {
        self.queries = self.queries.saturating_add(sum.queries);
        self.blocked = self.blocked.saturating_add(sum.blocked);
        if named {
            self.named = Some(self.named.map_or(hour, |since| since.min(hour)));
        } else if questions && within {
            self.unnamed = Some(match self.unnamed {
                Some((oldest, newest)) => (oldest.min(hour), newest.max(hour)),
                None => (hour, hour),
            });
        }
    }

    /// Add the tally of a day.
    pub(super) fn add(&mut self, day: &Self) {
        self.queries = self.queries.saturating_add(day.queries);
        self.blocked = self.blocked.saturating_add(day.blocked);
        self.exact &= day.exact;
        self.named = match (self.named, day.named) {
            (Some(one), Some(other)) => Some(one.min(other)),
            (one, other) => one.or(other),
        };
        self.unnamed = match (self.unnamed, day.unnamed) {
            (Some(one), Some(other)) => Some((one.0.min(other.0), one.1.max(other.1))),
            (one, other) => one.or(other),
        };
    }
}
