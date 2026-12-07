//! The hours of a read: the floor of the stats, the coverage of the store, the seals of the
//! catalog in the order of the log up to the cutoff of the view, and the state of each hour.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::Arc;

use crate::frame::UNKNOWN_PARTS;
use crate::rollup::{DAY_MS, HOUR_MS, Origin, SealKey, day_of};

use super::catalog::{SealEntry, Summary};
use super::view::Taken;

/// The first hour of the stats: `stats_days` days before the day of `at`, the open hour of the
/// view, or the clock where no view is there.
pub(crate) fn floor_of(at: i64, stats_days: u32) -> i64 {
    day_of(at).saturating_sub(i64::from(stats_days).saturating_mul(DAY_MS))
}

/// The state of an hour of a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Before the floor, or outside the coverage of the store with nothing in it.
    Outside,
    /// The open hour or the next hour of the view, with each early seal of it that is there.
    Open,
    /// A seal that is not early covers it, with every early part that it names.
    Whole,
    /// A part of it went: an early seal or the rest of it. It holds the parts that are left.
    PartMissing,
    /// Inside the coverage, with no seal and no correction.
    Missing,
    /// Corrections alone, with no seal.
    Corrections,
}

/// What the read knows of the parts of one hour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Parts {
    /// The early parts that its seal that is not early names, where one is there.
    pub(crate) ordinary: Option<u8>,
    /// Its early seals that are there.
    pub(crate) early: u8,
    pub(crate) corrections: bool,
}

/// Where the coverage of the store starts and ends, both in, and the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) floor: i64,
    pub(crate) start: i64,
    pub(crate) end: i64,
}

impl Span {
    /// The span of a read with `view`, or with none, over `files`. The coverage starts at the
    /// origin, at the open hour where the store owes its origin, and else at the floor. It ends
    /// at the next hour of the view, or at the last hour of the last seal.
    pub(crate) fn of(view: Option<&Taken>, files: &[Arc<Summary>], floor: i64) -> Self {
        let origin = match view {
            Some(view) => view.origin,
            None => origin_of(files),
        };
        let start = match (origin, view) {
            (Origin::At(origin), _) => origin.max(floor),
            (Origin::Owed, Some(view)) => view.open,
            (Origin::Owed | Origin::Unknown, _) => floor,
        };
        let end = match view {
            Some(view) => view.next(),
            None => files
                .iter()
                .flat_map(|file| file.seals.iter().map(SealEntry::end))
                .max()
                .map_or(i64::MIN, |end| end - HOUR_MS),
        };
        Self { floor, start, end }
    }

    /// The state of `hour`, from its `parts` and the view.
    pub(crate) fn state(&self, hour: i64, parts: Parts, view: Option<&Taken>) -> State {
        if hour < self.floor {
            return State::Outside;
        }
        if let Some(view) = view
            && (hour == view.open || hour == view.next())
        {
            let expected = match hour == view.open {
                true => view.early_parts,
                false => 0,
            };
            return match parts.early == expected && expected != UNKNOWN_PARTS {
                true => State::Open,
                false => State::PartMissing,
            };
        }
        match parts.ordinary {
            Some(named) if named == UNKNOWN_PARTS || named != parts.early => State::PartMissing,
            Some(_) => State::Whole,
            None if parts.early > 0 => State::PartMissing,
            None if parts.corrections => State::Corrections,
            None if (self.start..=self.end).contains(&hour) => State::Missing,
            None => State::Outside,
        }
    }
}

/// The origin of the store by the frames of `files`: the one value that they hold, and else
/// unknown. A read with no view never owes it.
pub(crate) fn origin_of(files: &[Arc<Summary>]) -> Origin {
    let mut found = None;
    for file in files {
        let (origins, more) = file.origins();
        if more {
            return Origin::Unknown;
        }
        for origin in origins {
            match found {
                Some(one) if one != origin => return Origin::Unknown,
                _ => found = Some(origin),
            }
        }
    }
    found.map_or(Origin::Unknown, Origin::At)
}

/// The seals of `files` in the order of the log, each key once, up to the cutoff: every seal with
/// no view, none where the view holds no seal, and else those up to its last seal. Each comes
/// with the place of its file.
pub(crate) struct Merge<'f> {
    files: &'f [Arc<Summary>],
    heap: BinaryHeap<Reverse<(SealKey, usize, usize)>>,
    cut: Option<Option<SealKey>>,
    last: Option<SealKey>,
}

impl<'f> Merge<'f> {
    pub(crate) fn new(files: &'f [Arc<Summary>], cut: Option<Option<SealKey>>) -> Self {
        let heap = files
            .iter()
            .enumerate()
            .filter_map(|(file, summary)| {
                summary
                    .seals
                    .first()
                    .map(|seal| Reverse((seal.key(), file, 0)))
            })
            .collect();
        Self {
            files,
            heap,
            cut,
            last: None,
        }
    }
}

impl<'f> Iterator for Merge<'f> {
    type Item = (usize, &'f SealEntry);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Reverse((key, file, at)) = self.heap.pop()?;
            let seals = &self.files[file].seals;
            if let Some(next) = seals.get(at + 1) {
                self.heap.push(Reverse((next.key(), file, at + 1)));
            }
            match self.cut {
                Some(None) => return None,
                Some(Some(cut)) if key > cut => return None,
                _ => {}
            }
            if self.last == Some(key) {
                continue;
            }
            self.last = Some(key);
            return Some((file, &seals[at]));
        }
    }
}
