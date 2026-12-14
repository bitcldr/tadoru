//! The view of the open hour: what the writer counted and holds in memory, with the key of the
//! last seal that it committed. A read takes the seals up to that key from the month files, and
//! the rest from the view, so a seal written after the view counts nothing twice.
//!
//! The writer builds a view outside the lock of the slot and swaps it in under that lock. A read
//! copies what it needs under the same lock, so no read holds a view, and at most two views live:
//! the one in the slot and the one being built.

use std::collections::BTreeSet;

use super::top::ListKind;
use crate::frame::{Correction, Position};
use crate::rollup::{
    Figures, HOUR_MS, Origin, OwnedList, OwnedLists, Rollups, SealKey, day_of, last_mark_day,
};

/// The figures of one hour that the view holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ViewHour {
    pub(crate) start: i64,
    pub(crate) figures: Figures,
}

/// The open hour of the writer, the hour after it, and the corrections that wait.
pub struct View {
    pub(crate) open: ViewHour,
    pub(crate) next: ViewHour,
    /// The lists of the open hour and of the next hour.
    pub(crate) lists: [OwnedLists; 2],
    /// The corrections that wait for the next seal, their hours rising.
    pub(crate) corrections: Vec<Correction>,
    /// The days of the questions that dropped since the last seal.
    pub(crate) late_days: BTreeSet<i64>,
    /// The last frame of rows or counts that the view counted.
    pub(crate) covers: Option<Position>,
    /// The key of the last seal that the writer committed.
    pub(crate) sealed: Option<SealKey>,
    pub(crate) origin: Origin,
    /// The early seals of the open hour that the writer committed.
    pub(crate) early_parts: u8,
    /// The count of the views of a test that live.
    #[cfg(test)]
    pub(crate) alive: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

/// The `Debug` of a view holds no list and no key: only its hours, its counts and its position.
impl std::fmt::Debug for View {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("View")
            .field("open", &self.open.start)
            .field("next", &self.next.start)
            .field("corrections", &self.corrections.len())
            .field("late_days", &self.late_days.len())
            .field("covers", &self.covers)
            .field("early_parts", &self.early_parts)
            .finish_non_exhaustive()
    }
}

impl View {
    /// The view of `rollups`. None where a seal waits or the start still counts frames: the
    /// counting then holds what a seal already holds, or not yet all that it will.
    #[must_use]
    pub fn of(rollups: &mut Rollups) -> Option<Self> {
        if rollups.waits() || rollups.replaying() {
            return None;
        }
        let (sealed, origin, early_parts) = (
            rollups.last_sealed(),
            rollups.origin(),
            rollups.early_parts(),
        );
        let counting = rollups.counting_mut();
        let open = ViewHour {
            start: counting.open().start(),
            figures: counting.open_mut().figures(),
        };
        let next = ViewHour {
            start: counting.next().start(),
            figures: counting.next_mut().figures(),
        };
        let lists = [counting.open().lists(), counting.next().lists()];
        let corrections = counting
            .corrections()
            .iter()
            .map(|(hour, counters)| Correction {
                hour: *hour,
                counters: counters.clone(),
                sampling: counting.sampling_of(*hour),
            })
            .collect();
        Some(Self {
            open,
            next,
            lists,
            corrections,
            late_days: counting.late_days().clone(),
            covers: counting.covers(),
            sealed,
            origin,
            early_parts,
            #[cfg(test)]
            alive: None,
        })
    }

    /// The lists of the open hour and of the next hour.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub const fn lists(&self) -> &[OwnedLists; 2] {
        &self.lists
    }

    /// The last frame of rows or counts that the view counted.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub const fn covers(&self) -> Option<Position> {
        self.covers
    }

    /// What a read of the hours from `from` to `to`, with `floor` as its first hour, takes of the
    /// view. Each correction of an hour of the range goes to `fold` and is not copied, so a read
    /// holds one sum of each hour. The day of each correction from the floor on is not exact, up to
    /// the last day that a mark can take, as the seal that takes the correction marks those days
    /// and no later one. Where `list` names a list, the read copies
    /// that list of each hour of the view in its range.
    pub(crate) fn take(
        &self,
        from: i64,
        to: i64,
        floor: i64,
        list: Option<ListKind>,
        fold: &mut dyn FnMut(&Correction),
    ) -> Taken {
        let within = |hour: i64| from <= hour && hour <= to;
        self.corrections
            .iter()
            .filter(|correction| within(correction.hour))
            .for_each(fold);
        let floor = day_of(floor);
        let last = last_mark_day(self.open.start);
        Taken {
            hours: [&self.open, &self.next]
                .into_iter()
                .filter(|hour| within(hour.start))
                .cloned()
                .collect(),
            open: self.open.start,
            lists: list.map_or_else(Vec::new, |kind| {
                [&self.open, &self.next]
                    .into_iter()
                    .zip(&self.lists)
                    .filter(|(hour, _)| within(hour.start))
                    .map(|(hour, lists)| (hour.start, kind.of(lists).clone()))
                    .collect()
            }),
            late_days: self
                .late_days
                .iter()
                .copied()
                .chain(
                    self.corrections
                        .iter()
                        .map(|correction| day_of(correction.hour))
                        .filter(|day| (floor..=last).contains(day)),
                )
                .collect(),
            sealed: self.sealed,
            origin: self.origin,
            early_parts: self.early_parts,
        }
    }
}

#[cfg(test)]
impl Drop for View {
    fn drop(&mut self) {
        if let Some(alive) = &self.alive {
            alive.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

/// What a read copied of a view: the hours of the view in its range, and the days that are not
/// exact.
#[derive(Debug, Clone)]
pub(crate) struct Taken {
    pub(crate) hours: Vec<ViewHour>,
    /// The start of the open hour.
    pub(crate) open: i64,
    /// The list that a top read asked for of each hour of the view in its range.
    pub(crate) lists: Vec<(i64, OwnedList)>,
    /// The days of the questions that dropped and of the corrections that wait.
    pub(crate) late_days: BTreeSet<i64>,
    pub(crate) sealed: Option<SealKey>,
    pub(crate) origin: Origin,
    pub(crate) early_parts: u8,
}

impl Taken {
    /// The hour after the open hour.
    pub(crate) const fn next(&self) -> i64 {
        self.open + HOUR_MS
    }
}
