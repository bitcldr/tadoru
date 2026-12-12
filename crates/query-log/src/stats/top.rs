//! `top` and `top-blocked` on the rollups: the hourly lists of the log and the daily lists of the
//! month files, merged into one map of the kind that the route asks for, with the totals and
//! `kept` from the known counters.
//!
//! A read runs on a thread of the reads, which its [`Slot`] proves, and reads one lists frame at a
//! time. Its merge stays within [`MERGE_BYTES`]: past the bound a new key goes to [`OTHER`], and
//! the answer is not exact. A day stages the keys of its hourly lists apart, so a day that then
//! takes its daily lists drops them.
//!
//! The caller admits the read: it takes a place of the reads that scan the log, and then a thread
//! through [`Reads::run`], and it answers busy for each refusal.

use std::sync::Arc;

use crate::frame::{self, Before, Body, Budget, Position};
use crate::kept::RangeKept;
use crate::reads::{Busy, Held, Published, ReadError, Reads, Slot};
use crate::rollup::{DAY_MS, HOUR_MS, OwnedList, OwnedLists, day_of, hour_of};
use crate::{BlockedRanked, BlockedTop, OTHER, Ranked, RankedTop, Top};

use super::catalog::{DailyEntry, LISTS_UNPACKED_BYTES};
use super::hourly::{Part, Read, first_hour};
use super::merge::{Merger, Pick, Seen};
use super::partition::{Places, Tally, daily_of, hour_exact, takes_hourly};
use super::span::State;
use super::{Stats, StatsError};

pub use super::merge::MERGE_BYTES;

/// The list of its lists that a top read merges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListKind {
    Names,
    Clients,
    Blocked,
}

impl ListKind {
    /// This list of `lists`.
    pub(crate) const fn of(self, lists: &OwnedLists) -> &OwnedList {
        match self {
            Self::Names => &lists.names,
            Self::Clients => &lists.clients,
            Self::Blocked => &lists.blocked,
        }
    }

    const fn of_frame<'l, 'u>(self, lists: &'l frame::TopLists<'u>) -> &'l frame::List<'u> {
        match self {
            Self::Names => &lists.names,
            Self::Clients => &lists.clients,
            Self::Blocked => &lists.blocked,
        }
    }

    /// The place of its mask in `named` of a daily lists frame.
    const fn bit(self) -> usize {
        match self {
            Self::Names => 0,
            Self::Clients => 1,
            Self::Blocked => 2,
        }
    }

    /// The questions of `queries` and `blocked` that its list counts.
    const fn questions(self, queries: u64, blocked: u64) -> u64 {
        match self {
            Self::Blocked => blocked,
            Self::Names | Self::Clients => queries,
        }
    }
}

/// An answer of a top read, and whether a day of it took its daily lists, whose hours outside
/// the range then count too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rounded<T> {
    pub answer: T,
    pub rounded_to_days: bool,
}

impl From<ReadError> for StatsError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Segment(error) => Self::File(error),
            ReadError::Busy(_) => Self::Busy,
            ReadError::Refused(why) => Self::Refused(why),
            ReadError::Clearing => Self::Clearing,
        }
    }
}

impl From<Busy> for StatsError {
    fn from(_: Busy) -> Self {
        Self::Busy
    }
}

/// What a top read found: its merge, its tally, `kept`, and whether a day took its daily lists.
#[derive(Debug)]
pub(super) struct Found {
    pub(super) merger: Merger,
    pub(super) tally: Tally,
    pub(super) kept: RangeKept,
    pub(super) rounded: bool,
    /// The hours of the range, to which `names_since` is clamped.
    pub(super) range: (i64, i64),
    /// The bytes that the hours of the read held.
    pub(super) hours_bytes: usize,
}

impl Found {
    fn empty(bound: usize, range: (i64, i64)) -> Self {
        Self {
            merger: Merger::new(bound),
            tally: Tally::default(),
            kept: RangeKept::default(),
            rounded: false,
            range,
            hours_bytes: 0,
        }
    }

    pub(super) fn exact(&self) -> bool {
        self.tally.exact && !self.merger.over()
    }

    /// The oldest hour that names a key, within the range.
    pub(super) fn names_since(&self) -> Option<i64> {
        let (first, last) = self.range;
        self.tally
            .named
            .map(|since| since.clamp(first, last.max(first)))
    }

    /// Whether an hour of the range after `names_since` held questions and names no key. Where
    /// the clamp moved `names_since` to an edge of the range, an hour at that edge counts too,
    /// as the oldest hour that names a key is outside the range.
    pub(super) fn names_missing(&self) -> bool {
        let (Some(raw), Some(since)) = (self.tally.named, self.names_since()) else {
            return false;
        };
        self.tally
            .unnamed
            .is_some_and(|(_, newest)| newest > since || (since != raw && newest >= since))
    }
}

/// What a top read takes from its caller: the reads of the log, the snapshot of the writer, and
/// the slot of its thread.
pub(super) struct Log<'l, C> {
    pub(super) slot: &'l Slot,
    pub(super) reads: &'l Reads,
    /// The snapshot of the writer, taken after the view, so a list that a seal of the view names
    /// is in it.
    pub(super) take: &'l dyn Fn() -> Arc<Published<C>>,
}

/// The read of a day: the hours of the read, the frames of the log, and the scratch of a decode.
struct Day<'r, 's, 'l, C> {
    read: &'r mut Read<'s>,
    places: &'r Places,
    log: &'r Log<'l, C>,
    published: Arc<Published<C>>,
    held: Held,
    kind: ListKind,
    range: (i64, i64),
    unpacked: Vec<u8>,
}

/// The state of `hour` in `read`, by what `places` knows of it.
fn state(read: &Read<'_>, places: &Places, hour: i64) -> State {
    read.span
        .state(hour, places.of(hour).found, read.view.as_ref())
}

impl<C> Day<'_, '_, '_, C> {
    /// The hourly list at `at` of `hour`, merged: none where its frame went, does not read, or is
    /// not the hourly lists of that hour.
    fn hourly(
        &mut self,
        merger: &mut Merger,
        at: Position,
        hour: i64,
    ) -> Result<Option<Seen>, StatsError> {
        let Some(bytes) =
            self.log
                .reads
                .frame_at(self.log.slot, &self.published, &mut self.held, at)?
        else {
            return Ok(None);
        };
        let most = bytes.len().saturating_add(LISTS_UNPACKED_BYTES);
        let read = frame::read_within(
            &bytes,
            0,
            Before::default(),
            &mut self.unpacked,
            &mut Budget::of_bytes(most),
        );
        let Ok(frame::Read::Valid {
            header,
            body: Body::HourlyLists(lists),
        }) = read
        else {
            return Ok(None);
        };
        if header.number != at.frame || lists.hour != hour {
            return Ok(None);
        }
        let list = self.kind.of_frame(&lists.lists);
        let entries = list
            .entries
            .iter()
            .map(|entry| (entry.key, entry.count, entry.blocked));
        Ok(Some(
            merger.list(self.kind, entries, list.other, list.whole),
        ))
    }

    /// The hours of the day from `low` to `high` by their hourly lists and the lists of the view,
    /// merged into the day of `merger`, and whether the day can take its hourly lists.
    fn hours(
        &mut self,
        merger: &mut Merger,
        day: i64,
        (low, high): (i64, i64),
    ) -> Result<(Tally, bool), StatsError> {
        let mut tally = Tally {
            exact: !self.read.day_not_exact(day),
            ..Tally::default()
        };
        let mut whole = true;
        let mut hour = low;
        while hour <= high {
            let sum = self.places.of(hour);
            let state = state(self.read, self.places, hour);
            let (mut listed, mut named, mut exact) = (!sum.no_list(), false, true);
            let places = self.places.lists_of(hour);
            for place in places {
                match self.hourly(merger, place.position(), hour)? {
                    Some(seen) => {
                        named |= seen.named;
                        exact &= seen.exact(self.kind, place.blocked);
                    }
                    None => listed = false,
                }
            }
            if let Some(view) = self.read.view.as_ref()
                && let Some((_, list)) = view.lists.iter().find(|(start, _)| *start == hour)
                && let Some(part) = view.hours.iter().find(|part| part.start == hour)
            {
                let entries = list
                    .entries
                    .iter()
                    .map(|(key, count, blocked)| (&**key, *count, *blocked));
                let seen = merger.list(self.kind, entries, list.other, list.whole);
                named |= seen.named;
                exact &= seen.exact(self.kind, part.figures.counters.blocked);
            }
            // An hour of the view has its list there, past those of its early seals.
            let has_list = listed && (!places.is_empty() || state == State::Open);
            whole &= takes_hourly(state, &sum, has_list);
            tally.exact &= hour_exact(state, &sum) && exact && (!sum.questions() || has_list);
            let questions = self.kind.questions(sum.queries, sum.blocked) > 0;
            tally.hour(hour, &sum, questions, named, true);
            hour += HOUR_MS;
        }
        Ok((tally, whole))
    }

    /// The day that starts at `day` by its daily lists frame `entry` of `files[file]`, merged into
    /// the day of `merger`: none where the frame does not read, or is not the daily lists of that
    /// day. Its 24 hours count, whatever the range.
    fn daily(
        &mut self,
        merger: &mut Merger,
        day: i64,
        (file, entry): (usize, DailyEntry),
    ) -> Result<Option<Tally>, StatsError> {
        let bytes = self.read.bytes(file, entry.offset, entry.len)?;
        let most = bytes.len().saturating_add(LISTS_UNPACKED_BYTES);
        let read = frame::read_within(
            &bytes,
            0,
            Before::default(),
            &mut self.unpacked,
            &mut Budget::of_bytes(most),
        );
        let Ok(frame::Read::Valid {
            header,
            body: Body::DailyLists(lists),
        }) = read
        else {
            return Ok(None);
        };
        if header.number != entry.number || lists.day != day {
            return Ok(None);
        }
        merger.drop_day();
        let list = self.kind.of_frame(&lists.lists);
        let entries = list
            .entries
            .iter()
            .map(|entry| (entry.key, entry.count, entry.blocked));
        let seen = merger.list(self.kind, entries, list.other, list.whole);
        let mut tally = Tally {
            exact: !self.read.day_not_exact(day),
            ..Tally::default()
        };
        let (first, last) = self.range;
        for index in 0..24 {
            let hour = day + index * HOUR_MS;
            let sum = self.places.of(hour);
            let bit = 1u32 << index;
            let missing = lists.missing & bit != 0;
            let named = lists.named[self.kind.bit()] & bit != 0;
            tally.exact &= hour_exact(state(self.read, self.places, hour), &sum)
                && !(missing && sum.questions());
            let questions = self.kind.questions(sum.queries, sum.blocked) > 0;
            tally.hour(hour, &sum, questions, named, first <= hour && hour <= last);
        }
        tally.exact &= seen.exact(self.kind, tally.blocked);
        Ok(Some(tally))
    }
}

impl Stats {
    /// The busiest names or clients of the range from `from` to `to`, at most `limit` and one
    /// [`OTHER`] row for the rest, with how far back the lists name them, at `now`. It runs on
    /// the thread of `slot`, and reads the hourly lists through `reads` and the snapshot that
    /// `take` gives.
    ///
    /// The caller takes a place of the reads that scan the log before it takes the thread, as a
    /// page of the log does, so at most that many top reads hold their merges at once.
    ///
    /// # Errors
    ///
    /// [`StatsError::Busy`] where the cache of the index or the catalog had no room, the walk of
    /// an index ran out of its time, or a file changed. A month file or a segment that did not
    /// read. [`StatsError::Clearing`] where `slot` holds no lease, as a job of a redaction runs,
    /// and [`StatsError::Refused`] where its lease is not of the barrier of the stats: both before
    /// any read.
    #[expect(
        clippy::too_many_arguments,
        reason = "the parts of the read that its caller holds"
    )]
    pub fn top<C>(
        &self,
        slot: &Slot,
        reads: &Reads,
        take: &dyn Fn() -> Arc<Published<C>>,
        which: Top,
        range: (i64, i64),
        limit: usize,
        now: i64,
    ) -> Result<Rounded<RankedTop>, StatsError> {
        crate::reads::admits(slot, &self.barrier)?;
        let kind = match which {
            Top::Domains => ListKind::Names,
            Top::Clients => ListKind::Clients,
        };
        let log = Log { slot, reads, take };
        let found = self.top_read(&log, kind, range, now, MERGE_BYTES)?;
        Ok(ranked_answer(found, limit))
    }

    /// The most blocked names of the range from `from` to `to`, at most `limit` and one
    /// [`OTHER`] row for the rest, and whether the answer is exact, at `now`, as [`Self::top`]
    /// reads them, with its precondition.
    ///
    /// # Errors
    ///
    /// As [`Self::top`].
    pub fn top_blocked<C>(
        &self,
        slot: &Slot,
        reads: &Reads,
        take: &dyn Fn() -> Arc<Published<C>>,
        range: (i64, i64),
        limit: usize,
        now: i64,
    ) -> Result<Rounded<BlockedTop>, StatsError> {
        crate::reads::admits(slot, &self.barrier)?;
        let log = Log { slot, reads, take };
        let found = self.top_read(&log, ListKind::Blocked, range, now, MERGE_BYTES)?;
        Ok(blocked_answer(found, limit))
    }

    /// The merge, the tally and `kept` of a top read of `kind` over the hours from `from` to `to`,
    /// at `now`, within `bound` bytes of its merge.
    pub(super) fn top_read<C>(
        &self,
        log: &Log<'_, C>,
        kind: ListKind,
        (from, to): (i64, i64),
        now: i64,
        bound: usize,
    ) -> Result<Found, StatsError> {
        let (first, last) = (first_hour(from), hour_of(to));
        let mut found = Found::empty(bound, (first, last));
        if last < first {
            return Ok(found);
        }
        // The whole days of the range, so a day that takes its daily lists knows its 24 hours.
        let (start, end) = (day_of(first), day_of(last).saturating_add(DAY_MS - HOUR_MS));
        let mut waiting = Vec::new();
        let mut read = Read::new(self, start, end, now, Some(kind), &mut |correction, _| {
            let counters = &correction.counters;
            waiting.push((
                correction.hour,
                counters.queries,
                counters.blocked,
                correction.sampling,
            ));
        })?;
        let published = (log.take)();
        // From the floor to the last hour that the store knows, at most the days of the stats
        // and three more.
        let floor = read.span.floor;
        let most = floor.saturating_add((i64::from(self.stats_days) + 3).saturating_mul(DAY_MS));
        let (low, high) = (first.max(floor), last.min(read.span.end).min(most - DAY_MS));
        // With no view, the hours after the last seal up to the clock are not known yet, where
        // the range holds one of them past the floor.
        let unknown_from = first.max(floor).max(high.saturating_add(HOUR_MS));
        let unknown = read.view.is_none() && unknown_from <= last.min(hour_of(now));
        found.tally.exact = !unknown;
        if high < low {
            return Ok(found);
        }
        let base = day_of(low);
        let count = usize::try_from((day_of(high) - base) / HOUR_MS + 24).unwrap_or(0);
        let mut places = Places::new(base, count);
        for (hour, queries, blocked, sampling) in waiting {
            places.add_correction(hour, queries, blocked, sampling);
        }
        read.parts(start, end, &mut |part| match part {
            Part::Seal(entry, seal) => places.add_seal(entry, seal),
            Part::Correction(correction) => places.add_correction(
                correction.hour,
                correction.counters.queries,
                correction.counters.blocked,
                correction.sampling,
            ),
            Part::View(hour) => places.add_view(hour),
        })?;
        places.sort();
        found.hours_bytes = places.bytes();
        let open = read.view.as_ref().map(|view| view.open);
        let mut day = Day {
            read: &mut read,
            places: &places,
            log,
            published,
            held: Held::default(),
            kind,
            range: (first, last),
            unpacked: Vec::new(),
        };
        let mut at = base;
        while at <= high {
            let range = (low.max(at), high.min(at + DAY_MS - HOUR_MS));
            let (mut tally, whole) = day.hours(&mut found.merger, at, range)?;
            let mut taken = range;
            if !whole
                && let Some(daily) = daily_of(&day.read.files, at, open)
                && let Some(rounded) = day.daily(&mut found.merger, at, daily)?
            {
                tally = rounded;
                taken = (at, at + DAY_MS - HOUR_MS);
                found.rounded = true;
            }
            found.merger.keep_day();
            found.tally.add(&tally);
            let mut hour = taken.0;
            while hour <= taken.1 {
                found.kept.add(places.of(hour).kept());
                hour += HOUR_MS;
            }
            at += DAY_MS;
        }
        Ok(found)
    }
}

/// The answer of `top` from what its read found.
pub(super) fn ranked_answer(found: Found, limit: usize) -> Rounded<RankedTop> {
    let (names_since, names_missing) = (found.names_since(), found.names_missing());
    let (queries, blocked, kept, rounded) = (
        found.tally.queries,
        found.tally.blocked,
        found.kept.kept(),
        found.rounded,
    );
    let picks = found.merger.best(limit, |(queries, _)| queries);
    let mut ranked: Vec<Ranked> = picks
        .into_iter()
        .map(|pick: Pick| Ranked {
            key: pick.key.into(),
            queries: pick.count,
            blocked: pick.blocked,
        })
        .collect();
    let listed = ranked
        .iter()
        .fold(0u64, |sum, ranked| sum.saturating_add(ranked.queries));
    let listed_blocked = ranked
        .iter()
        .fold(0u64, |sum, ranked| sum.saturating_add(ranked.blocked));
    let rest = queries.saturating_sub(listed);
    if rest > 0 {
        ranked.push(Ranked {
            key: String::from(OTHER),
            queries: rest,
            blocked: blocked.saturating_sub(listed_blocked),
        });
    }
    Rounded {
        answer: RankedTop {
            ranked,
            names_since,
            names_missing,
            kept,
        },
        rounded_to_days: rounded,
    }
}

/// The answer of `top_blocked` from what its read found.
pub(super) fn blocked_answer(found: Found, limit: usize) -> Rounded<BlockedTop> {
    let (exact, names_since, names_missing) =
        (found.exact(), found.names_since(), found.names_missing());
    let (blocked, kept, rounded) = (found.tally.blocked, found.kept.kept(), found.rounded);
    let mut names: Vec<BlockedRanked> = found
        .merger
        .best(limit, |(count, _)| count)
        .into_iter()
        .map(|pick| BlockedRanked {
            key: pick.key.into(),
            blocked: pick.count,
        })
        .collect();
    let listed = names
        .iter()
        .fold(0u64, |sum, ranked| sum.saturating_add(ranked.blocked));
    let rest = blocked.saturating_sub(listed);
    if rest > 0 {
        names.push(BlockedRanked {
            key: String::from(OTHER),
            blocked: rest,
        });
    }
    Rounded {
        answer: BlockedTop {
            names,
            exact,
            names_since,
            names_missing,
            kept,
        },
        rounded_to_days: rounded,
    }
}
