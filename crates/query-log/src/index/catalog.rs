//! The first level of the index: an entry for each segment, always in memory.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::Column;
use crate::frame::{BLOOM_BYTES, IndexEntry, Kind};
use crate::segment::{Known, Log, Place, Sealed, Shape};

/// What the store keeps in memory of a segment that is not the open one.
///
/// The ranges and the counts are those of its frames of rows. A segment with no row has 0 rows,
/// and its ranges say nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentEntry {
    /// The number of the segment in the log, from its head.
    pub number: u64,
    pub place: Place,
    /// Whether its trailer names its frames. Else a read walks its frames from the head.
    pub sealed: bool,
    pub first_id: u64,
    pub last_id: u64,
    pub min_at: i64,
    pub max_at: i64,
    pub min_elapsed_us: u32,
    pub max_elapsed_us: u32,
    /// The union of the client blooms of its frames.
    pub client_bloom: [u8; BLOOM_BYTES],
    pub rows: u64,
    /// The rows that carry a field of the name, and those that carry a field of the client.
    pub(crate) with_name: u64,
    pub(crate) with_client: u64,
}

impl SegmentEntry {
    /// The entry of a segment that a start read, where its head names its number.
    #[must_use]
    pub fn of_known(known: &Known) -> Option<Self> {
        Some(Self {
            number: known.number?,
            place: known.place,
            sealed: known.shape == Shape::Sealed,
            first_id: known.first_id.unwrap_or(0),
            last_id: known.last_id.unwrap_or(0),
            min_at: known.min_at.unwrap_or(0),
            max_at: known.max_at.unwrap_or(0),
            min_elapsed_us: known.min_elapsed_us.unwrap_or(0),
            max_elapsed_us: known.max_elapsed_us.unwrap_or(0),
            client_bloom: known.client_bloom,
            rows: known.rows,
            with_name: known.with_name,
            with_client: known.with_client,
        })
    }

    /// The entry of a segment that the writer just sealed.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn of_sealed(sealed: &Sealed) -> Self {
        let mut entry = Self {
            number: sealed.number,
            place: sealed.place,
            sealed: true,
            first_id: 0,
            last_id: 0,
            min_at: 0,
            max_at: 0,
            min_elapsed_us: 0,
            max_elapsed_us: 0,
            client_bloom: [0; BLOOM_BYTES],
            rows: 0,
            with_name: 0,
            with_client: 0,
        };
        for frame in sealed
            .entries
            .iter()
            .filter(|frame| frame.kind == Kind::Rows)
        {
            entry.add(frame);
        }
        entry
    }

    /// Count the frame of rows `frame` into the entry.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    fn add(&mut self, frame: &IndexEntry) {
        if self.rows == 0 {
            self.first_id = frame.first_id;
            self.min_at = frame.min_at;
            self.max_at = frame.max_at;
            self.min_elapsed_us = frame.min_elapsed_us;
            self.max_elapsed_us = frame.max_elapsed_us;
        }
        self.first_id = self.first_id.min(frame.first_id);
        self.last_id = self.last_id.max(frame.last_id);
        self.min_at = self.min_at.min(frame.min_at);
        self.max_at = self.max_at.max(frame.max_at);
        self.min_elapsed_us = self.min_elapsed_us.min(frame.min_elapsed_us);
        self.max_elapsed_us = self.max_elapsed_us.max(frame.max_elapsed_us);
        for (union, bits) in self.client_bloom.iter_mut().zip(frame.client_bloom) {
            *union |= bits;
        }
        self.rows += u64::from(frame.rows);
        self.with_name += u64::from(frame.with_name);
        self.with_client += u64::from(frame.with_client);
    }

    /// The rows of the segment that carry a field of `column`.
    const fn carrying(&self, column: Column) -> u64 {
        match column {
            Column::Name => self.with_name,
            Column::Client => self.with_client,
        }
    }
}

/// The entries that a read copied at its start: the segments of its range, in the order of their
/// numbers, and the place of the open segment of its snapshot.
#[derive(Debug, Clone, Default)]
pub struct Copied {
    pub segments: Vec<SegmentEntry>,
    pub open: Option<(u64, Place)>,
}

impl Copied {
    /// The place of the segment `number`, where the copy names it.
    #[must_use]
    pub fn place_of(&self, number: u64) -> Option<Place> {
        match self.open {
            Some((open, place)) if open == number => Some(place),
            _ => self
                .segments
                .binary_search_by_key(&number, |segment| segment.number)
                .ok()
                .map(|at| self.segments[at].place),
        }
    }
}

/// How many rows still carry a value of a column: the count of the files that a count reads in
/// full, and where some file is not read in full, the least that the log holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// Each file of the log was counted in full: this many rows carry the value. For each kind of
    /// file that the count knows not to read in full, none stands, so the count is never below
    /// the rows of the files. The rows that wait for their frame are not in it.
    Exact(u64),
    /// At least `rows` rows carry the value. `files` files of the log were not counted in full, as
    /// a file of `set-aside/`, a segment whose head or whose frames do not read in full, or one with
    /// damaged bytes. `files` is none where `set-aside/` did not list, so their count is not known.
    AtLeast { rows: u64, files: Option<usize> },
}

/// The files of the log that a count of rows does not read in full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Uncounted {
    /// The files that a count of rows does not read in full.
    pub(crate) files: usize,
    /// `set-aside/` did not list, so it can hold more files than `files` counts.
    pub(crate) unlisted: bool,
}

#[derive(Debug, Default)]
struct Entries {
    segments: BTreeMap<u64, SegmentEntry>,
    open: Option<(u64, Place)>,
    uncounted: Uncounted,
}

/// The first level of the index. The writer changes it at each open, seal and delete of a
/// segment, each change a short hold of its lock, and a read copies the part of it that it needs.
///
/// The writer changes the catalog before it publishes the snapshot that the change goes with. The
/// seal of a segment and the open of the next one are two changes: the put of the sealed segment
/// first, then [`Catalog::opened`], before the publish of the snapshot that names the next
/// segment. So a read of the new snapshot finds the sealed segment in the catalog. A read
/// of a snapshot before it, whose open segment is the sealed one, still finds the place of that
/// segment and reads its rows from its own frames, also while no next segment opened.
#[derive(Debug, Default)]
pub struct Catalog {
    entries: Mutex<Entries>,
}

impl Catalog {
    /// The catalog of the log after a start: each segment whose head names its number, and the
    /// open segment.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn of_start(log: &Log) -> Self {
        let catalog = Self::default();
        {
            let mut entries = catalog.lock();
            for entry in log.segments.iter().filter_map(SegmentEntry::of_known) {
                entries.segments.insert(entry.number, entry);
            }
            entries.open = Some((log.open.number(), log.open.place()));
        }
        catalog
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The writer opened the segment `number` at `place`, with no seal before it, before it
    /// publishes the snapshot that names it.
    pub fn opened(&self, number: u64, place: Place) {
        self.lock().open = Some((number, place));
    }

    /// The writer sealed a segment with no segment after it, as at a stop: it is no longer the
    /// open one.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn sealed(&self, sealed: &Sealed) {
        self.put(SegmentEntry::of_sealed(sealed));
    }

    /// The writer sealed a segment and opened the segment `next` at `place`, in one change,
    /// before it publishes the snapshot that names `next`.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn rolled(&self, sealed: &Sealed, next: u64, place: Place) {
        let entry = SegmentEntry::of_sealed(sealed);
        let mut entries = self.lock();
        entries.segments.insert(entry.number, entry);
        entries.open = Some((next, place));
    }

    /// The segment `number` was deleted: its entry goes at once.
    pub fn forget(&self, number: u64) {
        self.lock().segments.remove(&number);
    }

    /// The writer sealed the segment of `entry`, or wrote it again: its entry takes the place of
    /// one of the same number, and it is no longer the open one.
    pub(crate) fn put(&self, entry: SegmentEntry) {
        let mut entries = self.lock();
        if entries.open.is_some_and(|(open, _)| open == entry.number) {
            entries.open = None;
        }
        entries.segments.insert(entry.number, entry);
    }

    /// The writer wrote a segment again as parts: the entry of each part takes the place of one of
    /// its number, in one change, and none of them is the open one.
    #[expect(
        dead_code,
        reason = "step 4 writes the parts of a split in the next commit"
    )]
    pub(crate) fn put_all(&self, put: Vec<SegmentEntry>) {
        let mut entries = self.lock();
        for entry in put {
            if entries.open.is_some_and(|(open, _)| open == entry.number) {
                entries.open = None;
            }
            entries.segments.insert(entry.number, entry);
        }
    }

    /// The catalog of the log as a read of the disk found it again: `segments` in place of every
    /// entry, `open` as the open segment, and `uncounted` as its files that a count does not read
    /// in full, in one change, so no count reads the new entries with the old files.
    pub(crate) fn restart(
        &self,
        segments: impl IntoIterator<Item = SegmentEntry>,
        open: (u64, Place),
        uncounted: Uncounted,
    ) {
        let mut entries = self.lock();
        entries.segments = segments
            .into_iter()
            .map(|entry| (entry.number, entry))
            .collect();
        entries.open = Some(open);
        entries.uncounted = uncounted;
    }

    /// The files of the log that a count of rows does not read in full, as the writer counted
    /// them last.
    pub(crate) fn set_uncounted(&self, uncounted: Uncounted) {
        self.lock().uncounted = uncounted;
    }

    /// The rows of the segments below the number `below` that carry a field of `column`, and the
    /// files that the count does not read in full. With no bound, every segment counts.
    pub(crate) fn carrying(&self, column: Column, below: Option<u64>) -> (u64, Uncounted) {
        let entries = self.lock();
        let rows = entries
            .segments
            .values()
            .filter(|segment| below.is_none_or(|below| segment.number < below))
            .map(|segment| segment.carrying(column))
            .sum();
        (rows, entries.uncounted)
    }

    /// Each entry, the open segment and the files that a count does not read in full, for a test
    /// that compares the catalog with the log.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> (Vec<SegmentEntry>, Option<(u64, Place)>, Uncounted) {
        let entries = self.lock();
        let segments = entries.segments.values().cloned().collect();
        (segments, entries.open, entries.uncounted)
    }

    /// The segments that the catalog holds, the open one aside.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn len(&self) -> usize {
        self.lock().segments.len()
    }

    #[must_use]
    #[cfg_attr(
        not(feature = "bench-internals"),
        allow(dead_code, reason = "the benches read it")
    )]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The place of the segment `number`, with rows or with none, and whether it is sealed. The
    /// open segment is not sealed.
    #[must_use]
    pub fn place_of(&self, number: u64) -> Option<(Place, bool)> {
        let entries = self.lock();
        match entries.open {
            Some((open, place)) if open == number => Some((place, false)),
            _ => entries
                .segments
                .get(&number)
                .map(|segment| (segment.place, segment.sealed)),
        }
    }

    /// A copy of the entries of the segments with rows that `keep` takes, and the place of the
    /// segment `open`, the open segment of a snapshot, which a seal can have closed since.
    pub fn copy(&self, open: Option<u64>, keep: impl Fn(&SegmentEntry) -> bool) -> Copied {
        let entries = self.lock();
        let place = |number: u64| match entries.open {
            Some((held, place)) if held == number => Some(place),
            _ => entries.segments.get(&number).map(|segment| segment.place),
        };
        Copied {
            segments: entries
                .segments
                .values()
                .filter(|segment| segment.rows > 0 && keep(segment))
                .cloned()
                .collect(),
            open: open.and_then(|number| Some((number, place(number)?))),
        }
    }
}
