//! The ids of the rows of the query log, and the id of its store.
//!
//! The ids rise across the whole log, and only a row that the log keeps takes one. No id goes out
//! before the part holds a reserved end above it. The first id of a start is the largest of three:
//!
//! - the reserved end that the part holds, so a run goes on above every id that the runs before it
//!   gave, also the ids of rows that a reader saw and that no sync covered;
//! - the newest id of the log plus one plus a whole range, [`RESERVE`]. A run gives no id before
//!   its start frame is on the disk, as [`Ids::start_synced`] says, and never holds more than
//!   [`MOST_UNSYNCED`] ids that no sync covered, because [`Ids::give`] refuses the next one. So no
//!   run gave an id at or past that floor, whatever became of the part;
//! - the clock line: the wall clock in milliseconds times [`IDS_PER_MS`]. The ids of a run rise far
//!   slower than it, so a moment after a run gives its ids the clock line is past them.
//!
//! So an id comes twice only where the part is lost, or an older copy of it comes back, and the log
//! lost what it synced, and the clock gives no room, as after a start again within a second or a
//! step of the clock back.

use crate::frame::{Head, MAX_ID};

/// The ids of one reservation. At 5 million rows a day, that is one write each five hours.
pub const RESERVE: u64 = 1 << 20;

/// The ids of the clock line for each millisecond of the wall clock. The ids of a run rise far
/// slower than this, so the clock line passes them a moment after the run gives them.
pub const IDS_PER_MS: u64 = 1024;

/// The most ids that a run holds past the last id that a sync covered. [`Ids::give`] refuses the
/// next one, and the intake drops and counts its row.
pub const MOST_UNSYNCED: u64 = RESERVE / 2;

// A start goes on a whole range past the newest frame. That passes every id that no sync covered
// only while fewer than a range of them can stand.
const _: () = assert!(MOST_UNSYNCED < RESERVE);

/// The next range of ids would pass 2^53, past which an id of an answer is not exact in
/// JavaScript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the ids of the query log are used up: a range from {from} passes 2^53")]
pub struct Exhausted {
    pub from: u64,
}

/// The id of a store of the query log: 16 random bytes, which the head of each segment holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StoreId([u8; 16]);

impl StoreId {
    /// The store that the head of a segment names.
    #[must_use]
    pub fn of_head(head: &Head) -> Self {
        Self(head.store)
    }

    /// The bytes that the head of a new segment holds.
    #[must_use]
    pub fn bytes(self) -> [u8; 16] {
        self.0
    }

    /// A new store, where no segment names one.
    pub(super) fn new() -> Self {
        Self(rand::random())
    }

    /// The store that a row of the part holds.
    pub(super) fn from_row(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The store of `bytes`, as the caller gave them to the head of a new segment.
    #[must_use]
    pub const fn of_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

/// What the start of the segments found of the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Log {
    /// The store that the heads of the segments name, or none where no segment stands.
    pub store: Option<StoreId>,
    /// The newest id of the log: the larger of the last id of the newest valid frame of rows and
    /// the first id of the newest start frame, or none where the log holds neither.
    pub newest: Option<u64>,
    /// The store of the head that the start of the segments wrote where no segment named one, which
    /// the part takes for a new log. It says nothing of whether the log held a segment before.
    pub made: Option<StoreId>,
    /// Whether the step of the start of the server made the part again, empty, from a loss: the
    /// state file was lost, or the part did not read. A start with no segment then still says that
    /// the part was made from a loss.
    pub remade: bool,
}

impl Log {
    pub(super) fn holds_a_segment(self) -> bool {
        self.store.is_some() || self.newest.is_some()
    }
}

/// The ids that the intake gives, all below an end that the part holds. There is one of them for a
/// start: it is not `Copy` or `Clone`, so no two holders give the same id.
///
/// ```compile_fail
/// fn twice(ids: query_log::part::Ids) -> (query_log::part::Ids, query_log::part::Ids) {
///     (ids, ids)
/// }
/// ```
///
/// ```compile_fail
/// fn cloned(ids: &query_log::part::Ids) -> query_log::part::Ids {
///     ids.clone()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Ids {
    next: u64,
    end: u64,
    /// The first id of the run.
    first: u64,
    /// The last id that a sync covered, as the writer reported it, or the id before the first id
    /// of the run once its start frame is on the disk. None before that: no id goes out.
    synced: Option<u64>,
}

/// Why [`Ids::give`] gave no id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withheld {
    /// Every reserved id is given: the writer reserves the next range first.
    Unreserved,
    /// The start frame of the run is not on the disk yet, or [`MOST_UNSYNCED`] ids stand past the
    /// last id that a sync covered. The intake drops the row and counts it.
    Unsynced,
}

impl Ids {
    /// The ids of a start, from `first` up to `end`, which the part holds. They stay closed until
    /// [`Ids::start_synced`].
    pub(super) fn starting(first: u64, end: u64) -> Self {
        Self {
            next: first,
            end,
            first,
            synced: None,
        }
    }

    /// The next id. No id goes out before the part holds an end above it, none before the start
    /// frame of the run is on the disk, and none that would put more than [`MOST_UNSYNCED`] ids past
    /// the last id that a sync covered.
    ///
    /// # Errors
    ///
    /// [`Withheld::Unreserved`] where every reserved id is given, and [`Withheld::Unsynced`] before
    /// [`Ids::start_synced`] and at the bound of the ids that no sync covered.
    pub fn give(&mut self) -> Result<u64, Withheld> {
        let id = self.next;
        if id >= self.end {
            return Err(Withheld::Unreserved);
        }
        match self.synced {
            Some(synced) if id - synced <= MOST_UNSYNCED => {}
            _ => return Err(Withheld::Unsynced),
        }
        self.next = id + 1;
        Ok(id)
    }

    /// The writer synced the start frame of the run, which names its first id: the ids open, up to
    /// [`MOST_UNSYNCED`] past the id before the first. The writer calls it only after that sync.
    pub fn start_synced(&mut self) {
        self.synced = Some(self.synced.unwrap_or(self.first.saturating_sub(1)));
    }

    /// Take the last id that a sync of the writer covered. The bound never falls. A report of an id
    /// that was not given yet, or before the start frame is on the disk, changes nothing: no sync
    /// covers an id that is not given.
    pub fn synced(&mut self, last: u64) {
        debug_assert!(
            last < self.next,
            "a sync of the id {last}, which is not given yet"
        );
        if let Some(synced) = self.synced
            && last < self.next
        {
            self.synced = Some(synced.max(last));
        }
    }

    /// The last id that a sync covered, as the writer reported it.
    #[cfg(test)]
    pub(crate) const fn last_synced(&self) -> Option<u64> {
        self.synced
    }

    /// The id that [`Ids::give`] gives next.
    #[must_use]
    pub fn next(&self) -> u64 {
        self.next
    }

    /// The end of the reserved ids.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Whether the writer reserves the next range now: fewer than half a range is left, and the
    /// ids are not used up. So a disk that stalls for hours still leaves ids to give.
    #[must_use]
    pub fn due(&self) -> bool {
        self.end - self.next < RESERVE / 2 && self.end < MAX_ID
    }

    /// Bring the end down to just under half a range past the next id, so the writer reserves at
    /// its next flush, for a test of the reservation in the flow. The end stays at or below the end
    /// that the part holds, so no id past it is given.
    #[cfg(test)]
    pub(crate) fn due_for_tests(&mut self) {
        self.end = self.end.min(self.next + RESERVE / 2 - 1);
    }

    /// Take the end of a reservation that the part committed. The end never falls.
    pub fn extend(&mut self, reserved: Reserved) {
        self.end = self.end.max(reserved.end);
    }
}

/// An end of the ids that a commit of the part holds. Only the reservation of the part makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reserved {
    end: u64,
}

impl Reserved {
    /// The end that a commit of the part holds.
    pub(super) fn committed(end: u64) -> Self {
        Self { end }
    }

    #[must_use]
    pub fn end(self) -> u64 {
        self.end
    }
}

/// Whether the start can see that its ids may come again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Began {
    /// Above the end that the part holds and the newest frame of the log. An older copy of the
    /// part whose end is above the newest frame is not seen.
    Above,
    /// The start sees a loss: an id that a reader saw before can come again.
    Again(Again),
}

/// Why the ids of a start may begin again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Again {
    /// The part held no reservation, and the log holds a segment: the ids come from its newest
    /// frame and the clock alone.
    Lost,
    /// The reservation of the part is at or below the newest id of the log, so the part is older
    /// than the log.
    Behind,
}

/// The first id of a start and the end of its first range. The first id is at the reserved end
/// or above it, a whole range past the newest id of the log, where each is known, and at the clock
/// line or above it: the wall clock in milliseconds times [`IDS_PER_MS`], 0 for a clock before 1970.
/// A range that does not fit below 2^53 is refused, as for a clock past the year 2248.
pub(super) fn first_id(
    reserved: Option<u64>,
    newest: Option<u64>,
    now_ms: i64,
) -> Result<(u64, u64), Exhausted> {
    let line = u64::try_from(now_ms).unwrap_or(0).checked_mul(IDS_PER_MS);
    let first = reserved
        .unwrap_or(1)
        .max(newest.map_or(1, |id| id.saturating_add(1 + RESERVE)))
        .max(line.unwrap_or(u64::MAX));
    let end = first
        .checked_add(RESERVE)
        .filter(|end| *end <= MAX_ID)
        .ok_or(Exhausted { from: first })?;
    Ok((first, end))
}

/// The end of the next range after `end`, at most 2^53.
pub(super) fn next_end(end: u64) -> Result<u64, Exhausted> {
    match end < MAX_ID {
        true => Ok(end.saturating_add(RESERVE).min(MAX_ID)),
        false => Err(Exhausted { from: end }),
    }
}

/// Whether the ids of a start are above every id that the log gave.
pub(super) fn began(reserved: Option<u64>, log: Log) -> Began {
    match (reserved, log.newest) {
        (None, _) if log.holds_a_segment() => Began::Again(Again::Lost),
        (Some(end), Some(newest)) if end <= newest => Began::Again(Again::Behind),
        _ => Began::Above,
    }
}
