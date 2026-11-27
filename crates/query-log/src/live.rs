//! The read of the clock hours that the folding has not reached, with a bound on its work.
//!
//! A read of `hourly`, `top` or `top-blocked` that reaches the two clock hours counts their rows
//! that wait past the watermark, with the code of the folding. One probe per clock hour says
//! whether the hour waits and whether it is too large to count, and its work has a bound however
//! large the hours and however far behind the watermark. An hour past [`LIVE_ROWS`] answers its
//! bucket.
//!
//! The store keeps the last count in [`Live`], and every read reuses it for [`LIVE_EVERY`], so the
//! overview, which asks the three routes at once, counts the rows once. One read counts at a
//! time, and a read that finds a count running waits for it, [`LIVE_WAIT`] at most. A redaction voids the count: it moves the epoch, and the slot empties. A count is stored
//! only where the epoch is still the one that its read took before its snapshot, so a count of
//! rows that a redaction cleared never reaches a read that starts after the redaction answered.
//!
//! The writer writes down in [`Live`] the runs of ids that it wrote in each recent hour, before
//! each commit, and puts them back as they were where the batch fails. A read checks each run past
//! the watermark against its own snapshot, one seek per run. That is what tells an hour past the
//! bound that the folding has reached from one that waits, where more rows wait than one walk of
//! the bound reads.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::params;

use super::{
    BlockedRanked, Bucket, HOUR_MS, LIVE_HOURS, Privacy, Ranked, Reader, Tallied, Tally, Top,
    blocked_of, bucket_of, tally_of, top_of,
};
use crate::error::StoreError;

/// The most rows of one live hour that a read counts. An hour with more answers its bucket, which
/// is short of its newest rows, until the folding reaches them. The rows of dynamic updates count
/// too, because they cost the walk as much. One count of two hours of this many rows takes about
/// 0.3 s, well under [`LIVE_WAIT`].
pub const LIVE_ROWS: usize = 30_000;

/// How long one count of the live hours answers every read, with no new count.
pub const LIVE_EVERY: Duration = Duration::from_secs(10);

/// How long a read waits for a count that another read runs, before it answers the buckets.
pub const LIVE_WAIT: Duration = Duration::from_secs(1);

/// How many hours [`Written`] keeps. The clock hours, and room for rows with a time far from now.
const WRITTEN_HOURS: usize = 8;

/// How many runs of ids [`Written`] keeps of one hour. A batch of the rows of one hour is one run,
/// and it joins the run before it where no row of another hour came between.
const RUNS_PER_HOUR: usize = 64;

/// What the store shares for the live read: its bounds, the rows that the writer wrote, the last
/// count, and the epoch of the redactions. One per store, in memory: a restart starts with none.
#[derive(Debug)]
pub(crate) struct Live {
    /// [`LIVE_ROWS`], lower in a test.
    rows: usize,
    /// [`LIVE_WAIT`], shorter in a test.
    wait: Duration,
    written: Mutex<Written>,
    /// Moved by every redaction, after it ends and before its caller is answered.
    epoch: AtomicU64,
    /// Held for a few instructions at a time, never while a count runs.
    slot: Mutex<Slot>,
    /// Wakes the reads that wait for a count.
    settled: Condvar,
    /// How many counts ran, for the tests that count them.
    #[cfg(test)]
    counts: std::sync::atomic::AtomicUsize,
    /// How many reads wait for a count now, for the tests that hold one.
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Default)]
struct Slot {
    /// Whether a read is counting now. It stays set until that read ends, also where a redaction
    /// voided the count meanwhile, so two counts never run at once.
    counting: bool,
    last: Option<Arc<Counted>>,
}

/// What a count is valid for. A read with another key counts again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    epoch: u64,
    reading: Privacy,
    /// The start of the hour that holds now.
    clock: i64,
}

/// The clock hours of one read, each with what the read knows of it.
#[derive(Debug)]
pub(crate) struct Counted {
    key: Key,
    /// When it was counted, in milliseconds.
    at: i64,
    /// The watermarks of its snapshot, of the rows and of the counted rows. The buckets of the clock
    /// hours change with them alone, so a count read beside the buckets of other watermarks could
    /// give an hour fewer questions than its bucket holds. Both, so a pass that moves only the
    /// watermark of the counts lets no stored count answer.
    watermark: crate::fold::Marks,
    pub(crate) hours: Vec<LiveHour>,
}

/// The rows that this process wrote in each of the latest hours, as runs of ids.
#[derive(Debug, Clone)]
pub(crate) struct Written {
    /// The first row that this process wrote. A row before it is not here.
    first: Option<i64>,
    /// At most [`WRITTEN_HOURS`], each later than `floor`.
    hours: Vec<Noted>,
    /// The latest hour that was let go. An hour at or before it is not known.
    floor: i64,
}

/// The rows of one hour that this process wrote.
#[derive(Debug, Clone)]
struct Noted {
    hour: i64,
    /// The first and the last id of each run, oldest first, at most [`RUNS_PER_HOUR`].
    runs: Vec<(i64, i64)>,
    /// The last id of the runs that were let go. A row up to it can be missing from `runs`.
    lost: i64,
}

/// What [`Live`] knows of the rows of one hour past a watermark.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Known {
    /// Not what the rows are: a row past the watermark came before this process, or the hour or
    /// some of its runs were let go.
    Unknown,
    /// No row of the hour was written past the watermark.
    Nothing,
    /// The runs of ids of the hour past the watermark. A run can be ahead of a snapshot, or its
    /// rows pruned, so a read checks each against its own snapshot.
    Runs(Vec<(i64, i64)>),
}

impl Default for Written {
    fn default() -> Self {
        Self {
            first: None,
            hours: Vec::new(),
            floor: i64::MIN,
        }
    }
}

/// One clock hour of a read.
#[derive(Debug)]
pub(crate) struct LiveHour {
    pub(crate) hour: i64,
    pub(crate) state: HourState,
}

/// Where the counts of one clock hour come from.
#[derive(Debug)]
pub(crate) enum HourState {
    /// Every row of the hour is folded, or it has none. Its bucket is the whole of it.
    Folded,
    /// It holds rows past the watermark, counted from the rows.
    Counted(Box<HourCount>),
    /// It holds rows past the watermark, or may, and the read did not count them: the hour has more
    /// than [`LIVE_ROWS`], or the read waited past [`LIVE_WAIT`]. Its bucket answers, and is short.
    Uncounted,
}

/// The counts of one hour from its rows, as the next fold writes them. Every list is counted on
/// every count, so `hourly` and the top lists share one.
#[derive(Debug)]
pub(crate) struct HourCount {
    pub(crate) bucket: Bucket,
    pub(crate) types: Vec<Tallied>,
    pub(crate) codes: Vec<Tallied>,
    /// The busiest names, or `None` where `store_names` is off: the folded list of the hour stays,
    /// as the next fold leaves it.
    pub(crate) domains: Option<Vec<Ranked>>,
    /// The busiest clients, or `None` where `store_clients` is off, the same way.
    pub(crate) clients: Option<Vec<Ranked>>,
    /// The most blocked names, or `None` where `store_names` is off.
    pub(crate) blocked: Option<Vec<BlockedRanked>>,
}

/// What a read does with the slot.
enum Turn<'a> {
    /// A count of its key, newer than [`LIVE_EVERY`].
    Reuse(Arc<Counted>),
    /// Count, and store the count.
    Count(Counting<'a>),
    /// Answer the buckets: another read counted past the deadline.
    Buckets,
}

/// The right to count, held by one read at a time. Dropping it frees the turn, whether the count
/// was stored, refused, failed or panicked.
struct Counting<'a> {
    live: &'a Live,
    key: Key,
}

/// What one read sees of the clock hours.
pub(crate) struct Seen<'a> {
    pub(crate) hours: &'a [LiveHour],
    pub(crate) reading: Privacy,
}

impl Seen<'_> {
    /// The clock hours in a range that the read counted from the rows.
    pub(crate) fn counted(&self, from: i64, to: i64) -> impl Iterator<Item = (i64, &HourCount)> {
        self.hours
            .iter()
            .filter(move |live| (from..=to).contains(&live.hour))
            .filter_map(|live| match &live.state {
                HourState::Counted(count) => Some((live.hour, &**count)),
                HourState::Folded | HourState::Uncounted => None,
            })
    }

    /// Whether a clock hour in a range holds rows that the read did not count, so its bucket is
    /// short of them.
    pub(crate) fn uncounted(&self, from: i64, to: i64) -> bool {
        self.hours.iter().any(|live| {
            (from..=to).contains(&live.hour) && matches!(live.state, HourState::Uncounted)
        })
    }
}

impl Default for Live {
    fn default() -> Self {
        Self::with_rows(LIVE_ROWS)
    }
}

impl Live {
    fn with_rows(rows: usize) -> Self {
        Self {
            rows,
            wait: LIVE_WAIT,
            written: Mutex::new(Written::default()),
            epoch: AtomicU64::new(0),
            slot: Mutex::new(Slot::default()),
            settled: Condvar::new(),
            #[cfg(test)]
            counts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn locked(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Void the count: no read that starts after this returns reuses a count of an older epoch,
    /// and none is kept in memory.
    pub(crate) fn void(&self) {
        // The epoch first, then the slot under its lock: a count that checked the epoch before the
        // move and stored is emptied here, and one that checks after it does not store.
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.locked().last = None;
    }

    /// Reuse, count, or answer the buckets. Waits for a running count until `deadline`, one
    /// deadline across every wakeup, and looks at the slot again at each.
    fn turn(&self, key: Key, now: i64, deadline: Instant) -> Turn<'_> {
        let mut slot = self.locked();
        loop {
            if let Some(last) = &slot.last
                && last.key == key
                && fresh(last.at, now)
            {
                return Turn::Reuse(Arc::clone(last));
            }
            if !slot.counting {
                slot.counting = true;
                return Turn::Count(Counting { live: self, key });
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Turn::Buckets;
            }
            #[cfg(test)]
            self.waiters.fetch_add(1, Ordering::SeqCst);
            slot = match self.settled.wait_timeout(slot, left) {
                Ok((slot, _)) => slot,
                Err(poisoned) => poisoned.into_inner().0,
            };
            #[cfg(test)]
            self.waiters.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Drop `stale` from the slot, where the slot still holds it.
    fn forget(&self, stale: &Arc<Counted>) {
        let mut slot = self.locked();
        if slot
            .last
            .as_ref()
            .is_some_and(|last| Arc::ptr_eq(last, stale))
        {
            slot.last = None;
        }
    }

    fn written(&self) -> MutexGuard<'_, Written> {
        self.written.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write down that row `id` of the hour `hour` is written. The writer calls it before the
    /// commit, so a snapshot that holds the row finds it here.
    pub(crate) fn wrote(&self, hour: i64, id: i64) {
        let mut written = self.written();
        written.first.get_or_insert(id);
        // Every hour kept is later than the floor, so an hour at or before it is let go at once.
        if hour <= written.floor {
            return;
        }
        if let Some(noted) = written.hours.iter_mut().find(|noted| noted.hour == hour) {
            match noted.runs.last_mut() {
                Some(run) if run.1.saturating_add(1) == id => run.1 = id,
                _ => {
                    noted.runs.push((id, id));
                    if noted.runs.len() > RUNS_PER_HOUR {
                        let (_, last) = noted.runs.remove(0);
                        noted.lost = noted.lost.max(last);
                    }
                }
            }
            return;
        }
        written.hours.push(Noted {
            hour,
            runs: vec![(id, id)],
            lost: i64::MIN,
        });
        if written.hours.len() > WRITTEN_HOURS {
            // The oldest hour goes, which can be the one just added.
            let oldest = written
                .hours
                .iter()
                .enumerate()
                .min_by_key(|(_, noted)| noted.hour)
                .map(|(at, _)| at);
            if let Some(oldest) = oldest {
                let gone = written.hours.swap_remove(oldest);
                written.floor = written.floor.max(gone.hour);
            }
        }
    }

    /// What is written down now, for a batch to put back where it does not commit.
    pub(crate) fn noted(&self) -> Written {
        self.written().clone()
    }

    /// Put back what was written down before a batch that did not commit, whose ids the next batch
    /// takes again.
    pub(crate) fn put_back(&self, noted: Written) {
        *self.written() = noted;
    }

    /// What is known of the rows of `hour` past `watermark`.
    pub(super) fn waits(&self, hour: i64, watermark: i64) -> Known {
        let written = self.written();
        let complete = written
            .first
            .is_some_and(|first| first <= watermark.saturating_add(1));
        if !complete || hour <= written.floor {
            return Known::Unknown;
        }
        let Some(noted) = written.hours.iter().find(|noted| noted.hour == hour) else {
            return Known::Nothing;
        };
        if noted.lost > watermark {
            return Known::Unknown;
        }
        let runs: Vec<(i64, i64)> = noted
            .runs
            .iter()
            .filter(|run| run.1 > watermark)
            .map(|&(first, last)| (first.max(watermark.saturating_add(1)), last))
            .collect();
        match runs.is_empty() {
            true => Known::Nothing,
            false => Known::Runs(runs),
        }
    }
}

/// Whether a count made at `at` still answers at `now`. A read takes its moment before it waits,
/// so a count that another read made meanwhile can be up to [`LIVE_WAIT`] later than it. A clock
/// that went back further is not fresh.
fn fresh(at: i64, now: i64) -> bool {
    let age = now.saturating_sub(at);
    let every = i64::try_from(LIVE_EVERY.as_millis()).unwrap_or(i64::MAX);
    let wait = i64::try_from(LIVE_WAIT.as_millis()).unwrap_or(i64::MAX);
    (age > -wait) && age < every
}

impl Counting<'_> {
    /// Store `counted` where the epoch is still the one of its key, and empty the slot where it is
    /// not. The count answers its own read either way: that read began before the redaction did.
    fn finish(self, counted: Counted) -> Arc<Counted> {
        let counted = Arc::new(counted);
        let mut slot = self.live.locked();
        slot.last = (self.live.epoch.load(Ordering::SeqCst) == self.key.epoch)
            .then(|| Arc::clone(&counted));
        counted
    }
}

impl Drop for Counting<'_> {
    fn drop(&mut self) {
        self.live.locked().counting = false;
        self.live.settled.notify_all();
    }
}

impl Reader {
    /// Run `read` in one snapshot, with what it sees of the two clock hours, where the range holds
    /// either.
    ///
    /// The switches are read once, so every hour of the answer follows the same ones. The count of
    /// the clock hours comes from the slot where it is fresh and of the same key and watermark.
    pub(crate) fn with_live<T>(
        &self,
        from: i64,
        to: i64,
        now: i64,
        read: impl FnOnce(&Seen<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        const FAILED: &str = "reading the hours that the folding has not reached";
        let reading = self.privacy.reading();
        let clock = now.div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
        let hours: Vec<i64> = (0..LIVE_HOURS)
            .map(|back| {
                let back = i64::try_from(back).unwrap_or(i64::MAX);
                clock.saturating_sub(back.saturating_mul(HOUR_MS))
            })
            .collect();
        if !hours.iter().any(|hour| (from..=to).contains(hour)) {
            let snapshot = self
                .connection
                .unchecked_transaction()
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            let answer = read(&Seen {
                hours: &[],
                reading,
            })?;
            drop(snapshot);
            return Ok(answer);
        }

        // The epoch before the snapshot. SQLite takes the snapshot at the first read, so a count of
        // a snapshot from before a redaction carries the epoch from before it, and is never stored
        // past it.
        let key = Key {
            epoch: self.live.epoch.load(Ordering::SeqCst),
            reading,
            clock,
        };
        let deadline = Instant::now() + self.live.wait;
        // A count of another watermark is forgotten and the turn taken again, twice at most.
        let mut turns = 0;
        loop {
            turns += 1;
            let turn = match turns {
                1..=3 => self.live.turn(key, now, deadline),
                _ => Turn::Buckets,
            };
            // A guard rather than a bare `BEGIN`, as in `between`: it rolls back however the read
            // ends, so no snapshot stays open to pin the log.
            let snapshot = self
                .connection
                .unchecked_transaction()
                .map_err(|error| StoreError::failed(FAILED, &error))?;
            let watermark = self.watermark()?;
            let counted = match turn {
                Turn::Reuse(counted) if counted.watermark == watermark => counted,
                Turn::Reuse(stale) => {
                    drop(snapshot);
                    self.live.forget(&stale);
                    continue;
                }
                Turn::Count(counting) => {
                    #[cfg(test)]
                    self.live.counts.fetch_add(1, Ordering::SeqCst);
                    let hours = self.clock_hours(&hours, watermark, Some(reading))?;
                    counting.finish(Counted {
                        key,
                        at: now,
                        watermark,
                        hours,
                    })
                }
                Turn::Buckets => Arc::new(Counted {
                    key,
                    at: now,
                    watermark,
                    hours: self.clock_hours(&hours, watermark, None)?,
                }),
            };
            let answer = read(&Seen {
                hours: &counted.hours,
                reading,
            })?;
            drop(snapshot);
            return Ok(answer);
        }
    }

    /// The watermarks of the folding, inside the snapshot of the caller.
    fn watermark(&self) -> Result<crate::fold::Marks, StoreError> {
        crate::fold::marks_of(&self.connection)
    }

    /// What each clock hour is, and its counts from the rows where it waits and `count` gives the
    /// switches to count with.
    ///
    /// Bounded work, however large the hours and however far behind the watermark: one seek for
    /// the newest row, then per hour a walk of the time index of at most [`LIVE_ROWS`] + 1
    /// entries. An hour past the bound asks [`Live`] for the runs of ids of it past the watermark,
    /// and looks for a row of each in the snapshot: at most [`RUNS_PER_HOUR`] seeks. Where that is
    /// not known, after a restart, one walk of at most [`LIVE_ROWS`] rows of the primary key past
    /// the watermark looks, and an hour that the walk cannot settle answers its bucket as one that
    /// waits. A log folded to its newest row reads no hour.
    fn clock_hours(
        &self,
        hours: &[i64],
        marks: crate::fold::Marks,
        count: Option<Privacy>,
    ) -> Result<Vec<LiveHour>, StoreError> {
        const FAILED: &str = "looking for the hours that the folding has not reached";
        let watermark = marks.rows;
        let newest: Option<i64> = self
            .connection
            .query_row("SELECT MAX(id) FROM queries", [], |row| row.get(0))
            .map_err(|error| StoreError::failed(FAILED, &error))?;
        let newest_counted: Option<i64> = self
            .connection
            .query_row("SELECT MAX(id) FROM queries_counted", [], |row| row.get(0))
            .map_err(|error| StoreError::failed(FAILED, &error))?;
        #[cfg(test)]
        while_counting::run();
        let bound = i64::try_from(self.live.rows).unwrap_or(i64::MAX);
        let rows_folded = newest.is_none_or(|newest| newest <= watermark);
        let counts_folded = newest_counted.is_none_or(|newest| newest <= marks.counted);
        let folded = rows_folded && counts_folded;
        let mut seen = Vec::with_capacity(hours.len());
        for &hour in hours {
            let ends = hour.saturating_add(HOUR_MS);
            let state = match folded {
                true => HourState::Folded,
                false => {
                    let (rows, top): (i64, Option<i64>) = self
                        .connection
                        .query_row(
                            "SELECT COUNT(*), MAX(id) FROM
                                 (SELECT id FROM queries WHERE at >= ?1 AND at < ?2 LIMIT ?3)",
                            params![hour, ends, bound.saturating_add(1)],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .map_err(|error| StoreError::failed(FAILED, &error))?;
                    // The counted rows of the hour: a few hundred at most, which count against the
                    // bound, and whether one is past the watermark of the counts.
                    let (counted, counted_top): (i64, Option<i64>) = self
                        .connection
                        .query_row(
                            "SELECT COUNT(*), MAX(id) FROM queries_counted WHERE hour = ?1",
                            [hour],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .map_err(|error| StoreError::failed(FAILED, &error))?;
                    let counts_wait = counted_top.is_some_and(|top| top > marks.counted);
                    let rows = rows.saturating_add(counted);
                    let waits = counts_wait
                        || match rows <= bound {
                            _ if rows_folded => false,
                            true => top.is_some_and(|top| top > watermark),
                            false => match self.live.waits(hour, watermark) {
                                Known::Nothing => false,
                                Known::Runs(runs) => self.holds_a_row_of(&runs)?,
                                Known::Unknown => {
                                    self.waits_by_the_key(hour, watermark, bound, newest)?
                                }
                            },
                        };
                    match (waits, rows <= bound, count) {
                        (false, _, _) => HourState::Folded,
                        (true, true, Some(reading)) => {
                            HourState::Counted(Box::new(self.count_hour(hour, reading)?))
                        }
                        (true, _, _) => HourState::Uncounted,
                    }
                }
            };
            seen.push(LiveHour { hour, state });
        }
        Ok(seen)
    }

    /// Whether the snapshot holds a row in one of `runs` of ids, one seek of the primary key per
    /// run. A run that the writer wrote down is a run of the rows of one hour, but the snapshot can
    /// end before it, and a prune can have taken its rows.
    fn holds_a_row_of(&self, runs: &[(i64, i64)]) -> Result<bool, StoreError> {
        for &(first, last) in runs {
            let found: bool = self
                .connection
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM queries WHERE id >= ?1 AND id <= ?2)",
                    params![first, last],
                    |row| row.get(0),
                )
                .map_err(|error| {
                    StoreError::failed("looking for the rows that the writer wrote", &error)
                })?;
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a row of `hour` waits past the watermark, from at most `bound` rows of the primary
    /// key past it. A log that goes on past them may hold one, so it counts as waiting.
    fn waits_by_the_key(
        &self,
        hour: i64,
        watermark: i64,
        bound: i64,
        newest: Option<i64>,
    ) -> Result<bool, StoreError> {
        let found: bool = self
            .connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM queries
                     WHERE id > ?1 AND id <= ?2 AND +at >= ?3 AND +at < ?4)",
                params![
                    watermark,
                    watermark.saturating_add(bound),
                    hour,
                    hour.saturating_add(HOUR_MS)
                ],
                |row| row.get(0),
            )
            .map_err(|error| {
                StoreError::failed("looking for the rows of an hour past the watermark", &error)
            })?;
        Ok(found || newest.is_some_and(|newest| newest > watermark.saturating_add(bound)))
    }

    /// Every count of one hour from its rows, with the code of the folding.
    fn count_hour(&self, hour: i64, reading: Privacy) -> Result<HourCount, StoreError> {
        let connection = &self.connection;
        Ok(HourCount {
            bucket: bucket_of(connection, hour, reading)?,
            types: tally_of(connection, hour, Tally::Types)?,
            codes: tally_of(connection, hour, Tally::Codes)?,
            domains: reading
                .store_names
                .then(|| top_of(connection, hour, Top::Domains, reading))
                .transpose()?,
            clients: reading
                .store_clients
                .then(|| top_of(connection, hour, Top::Clients, reading))
                .transpose()?,
            blocked: reading
                .store_names
                .then(|| blocked_of(connection, hour, reading))
                .transpose()?,
        })
    }
}

/// What the tests set and read of a [`Live`].
#[cfg(test)]
impl Live {
    pub(crate) fn bounded(rows: usize) -> Self {
        Self::with_rows(rows)
    }

    /// The same, with `wait` in place of [`LIVE_WAIT`].
    pub(crate) fn waiting(self, wait: Duration) -> Self {
        Self { wait, ..self }
    }

    pub(crate) fn counts(&self) -> usize {
        self.counts.load(Ordering::SeqCst)
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// How many reads wait for a count now.
    pub(crate) fn waiters(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }

    /// The count that the slot holds, as a reference that does not keep it.
    pub(crate) fn held(&self) -> Option<std::sync::Weak<Counted>> {
        self.locked().last.as_ref().map(Arc::downgrade)
    }

    /// Whether a read counts now.
    pub(crate) fn busy(&self) -> bool {
        self.locked().counting
    }

    /// Wake every read that waits, as a count that ends does.
    pub(crate) fn wake(&self) {
        self.settled.notify_all();
    }
}

impl Live {
    /// Whether the count that the slot holds lists `key` in a list that it counted from the rows:
    /// a name, a blocked name or a client. For the tests of `api`, which show that a purge reaches
    /// the count in memory.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn counted_lists(&self, key: &str) -> bool {
        let slot = self.locked();
        let Some(last) = &slot.last else {
            return false;
        };
        last.hours.iter().any(|hour| match &hour.state {
            HourState::Counted(count) => {
                let ranked = count.domains.iter().chain(&count.clients).flatten();
                let blocked = count.blocked.iter().flatten();
                ranked
                    .map(|ranked| &ranked.key)
                    .chain(blocked.map(|ranked| &ranked.key))
                    .any(|held| held == key)
            }
            HourState::Folded | HourState::Uncounted => false,
        })
    }
}

/// A hook of the tests inside a count, after its snapshot began, so a test can commit a redaction
/// there.
#[cfg(test)]
pub(crate) mod while_counting {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn Fn()>>> = RefCell::new(None);
    }

    pub(crate) fn set(hook: impl Fn() + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub(super) fn run() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook();
            }
        });
    }
}
