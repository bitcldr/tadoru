//! The read of the clock hours that the folding has not reached, with a bound on its work
//! (`10-web-console/07-hourly-stats.md`, "The work of a live read is bounded").
//!
//! A read of `hourly` that reaches the two clock hours counts their rows that wait past the
//! watermark, with the code of the folding. One probe per clock hour says whether the hour waits
//! and whether it is too large to count, and its work has a bound however large the hours and
//! however far behind the watermark. An hour past [`LIVE_ROWS`] answers its bucket.
//!
//! The writer writes down in [`Live`] the runs of ids that it wrote in each recent hour, before
//! each commit, and puts them back as they were where the batch fails. A read checks each run past
//! the watermark against its own snapshot, one seek per run. That is what tells an hour past the
//! bound that the folding has reached from one that waits, where more rows wait than one walk of
//! the bound reads.

use std::sync::{Mutex, MutexGuard, PoisonError};

use rusqlite::{OptionalExtension, params};

use super::{Bucket, HOUR_MS, LIVE_HOURS, Reader, Reading, Tallied, Tally, bucket_of, tally_of};
use crate::error::StoreError;

/// The most rows of one live hour that a read counts. An hour with more answers its bucket, which
/// is short of its newest rows, until the folding reaches them. The rows of dynamic updates count
/// too, because they cost the walk as much.
pub const LIVE_ROWS: usize = 200_000;

/// How many hours [`Written`] keeps. The clock hours, and room for rows with a time far from now.
const WRITTEN_HOURS: usize = 8;

/// How many runs of ids [`Written`] keeps of one hour. A batch of the rows of one hour is one run,
/// and it joins the run before it where no row of another hour came between.
const RUNS_PER_HOUR: usize = 64;

/// What the store shares for the live read: its bound, and the rows that the writer wrote. One
/// per store, in memory: a restart starts with none.
#[derive(Debug)]
pub(crate) struct Live {
    /// [`LIVE_ROWS`], lower in a test.
    rows: usize,
    written: Mutex<Written>,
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
    /// than [`LIVE_ROWS`]. Its bucket answers, and is short.
    Uncounted,
}

/// The counts of one hour from its rows, as the next fold writes them.
#[derive(Debug)]
pub(crate) struct HourCount {
    pub(crate) bucket: Bucket,
    pub(crate) types: Vec<Tallied>,
    pub(crate) codes: Vec<Tallied>,
}

/// What one read sees of the clock hours.
pub(crate) struct Seen<'a> {
    pub(crate) hours: &'a [LiveHour],
    pub(crate) reading: Reading,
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
            written: Mutex::new(Written::default()),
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

impl Reader {
    /// Run `read` in one snapshot, with what it sees of the two clock hours, where the range holds
    /// either.
    ///
    /// The switches are read once, so every hour of the answer follows the same ones.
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
        // A guard rather than a bare `BEGIN`, as in `between`: it rolls back however the read
        // ends, so no snapshot stays open to pin the log.
        let snapshot = self
            .connection
            .unchecked_transaction()
            .map_err(|error| StoreError::failed(FAILED, &error))?;
        // Both clock hours, where the range holds either.
        let seen = match hours.iter().any(|hour| (from..=to).contains(hour)) {
            false => Vec::new(),
            true => {
                let watermark = self.watermark()?;
                self.clock_hours(&hours, watermark, reading)?
            }
        };
        let answer = read(&Seen {
            hours: &seen,
            reading,
        })?;
        drop(snapshot);
        Ok(answer)
    }

    /// The watermark of the folding, inside the snapshot of the caller.
    fn watermark(&self) -> Result<i64, StoreError> {
        self.connection
            .query_row(
                "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map(|watermark| watermark.unwrap_or(0))
            .map_err(|error| StoreError::failed("reading the stats watermark", &error))
    }

    /// What each clock hour is, and its counts from the rows where it waits.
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
        watermark: i64,
        reading: Reading,
    ) -> Result<Vec<LiveHour>, StoreError> {
        const FAILED: &str = "looking for the hours that the folding has not reached";
        let newest: Option<i64> = self
            .connection
            .query_row("SELECT MAX(id) FROM queries", [], |row| row.get(0))
            .map_err(|error| StoreError::failed(FAILED, &error))?;
        let bound = i64::try_from(self.live.rows).unwrap_or(i64::MAX);
        let folded = newest.is_none_or(|newest| newest <= watermark);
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
                    let waits = match rows <= bound {
                        true => top.is_some_and(|top| top > watermark),
                        false => match self.live.waits(hour, watermark) {
                            Known::Nothing => false,
                            Known::Runs(runs) => self.holds_a_row_of(&runs)?,
                            Known::Unknown => {
                                self.waits_by_the_key(hour, watermark, bound, newest)?
                            }
                        },
                    };
                    match (waits, rows <= bound) {
                        (false, _) => HourState::Folded,
                        (true, true) => {
                            HourState::Counted(Box::new(self.count_hour(hour, reading)?))
                        }
                        (true, false) => HourState::Uncounted,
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
    fn count_hour(&self, hour: i64, reading: Reading) -> Result<HourCount, StoreError> {
        let connection = &self.connection;
        Ok(HourCount {
            bucket: bucket_of(connection, hour, reading)?,
            types: tally_of(connection, hour, Tally::Types)?,
            codes: tally_of(connection, hour, Tally::Codes)?,
        })
    }
}

/// What the tests set of a [`Live`].
#[cfg(test)]
impl Live {
    pub(crate) fn bounded(rows: usize) -> Self {
        Self::with_rows(rows)
    }
}
