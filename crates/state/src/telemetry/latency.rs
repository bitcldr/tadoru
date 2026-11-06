//! The response time of a range of hours, from the bands of time of its buckets (ADR-329,
//! `03-config-store-and-api/13-stats.md`, "The bands of time").

use rusqlite::params;

use super::bands::{Band, Bands, Sums};
use super::{HOUR_MS, Reader, live};
use crate::error::StoreError;

/// The 50th, 95th and 99th percentiles of how long the answers of a range of hours took, each as
/// the band of time that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Latency {
    /// The questions that the figures count: those of the hours of the range that keep bands.
    pub answers: u64,
    /// Every question of the range, as [`Reader::hourly`] sums them. More than `answers` where an
    /// hour keeps no bands: an hour that a build before migration 18 counted and that no new row
    /// has reached, an hour of 2^31 questions or more, or an hour whose blob does not read.
    pub queries: u64,
    /// The start of the oldest hour of the range that keeps bands. A later hour can keep none.
    pub since: Option<i64>,
    /// Whether an hour of the range is still being counted: the hour that holds now where it has
    /// questions, or a clock hour with rows past the watermark. Such an hour is counted from its
    /// rows, up to [`super::LIVE_EVERY`] behind them, or, past [`super::LIVE_ROWS`] or after a wait
    /// of [`super::LIVE_WAIT`], answers what was folded of it, which is nothing before its first
    /// fold. `hourly` marks only the hours that it answers, so this is true also where the hour is
    /// absent there.
    pub counting: bool,
    /// Whether an hour of the range answers what was folded of it, though rows of it wait that
    /// the read did not count: past [`super::LIVE_ROWS`], or after a wait of [`super::LIVE_WAIT`].
    /// The figures can then be minutes behind the rows, and they hold none of the questions of
    /// such an hour before its first fold. `counting` is true then too.
    pub behind: bool,
    /// The band of each share, or `None` where no answer is counted.
    pub p50: Option<Band>,
    pub p95: Option<Band>,
    pub p99: Option<Band>,
}

/// One hour as the figures of a range read it.
#[derive(Debug)]
struct Hour {
    hour: i64,
    queries: u64,
    /// The bands that read and sum to `queries`, else `None`.
    bands: Option<Bands>,
}

impl Reader {
    /// The response time of the hours that start in `from..=to`, from their bands of time.
    ///
    /// The bands of the hours add up, so the band of the nearest rank of each share holds the
    /// exact percentile of the same answers. There is no bound of hours: the answer has the same
    /// size for an hour and for ten years. The clock hours of [`super::LIVE_HOURS`] come from their
    /// rows where [`Reader::hourly`] counts them, from the same count, in one snapshot with the
    /// buckets.
    pub fn latency(&self, from: i64, to: i64) -> Result<Latency, StoreError> {
        self.latency_at(from, to, super::now_millis())
    }

    /// [`Reader::latency`] at a moment that the caller gives, so a test can choose the clock hours.
    pub(super) fn latency_at(&self, from: i64, to: i64, now: i64) -> Result<Latency, StoreError> {
        self.with_live(from, to, now, |seen| {
            let mut hours = self.banded(from, to)?;
            let mut counting = false;
            let mut behind = false;
            // Each clock hour as the next fold leaves it, as `hourly` merges it.
            for live in seen
                .hours
                .iter()
                .filter(|live| (from..=to).contains(&live.hour))
            {
                let at = hours.partition_point(|held| held.hour < live.hour);
                let held = hours.get(at).is_some_and(|held| held.hour == live.hour);
                let count = match &live.state {
                    live::HourState::Folded => continue,
                    // Rows of the hour wait, and the read did not count them: the hour answers what
                    // was folded of it, or nothing where no fold reached it yet. Either way it is
                    // still being counted, and behind its rows, with or without a bucket (RP-002).
                    live::HourState::Uncounted => {
                        counting = true;
                        behind = true;
                        continue;
                    }
                    live::HourState::Counted(count) => count,
                };
                let bucket = count.bucket;
                // An hour of updates alone has no bucket, and the fold deletes one that is there.
                if bucket.queries == 0 {
                    if held {
                        hours.remove(at);
                    }
                    continue;
                }
                counting = true;
                let queries = bucket.queries.unsigned_abs();
                let counted = Hour {
                    hour: live.hour,
                    queries,
                    bands: bucket.bands.filter(|bands| bands.total() == queries),
                };
                match held {
                    true => hours[at] = counted,
                    false => hours.insert(at, counted),
                }
            }
            let current = now.div_euclid(HOUR_MS).saturating_mul(HOUR_MS);
            counting |= hours.iter().any(|hour| hour.hour == current);
            Ok(of_hours(&hours, counting, behind))
        })
    }

    /// The questions and the bands of the buckets in a range, oldest first. A blob that does not
    /// read, or whose bands do not sum to the questions of its bucket, is no bands.
    fn banded(&self, from: i64, to: i64) -> Result<Vec<Hour>, StoreError> {
        const FAILED: &str = "reading the bands of the hours";
        let mut statement = self
            .connection
            .prepare(
                "SELECT hour, queries, bands FROM stats_hourly
                 WHERE hour >= ?1 AND hour <= ?2 ORDER BY hour",
            )
            .map_err(|error| StoreError::failed(FAILED, &error))?;
        let found = statement
            .query_map(params![from, to], |row| {
                let queries = row.get::<_, i64>(1)?.unsigned_abs();
                let blob: Option<Vec<u8>> = row.get(2)?;
                Ok(Hour {
                    hour: row.get(0)?,
                    queries,
                    bands: blob
                        .and_then(|blob| Bands::decode(&blob).ok())
                        .filter(|bands| bands.total() == queries),
                })
            })
            .map_err(|error| StoreError::failed(FAILED, &error))?;
        found
            .collect::<Result<_, _>>()
            .map_err(|error| StoreError::failed(FAILED, &error))
    }
}

/// The figures of the hours of a range, oldest first.
fn of_hours(hours: &[Hour], counting: bool, behind: bool) -> Latency {
    let mut sums = Sums::default();
    let mut answers: u64 = 0;
    let mut queries: u64 = 0;
    let mut since = None;
    for hour in hours {
        queries = queries.saturating_add(hour.queries);
        if let Some(bands) = &hour.bands {
            sums.add(bands);
            answers = answers.saturating_add(hour.queries);
            since = since.or(Some(hour.hour));
        }
    }
    Latency {
        answers,
        queries,
        since,
        counting,
        behind,
        p50: sums.percentile(50),
        p95: sums.percentile(95),
        p99: sums.percentile(99),
    }
}
