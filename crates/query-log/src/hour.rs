//! The readers of one hour: its counts, its bands of time, its lists and its tallies, from its rows
//! and from the counts of the questions that a sampled log keeps no row of.
//!
//! Read-only, so the folding and the live read of the clock hours share them and cannot drift.

use rusqlite::{Connection, OptionalExtension, params};
use tadoru_core::{ClientName, Transport};

use super::counted::{CountedHour, Facet, How, Tally as Counted};
use super::kept::{HourKept, Kept};
use super::{
    Breakdown, OTHER, Privacy, REMAINDER, Ranked, Source, StoreError, TOP_CODES_PER_HOUR,
    TOP_PER_HOUR, TOP_TYPES_PER_HOUR, TRANSPORTS as ALL_TRANSPORTS, TRANSPORTS, Top, Transports,
    address, bands, hour_end,
};
use crate::fold::{LARGEST_CODE, LARGEST_TYPE};

/// Every count of one hour, as its rows and its counts give it.
///
/// Counts of questions alone: an update row is not a question (`kind = 'query'`). The folding
/// writes it as a bucket, and a read of the current hour uses it in place of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Bucket {
    pub queries: i64,
    pub blocked: i64,
    pub cached: i64,
    pub failed: i64,
    pub p50_us: i64,
    pub p95_us: i64,
    pub p99_us: i64,
    /// `None` where no question of the hour names a client, and where the `Privacy` has
    /// `store_clients` off.
    pub devices: Option<i64>,
    pub breakdown: Breakdown,
    /// The questions in each band of time. `None` for an hour with no question, and for one of
    /// [`bands::LIMIT`] questions or more.
    pub bands: Option<bands::Bands>,
    /// What the rows that the lists, the devices and the percentiles rest on were kept as.
    /// `Neutral` for an hour with no question.
    pub kept: HourKept,
}

/// Count one hour from its rows and its counts. Read-only, so a read of the current hour and the folding
/// share it and cannot drift.
///
/// An hour with no question gives the default bucket, all zeros, and no percentile is read.
///
/// `devices` follows `store_clients` in `reading`, as a list of clients does: a count from older
/// rows after the switch went off would read the addresses that the switch turned off.
///
/// A caller that reads this and `top_of` for one answer runs them inside one transaction or
/// snapshot, so they see the same rows.
pub(crate) fn bucket_of(
    connection: &Connection,
    hour: i64,
    reading: Privacy,
) -> Result<Bucket, StoreError> {
    let ends = hour_end(hour);
    // The parts of "How answered" are disjoint by source: `authoritative` is `local` with the AA
    // bit, so an alias of a zone that an upstream finished counts in `forwarded` or `recursed`
    // alone. `failures` is the predicate of `failure=true` in the filters of a page.
    let [udp, tcp, tls, https, quic, h3] = TRANSPORTS.map(Transport::label);
    let ((queries, blocked, cached, failed, breakdown), span) = connection
        .query_row(
            "SELECT COUNT(*),
                    SUM(source = 'blocked'),
                    SUM(source = 'cache'),
                    SUM(rcode = 2),
                    SUM(source = 'local' AND authoritative = 1),
                    SUM(source = 'forwarded'),
                    SUM(source = 'recursed'),
                    SUM(source = 'local'),
                    SUM(source = 'stale'),
                    SUM(source = 'synthesized'),
                    SUM(source <> 'blocked' AND rcode NOT IN (0, 3)),
                    SUM(transport = ?3),
                    SUM(transport = ?4),
                    SUM(transport = ?5),
                    SUM(transport = ?6),
                    SUM(transport = ?7),
                    SUM(transport = ?8),
                    MIN(CASE WHEN qtype IN (251, 252) THEN NULL ELSE id END),
                    MAX(CASE WHEN qtype IN (251, 252) THEN NULL ELSE id END)
             FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'",
            params![hour, ends, udp, tcp, tls, https, quic, h3],
            |row| {
                let sum = |at: usize| -> rusqlite::Result<i64> {
                    Ok(row.get::<_, Option<i64>>(at)?.unwrap_or(0))
                };
                let part = |at: usize| -> rusqlite::Result<u64> { Ok(sum(at)?.unsigned_abs()) };
                // The ids of the first and the last question row that can hold an N: a transfer
                // weighs 1 whatever the N, so it says nothing of it. The test of the type is the
                // one of the weight of the lists, so the two take the same rows.
                let span = match (
                    row.get::<_, Option<i64>>(17)?,
                    row.get::<_, Option<i64>>(18)?,
                ) {
                    (Some(first), Some(last)) => Some((first, last)),
                    _ => None,
                };
                let counts = (
                    row.get::<_, i64>(0)?,
                    sum(1)?,
                    sum(2)?,
                    sum(3)?,
                    Breakdown {
                        authoritative: part(4)?,
                        forwarded: part(5)?,
                        recursed: part(6)?,
                        local: part(7)?,
                        stale: part(8)?,
                        synthesized: part(9)?,
                        failures: part(10)?,
                        transports: Transports {
                            udp: part(11)?,
                            tcp: part(12)?,
                            tls: part(13)?,
                            https: part(14)?,
                            quic: part(15)?,
                            h3: part(16)?,
                        },
                    },
                );
                Ok((counts, span))
            },
        )
        .map_err(|error| StoreError::failed("counting an hour", &error))?;
    // The questions that no row holds, from the counts of the hour, added to what the rows say.
    let counts = CountedHour::of(connection, hour)?;
    let in_rows = queries;
    let (queries, blocked, cached, failed, breakdown) =
        with_counts(&counts, (queries, blocked, cached, failed, breakdown));
    if queries == 0 {
        return Ok(Bucket::default());
    }
    let rows = span
        .map(|(first, last)| super::runs::n_of_span(connection, first, last))
        .transpose()?;
    let rows_kept = HourKept::of_hour(rows, counts.questions() > 0);
    let row_bands = match in_rows {
        0 => Some(bands::Bands::EMPTY),
        _ => bands_of(connection, hour, in_rows)?,
    };
    let bands = row_bands.and_then(|rows| bands_with_counts(&rows, &counts, queries));

    // A device is a name of `clients.toml`, or an address with no name. The two carry a prefix
    // each, so a client named `192.0.2.7` and the unnamed address 192.0.2.7 are two devices. A
    // count of 0 means that no question named a client, which is no count at all.
    let devices = match reading.store_clients {
        false => None,
        true => connection
            .query_row(
                "SELECT COUNT(DISTINCT CASE
                     WHEN client_name IS NOT NULL AND client_name <> ?3
                         THEN 'n:' || client_name
                     WHEN client IS NOT NULL THEN 'a:' || hex(client)
                 END)
                 FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'",
                params![hour, ends, ClientName::FALLBACK],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|error| StoreError::failed("counting the devices of an hour", &error))
            .map(|devices| (devices > 0).then_some(devices))?,
    };

    // What a redaction of `client` kept of the hour, added to what its rows carry now. The rows
    // that it cleared carry no transport and no client, so each question counts once. A device
    // that asked on both sides of the redaction counts twice in that hour.
    let kept = connection
        .query_row(
            "SELECT devices, udp, tcp, tls, https, quic, h3 FROM stats_kept WHERE hour = ?1",
            params![hour],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    Transports {
                        udp: row.get(1)?,
                        tcp: row.get(2)?,
                        tls: row.get(3)?,
                        https: row.get(4)?,
                        quic: row.get(5)?,
                        h3: row.get(6)?,
                    },
                ))
            },
        )
        .optional()
        .map_err(|error| StoreError::failed("reading what a redaction kept", &error))?;
    let (devices, breakdown) = match kept {
        None => (devices, breakdown),
        Some((kept_devices, kept)) => {
            let rows = breakdown.transports;
            let devices = match (reading.store_clients, devices, kept_devices) {
                (false, ..) | (true, None, None) => None,
                (true, now, before) => Some(now.unwrap_or(0) + before.unwrap_or(0)),
            };
            let transports = Transports {
                udp: rows.udp + kept.udp,
                tcp: rows.tcp + kept.tcp,
                tls: rows.tls + kept.tls,
                https: rows.https + kept.https,
                quic: rows.quic + kept.quic,
                h3: rows.h3 + kept.h3,
            };
            (
                devices,
                Breakdown {
                    transports,
                    ..breakdown
                },
            )
        }
    };

    let percentile = |share: i64| -> Result<i64, StoreError> {
        // The nearest-rank percentile: the smallest value that at least this
        // share of the queries are at or below. Four queries make the second
        // one the median, which is what the convention says. The first version
        // took the position one place further along, so two queries reported the
        // slower one as the median. Found by review.
        //
        // One query makes every percentile that query, which is what a bucket of
        // one means.
        let total = u128::from(queries.unsigned_abs());
        let rank = bands::nearest_rank(total, share.unsigned_abs()).unwrap_or(1);
        if let Some(found) = bands
            .as_ref()
            .and_then(|bands| holding(bands, rank))
            .map(|held| in_band_with_counts(connection, hour, held, &counts))
            .transpose()?
            .flatten()
        {
            return Ok(found);
        }
        // No bands to place the rank in. Where counts hold questions, the rows alone answer, and
        // an hour of counts alone answers the mean time of its counts.
        if !counts.is_empty() {
            if in_rows == 0 {
                return Ok(mean_of(&counts));
            }
            let total = u128::from(in_rows.unsigned_abs());
            let rank = bands::nearest_rank(total, share.unsigned_abs()).unwrap_or(1);
            return row_at(connection, hour, ends, rank);
        }
        let offset = i64::try_from(rank - 1).unwrap_or(i64::MAX);
        connection
            .query_row(
                "SELECT elapsed_us FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'
                 ORDER BY elapsed_us LIMIT 1 OFFSET ?3",
                params![hour, ends, offset],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading a percentile", &error))
    };

    Ok(Bucket {
        queries,
        blocked,
        cached,
        failed,
        p50_us: percentile(50)?,
        p95_us: percentile(95)?,
        p99_us: percentile(99)?,
        devices,
        breakdown,
        bands,
        kept: rows_kept,
    })
}

/// The counts of the rows of an hour, with the questions that its counts hold added. Each counted
/// question counts once, in the facet of how it was answered, and its transport where it has one.
fn with_counts(
    counts: &CountedHour,
    (queries, blocked, cached, failed, mut breakdown): (i64, i64, i64, i64, Breakdown),
) -> (i64, i64, i64, i64, Breakdown) {
    let (mut queries, mut blocked, mut cached, mut failed) = (queries, blocked, cached, failed);
    let add = |to: &mut u64, by: u64| *to = to.saturating_add(by);
    for (value, Counted { count, .. }) in counts.of_facet(Facet::How) {
        let how = How::of(value);
        let signed = i64::try_from(count).unwrap_or(i64::MAX);
        queries = queries.saturating_add(signed);
        if how.servfail {
            failed = failed.saturating_add(signed);
        }
        if how.failure {
            add(&mut breakdown.failures, count);
        }
        match how.source {
            Some(Source::Blocked) => blocked = blocked.saturating_add(signed),
            Some(Source::Cache) => cached = cached.saturating_add(signed),
            Some(Source::Forwarded) => add(&mut breakdown.forwarded, count),
            Some(Source::Recursed) => add(&mut breakdown.recursed, count),
            Some(Source::Stale) => add(&mut breakdown.stale, count),
            Some(Source::Synthesized) => add(&mut breakdown.synthesized, count),
            Some(Source::Local) => {
                add(&mut breakdown.local, count);
                if how.authoritative {
                    add(&mut breakdown.authoritative, count);
                }
            }
            None => {}
        }
    }
    for (value, Counted { count, .. }) in counts.of_facet(Facet::Transport) {
        let transports = &mut breakdown.transports;
        let slot = match usize::try_from(value)
            .ok()
            .and_then(|at| ALL_TRANSPORTS.get(at))
        {
            Some(Transport::Udp) => &mut transports.udp,
            Some(Transport::Tcp) => &mut transports.tcp,
            Some(Transport::Tls) => &mut transports.tls,
            Some(Transport::Https) => &mut transports.https,
            Some(Transport::Quic) => &mut transports.quic,
            Some(Transport::Http3) => &mut transports.h3,
            None => continue,
        };
        add(slot, count);
    }
    (queries, blocked, cached, failed, breakdown)
}

/// The bands of the rows of an hour with the bands of its counts added, for an hour of
/// `questions` questions. `None` where they do not sum to it, as [`bands::Bands::of_hour`] says.
fn bands_with_counts(
    rows: &bands::Bands,
    counts: &CountedHour,
    questions: i64,
) -> Option<bands::Bands> {
    let mut sum = *rows.counts();
    for (value, Counted { count, .. }) in counts.of_facet(Facet::Band) {
        if let Some(slot) = usize::try_from(value).ok().and_then(|at| sum.get_mut(at)) {
            *slot = slot.saturating_add(count);
        }
    }
    bands::Bands::of_hour(sum, questions)
}

/// The counted questions of `band` in `counts`, and the mean of their times.
fn counted_in_band(counts: &CountedHour, band: usize) -> Option<(u128, i64)> {
    counts
        .of_facet(Facet::Band)
        .find(|(value, _)| usize::try_from(*value).ok() == Some(band))
        .filter(|(_, tally)| tally.count > 0)
        .map(|(_, tally)| {
            let mean = tally.elapsed_us / i64::try_from(tally.count).unwrap_or(i64::MAX);
            (u128::from(tally.count), mean)
        })
}

/// [`in_band`] with the counted questions of the band among the rows, each at the mean time of the
/// counts of that band. The rows of the band under that mean come first, then the counts, then
/// the rest of the rows, so the answer stays in the band.
fn in_band_with_counts(
    connection: &Connection,
    hour: i64,
    (band, place): (usize, u128),
    counts: &CountedHour,
) -> Result<Option<i64>, StoreError> {
    let Some((counted, mean)) = counted_in_band(counts, band) else {
        return in_band(connection, hour, (band, place));
    };
    let below = rows_below(connection, hour, band, mean)?;
    if place <= below {
        return in_band(connection, hour, (band, place));
    }
    if place <= below + counted {
        return Ok(Some(mean));
    }
    in_band(connection, hour, (band, place - counted))
}

/// How many questions of the rows of `hour` in `band` took less than `under` microseconds.
fn rows_below(
    connection: &Connection,
    hour: i64,
    band: usize,
    under: i64,
) -> Result<u128, StoreError> {
    let lowest = band
        .checked_sub(1)
        .and_then(|below| bands::EDGES_US.get(below))
        .copied()
        .unwrap_or(i64::MIN);
    connection
        .query_row(
            "SELECT COUNT(*) FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'
                 AND +elapsed_us >= ?3 AND +elapsed_us < ?4",
            params![hour, hour_end(hour), lowest, under],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| u128::from(count.unsigned_abs()))
        .map_err(|error| StoreError::failed("reading a percentile beside the counts", &error))
}

/// The mean time of every counted question of an hour.
fn mean_of(counts: &CountedHour) -> i64 {
    let (count, sum) =
        counts
            .of_facet(Facet::Band)
            .fold((0u64, 0i64), |(count, sum), (_, tally)| {
                (
                    count.saturating_add(tally.count),
                    sum.saturating_add(tally.elapsed_us),
                )
            });
    sum / i64::try_from(count.max(1)).unwrap_or(i64::MAX)
}

/// The time of the question of `rank` among the rows of an hour, in the order of time.
fn row_at(connection: &Connection, hour: i64, ends: i64, rank: u128) -> Result<i64, StoreError> {
    let offset = i64::try_from(rank.saturating_sub(1)).unwrap_or(i64::MAX);
    connection
        .query_row(
            "SELECT elapsed_us FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'
             ORDER BY elapsed_us LIMIT 1 OFFSET ?3",
            params![hour, ends, offset],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading a percentile", &error))
}

/// Where the question of `rank`, counted from 1 in the order of time, is in `bands`: the band
/// that holds it, and its place in that band, counted from 1. `None` where `rank` is 0 or past
/// every question.
pub(crate) fn holding(bands: &bands::Bands, rank: u128) -> Option<(usize, u128)> {
    let mut under: u128 = 0;
    for (band, count) in bands.counts().iter().enumerate() {
        let count = u128::from(*count);
        if rank > under && rank <= under + count {
            return Some((band, rank - under));
        }
        under += count;
    }
    None
}

/// The statement of [`in_band`]: the time at an offset among the questions of an hour in a span of
/// times, both ends inside.
pub(crate) const IN_BAND: &str =
    "SELECT elapsed_us FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'
         AND +elapsed_us >= ?3 AND +elapsed_us <= ?4
     ORDER BY elapsed_us LIMIT 1 OFFSET ?5";

/// The time of the question at `place` in the order of time, counted from 1, among the questions
/// of `hour` in one band of time. `None` where the band holds fewer, which a read inside one
/// snapshot with the bands never gives.
///
/// The bands say where the rank is, so only the rows of that band are sorted, where a sort of the
/// whole hour took most of its fold. The rows come from the time index, with `+elapsed_us` to keep
/// the index of the sort by time taken out: that index would walk the band across every hour of the
/// log.
pub(crate) fn in_band(
    connection: &Connection,
    hour: i64,
    (band, place): (usize, u128),
) -> Result<Option<i64>, StoreError> {
    // Band 0 has no lower edge and the last band no upper one, as `bands::band_of` counts them.
    let lowest = band
        .checked_sub(1)
        .and_then(|below| bands::EDGES_US.get(below))
        .copied()
        .unwrap_or(i64::MIN);
    let highest = bands::EDGES_US
        .get(band)
        .map_or(i64::MAX, |edge| edge.saturating_sub(1));
    let offset = i64::try_from(place.saturating_sub(1)).unwrap_or(i64::MAX);
    let found = connection
        .prepare_cached(IN_BAND)
        .and_then(|mut statement| {
            statement
                .query_row(
                    params![hour, hour_end(hour), lowest, highest, offset],
                    |row| row.get(0),
                )
                .optional()
        })
        .map_err(|error| StoreError::failed("reading a percentile in its band", &error))?;
    #[cfg(test)]
    if found.is_some() {
        band_reads::add();
    }
    Ok(found)
}

/// How many percentiles [`in_band`] found on this thread, for the tests that show that the band
/// answered them, and not the sort of the whole hour after it.
#[cfg(test)]
pub(crate) mod band_reads {
    use std::cell::Cell;

    thread_local! {
        static FOUND: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn add() {
        FOUND.with(|found| found.set(found.get() + 1));
    }

    /// The count since the last call, which starts it again.
    pub(crate) fn take() -> usize {
        FOUND.with(Cell::take)
    }
}

/// The bands of time of the `questions` questions of one hour, from its rows. `None` for an hour
/// of [`bands::LIMIT`] questions or more, for an hour with a negative time, and where the rows do
/// not sum to `questions`, which a read inside one snapshot with the count never gives.
///
/// A negative time comes only from a damaged or edited file. The exact percentiles of the hour sort
/// it first and answer its size, so no band could hold the figure that they give. The hour keeps no
/// bands, and a range leaves it out.
///
/// One walk of the times of the hour, counted here. 41 sums in the statement that counts the hour
/// took the fold of an hour of 1,000,000 rows from 11.6 s to 15.1 s.
fn bands_of(
    connection: &Connection,
    hour: i64,
    questions: i64,
) -> Result<Option<bands::Bands>, StoreError> {
    const FAILED: &str = "counting the bands of time of an hour";
    if questions.unsigned_abs() >= bands::LIMIT {
        return Ok(None);
    }
    let mut statement = connection
        .prepare_cached(
            "SELECT elapsed_us FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'",
        )
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    let mut rows = statement
        .query(params![hour, hour_end(hour)])
        .map_err(|error| StoreError::failed(FAILED, &error))?;
    let mut counts = [0u64; bands::BANDS];
    while let Some(row) = rows
        .next()
        .map_err(|error| StoreError::failed(FAILED, &error))?
    {
        let elapsed: i64 = row
            .get(0)
            .map_err(|error| StoreError::failed(FAILED, &error))?;
        if elapsed < 0 {
            return Ok(None);
        }
        if let Some(count) = counts.get_mut(bands::band_of(elapsed)) {
            *count += 1;
        }
    }
    Ok(bands::Bands::of_hour(counts, questions))
}

/// One top list of one hour, with a row carrying the remainder, from the rows, each weighed by the
/// N of its run, and handed out from the totals of the hour with its counts. Read-only.
///
/// A caller that reads this and `bucket_of` for one answer runs them inside one transaction or
/// snapshot, so they see the same rows.
///
/// Empty where the switch for the column is off in `reading`: a list built from older rows
/// after the setting was turned off would put back what the setting removed.
/// The remainder is there only where something is left out of the
/// list, so the list sums to the bucket of the hour. Without it every percentage drawn from
/// the list is wrong.
pub(crate) fn top_of(
    connection: &Connection,
    hour: i64,
    which: Top,
    reading: Privacy,
) -> Result<Vec<Ranked>, StoreError> {
    let (column, allowed) = match which {
        Top::Domains => ("name", reading.store_names),
        Top::Clients => ("client", reading.store_clients),
    };
    if !allowed {
        return Ok(Vec::new());
    }
    let ends = hour_end(hour);
    // Each row weighs the N of the sample that kept it, so the list stands for the questions that
    // no row holds. Where no run is past 1, every weight is 1 and the list is the rows' own.
    let weight = super::runs::weight_of_hour(connection, hour)?;

    let mut statement = connection
        .prepare(&format!(
            "SELECT {column}, SUM({weight}) AS weighed,
                    COALESCE(SUM(CASE WHEN source = 'blocked' THEN {weight} ELSE 0 END), 0)
             FROM queries
             WHERE at >= ?1 AND at < ?2 AND kind = 'query' AND {column} IS NOT NULL
             GROUP BY {column}
             ORDER BY weighed DESC, {column}
             LIMIT ?3"
        ))
        .map_err(|error| StoreError::failed("reading a top list", &error))?;
    let rows = statement
        .query_map(
            params![hour, ends, i64::try_from(TOP_PER_HOUR).unwrap_or(i64::MAX)],
            |row| {
                // The row holds the bytes of an address, and `stats_clients` its text, which the
                // routes give. A key that is no address joins the remainder below. Two clients of
                // one count take their order from the bytes.
                let key = match which {
                    Top::Domains => Some(row.get(0)?),
                    Top::Clients => address::read(row.get_ref(0)?).map(|found| found.to_string()),
                };
                let (queries, blocked) = (row.get(1)?, row.get(2)?);
                Ok(key.map(|key| Ranked {
                    key,
                    queries,
                    blocked,
                }))
            },
        )
        .map_err(|error| StoreError::failed("reading a top list", &error))?;
    let mut list = Vec::new();
    for row in rows {
        list.extend(row.map_err(|error| StoreError::failed("reading a top list", &error))?);
    }

    // A key that reads `other` is the remainder's key, so it joins the remainder rather than
    // standing beside it: the old fold wrote the remainder over such a row, and the key is the
    // primary key of the table.
    list.retain(|ranked| ranked.key != OTHER);

    // Everything the list left out, in one row: the questions of the hour less the listed ones.
    let (queries, blocked) = totals_of(connection, hour)?;
    Ok(hand_out(list, queries, blocked))
}

/// The questions and the blocked questions of `hour`: its rows and its counts.
fn totals_of(connection: &Connection, hour: i64) -> Result<(u64, u64), StoreError> {
    let (queries, blocked) = connection
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(source = 'blocked'), 0)
             FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'",
            params![hour, hour_end(hour)],
            |row| Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?)),
        )
        .map_err(|error| StoreError::failed("reading the remainder of a top list", &error))?;
    let counts = CountedHour::of(connection, hour)?;
    let counted_blocked: u64 = counts
        .of_facet(Facet::How)
        .filter(|(value, _)| How::of(*value).source == Some(Source::Blocked))
        .map(|(_, tally)| tally.count)
        .sum();
    Ok((
        queries.saturating_add(counts.questions()),
        blocked.saturating_add(counted_blocked),
    ))
}

/// A list of keys, ranked by their weighed figures, handed out from the exact totals of their
/// hour: `queries` questions and `blocked` blocked, with `blocked <= queries`.
///
/// Weighed figures stand for questions that no row holds, so they can pass the totals, or fall
/// short of them. In rank order, each key takes the smaller of its weight and what is left of the
/// questions, and a key left with none leaves the list. Then each takes the smallest of its
/// weighed blocked count, its questions and what is left of the blocked. [`OTHER`] takes the
/// questions left, and of the blocked as many as its questions hold. Any blocked left go to the
/// keys in rank order, each up to its questions. So the list sums to exactly the totals, and no
/// row, `other` too, holds more blocked than questions. With every weight 1 the figures are the
/// rows' own and nothing moves.
pub(crate) fn hand_out(mut list: Vec<Ranked>, queries: u64, blocked: u64) -> Vec<Ranked> {
    let mut questions_left = queries;
    for ranked in &mut list {
        ranked.queries = ranked.queries.min(questions_left);
        questions_left -= ranked.queries;
    }
    list.retain(|ranked| ranked.queries > 0);
    let mut blocked_left = blocked.min(queries);
    for ranked in &mut list {
        ranked.blocked = ranked.blocked.min(ranked.queries).min(blocked_left);
        blocked_left -= ranked.blocked;
    }
    let other_blocked = blocked_left.min(questions_left);
    blocked_left -= other_blocked;
    for ranked in &mut list {
        let room = ranked.queries - ranked.blocked;
        let given = room.min(blocked_left);
        ranked.blocked += given;
        blocked_left -= given;
    }
    if questions_left > 0 {
        list.push(Ranked {
            key: OTHER.to_owned(),
            queries: questions_left,
            blocked: other_blocked,
        });
    }
    list
}

/// What [`tally_of`] counts the questions of an hour by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tally {
    /// The record type asked for, `qtype`.
    Types,
    /// The response code answered, `rcode`.
    Codes,
}

/// One record type or one response code of an hour, and how many questions had it. The key is
/// [`REMAINDER`] for the questions that the list leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tallied {
    pub key: i64,
    pub queries: u64,
}

/// The busiest names or clients of a range, and how far back the list names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedTop {
    /// The busiest first, then one [`OTHER`] row for the rest, where something is left out.
    pub ranked: Vec<Ranked>,
    /// The oldest hour of the range whose list holds a key, as [`Reader::top`] says.
    pub names_since: Option<i64>,
    /// Whether an hour of the range after [`Self::names_since`] had questions and its list names
    /// no key, as [`Reader::top`] says. False where `names_since` is `None`.
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range, as
    /// [`crate::Reader::top`] says.
    pub kept: Kept,
}

/// The most blocked names of a range, whether the list is the whole truth, and how far back it
/// names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTop {
    /// The most blocked first, then one [`OTHER`] row for the rest, where something is left out.
    pub names: Vec<BlockedRanked>,
    /// Whether every folded hour of the range held its whole list.
    pub exact: bool,
    /// The oldest hour of the range whose list holds a name, as [`Reader::top`] says.
    pub names_since: Option<i64>,
    /// Whether an hour of the range after [`Self::names_since`] had blocked questions and its list
    /// names no name, as [`Reader::top_blocked`] says. False where `names_since` is `None`.
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range, as
    /// [`crate::Reader::top`] says.
    pub kept: Kept,
}

/// One blocked name of an hour, and how many of its questions were blocked. The key is [`OTHER`]
/// for the blocked questions that the list leaves out.
///
/// Its own type, and not [`Ranked`]: the list ranks by the blocked questions alone, and keeps no
/// count of every question of the name, so a `queries` would have nothing to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedRanked {
    pub key: String,
    pub blocked: u64,
}

/// The record types or the response codes of one hour, from the rows and the counts, the most
/// frequent first.
/// Read-only, as [`bucket_of`] is, so the folding and a read of the current hour share it.
///
/// Questions alone (`kind = 'query'`). The list holds at most [`TOP_TYPES_PER_HOUR`] types or
/// [`TOP_CODES_PER_HOUR`] codes. Equal counts go by the number, so two folds give the same list.
/// One row under [`REMAINDER`] holds the rest, where something is left out, so the rows sum to the
/// questions of the hour. A value that names no type or code, such as a -1 that a damaged file
/// holds, is never listed and goes into that row too. So [`REMAINDER`] is written once.
///
/// No privacy switch covers it. A type and a code are numbers of the protocol, and neither a
/// machine nor a name.
pub(crate) fn tally_of(
    connection: &Connection,
    hour: i64,
    which: Tally,
) -> Result<Vec<Tallied>, StoreError> {
    let (column, largest, most, facet) = match which {
        Tally::Types => ("qtype", LARGEST_TYPE, TOP_TYPES_PER_HOUR, Facet::Type),
        Tally::Codes => ("rcode", LARGEST_CODE, TOP_CODES_PER_HOUR, Facet::Code),
    };
    let counts = CountedHour::of(connection, hour)?;
    let counted: Vec<(i64, u64)> = counts
        .of_facet(facet)
        .filter(|(value, _)| (0..=largest).contains(value))
        .map(|(value, tally)| (value, tally.count))
        .collect();
    // With counts, every value of the rows is read, so a value that the counts make frequent is
    // ranked by its whole count. Without, the list of the rows alone, as before.
    let limit = match counted.is_empty() {
        true => most,
        false => usize::MAX,
    };
    let ends = hour_end(hour);
    let mut statement = connection
        .prepare(&format!(
            "SELECT {column}, COUNT(*) FROM queries
             WHERE at >= ?1 AND at < ?2 AND kind = 'query' AND {column} BETWEEN 0 AND ?3
             GROUP BY {column}
             ORDER BY COUNT(*) DESC, {column}
             LIMIT ?4"
        ))
        .map_err(|error| StoreError::failed("reading the types or codes of an hour", &error))?;
    let rows = statement
        .query_map(
            params![
                hour,
                ends,
                largest,
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            |row| {
                Ok(Tallied {
                    key: row.get(0)?,
                    queries: row.get(1)?,
                })
            },
        )
        .map_err(|error| StoreError::failed("reading the types or codes of an hour", &error))?;
    let mut list = Vec::new();
    for row in rows {
        list.push(row.map_err(|error| {
            StoreError::failed("reading the types or codes of an hour", &error)
        })?);
    }

    if !counted.is_empty() {
        for (key, count) in counted {
            match list.iter_mut().find(|tallied| tallied.key == key) {
                Some(tallied) => tallied.queries = tallied.queries.saturating_add(count),
                None => list.push(Tallied {
                    key,
                    queries: count,
                }),
            }
        }
        list.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.key.cmp(&b.key)));
        list.truncate(most);
    }
    let questions: u64 = connection
        .query_row(
            "SELECT COUNT(*) FROM queries WHERE at >= ?1 AND at < ?2 AND kind = 'query'",
            params![hour, ends],
            |row| row.get::<_, u64>(0),
        )
        .map_err(|error| StoreError::failed("reading the questions of an hour", &error))?
        .saturating_add(counts.questions());
    let listed = list
        .iter()
        .fold(0u64, |sum, tallied| sum.saturating_add(tallied.queries));
    let rest = questions.saturating_sub(listed);
    if rest > 0 {
        list.push(Tallied {
            key: REMAINDER,
            queries: rest,
        });
    }
    Ok(list)
}

/// The names of one hour with the most blocked questions, from the rows, each weighed by the N of
/// its run, the most first, with a row under [`OTHER`] for the rest. Read-only, as [`top_of`] is.
///
/// Ranked by the blocked questions, not by every question, so a name blocked 50 times in an hour
/// of busier names is in this list and in the `other` of `stats_domains`. At most
/// [`TOP_PER_HOUR`] names. The remainder holds every blocked question of the hour that the list
/// leaves out, one with no name included and one that only the counts hold, so the rows sum to
/// `blocked` of the hour.
///
/// Empty where `store_names` is off in `reading`, as the list of names is.
pub(crate) fn blocked_of(
    connection: &Connection,
    hour: i64,
    reading: Privacy,
) -> Result<Vec<BlockedRanked>, StoreError> {
    if !reading.store_names {
        return Ok(Vec::new());
    }
    let ends = hour_end(hour);
    // A name that reads `other` is the key of the remainder, so it stays out of the list and
    // joins the remainder. Left out here and not after the `LIMIT`, so the list still holds as
    // many names as it may.
    let weight = super::runs::weight_of_hour(connection, hour)?;
    let mut statement = connection
        .prepare(&format!(
            "SELECT name, SUM({weight}) AS weighed FROM queries
             WHERE at >= ?1 AND at < ?2 AND kind = 'query' AND source = 'blocked'
               AND name IS NOT NULL AND name <> ?3
             GROUP BY name
             ORDER BY weighed DESC, name
             LIMIT ?4"
        ))
        .map_err(|error| StoreError::failed("reading the blocked names of an hour", &error))?;
    let rows = statement
        .query_map(
            params![
                hour,
                ends,
                OTHER,
                i64::try_from(TOP_PER_HOUR).unwrap_or(i64::MAX)
            ],
            |row| {
                Ok(BlockedRanked {
                    key: row.get(0)?,
                    blocked: row.get(1)?,
                })
            },
        )
        .map_err(|error| StoreError::failed("reading the blocked names of an hour", &error))?;
    let mut list = Vec::new();
    for row in rows {
        list.push(
            row.map_err(|error| {
                StoreError::failed("reading the blocked names of an hour", &error)
            })?,
        );
    }

    // Handed out from the blocked questions of the hour, its counts with them, as `hand_out` does
    // for a list of every question: a weighed figure can pass the total.
    let (_, blocked) = totals_of(connection, hour)?;
    let mut left = blocked;
    for ranked in &mut list {
        ranked.blocked = ranked.blocked.min(left);
        left -= ranked.blocked;
    }
    list.retain(|ranked| ranked.blocked > 0);
    let rest = left;
    if rest > 0 {
        list.push(BlockedRanked {
            key: OTHER.to_owned(),
            blocked: rest,
        });
    }
    Ok(list)
}
