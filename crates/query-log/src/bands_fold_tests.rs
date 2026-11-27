//! The bands of time in the fold: the band of each time, the blob of each bucket, and what moves it
//! (`bands.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::OptionalExtension;
use tadoru_core::UnixMillis;

use super::bands::*;
use super::live_tests::{HOUR, asked, log};
use super::*;
use crate::QueryFacts;
use crate::prune::buckets::prune_buckets_before;
use crate::testing as t;

/// The fold counts each time in its band, edges and the ends included. The bands are written out
/// here from the edges, and not from [`band_of`], so a wrong rule of the band fails. Break: count
/// with `edge < elapsed`, and every edge moves one band down.
#[test]
fn the_fold_counts_each_time_in_its_band() {
    let log = log();
    let mut times: Vec<(i64, usize)> = vec![(0, 0), (1, 0), (99, 0), (30_000_000, 41)];
    times.push((i64::MAX, 41));
    for (place, edge) in EDGES_US.iter().enumerate() {
        times.push((edge - 1, place));
        times.push((*edge, place + 1));
    }
    let rows: Vec<QueryRow> = times
        .iter()
        .enumerate()
        .map(|(place, &(elapsed, _))| {
            t::row(QueryFacts {
                elapsed: std::time::Duration::from_micros(elapsed.unsigned_abs()),
                ..asked(
                    HOUR + i64::try_from(place).unwrap(),
                    1,
                    1,
                    0,
                    Source::Forwarded,
                )
            })
        })
        .collect();
    log.write(&rows);
    let bucket = bucket_of(&log.writer, HOUR, log.privacy.reading()).unwrap();
    let mut expected = [0; BANDS];
    for (_, band) in &times {
        expected[*band] += 1;
    }
    assert_eq!(bucket.bands, Bands::new(expected));
    assert_eq!(bucket.bands.unwrap().total(), bucket.queries.unsigned_abs());
}

/// The bands of the bucket of `hour` as the file holds them.
fn stored(connection: &Connection, hour: i64) -> Option<Vec<u8>> {
    connection
        .query_row(
            "SELECT bands FROM stats_hourly WHERE hour = ?1",
            [hour],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
        .flatten()
}

/// The bands of the times `times`.
fn of_times(times: &[i64]) -> Bands {
    let mut counts = [0; BANDS];
    for elapsed in times {
        counts[band_of(*elapsed)] += 1;
    }
    Bands::new(counts).unwrap()
}

/// The bands go with the bucket and nothing else moves them: a fold twice writes the same blob, a
/// redaction of `client` and a redaction of `name` with the purge of the lists leave it, and a fold
/// of the hour after them counts every time again, because no redaction clears one. Break: clear
/// the bands in the transaction of a redaction, and the blob after it is gone.
#[test]
fn the_bands_follow_the_bucket_and_no_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    let times: [i64; 5] = [5, 120, 120, 4_000, 250_000];
    for (place, elapsed) in times.iter().enumerate() {
        telemetry.log.record(t::row(QueryFacts {
            elapsed: std::time::Duration::from_micros(elapsed.unsigned_abs()),
            ..asked(
                HOUR + i64::try_from(place).unwrap(),
                1,
                1,
                0,
                Source::Forwarded,
            )
        }));
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let raw = Connection::open(telemetry.store.path().unwrap()).unwrap();
    let first = stored(&raw, HOUR).unwrap();
    assert_eq!(Bands::decode(&first), Ok(of_times(&times)));
    assert_eq!(telemetry.store.fold_now(&telemetry.log).unwrap().hours, 0);
    assert_eq!(stored(&raw, HOUR).as_ref(), Some(&first));

    telemetry
        .log
        .redact(Column::Client, false, "test", UnixMillis::new(10))
        .unwrap();
    telemetry
        .log
        .redact(Column::Name, true, "test", UnixMillis::new(11))
        .unwrap();
    assert_eq!(stored(&raw, HOUR).as_ref(), Some(&first));

    telemetry.log.record(t::row(QueryFacts {
        elapsed: std::time::Duration::from_micros(7_000_000),
        ..asked(HOUR + 100, 2, 1, 0, Source::Forwarded)
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let mut more = times.to_vec();
    more.push(7_000_000);
    assert_eq!(
        stored(&raw, HOUR).map(|blob| Bands::decode(&blob)),
        Some(Ok(of_times(&more)))
    );
}

/// An hour of updates alone keeps no bucket, so no bands, and the prune of the counts takes the
/// bands with the bucket. Break: keep the bands in a table of their own, and they outlive both.
#[test]
fn the_bands_go_with_their_bucket() {
    let log = log();
    log.write(&[t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded))]);
    log.write(&[t::row(asked(
        HOUR + HOUR_MS + 1,
        1,
        1,
        0,
        Source::Forwarded,
    ))]);
    log.write(&[t::row(QueryFacts {
        kind: Kind::Update,
        ..asked(HOUR + 2 * HOUR_MS + 1, 2, 6, 0, Source::Local)
    })]);
    log.fold();
    let rows: i64 = log
        .writer
        .query_row(
            "SELECT COUNT(*) FROM stats_hourly WHERE hour = ?1",
            [HOUR + 2 * HOUR_MS],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        rows, 0,
        "an hour of updates alone has no bucket and no bands"
    );
    assert!(stored(&log.writer, HOUR).is_some());
    assert!(stored(&log.writer, HOUR + HOUR_MS).is_some());
    prune_buckets_before(&log.writer, HOUR + HOUR_MS).unwrap();
    assert_eq!(stored(&log.writer, HOUR), None);
    let left: i64 = log
        .writer
        .query_row(
            "SELECT COUNT(*) FROM stats_hourly WHERE bands IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(left, 1);
}

/// An hour that holds a negative time, which only a damaged or edited file holds, keeps no bands,
/// alone or beside other times: the exact percentiles of the hour answer the size of such a time,
/// 9000 here, which no band would hold. Break: count it in band 0, and the blob of the hour is
/// there.
#[test]
fn an_hour_with_a_negative_time_keeps_no_bands() {
    let log = log();
    let (alone, mixed) = (HOUR, HOUR + HOUR_MS);
    log.writer
        .execute_batch(&format!(
            "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                 VALUES ({alone} + 1, 1, 0, 1, -9000, 'forwarded'),
                        ({mixed} + 1, 1, 0, 1, -9000, 'forwarded'),
                        ({mixed} + 2, 1, 0, 1, 200, 'forwarded'),
                        ({mixed} + 3, 1, 0, 1, 300, 'forwarded');"
        ))
        .unwrap();
    log.fold();
    assert_eq!(stored(&log.writer, alone), None);
    assert_eq!(stored(&log.writer, mixed), None);
    let now = mixed + 2 * HOUR_MS + 1;
    let hourly = log.reader.hourly_at(alone, mixed, now).unwrap();
    assert_eq!(hourly.len(), 2, "both hours keep their buckets");
    assert_eq!(hourly[0].p50_us, 9000);
}
