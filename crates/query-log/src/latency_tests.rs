//! The response time of a range of hours, from the bands of time of its buckets
//! (`latency.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rusqlite::params;

use super::bands::{Band, Bands, EDGES_US, nearest_rank};
use super::live_tests::{HOUR, NOW, asked, log, log_with};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

/// The hour before [`HOUR`], the other clock hour at [`NOW`].
const BEFORE: i64 = HOUR - HOUR_MS;

/// A question at `at` that took `elapsed` µs.
fn took(at: i64, elapsed: u64) -> QueryRow {
    t::row(QueryFacts {
        elapsed: std::time::Duration::from_micros(elapsed),
        ..asked(at, 1, 1, 0, Source::Forwarded)
    })
}

/// A dynamic update at `at`.
fn update(at: i64) -> QueryRow {
    t::row(QueryFacts {
        kind: Kind::Update,
        ..asked(at, 2, 6, 0, Source::Local)
    })
}

/// Clear the bands of the bucket of `hour`, as a build before migration 18 left it.
fn clear_bands(log: &super::live_tests::Log, hour: i64) {
    log.writer
        .execute(
            "UPDATE stats_hourly SET bands = NULL WHERE hour = ?1",
            [hour],
        )
        .unwrap();
}

/// Whether `band` holds `value`.
fn holds(band: Band, value: u64) -> bool {
    band.from_us <= value && band.to_us.is_none_or(|to| value < to)
}

/// The exact nearest-rank percentile of `values` for `share`, by sorting them.
fn exact(values: &[u64], share: u64) -> Option<u64> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let rank = nearest_rank(u128::try_from(sorted.len()).unwrap(), share)?;
    Some(sorted[usize::try_from(rank).unwrap() - 1])
}

/// A random time: mostly spread over the bands on a log scale, sometimes on an edge, one under
/// it, 0, or far past 10 s.
fn random_time(rng: &mut StdRng) -> u64 {
    match rng.random_range(0..10) {
        0 => EDGES_US[rng.random_range(0..EDGES_US.len())].unsigned_abs(),
        1 => EDGES_US[rng.random_range(0..EDGES_US.len())].unsigned_abs() - 1,
        2 => 0,
        3 => rng.random_range(30_000_000..i64::MAX.unsigned_abs()),
        _ => {
            let exponent: f64 = rng.random_range(0.0..7.5);
            let value = 10f64.powf(exponent);
            // A float of at most 10^7.5 fits a u64.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let value = value as u64;
            value
        }
    }
}

/// Write `count` random rows into `hours`, a tenth of them updates, and note each question. Answers
/// the hour of each row.
fn write_random(
    log: &super::live_tests::Log,
    rng: &mut StdRng,
    hours: &[i64],
    count: usize,
    questions: &mut Vec<(i64, u64)>,
) -> Vec<i64> {
    let rows: Vec<QueryRow> = (0..count)
        .map(|_| {
            let hour = hours[rng.random_range(0..hours.len())];
            let at = hour + rng.random_range(0..HOUR_MS);
            if rng.random_bool(0.1) {
                return update(at);
            }
            let elapsed = random_time(rng);
            questions.push((hour, elapsed));
            took(at, elapsed)
        })
        .collect();
    if !rows.is_empty() {
        log.write(&rows);
    }
    rows.iter()
        .map(|row| row.at().div_euclid(HOUR_MS) * HOUR_MS)
        .collect()
}

/// The band that the read gives for each share holds the exact nearest-rank percentile of the
/// questions of the covered hours of the range, whatever the hours: folded, counted from their
/// rows, without bands as an older build left them, with updates mixed in. `answers` counts those
/// questions, `queries` every question of the range, `since` is the oldest covered hour, and
/// `counting` follows the rule of `hourly`. For one hour, its exact p50 of `hourly` is inside its
/// band. Breaks: take the band before the one that reaches the rank, and the exact value is above
/// the band; count the hours without bands in `answers`, and it passes the questions that the
/// bands hold.
#[test]
fn the_band_of_a_range_holds_its_exact_percentile() {
    let mut rng = StdRng::seed_from_u64(151);
    let first = HOUR - 5 * HOUR_MS;
    for round in 0..200 {
        let log = log();
        // (hour, elapsed) of every question written, and whether it is past the last fold.
        let mut questions: Vec<(i64, u64)> = Vec::new();
        let mut past: Vec<i64> = Vec::new();
        let all: Vec<i64> = (0..6).map(|step| first + step * HOUR_MS).collect();
        let count = rng.random_range(0..40);
        write_random(&log, &mut rng, &all, count, &mut questions);
        log.fold();
        // Some folded hours that are not clock hours lose their bands, as an older build left them.
        let mut bare: Vec<i64> = Vec::new();
        for &hour in &all[..4] {
            if rng.random_bool(0.3) {
                clear_bands(&log, hour);
                bare.push(hour);
            }
        }
        // Rows of the clock hours past the watermark, counted from the rows, or folded again.
        let count = rng.random_range(0..20);
        past.extend(write_random(
            &log,
            &mut rng,
            &[BEFORE, HOUR],
            count,
            &mut questions,
        ));
        if rng.random_bool(0.3) {
            log.fold();
            past.clear();
        }

        let from = first + rng.random_range(-HOUR_MS..6 * HOUR_MS);
        let to = from + rng.random_range(0..7 * HOUR_MS);
        let read = log.reader.latency_at(from, to, NOW).unwrap();

        let in_range = |hour: i64| (from..=to).contains(&hour);
        let asked_in = |hour: i64| questions.iter().any(|(at, _)| *at == hour);
        let covered: Vec<u64> = questions
            .iter()
            .filter(|(hour, _)| in_range(*hour) && !bare.contains(hour))
            .map(|(_, elapsed)| (*elapsed).min(i64::MAX.unsigned_abs()))
            .collect();
        let all_in = questions.iter().filter(|(hour, _)| in_range(*hour)).count();
        let since = all
            .iter()
            .copied()
            .find(|hour| in_range(*hour) && !bare.contains(hour) && asked_in(*hour));
        let counting = [BEFORE, HOUR].into_iter().any(|clock| {
            in_range(clock) && asked_in(clock) && (past.contains(&clock) || clock == HOUR)
        });
        let context = format!("round {round}, {from}..={to}: {read:?}");
        assert_eq!(
            read.answers,
            u64::try_from(covered.len()).unwrap(),
            "{context}"
        );
        assert_eq!(read.queries, u64::try_from(all_in).unwrap(), "{context}");
        assert_eq!(read.since, since, "{context}");
        assert_eq!(read.counting, counting, "{context}");
        // Each clock hour is within the bound, and no read waits, so every one is counted.
        assert!(!read.behind, "{context}");
        for (share, band) in [(50, read.p50), (95, read.p95), (99, read.p99)] {
            match exact(&covered, share) {
                None => assert_eq!(band, None, "{context}"),
                Some(value) => {
                    let band = band.expect(&context);
                    assert!(
                        holds(band, value),
                        "{share}: {value} not in {band:?}, {context}"
                    );
                }
            }
        }
        // One covered hour: its exact median of `hourly` is inside the band of its median.
        if let Some(hour) = since {
            let one = log.reader.latency_at(hour, hour, NOW).unwrap();
            let hourly = log.reader.hourly_at(hour, hour, NOW).unwrap();
            assert!(holds(one.p50.unwrap(), hourly[0].p50_us), "{context}");
        }
    }
}

/// A range of the hour that holds now alone, with no fold, is counted from its rows: every field
/// comes from the count, `since` is that hour, and the range is `counting`, not `behind`. Break:
/// add the bands of a counted hour and not its questions, and `queries` reads 0. A second: mark a
/// counted hour `behind`, and the read is `behind`.
#[test]
fn a_range_of_the_live_hour_alone_is_counted_from_its_rows() {
    let log = log();
    log.write(&[took(HOUR + 1, 50), took(HOUR + 2, 150), update(HOUR + 3)]);
    let read = log.reader.latency_at(HOUR, HOUR, NOW).unwrap();
    assert_eq!(
        (
            read.answers,
            read.queries,
            read.since,
            read.counting,
            read.behind
        ),
        (2, 2, Some(HOUR), true, false)
    );
    assert_eq!(read.p50, Band::at(0));
    assert_eq!(read.p99, Band::at(super::bands::band_of(150)));
}

/// A folded hour and a live hour add up: the answers of both, the oldest as `since`. A live hour
/// whose questions are gone, with updates alone past the watermark, leaves the range, folded
/// bucket too, as the next fold leaves it. Break: keep the folded bucket of such an hour, and
/// `queries` counts its question.
#[test]
fn a_folded_hour_and_a_live_hour_add_up() {
    let log = log();
    let older = HOUR - 3 * HOUR_MS;
    log.write(&[took(older + 1, 2_000), took(BEFORE + 1, 3_000)]);
    log.fold();
    log.write(&[took(HOUR + 1, 50)]);
    let read = log.reader.latency_at(older, HOUR + HOUR_MS, NOW).unwrap();
    assert_eq!(
        (read.answers, read.queries, read.since, read.counting),
        (3, 3, Some(older), true)
    );
    assert_eq!(read.p50, Band::at(super::bands::band_of(2_000)));

    // The question of the hour before goes, as a prune takes it, and an update comes after it.
    log.writer
        .execute(
            "DELETE FROM queries WHERE at >= ?1 AND at < ?2",
            [BEFORE, HOUR],
        )
        .unwrap();
    log.write(&[update(BEFORE + 5)]);
    // Past the reuse of the first count, which held the hour as folded.
    let later = NOW + super::live_tests::EVERY + 1;
    let read = log.reader.latency_at(BEFORE, BEFORE, later).unwrap();
    assert_eq!(
        (read.answers, read.queries, read.since, read.counting),
        (0, 0, None, false)
    );
    assert_eq!(read.p50, None);
}

/// A live hour that the read does not count, past `LIVE_ROWS`, answers what was folded of it, and
/// says that it is still counting and `behind`. A fold of every row ends `behind`, and a closed
/// hour is neither. Break: give such an hour `counting: false`, as a folded hour. A second: leave
/// `behind` out of an hour that the read did not count, and the first read is not `behind`.
#[test]
fn an_hour_past_the_bound_answers_its_bucket_and_counting() {
    let log = log_with(live::Live::bounded(2));
    log.write(&[took(BEFORE + 1, 2_000)]);
    log.fold();
    log.write(&[
        took(BEFORE + 2, 3_000),
        took(BEFORE + 3, 3_000),
        took(BEFORE + 4, 3_000),
    ]);
    let read = log.reader.latency_at(BEFORE, BEFORE, NOW).unwrap();
    assert_eq!(
        (
            read.answers,
            read.queries,
            read.since,
            read.counting,
            read.behind
        ),
        (1, 1, Some(BEFORE), true, true)
    );
    assert_eq!(read.p50, Band::at(super::bands::band_of(2_000)));

    log.fold();
    let read = log
        .reader
        .latency_at(BEFORE, BEFORE, NOW + super::live_tests::EVERY)
        .unwrap();
    assert_eq!(
        (read.answers, read.counting, read.behind),
        (4, false, false)
    );
    let read = log
        .reader
        .latency_at(BEFORE, BEFORE, HOUR + 2 * HOUR_MS)
        .unwrap();
    assert_eq!(
        (read.answers, read.counting, read.behind),
        (4, false, false)
    );
}

/// A live hour that the read does not count, before its first fold, has no bucket: the answer
/// counts none of its questions, and still says that the range is counting and `behind`, past
/// `LIVE_ROWS` and after a wait of `LIVE_WAIT` alike. An older covered hour keeps its figures
/// beside it. The read that counts the hour while the other waits is not `behind`. Break: mark
/// `counting` only where the hour has a bucket, and both answers read `false`. A second: mark
/// `behind` only where the hour has a bucket, and the same.
#[test]
fn an_hour_with_no_bucket_that_the_read_does_not_count_is_counting() {
    let older = HOUR - 3 * HOUR_MS;
    // Past the bound: three questions in a clock hour, with room for two.
    let log = log_with(live::Live::bounded(2));
    log.write(&[took(older + 1, 2_000)]);
    log.fold();
    log.write(&[
        took(BEFORE + 1, 3_000),
        took(BEFORE + 2, 3_000),
        took(BEFORE + 3, 3_000),
    ]);
    let read = log.reader.latency_at(older, BEFORE, NOW).unwrap();
    assert_eq!(
        (
            read.answers,
            read.queries,
            read.since,
            read.counting,
            read.behind
        ),
        (1, 1, Some(older), true, true)
    );
    let read = log.reader.latency_at(BEFORE, BEFORE, NOW).unwrap();
    assert_eq!(
        (read.answers, read.queries, read.counting, read.behind),
        (0, 0, true, true)
    );

    // After the wait: another read counts the clock hours, and this one waits past its deadline.
    let log = log_with(live::Live::default().waiting(Duration::from_millis(100)));
    log.write(&[took(BEFORE + 1, 3_000)]);
    let (first, waited) = super::live_tests::past_the_wait(
        &log,
        |reader| reader.latency_at(BEFORE, BEFORE, NOW).unwrap(),
        |reader| reader.latency_at(BEFORE, BEFORE, NOW + 1).unwrap(),
    );
    assert_eq!(
        (first.answers, first.counting, first.behind),
        (1, true, false)
    );
    assert_eq!(
        (
            waited.answers,
            waited.queries,
            waited.since,
            waited.counting,
            waited.behind
        ),
        (0, 0, None, true, true)
    );
}

/// Covered hours can have gaps: an old hour that a late row rebuilt has bands, the hour after it
/// that nothing rebuilt has none, and a newer hour has them. `since` is the oldest covered hour,
/// and the hour between counts in `queries` alone. Break: stop at the first hour without bands,
/// and the newer hour is not counted.
#[test]
fn covered_hours_can_have_gaps() {
    let log = log();
    let (a, b, c) = (HOUR - 5 * HOUR_MS, HOUR - 4 * HOUR_MS, HOUR - 3 * HOUR_MS);
    log.write(&[took(a + 1, 200), took(b + 1, 9_000_000), took(c + 1, 300)]);
    log.fold();
    clear_bands(&log, a);
    clear_bands(&log, b);
    log.write(&[took(a + 2, 250)]);
    log.fold();
    let read = log.reader.latency_at(a, c, NOW).unwrap();
    assert_eq!(
        (
            read.answers,
            read.queries,
            read.since,
            read.counting,
            read.behind
        ),
        (3, 4, Some(a), false, false)
    );
    // 9 s is in no figure: the hour that holds it has no bands.
    assert_eq!(read.p99, Band::at(super::bands::band_of(300)));
}

/// A blob that does not read, a blob with a count past the limit, and a blob whose bands do not sum
/// to the questions of its bucket, are no bands: each hour counts in `queries` alone. `STRICT`
/// keeps a value of any other type out of the column. Break: take any blob that decodes, and the
/// hour of the wrong sum is in `answers`.
#[test]
fn a_damaged_blob_is_no_bands() {
    let log = log();
    let hours: Vec<i64> = (2..=5).rev().map(|back| HOUR - back * HOUR_MS).collect();
    let rows: Vec<QueryRow> = hours.iter().map(|hour| took(hour + 1, 200)).collect();
    log.write(&rows);
    log.fold();
    let set = |hour: i64, blob: &[u8]| {
        log.writer
            .execute(
                "UPDATE stats_hourly SET bands = ?2 WHERE hour = ?1",
                params![hour, blob],
            )
            .unwrap();
    };
    set(hours[0], &[9, 1]);
    // Two answers in band 0, for a bucket of one question.
    set(hours[1], &[1, 2]);
    // A count of 2^31 in band 0.
    set(hours[2], &[1, 0x80, 0x80, 0x80, 0x80, 0x08]);
    let read = log.reader.latency_at(hours[0], hours[3], NOW).unwrap();
    assert_eq!(
        (read.answers, read.queries, read.since),
        (1, 4, Some(hours[3]))
    );
}

/// An hour with a negative time, from a damaged file, is left out of the figures, alone and beside
/// other times, and counts in `queries` alone. Break: count it in band 0, and the median band of
/// the range is under 100 µs, where the exact median of the same rows of `hourly` reads 9000.
#[test]
fn an_hour_with_a_negative_time_is_left_out() {
    let log = log();
    let (alone, mixed, clean) = (HOUR - 5 * HOUR_MS, HOUR - 4 * HOUR_MS, HOUR - 3 * HOUR_MS);
    log.writer
        .execute_batch(&format!(
            "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                 VALUES ({alone} + 1, 1, 0, 1, -9000, 'forwarded'),
                        ({mixed} + 1, 1, 0, 1, -9000, 'forwarded'),
                        ({mixed} + 2, 1, 0, 1, 200, 'forwarded');"
        ))
        .unwrap();
    log.write(&[took(clean + 1, 5_000)]);
    log.fold();
    let read = log.reader.latency_at(alone, clean, NOW).unwrap();
    assert_eq!(
        (read.answers, read.queries, read.since),
        (1, 4, Some(clean))
    );
    assert_eq!(read.p50, Band::at(super::bands::band_of(5_000)));
    let read = log.reader.latency_at(alone, mixed, NOW).unwrap();
    assert_eq!((read.answers, read.queries, read.p50), (0, 3, None));
}

/// An empty range, and a range of no hour, answer no figure.
#[test]
fn a_range_with_no_question_has_no_figure() {
    let log = log();
    let read = log.reader.latency_at(0, i64::MAX, NOW).unwrap();
    assert_eq!(
        read,
        Latency {
            answers: 0,
            queries: 0,
            since: None,
            counting: false,
            behind: false,
            p50: None,
            p95: None,
            p99: None,
        }
    );
    log.write(&[took(HOUR + 1, 50)]);
    let read = log.reader.latency_at(HOUR + 1, HOUR + 2, NOW).unwrap();
    assert_eq!((read.answers, read.queries, read.p50), (0, 0, None));
}

/// What a read of the figures of five and ten years of buckets takes, each with the bands of a
/// typical hour, in release mode:
/// `cargo test --release -p query-log --lib -- --ignored the_time_of_a_read_of_years --nocapture`.
#[test]
#[ignore = "a measure, run by hand in release mode"]
fn the_time_of_a_read_of_years() {
    let log = log();
    let mut typical = [0; super::bands::BANDS];
    for (place, count) in [(0, 900), (1, 40), (5, 300), (9, 1_200), (16, 70), (30, 3)] {
        typical[place] = count;
    }
    let bands = super::bands::Bands::new(typical).unwrap();
    let questions = i64::try_from(bands.total()).unwrap();
    let blob = bands.encode();
    for years in [5, 10] {
        let hours: i64 = years * 365 * 24;
        let first = HOUR - hours * HOUR_MS;
        log.writer.execute_batch("BEGIN").unwrap();
        log.writer.execute("DELETE FROM stats_hourly", []).unwrap();
        {
            let mut insert = log
                .writer
                .prepare(
                    "INSERT INTO stats_hourly
                         (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us, bands)
                     VALUES (?1, ?2, 0, 0, 0, 100, 1000, 5000, ?3)",
                )
                .unwrap();
            for at in 0..hours {
                insert
                    .execute(params![first + at * HOUR_MS, questions, blob])
                    .unwrap();
            }
        }
        log.writer.execute_batch("COMMIT").unwrap();
        let mut times = Vec::new();
        for _ in 0..5 {
            let began = std::time::Instant::now();
            let read = log.reader.latency_at(first, HOUR, NOW).unwrap();
            times.push(began.elapsed());
            assert_eq!(read.answers, bands.total() * hours.unsigned_abs());
        }
        times.sort();
        println!(
            "{years} years, {hours} hours: median {:?} of {times:?}",
            times[2]
        );
    }
}

/// The band of a rank, and the place of the rank in it, from counts written by hand: two
/// questions in band 0, none in band 1, three in band 2. Break: count the place from 0, and rank 1
/// reads `(0, 0)`. A second: take `>=` for `>` against the questions below, and rank 2 reads
/// band 2.
#[test]
fn the_bands_say_where_a_rank_is() {
    let mut counts = [0u64; super::bands::BANDS];
    counts[0] = 2;
    counts[2] = 3;
    let bands = Bands::new(counts).unwrap();
    let places: Vec<Option<(usize, u128)>> = (0..=6).map(|rank| holding(&bands, rank)).collect();
    assert_eq!(
        places,
        [
            None,
            Some((0, 1)),
            Some((0, 2)),
            Some((2, 1)),
            Some((2, 2)),
            Some((2, 3)),
            None
        ]
    );
    assert_eq!(holding(&Bands::EMPTY, 1), None);
}

/// The read of one band answers the time at a place among the questions of the band alone, and
/// nothing past its last question: two questions in band 0, beside one in band 1 and an update.
/// Break: count the place from 0, and place 2 reads nothing; drop the lower edge of a band, and
/// band 1 answers 10.
#[test]
fn the_read_of_a_band_answers_a_place_in_it() {
    let log = log();
    log.write(&[
        took(HOUR + 1, 40),
        took(HOUR + 2, 10),
        took(HOUR + 3, 120),
        update(HOUR + 4),
    ]);
    let connection = &log.reader.connection;
    let read = |band: usize, place: u128| in_band(connection, HOUR, (band, place)).unwrap();
    assert_eq!(read(0, 1), Some(10));
    assert_eq!(read(0, 2), Some(40));
    assert_eq!(read(0, 3), None);
    assert_eq!(read(1, 1), Some(120));
    assert_eq!(read(1, 2), None);
}

/// A time for the rounds of the percentiles: mostly an edge of a band or one under it, so many
/// questions tie on an edge, sometimes 0, one of a few values that repeat, or one of
/// [`random_time`].
fn edge_time(rng: &mut StdRng) -> u64 {
    match rng.random_range(0..8) {
        0 | 1 => EDGES_US[rng.random_range(0..EDGES_US.len())].unsigned_abs(),
        2 => EDGES_US[rng.random_range(0..EDGES_US.len())].unsigned_abs() - 1,
        3 => 0,
        4 => [7, 150, 2_500, 99_999][rng.random_range(0..4)],
        _ => random_time(rng),
    }
}

/// The exact percentiles of an hour, read from one band of time, equal the sort of every question
/// of the hour, over 300 random hours: ties on the edges of the bands, bands with no question
/// between, updates mixed in, an hour folded or counted from its rows, a stored blob that does
/// not read, and an hour with a negative time, which keeps no bands and sorts the whole hour.
/// The expected figures sort the times here, and a count of the tests says that the bands
/// answered. Breaks: take the lower edge of a band one under it, and a tie on that edge shifts the
/// figure; take the offset of the rank in the whole hour inside its band, and no band answers.
#[test]
fn the_percentiles_of_an_hour_from_its_band_equal_the_sort_of_the_hour() {
    let mut rng = StdRng::seed_from_u64(790);
    let older = HOUR - 3 * HOUR_MS;
    for round in 0..300 {
        let log = log();
        band_reads::take();
        // A clock hour counted from its rows, or an older hour that the fold reads.
        let hour = match rng.random_bool(0.5) {
            true => HOUR,
            false => older,
        };
        let count = rng.random_range(1..120);
        let mut times: Vec<i64> = Vec::new();
        let rows: Vec<QueryRow> = (0..count)
            .map(|at| {
                let at = hour + i64::from(at);
                if rng.random_bool(0.1) {
                    return update(at);
                }
                let elapsed = edge_time(&mut rng).min(i64::MAX.unsigned_abs());
                times.push(i64::try_from(elapsed).unwrap());
                took(at, elapsed)
            })
            .collect();
        log.write(&rows);
        let negative = rng.random_bool(0.1);
        if negative {
            log.writer
                .execute(
                    "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source)
                     VALUES (?1, 1, 0, 1, -9000, 'forwarded')",
                    [hour + 500],
                )
                .unwrap();
            times.push(-9000);
        }
        if hour == older {
            log.fold();
            if rng.random_bool(0.3) {
                // A blob that does not read, then one more question, and the fold counts again.
                log.writer
                    .execute(
                        "UPDATE stats_hourly SET bands = X'09' WHERE hour = ?1",
                        [hour],
                    )
                    .unwrap();
                let elapsed = edge_time(&mut rng).min(i64::MAX.unsigned_abs());
                times.push(i64::try_from(elapsed).unwrap());
                log.write(&[took(hour + 1_000, elapsed)]);
                log.fold();
            }
        }
        let read = log.reader.hourly_at(hour, hour, NOW).unwrap();
        let context = format!("round {round}, {} times, negative {negative}", times.len());
        if times.is_empty() {
            assert!(read.is_empty(), "{context}: {read:?}");
            continue;
        }
        let figure = |share: u64| -> u64 {
            let mut sorted = times.clone();
            sorted.sort_unstable();
            let rank = nearest_rank(u128::try_from(sorted.len()).unwrap(), share).unwrap();
            sorted[usize::try_from(rank).unwrap() - 1].unsigned_abs()
        };
        let read = &read[0];
        assert_eq!(
            (read.p50_us, read.p95_us, read.p99_us),
            (figure(50), figure(95), figure(99)),
            "{context}: {times:?}"
        );
        // Each count of the hour read its three figures from their bands, unless a negative time
        // took the bands away. The fold counts once, or twice after the blob, and the read of a
        // clock hour once.
        let found = band_reads::take();
        match negative {
            false => assert!(found >= 3 && found.is_multiple_of(3), "{context}: {found}"),
            true => assert_eq!(found, 0, "{context}"),
        }
    }
}

/// The read of a band comes from the time index of the hour, and not from the index of the sort by
/// time taken, which holds the band of every hour of the log. Break: drop the `+` before
/// `elapsed_us`, and the plan searches `queries_by_duration`.
#[test]
fn the_read_of_a_band_walks_the_hour() {
    let log = log();
    let plan: Vec<String> = log
        .writer
        .prepare(&format!("EXPLAIN QUERY PLAN {IN_BAND}"))
        .unwrap()
        .query_map(params![0, 1, 2, 3, 4], |row| row.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter().any(|step| step.contains("queries_by_time")),
        "{plan:?}"
    );
    assert!(
        plan.iter()
            .all(|step| !step.contains("queries_by_duration")),
        "{plan:?}"
    );
}
