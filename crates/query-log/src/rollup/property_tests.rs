//! The rollups over long logs: 30 days with sampling, many record types, steps of the clock both
//! ways and starts, and every crash image of the appends and syncs of a shorter log. In each, the
//! seals and their corrections hold every question of the log once, and say how the log kept them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::bench::{
    Bench, in_the_log, in_the_seals, questions, same, sampling_in_the_log, sampling_in_the_seals,
};
use super::hour::OPEN_HOUR;
use super::hour_tests::{DAY, asked, counters_of, row_of};
use super::{DAY_MS, HOUR_MS, hour_of};
use crate::OneIn;
use crate::durable::hooks::Recorder;
use crate::durable::images::Image;
use crate::frame::{CountGroup, Row};

const MINUTE: i64 = 60_000;

/// One flush of questions near `now`: a frame of rows kept as one in N, the counts of the
/// questions that the sample did not keep, and a transfer, which weighs 1 in any run.
fn questions_at(bench: &mut Bench, rng: &mut StdRng, now: i64) {
    let one_in = [1, 1, 4, 10][rng.random_range(0..4)];
    let mut rows: Vec<Row<'static>> = Vec::new();
    let mut groups: Vec<CountGroup> = Vec::new();
    for _ in 0..rng.random_range(1..12) {
        let at = now - rng.random_range(0..5 * MINUTE);
        let question = asked(rng);
        let mut row = row_of(question, 0, at);
        if rng.random_bool(0.05) {
            row.qtype = 252;
        }
        rows.push(row);
        for _ in 1..one_in {
            groups.push(CountGroup {
                hour: hour_of(at),
                counters: counters_of(question),
            });
        }
    }
    rows.sort_by_key(|row| row.at);
    bench.rows(rows, OneIn::of(one_in));
    if !groups.is_empty() {
        // A counts frame holds one group for each hour.
        let mut merged: std::collections::BTreeMap<i64, crate::frame::Counters> =
            std::collections::BTreeMap::new();
        for group in groups {
            super::add_counters(merged.entry(group.hour).or_default(), &group.counters);
        }
        bench.counts(
            merged
                .into_iter()
                .map(|(hour, counters)| CountGroup { hour, counters })
                .collect(),
        );
    }
}

/// 30 days of questions with sampling, many record types, steps of the clock back and forward,
/// and starts in between: the seals and their corrections count every question of the log once.
/// Break: count the questions of the next hour into the open hour.
#[test]
fn thirty_days_of_questions_count_once() {
    for seed in 0..2 {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let mut rng = StdRng::seed_from_u64(seed);
        let mut now = DAY + rng.random_range(0..DAY_MS);
        let mut bench = Bench::fresh(root.path(), now);
        let mut dropped = 0;
        let end = DAY + 30 * DAY_MS;
        while now < end {
            now += rng.random_range(5..45) * MINUTE;
            match rng.random_range(0..100) {
                0 | 1 => now -= rng.random_range(1..5) * HOUR_MS,
                2 => now += rng.random_range(2..30) * HOUR_MS,
                _ => {}
            }
            questions_at(&mut bench, &mut rng, now);
            bench.flush(now);
            if rng.random_bool(0.03) {
                dropped += bench.rollups.late_dropped();
                drop(bench);
                (bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 400);
            }
        }
        bench.flush(now + 3 * HOUR_MS);
        dropped += bench.rollups.late_dropped();
        let logged = in_the_log(root.path());
        let sealed = in_the_seals(root.path());
        assert_eq!(dropped, 0, "seed {seed}");
        assert_eq!(questions(&logged), questions(&sealed), "seed {seed}");
        assert!(same(&logged, &sealed), "seed {seed}");
        assert_eq!(
            sampling_in_the_seals(root.path()),
            sampling_in_the_log(root.path()),
            "seed {seed}"
        );
    }
}

/// A record of the first hours of a log.
struct Hours {
    /// The time of the last flush.
    now: i64,
    images: Vec<Image>,
}

/// The images of four flushes, each one once.
fn four_flushes() -> Hours {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut rng = StdRng::seed_from_u64(7);
    let mut now = DAY + 20 * MINUTE;
    let mut bench = Bench::fresh(root.path(), now);
    let from = recorder.mark();
    // 0:45, then 1:02 closes 0:00 with a frame of 0:57 to 1:02; back to 0:35, then forward to
    // 3:35 closes 1:00 with the corrections of 0:00, and 2:00 as a run.
    for minutes in [45, 62, 35, 3 * 60 + 35] {
        now = DAY + minutes * MINUTE;
        questions_at(&mut bench, &mut rng, now);
        bench.flush(now);
    }
    drop(bench);
    // An image that an earlier cut left already gives the same start: each one goes once.
    let paths: Vec<String> = recorder.live().into_keys().collect();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut images = Vec::new();
    let mut all = 0;
    recorder.each_image(from, &mut |image: &Image| {
        all += 1;
        let mut hasher = DefaultHasher::new();
        for path in &paths {
            (path, image.file(path)).hash(&mut hasher);
        }
        if seen.insert(hasher.finish()) {
            images.push(image.clone());
        }
    });
    assert!(images.len() > 50, "{} of {all} images", images.len());
    Hours { now, images }
}

/// A start on `image` of [`four_flushes`].
fn counts_every_question_once(hours: &Hours, image: &Image) {
    let now = hours.now;
    let copy = tempfile::tempdir().unwrap();
    image.write_to(copy.path()).unwrap();
    let (mut bench, _) = Bench::start(copy.path(), now, OPEN_HOUR, 400);
    bench.flush(now + 3 * HOUR_MS);
    assert_eq!(bench.rollups.late_dropped(), 0, "{}", image.describe());
    let logged = in_the_log(copy.path());
    let sealed = in_the_seals(copy.path());
    assert!(
        same(&logged, &sealed),
        "{}: {logged:?} {sealed:?}",
        image.describe()
    );
    assert_eq!(
        sampling_in_the_seals(copy.path()),
        sampling_in_the_log(copy.path()),
        "{}",
        image.describe()
    );
}

crate::shares::shares! {
    /// Each crash image of the appends and syncs of a log of four flushes from the first start of a
    /// store, in the first hour of a day, which writes no seal: the first close with a frame of the
    /// questions of its hour and of the next one, a step of the clock back and one forward, late
    /// questions, and a run of empty hours. The start finishes what the cut left, and the seals and
    /// their corrections then count every question that the log holds once. Break: give the start the
    /// position of the first seal in place of the last.
    each_crash_image_counts_every_question_once: Hours = four_flushes(), counts_every_question_once;
    share_1 share_2 share_3 share_4
}
