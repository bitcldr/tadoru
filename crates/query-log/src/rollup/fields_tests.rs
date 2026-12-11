//! The fields of the rollups that the stats read: the blocked weight of each key of a list, the
//! sampling of an hour and of a correction, the lists that hold every key, the hours that the
//! daily lists name, the origin of the store and the early parts of an hour.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rustix::io::Errno;

use super::bench::{Bench, sampling_in_the_log, sampling_in_the_seals, segment_paths};
use super::close::{Closed, Log, LogFault, Origin, Rollups, parts_after};
use super::frames::Segment;
use super::hour::{Bounds, Hour, OPEN_HOUR};
use super::hour_tests::{DAY, row};
use super::lists::{LIST_KEYS, OwnedList, OwnedLists, daily};
use super::month::{MonthFile, Months, month_path, read_month};
use super::start::Found;
use super::{DAY_MS, HOUR_MS, month_of};
use crate::durable::hooks::Recorder;
use crate::durable::{Step, Tree};
use crate::frame::{
    self, Before, Body, Budget, CountGroup, Counters, DailyLists, Head, HeadBound,
    Kind as FrameKind, MAX_EARLY_PARTS, Mark, Position, Row, Run, Sampling, Seal, State,
    UNKNOWN_PARTS,
};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::{Kind, OneIn, Source};

const MINUTE: i64 = 60_000;

fn tree(root: &tempfile::TempDir) -> Tree {
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    Tree::make(root.path(), "telemetry", keep_out).unwrap()
}

fn months(root: &tempfile::TempDir) -> Months {
    Months::read(&tree(root)).unwrap()
}

fn seals(root: &tempfile::TempDir) -> Vec<Seal> {
    months(root).seals().into_iter().cloned().collect()
}

/// The seal of the hour `hour` that is not early.
fn seal_of(root: &tempfile::TempDir, hour: i64) -> Seal {
    seals(root)
        .into_iter()
        .find(|seal| seal.hour == hour && !seal.early)
        .unwrap_or_else(|| panic!("the seal of {hour}: {:#?}", seals(root)))
}

/// Append `body` to the month file of `at`, and sync it.
fn append(root: &tempfile::TempDir, at: i64, body: &Body<'_>) {
    let tree = tree(root);
    let (year, month) = month_of(at);
    let found = read_month(&tree, year, month).unwrap();
    let mut file = MonthFile::open(&tree, year, month, found.as_ref()).unwrap();
    file.append(body).unwrap();
    file.sync().unwrap();
}

/// The path of the month file of `at`, below the base of the recorder.
fn month_file(at: i64) -> String {
    let (year, month) = month_of(at);
    format!("telemetry/{}", month_path(year, month))
}

fn blocked(row: Row<'static>) -> Row<'static> {
    Row {
        source: Source::Blocked,
        ..row
    }
}

fn group(hour: i64, queries: u64) -> CountGroup {
    CountGroup {
        hour,
        counters: Counters {
            queries,
            ..Counters::default()
        },
    }
}

/// A blocked question counts its weight into the blocked weight of its name and of its client,
/// and into the list of blocked names, and one question into the counters. Break: add the
/// blocked weight to the answered ones too.
#[test]
fn a_blocked_question_weighs_its_n_in_the_blocked_count_of_its_keys() {
    let mut hour = Hour::new(DAY, OPEN_HOUR);
    hour.count_row(&blocked(row(1, DAY, Some("ads.example"), 1)), 10);
    hour.count_row(&row(2, DAY, Some("ads.example"), 1), 10);
    hour.count_row(&row(3, DAY, Some("a.example"), 2), 1);
    let lists = hour.lists();
    assert_eq!(
        lists.names.entries,
        vec![("ads.example".into(), 20, 10), ("a.example".into(), 1, 0)]
    );
    assert_eq!(
        lists.clients.entries,
        vec![("10.0.0.1".into(), 20, 10), ("10.0.0.2".into(), 1, 0)]
    );
    assert_eq!(lists.blocked.entries, vec![("ads.example".into(), 10, 10)]);
    assert_eq!((hour.counters().queries, hour.counters().blocked), (3, 1));
}

/// A question with no name leaves the names not whole, and the blocked names too where it was
/// blocked. One with no client leaves the clients not whole. Break: keep a list whole where a
/// question had no key.
#[test]
fn a_question_with_no_name_or_no_client_leaves_its_lists_not_whole() {
    let whole = |more: Row<'static>| {
        let mut hour = Hour::new(DAY, OPEN_HOUR);
        hour.count_row(&row(0, DAY, Some("a.example"), 1), 1);
        hour.count_row(&blocked(row(1, DAY, Some("ads.example"), 1)), 1);
        hour.count_row(&more, 1);
        let lists = hour.lists();
        [lists.names.whole, lists.clients.whole, lists.blocked.whole]
    };
    let unaddressed = |row: Row<'static>| Row {
        client: None,
        ..row
    };
    assert_eq!(whole(row(2, DAY, Some("b.example"), 2)), [true; 3]);
    assert_eq!(whole(row(2, DAY, None, 2)), [false, true, true]);
    assert_eq!(whole(blocked(row(2, DAY, None, 2))), [false, true, false]);
    assert_eq!(
        whole(unaddressed(row(2, DAY, Some("b.example"), 2))),
        [true, false, true]
    );
    assert_eq!(
        whole(unaddressed(blocked(row(2, DAY, Some("b.example"), 2)))),
        [true, false, true]
    );
}

/// The lists of an hour, picked by a heap of their best keys, equal the sort of every key by
/// weight down and then by key, on random maps with many ties. Break: keep the largest key of a
/// tie in the heap.
#[test]
fn the_lists_of_an_hour_equal_the_sort_of_every_key() {
    let bounds = Bounds {
        top_keys: 4 * LIST_KEYS,
        ..OPEN_HOUR
    };
    for seed in 0..4 {
        let mut rng = StdRng::seed_from_u64(seed);
        let names: Vec<String> = (0..rng.random_range(LIST_KEYS - 100..LIST_KEYS + 400))
            .map(|n| format!("{n:x}.example"))
            .collect();
        let mut hour = Hour::new(DAY, bounds);
        let mut weights: HashMap<&str, u64> = HashMap::new();
        for id in 0..3_000 {
            let name = names[rng.random_range(0..names.len())].as_str();
            let weight = rng.random_range(1..4);
            let asked = Row {
                name: Some(name),
                ..row(id, DAY, None, 1)
            };
            hour.count_row(&asked, weight);
            *weights.entry(name).or_default() += weight;
        }
        let mut sorted: Vec<(&str, u64)> = weights.into_iter().collect();
        sorted.sort_unstable_by(|one, two| two.1.cmp(&one.1).then_with(|| one.0.cmp(two.0)));
        sorted.truncate(LIST_KEYS);
        let names = hour.lists().names;
        let listed: Vec<(&str, u64)> = names
            .entries
            .iter()
            .map(|(key, count, _)| (&**key, *count))
            .collect();
        assert_eq!(listed, sorted, "seed {seed}");
    }
}

/// The sampling of an hour: rows of one run give its N, rows of two runs give both, a counts
/// group with questions gives `counts`, and a transfer or an update gives nothing. Break: take
/// the weight of a transfer as an N.
#[test]
fn the_sampling_of_an_hour_says_how_the_log_kept_its_questions() {
    let sampling = |rows: &[(u16, u64)], kind: Kind, queries: Option<u64>| {
        let mut hour = Hour::new(DAY, OPEN_HOUR);
        for (id, (qtype, weight)) in rows.iter().enumerate() {
            let asked = Row {
                qtype: *qtype,
                kind,
                ..row(id as u64, DAY, Some("a.example"), 1)
            };
            hour.count_row(&asked, *weight);
        }
        if let Some(queries) = queries {
            hour.count_group(&group(DAY, queries).counters);
        }
        assert_eq!(hour.figures().sampling, hour.sampling());
        hour.sampling()
    };
    let n = |low, high| Sampling {
        n: Some((low, high)),
        counts: false,
    };
    assert_eq!(sampling(&[(1, 1), (28, 1)], Kind::Query, None), n(1, 1));
    assert_eq!(sampling(&[(1, 10)], Kind::Query, None), n(10, 10));
    assert_eq!(sampling(&[(1, 1), (28, 10)], Kind::Query, None), n(1, 10));
    let counts = Sampling {
        n: None,
        counts: true,
    };
    assert_eq!(sampling(&[], Kind::Query, Some(3)), counts);
    assert_eq!(sampling(&[], Kind::Query, Some(0)), Sampling::default());
    assert_eq!(
        sampling(&[(252, 1), (251, 1)], Kind::Query, None),
        Sampling::default()
    );
    assert_eq!(sampling(&[(6, 1)], Kind::Update, None), Sampling::default());
    assert_eq!(
        sampling(&[(1, 4), (252, 1)], Kind::Query, Some(3)),
        Sampling {
            n: Some((4, 4)),
            counts: true
        }
    );
}

/// The late questions of a sealed hour: a row of a run of one in 10 gives its correction that N,
/// a counts group gives it `counts`, and a transfer nothing. The same after a restart, which counts
/// the frames again. Break: give a correction the sampling of the open hour.
#[test]
fn a_correction_says_how_the_log_kept_its_late_questions() {
    for restart in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let open = DAY + 10 * HOUR_MS;
        let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
        bench.rows(
            vec![row(0, open + MINUTE, Some("a.example"), 1)],
            OneIn::EVERY,
        );
        bench.flush(open + HOUR_MS + MINUTE);
        let late = open + 2 * MINUTE;
        bench.rows(vec![row(0, late, Some("a.example"), 1)], OneIn::of(10));
        let transfer = Row {
            qtype: 252,
            ..row(0, late, Some("a.example"), 1)
        };
        bench.rows(vec![transfer], OneIn::EVERY);
        bench.counts(vec![group(open, 2)]);
        bench.flush(open + HOUR_MS + 2 * MINUTE);
        if restart {
            drop(bench);
            bench = Bench::start(root.path(), open + HOUR_MS + 3 * MINUTE, OPEN_HOUR, 400).0;
        }
        bench.flush(open + 2 * HOUR_MS + MINUTE);
        assert_eq!(
            seal_of(&root, open).sampling,
            Sampling {
                n: Some((1, 1)),
                counts: false
            }
        );
        let corrections: Vec<(i64, Sampling)> = seals(&root)
            .iter()
            .flat_map(|seal| seal.corrections.iter())
            .map(|correction| (correction.hour, correction.sampling))
            .collect();
        let kept = Sampling {
            n: Some((10, 10)),
            counts: true,
        };
        assert_eq!(corrections, vec![(open, kept)], "restart {restart}");
        assert_eq!(
            sampling_in_the_seals(root.path()),
            sampling_in_the_log(root.path())
        );
    }
}

/// The daily lists sum the blocked weight of each key with its count. Break: keep the blocked
/// weight of the first hour alone.
#[test]
fn the_daily_lists_sum_the_blocked_weight_of_each_key() {
    let lists = |entries: Vec<(&str, u64, u64)>| OwnedLists {
        names: OwnedList {
            entries: entries
                .into_iter()
                .map(|(key, count, blocked)| (key.into(), count, blocked))
                .collect(),
            other: 0,
            whole: true,
        },
        ..OwnedLists::default()
    };
    let one = lists(vec![("a.example", 3, 1), ("b.example", 1, 0)]);
    let two = lists(vec![("a.example", 2, 2), ("c.example", 4, 4)]);
    assert_eq!(
        daily(&[&one, &two]).names.entries,
        vec![
            ("a.example".into(), 5, 3),
            ("c.example".into(), 4, 4),
            ("b.example".into(), 1, 0)
        ]
    );
}

/// The daily lists name each hour whose list of names, of clients or of blocked names holds a
/// key, and only those. An hour with an early seal that names a key, and a seal of its rest
/// whose list is gone, is both named and missing. Break: clear the named bit of a missing hour.
#[test]
fn the_daily_lists_name_each_hour_of_a_key_and_can_miss_it_too() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    // 10:00 names and clients, 11:00 the three lists, and 12:00 the clients alone.
    let asked = [
        row(0, open + MINUTE, Some("a.example"), 1),
        blocked(row(0, open + HOUR_MS + MINUTE, Some("ads.example"), 2)),
        row(0, open + 2 * HOUR_MS + MINUTE, None, 3),
    ];
    for (hour, asked) in (1..).zip(asked) {
        bench.rows(vec![asked], OneIn::EVERY);
        bench.flush(open + hour * HOUR_MS + 30_000);
    }
    drop(bench);
    // The seal of 10:00 becomes an early seal of that hour that names its lists, and a seal of
    // the rest of the hour whose list is gone.
    let all = seals(&root);
    let path = root.path().join("telemetry").join({
        let (year, month) = month_of(open);
        month_path(year, month)
    });
    std::fs::remove_file(&path).unwrap();
    for seal in all {
        if seal.hour == open && seal.hours == 1 {
            let early = Seal {
                early: true,
                early_parts: 0,
                ..seal.clone()
            };
            append(&root, open, &Body::Seal(Box::new(early)));
            let rest = Seal {
                lists: None,
                early_parts: 1,
                ..seal
            };
            append(&root, open, &Body::Seal(Box::new(rest)));
        } else {
            append(&root, seal.hour, &Body::Seal(Box::new(seal)));
        }
    }
    let (mut bench, _) = Bench::start(root.path(), open + 3 * HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    bench.flush(DAY + DAY_MS + 5 * MINUTE);
    let days: Vec<_> = months(&root)
        .files
        .into_iter()
        .flat_map(|file| file.daily)
        .filter(|lists| lists.day == DAY)
        .collect();
    assert_eq!(days.len(), 1);
    let (ten, eleven, twelve) = (1 << 10, 1 << 11, 1 << 12);
    assert_eq!(days[0].missing, ten);
    assert_eq!(days[0].named, [ten | eleven, ten | eleven | twelve, eleven]);
    assert_eq!(days[0].origin, Some(DAY));
}

/// A new store owes its origin, and its first seal, at its first start, gives its own first hour.
/// A seal that waits keeps it, and its retry writes the same. Each later seal and each daily lists
/// frame repeat it, also after a restart. Break: take the origin of the hour of each seal.
#[test]
fn a_new_store_takes_the_first_hour_of_its_first_seal_as_its_origin() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    recorder.fail(Step::Write, &month_file(open), Errno::NOSPC);
    let (mut bench, closed) = Bench::start(root.path(), open + 5 * MINUTE, OPEN_HOUR, 400);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert_eq!(bench.rollups.origin(), Origin::Owed);
    assert_eq!(bench.close(open + 6 * MINUTE), Closed::Done);
    assert_eq!(bench.rollups.origin(), Origin::At(DAY));
    let first = seals(&root);
    assert_eq!(
        first
            .iter()
            .map(|seal| (seal.hour, seal.hours, seal.origin))
            .collect::<Vec<_>>(),
        vec![(DAY, 10, Some(DAY))]
    );
    bench.rows(
        vec![row(0, open + 7 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), open + HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.origin(), Origin::At(DAY));
    bench.flush(DAY + DAY_MS + 5 * MINUTE);
    let months = months(&root);
    assert!(months.seals().len() > 2);
    assert!(
        months.seals().iter().all(|seal| seal.origin == Some(DAY)),
        "{:#?}",
        months.seals()
    );
    let days: Vec<_> = months.files.iter().flat_map(|file| &file.daily).collect();
    assert_eq!(days.len(), 1);
    assert_eq!(days[0].origin, Some(DAY));
}

/// A store whose first start came in the first hour of a day, with no seal yet. A restart before
/// any question keeps it new. A restart after a flush of questions does not: its origin is then
/// unknown, and its seals carry none. Break: take a store with questions and no seal as new.
#[test]
fn a_store_that_restarts_before_its_first_seal_has_no_origin() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let bench = Bench::fresh(root.path(), DAY + 5 * MINUTE);
    assert_eq!(bench.rollups.origin(), Origin::Owed);
    assert!(seals(&root).is_empty());
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), DAY + 6 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.origin(), Origin::Owed);
    bench.rows(
        vec![row(0, DAY + 7 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(DAY + 8 * MINUTE);
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), DAY + 9 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.origin(), Origin::Unknown);
    bench.flush(DAY + 2 * HOUR_MS + MINUTE);
    let all = seals(&root);
    assert!(!all.is_empty());
    assert!(all.iter().all(|seal| seal.origin.is_none()), "{all:#?}");
}

/// The place and the length of each frame of rows of the segment file `bytes`.
fn rows_frames(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut budget = Budget::of_file(bytes);
    let mut before = Before::default();
    let (mut at, mut found) = (0, Vec::new());
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(bytes, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, .. } => {
                before.number = Some(header.number);
                if header.kind == FrameKind::Rows {
                    before.last_id = Some(header.last_id);
                    found.push((at, header.frame_len()));
                }
                at += header.frame_len();
            }
            _ => break,
        }
    }
    found
}

/// A store of one segment with two frames of questions in the first hour of a day, and no
/// rollups. Its segment file.
fn questions_without_a_seal(root: &tempfile::TempDir) -> std::path::PathBuf {
    let mut bench = Bench::fresh(root.path(), DAY + 5 * MINUTE);
    bench.rows(
        vec![row(0, DAY + 6 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.rows(
        vec![row(0, DAY + 7 * MINUTE, Some("b.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(DAY + 8 * MINUTE);
    drop(bench);
    assert!(seals(root).is_empty());
    let telemetry = root.path().join("telemetry");
    let paths = segment_paths(&telemetry);
    assert_eq!(paths.len(), 1);
    telemetry.join(&paths[0])
}

/// The origin of a start after damage or loss: unknown, unless the frames of the month files hold
/// one value. A repair that reseals segment 1 and appends its gap after the question left, a
/// corrupt first question, a torn tail, a missing segment, a month mark alone, a torn first seal
/// and two values all give `Unknown`. One daily lists frame left of every frame gives its value,
/// which the next seal repeats. Break: take a store with no origin in its frames as new.
#[test]
fn a_start_after_damage_takes_its_origin_only_from_the_frames() {
    let origin_at = |root: &tempfile::TempDir, now: i64| {
        Bench::start(root.path(), now, OPEN_HOUR, 400)
            .0
            .rollups
            .origin()
    };
    // Questions and no seal, as they are.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    questions_without_a_seal(&root);
    assert_eq!(origin_at(&root, DAY + 9 * MINUTE), Origin::Unknown);
    // A corrupt frame of questions, the first or the second: the start of the log reseals the
    // segment, and appends the gap of the loss to a new one.
    for damaged in [0, 1] {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let path = questions_without_a_seal(&root);
        let mut bytes = std::fs::read(&path).unwrap();
        let (at, len) = rows_frames(&bytes)[damaged];
        bytes[at + len - 1] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            origin_at(&root, DAY + 9 * MINUTE),
            Origin::Unknown,
            "frame {damaged}"
        );
    }
    // A torn tail.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let path = questions_without_a_seal(&root);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 3]).unwrap();
    assert_eq!(origin_at(&root, DAY + 9 * MINUTE), Origin::Unknown);
    // A segment between is missing, and so are the rollups.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), DAY + 5 * MINUTE);
    for day in 0..3 {
        let now = DAY + day * DAY_MS + 6 * MINUTE;
        bench.rows(vec![row(0, now, Some("a.example"), 1)], OneIn::EVERY);
        bench.flush(now + MINUTE);
    }
    drop(bench);
    let telemetry = root.path().join("telemetry");
    let paths = segment_paths(&telemetry);
    assert!(paths.len() >= 3, "{paths:?}");
    std::fs::remove_file(telemetry.join(&paths[1])).unwrap();
    std::fs::remove_dir_all(telemetry.join("rollups")).unwrap();
    assert_eq!(
        origin_at(&root, DAY + 2 * DAY_MS + 9 * MINUTE),
        Origin::Unknown
    );
    // A month mark alone, in a store with no question.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    drop(Bench::fresh(root.path(), DAY + 5 * MINUTE));
    assert_eq!(origin_at(&root, DAY + 6 * MINUTE), Origin::Owed);
    append(&root, DAY, &Body::Mark(Mark::Day(DAY)));
    assert_eq!(origin_at(&root, DAY + 7 * MINUTE), Origin::Unknown);
    // A torn first seal, in a store with no question.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    drop(Bench::fresh(root.path(), DAY + 5 * MINUTE));
    let torn = Seal {
        hour: DAY,
        hours: 1,
        counters: Counters::default(),
        devices: 0,
        percentiles: None,
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        lists: None,
        covers: None,
        corrections: Vec::new(),
        sampling: Sampling::default(),
        origin: Some(DAY),
        early_parts: 0,
    };
    append(&root, DAY, &Body::Seal(Box::new(torn)));
    let path = root.path().join("telemetry").join({
        let (year, month) = month_of(DAY);
        month_path(year, month)
    });
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 3]).unwrap();
    assert_eq!(origin_at(&root, DAY + 6 * MINUTE), Origin::Unknown);
    // Every frame lost but one daily lists frame: its origin, which the next seal repeats.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    questions_without_a_seal(&root);
    let lists = OwnedLists::default();
    append(
        &root,
        DAY,
        &Body::DailyLists(Box::new(DailyLists {
            day: DAY - DAY_MS,
            missing: 0,
            named: [0; 3],
            origin: Some(DAY - 5 * HOUR_MS),
            lists: lists.view(),
        })),
    );
    let (mut bench, _) = Bench::start(root.path(), DAY + 9 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.origin(), Origin::At(DAY - 5 * HOUR_MS));
    bench.flush(DAY + HOUR_MS + MINUTE);
    assert_eq!(seal_of(&root, DAY).origin, Some(DAY - 5 * HOUR_MS));
    // Two values: unknown, and the next seals carry none.
    append(
        &root,
        DAY,
        &Body::DailyLists(Box::new(DailyLists {
            day: DAY - 2 * DAY_MS,
            missing: 0,
            named: [0; 3],
            origin: Some(DAY - 4 * HOUR_MS),
            lists: lists.view(),
        })),
    );
    let (mut bench, _) = Bench::start(root.path(), DAY + HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.origin(), Origin::Unknown);
    bench.flush(DAY + 2 * HOUR_MS + MINUTE);
    assert_eq!(seal_of(&root, DAY + HOUR_MS).origin, None);
}

/// The count of the early seals of the open hour: its seal that is not early holds it, and the
/// next hour starts at 0. A start never rebuilds it. An early seal last on the disk makes it
/// unknown, and the next seal says so. Break: count the early seals that a start finds.
#[test]
fn a_seal_holds_the_count_of_the_early_parts_of_its_hour() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    assert_eq!(bench.rollups.early_parts, 0);
    // As two early seals of the open hour leave the count.
    bench.rows(
        vec![row(0, open + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.rollups.early_parts = 2;
    bench.flush(open + HOUR_MS + MINUTE);
    assert_eq!(seal_of(&root, open).early_parts, 2);
    assert_eq!(bench.rollups.early_parts, 0);
    bench.rows(
        vec![row(0, open + HOUR_MS + 2 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.rollups.early_parts = UNKNOWN_PARTS;
    bench.flush(open + 2 * HOUR_MS + MINUTE);
    assert_eq!(seal_of(&root, open + HOUR_MS).early_parts, UNKNOWN_PARTS);
    assert_eq!(bench.rollups.early_parts, 0);
    // A count in memory goes with the run.
    bench.rollups.early_parts = 3;
    drop(bench);
    let (bench, _) = Bench::start(root.path(), open + 2 * HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.early_parts, 0);
    drop(bench);
    // An early seal of the open hour, last on the disk.
    let hour = open + 2 * HOUR_MS;
    let mut early = seal_of(&root, open + HOUR_MS);
    early.hour = hour;
    early.early = true;
    early.early_parts = 0;
    early.corrections.clear();
    append(&root, hour, &Body::Seal(Box::new(early)));
    let (mut bench, _) = Bench::start(root.path(), hour + 3 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.early_parts, UNKNOWN_PARTS);
    bench.rows(
        vec![row(0, hour + 4 * MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(hour + 2 * HOUR_MS + MINUTE);
    let after: Vec<(i64, bool, u8)> = seals(&root)
        .iter()
        .filter(|seal| seal.hour >= hour)
        .map(|seal| (seal.hour, seal.early, seal.early_parts))
        .collect();
    assert_eq!(after.first(), Some(&(hour, true, 0)), "{after:?}");
    assert_eq!(
        after.get(1).map(|seal| seal.2),
        Some(UNKNOWN_PARTS),
        "{after:?}"
    );
    assert!(after[2..].iter().all(|seal| seal.2 == 0), "{after:?}");
}

/// A seal of `hour` with no question, which covers `covers` and holds `origin`.
fn empty_seal(hour: i64, covers: Option<Position>, origin: Option<i64>) -> Seal {
    Seal {
        hour,
        hours: 1,
        counters: Counters::default(),
        devices: 0,
        percentiles: None,
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        lists: None,
        covers,
        corrections: Vec::new(),
        sampling: Sampling::default(),
        origin,
        early_parts: 0,
    }
}

/// Two seals of one key, as a crash can write a seal twice, with two origins: unknown, in both
/// orders. Two that are the same keep their origin. Break: take the origins of the seals after
/// those of one key come once.
#[test]
fn two_seals_of_one_key_with_two_origins_leave_the_origin_unknown() {
    let covers = Some(Position {
        segment: 1,
        frame: 1,
    });
    let cases = [
        ([Some(DAY), Some(DAY - HOUR_MS)], Origin::Unknown),
        ([Some(DAY - HOUR_MS), Some(DAY)], Origin::Unknown),
        ([Some(DAY), Some(DAY)], Origin::At(DAY)),
    ];
    for (origins, expected) in cases {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        drop(Bench::fresh(root.path(), DAY + 5 * MINUTE));
        for origin in origins {
            let seal = empty_seal(DAY - DAY_MS, covers, origin);
            append(&root, DAY, &Body::Seal(Box::new(seal)));
        }
        assert_eq!(months(&root).seals().len(), 1, "{origins:?}");
        let (bench, _) = Bench::start(root.path(), DAY + 6 * MINUTE, OPEN_HOUR, 400);
        assert_eq!(bench.rollups.origin(), expected, "{origins:?}");
    }
}

/// The count of the early parts after each commit: an early seal adds one, up to the most that
/// a seal holds, and the next is unknown, which stays. A seal that is not early ends the hour.
/// Break: count past the most with no cap.
#[test]
fn the_early_parts_past_their_most_are_unknown() {
    let mut parts = 0;
    for _ in 0..MAX_EARLY_PARTS {
        parts = parts_after(true, parts);
    }
    assert_eq!(parts, MAX_EARLY_PARTS);
    parts = parts_after(true, parts);
    assert_eq!(parts, UNKNOWN_PARTS);
    assert_eq!(parts_after(true, parts), UNKNOWN_PARTS);
    assert_eq!(parts_after(false, parts), 0);
    assert_eq!(parts_after(false, 3), 0);
    // The seal that is not early after nine early parts says "unknown", and it writes.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    bench.rows(
        vec![row(0, open + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.rollups.early_parts = (0..9).fold(0, |parts, _| parts_after(true, parts));
    assert_eq!(bench.flush(open + HOUR_MS + MINUTE), Closed::Done);
    assert_eq!(seal_of(&root, open).early_parts, UNKNOWN_PARTS);
}

/// A log that takes no write: the starts of these tests close nothing.
struct NoWrites {
    tree: Tree,
}

impl Log for NoWrites {
    fn append(&mut self, _: &Body<'_>) -> Result<Position, LogFault> {
        Err(LogFault::Stop("this log takes no write".to_owned()))
    }

    fn sync(&mut self) -> Result<(), LogFault> {
        Err(LogFault::Stop("this log takes no write".to_owned()))
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn segment(&self) -> Option<Segment> {
        None
    }
}

/// The origin of a start of the rollups on a store with no month file and one segment file,
/// numbered `number` and made of `frames`, with the byte at `flip` of its frame `damaged`
/// changed, and cut by `cut` bytes at its end.
fn origin_of_one_segment(
    number: u64,
    frames: &[Body<'_>],
    damaged: Option<usize>,
    cut: usize,
) -> Origin {
    let root = tempfile::tempdir().unwrap();
    let tree = tree(&root);
    let mut bytes = Vec::new();
    for (n, body) in frames.iter().enumerate() {
        let mut frame = frame::write(u32::try_from(n).unwrap(), body).unwrap();
        if damaged == Some(n) {
            let last = frame.len() - 1;
            frame[last] ^= 0xff;
        }
        bytes.extend(frame);
    }
    bytes.truncate(bytes.len() - cut);
    let log = root.path().join("telemetry/log");
    std::fs::create_dir_all(&log).unwrap();
    std::fs::write(log.join("only.seg"), &bytes).unwrap();
    let found = Found::read(&tree).unwrap();
    let segments = vec![Segment {
        number,
        path: "log/only.seg".to_owned(),
    }];
    let mut log = NoWrites { tree };
    let rollups = Rollups::start(found, segments, DAY + MINUTE, OPEN_HOUR, 400, &mut log).unwrap();
    rollups.origin()
}

/// Each check of a store new on the disk alone: a frame passed over, a torn tail, and a segment
/// that is not number 1 each leave the origin unknown, where a head and a run of segment 1 owe
/// it. Break: leave out any one of the three checks.
#[test]
fn each_check_of_a_new_store_alone_leaves_the_origin_unknown() {
    let head = |segment| {
        Body::Head(Head {
            store: [9; 16],
            segment,
            opened_at: DAY,
            bound: HeadBound::Unknown,
        })
    };
    let run = Body::Run(Run {
        first_id: 1,
        one_in: OneIn::of(4),
    });
    let clean = [head(1), run.clone(), run.clone()];
    assert_eq!(origin_of_one_segment(1, &clean, None, 0), Origin::Owed);
    assert_eq!(
        origin_of_one_segment(1, &clean, Some(1), 0),
        Origin::Unknown,
        "a frame passed over"
    );
    assert_eq!(
        origin_of_one_segment(1, &clean, None, 3),
        Origin::Unknown,
        "a torn tail"
    );
    assert_eq!(
        origin_of_one_segment(2, &[head(2)], None, 0),
        Origin::Unknown,
        "segment 2 alone"
    );
}
