//! A copy by hand of the tree of a stopped server: a plain copy of `telemetry/` and of the state
//! file whole restores whole, and a copy with no `rollups.lock` and no state file restores with its
//! seals going on.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use super::fixture::{
    FIRST, gate, key_of, part_of, records_of, restored_whole, send, synced, until_done,
};
use crate::Column;
use crate::backup::testing::{keep_out, seals};
use crate::backup::{ROLLUPS_LOCK, TREE};
use crate::durable::Tree;
use crate::durable::hooks::Recorder;
use crate::flow::testing::{
    HOUR, NOW, PATIENCE, Run, STATS_DAYS, free, once, send as send_at, step_shown, taken,
};
use crate::flow::{Manual, Ticket};
use crate::frame::Counters;
use crate::part::Redaction;
use crate::rollup::bench::{in_the_log, in_the_seals, same};
use crate::stats::{HourStats, Stats};

/// Whether the month files of the state root `root` hold a seal of `hour` with questions.
fn sealed(root: &Path, hour: i64) -> bool {
    seals(root)
        .iter()
        .any(|seal| seal.hour == hour && seal.counters.queries > 0)
}

/// The hour of [`NOW`] and the next, as `hourly` gives them on the stopped store of the state
/// root `root` at `now`: the hours that the source sealed.
fn hourly(root: &Path, now: i64) -> Vec<HourStats> {
    let tree = Tree::make(root, TREE, free()).unwrap();
    let hour = NOW - NOW.rem_euclid(HOUR);
    Stats::new(tree, STATS_DAYS)
        .hourly(hour, hour + HOUR, now)
        .unwrap()
}

/// Step the clock of `run` a minute at a time until the hour `hour` is sealed, for three hours of
/// the clock at most, with a little real time for the writer at each.
fn until_sealed(run: &Run, hour: i64) {
    let root = run.root.path();
    for _ in 0..180 {
        let began = Instant::now();
        while began.elapsed() < Duration::from_millis(200) {
            if sealed(root, hour) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        run.step(Duration::from_secs(60));
    }
    assert!(sealed(root, hour), "no seal of the hour {hour}");
}

/// A stopped source on the real lock: rows of the hour of [`NOW`] with its seal, a clear of the
/// clients that ended, and rows of a later hour. Its records, and the time of its clock.
fn stopped_source() -> (Run, Vec<Redaction>, i64) {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(keep_out(run.root.path()));
    run.until_started();
    gate(&run, true);
    send(&run, 0..FIRST);
    run.step(Duration::from_secs(2 * 3_600));
    until_sealed(&run, NOW - NOW.rem_euclid(HOUR));
    let at = run.flow().shared().clock.wall_ms();
    let ticket: Ticket = run
        .flow()
        .redact(Column::Client, false, "admin", at, PATIENCE)
        .unwrap();
    until_done(&run, ticket);
    let on_disk = run.ids_on_disk().len() + 5;
    send_at(&run, 100, 5, NOW + 2 * HOUR + 1_000);
    taken(&run);
    synced(&run, on_disk);
    let now = run.flow().shared().clock.wall_ms();
    assert!(run.stop());
    let records = records_of(run.root.path());
    assert_eq!(records.len(), 1);
    (run, records, now)
}

/// A copy by hand of the tree of the stopped source, whole or with no `rollups.lock` and no part,
/// started at the time of the source: every row once, the records of the part where the copy
/// holds it, and the seals go on. A new hour seals, the seals count every question of the log
/// once, and the stats of the hours of the source are those of the source.
fn copied_by_hand(whole: bool) {
    let (source, records, now) = stopped_source();
    let rows = once(&source.ids_on_disk());
    let copy = restored_whole(source.root.path());
    if !whole {
        std::fs::remove_file(copy.path().join(TREE).join(ROLLUPS_LOCK)).unwrap();
        let part = part_of(copy.path());
        for suffix in ["", "-wal", "-shm"] {
            let file = format!("{}{suffix}", part.display());
            let _ = std::fs::remove_file(file);
        }
        assert!(!part.exists());
    }
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.root = copy;
    run.recorder = Recorder::attach(run.root.path());
    run.clock = Manual::at(now);
    run.start(keep_out(run.root.path()));
    run.until_started();
    // The start makes the lock of the month files again, before any close.
    let lock = std::fs::symlink_metadata(run.root.path().join(TREE).join(ROLLUPS_LOCK));
    assert!(
        lock.is_ok_and(|lock| lock.file_type().is_file()),
        "no rollups.lock after the start of the copy"
    );
    let started = run.flow().health();
    assert_eq!(started.rollups_waits, None, "the start of the copy");
    assert_eq!(once(&run.ids_on_disk()), rows, "the rows of the copy");
    let theirs = records_of(run.root.path());
    match whole {
        true => assert_eq!(
            theirs.iter().map(key_of).collect::<Vec<_>>(),
            records.iter().map(key_of).collect::<Vec<_>>()
        ),
        false => assert!(theirs.is_empty(), "{theirs:?}"),
    }

    // The seals go on: rows of a new hour, and its close.
    let later = now - now.rem_euclid(HOUR) + HOUR;
    let on_disk = run.ids_on_disk().len() + 5;
    send_at(&run, 200, 5, later + 1_000);
    taken(&run);
    synced(&run, on_disk);
    step_shown(&run, Duration::from_secs(3_600));
    until_sealed(&run, later);
    let health = run.flow().health();
    let end = run.flow().shared().clock.wall_ms();
    assert!(run.stop());
    assert_eq!(health.writes_stopped, None);
    assert_eq!(health.rollups_stopped, None);
    assert_eq!(health.rollups_waits, None);
    // The seals of the source come whole, and the new hour counts each question of its rows once.
    // The seal of the hour of the clear keeps what its rows held when it sealed.
    let (logged, sealed) = (in_the_log(run.root.path()), in_the_seals(run.root.path()));
    let theirs = in_the_seals(source.root.path());
    let of = |counts: &BTreeMap<i64, Counters>, hours: &dyn Fn(i64) -> bool| {
        counts
            .iter()
            .filter(|(hour, _)| hours(**hour))
            .map(|(hour, counters)| (*hour, counters.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let old = of(&sealed, &|hour| theirs.contains_key(&hour));
    assert!(same(&old, &theirs), "{old:?} {theirs:?}");
    let new = |counts| of(counts, &|hour| hour == later);
    assert!(!new(&logged).is_empty(), "no question of the new hour");
    assert!(
        same(&new(&logged), &new(&sealed)),
        "the seal of the new hour"
    );
    assert_eq!(
        hourly(run.root.path(), end),
        hourly(source.root.path(), end),
        "the stats of the hours of the source"
    );
}

/// A copy by hand of `telemetry/` and of the state file whole, of a stopped server, restores
/// whole.
#[test]
fn a_copy_by_hand_of_the_stopped_tree_restores_whole() {
    copied_by_hand(true);
}

/// A copy by hand with no `rollups.lock` and no part: the start makes the lock again, and the
/// seals go on. Breaks: the writer opens `rollups.lock` with no `O_CREAT`, so no close gets the
/// lock and the seals stop; the start does not make the lock, which only a close makes later.
#[test]
fn a_copy_by_hand_with_no_lock_and_no_part_seals_on() {
    copied_by_hand(false);
}
