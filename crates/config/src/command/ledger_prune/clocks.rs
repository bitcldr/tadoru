//! The ledger arm under wrong wall clocks and restarts, for rows of the three origins of the prune
//! (ADR-166; task L2d4g of `10-dynamic-updates-later.md`, the regressions of reviews L2-001,
//! L2N-001 and L2D-001, and plan 3). The test keeps its own real time: the instants that it gives
//! to the batches. A row must stand 7 days of that time after it finished, whatever the wall clock
//! read, and go once 7 days and 1 hour of it pass after its stamp and the start hold is over.

#![allow(clippy::unwrap_used)]
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use std::time::{Duration, Instant};

use super::super::tests::{manager, roots_of};
use super::*;

/// The real time at the instant `start` of a test.
const REAL: i64 = 1_800_000_000;
const DAY: u64 = 86_400;
/// 7 days and 1 hour, written out.
const HOLD: u64 = 608_400;
/// The origins of the prune, each of which a test writes a row of.
const ORIGINS: [&str; 3] = ["dynamic-update", "acme", "aging"];

/// One terminal row of each origin, tagged `tag`, as its writer leaves it: no stamp, the wall time
/// of its finish, and for ACME an add that let itself go, which is not held.
#[cfg(debug_assertions)]
fn finish(manager: &ConfigManager, tag: &str, wall: i64) {
    let connection = manager.control.lock_for_tests();
    for origin in ORIGINS {
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                 VALUES ('{origin}:{tag}', '{origin}', 'a change', 'failed', {wall}, {wall})"
            ))
            .unwrap();
    }
    connection
        .execute(
            "INSERT INTO acme_records (command, action, digest, held)
             VALUES (?1, 'add', zeroblob(32), 0)",
            [format!("acme:{tag}")],
        )
        .unwrap();
}

/// The origins whose row of `tag` stands.
#[cfg(debug_assertions)]
fn standing(manager: &ConfigManager, tag: &str) -> Vec<&'static str> {
    let connection = manager.control.lock_for_tests();
    ORIGINS
        .into_iter()
        .filter(|origin| {
            connection
                .query_row(
                    "SELECT count(*) FROM commands WHERE id = ?1",
                    [format!("{origin}:{tag}")],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                == 1
        })
        .collect()
}

/// One ledger batch at the wall time `wall` and `seconds` after `start`: its marks and deletes.
fn batch(manager: &ConfigManager, wall: i64, start: Instant, seconds: u64) -> (Marked, usize) {
    let at = start + Duration::from_secs(seconds);
    let done = manager
        .one_batch_at(ConfigManager::ledger_batch, &|| wall, &|| at)
        .unwrap();
    (done.marked, done.outcome.unwrap())
}

/// A wall clock that reads `wrong` seconds off real time until 60 s after the start, and then
/// real time; or one that reads `REAL` and never moves.
#[derive(Debug, Clone, Copy)]
enum Wall {
    OffThenSynced { wrong: i64 },
    Stopped,
}

impl Wall {
    fn at(self, seconds: u64) -> i64 {
        let real = REAL + i64::try_from(seconds).unwrap();
        match self {
            Self::OffThenSynced { wrong } if seconds < 60 => real + wrong,
            Self::OffThenSynced { .. } => real,
            Self::Stopped => REAL,
        }
    }
}

/// Under each wall clock, rows of the three origins finish after the first batch of the process,
/// and a batch stamps them a second later. No row goes 7 days after it finished, nor at its cutoff
/// exactly, and every row goes a second past it (reviews L2-001, L2N-001, L2D-001): a clock 8
/// days behind that comes back a minute later, with the rows finished inside that minute; a clock
/// of 1970, and one 10 days behind, then a sync; and a recovery of 3 hours under a wall clock that
/// does not move, after which the rows finish. Breaks: the cutoff by the time of finish, and B5 of
/// plan 3 (a batch that takes the rows of ACME alone).
#[cfg(debug_assertions)]
#[test]
fn rows_stand_7_days_whatever_the_wall_clock_reads() {
    let day = i64::try_from(DAY).unwrap();
    for (wall, finished) in [
        (Wall::OffThenSynced { wrong: -8 * day }, 10),
        (Wall::OffThenSynced { wrong: -REAL }, 10),
        (Wall::OffThenSynced { wrong: -10 * day }, 10),
        (Wall::Stopped, 3 * 3_600),
    ] {
        let start = Instant::now();
        let (_dir, manager) = manager();
        assert_eq!(batch(&manager, wall.at(0), start, 0).1, 0, "{wall:?}");
        finish(&manager, "row", wall.at(finished));
        let stamped = finished + 1;
        let (marked, _) = batch(&manager, wall.at(stamped), start, stamped);
        assert_eq!(marked.stamped, 3, "{wall:?}");
        for seconds in [finished + 7 * DAY, stamped + HOLD] {
            batch(&manager, wall.at(seconds), start, seconds);
            assert_eq!(standing(&manager, "row"), ORIGINS, "{wall:?} at {seconds}");
        }
        let past = stamped + HOLD + 1;
        assert_eq!(batch(&manager, wall.at(past), start, past).1, 3, "{wall:?}");
        assert!(standing(&manager, "row").is_empty(), "{wall:?}");
    }
}

/// A process stamps rows of the three origins, and 100 s later a restart reads a wall clock 30
/// days ahead. The new process has a frame and a start hold of its own, so the rows stand 7 days
/// and 1 hour of it, though its cutoff is past their stamps at once, and go after that. Break B7
/// of plan 3: a frame kept across the restart, which ends the hold 7 days and 1 hour after the
/// first start and takes the rows 89 s early.
#[cfg(debug_assertions)]
#[test]
fn a_restart_with_a_clock_30_days_ahead_keeps_rows_through_its_hold() {
    let start = Instant::now();
    let (dir, manager) = manager();
    batch(&manager, REAL, start, 0);
    finish(&manager, "row", REAL + 10);
    assert_eq!(batch(&manager, REAL + 11, start, 11).0.stamped, 3);
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let ahead = REAL + 30 * i64::try_from(DAY).unwrap();
    let held = Marked {
        hold: Some(HoldPhase::Held),
        ..Marked::default()
    };
    assert_eq!(batch(&manager, ahead, start, 100), (held, 0));
    for seconds in [100 + 2 * 3_600, 100 + HOLD - 1] {
        batch(&manager, ahead, start, seconds);
        assert_eq!(standing(&manager, "row"), ORIGINS, "at {seconds}");
    }
    assert_eq!(batch(&manager, ahead, start, 100 + HOLD).1, 3);
}

/// A process whose wall clock reads 30 days ahead stamps rows of the three origins with its frame
/// time. A restart with a right clock caps those stamps to its own frame time at its first batch,
/// so the rows go once its hold is over and 7 days and 1 hour of it passed, not 30 days later.
/// Break: the cap left out.
#[cfg(debug_assertions)]
#[test]
fn a_frame_ahead_then_a_right_clock_caps_and_the_rows_go() {
    let start = Instant::now();
    let ahead = REAL + 30 * i64::try_from(DAY).unwrap();
    let (dir, manager) = manager();
    batch(&manager, ahead, start, 0);
    finish(&manager, "row", ahead + 10);
    assert_eq!(batch(&manager, ahead + 11, start, 11).0.stamped, 3);
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let (marked, deleted) = batch(&manager, REAL + 100, start, 100);
    assert_eq!((marked.capped, deleted), (3, 0));
    let stamps: Vec<i64> = ORIGINS
        .iter()
        .map(|origin| {
            manager
                .control
                .lock_for_tests()
                .query_row(
                    "SELECT kept_from FROM commands WHERE id = ?1",
                    [format!("{origin}:row")],
                    |row| row.get(0),
                )
                .unwrap()
        })
        .collect();
    assert_eq!(stamps, [REAL + 100; 3]);
    batch(&manager, REAL, start, 100 + HOLD);
    assert_eq!(standing(&manager, "row"), ORIGINS);
    let (_, deleted) = batch(&manager, REAL, start, 100 + HOLD + 1);
    assert_eq!(deleted, 3);
}
