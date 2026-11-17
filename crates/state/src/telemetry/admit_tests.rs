//! The measure and the bounds of the writes of a store in memory (task 16d1 of
//! `11-console-parity/04-logs-and-stats.md`, review SR-P-003, Zeus decision 664).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::{Rng as _, SeedableRng as _};

use super::admit::{self, Admission, Budget, Kind, Measure};
use super::*;

const MIB: u64 = 1024 * 1024;

fn room(mib: u32) -> Room {
    Room::new(mib).unwrap()
}

/// The reserve is the smaller of 4 MiB and a sixteenth of the room, and the steps that give room
/// back fit it. Break: the reserve of 4 MiB at every room.
#[test]
fn the_reserve_and_the_steps_follow_the_room() {
    assert_eq!(admit::reserve(room(16)), MIB);
    assert_eq!(admit::reserve(room(32)), 2 * MIB);
    assert_eq!(admit::reserve(room(64)), 4 * MIB);
    assert_eq!(admit::reserve(room(4096)), 4 * MIB);
    for mib in [16, 64, 4096] {
        let budget = Budget::memory(room(mib));
        let reserve = admit::reserve(room(mib));
        assert!(budget.rows >= 1 && budget.pages >= 1);
        // A step and the fixed part of its transaction fit the reserve together (review
        // SR-A-012).
        let rows = u64::try_from(budget.rows).unwrap();
        assert!(
            rows * admit::delete_row() + admit::batch_bound() <= reserve,
            "{mib}"
        );
        assert!(
            budget.pages * 3 * 4120 + admit::batch_bound() <= reserve,
            "{mib}"
        );
    }
    assert_eq!(Budget::DISK.rows, PRUNE_ROWS);
}

/// A write that grows keeps one reserve free for the writes that give room back, and both need
/// their bound free on the mount. Break: no reserve kept for a write that grows.
#[test]
fn a_write_that_grows_keeps_one_reserve_free() {
    let room = room(16);
    let measure = |taken: u64, free: u64| Measure {
        taken,
        owed: 0,
        free,
    };
    let roomy = 64 * MIB;
    assert_eq!(
        admit::admit(measure(14 * MIB, roomy), MIB, Kind::Grows, room),
        Admission::Admitted
    );
    assert!(matches!(
        admit::admit(measure(14 * MIB + 1, roomy), MIB, Kind::Grows, room),
        Admission::Full(Full::Allowance { .. })
    ));
    assert_eq!(
        admit::admit(measure(15 * MIB, roomy), MIB, Kind::Frees, room),
        Admission::Admitted
    );
    assert!(matches!(
        admit::admit(measure(15 * MIB + 1, roomy), MIB, Kind::Frees, room),
        Admission::Full(Full::Allowance { .. })
    ));
    assert!(matches!(
        admit::admit(measure(0, 2 * MIB - 1), MIB, Kind::Grows, room),
        Admission::Full(Full::Mount { .. })
    ));
}

/// The mount must also hold the growth that the next checkpoint owes the main file, which the
/// files of the store do not take yet (review SR-A-004). Break: leave the owed growth out of the
/// check of the mount.
#[test]
fn the_mount_must_hold_what_a_checkpoint_owes() {
    let room = room(64);
    let owing = Measure {
        taken: 10 * MIB,
        owed: 3 * MIB,
        free: 6 * MIB,
    };
    assert!(matches!(
        admit::admit(owing, MIB, Kind::Grows, room),
        Admission::Full(Full::Mount { .. })
    ));
    assert!(matches!(
        admit::admit(
            Measure {
                free: 8 * MIB,
                ..owing
            },
            MIB,
            Kind::Grows,
            room
        ),
        Admission::Admitted
    ));
}

fn writer_at(path: &Path) -> Connection {
    open_committing_with(
        path,
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
    .unwrap()
}

fn everything() -> Privacy {
    let privacy = Privacy::default();
    privacy.set(true, true);
    privacy
}

fn text(rng: &mut rand::rngs::StdRng, most: usize) -> Option<String> {
    let length = match rng.random_range(0..4) {
        0 => 0,
        1 => most,
        _ => rng.random_range(0..=most),
    };
    (length > 0).then(|| {
        (0..length)
            .map(|_| char::from(b'a' + rng.random_range(0..26)))
            .collect()
    })
}

/// A row with random fields, each up to its limit.
fn random_row(rng: &mut rand::rngs::StdRng, at: i64) -> QueryRow {
    QueryRow {
        client: Some(IpAddr::from([10, rng.random(), rng.random(), rng.random()])),
        name: text(rng, MAX_NAME_TEXT).or_else(|| Some(String::from("a."))),
        upstream: text(rng, MAX_ROW_TEXT),
        dnssec: text(rng, MAX_ROW_TEXT),
        block_group: text(rng, MAX_ROW_TEXT),
        block_list: text(rng, MAX_ROW_TEXT),
        block_rule: text(rng, MAX_RULE_TEXT),
        block_name: text(rng, MAX_NAME_TEXT),
        client_name: text(rng, MAX_ROW_TEXT),
        client_group: text(rng, MAX_ROW_TEXT),
        chain: text(rng, MAX_CHAIN_TEXT),
        path: text(rng, MAX_PATH_TEXT),
        elapsed_us: rng.random_range(0..10_000_000),
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    }
}

fn size_of(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |metadata| metadata.len())
}

/// The property of the bounds (review SR-P-003): on a store of random rows, the write-ahead log
/// that a batch or a delete of the prune writes, and the growth that it leaves for the checkpoint,
/// never pass the bound that the writer computes for it. Break: count no page of overflow.
#[test]
fn the_bounds_of_a_batch_and_of_a_delete_hold_on_random_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let privacy = everything();
    let live = Live::default();
    let wal = dir.path().join("telemetry.sqlite-wal");
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x16d);
    let mut at = 1_000;
    let mut batch = |rng: &mut rand::rngs::StdRng, rows: usize| -> Vec<QueryRow> {
        (0..rows)
            .map(|_| {
                at += 1;
                random_row(rng, at)
            })
            .collect()
    };
    for _ in 0..20 {
        let rows = batch(&mut rng, 100);
        write_batch(&connection, &rows, &privacy, &live).unwrap();
    }
    let budget = Budget::memory(room(16));
    for round in 0..120 {
        checkpoint(&connection);
        let main = size_of(&path);
        let wal_before = size_of(&wal);
        let (wrote, bound) = match round % 4 {
            3 => {
                let rows = budget.rows;
                connection
                    .execute(
                        "DELETE FROM queries WHERE id IN
                             (SELECT id FROM queries ORDER BY at LIMIT ?1)",
                        [rows],
                    )
                    .unwrap();
                (
                    "a delete",
                    u64::try_from(rows).unwrap() * 30 * 4120 + admit::batch_bound(),
                )
            }
            _ => {
                let count = rng.random_range(1..=24);
                let rows = batch(&mut rng, count);
                let bound = rows
                    .iter()
                    .map(admit::row_bound)
                    .sum::<u64>()
                    .saturating_add(admit::batch_bound());
                write_batch(&connection, &rows, &privacy, &live).unwrap();
                ("a batch", bound)
            }
        };
        let logical = pragma_number(&connection, "page_count") * 4096;
        let grown = size_of(&wal).saturating_sub(wal_before.max(32))
            + logical.saturating_sub(size_of(&path).max(main));
        assert!(
            grown <= bound,
            "{wrote} of round {round} grew {grown}, past {bound}"
        );
    }
}

/// A deterministic worst case (review SR-A-012): rows at the limits of every field, with keys in
/// an order that lands each in another leaf of every index, on a store deep with such rows. The
/// growth of each batch stays within its bound. Break: count one page a tree in place of five.
#[test]
fn the_bound_holds_for_rows_at_their_limits_in_scattered_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let privacy = everything();
    let live = Live::default();
    let wal = dir.path().join("telemetry.sqlite-wal");
    let full_row = |at: i64, key: u64| QueryRow {
        client: Some(IpAddr::from([
            10,
            (key >> 16) as u8,
            (key >> 8) as u8,
            key as u8,
        ])),
        name: Some(format!("{key:08}{}", "n".repeat(MAX_NAME_TEXT - 8))),
        upstream: Some("u".repeat(MAX_ROW_TEXT)),
        dnssec: Some("d".repeat(MAX_ROW_TEXT)),
        block_group: Some("g".repeat(MAX_ROW_TEXT)),
        block_list: Some("l".repeat(MAX_ROW_TEXT)),
        block_rule: Some("r".repeat(MAX_RULE_TEXT)),
        block_name: Some("b".repeat(MAX_NAME_TEXT)),
        client_name: Some("c".repeat(MAX_ROW_TEXT)),
        client_group: Some("k".repeat(MAX_ROW_TEXT)),
        chain: Some("h".repeat(MAX_CHAIN_TEXT)),
        path: Some("p".repeat(MAX_PATH_TEXT)),
        elapsed_us: key * 7919 % 1_000_003,
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    };
    // Keys spread by a step prime to the count, so each new key falls between two old ones.
    let key = |n: u64| n * 7919 % 100_003;
    for chunk in 0..20u64 {
        let rows: Vec<QueryRow> = (0..50)
            .map(|n| full_row(i64::try_from(chunk * 50 + n).unwrap(), key(chunk * 50 + n)))
            .collect();
        write_batch(&connection, &rows, &privacy, &live).unwrap();
    }
    for round in 0..20u64 {
        checkpoint(&connection);
        let main = size_of(&path);
        let rows: Vec<QueryRow> = (0..5)
            .map(|n| {
                let at = 2_000 + round * 5 + n;
                full_row(i64::try_from(at).unwrap(), key(at) + 1)
            })
            .collect();
        let bound = rows.iter().map(admit::row_bound).sum::<u64>() + admit::batch_bound();
        write_batch(&connection, &rows, &privacy, &live).unwrap();
        let logical = pragma_number(&connection, "page_count") * 4096;
        let grown =
            size_of(&wal).saturating_sub(32) + logical.saturating_sub(size_of(&path).max(main));
        assert!(grown <= bound, "round {round} grew {grown}, past {bound}");
    }
}
