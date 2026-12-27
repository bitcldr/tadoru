//! The ledger batch by its rows and at its limits: each kind of row, the margin, the three origins,
//! the shared allowance, the bounds of an i64, and the plans of its three queries.

#![allow(clippy::unwrap_used)]

use std::time::Instant;
use tadoru_core::UnixSeconds;

use super::super::ControlStore;
use super::batch::{KEEP, WALL, frame, kept_from, later, past_hold, present, stamp};
use super::tests::{command, fresh};
use super::{LEDGER_CAP_IDS, LEDGER_KEPT_IDS, LEDGER_UNSTAMPED_IDS, LedgerCounts, LedgerFrame};

/// `count` terminal updates of the prune from the number `from` on, with `kept`, in one go.
fn bulk(store: &ControlStore, prefix: &str, count: usize, kept: Option<i64>) {
    bulk_of(store, "dynamic-update", prefix, count, kept);
}

/// [`bulk`] for an origin of the prune. A new row has no stamp, as the trigger of migration 14
/// holds, so the stamp is written after the insert.
fn bulk_of(store: &ControlStore, origin: &str, prefix: &str, count: usize, kept: Option<i64>) {
    let connection = store.lock_for_tests();
    connection.execute_batch("BEGIN").unwrap();
    for index in 0..count {
        connection
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                 VALUES (?1, ?2, 'a command', 'activated', 1, 1)",
                rusqlite::params![format!("{prefix}:{index:05}"), origin],
            )
            .unwrap();
    }
    connection
        .execute(
            "UPDATE commands SET kept_from = ?2 WHERE id GLOB ?1",
            rusqlite::params![format!("{prefix}:*"), kept],
        )
        .unwrap();
    connection.execute_batch("COMMIT").unwrap();
}

/// A row of the table below: its id, its origin, revision, state and time, its stamp, and whether
/// it stays.
type Row = (
    &'static str,
    (&'static str, Option<i64>, &'static str, Option<i64>),
    Option<i64>,
    bool,
);

/// Each kind of row by its stamp, past the start hold. A row whose stamp is before the cutoff goes,
/// whatever its `finished_at`; a row at the cutoff stays; a row with no stamp gets F and stays; a
/// row at `received`, a row with a revision, a row of another origin and a held add stay, however
/// old their stamps. Break: the delete that also asks `finished_at < cutoff`, which the old row
/// with a new `finished_at` fails.
#[test]
fn the_batch_takes_exactly_the_rows_past_the_cutoff_of_their_stamp() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, time) = past_hold(start);
    let cutoff = time - KEEP;
    let new = Some(time);
    let rows: [Row; 9] = [
        (
            "update:old",
            ("dynamic-update", None, "activated", new),
            Some(cutoff - 1),
            false,
        ),
        (
            "acme:old",
            ("acme", None, "failed", Some(1)),
            Some(cutoff - 1),
            false,
        ),
        (
            "aging:old",
            ("aging", None, "activated", Some(1)),
            Some(cutoff - 1),
            false,
        ),
        (
            "update:at",
            ("dynamic-update", None, "activated", Some(1)),
            Some(cutoff),
            true,
        ),
        (
            "update:none",
            ("dynamic-update", None, "failed", Some(1)),
            None,
            true,
        ),
        (
            "update:waits",
            ("dynamic-update", None, "received", None),
            Some(1),
            true,
        ),
        (
            "update:revision",
            ("dynamic-update", Some(1), "activated", Some(1)),
            Some(1),
            true,
        ),
        (
            "api:old",
            ("api", None, "activated", Some(1)),
            Some(1),
            true,
        ),
        (
            "acme:held",
            ("acme", None, "activated", Some(1)),
            Some(1),
            true,
        ),
    ];
    for (journal, (id, parts, kept, _)) in (1u8..).zip(rows) {
        command(&store, id, parts, journal);
        stamp(&store, id, kept);
    }
    store
        .lock_for_tests()
        .execute_batch(
            "INSERT INTO acme_records (command, action, digest, held)
             VALUES ('acme:held', 'add', zeroblob(32), 1),
                    ('acme:old', 'add', zeroblob(32), 0);",
        )
        .unwrap();
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!(
        counts,
        LedgerCounts {
            capped: 0,
            stamped: 1,
            deleted: 3,
            full: false,
            held: false,
        }
    );
    for (id, _, _, stays) in rows {
        assert_eq!(present(&store, id), stays, "{id}");
    }
    assert_eq!(kept_from(&store, "update:none"), Some(time));
    assert_eq!(kept_from(&store, "update:at"), Some(cutoff));
}

/// The margin: a row stamped at K stays while F is K + 7 days + 3,600 s, and goes at one second
/// more. Break: a cutoff of 7 days alone.
#[test]
fn the_cutoff_keeps_the_margin_of_an_hour() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, time) = past_hold(start);
    command(
        &store,
        "update:stays",
        ("dynamic-update", None, "activated", Some(1)),
        1,
    );
    stamp(&store, "update:stays", Some(time - 604_800 - 3_600));
    command(
        &store,
        "update:goes",
        ("dynamic-update", None, "activated", Some(1)),
        2,
    );
    stamp(&store, "update:goes", Some(time - 604_800 - 3_601));
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!(counts.deleted, 1);
    assert!(present(&store, "update:stays"));
    assert!(!present(&store, "update:goes"));
}

/// Unstamped terminal rows of the three origins of the prune get the same stamp in one batch, and
/// across the edge of the allowance: 400 of each origin give 1,000 stamps and full in one batch,
/// and the other 200 in the next. Break: the query of rows with no stamp that asks one origin
/// alone.
#[test]
fn the_three_origins_are_stamped_alike() {
    let start = Instant::now();
    let at = later(start, 60);
    let (_dir, store) = fresh();
    for origin in ["dynamic-update", "acme", "aging"] {
        bulk_of(&store, origin, origin, 1, None);
    }
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!(counts.stamped, 3);
    for origin in ["dynamic-update", "acme", "aging"] {
        assert_eq!(
            kept_from(&store, &format!("{origin}:00000")),
            Some(WALL + 60),
            "{origin}"
        );
    }
    let (_dir, store) = fresh();
    for origin in ["dynamic-update", "acme", "aging"] {
        bulk_of(&store, origin, origin, 400, None);
    }
    let first = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((first.stamped, first.full), (1_000, true));
    let second = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((second.stamped, second.full), (200, false));
    let unstamped: i64 = store
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE kept_from IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(unstamped, 0);
}

/// The three steps share one allowance of 1,000 rows, of which the delete takes at most 100. `full`
/// says that the allowance is spent or that the delete took its 100: the cap or the stamp full
/// alone; 1,000 old rows give 100 deletes and full; 300 caps, 300 stamps and 50 deletes are not
/// full; 450 caps and 500 stamps leave 50 deletes and are full. 1,000 rows at F and one with no
/// stamp: the cap takes none of them, so the stamp takes the row. Breaks: the cap asks
/// `kept_from >= F`, an allowance for each step, deletes up to 1,000, and a `full` that misses the
/// cap of the deletes.
#[test]
fn the_allowance_is_shared_and_full_says_when_it_is_spent() {
    let start = Instant::now();
    let (at, time) = past_hold(start);
    let old = Some(time - KEEP - 1);
    let future = Some(time + 1);
    for (label, cap, none, old_rows, expected) in [
        ("caps alone", 1_000, 0, 0, (1_000, 0, 0, true)),
        ("stamps alone", 0, 1_000, 0, (0, 1_000, 0, true)),
        ("deletes alone", 0, 0, 1_000, (0, 0, 100, true)),
        ("deletes under 100", 0, 0, 99, (0, 0, 99, false)),
        ("300, 300 and 50", 300, 300, 50, (300, 300, 50, false)),
        ("300 each", 300, 300, 300, (300, 300, 100, true)),
        ("450, 500 and more", 450, 500, 300, (450, 500, 50, true)),
        ("more than 1,000", 600, 600, 600, (600, 400, 0, true)),
    ] {
        let (_dir, store) = fresh();
        bulk(&store, "cap", cap, future);
        bulk(&store, "none", none, None);
        bulk(&store, "old", old_rows, old);
        let counts = store.ledger_batch(frame(start), &|| at).unwrap();
        let (capped, stamped, deleted, full) = expected;
        assert_eq!(
            counts,
            LedgerCounts {
                capped,
                stamped,
                deleted,
                full,
                held: false,
            },
            "{label}"
        );
    }
    let (_dir, store) = fresh();
    bulk(&store, "at", 1_000, Some(time));
    bulk(&store, "none", 1, None);
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((counts.capped, counts.stamped), (0, 1));
}

/// At the bounds of an i64: a frame near `i64::MAX` saturates F, and the hold still counts the
/// monotonic clock, so a batch 200 s after the frame deletes nothing; past the hold, F stays at
/// `i64::MAX` and a row stamped at `i64::MAX` stays. A frame at `i64::MIN` has a cutoff of
/// `i64::MIN` past the hold, below every stamp, so it deletes nothing, and stamps its F. Break: the
/// hold as a time of the wall clock, which saturates and ends after 100 s.
#[test]
fn the_batch_holds_at_the_bounds_of_an_i64() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let near = LedgerFrame {
        wall: UnixSeconds::new(i64::MAX - 100),
        at: start,
    };
    command(
        &store,
        "update:old",
        ("dynamic-update", None, "activated", Some(1)),
        1,
    );
    stamp(&store, "update:old", Some(0));
    command(
        &store,
        "update:max",
        ("dynamic-update", None, "activated", Some(1)),
        2,
    );
    stamp(&store, "update:max", Some(i64::MAX));
    let held = store.ledger_batch(near, &|| later(start, 200)).unwrap();
    assert_eq!(held.deleted, 0);
    assert!(present(&store, "update:old"));
    let over = store.ledger_batch(near, &|| later(start, 608_400)).unwrap();
    assert_eq!(over.deleted, 1);
    assert!(!present(&store, "update:old"));
    assert!(present(&store, "update:max"));

    let (_dir, store) = fresh();
    let low = LedgerFrame {
        wall: UnixSeconds::new(i64::MIN),
        at: start,
    };
    command(
        &store,
        "update:old",
        ("dynamic-update", None, "activated", Some(1)),
        1,
    );
    stamp(&store, "update:old", Some(i64::MIN));
    command(
        &store,
        "update:none",
        ("dynamic-update", None, "activated", Some(1)),
        2,
    );
    let counts = store.ledger_batch(low, &|| later(start, 608_400)).unwrap();
    assert_eq!((counts.capped, counts.stamped, counts.deleted), (0, 1, 0));
    assert_eq!(kept_from(&store, "update:none"), Some(i64::MIN + 608_400));
}

/// The three queries, the very constants that the batch runs, read their own index in its order,
/// with no scan of the table and no sort, on a dense ledger (every row of the prune) and on a mixed
/// one.
#[test]
fn the_three_queries_read_their_indexes() {
    for dense in [true, false] {
        let (_dir, store) = fresh();
        bulk(&store, "update", 500, Some(10));
        bulk(&store, "fresh", 500, None);
        if !dense {
            let connection = store.lock_for_tests();
            for index in 0..500 {
                connection
                    .execute(
                        "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                         VALUES (?1, ?2, 'filesystem', 'a change', 'activated', 1)",
                        rusqlite::params![format!("fs:{index}"), index + 1],
                    )
                    .unwrap();
            }
        }
        let connection = store.lock_for_tests();
        let plan = |sql: &str, parameters: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            let mut statement = connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            statement
                .query_map(parameters, |row| row.get::<_, String>(3))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        for (details, search) in [
            (
                plan(LEDGER_CAP_IDS, &[&100, &1_000]),
                "SEARCH c USING INDEX commands_ledger_kept (kept_from>?)",
            ),
            (
                plan(LEDGER_UNSTAMPED_IDS, &[&1_000]),
                "SCAN c USING INDEX commands_ledger_unstamped",
            ),
            (
                plan(LEDGER_KEPT_IDS, &[&100, &1_000]),
                "SEARCH c USING INDEX commands_ledger_kept (kept_from>? AND kept_from<?)",
            ),
        ] {
            assert!(
                details.iter().any(|detail| detail.starts_with(search)),
                "{dense}: {details:?}"
            );
            assert!(
                !details.iter().any(|detail| detail.contains("TEMP B-TREE")
                    || (detail.starts_with("SCAN") && !detail.contains("USING INDEX"))),
                "{dense}: {details:?}"
            );
        }
    }
}

/// A finished move of the serial witness shows in the audit, and the prune deletes it once its
/// stamp is before the cutoff, as it deletes an update. The control: a move stamped at the cutoff
/// stays, and stays in the audit. Break: the queries of the prune without `witness`.
#[test]
fn a_finished_move_of_the_witness_is_audited_and_then_pruned() {
    use tadoru_core::{ChangeOrigin, CommandId, CommandState};
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, time) = past_hold(start);
    let cutoff = time - KEEP;
    let origin = ChangeOrigin::Witness {
        zone: "a-test".into(),
    };
    for (name, kept) in [("witness:old", cutoff - 1), ("witness:at", cutoff)] {
        let id = CommandId::new(name).unwrap();
        store
            .record_without_revision(
                &id,
                &origin,
                crate::control::tests::tester(),
                "move the serial",
                &["a-test"],
                UnixSeconds::new(1),
            )
            .unwrap();
        store
            .set_state(&id, CommandState::Activated, None, UnixSeconds::new(2))
            .unwrap();
        stamp(&store, name, Some(kept));
    }
    let audited = |store: &ControlStore| -> Vec<String> {
        let mut ids: Vec<String> = store
            .audit(UnixSeconds::new(0), 10)
            .unwrap()
            .into_iter()
            .map(|row| row.id.to_string())
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(audited(&store), ["witness:at", "witness:old"]);
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!(counts.deleted, 1);
    assert!(!present(&store, "witness:old"));
    assert!(present(&store, "witness:at"));
    assert_eq!(audited(&store), ["witness:at"]);
}

/// The prune takes no change of the keys that the server made, however old it is, so the audit keeps
/// it. Break: name the origin `signing` in the three steps of the prune.
#[test]
fn the_prune_leaves_each_change_of_the_keys() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, time) = past_hold(start);
    let old = Some(time - KEEP - 1);
    for (journal, (id, state, kept)) in (1_u8..).zip([
        ("signing:stamped", "activated", old),
        ("signing:failed", "failed", old),
        ("signing:fresh", "activated", None),
    ]) {
        command(&store, id, ("signing", None, state, Some(1)), journal);
        stamp(&store, id, kept);
    }
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((counts.stamped, counts.deleted), (0, 0), "{counts:?}");
    for id in ["signing:stamped", "signing:failed", "signing:fresh"] {
        assert!(present(&store, id), "{id}");
    }
}

/// The prune takes the finished expiry sweeps through its three steps, as it takes an update.
/// At the frame time
/// F of the batch: a sweep stamped ahead of F is capped to F, a finished sweep with no stamp gets F,
/// and a finished sweep stamped before the cutoff goes, `activated` or `failed`. A sweep stamped at
/// the cutoff stays, and so do a sweep at `received` and a sweep with a revision, whatever their
/// stamps. The highest place of the journal of each sweep that goes stays. Break: the queries of
/// the prune without `expiry`.
#[test]
fn the_prune_takes_a_finished_expiry_sweep_through_its_three_steps() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, time) = past_hold(start);
    let cutoff = time - KEEP;
    // The id, the revision, the state, the time of the finish and the stamp of each sweep.
    type Row<'a> = (&'a str, Option<i64>, &'a str, Option<i64>, Option<i64>);
    let rows: [Row<'_>; 7] = [
        ("expiry:old", None, "activated", Some(1), Some(cutoff - 1)),
        ("expiry:failed", None, "failed", Some(1), Some(cutoff - 1)),
        ("expiry:at", None, "activated", Some(1), Some(cutoff)),
        ("expiry:ahead", None, "activated", Some(1), Some(time + 100)),
        ("expiry:fresh", None, "activated", Some(1), None),
        ("expiry:received", None, "received", None, Some(cutoff - 1)),
        (
            "expiry:revision",
            Some(9),
            "activated",
            Some(1),
            Some(cutoff - 1),
        ),
    ];
    for (journal, (id, revision, state, finished, kept)) in (1_u8..).zip(rows) {
        command(&store, id, ("expiry", revision, state, finished), journal);
        stamp(&store, id, kept);
    }
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!(
        (counts.capped, counts.stamped, counts.deleted),
        (1, 1, 2),
        "{counts:?}"
    );
    for gone in ["expiry:old", "expiry:failed"] {
        assert!(!present(&store, gone), "{gone}");
    }
    for kept in [
        "expiry:at",
        "expiry:ahead",
        "expiry:fresh",
        "expiry:received",
        "expiry:revision",
    ] {
        assert!(present(&store, kept), "{kept}");
    }
    assert_eq!(kept_from(&store, "expiry:ahead"), Some(time));
    assert_eq!(kept_from(&store, "expiry:fresh"), Some(time));
    for journal in [1_u8, 2] {
        assert_eq!(
            store.highest_sequence([journal; 16]).unwrap(),
            Some(u64::from(journal) + 10),
            "{journal}"
        );
    }
}

/// A statement of a freeze state is a row of origin `api`, which the prune keeps whatever its
/// stamp, while an update stamped as long ago goes. Break: `api` among the
/// origins of the prune.
#[test]
fn the_prune_keeps_a_statement_of_a_freeze_state() {
    use tadoru_core::CommandId;
    let (_dir, store) = fresh();
    let start = Instant::now();
    let (at, time) = past_hold(start);
    let cutoff = time - KEEP;
    let stated = CommandId::new("stated").unwrap();
    store
        .activate_freeze_statement(&crate::control::FreezeStating {
            command: &stated,
            zone: "home-arpa",
            journal: Some([7; 16]),
            sequence: 3,
            on: crate::control::StatedOn::Read,
            stated: crate::control::Stated::NotFrozen,
            actor: "uid:1000",
            by: crate::control::tests::tester(),
            now: UnixSeconds::new(1),
        })
        .unwrap();
    stamp(&store, "stated", Some(cutoff - 30 * 86_400));
    bulk(&store, "update", 1, Some(cutoff - 30 * 86_400));
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!(counts.deleted, 1);
    assert!(present(&store, "stated"));
    assert!(!present(&store, "update:00000"));
    assert_eq!(store.freeze_statements_of("home-arpa").unwrap().len(), 1);
}
