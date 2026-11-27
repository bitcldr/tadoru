use dns_proto::Serial;
use rusqlite::params;

use super::*;
use crate::witness::tests::{NOW, apex, by_hand, served, store};
use crate::witness::{
    FreezeHead, IntendedRow, IntentVersion, WitnessCommandKind, WitnessContent, WitnessIntent,
    WitnessState, WitnessWrite,
};

const DAY: i64 = 86_400;

/// A reset of no row, of the id `octet` repeated, on the witness of `store`.
fn command(store: &SerialWitness, octet: u8) -> AppliedCommand {
    command_for(store, octet, &[])
}

/// A command of the id `octet` repeated that writes `writes`, of the kind of its first write or a
/// reset, with the fingerprint of the rows of `store` as they stand.
fn command_for(store: &SerialWitness, octet: u8, writes: &[WitnessWrite]) -> AppliedCommand {
    let file = store.file().unwrap();
    let kind = writes
        .first()
        .and_then(WitnessWrite::command_kind)
        .unwrap_or(WitnessCommandKind::Reset);
    AppliedCommand {
        command: [octet; 16],
        kind,
        lineage: file.lineage,
        history_lost: file.history_lost,
        fingerprint: store
            .intent_of(kind, writes, UnixSeconds::new(NOW))
            .unwrap()
            .fingerprint(),
    }
}

/// The ids that `applied` holds, in the order of the ids.
fn ids(dir: &tempfile::TempDir) -> Vec<Vec<u8>> {
    let connection = by_hand(dir);
    let mut statement = connection
        .prepare("SELECT command FROM applied ORDER BY command")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// A command writes its rows and its open entry together, and the entry reads back whole. The
/// settle of the entry makes way for the next command.
#[test]
fn a_command_writes_its_entry_with_its_rows() {
    let (_dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 3, 3))])
        .unwrap();
    let reset = WitnessWrite::Reset {
        apex: apex("home.arpa"),
    };
    let command = command_for(&store, 1, std::slice::from_ref(&reset));
    store
        .record_command(&command, &[reset], UnixSeconds::new(NOW))
        .unwrap();
    let entry = store.applied([1; 16]).unwrap().unwrap();
    assert_eq!(
        entry,
        AppliedEntry {
            command: [1; 16],
            lineage: store.file().unwrap().lineage,
            fingerprint: command.fingerprint,
            at: UnixSeconds::new(NOW),
            settled: AppliedState::Open,
            settled_at: None,
        }
    );
    assert_eq!(store.open_applied().unwrap(), [entry]);
    store
        .settle_applied([1; 16], AppliedState::Applied, UnixSeconds::new(NOW + 5))
        .unwrap();
    assert_eq!(store.open_applied().unwrap(), []);
    let settled = store.applied([1; 16]).unwrap().unwrap();
    assert_eq!(
        (settled.settled, settled.settled_at.map(UnixSeconds::value)),
        (AppliedState::Applied, Some(NOW + 5))
    );
}

/// A refused write and a failed commit through the seam each leave no entry and no row: the rows
/// and the entry land together or not at all. The control: the same command lands after.
#[test]
fn a_command_that_fails_leaves_no_entry() {
    let (_dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 3, 3))])
        .unwrap();
    let missing = WitnessWrite::Reset {
        apex: apex("lab.test"),
    };
    let reset = WitnessWrite::Reset {
        apex: apex("home.arpa"),
    };
    let both = [reset.clone(), missing];
    assert!(matches!(
        store.record_command(&command(&store, 1), &both, UnixSeconds::new(NOW)),
        Err(StoreError::WitnessRefused { .. })
    ));
    store.fail_next_write();
    assert!(matches!(
        store.record_command(
            &command_for(&store, 1, std::slice::from_ref(&reset)),
            std::slice::from_ref(&reset),
            UnixSeconds::new(NOW)
        ),
        Err(StoreError::Failed { .. })
    ));
    assert_eq!(store.applied([1; 16]).unwrap(), None);
    assert_eq!(store.read_all().unwrap().rows, [served("home.arpa", 3, 3)]);

    store
        .record_command(
            &command_for(&store, 1, std::slice::from_ref(&reset)),
            &[reset],
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert!(store.applied([1; 16]).unwrap().is_some());
}

/// A command refuses a store of another lineage, an open entry of another command, and an id that
/// `applied` holds, each with nothing written. A writer refuses an audited kind, and a command
/// refuses a kind of a writer. The controls: the open entry settled, and a fresh id, each pass.
#[test]
fn a_command_refuses_another_lineage_an_open_entry_and_an_id_taken() {
    let (dir, store) = store();
    let other = AppliedCommand {
        lineage: [9; 16],
        ..command(&store, 1)
    };
    assert!(matches!(
        store.record_command(&other, &[], UnixSeconds::new(NOW)),
        Err(StoreError::WitnessLineage { .. })
    ));
    let serve = WitnessWrite::Serve(served("home.arpa", 3, 3));
    assert!(matches!(
        store.record_command(&command(&store, 1), &[serve], UnixSeconds::new(NOW)),
        Err(StoreError::WitnessRefused { .. })
    ));
    assert_eq!(ids(&dir), Vec::<Vec<u8>>::new());

    store
        .record_command(&command(&store, 1), &[], UnixSeconds::new(NOW))
        .unwrap();
    match store.record_command(&command(&store, 2), &[], UnixSeconds::new(NOW)) {
        Err(StoreError::WitnessCommandOpen { command }) => assert_eq!(command, "01".repeat(16)),
        other => panic!("not held by the open entry: {other:?}"),
    }
    store
        .settle_applied([1; 16], AppliedState::Applied, UnixSeconds::new(NOW))
        .unwrap();
    match store.record_command(&command(&store, 1), &[], UnixSeconds::new(NOW)) {
        Err(StoreError::WitnessCommandTaken { command }) => assert_eq!(command, "01".repeat(16)),
        other => panic!("the id is not taken: {other:?}"),
    }
    store
        .record_command(&command(&store, 2), &[], UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(ids(&dir), [vec![1; 16], vec![2; 16]]);
}

/// A settle with the same state again changes nothing. A settle with another state, as `Open`, and
/// of an id that `applied` does not hold is refused.
#[test]
fn an_entry_settles_once() {
    let (_dir, store) = store();
    store
        .record_command(&command(&store, 1), &[], UnixSeconds::new(NOW))
        .unwrap();
    store
        .settle_applied([1; 16], AppliedState::Unknown, UnixSeconds::new(NOW + 1))
        .unwrap();
    store
        .settle_applied([1; 16], AppliedState::Unknown, UnixSeconds::new(NOW + 2))
        .unwrap();
    let entry = store.applied([1; 16]).unwrap().unwrap();
    assert_eq!(
        entry.settled_at,
        Some(UnixSeconds::new(NOW + 1)),
        "the second settle changed nothing"
    );
    for (id, state) in [
        ([1; 16], AppliedState::Applied),
        ([1; 16], AppliedState::Open),
        ([2; 16], AppliedState::Applied),
    ] {
        assert!(
            matches!(
                store.settle_applied(id, state, UnixSeconds::new(NOW)),
                Err(StoreError::Refused { .. })
            ),
            "{id:?} {state:?}"
        );
    }
}

/// The prune keeps an open entry and one settled 29 days ago, and deletes one settled 31 days ago.
/// At the cutoff of 30 days an entry goes, and one a second newer stays. A command runs the same
/// prune first.
#[test]
fn the_prune_keeps_open_entries_and_those_settled_less_than_30_days_ago() {
    let (dir, store) = store();
    // At exactly 30 days an entry goes, and one second newer stays.
    for (octet, settled) in [(5, NOW - 30 * DAY), (6, NOW - 30 * DAY + 1)] {
        store
            .record_command(&command(&store, octet), &[], UnixSeconds::new(settled))
            .unwrap();
        store
            .settle_applied(
                [octet; 16],
                AppliedState::Applied,
                UnixSeconds::new(settled),
            )
            .unwrap();
    }
    assert_eq!(store.prune_applied(UnixSeconds::new(NOW)).unwrap(), 1);
    assert_eq!(ids(&dir), [vec![6; 16]]);
    for (octet, settled) in [(1, NOW - 31 * DAY), (2, NOW - 29 * DAY)] {
        store
            .record_command(&command(&store, octet), &[], UnixSeconds::new(settled))
            .unwrap();
        store
            .settle_applied(
                [octet; 16],
                AppliedState::Applied,
                UnixSeconds::new(settled),
            )
            .unwrap();
    }
    store
        .record_command(&command(&store, 3), &[], UnixSeconds::new(NOW - 40 * DAY))
        .unwrap();
    assert_eq!(store.prune_applied(UnixSeconds::new(NOW)).unwrap(), 1);
    assert_eq!(ids(&dir), [vec![2; 16], vec![3; 16], vec![6; 16]]);

    store
        .settle_applied(
            [3; 16],
            AppliedState::Applied,
            UnixSeconds::new(NOW - 31 * DAY),
        )
        .unwrap();
    store
        .record_command(&command(&store, 4), &[], UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(
        ids(&dir),
        [vec![2; 16], vec![4; 16], vec![6; 16]],
        "the command pruned first"
    );
}

/// A full table still takes an accept: the oldest settled entry gives way, whatever its age, and
/// the others stay.
#[test]
fn a_full_table_still_takes_an_accept_by_the_delete_of_the_oldest_settled_entry() {
    let (dir, store) = store();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 3, 3))])
        .unwrap();
    let lineage = store.file().unwrap().lineage;
    {
        let mut connection = by_hand(&dir);
        let transaction = connection.transaction().unwrap();
        for at in 0..MAX_APPLIED {
            let id = u128::try_from(at + 100).unwrap().to_be_bytes();
            // Each settled a second after the one before, within the last two days, so the oldest
            // is entry 0.
            let settled = NOW - 2 * DAY + i64::try_from(at).unwrap();
            transaction
                .execute(
                    "INSERT INTO applied VALUES (?1, ?2, ?3, ?4, 'applied', ?4)",
                    params![
                        id.as_slice(),
                        lineage.as_slice(),
                        [0u8; 32].as_slice(),
                        settled
                    ],
                )
                .unwrap();
        }
        transaction.commit().unwrap();
    }
    let accept = WitnessWrite::Accept {
        row: served("home.arpa", 3, 4),
        head: FreezeHead::NotFrozen,
        stated_expire: None,
    };
    store
        .record_command(
            &command_for(&store, 1, std::slice::from_ref(&accept)),
            &[accept],
            UnixSeconds::new(NOW),
        )
        .unwrap();
    let count: i64 = by_hand(&dir)
        .query_row("SELECT COUNT(*) FROM applied", [], |row| row.get(0))
        .unwrap();
    assert_eq!(usize::try_from(count).unwrap(), MAX_APPLIED);
    assert_eq!(store.applied(100u128.to_be_bytes()).unwrap(), None);
    assert!(store.applied(101u128.to_be_bytes()).unwrap().is_some());
    assert!(store.applied([1; 16]).unwrap().is_some());
}

/// The table refuses an open entry with a time of settle, a settled one without, and an unknown
/// settle. The control: a settled entry with its time goes in.
#[test]
fn the_table_holds_the_settle_and_its_time_together() {
    let (dir, _store) = store();
    let connection = by_hand(&dir);
    let insert = |id: u8, settled: &str, at: Option<i64>| {
        connection.execute(
            "INSERT INTO applied VALUES (?1, ?2, ?3, 0, ?4, ?5)",
            params![
                [id; 16].as_slice(),
                [0u8; 16].as_slice(),
                [0u8; 32].as_slice(),
                settled,
                at
            ],
        )
    };
    assert!(insert(1, "open", Some(5)).is_err());
    assert!(insert(2, "applied", None).is_err());
    assert!(insert(3, "kept", Some(5)).is_err());
    assert_eq!(insert(4, "applied", Some(5)).unwrap(), 1);
}

/// Step 2 holds to the intent of its audit row: a command of another kind than its writes, rows
/// of another apex, and rows that another writer moved since the intent each fail with nothing
/// written, no entry and no row changed. A mark of a lost history since step 1 fails the same way.
/// The control: the command with the intent of its own writes, on the rows as they stand, lands.
#[test]
fn step_2_refuses_rows_that_are_not_the_rows_of_its_audit_row() {
    let (dir, store) = store();
    let seed = |name: &str| {
        store
            .record(&[WitnessWrite::Serve(served(name, 3, 3))])
            .unwrap();
    };
    seed("home.arpa");
    seed("lab.test");
    let reset = |name: &str| WitnessWrite::Reset { apex: apex(name) };
    let home = command_for(&store, 1, &[reset("home.arpa")]);
    let kept = store.read_all().unwrap().rows;

    let kinds = AppliedCommand {
        kind: WitnessCommandKind::Accept,
        ..home
    };
    let accepted = WitnessIntent {
        version: IntentVersion::Two,
        kind: WitnessCommandKind::Accept,
        rows: store
            .intent_of(
                WitnessCommandKind::Reset,
                &[reset("home.arpa")],
                UnixSeconds::new(NOW),
            )
            .unwrap()
            .rows,
    };
    let fingerprints = AppliedCommand {
        fingerprint: accepted.fingerprint(),
        ..home
    };
    let cases: [(&str, AppliedCommand, WitnessWrite); 3] = [
        ("a kind of the command", kinds, reset("home.arpa")),
        (
            "a kind of the fingerprint",
            fingerprints,
            reset("home.arpa"),
        ),
        ("another apex", home, reset("lab.test")),
    ];
    for (what, command, write) in cases {
        let result = store.record_command(&command, &[write], UnixSeconds::new(NOW));
        assert!(
            matches!(
                result,
                Err(StoreError::WitnessIntentMismatch { .. } | StoreError::WitnessRefused { .. })
            ),
            "{what}: {result:?}"
        );
        assert_eq!(store.applied([1; 16]).unwrap(), None, "{what}");
        assert_eq!(store.read_all().unwrap().rows, kept, "{what}");
    }

    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 3, 4))])
        .unwrap();
    let moved = store.record_command(&home, &[reset("home.arpa")], UnixSeconds::new(NOW));
    assert!(
        matches!(moved, Err(StoreError::WitnessIntentMismatch { .. })),
        "{moved:?}"
    );
    assert_eq!(store.applied([1; 16]).unwrap(), None);

    let again = command_for(&store, 1, &[reset("home.arpa")]);
    by_hand(&dir)
        .execute("UPDATE store SET history_lost = 50", [])
        .unwrap();
    let lost = store.record_command(&again, &[reset("home.arpa")], UnixSeconds::new(NOW));
    assert!(
        matches!(lost, Err(StoreError::WitnessHistoryChanged { .. })),
        "{lost:?}"
    );
    assert_eq!(store.applied([1; 16]).unwrap(), None);

    let fresh = command_for(&store, 1, &[reset("home.arpa")]);
    store
        .record_command(&fresh, &[reset("home.arpa")], UnixSeconds::new(NOW))
        .unwrap();
    assert!(store.applied([1; 16]).unwrap().is_some());
}

/// The fingerprint changes with the kind, an apex, each of F, W, the digest, its version and the
/// state of a side, a digest that is missing, and a side that is missing. The control: the same
/// intent gives the same fingerprint.
#[test]
fn the_fingerprint_follows_what_each_row_says() {
    let side = |first, serial, digest: Option<u8>, version, state| WitnessContent {
        first,
        serial,
        digest: digest.map(|octet| [octet; 32]),
        digest_version: version,
        state,
    };
    let base_side = side(
        Serial::new(10),
        Serial::new(20),
        Some(1),
        1,
        WitnessState::Served,
    );
    let intent = |kind, name: &str, old: Option<WitnessContent>| WitnessIntent {
        version: IntentVersion::Two,
        kind,
        rows: vec![IntendedRow {
            stated: None,
            quarantine: None,
            apex: apex(name),
            old,
            new: Some(base_side),
            stated_old: None,
        }],
    };
    let base = intent(WitnessCommandKind::Accept, "home.arpa", Some(base_side));
    assert_eq!(base.fingerprint(), base.clone().fingerprint());
    let olds = [
        side(
            Serial::new(11),
            Serial::new(20),
            Some(1),
            1,
            WitnessState::Served,
        ),
        side(
            Serial::new(10),
            Serial::new(21),
            Some(1),
            1,
            WitnessState::Served,
        ),
        side(
            Serial::new(10),
            Serial::new(20),
            Some(2),
            1,
            WitnessState::Served,
        ),
        side(
            Serial::new(10),
            Serial::new(20),
            Some(1),
            2,
            WitnessState::Served,
        ),
        side(
            Serial::new(10),
            Serial::new(20),
            None,
            1,
            WitnessState::Served,
        ),
        side(
            Serial::new(10),
            Serial::new(20),
            Some(1),
            1,
            WitnessState::Fenced,
        ),
    ];
    let mut changed: Vec<WitnessIntent> = olds
        .into_iter()
        .map(|old| intent(WitnessCommandKind::Accept, "home.arpa", Some(old)))
        .collect();
    changed.push(intent(
        WitnessCommandKind::Raise,
        "home.arpa",
        Some(base_side),
    ));
    changed.push(intent(
        WitnessCommandKind::Accept,
        "lab.test",
        Some(base_side),
    ));
    changed.push(intent(WitnessCommandKind::Accept, "home.arpa", None));
    for intent in changed {
        assert_ne!(intent.fingerprint(), base.fingerprint(), "{intent:?}");
    }
}
