//! The rows of ACME before and after the prune of the ledger: each row goes by its own rule, and
//! every reader of `removes` reads a removal whose add went.

#![allow(clippy::unwrap_used)]

use std::time::Instant;
use tadoru_core::UnixSeconds;

use tadoru_core::{ChangeOrigin, CommandId, CommandState};

use super::super::{AcmeAction, AcmeEntry, AcmeTxt, ControlStore, JournalPlace, Outcome};
use super::batch::{KEEP, frame, later, past_hold};
use super::tests::{fresh, snapshot};

/// The time of finish of the old rows and of the later ones, which the prune does not read.
const OLD: i64 = 1_000;
const NOW: i64 = 605_801;
const DIGEST: [u8; 32] = [7; 32];

fn id(text: &str) -> CommandId {
    CommandId::new(text).unwrap()
}

fn record(store: &ControlStore, name: &str, action: AcmeAction, at: i64) {
    let origin = ChangeOrigin::Acme {
        zone: "example-test".into(),
    };
    let entry = AcmeEntry {
        action,
        digest: DIGEST,
    };
    let txt = AcmeTxt {
        zone: "example-test".into(),
        owner: "_acme-challenge.example.test.".into(),
        value: String::from("value"),
    };
    let recorded = store.record_acme(
        &id(name),
        &origin,
        crate::control::tests::tester(),
        name,
        &entry,
        &txt,
        UnixSeconds::new(at),
    );
    assert_eq!(recorded.unwrap(), Outcome::Recorded(()), "{name}");
}

fn removal(add: &str) -> AcmeAction {
    AcmeAction::Remove { add: id(add) }
}

fn applied(store: &ControlStore, name: &str, at: i64, sequence: u64) {
    let place = JournalPlace {
        journal: [1; 16],
        sequence,
    };
    store
        .finish_in_journals(
            &id(name),
            CommandState::Activated,
            None,
            UnixSeconds::new(at),
            &[place],
        )
        .unwrap();
}

fn ids(store: &ControlStore) -> Vec<String> {
    let connection = store.lock_for_tests();
    let mut statement = connection
        .prepare("SELECT command FROM acme_records ORDER BY command")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Each row of the ACME matrix, written by the writers of the server, goes by its own rule: a held
/// add stays, applied, failed in another way or at `received`; an add that a removal released goes
/// with that removal; a removal goes while its add stays held; an add of `fail_releasing` and one
/// of `fail_unwritten` go. Each command and its row of `acme_records` go together. Breaks: a held
/// add taken, and the row of ACME deleted after its command.
#[test]
fn each_acme_row_goes_by_its_own_rule() {
    let (_dir, store) = fresh();
    for add in [
        "held",
        "released",
        "kept",
        "final",
        "unwritten",
        "placed",
        "waits",
    ] {
        record(&store, add, AcmeAction::Add, OLD);
    }
    applied(&store, "held", OLD, 1);
    applied(&store, "released", OLD, 2);
    record(&store, "released-by", removal("released"), OLD);
    applied(&store, "released-by", OLD, 3);
    applied(&store, "kept", OLD, 4);
    record(&store, "kept-by", removal("kept"), OLD);
    store
        .set_state(
            &id("kept-by"),
            CommandState::Failed,
            Some("frozen"),
            UnixSeconds::new(OLD),
        )
        .unwrap();
    applied(&store, "final", OLD, 5);
    record(&store, "final-by", removal("final"), OLD);
    store
        .fail_releasing(&id("final-by"), "not held", UnixSeconds::new(OLD))
        .unwrap();
    store
        .fail_unwritten(&id("unwritten"), "refused", UnixSeconds::new(OLD))
        .unwrap();
    store
        .set_state(
            &id("placed"),
            CommandState::Failed,
            Some("place held"),
            UnixSeconds::new(OLD),
        )
        .unwrap();
    let held: Vec<String> = store
        .held_adds()
        .unwrap()
        .into_iter()
        .map(|add| add.id.as_str().to_owned())
        .collect();
    assert_eq!(held, ["held", "kept", "placed", "waits"]);

    let start = Instant::now();
    let stamped = store.ledger_batch(frame(start), &|| start).unwrap();
    assert_eq!((stamped.stamped, stamped.deleted), (9, 0));
    let past = past_hold(start).0;
    assert_eq!(
        store.ledger_batch(frame(start), &|| past).unwrap().deleted,
        6
    );
    assert_eq!(ids(&store), ["held", "kept", "placed", "waits"]);
    for gone in [
        "released",
        "released-by",
        "kept-by",
        "final",
        "final-by",
        "unwritten",
    ] {
        assert_eq!(store.get(&id(gone)).unwrap(), None, "{gone}");
    }
    for stays in ["held", "kept", "placed", "waits"] {
        assert!(store.get(&id(stays)).unwrap().is_some(), "{stays}");
    }
    let after: Vec<String> = store
        .held_adds()
        .unwrap()
        .into_iter()
        .map(|add| add.id.as_str().to_owned())
        .collect();
    assert_eq!(after, held, "the held adds are those before the prune");
}

/// A removal whose add went reads as before, and no reader follows `removes` to an error:
/// `acme_entry` and `acme_row` decode it, its repeat answers from its row, the trigger
/// `acme_removal_settles` and `fail_releasing` find no add and change no row of another command,
/// and `held_adds` is unchanged. The removal finishes a minute after the add is stamped, and the
/// batch runs 30 s after the add can go.
#[test]
fn a_removal_whose_add_went_reads_as_before() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    record(&store, "add", AcmeAction::Add, OLD);
    applied(&store, "add", OLD, 1);
    assert_eq!(
        store.ledger_batch(frame(start), &|| start).unwrap().stamped,
        1
    );
    let young = NOW - 60;
    record(&store, "removal", removal("add"), young);
    applied(&store, "removal", young, 2);
    let minute = later(start, 60);
    assert_eq!(
        store
            .ledger_batch(frame(start), &|| minute)
            .unwrap()
            .stamped,
        1
    );
    let past = later(start, KEEP.unsigned_abs() + 30);
    assert_eq!(
        store.ledger_batch(frame(start), &|| past).unwrap().deleted,
        1
    );
    assert_eq!(store.get(&id("add")).unwrap(), None);

    let (entry, held) = store.acme_entry(&id("removal")).unwrap().unwrap();
    assert_eq!(entry.action, removal("add"));
    assert!(!held);
    let (row, entry) = store.acme_row(&id("removal")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(entry.unwrap().action, removal("add"));
    let origin = ChangeOrigin::Acme {
        zone: "example-test".into(),
    };
    let txt = AcmeTxt {
        zone: "example-test".into(),
        owner: "_acme-challenge.example.test.".into(),
        value: String::from("value"),
    };
    let entry = AcmeEntry {
        action: removal("add"),
        digest: DIGEST,
    };
    let repeat = store.record_acme(
        &id("removal"),
        &origin,
        crate::control::tests::tester(),
        "again",
        &entry,
        &txt,
        UnixSeconds::new(NOW),
    );
    assert!(
        matches!(&repeat, Ok(Outcome::AlreadyRecorded(row)) if row.state == CommandState::Activated),
        "{repeat:?}"
    );

    // Two later tries of a removal of the add that went: one applied, one refused for good.
    record(&store, "again-applied", removal("add"), NOW);
    record(&store, "again-refused", removal("add"), NOW);
    let before = snapshot(&store.lock_for_tests());
    store
        .set_state(
            &id("again-applied"),
            CommandState::Activated,
            None,
            UnixSeconds::new(NOW),
        )
        .unwrap();
    store
        .fail_releasing(&id("again-refused"), "not held", UnixSeconds::new(NOW))
        .unwrap();
    let after = snapshot(&store.lock_for_tests());
    let table = |rows: &[(String, Vec<String>)], name: &str| {
        rows.iter().find(|(table, _)| table == name).cloned()
    };
    assert_eq!(
        table(&after, "acme_records"),
        table(&before, "acme_records"),
        "no row of acme_records moved"
    );
    assert_eq!(store.held_adds().unwrap(), Vec::new());
}
