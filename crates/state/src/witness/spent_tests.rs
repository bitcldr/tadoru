//! The mark of a spent history: the write `spend`, what each write does to it, and the
//! schema of migration 4.

use super::tests::{EXPIRE, NOW, audited, by_hand, refusal, served, store};
use super::*;

const HALF: u32 = 1 << 31;

/// The row of `name` with F 10 and W at the last serial inside the bound from it.
fn at_the_last_serial(name: &str) -> WitnessRow {
    served(name, 10, 10 + HALF - 1)
}

fn spend(name: &str, at: i64) -> WitnessWrite {
    WitnessWrite::Spend {
        apex: super::tests::apex(name),
        at: UnixSeconds::new(at),
    }
}

/// The mark of the row of `name`, read back from the store.
fn mark(store: &SerialWitness, name: &str) -> Option<Option<i64>> {
    store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == super::tests::apex(name))
        .map(|row| row.spent_at.map(UnixSeconds::value))
}

/// A `spend` takes only a row whose W plus 1 passes the bound, and keeps its first time. A row
/// with room and an apex with no row refuse it. The control: the row at the last serial takes it,
/// and a reopened file keeps it.
#[test]
fn a_spend_marks_only_a_history_with_no_next_serial() {
    let (dir, store) = store();
    let problem = refusal(store.record(&[spend("a.test", NOW)]), "spend");
    assert!(problem.contains("no row"), "{problem}");
    store
        .record(&[WitnessWrite::Import(served("a.test", 10, 10 + HALF - 2))])
        .unwrap();
    let problem = refusal(store.record(&[spend("a.test", NOW)]), "spend");
    assert!(problem.contains("not spent"), "{problem}");
    assert_eq!(mark(&store, "a.test"), Some(None));

    store
        .record(&[WitnessWrite::Serve(at_the_last_serial("a.test"))])
        .unwrap();
    store.record(&[spend("a.test", NOW)]).unwrap();
    store.record(&[spend("a.test", NOW + 5)]).unwrap();
    assert_eq!(mark(&store, "a.test"), Some(Some(NOW)));
    drop(store);
    let again = crate::state_file::testing::witness(dir.path()).unwrap();
    assert_eq!(mark(&again, "a.test"), Some(Some(NOW)));
}

/// A `serve` and an `accept` that keep W keep the mark, whatever their row says, and a `raise`
/// cannot reach the row. A `reset` clears the mark, and a reset of an apex with no zone deletes
/// the row with it.
#[test]
fn a_reset_alone_clears_the_mark() {
    let (_dir, store) = store();
    store
        .record(&[
            WitnessWrite::Import(at_the_last_serial("a.test")),
            WitnessWrite::Import(at_the_last_serial("b.test")),
        ])
        .unwrap();
    store
        .record(&[spend("a.test", NOW), spend("b.test", NOW)])
        .unwrap();
    store
        .record(&[WitnessWrite::Serve(at_the_last_serial("a.test"))])
        .unwrap();
    let accept = WitnessWrite::Accept {
        row: WitnessRow {
            max_expire: None,
            ..at_the_last_serial("a.test")
        },
        head: FreezeHead::NotFrozen,
        stated_expire: Some(EXPIRE),
    };
    audited(&store, &[accept]).unwrap();
    assert_eq!(mark(&store, "a.test"), Some(Some(NOW)));
    let raise = WitnessWrite::Raise {
        row: WitnessRow {
            digest: None,
            max_expire: None,
            ..served("a.test", 10, 10 + HALF)
        },
        head: FreezeHead::NotFrozen,
        stated_expire: Some(EXPIRE),
        stated_old: None,
    };
    let problem = refusal(audited(&store, &[raise]), "raise");
    assert!(problem.contains("2^31"), "{problem}");
    assert_eq!(mark(&store, "a.test"), Some(Some(NOW)));

    let reset = WitnessWrite::Reset {
        apex: super::tests::apex("a.test"),
    };
    audited(&store, &[reset]).unwrap();
    assert_eq!(mark(&store, "a.test"), Some(None));
    let forget = WitnessWrite::Forget {
        apex: super::tests::apex("b.test"),
    };
    audited(&store, &[forget]).unwrap();
    assert_eq!(mark(&store, "b.test"), None);
    // The history of `a.test` has room again, so a `spend` is refused, and a writer moves past W.
    let problem = refusal(store.record(&[spend("a.test", NOW + 9)]), "spend");
    assert!(problem.contains("not spent"), "{problem}");
    store
        .record(&[WitnessWrite::Serve(served(
            "a.test",
            10 + HALF - 1,
            10 + HALF,
        ))])
        .unwrap();
}

/// A `spend` is a write of a writer: a fenced row at its last serial takes it, since the mark says
/// nothing of who vouches for the row, and an audited command cannot carry it. A row past the
/// bound, which no write makes, refuses it as every write but a reset does. A time before 1970 is
/// refused by the schema. The control: the fenced row keeps its fence.
#[test]
fn a_spend_is_a_write_of_a_writer_on_any_row_at_its_last_serial() {
    let (dir, store) = store();
    let fenced = WitnessRow {
        state: WitnessState::Fenced,
        ..at_the_last_serial("a.test")
    };
    store.record(&[WitnessWrite::Import(fenced)]).unwrap();
    store.record(&[spend("a.test", NOW)]).unwrap();
    let read = store.read_all().unwrap();
    assert_eq!(
        (
            read.rows[0].state,
            read.rows[0].spent_at.map(UnixSeconds::value)
        ),
        (WitnessState::Fenced, Some(NOW))
    );
    let problem = refusal(audited(&store, &[spend("a.test", NOW)]), "spend");
    assert!(problem.contains("no audited command"), "{problem}");
    let negative = by_hand(&dir).execute(
        "UPDATE witness SET spent_at = -1 WHERE apex = ?1",
        rusqlite::params![super::tests::apex("a.test")],
    );
    assert!(negative.is_err(), "the schema refuses a time before 1970");

    by_hand(&dir)
        .execute(
            "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
               zone_id, served_at)
             VALUES (?1, 'b.test.', 10, ?2, zeroblob(32), 1, 'served', NULL, 0)",
            rusqlite::params![super::tests::apex("b.test"), 10 + HALF],
        )
        .unwrap();
    assert!(matches!(
        store.record(&[spend("b.test", NOW)]),
        Err(StoreError::WitnessPastBound { .. })
    ));
}

/// A mark on a row with room, which only a hand edit makes, reads back as it stands: the row is
/// no damage, and its zone stops (decided on 2026-11-01). A write that moves W drops it, since
/// such a row is the only one that moves. The control: a write that keeps W keeps it.
#[test]
fn a_mark_on_a_row_with_room_reads_as_it_stands() {
    let (dir, store) = store();
    store
        .record(&[WitnessWrite::Import(served("a.test", 10, 20))])
        .unwrap();
    by_hand(&dir)
        .execute("UPDATE witness SET spent_at = 7", [])
        .unwrap();
    let read = store.read_all().unwrap();
    assert_eq!(read.past_bound, []);
    assert_eq!(mark(&store, "a.test"), Some(Some(7)));
    store
        .record(&[WitnessWrite::Serve(served("a.test", 10, 20))])
        .unwrap();
    assert_eq!(mark(&store, "a.test"), Some(Some(7)));
    store
        .record(&[WitnessWrite::Serve(served("a.test", 10, 21))])
        .unwrap();
    assert_eq!(mark(&store, "a.test"), Some(None));
}

/// A build that knows the migrations before 4 refuses the file that this build wrote, and changes
/// nothing: the mark is there when this build opens it again.
#[test]
fn an_older_build_refuses_the_file_and_leaves_the_mark() {
    let (dir, store) = store();
    store
        .record(&[WitnessWrite::Import(at_the_last_serial("a.test"))])
        .unwrap();
    store.record(&[spend("a.test", NOW)]).unwrap();
    drop(store);
    let older = &MIGRATIONS[..MIGRATIONS.len() - 1];
    let error = sqlite_base::part::open_part(
        dir.path(),
        sqlite_base::part::Part::Serials,
        older,
        sqlite_base::part::Busy::Handled,
    )
    .map(|_| ())
    .expect_err("the part is newer than the build");
    assert!(
        matches!(error, StoreError::PartFromTheFuture { .. }),
        "{error:?}"
    );
    let again = crate::state_file::testing::witness(dir.path()).unwrap();
    assert_eq!(mark(&again, "a.test"), Some(Some(NOW)));
}
