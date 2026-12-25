use crate::witness::tests::RESTORE;
use crate::witness::tests::{NOW, apex, audited, by_hand, served, store};
use crate::witness::{SerialWitness, WitnessWrite};
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

/// The uncovered apexes of `store`.
fn marks(store: &SerialWitness) -> Vec<Vec<u8>> {
    store.read_all().unwrap().uncovered
}

/// Serve `name` at `first`, then at `serial`.
fn serve_to(store: &SerialWitness, name: &str, first: u32, serial: u32) {
    for at in [first, serial] {
        store
            .record(&[WitnessWrite::Serve(served(name, first, at))])
            .unwrap();
    }
}

/// An import that adds or changes a row puts its apex in the table, because it brings a history of
/// another store, and a seed of a first start puts its row there, because its zone served before
/// the witness. The controls: an import that changes nothing, and a serve, leave
/// their apex out. Break: leave the import or the seed out of the mark, and its case fails.
#[test]
fn an_import_that_changes_a_row_and_a_seed_uncover_their_apex() {
    let (_dir, store) = store();
    serve_to(&store, "same.test", 1, 5);
    store
        .record(&[
            WitnessWrite::Import(served("same.test", 1, 5)),
            WitnessWrite::Import(served("new.test", 1, 5)),
            WitnessWrite::Seed(served("seed.test", 3, 3)),
            WitnessWrite::Serve(served("serve.test", 3, 3)),
        ])
        .unwrap();
    assert_eq!(marks(&store), [apex("new.test"), apex("seed.test")]);
    store
        .record(&[WitnessWrite::Import(served("same.test", 1, 9))])
        .unwrap();
    assert_eq!(
        marks(&store),
        [apex("new.test"), apex("same.test"), apex("seed.test")]
    );
}

/// Each audited command takes its apex out, because its quarantine row then holds what lies before
/// the first serial. The control: an apex that the command does not name stays.
/// Break: no cover at the command, and the apex stays marked.
#[test]
fn an_audited_command_covers_its_apex() {
    let (_dir, store) = store();
    for name in ["a.test", "b.test"] {
        serve_to(&store, name, 1, 5);
        store
            .record(&[WitnessWrite::Import(served(name, 1, 6))])
            .unwrap();
    }
    assert_eq!(marks(&store).len(), 2);
    audited(
        &store,
        &[WitnessWrite::Reset {
            apex: apex("a.test"),
        }],
    )
    .unwrap();
    assert_eq!(marks(&store), [apex("b.test")]);
}

/// A restore takes each mark of the copy where the merged store holds the row of its apex, also
/// where the merge leaves that row as it was: the copy did not know what came before that same
/// history. The control: a row of the copy with no mark leaves the local row covered. Break: leave
/// the marks of the copy out of the merge, as the import alone takes them, and the marked apex
/// stays covered.
#[test]
fn a_restore_takes_each_mark_of_the_copy() {
    let (_dir, local) = store();
    let (copy_dir, copy) = store();
    by_hand(&copy_dir)
        .execute(
            "UPDATE store SET lineage = ?1",
            rusqlite::params![local.file().unwrap().lineage.as_slice()],
        )
        .unwrap();
    for name in ["marked.test", "plain.test"] {
        serve_to(&local, name, 1, 5);
        serve_to(&copy, name, 1, 5);
    }
    by_hand(&copy_dir)
        .execute(
            "INSERT INTO uncovered (apex) VALUES (?1)",
            rusqlite::params![apex("marked.test")],
        )
        .unwrap();
    let ledger_dir = tempfile::tempdir().unwrap();
    let ledger = crate::state_file::testing::control(ledger_dir.path()).unwrap();
    let merged = local
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert!(merged.rows.iter().all(|row| row.local == Some(row.merged)));
    assert_eq!(marks(&local), [apex("marked.test")]);
}

/// A copy whose table does not read does not merge: a mark that is no name, and a copy with no
/// table. Neither merge writes anything. The control: the same copy with the table whole merges.
/// Break: read no marks in the read of a file, and both damaged copies merge.
#[test]
fn a_copy_whose_marks_do_not_read_does_not_merge() {
    for damage in [
        "INSERT INTO uncovered (apex) VALUES (x'ff')",
        "DROP TABLE uncovered",
        "",
    ] {
        let (_dir, local) = store();
        let (copy_dir, copy) = store();
        serve_to(&copy, "a.test", 1, 5);
        if !damage.is_empty() {
            by_hand(&copy_dir).execute(damage, []).unwrap();
        }
        let ledger_dir = tempfile::tempdir().unwrap();
        let ledger = crate::state_file::testing::control(ledger_dir.path()).unwrap();
        let merged = local.merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW));
        match damage.is_empty() {
            true => {
                merged.unwrap();
                assert_eq!(local.read_all().unwrap().rows.len(), 1);
            }
            false => {
                assert!(merged.is_err(), "{damage}: {merged:?}");
                assert_eq!(local.read_all().unwrap().rows.len(), 0, "{damage}");
            }
        }
    }
}

/// A copy of schema 4, which `open_copy` brings to this build in its staging directory, marks each
/// of its rows uncovered, and its row over an identical covered row of this node brings the mark: a
/// reset after the restore writes every serial. The control: the same reset with no restore writes
/// the first and the last serial of the row. Break: take the marks of the copy only with a row that
/// the merge changes, and the reset writes 1 to 5.
#[test]
fn a_copy_of_schema_4_over_an_identical_row_leaves_it_of_unknown_past() {
    for restored in [true, false] {
        let (_dir, local) = store();
        serve_to(&local, "home.arpa", 1, 5);
        if restored {
            let staged = tempfile::tempdir().unwrap();
            {
                let hand = crate::state_file::testing::witness_part_at(
                    &staged.path().join(crate::state_file::WITNESS_ENTRY_NAME),
                    4,
                )
                .unwrap();
                hand.execute(
                    "UPDATE store SET lineage = ?1",
                    rusqlite::params![local.file().unwrap().lineage.as_slice()],
                )
                .unwrap();
                let row = local.read_all().unwrap().rows.remove(0);
                hand.execute(
                    "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                       zone_id, served_at, max_expire)
                     VALUES (?1, 'home.arpa.', 1, 5, ?2, ?3, 'served', NULL, 0, ?4)",
                    rusqlite::params![
                        row.apex,
                        row.digest.unwrap().as_slice(),
                        row.digest_version,
                        row.max_expire
                    ],
                )
                .unwrap();
            }
            let opened = tempfile::tempdir().unwrap();
            let copy = SerialWitness::open_copy(
                &staged.path().join(crate::state_file::WITNESS_ENTRY_NAME),
                opened.path(),
            )
            .unwrap();
            assert_eq!(marks(&copy), [apex("home.arpa")]);
            let ledger_dir = tempfile::tempdir().unwrap();
            let ledger = crate::state_file::testing::control(ledger_dir.path()).unwrap();
            let merged = local
                .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
                .unwrap();
            assert!(merged.rows.iter().all(|row| row.local == Some(row.merged)));
        }
        audited(
            &local,
            &[WitnessWrite::Reset {
                apex: apex("home.arpa"),
            }],
        )
        .unwrap();
        let expected = match restored {
            true => crate::witness::OldSerials::EVERY,
            false => crate::witness::OldSerials::new(Serial::new(1), Serial::new(5)),
        };
        assert_eq!(
            local.read_all().unwrap().quarantine[0].old,
            expected,
            "{restored}"
        );
    }
}
