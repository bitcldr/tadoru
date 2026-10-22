//! Tests of the era of record changes that a restore moves up, so no stored answer of the archive
//! answers again (ADR-095 Decision 10, task 2c4b of `07-zone-types.md`).

use std::num::NonZeroU64;

use super::*;

const WIDE: state::RecordLimits = state::RecordLimits {
    caller_journal: NonZeroU64::MAX,
    caller_quiet: NonZeroU64::MAX,
    zone_journal: NonZeroU64::MAX,
    server_journal: NonZeroU64::MAX,
    audit_rows: NonZeroU64::MAX,
    audit_seconds: NonZeroU64::MAX,
    zone_pinned: NonZeroU64::MAX,
    server_pinned: NonZeroU64::MAX,
};

/// The time of every start and read here, inside the window of each row.
const NOW: i64 = 1_000;

fn key(octet: u8) -> state::RecordKey {
    state::RecordKey::new([octet; 16])
}

fn request(octet: u8, fingerprint: u8) -> state::RecordRequest<'static> {
    state::RecordRequest {
        key: key(octet),
        caller: "alice",
        fingerprint: [fingerprint; 32],
        precondition: None,
        revision: 4,
        zone: "a-test",
        user: "operator",
        summary: "zone records",
        counts_shared_quotas: true,
    }
}

fn outcomes(acted: bool) -> state::RecordOutcomes {
    let line = state::RecordOutcome {
        list: state::RecordList::Add,
        acted,
    };
    state::RecordOutcomes::new(vec![line], 1).unwrap()
}

fn unchanged() -> state::RecordStart {
    state::RecordStart::Unchanged {
        outcomes: outcomes(false),
        version: state::RecordsVersion::new([5; 16]),
        body: state::AnswerBody::new(b"{\"result\":\"unchanged\"}".to_vec()).unwrap(),
    }
}

fn pending(octet: u8) -> state::RecordStart {
    state::RecordStart::Pending {
        place: state::RecordPlace::new(state::JournalPlace {
            journal: [octet; 16],
            sequence: 1,
        })
        .unwrap(),
        outcomes: outcomes(true),
    }
}

fn start(
    control: &state::ControlStore,
    octet: u8,
    fingerprint: u8,
    build: state::RecordStart,
) -> Result<state::RecordStarted, state::StoreError> {
    control.start_record_change(
        &request(octet, fingerprint),
        &WIDE,
        &state::JournalBases::new(4),
        NOW,
        |_| build,
    )
}

/// Write the three rows that a restore has to close into the ledger of `root`: a settled row of
/// key 1, a pending row of key 2, and an `applied` row of key 3 whose command waits for the repair
/// at `received`, as a writer that broke the order would leave it.
fn three_rows(root: &Path) {
    let control = state::ControlStore::open(root).unwrap();
    assert!(matches!(
        start(&control, 1, 1, unchanged()),
        Ok(state::RecordStarted::New(_))
    ));
    assert!(matches!(
        start(&control, 2, 1, pending(2)),
        Ok(state::RecordStarted::New(_))
    ));
    let Ok(state::RecordStarted::New(command)) = start(&control, 3, 1, pending(3)) else {
        panic!("no start of key 3")
    };
    control
        .settle_record_change(&key(3), &command, NOW, |_| {
            state::RecordSettlement::Applied {
                version: None,
                body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
            }
        })
        .unwrap();
    let connection = control.lock_for_tests();
    connection
        .execute_batch(
            "DROP TRIGGER record_change_state_follows_result;
             DROP TRIGGER record_command_keeps_its_id;",
        )
        .unwrap();
    connection
        .execute(
            "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
             WHERE id = ?1",
            [command.as_str()],
        )
        .unwrap();
}

/// Each of the three keys answers from its row in the ledger of `root`: a settled key held, and
/// the other two held or owed to the recovery.
fn each_key_answers(root: &Path) {
    let control = state::ControlStore::open(root).unwrap();
    for octet in [1, 2, 3] {
        assert!(
            control
                .stored_record_change(&key(octet), NOW)
                .unwrap()
                .is_some(),
            "key {octet} has no row"
        );
        let held = start(&control, octet, 1, unchanged());
        assert!(
            matches!(
                held,
                Ok(state::RecordStarted::Held(_)) | Err(state::StoreError::RecoveryOwed { .. })
            ),
            "key {octet}: {held:?}"
        );
    }
}

/// No key of the three answers from its row in the ledger of `root`, at an era past `archived`:
/// the settled key is new, with another body too, and the pending key and the key that waits for
/// the repair are owed to the recovery.
fn no_key_answers(root: &Path, archived: u64) {
    let control = state::ControlStore::open(root).unwrap();
    assert_eq!(control.check_record_change_era().unwrap(), archived + 1);
    for octet in [1, 2, 3] {
        assert_eq!(
            control.stored_record_change(&key(octet), NOW).unwrap(),
            None
        );
    }
    for octet in [2, 3] {
        let owed = start(&control, octet, 9, unchanged());
        assert!(
            matches!(owed, Err(state::StoreError::RecoveryOwed { .. })),
            "key {octet}: {owed:?}"
        );
    }
    let new = start(&control, 1, 9, unchanged());
    assert!(matches!(new, Ok(state::RecordStarted::New(_))), "{new:?}");
}

fn era_of(root: &Path) -> u64 {
    state::ControlStore::open(root)
        .unwrap()
        .check_record_change_era()
        .unwrap()
}

/// A restore closes every stored answer of its archive. Each row is in the ledger before the
/// backup and in the staged archive; after the restore the era is the archive's plus one, the
/// settled key is new, and the pending key and the key that waits for the repair are owed to
/// the recovery. The restore prints no line about the era.
#[test]
fn a_restore_closes_the_stored_answers_of_its_archive() {
    let (dir, roots) = adopted();
    three_rows(&roots.state.path);
    each_key_answers(&roots.state.path);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    each_key_answers(&staged.directory.path().join("state"));
    let archived = era_of(&staged.directory.path().join("state"));
    drop(staged);

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    no_key_answers(&roots.state.path, archived);
}

/// The live era does not decide the result, the archive's does: a live ledger whose era is at its
/// maximum takes an archive at era 1, which comes back at 2.
#[test]
fn the_era_of_the_archive_decides_it_not_the_live_one() {
    let (dir, roots) = adopted();
    three_rows(&roots.state.path);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    state::ControlStore::open(&roots.state.path)
        .unwrap()
        .lock_for_tests()
        .execute("UPDATE record_change_era SET era = ?1", [i64::MAX])
        .unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    no_key_answers(&roots.state.path, 1);
}

/// An archive whose era is at its maximum is refused before anything is replaced, on the preview
/// and with `--yes`, with no mark left: the restore cannot close its stored answers.
#[test]
fn an_archive_at_the_maximum_era_is_refused_before_anything_is_replaced() {
    let (dir, roots) = adopted();
    three_rows(&roots.state.path);
    state::ControlStore::open(&roots.state.path)
        .unwrap()
        .lock_for_tests()
        .execute("UPDATE record_change_era SET era = ?1", [i64::MAX])
        .unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    // Back here, the era is 1 again by a replace of the row, so the refusal is the archive's.
    {
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let connection = control.lock_for_tests();
        connection
            .execute_batch(
                "DROP TRIGGER record_change_era_moves_up;
                 UPDATE record_change_era SET era = 1;",
            )
            .unwrap();
    }
    for yes in [false, true] {
        let refused = restore(&roots, &archive, None, yes, "0.1.0").unwrap_err();
        assert!(refused.contains("at its maximum"), "{refused}");
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(!state::backup::unfinished(&roots.state.path));
    }
    assert_eq!(era_of(&roots.state.path), 1);
}

/// An archive that holds a row of an era past its own is refused before anything is replaced:
/// a move would make that row current.
#[test]
fn an_archive_with_a_future_era_is_refused() {
    let (dir, roots) = adopted();
    three_rows(&roots.state.path);
    {
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let connection = control.lock_for_tests();
        connection
            .execute_batch(
                "DROP TRIGGER record_change_keeps_its_era;
                 DROP TRIGGER record_change_settles_once;",
            )
            .unwrap();
        connection
            .execute(
                "UPDATE record_changes SET era = 2 WHERE key_id = ?1",
                [[1u8; 16].as_slice()],
            )
            .unwrap();
    }
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(refused.contains("has not had"), "{refused}");
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// An archive of the generations of `roots` alone, with no `control.sqlite` in its manifest, at
/// `archive`.
fn archive_with_no_ledger(roots: &Roots, archive: &Path) {
    let carried = roots.state.path.join("carried");
    std::fs::create_dir_all(&carried).unwrap();
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(roots.state.path.join("generations"))
        .arg(carried.join("generations"))
        .status()
        .unwrap();
    assert!(copied.success());
    let what = state::backup::What {
        carry: state::backup::Carry::Everything,
        state_root: carried.clone(),
        telemetry: false,
        passphrase: None,
        revision: 1,
        version: String::from("0.1.0"),
    };
    state::backup::write(&what, archive).unwrap();
    std::fs::remove_dir_all(&carried).unwrap();
    let staged = state::backup::stage(archive, "0.1.0", None).unwrap();
    assert!(
        !staged
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new(state::control::FILE))
    );
}

/// An archive with no `control.sqlite` replaces no ledger and deletes none, so the ledger here
/// stays, and the restore closes its stored answers: rows of era 2 are closed at era 3, and the
/// preview moves nothing. Review found them left open, because the test had no rows (E4-001).
#[test]
fn an_archive_with_no_ledger_closes_the_answers_of_the_ledger_here() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    state::ControlStore::open(root)
        .unwrap()
        .advance_record_change_era()
        .unwrap();
    three_rows(root);
    each_key_answers(root);
    let archive = dir.path().join("backup.tar.gz");
    archive_with_no_ledger(&roots, &archive);
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    each_key_answers(root);
    assert_eq!(era_of(root), 2);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    no_key_answers(root, 2);
}

/// Where the ledger here cannot be closed and the archive carries none, the restore refuses
/// before its mark, and replaces nothing.
#[test]
fn an_archive_with_no_ledger_over_a_ledger_at_its_maximum_is_refused() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    state::ControlStore::open(root)
        .unwrap()
        .lock_for_tests()
        .execute("UPDATE record_change_era SET era = ?1", [i64::MAX])
        .unwrap();
    three_rows(root);
    each_key_answers(root);
    let archive = dir.path().join("backup.tar.gz");
    archive_with_no_ledger(&roots, &archive);
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(refused.contains("at its maximum"), "{refused}");
    assert!(refused.contains("of this state root"), "{refused}");
    assert!(refused.contains("Nothing was replaced"), "{refused}");
    assert!(!state::backup::unfinished(root));
    each_key_answers(root);
}

/// Where `control.sqlite` here is a link, to a ledger elsewhere or to nothing, an archive with no
/// ledger is refused before the mark, and the restore opens, makes and moves nothing through the
/// link. Review found the link followed (F4-003).
#[test]
fn an_archive_with_no_ledger_over_a_linked_ledger_is_refused() {
    for dangling in [false, true] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        let archive = dir.path().join("backup.tar.gz");
        archive_with_no_ledger(&roots, &archive);
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let target = elsewhere.join(state::control::FILE);
        for side in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(root.join(format!("{}{side}", state::control::FILE)));
        }
        if !dangling {
            three_rows(&elsewhere);
            drop(state::ControlStore::open(&elsewhere).unwrap());
        }
        let before = std::fs::read(&target).ok();
        std::os::unix::fs::symlink(&target, root.join(state::control::FILE)).unwrap();
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert!(refused.contains("is not a regular file"), "{refused}");
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(!state::backup::unfinished(root));
        assert_eq!(std::fs::read(&target).ok(), before, "{dangling}");
        assert_eq!(target.exists(), !dangling);
    }
}

/// An archive whose ledger has a trigger that aborts the move of the era, or ignores it, is
/// refused before anything is replaced, on the preview and with `--yes`, with no mark left: the
/// restore could not close its stored answers. Review found both passing the check (E4C-002).
#[test]
fn an_archive_whose_ledger_keeps_the_era_from_moving_is_refused() {
    for raise in ["RAISE(ABORT, 'no move')", "RAISE(IGNORE)"] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        three_rows(root);
        let trigger = format!(
            "CREATE TRIGGER no_move BEFORE UPDATE ON record_change_era BEGIN SELECT {raise}; END;"
        );
        state::ControlStore::open(root)
            .unwrap()
            .lock_for_tests()
            .execute_batch(&trigger)
            .unwrap();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        state::ControlStore::open(root)
            .unwrap()
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_move")
            .unwrap();
        for yes in [false, true] {
            let refused = restore(&roots, &archive, None, yes, "0.1.0").unwrap_err();
            assert!(refused.contains("does not move up"), "{raise}: {refused}");
            assert!(refused.contains("of this archive"), "{refused}");
            assert!(!state::backup::unfinished(root));
        }
        assert_eq!(era_of(root), 1);
        each_key_answers(root);
    }
}
