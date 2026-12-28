//! Tests of the era of record changes that a restore moves up, so no stored answer of the archive
//! answers again.

#[cfg(debug_assertions)]
use std::num::NonZeroU64;

#[cfg(debug_assertions)]
use dns_proto::Serial;

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};
use crate::cli::zone_command::freeze_zone;

#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
const NOW: i64 = 1_000;

#[cfg(debug_assertions)]
fn key(octet: u8) -> state::RecordKey {
    state::RecordKey::new([octet; 16])
}

#[cfg(debug_assertions)]
fn request(octet: u8, fingerprint: u8) -> state::RecordRequest<'static> {
    state::RecordRequest {
        key: key(octet),
        caller: "alice",
        fingerprint: [fingerprint; 32],
        precondition: None,
        revision: Revision::new(4),
        zone: "a-test",
        user: "operator",
        by: Box::leak(Box::new(tadoru_core::Acting::server())),
        summary: "zone records",
        counts_shared_quotas: true,
        kind: state::RecordKind::Change,
    }
}

#[cfg(debug_assertions)]
fn outcomes(acted: bool) -> state::RecordOutcomes {
    let line = state::RecordOutcome {
        list: state::RecordList::Add,
        acted,
    };
    state::RecordOutcomes::new(vec![line], Serial::new(1)).unwrap()
}

#[cfg(debug_assertions)]
fn unchanged() -> state::RecordStart {
    state::RecordStart::Unchanged {
        outcomes: outcomes(false),
        version: state::RecordsVersion::new([5; 16]),
        body: state::AnswerBody::new(b"{\"result\":\"unchanged\"}".to_vec()).unwrap(),
    }
}

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
fn start(
    control: &state::ControlStore,
    octet: u8,
    fingerprint: u8,
    build: state::RecordStart,
) -> Result<state::RecordStarted, state::StoreError> {
    control.start_record_change(
        &request(octet, fingerprint),
        &WIDE,
        &state::JournalBases::new(Revision::new(4)),
        UnixSeconds::new(NOW),
        |_| build,
    )
}

/// Write the three rows that a restore has to close into the ledger of `root`: a settled row of
/// key 1, a pending row of key 2, and an `applied` row of key 3 whose command waits for the repair
/// at `received`, as a writer that broke the order would leave it.
#[cfg(debug_assertions)]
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
        .settle_record_change(&key(3), &command, UnixSeconds::new(NOW), |_| {
            state::RecordSettlement::Applied {
                version: None,
                body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
            }
        })
        .unwrap();
    // The triggers come back after the write, so the schema stays as the check of the open
    // holds it.
    state::ControlStore::without_triggers_for_tests(
        &control.lock_for_tests(),
        &[
            "record_change_state_follows_result",
            "record_command_keeps_its_id",
        ],
        &format!(
            "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
             WHERE id = '{}'",
            command.as_str()
        ),
    )
    .unwrap();
}

/// Each of the three keys answers from its row in the ledger of `root`: a settled key held, and
/// the other two held or owed to the recovery.
#[cfg(debug_assertions)]
fn each_key_answers(root: &Path) {
    let control = state::ControlStore::open(root).unwrap();
    for octet in [1, 2, 3] {
        assert!(
            control
                .stored_record_change(&key(octet), UnixSeconds::new(NOW))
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
#[cfg(debug_assertions)]
fn no_key_answers(root: &Path, archived: u64) {
    let control = state::ControlStore::open(root).unwrap();
    assert_eq!(control.check_record_change_era().unwrap(), archived + 1);
    for octet in [1, 2, 3] {
        assert_eq!(
            control
                .stored_record_change(&key(octet), UnixSeconds::new(NOW))
                .unwrap(),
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

#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
#[test]
fn a_restore_closes_the_stored_answers_of_its_archive() {
    let (dir, roots) = adopted();
    three_rows(&roots.state.path);
    each_key_answers(&roots.state.path);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    crate::cli::restore::archive_ledger_staged(&staged).unwrap();
    each_key_answers(&staged.directory.path().join("state"));
    let archived = era_of(&staged.directory.path().join("state"));
    drop(staged);

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    no_key_answers(&roots.state.path, archived);
}

/// The live era does not decide the result, the archive's does: a live ledger whose era is at its
/// maximum takes an archive at era 1, which comes back at 2.
#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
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
        state::ControlStore::without_triggers_for_tests(
            &connection,
            &["record_change_era_moves_up"],
            "UPDATE record_change_era SET era = 1",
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
#[cfg(debug_assertions)]
#[test]
fn an_archive_with_a_future_era_is_refused() {
    let (dir, roots) = adopted();
    three_rows(&roots.state.path);
    {
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let connection = control.lock_for_tests();
        state::ControlStore::without_triggers_for_tests(
            &connection,
            &["record_change_keeps_its_era", "record_change_settles_once"],
            &format!(
                "UPDATE record_changes SET era = 2 WHERE key_id = X'{}'",
                "01".repeat(16)
            ),
        )
        .unwrap();
    }
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(refused.contains("has not had"), "{refused}");
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// An archive of the generations of `roots` alone, with no ledger in its manifest, at `archive`.
pub(super) fn archive_with_no_ledger(roots: &Roots, archive: &Path) {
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
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, archive).unwrap();
    std::fs::remove_dir_all(&carried).unwrap();
    let staged = state::backup::stage(archive, "0.1.0", None).unwrap();
    assert!(
        !staged
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == state::backup::ledger_entry())
    );
}

/// An archive with no ledger replaces no ledger and deletes none, so the ledger here
/// stays, and the restore closes its stored answers: rows of era 2 are closed at era 3, and the
/// preview moves nothing. Review found them left open, because the test had no rows.
#[cfg(debug_assertions)]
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
/// before its mark, and replaces nothing. The preview names that refusal. Break: the preview
/// checks no ledger here.
#[cfg(debug_assertions)]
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
    // The preview names the refusal of the run from its copy of the ledger here.
    let said = previewed(&roots, &archive);
    let named = said
        .lines()
        .find(|line| line.starts_with("with --yes, this restore is refused: "))
        .unwrap_or_else(|| panic!("{said}"));
    assert!(named.contains("at its maximum"), "{said}");
    assert!(named.contains("of this state root"), "{said}");
    assert!(!named.contains("Nothing was replaced"), "{said}");
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(refused.contains("at its maximum"), "{refused}");
    assert!(refused.contains("of this state root"), "{refused}");
    assert!(refused.contains("Nothing was replaced"), "{refused}");
    assert!(!state::backup::unfinished(root));
    each_key_answers(root);
}

/// Where the state file here, which holds the ledger, is a link, to a file elsewhere or to
/// nothing, an archive with no ledger is refused before the mark, and the restore opens, makes and
/// moves nothing through the link. Review found the link followed.
#[cfg(debug_assertions)]
#[test]
fn an_archive_with_no_ledger_over_a_linked_ledger_is_refused() {
    for dangling in [false, true] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        let archive = dir.path().join("backup.tar.gz");
        archive_with_no_ledger(&roots, &archive);
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let target = elsewhere.join(state::STATE_FILE);
        for side in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(root.join(format!("{}{side}", state::STATE_FILE)));
        }
        if !dangling {
            state::testing::state_file(&elsewhere).unwrap();
            three_rows(&elsewhere);
        }
        let before = std::fs::read(&target).ok();
        std::os::unix::fs::symlink(&target, root.join(state::STATE_FILE)).unwrap();
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert!(refused.contains("is a link"), "{refused}");
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(!state::backup::unfinished(root));
        assert_eq!(std::fs::read(&target).ok(), before, "{dangling}");
        assert_eq!(target.exists(), !dangling);
    }
}

/// Where the state file here is a link, an archive that carries a ledger is refused too, before
/// the check of the frozen zones opens the state root and before the mark, with a frozen journal
/// here and with none. The preview names the refusal and goes on. Nothing outside the state root
/// changes: the files beside a real target stay as they were, and a dangling target is not made.
/// Review found the open of the frozen zones following the link.
#[test]
fn an_archive_with_a_ledger_over_a_linked_ledger_is_refused() {
    for (frozen, dangling) in [(true, false), (true, true), (false, false), (false, true)] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        if frozen {
            let file = zone_file(&dir, "home.zone", ZONE);
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        }
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        if frozen {
            freeze_zone(&roots, "home-arpa").unwrap();
            assert!(!zone_store::journal::frozen_zones(root).unwrap().is_empty());
        }
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        for side in ["", "-wal", "-shm"] {
            let name = format!("{}{side}", state::STATE_FILE);
            if dangling {
                let _ = std::fs::remove_file(root.join(&name));
            } else if root.join(&name).exists() {
                std::fs::rename(root.join(&name), elsewhere.join(&name)).unwrap();
            }
        }
        let target = elsewhere.join(state::STATE_FILE);
        std::os::unix::fs::symlink(&target, root.join(state::STATE_FILE)).unwrap();
        let before = super::digests_under(&elsewhere);
        let preview = previewed(&roots, &archive);
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert!(
            refused.contains("is a link"),
            "{frozen} {dangling}: {refused}"
        );
        assert!(
            preview.contains(&format!("with --yes, {refused}\n")),
            "{preview}"
        );
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(!state::backup::unfinished(root));
        assert_eq!(
            super::digests_under(&elsewhere),
            before,
            "{frozen} {dangling}"
        );
        assert_eq!(target.exists(), !dangling);
    }
}

/// An archive whose ledger has a trigger that aborts the move of the era, or ignores it, is refused
/// before anything is replaced, on the preview and with `--yes`, with no mark left: the restore
/// cannot close its stored answers. Review found both passing the check. The open of a ledger
/// refuses a trigger of the file that is not of the part, so the trigger is a `TEMP` one, which
/// the open of the staged ledger makes after its check, and the check of the era meets it.
#[cfg(debug_assertions)]
#[test]
fn an_archive_whose_ledger_keeps_the_era_from_moving_is_refused() {
    use crate::cli::restore_usable::STAGED_LEDGER_ON_OPEN;
    for raise in ["RAISE(ABORT, 'no move')", "RAISE(IGNORE)"] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        three_rows(root);
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        STAGED_LEDGER_ON_OPEN.with(|sql| {
            sql.replace(Some(format!(
                "CREATE TEMP TRIGGER no_move BEFORE UPDATE ON main.record_change_era \
                 BEGIN SELECT {raise}; END;"
            )))
        });
        for yes in [false, true] {
            let refused = restore(&roots, &archive, None, yes, "0.1.0").unwrap_err();
            assert!(refused.contains("does not move up"), "{raise}: {refused}");
            assert!(refused.contains("of this archive"), "{refused}");
            assert!(!state::backup::unfinished(root));
        }
        STAGED_LEDGER_ON_OPEN.with(|sql| sql.replace(None));
        assert_eq!(era_of(root), 1);
        each_key_answers(root);
    }
}

/// An archive whose ledger holds a trigger that this build does not make is refused by the check
/// of the ledger at its open, on the preview and with `--yes`, before the mark, and the state root
/// here keeps each file. A backup of this build never writes such a ledger, so the trigger goes
/// into the staged copy of the ledger of the archive before the checks of the staged files, as a
/// hand edit of the archive leaves it. Break: no check of the schema at the open, and the restore
/// goes on to the check of the era, which refuses with other words, or puts the archive in place.
#[cfg(debug_assertions)]
#[test]
fn an_archive_whose_ledger_holds_a_trigger_of_its_own_is_refused_by_the_check() {
    use crate::cli::restore::STAGED_HOOK;
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    three_rows(root);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let before = super::digests_under(root);
    for yes in [false, true] {
        STAGED_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|staged: &Path| {
                rusqlite::Connection::open(staged.join(state::STATE_FILE))
                    .unwrap()
                    .execute_batch(
                        "CREATE TRIGGER no_move BEFORE UPDATE ON record_change_era \
                         BEGIN SELECT RAISE(ABORT, 'no move'); END;",
                    )
                    .unwrap();
            }));
        });
        let refused = restore(&roots, &archive, None, yes, "0.1.0").unwrap_err();
        STAGED_HOOK.with(|hook| hook.borrow_mut().take());
        assert!(
            refused.contains("row of the part control holds the trigger \"no_move\""),
            "{yes}: {refused}"
        );
        assert!(!state::backup::unfinished(root));
        assert_eq!(super::digests_under(root), before, "{yes}");
    }
    assert_eq!(era_of(root), 1);
}

/// The three rows of [`three_rows`], of the keys `base + 1` to `base + 3`.
#[cfg(debug_assertions)]
fn three_rows_from(root: &Path, base: u8) {
    let control = state::ControlStore::open(root).unwrap();
    let (settled, waiting, owed) = (base + 1, base + 2, base + 3);
    assert!(matches!(
        start(&control, settled, 1, unchanged()),
        Ok(state::RecordStarted::New(_))
    ));
    assert!(matches!(
        start(&control, waiting, 1, pending(waiting)),
        Ok(state::RecordStarted::New(_))
    ));
    let Ok(state::RecordStarted::New(command)) = start(&control, owed, 1, pending(owed)) else {
        panic!("no start of key {owed}")
    };
    control
        .settle_record_change(&key(owed), &command, UnixSeconds::new(NOW), |_| {
            state::RecordSettlement::Applied {
                version: None,
                body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
            }
        })
        .unwrap();
    // The triggers come back after the write, so the schema stays as the check of the open
    // holds it.
    state::ControlStore::without_triggers_for_tests(
        &control.lock_for_tests(),
        &[
            "record_change_state_follows_result",
            "record_command_keeps_its_id",
        ],
        &format!(
            "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
             WHERE id = '{}'",
            command.as_str()
        ),
    )
    .unwrap();
}

/// What a key of the ledger of `root` answers at `NOW`, with no write: `held` where its row
/// answers, `owed` where a start of it would wait for the recovery, `new` where a start of it
/// would go, and `none` where the ledger has no row of it.
#[cfg(debug_assertions)]
fn answer(root: &Path, octet: u8) -> &'static str {
    let control = state::ControlStore::open(root).unwrap();
    if control
        .stored_record_change(&key(octet), UnixSeconds::new(NOW))
        .unwrap()
        .is_some()
    {
        return "held";
    }
    let connection = control.lock_for_tests();
    let row: Option<(Option<i64>, i64)> = connection
        .query_row(
            "SELECT settled_at, era FROM record_changes WHERE key_id = ?1",
            [[octet; 16].as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok();
    match row {
        None => "none",
        Some((None, _)) => "owed",
        Some((Some(_), _)) => {
            let waiting: bool = connection
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM record_changes r JOIN commands c
                                     ON c.id = r.command
                                     WHERE r.key_id = ?1 AND c.state = 'received')",
                    [[octet; 16].as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            match waiting {
                true => "owed",
                false => "new",
            }
        }
    }
}

/// The answers of the keys `1..=count` of the ledger of `root`.
#[cfg(debug_assertions)]
fn answers(root: &Path, count: u8) -> Vec<&'static str> {
    (1..=count).map(|octet| answer(root, octet)).collect()
}

/// Several restores, each key of each archive checked after each: archive A holds keys 1 to 3,
/// and archive B, taken after a restore of A, holds those closed and keys 4 to 6 open. Each
/// restore closes every key of its archive, and a key that its archive lacks is gone.
#[cfg(debug_assertions)]
#[test]
fn several_restores_close_every_key_of_each_archive() {
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    three_rows_from(root, 0);
    let first = dir.path().join("a.tar.gz");
    backup(&roots, Some(first.clone()), false, None, "0.1.0").unwrap();
    restore(&roots, &first, None, true, "0.1.0").unwrap();
    assert_eq!(era_of(root), 2);
    assert_eq!(
        answers(root, 6),
        ["new", "owed", "owed", "none", "none", "none"]
    );

    three_rows_from(root, 3);
    assert_eq!(
        answers(root, 6),
        ["new", "owed", "owed", "held", "held", "held"]
    );
    let second = dir.path().join("b.tar.gz");
    backup(&roots, Some(second.clone()), false, None, "0.1.0").unwrap();
    restore(&roots, &second, None, true, "0.1.0").unwrap();
    assert_eq!(era_of(root), 3);
    assert_eq!(
        answers(root, 6),
        ["new", "owed", "owed", "new", "owed", "owed"]
    );

    // The older archive again: its era decides, not the one that ran.
    restore(&roots, &first, None, true, "0.1.0").unwrap();
    assert_eq!(era_of(root), 2);
    assert_eq!(
        answers(root, 6),
        ["new", "owed", "owed", "none", "none", "none"]
    );
    restore(&roots, &second, None, true, "0.1.0").unwrap();
    assert_eq!(era_of(root), 3);
    assert_eq!(
        answers(root, 6),
        ["new", "owed", "owed", "new", "owed", "owed"]
    );
}

/// The mark of a restore that stopped stands, and a backup refuses it. A start of the binary
/// refuses it too, which `tests/restore_mark.rs` holds.
#[cfg(debug_assertions)]
pub(super) fn the_mark_refuses(roots: &Roots, dir: &Path) {
    assert!(state::backup::unfinished(&roots.state.path), "no mark");
    let refused = backup(
        &roots.clone(),
        Some(dir.join("refused.tar.gz")),
        false,
        None,
        "0.1.0",
    );
    assert!(refused.is_err(), "{refused:?}");
}

/// A restore that stops right before its publication, or at the last act of the publication, once
/// the build with the ledger of the archive is in place: the mark stands, and refuses a backup.
/// Before, the ledger here is as it was. After, the archive's ledger is in place with its era moved
/// already, because the era moves in the staged copy before the mark, so its rows stay closed. A
/// rerun of the same archive moves it from the archive again, once. Break: move the era after the
/// files (the rows of the archive answer at the stop after the ledger).
#[cfg(debug_assertions)]
#[test]
fn a_restore_that_stops_among_its_files_is_finished_by_a_rerun() {
    use crate::cli::restore::RESTORE_STOPS_AT;
    for placed in [false, true] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        three_rows_from(root, 0);
        let archive = dir.path().join("a.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        // Close the live rows, so the answers below are the archive's alone.
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert_eq!(answers(root, 3), ["new", "owed", "owed"]);
        let stop = match placed {
            true => {
                state::publish::stop_after_act(state::publish::ACTS_OF_A_PUBLICATION - 1);
                "the test stops the publication here"
            }
            false => {
                RESTORE_STOPS_AT.with(|at| at.set(Some("before the publication")));
                "a test stopped the restore"
            }
        };
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        RESTORE_STOPS_AT.with(|at| at.set(None));
        let stopped = stopped.unwrap_err();
        assert!(stopped.contains(stop), "{stopped}");
        the_mark_refuses(&roots, dir.path());
        assert_eq!(era_of(root), 2, "{placed}");
        assert_eq!(answers(root, 3), ["new", "owed", "owed"], "{placed}");
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(root));
        assert_eq!(era_of(root), 2, "{placed}");
        assert_eq!(answers(root, 3), ["new", "owed", "owed"]);
    }
}

/// A restore that stops after its publication, after the manager opens, after the adoption, or
/// after the reconcile, before its mark clears: the era is the archive's plus one, the mark refuses
/// a backup, and a rerun of the same archive finishes with the same era, not one more. The archive
/// carries the part `auth` with a session, which ended in the build.
#[cfg(debug_assertions)]
#[test]
fn a_restore_that_stops_after_the_era_is_finished_by_a_rerun() {
    for step in [
        "after the publication",
        "after the manager",
        "after the adoption",
        "after the reconcile",
    ] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        three_rows_from(root, 0);
        // The archive carries the part `auth` with a session, so the restore ends it.
        {
            let auth = state::AuthStore::open(root).unwrap();
            let by = tadoru_core::Acting::cli("test", "test");
            let account = auth
                .create_account(
                    "tester",
                    tadoru_core::Role::Viewer,
                    None,
                    Some("a-verifier"),
                    state::Vouch::Host,
                    &by,
                    UnixSeconds::new(NOW),
                )
                .unwrap()
                .unwrap();
            let session = state::Session {
                id: String::from("a-session"),
                verifier: String::from("a-hash"),
                account: account.id,
                csrf: String::from("a-csrf"),
                created_at: UnixSeconds::new(NOW),
                expires_at: UnixSeconds::new(NOW + 3_600),
            };
            assert!(
                auth.start_session(
                    &session,
                    &auth.account(&session.account).unwrap().unwrap().mark,
                    None
                )
                .unwrap()
                .is_done()
            );
        }
        let archive = dir.path().join("a.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        assert!(
            staged
                .manifest
                .entries
                .iter()
                .any(|entry| entry.path == state::backup::accounts_entry())
        );
        drop(staged);
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
        let stopped = stopped.unwrap_err();
        assert!(stopped.contains(step), "{stopped}");
        // The session of the archive is gone at each stop: the build that the publication put in
        // place ended it. Review found the step unproven.
        let session = state::AuthStore::open(root)
            .unwrap()
            .session("a-session")
            .unwrap();
        assert!(session.is_none(), "{step}");
        assert_eq!(era_of(root), 2, "{step}");
        assert_eq!(answers(root, 3), ["new", "owed", "owed"], "{step}");
        the_mark_refuses(&roots, dir.path());
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(root));
        assert_eq!(era_of(root), 2, "{step}");
        assert_eq!(answers(root, 3), ["new", "owed", "owed"]);
    }
}

/// An archive whose ledger an older build wrote, at migration 10 or 11, with a settled row: the
/// restore migrates the staged copy, puts it in place, and closes the row at era 2. Review asked
/// for the restore of such an archive, not only of such a store.
#[cfg(debug_assertions)]
#[test]
fn an_archive_whose_ledger_is_from_before_migrations_11_and_12_is_closed() {
    for migrations in [10, 11] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        let carried = root.join("carried");
        std::fs::create_dir_all(&carried).unwrap();
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(root.join("generations"))
            .arg(carried.join("generations"))
            .status()
            .unwrap();
        assert!(copied.success());
        // The commands of the ledger here, so the archive's records its revision, and one settled
        // row of key 1.
        let old = state::control::testing::open_through(&carried, migrations).unwrap();
        old.execute_batch(&format!(
            "ATTACH DATABASE '{here}' AS here;
             INSERT INTO main.commands ({columns}) SELECT {columns} FROM here.commands;
             DETACH DATABASE here;
             INSERT INTO commands (id, origin, actor, summary, state, received_at, finished_at)
             VALUES ('records:{key}:{tail}', 'api', 'operator', 'old', 'activated', 1, 1);
             INSERT INTO command_zones VALUES ('records:{key}:{tail}', 'a-test');
             INSERT INTO record_changes (key_id, command, caller, fingerprint, revision, result,
                                         settled_at, outcomes, serial, version, status, body)
             VALUES (x'{key}', 'records:{key}:{tail}', 'alice', x'{fingerprint}', 4, 'unchanged',
                     {NOW}, x'00', 1, x'{version}', 200, x'7b7d');",
            here = root.join(state::STATE_FILE).display(),
            // The columns that the old ledger has, which a later migration can add to.
            columns = "id, revision, origin, actor, summary, state, problem, generation, \
                       received_at, finished_at",
            key = "01".repeat(16),
            tail = "ab".repeat(16),
            fingerprint = "11".repeat(32),
            version = "05".repeat(16),
        ))
        .unwrap();
        drop(old);
        let archive = dir.path().join("old.tar.gz");
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: carried.clone(),
            telemetry: false,
            passphrase: None,
            revision: Revision::new(1),
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, &archive).unwrap();
        std::fs::remove_dir_all(&carried).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(root));
        assert_eq!(era_of(root), 2, "{migrations}");
        assert_eq!(answers(root, 1), ["new"], "{migrations}");
    }
}

/// What the preview of a restore of `archive` writes to its report, which passes. The plan of the
/// files goes to the standard output, and the lines from the check of the ledger here to the end go
/// to the report. Review found the preview line of the check untested.
pub(super) fn previewed(roots: &Roots, archive: &Path) -> String {
    let mut report = Vec::new();
    restore_reporting(roots, archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    // A preview ends with one of its two ends. One that says a refusal of --yes ends with that
    // refusal, and asks for no run: the tests of the end of a preview hold which one, so here only
    // the words of a refusal that names itself pick it.
    let refused = "nothing was replaced. The run with --yes is refused, as the lines above say\n";
    let open = "nothing was replaced. Run it again with --yes to do it\n";
    assert!(
        report.ends_with(refused) || report.ends_with(open),
        "{report}"
    );
    if report.contains("with --yes, this restore is refused") {
        assert!(report.ends_with(refused), "{report}");
    }
    assert!(report.contains("and it writes "), "{report}");
    report
}

/// A link at `state.sqlite-wal` or `-shm` here, beside a regular `state.sqlite`, refuses the
/// restore before the mark, with a frozen journal here and with none, for an archive that carries a
/// ledger. The open of the frozen zones turned a failed open into a warning and went on, so the
/// refusal of a zone that a thaw takes failed open. The files beside the target stay.
#[test]
fn a_link_at_a_side_file_of_the_ledger_here_is_refused() {
    for (side, frozen) in [
        ("-wal", true),
        ("-wal", false),
        ("-shm", true),
        ("-shm", false),
    ] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        if frozen {
            let file = zone_file(&dir, "home.zone", ZONE);
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        }
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        if frozen {
            freeze_zone(&roots, "home-arpa").unwrap();
        }
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let target = elsewhere.join("side");
        std::fs::write(&target, b"somebody's file").unwrap();
        let name = root.join(format!("{}{side}", state::STATE_FILE));
        let _ = std::fs::remove_file(&name);
        std::os::unix::fs::symlink(&target, &name).unwrap();
        let before = super::digests_under(&elsewhere);
        let preview = previewed(&roots, &archive);
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert!(
            refused.contains(&format!("{}{side} is a link", state::STATE_FILE)),
            "{side} {frozen}: {refused}"
        );
        assert!(preview.contains("with --yes, "), "{preview}");
        assert!(!state::backup::unfinished(root));
        assert_eq!(super::digests_under(&elsewhere), before, "{side} {frozen}");
    }
}

/// A state file here, which holds the ledger, with a second name outside the state root refuses
/// the restore before the mark: for an archive with no ledger, which would keep it and move its
/// era, and for an archive with a ledger and a frozen journal here, whose check opens it. A second
/// name of the `-wal` or of the `-shm` refuses the same way, and the read of the ledger before the
/// check of its names reads nothing through it, so no write of a reader to the `-shm` reaches the
/// other name. The file under the other name stays as it was, byte for byte. A directory at the
/// name gets its own message.
/// Review found a hard link passing the check, one message for every kind, and a `-shm` written
/// through its second name by the read alone.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_here_with_a_second_name_or_of_another_kind_is_refused() {
    for carried in [false, true] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        three_rows(root);
        let archive = dir.path().join("backup.tar.gz");
        if carried {
            let file = zone_file(&dir, "home.zone", ZONE);
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
            backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
            freeze_zone(&roots, "home-arpa").unwrap();
        } else {
            archive_with_no_ledger(&roots, &archive);
        }
        let other = dir.path().join("other.sqlite");
        std::fs::hard_link(root.join(state::STATE_FILE), &other).unwrap();
        let before = std::fs::read(&other).unwrap();
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert!(refused.contains("has 2 names"), "{carried}: {refused}");
        assert!(!state::backup::unfinished(root));
        assert_eq!(std::fs::read(&other).unwrap(), before, "{carried}");
    }
    // A second name of the `-wal` or the `-shm` is refused the same way.
    for side in ["-wal", "-shm"] {
        let (dir, roots) = adopted();
        let root = &roots.state.path;
        let archive = dir.path().join("backup.tar.gz");
        archive_with_no_ledger(&roots, &archive);
        let name = root.join(format!("{}{side}", state::STATE_FILE));
        if !name.exists() {
            std::fs::write(&name, b"").unwrap();
        }
        let other = dir.path().join(format!("other{side}"));
        std::fs::hard_link(&name, &other).unwrap();
        let before = std::fs::read(&other).unwrap();
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert!(
            refused.contains(&format!("{}{side} has 2 names", state::STATE_FILE)),
            "{side}: {refused}"
        );
        assert!(!state::backup::unfinished(root));
        // No read of the ledger here wrote the `-shm`, the index of the log that each reader keeps,
        // through its second name.
        assert_eq!(std::fs::read(&other).unwrap(), before, "{side}");
    }
    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let archive = dir.path().join("backup.tar.gz");
    archive_with_no_ledger(&roots, &archive);
    for side in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(root.join(format!("{}{side}", state::STATE_FILE)));
    }
    std::fs::create_dir(root.join(state::STATE_FILE)).unwrap();
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("is not a regular file, so it is no part of a ledger"),
        "{refused}"
    );
    assert!(refused.contains("Move it away"), "{refused}");
    assert!(!state::backup::unfinished(root));
}

/// The bytes of each regular file of the state file in `root`, which holds the ledger, and of its
/// side files, by name, looked at with no link followed.
fn database_bytes(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with(state::STATE_FILE) && entry.file_type().unwrap().is_file()
        })
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    found.sort();
    found
}

/// A FIFO at the name of the state file here or at its `-journal`, or a link to one, refuses the
/// dry run and the run with `--yes` at once, for an archive with a ledger and for one with none,
/// and no byte of a database changes. The early read of the mark looks at each name with no link
/// followed, the copies of the dry run and the read with no write open the ledger with `O_NOFOLLOW`
/// and `O_NONBLOCK`, and the checks of the names hold every side file, so SQLite, whose look for a
/// hot journal opens the `-journal` with no `O_NONBLOCK`, never meets the FIFO. Each run has a
/// bound, so a wait fails the test rather than hang it. Breaks: open the copies of the dry run with
/// no `O_NONBLOCK`, and the dry run waits on a FIFO at the name of the ledger. Leave `-journal` out
/// of the checks of the names, and the run that keeps the ledger here waits on the FIFO there.
#[test]
fn a_fifo_at_the_ledger_here_refuses_the_restore_at_once() {
    for side in ["", "-journal"] {
        for (carried, linked) in [(false, false), (false, true), (true, false), (true, true)] {
            let case = format!("{side:?} carried {carried} linked {linked}");
            let (dir, roots) = adopted();
            let archive = dir.path().join("backup.tar.gz");
            match carried {
                true => {
                    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
                }
                false => archive_with_no_ledger(&roots, &archive),
            }
            let ledger = roots.state.path.join(state::STATE_FILE);
            if side.is_empty() {
                for other in std::iter::once("").chain(state::backup::SIDE_FILES) {
                    let _ = std::fs::remove_file(format!("{}{other}", ledger.display()));
                }
            }
            let name = PathBuf::from(format!("{}{side}", ledger.display()));
            let fifo = match linked {
                true => dir.path().join("elsewhere.fifo"),
                false => name.clone(),
            };
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
            if linked {
                std::os::unix::fs::symlink(&fifo, &name).unwrap();
            }
            let before = database_bytes(&roots.state.path);
            let (sent, got) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                // The dry run says its refusal in its report, or refuses with it.
                let mut report = Vec::new();
                let dry = restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report);
                let dry = format!(
                    "{}{}",
                    dry.err().unwrap_or_default(),
                    String::from_utf8_lossy(&report)
                );
                let run = restore(&roots, &archive, None, true, "0.1.0");
                let unfinished = state::backup::unfinished(&roots.state.path);
                let after = database_bytes(&roots.state.path);
                let _ = sent.send((dry, run, unfinished, after));
                drop(dir);
            });
            let (dry, run, unfinished, after) = got
                .recv_timeout(std::time::Duration::from_secs(120))
                .unwrap_or_else(|_| panic!("{case}: the restore waits on the FIFO"));
            let shown = name.display().to_string();
            let words = match linked {
                true => "is a link",
                false => "is not a regular file",
            };
            assert!(dry.contains(&shown) && dry.contains(words), "{case}: {dry}");
            let refused = run.expect_err("the run with --yes refuses");
            assert!(refused.contains(state::STATE_FILE), "{case}: {refused}");
            assert!(!unfinished, "{case}: no mark stands");
            assert_eq!(after, before, "{case}: no byte of a database changed");
        }
    }
}
