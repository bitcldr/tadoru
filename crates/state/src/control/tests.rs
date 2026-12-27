#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::state_file::STATE_FILE as FILE;

/// Who gives a command of a test that asks for no more.
pub(super) fn tester() -> &'static Acting {
    static TESTER: std::sync::LazyLock<Acting> = std::sync::LazyLock::new(Acting::server);
    &TESTER
}

/// The ledger zeroes the cells that a delete drops and the pages that it frees, as each part of the
/// state file does: ON. Break: open it with the default of SQLite.
#[test]
fn the_ledger_zeroes_the_cells_that_it_drops() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let set: i64 = store
        .lock_for_tests()
        .query_row("PRAGMA secure_delete", [], |row| row.get(0))
        .unwrap();
    assert_eq!(set, 1);
}

/// A write that the log holds is in the file after [`ControlStore::close`], so a copy of the
/// file alone carries it, and no log stays. A close that fails says so. The control: a copy of
/// the file alone while the store is open misses the write. Break: close with no checkpoint,
/// with a connection open beside it.
#[test]
fn a_closed_ledger_holds_in_its_file_what_its_log_held() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    store.mark_witness_since(UnixSeconds::new(77)).unwrap();
    let alone = dir.path().join("alone");
    std::fs::create_dir_all(&alone).unwrap();
    std::fs::copy(dir.path().join(FILE), alone.join(FILE)).unwrap();
    let copied = crate::state_file::testing::control(&alone).unwrap();
    assert_eq!(
        copied.witness_since().unwrap(),
        None,
        "the log held the write"
    );
    drop(copied);

    // A reader beside it holds the frames of the log, so the fold cannot finish.
    let reader = Connection::open(dir.path().join(FILE)).unwrap();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM commands;")
        .unwrap();
    let held = crate::state_file::testing::control(dir.path()).unwrap();
    drop(store);
    let refused = held.close().unwrap_err().to_string();
    assert!(
        refused.contains("folding the log of the ledger")
            && refused.contains("another connection kept frames in the log"),
        "{refused}"
    );
    drop(reader);

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    ControlStore::fail_next_close_for_tests();
    assert!(store.close().is_err(), "the hook fails the close");

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    store.close().unwrap();
    let wal = side_file(&dir.path().join(FILE), "-wal");
    assert!(std::fs::metadata(&wal).map_or(true, |found| found.len() == 0));
    std::fs::copy(dir.path().join(FILE), alone.join(FILE)).unwrap();
    assert_eq!(
        crate::state_file::testing::control(&alone)
            .unwrap()
            .witness_since()
            .unwrap(),
        Some(UnixSeconds::new(77))
    );
}

/// The entry of an ACME record is written with its row, and a repeat writes nothing. The add is
/// held until a removal of the same digest settles: `activated` lets it go, through any
/// writer, in the commit of the state. A removal that fails stays apart from it, unless it
/// fails for good. A removal of another digest lets nothing go. An add that wrote nothing lets
/// itself go, and a removal that wrote nothing keeps its add. An add that fails another way
/// stays held. A commit that cannot let the add go keeps the state of the removal too. The row
/// and its entry read in one.
#[test]
fn an_acme_add_is_held_until_a_removal_of_it_settles() {
    let (_dir, store) = store();
    let origin = ChangeOrigin::Acme {
        zone: "example-test".into(),
    };
    let digest = [7; 32];
    let record = |name: &str, action: AcmeAction, digest: [u8; 32]| {
        let entry = AcmeEntry { action, digest };
        store
            .record_acme(
                &id(name),
                &origin,
                crate::control::tests::tester(),
                name,
                &entry,
                &txt(name),
                UnixSeconds::new(100),
            )
            .unwrap()
    };
    let held = |name: &str| store.acme_entry(&id(name)).unwrap().unwrap().1;
    let removal = |add: &str| AcmeAction::Remove { add: id(add) };
    for add in ["a1", "a2", "a3", "a4", "a5"] {
        assert_eq!(record(add, AcmeAction::Add, digest), Outcome::Recorded(()));
        assert!(held(add), "{add}");
    }
    store
        .fail_unwritten(&id("a5"), "refused", UnixSeconds::new(105))
        .unwrap();
    assert!(!held("a5"), "an add that failed wrote nothing");
    record("a6", AcmeAction::Add, digest);
    store
        .set_state(
            &id("a6"),
            CommandState::Failed,
            Some("place held"),
            UnixSeconds::new(105),
        )
        .unwrap();
    assert!(held("a6"), "a failure of another kind keeps the add");
    record("r6", removal("a6"), digest);
    store
        .fail_unwritten(&id("r6"), "discarded", UnixSeconds::new(106))
        .unwrap();
    assert!(held("a6"), "a removal that wrote nothing keeps its add");
    let (row, entry) = store.acme_row(&id("r6")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(entry.unwrap().action, removal("a6"));
    record_plain(&store, "plain");
    assert_eq!(store.acme_row(&id("plain")).unwrap().unwrap().1, None);
    assert_eq!(store.acme_row(&id("nobody")).unwrap(), None);
    assert!(matches!(
        record("a1", AcmeAction::Add, digest),
        Outcome::AlreadyRecorded(_)
    ));
    assert_eq!(
        store.acme_entry(&id("a1")).unwrap().unwrap().0,
        AcmeEntry {
            action: AcmeAction::Add,
            digest
        }
    );
    assert_eq!(store.acme_entry(&id("nobody")).unwrap(), None);

    // Applied: the finish in the journal lets the add go.
    record("r1", removal("a1"), digest);
    let place = JournalPlace {
        journal: [1; 16],
        sequence: 1,
    };
    store
        .finish_in_journals(
            &id("r1"),
            CommandState::Activated,
            None,
            UnixSeconds::new(110),
            &[place],
        )
        .unwrap();
    assert!(!held("a1"));
    // Gone: a removal that finds nothing is activated with no place, and lets its add go.
    record("r2", removal("a2"), digest);
    store
        .set_state(
            &id("r2"),
            CommandState::Activated,
            None,
            UnixSeconds::new(110),
        )
        .unwrap();
    assert!(!held("a2"));
    // Refused, to try again: the add stays. Refused for good: it goes.
    for add in ["a3", "a4"] {
        store
            .set_state(
                &id(add),
                CommandState::Activated,
                None,
                UnixSeconds::new(105),
            )
            .unwrap();
    }
    record("r3", removal("a3"), digest);
    store
        .set_state(
            &id("r3"),
            CommandState::Failed,
            Some("frozen"),
            UnixSeconds::new(110),
        )
        .unwrap();
    assert!(held("a3"));
    record("r3b", removal("a3"), digest);
    store
        .fail_releasing(&id("r3b"), "not held", UnixSeconds::new(120))
        .unwrap();
    assert!(!held("a3"));
    assert_eq!(
        store.get(&id("r3b")).unwrap().unwrap().state,
        CommandState::Failed
    );
    // Another digest lets nothing go, applied or refused.
    record("r4", removal("a4"), [8; 32]);
    store
        .set_state(
            &id("r4"),
            CommandState::Activated,
            None,
            UnixSeconds::new(110),
        )
        .unwrap();
    record("r4b", removal("a4"), [8; 32]);
    store
        .fail_releasing(&id("r4b"), "not proved", UnixSeconds::new(120))
        .unwrap();
    assert!(held("a4"));

    // A commit that cannot let the add go keeps the removal received, and the add held.
    record("r5", removal("a4"), digest);
    store
        .lock_for_tests()
        .execute_batch(
            "CREATE TRIGGER no_release BEFORE UPDATE ON acme_records \
                 BEGIN SELECT RAISE(ABORT, 'no release'); END;",
        )
        .unwrap();
    assert!(
        store
            .set_state(
                &id("r5"),
                CommandState::Activated,
                None,
                UnixSeconds::new(130)
            )
            .is_err()
    );
    assert!(
        store
            .fail_releasing(&id("r5"), "not held", UnixSeconds::new(130))
            .is_err()
    );
    assert_eq!(
        store.get(&id("r5")).unwrap().unwrap().state,
        CommandState::Received
    );
    assert!(held("a4"));
    // The row of a command with an entry is not deleted.
    assert!(
        store
            .lock_for_tests()
            .execute("DELETE FROM commands WHERE id = 'a1'", [])
            .is_err()
    );
}

/// A removal that is refused for good lets go only what the ledger holds as an applied add of the same
/// zone and digest. The removal fails each time.
/// Breaks: the statement does not ask the state, the zone, the action or the digest of the add.
#[test]
fn a_removal_refused_for_good_lets_only_its_applied_add_go() {
    for case in ["applied", "failed", "received", "zone", "action", "digest"] {
        let (_dir, store) = store();
        let record = |name: &str, zone: &str, action: AcmeAction, digest: [u8; 32]| {
            let origin = ChangeOrigin::Acme { zone: zone.into() };
            let entry = AcmeEntry { action, digest };
            let (id, by, at) = (id(name), tester(), UnixSeconds::new(100));
            store
                .record_acme(&id, &origin, by, name, &entry, &txt(name), at)
                .unwrap();
        };
        record("add", "example-test", AcmeAction::Add, [7; 32]);
        let state = match case {
            "failed" => CommandState::Failed,
            "received" => CommandState::Received,
            _ => CommandState::Activated,
        };
        store
            .set_state(&id("add"), state, None, UnixSeconds::new(110))
            .unwrap();
        if case == "action" {
            // Only a file that another program changed has this.
            let sql = "PRAGMA ignore_check_constraints = ON;
                       UPDATE acme_records SET action = 'remove', removes = 'add', held = 1;";
            store.lock_for_tests().execute_batch(sql).unwrap();
        }
        let zone = if case == "zone" {
            "other-test"
        } else {
            "example-test"
        };
        let digest = if case == "digest" { [8; 32] } else { [7; 32] };
        record(
            "removal",
            zone,
            AcmeAction::Remove { add: id("add") },
            digest,
        );
        store
            .fail_releasing(&id("removal"), "not held", UnixSeconds::new(120))
            .unwrap();
        let held: bool = store
            .lock_for_tests()
            .query_row(
                "SELECT held FROM acme_records WHERE command = 'add'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(held, case != "applied", "{case}");
        let row = store.get(&id("removal")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{case}");
    }
}

/// The record in words of the command `name`.
fn txt(name: &str) -> AcmeTxt {
    AcmeTxt {
        zone: "example-test".into(),
        owner: "_acme-challenge.example.test.".into(),
        value: format!("value-{name}"),
    }
}

/// The held adds give their records in words, in the order of their rows: held alone, applied
/// or received, so not one that failed with nothing written, or that its removal let go, each
/// with its state. A row from before migration 8 gives no words, and a row with a part of them
/// is damage.
#[test]
fn the_held_adds_give_their_records_in_words() {
    let (_dir, store) = store();
    let origin = ChangeOrigin::Acme {
        zone: "example-test".into(),
    };
    let add = AcmeEntry {
        action: AcmeAction::Add,
        digest: [7; 32],
    };
    for (name, at) in [
        ("b", 100),
        ("a", 110),
        ("c", 115),
        ("received", 120),
        ("failed", 130),
    ] {
        store
            .record_acme(
                &id(name),
                &origin,
                crate::control::tests::tester(),
                name,
                &add,
                &txt(name),
                UnixSeconds::new(at),
            )
            .unwrap();
    }
    for name in ["a", "b", "c"] {
        store
            .set_state(
                &id(name),
                CommandState::Activated,
                None,
                UnixSeconds::new(140),
            )
            .unwrap();
    }
    store
        .fail_unwritten(&id("failed"), "refused", UnixSeconds::new(140))
        .unwrap();
    // A removal that is received keeps its add, and one that settled lets its add go.
    for (removal, of) in [("r", "a"), ("s", "c")] {
        let entry = AcmeEntry {
            action: AcmeAction::Remove { add: id(of) },
            digest: [7; 32],
        };
        store
            .record_acme(
                &id(removal),
                &origin,
                crate::control::tests::tester(),
                removal,
                &entry,
                &txt(removal),
                UnixSeconds::new(150),
            )
            .unwrap();
    }
    store
        .set_state(
            &id("s"),
            CommandState::Activated,
            None,
            UnixSeconds::new(160),
        )
        .unwrap();
    let held = store.held_adds().unwrap();
    let words = |name: &str, state| HeldAdd {
        id: id(name),
        state,
        record: Some(txt(name)),
    };
    let activated = CommandState::Activated;
    assert_eq!(
        held,
        [
            words("b", activated),
            words("a", activated),
            words("received", CommandState::Received)
        ]
    );
    store
        .lock_for_tests()
        .execute(
            "UPDATE acme_records SET value = NULL WHERE command = 'b'",
            [],
        )
        .unwrap();
    assert!(store.held_adds().is_err(), "a part of the words alone");
    store
        .lock_for_tests()
        .execute(
            "UPDATE acme_records SET zone = NULL, owner = NULL WHERE command = 'b'",
            [],
        )
        .unwrap();
    let held = store.held_adds().unwrap();
    assert_eq!((&held[0].id, &held[0].record), (&id("b"), &None));
}

/// Record `name` as a change of a zone of no ACME record.
fn record_plain(store: &ControlStore, name: &str) {
    let origin = ChangeOrigin::DynamicUpdate {
        zone: "example-test".into(),
    };
    store
        .record_without_revision(
            &id(name),
            &origin,
            crate::control::tests::tester(),
            name,
            &["example-test"],
            UnixSeconds::new(100),
        )
        .unwrap();
}

/// The witness of a place raises the highest sequence of its journal and never lowers it.
#[test]
fn the_witness_of_a_place_raises_the_highest_sequence_alone() {
    let (_dir, store) = store();
    let journal = [7; 16];
    assert_eq!(store.highest_sequence(journal).unwrap(), None);
    store
        .record_highest(JournalPlace {
            journal,
            sequence: 2,
        })
        .unwrap();
    store
        .record_highest(JournalPlace {
            journal,
            sequence: 1,
        })
        .unwrap();
    assert_eq!(store.highest_sequence(journal).unwrap(), Some(2));
}

fn store() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

/// A staged command at revision 1, whose generation is `generation`.
fn staged(store: &ControlStore, generation: &[u8]) {
    assert_eq!(
        revision(
            store
                .record(
                    &id("c1"),
                    &api(),
                    crate::control::tests::tester(),
                    "one",
                    UnixSeconds::new(100)
                )
                .unwrap()
        ),
        1
    );
    store.stage(&id("c1"), generation).unwrap();
}

/// One entry as [`entries`] keeps it: its name, its bytes, its size, its mode, its owner and
/// its two times of change.
type Entry = (String, Vec<u8>, u64, u32, u32, i64, i64);

/// Every entry of a directory with its bytes, its size, its mode, its owner and its times of
/// change, which a read must leave as they were. The time of the last read is left out.
fn entries(dir: &Path) -> Vec<Entry> {
    use std::os::unix::fs::MetadataExt as _;
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = std::fs::symlink_metadata(entry.path()).unwrap();
            let bytes = std::fs::read(entry.path()).unwrap_or_default();
            (
                entry.file_name().to_string_lossy().into_owned(),
                bytes,
                metadata.len(),
                metadata.mode(),
                metadata.uid(),
                metadata.mtime_nsec() + metadata.mtime() * 1_000_000_000,
                metadata.ctime_nsec() + metadata.ctime() * 1_000_000_000,
            )
        })
        .collect();
    all.sort();
    all
}

/// The entries of `dir` that a read of the ledger alone keeps as they were: every entry but the
/// `-shm`, which SQLite can make or change, and an empty `-wal`, which it can make.
fn kept(dir: &Path) -> Vec<Entry> {
    let wal = format!("{FILE}-wal");
    let shm = format!("{FILE}-shm");
    entries(dir)
        .into_iter()
        .filter(|entry| entry.0 != shm && !(entry.0 == wal && entry.2 == 0))
        .collect()
}

/// Under the lock, the record reads alone: the row reads, no byte of the file changes, no file
/// but an empty `-wal` and a `-shm` is made, and a write through the store fails.
#[test]
fn a_locked_read_changes_no_byte_of_the_ledger() {
    let (dir, store) = store();
    staged(&store, b"generation one");
    drop(store);
    let before = kept(dir.path());
    let read = ControlStore::open_read_only(dir.path()).unwrap();
    let row = read
        .by_revision(Revision::new(1))
        .unwrap()
        .expect("the row");
    assert_eq!(row.generation.as_deref(), Some(&b"generation one"[..]));
    assert!(
        read.record(
            &id("c2"),
            &api(),
            crate::control::tests::tester(),
            "two",
            UnixSeconds::new(120)
        )
        .is_err(),
        "a write"
    );
    drop(read);
    assert_eq!(kept(dir.path()), before, "the read changed the state root");
}

/// A read of the ledger needs the newest schema: an older one is refused with what to do,
/// and a newer one is refused. A missing record is refused and stays missing, and one that
/// this user cannot read is refused with the user to run as.
#[test]
fn a_read_of_the_ledger_needs_the_newest_schema() {
    use std::os::unix::fs::PermissionsExt as _;
    let known = MIGRATIONS.iter().map(|m| m.version).max().unwrap();
    for (version, word) in [
        (known - 1, "Restart the server"),
        (known + 1, "this build knows"),
    ] {
        let (dir, store) = store();
        store
            .lock_for_tests()
            .execute(
                "UPDATE schema_parts SET version = ?1 WHERE part = 'control'",
                params![version],
            )
            .unwrap();
        drop(store);
        let before = kept(dir.path());
        let Err(refused) = ControlStore::open_read_only(dir.path()) else {
            panic!("schema {version}");
        };
        assert!(refused.to_string().contains(word), "{refused}");
        assert_eq!(kept(dir.path()), before);
    }
    let dir = tempfile::tempdir().unwrap();
    let Err(missing) = ControlStore::open_read_only(dir.path()) else {
        panic!("a missing record");
    };
    assert!(missing.to_string().contains("does not exist"), "{missing}");
    assert!(!dir.path().join(FILE).exists(), "the read made a database");
    let (dir, store) = store();
    drop(store);
    let path = dir.path().join(FILE);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A process that reads every file, as root does, cannot test this.
    if std::fs::File::open(&path).is_err() {
        let Err(refused) = ControlStore::open_read_only(dir.path()) else {
            panic!("an unreadable record opened");
        };
        assert!(
            refused.to_string().contains("the user of the server"),
            "{refused}"
        );
    }
}

/// A log that a server which crashed left, the database and its `-wal` with no `-shm`, reads
/// under the lock where SQLite can build the index of the log: the row of the log reads, and the
/// file and its log keep each byte. In a directory where SQLite cannot make the `-shm`, only a
/// writer recovers the log: the read refuses, says to start the server once, and changes no file.
/// The next owner reads the row from the log. Break: open the log with a writer, which refuses
/// with other words.
#[test]
fn a_log_that_a_crash_left_reads_or_waits_for_a_writer() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, store) = store();
    store
        .lock_for_tests()
        .execute_batch("PRAGMA wal_autocheckpoint = 0")
        .unwrap();
    staged(&store, b"generation one");
    let crashed = tempfile::tempdir().unwrap();
    for side in ["", "-wal"] {
        std::fs::copy(
            dir.path().join(format!("{FILE}{side}")),
            crashed.path().join(format!("{FILE}{side}")),
        )
        .unwrap();
    }
    drop(store);
    let wal = crashed.path().join(format!("{FILE}-wal"));
    assert!(
        std::fs::metadata(&wal).unwrap().len() > 0,
        "the log is empty"
    );
    let before = entries(crashed.path());
    let mode = |mode: u32| {
        std::fs::set_permissions(crashed.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o555);
    // A process that writes every directory, as root does, cannot test this, and says so. Any
    // other process that makes a file in a directory of mode 0555 fails the test, so the case of a
    // writer that recovers is never left out in silence.
    let probed = std::fs::File::create(crashed.path().join("probe")).is_ok();
    if probed {
        assert!(
            rustix::process::geteuid().is_root(),
            "a directory of mode 0555 took a new file, and this process is not root"
        );
        eprintln!(
            "skipped as root: a log that only a writer recovers, in a directory of mode 0555"
        );
    } else {
        let refused = ControlStore::open_read_only(crashed.path());
        mode(0o755);
        let Err(refused) = refused else {
            panic!("a log that only a writer recovers");
        };
        assert!(
            refused.to_string().contains("Start the server once"),
            "{refused}"
        );
        assert_eq!(
            entries(crashed.path()),
            before,
            "the read changed the state root"
        );
    }
    mode(0o755);
    let _ = std::fs::remove_file(crashed.path().join("probe"));
    let read = ControlStore::open_read_only(crashed.path()).unwrap();
    assert!(
        read.by_revision(Revision::new(1)).unwrap().is_some(),
        "the read takes the row of the log"
    );
    drop(read);
    let after: Vec<Entry> = kept(crashed.path());
    let kept_before: Vec<Entry> = before
        .into_iter()
        .filter(|entry| !entry.0.ends_with("-shm"))
        .collect();
    assert_eq!(
        after
            .iter()
            .map(|entry| (&entry.0, &entry.1))
            .collect::<Vec<_>>(),
        kept_before
            .iter()
            .map(|entry| (&entry.0, &entry.1))
            .collect::<Vec<_>>(),
        "the file and its log keep each byte"
    );
    let owner = crate::state_file::testing::control(crashed.path()).unwrap();
    assert!(
        owner.by_revision(Revision::new(1)).unwrap().is_some(),
        "the owner reads the log"
    );
}

fn id(text: &str) -> CommandId {
    CommandId::new(text).expect("a test identifier is not empty")
}

/// The newest attempt of an identifier decides what a repeat gets. A refusal is
/// the answer unless the caller asks for a new attempt, a row that landed or that has not
/// settled is always the answer, and a new attempt takes the revision in its name.
#[test]
fn the_newest_attempt_decides() {
    let (_dir, store) = store();
    let base = id("api:0a1b");
    let recorded = |outcome: Outcome<Attempt>| match outcome {
        Outcome::Recorded(attempt) => attempt,
        Outcome::AlreadyRecorded(row) => panic!("answered with {row:?}"),
    };
    let answered = |outcome: Outcome<Attempt>| match outcome {
        Outcome::AlreadyRecorded(row) => row,
        Outcome::Recorded(attempt) => panic!("recorded {attempt:?}"),
    };

    // The next attempt is known before its row, and the look at it writes nothing.
    let told = store.next_attempt(&base).unwrap();
    assert_eq!(store.newest_attempt(&base).unwrap(), None);
    let first = recorded(
        store
            .record_attempt(
                &base,
                &api(),
                crate::control::tests::tester(),
                "x",
                Again::Always,
                UnixSeconds::new(100),
            )
            .unwrap(),
    );
    assert_eq!(told, first);
    assert_eq!(
        first,
        Attempt {
            id: base.clone(),
            revision: Revision::new(1)
        }
    );
    // Not settled: joined, whatever is asked.
    assert_eq!(
        answered(
            store
                .record_attempt(
                    &base,
                    &api(),
                    crate::control::tests::tester(),
                    "x",
                    Again::Always,
                    UnixSeconds::new(110)
                )
                .unwrap()
        )
        .id,
        base
    );
    store
        .set_state(
            &base,
            CommandState::Failed,
            Some("busy"),
            UnixSeconds::new(120),
        )
        .unwrap();

    // Refused: the answer, unless a new attempt is asked for.
    let row = answered(
        store
            .record_attempt(
                &base,
                &api(),
                crate::control::tests::tester(),
                "x",
                Again::Never,
                UnixSeconds::new(130),
            )
            .unwrap(),
    );
    assert_eq!(
        (row.id.clone(), row.state),
        (base.clone(), CommandState::Failed)
    );
    assert!(matches!(
        store
            .record(
                &base,
                &api(),
                crate::control::tests::tester(),
                "x",
                UnixSeconds::new(135)
            )
            .unwrap(),
        Outcome::AlreadyRecorded(_)
    ));
    // An unrelated command takes a number between.
    assert_eq!(
        revision(
            store
                .record(
                    &id("other"),
                    &api(),
                    crate::control::tests::tester(),
                    "y",
                    UnixSeconds::new(140)
                )
                .unwrap()
        ),
        2
    );
    let told = store.next_attempt(&base).unwrap();
    let second = recorded(
        store
            .record_attempt(
                &base,
                &api(),
                crate::control::tests::tester(),
                "x",
                Again::Always,
                UnixSeconds::new(150),
            )
            .unwrap(),
    );
    assert_eq!(told, second);
    assert_eq!(
        second,
        Attempt {
            id: id("api:0a1b#3"),
            revision: Revision::new(3)
        }
    );

    // The newest attempt answers now, and a lookup by the base finds it.
    assert_eq!(store.newest_attempt(&base).unwrap().unwrap().id, second.id);
    store
        .set_state(
            &second.id,
            CommandState::Activated,
            None,
            UnixSeconds::new(160),
        )
        .unwrap();
    for again in [Again::Never, Again::Always, Again::Below(9)] {
        let row = answered(
            store
                .record_attempt(
                    &base,
                    &api(),
                    crate::control::tests::tester(),
                    "x",
                    again,
                    UnixSeconds::new(170),
                )
                .unwrap(),
        );
        assert_eq!(
            (row.id, row.state),
            (second.id.clone(), CommandState::Activated),
            "{again:?}"
        );
    }
    // A name that only starts like the base is no attempt of it.
    assert_eq!(
        revision(
            store
                .record(
                    &id("api:0a1bc"),
                    &api(),
                    crate::control::tests::tester(),
                    "z",
                    UnixSeconds::new(180)
                )
                .unwrap()
        ),
        4
    );
    assert_eq!(store.newest_attempt(&base).unwrap().unwrap().id, second.id);
}

/// [`Again::Below`] judges a refused identifier again while fewer attempts than its number
/// were refused, and then answers with the newest refusal.
#[test]
fn a_bounded_retry_stops_at_its_number() {
    let (_dir, store) = store();
    let base = id("fs:77");
    let mut names = Vec::new();
    for at in 0..5_i64 {
        match store
            .record_attempt(
                &base,
                &ChangeOrigin::Filesystem,
                crate::control::tests::tester(),
                "x",
                Again::Below(3),
                UnixSeconds::new(at * 10),
            )
            .unwrap()
        {
            Outcome::Recorded(attempt) => {
                store
                    .set_state(
                        &attempt.id,
                        CommandState::Failed,
                        Some("busy"),
                        UnixSeconds::new(at * 10 + 1),
                    )
                    .unwrap();
                names.push(attempt.id);
            }
            Outcome::AlreadyRecorded(row) => {
                assert_eq!(row.id, names[names.len() - 1], "not the newest refusal");
            }
        }
    }
    assert_eq!(names, [id("fs:77"), id("fs:77#2"), id("fs:77#3")]);
}

/// The lookup of an id with many refused attempts reads their names and states only, and the
/// newest in full. An old attempt that does not read in full stops neither the next attempt nor
/// the answer of the newest. Review found every attempt read in full, `changes` included,
/// inside the transaction of the record.
#[test]
fn many_attempts_are_read_by_name_and_state() {
    let (_dir, store) = store();
    let base = id("api:many");
    let mut newest = base.clone();
    for at in 0..50_i64 {
        let Outcome::Recorded(attempt) = store
            .record_attempt(
                &base,
                &api(),
                crate::control::tests::tester(),
                "x",
                Again::Always,
                UnixSeconds::new(at),
            )
            .unwrap()
        else {
            panic!("answered at {at}");
        };
        store
            .set_state(
                &attempt.id,
                CommandState::Failed,
                Some("busy"),
                UnixSeconds::new(at),
            )
            .unwrap();
        newest = attempt.id;
    }
    store
        .lock_for_tests()
        .execute(
            "UPDATE commands SET origin = 'martian' WHERE id = ?1",
            params![base.as_str()],
        )
        .unwrap();
    assert!(store.get(&base).is_err(), "the oldest row reads in full");

    assert_eq!(store.newest_attempt(&base).unwrap().unwrap().id, newest);
    let Outcome::Recorded(next) = store
        .record_attempt(
            &base,
            &api(),
            crate::control::tests::tester(),
            "x",
            Again::Always,
            UnixSeconds::new(60),
        )
        .unwrap()
    else {
        panic!("answered");
    };
    assert_eq!(next.revision, 51);
    assert!(matches!(
        store.record_attempt(&base, &api(), crate::control::tests::tester(), "x", Again::Below(60), UnixSeconds::new(70)).unwrap(),
        Outcome::AlreadyRecorded(row) if row.id == next.id
    ));
}

/// A chosen identifier cannot hold `#`, which ends the name of an attempt, so it can never read
/// as an attempt of another command. Found by review.
#[test]
fn a_chosen_identifier_holds_no_hash() {
    let (_dir, store) = store();
    assert!(
        store
            .record(
                &id("api:a#2"),
                &api(),
                crate::control::tests::tester(),
                "x",
                UnixSeconds::new(100)
            )
            .is_err(),
        "the name of an attempt was recorded as chosen"
    );
    // A `#` that no digits follow is no identifier at all.
    for chosen in ["plain#", "#"] {
        assert!(CommandId::new(chosen).is_none(), "{chosen}");
    }
    assert_eq!(store.next_revision().unwrap(), 1, "something was written");
}

/// A name with no room for the number of an attempt is refused, and nothing is written.
#[test]
fn an_attempt_past_the_limit_of_a_name_is_refused() {
    let (_dir, store) = store();
    let base = id(&"x".repeat(CommandId::MAX_LEN - 1));
    store
        .record(
            &base,
            &api(),
            crate::control::tests::tester(),
            "x",
            UnixSeconds::new(100),
        )
        .unwrap();
    store
        .set_state(
            &base,
            CommandState::Failed,
            Some("busy"),
            UnixSeconds::new(110),
        )
        .unwrap();
    assert!(
        store
            .record_attempt(
                &base,
                &api(),
                crate::control::tests::tester(),
                "x",
                Again::Always,
                UnixSeconds::new(120)
            )
            .is_err()
    );
    assert_eq!(store.next_revision().unwrap(), 2);
}

/// A command that makes no revision leaves the numbers of the others alone, answers a repeat
/// with its row, and finishes in its journal like any other.
#[test]
fn a_command_without_a_revision_takes_no_number() {
    let (_dir, store) = store();
    assert_eq!(
        revision(
            store
                .record(
                    &id("c1"),
                    &api(),
                    crate::control::tests::tester(),
                    "one",
                    UnixSeconds::new(100)
                )
                .unwrap()
        ),
        1
    );
    let update = ChangeOrigin::DynamicUpdate {
        zone: "home-arpa".into(),
    };
    assert_eq!(
        store
            .record_without_revision(
                &id("u1"),
                &update,
                crate::control::tests::tester(),
                "update",
                &["example-test"],
                UnixSeconds::new(110)
            )
            .unwrap(),
        Outcome::Recorded(())
    );
    assert_eq!(
        revision(
            store
                .record(
                    &id("c2"),
                    &api(),
                    crate::control::tests::tester(),
                    "two",
                    UnixSeconds::new(120)
                )
                .unwrap()
        ),
        2
    );

    let Outcome::AlreadyRecorded(again) = store
        .record_without_revision(
            &id("u1"),
            &update,
            crate::control::tests::tester(),
            "update",
            &["example-test"],
            UnixSeconds::new(130),
        )
        .unwrap()
    else {
        panic!("recorded before");
    };
    assert_eq!(again.revision, None);
    assert_eq!(again.state, CommandState::Received);
    assert_eq!(again.received_at, UnixSeconds::new(110));
    assert_eq!(
        store.by_revision(Revision::new(2)).unwrap().unwrap().id,
        id("c2")
    );

    let place = JournalPlace {
        journal: [7; 16],
        sequence: 1,
    };
    store
        .finish_in_journals(
            &id("u1"),
            CommandState::Activated,
            None,
            UnixSeconds::new(140),
            &[place],
        )
        .unwrap();
    assert_eq!(store.places_of(&id("u1")).unwrap(), [place]);
    let row = store.get(&id("u1")).unwrap().unwrap();
    assert_eq!((row.revision, row.state), (None, CommandState::Activated));

    // The audit leaves out an RFC 2136 update and keeps a change of records through the API,
    // and a move of the serial witness, which the operator reads as the history of a serial.
    // The last failure is a change of the configuration, so it is none of them.
    store
        .record_without_revision(
            &id("u2"),
            &update,
            crate::control::tests::tester(),
            "refused",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    store
        .set_state(
            &id("u2"),
            CommandState::Failed,
            Some("refused"),
            UnixSeconds::new(160),
        )
        .unwrap();
    store
        .record_without_revision(
            &id("a1"),
            &api(),
            crate::control::tests::tester(),
            "add a record",
            &["example-test"],
            UnixSeconds::new(170),
        )
        .unwrap();
    store
        .set_state(
            &id("a1"),
            CommandState::Failed,
            Some("refused"),
            UnixSeconds::new(180),
        )
        .unwrap();
    let moved = ChangeOrigin::Witness {
        zone: "example-test".into(),
    };
    store
        .record_without_revision(
            &id("w1"),
            &moved,
            crate::control::tests::tester(),
            "move the serial",
            &["example-test"],
            UnixSeconds::new(175),
        )
        .unwrap();
    // A command of the origin of an update that makes a revision, as the checkpoint of a zone
    // does, is a change of the configuration, and the audit keeps it.
    assert_eq!(
        revision(
            store
                .record(
                    &id("k1"),
                    &update,
                    crate::control::tests::tester(),
                    "checkpoint",
                    UnixSeconds::new(190)
                )
                .unwrap()
        ),
        3
    );
    let audit: Vec<(CommandId, Option<Revision>)> = store
        .audit(UnixSeconds::new(0), 10)
        .unwrap()
        .into_iter()
        .map(|row| (row.id, row.revision))
        .collect();
    assert_eq!(
        audit,
        [
            (id("k1"), Some(Revision::new(3))),
            (id("w1"), None),
            (id("a1"), None),
            (id("c2"), Some(Revision::new(2))),
            (id("c1"), Some(Revision::new(1)))
        ]
    );
    assert!(store.last_failure().unwrap().is_none());
    let revisions: Vec<CommandId> = store
        .revisions(None, 2)
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(revisions, [id("k1"), id("c2")], "filtered before the limit");
    let below = |before: u64| -> Vec<CommandId> {
        store
            .revisions(Some(Revision::new(before)), 10)
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect()
    };
    // The page below a revision holds the smaller ones alone, the row of updates still left
    // out. Control: the page below a number past every revision is the first page.
    assert_eq!(below(3), [id("c2"), id("c1")]);
    assert_eq!(below(2), [id("c1")]);
    assert_eq!(below(1), Vec::<CommandId>::new());
    assert_eq!(below(u64::MAX), [id("k1"), id("c2"), id("c1")]);
}

/// Migration 3 makes the table of commands again. Every row keeps its revision, and every
/// place in a journal stays with its command.
#[test]
fn migration_3_keeps_every_command_and_its_places() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..2]).unwrap();
    connection
        .execute_batch(
            "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                   VALUES ('c7', 7, 'filesystem', 'seven', 'activated', 70);
                 INSERT INTO journal_places (command, journal, sequence)
                   VALUES ('c7', zeroblob(16), 3);",
        )
        .unwrap();
    drop(connection);

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let row = store
        .by_revision(Revision::new(7))
        .unwrap()
        .expect("the row moved across");
    assert_eq!((row.id, row.revision), (id("c7"), Some(Revision::new(7))));
    assert_eq!(
        store.places_of(&id("c7")).unwrap(),
        [JournalPlace {
            journal: [0; 16],
            sequence: 3
        }]
    );
    assert_eq!(
        revision(
            store
                .record(
                    &id("c8"),
                    &api(),
                    crate::control::tests::tester(),
                    "eight",
                    UnixSeconds::new(80)
                )
                .unwrap()
        ),
        8
    );

    // `UNIQUE` and the cascade came across with the table.
    let connection = store.lock_for_tests();
    assert!(
        connection
            .execute(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                   VALUES ('again', 7, 'filesystem', 'seven', 'activated', 90)",
                [],
            )
            .is_err()
    );
    connection
        .execute("DELETE FROM commands WHERE id = 'c7'", [])
        .unwrap();
    let places: i64 = connection
        .query_row("SELECT COUNT(*) FROM journal_places", [], |row| row.get(0))
        .unwrap();
    assert_eq!(places, 0, "the places go with their command");
}

/// Recovery reads the configuration commands in the order of their revisions, whatever the
/// clock said when each arrived, and the commands without a revision after them.
#[test]
fn unfinished_commands_come_in_the_order_of_their_revisions() {
    let (_dir, store) = store();
    let update = ChangeOrigin::DynamicUpdate {
        zone: "home-arpa".into(),
    };
    store
        .record_without_revision(
            &id("u1"),
            &update,
            crate::control::tests::tester(),
            "update",
            &["example-test"],
            UnixSeconds::new(10),
        )
        .unwrap();
    // The clock stepped back between the two changes.
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "one",
            UnixSeconds::new(300),
        )
        .unwrap();
    store
        .record(
            &id("c2"),
            &api(),
            crate::control::tests::tester(),
            "two",
            UnixSeconds::new(200),
        )
        .unwrap();
    let order: Vec<CommandId> = store
        .unfinished()
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(order, [id("c1"), id("c2"), id("u1")]);
}

/// The audit, the revisions and the last failure each read an index, so rows of updates cost
/// them nothing. SQLite takes a partial index only where the query names its condition.
#[test]
fn the_audit_the_revisions_and_the_last_failure_read_their_indexes() {
    let (_dir, store) = store();
    let connection = store.lock_for_tests();
    let plan = |query: &str, values: &[&dyn rusqlite::ToSql]| -> Vec<String> {
        connection
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap()
            .query_map(values, |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let audit = plan(AUDIT, &[&0, &10]);
    assert!(
        audit.iter().any(|step| step.contains("commands_audit")),
        "{audit:?}"
    );
    let revisions = plan(REVISIONS, &[&10]);
    assert!(
        revisions
            .iter()
            .any(|step| step.contains("sqlite_autoindex_commands_2")),
        "{revisions:?}"
    );
    let failure = plan(LAST_FAILURE, &[&"failed"]);
    assert!(
        failure
            .iter()
            .any(|step| step.contains("commands_refused_changes")),
        "{failure:?}"
    );
}

fn api() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: "dfisenko".into(),
    }
}

fn revision(outcome: Outcome) -> Revision {
    match outcome {
        Outcome::Recorded(revision) => revision,
        Outcome::AlreadyRecorded(recorded) => {
            panic!(
                "expected a new record, got revision {:?}",
                recorded.revision
            )
        }
    }
}

fn place(journal: u8, sequence: u64) -> JournalPlace {
    JournalPlace {
        journal: [journal; 16],
        sequence,
    }
}

/// A command finishes with its places in one write, a command can hold places in several
/// journals, and the highest sequence of each journal is the highest place recorded in it.
#[test]
fn a_command_finishes_with_its_places() {
    let (_dir, store) = store();
    let cases = [
        ("a", vec![place(1, 7)]),
        ("b", vec![place(1, 9), place(2, 40)]),
        ("c", vec![]),
    ];
    for (name, places) in &cases {
        store
            .record(
                &id(name),
                &api(),
                crate::control::tests::tester(),
                "an update",
                UnixSeconds::new(1),
            )
            .unwrap();
        store
            .finish_in_journals(
                &id(name),
                CommandState::Activated,
                None,
                UnixSeconds::new(2),
                places,
            )
            .unwrap();
    }
    assert_eq!(
        store.places_of(&id("b")).unwrap(),
        [place(1, 9), place(2, 40)]
    );
    assert!(store.places_of(&id("c")).unwrap().is_empty());
    assert_eq!(
        store.get(&id("a")).unwrap().unwrap().state,
        CommandState::Activated
    );
    assert_eq!(
        store.get(&id("a")).unwrap().unwrap().finished_at,
        Some(UnixSeconds::new(2))
    );
    assert_eq!(store.highest_sequence([1; 16]).unwrap(), Some(9));
    assert_eq!(store.highest_sequence([2; 16]).unwrap(), Some(40));
    assert_eq!(store.highest_sequence([3; 16]).unwrap(), None);
}

/// A place that another command holds is refused, and nothing of that write lands: neither the
/// state nor any place. A command finishes once. A lower place never lowers the highest
/// sequence.
#[test]
fn a_place_is_held_once() {
    let (_dir, store) = store();
    for name in ["a", "b", "c"] {
        store
            .record(
                &id(name),
                &api(),
                crate::control::tests::tester(),
                "an update",
                UnixSeconds::new(1),
            )
            .unwrap();
    }
    store
        .finish_in_journals(
            &id("a"),
            CommandState::Activated,
            None,
            UnixSeconds::new(2),
            &[place(1, 9)],
        )
        .unwrap();
    let refused = store.finish_in_journals(
        &id("b"),
        CommandState::Activated,
        None,
        UnixSeconds::new(3),
        &[place(1, 10), place(1, 9)],
    );
    assert!(refused.is_err());
    assert_eq!(
        store.get(&id("b")).unwrap().unwrap().state,
        CommandState::Received
    );
    assert!(
        store.places_of(&id("b")).unwrap().is_empty(),
        "nothing of it landed"
    );
    assert_eq!(store.highest_sequence([1; 16]).unwrap(), Some(9));

    let again = store.finish_in_journals(
        &id("a"),
        CommandState::Failed,
        None,
        UnixSeconds::new(4),
        &[place(1, 11)],
    );
    assert!(again.is_err(), "a command finishes once");
    assert_eq!(store.places_of(&id("a")).unwrap(), [place(1, 9)]);
    assert_eq!(
        store.get(&id("a")).unwrap().unwrap().state,
        CommandState::Activated
    );

    store
        .finish_in_journals(
            &id("c"),
            CommandState::Activated,
            None,
            UnixSeconds::new(3),
            &[place(1, 4)],
        )
        .unwrap();
    assert_eq!(
        store.highest_sequence([1; 16]).unwrap(),
        Some(9),
        "never lowered"
    );
}

/// The places of a command go with it, and the highest sequence of its journal stays.
#[test]
fn the_highest_outlives_the_command() {
    let (_dir, store) = store();
    store
        .record(
            &id("a"),
            &api(),
            crate::control::tests::tester(),
            "an update",
            UnixSeconds::new(1),
        )
        .unwrap();
    store
        .finish_in_journals(
            &id("a"),
            CommandState::Activated,
            None,
            UnixSeconds::new(2),
            &[place(1, 9)],
        )
        .unwrap();
    store
        .lock_for_tests()
        .execute("DELETE FROM commands WHERE id = 'a'", [])
        .unwrap();
    assert!(store.places_of(&id("a")).unwrap().is_empty());
    assert_eq!(store.highest_sequence([1; 16]).unwrap(), Some(9));
}

/// A state a command does not finish in, an unknown command, and a sequence past what the
/// ledger holds are refused before anything is written.
#[test]
fn a_finish_that_cannot_be_written_is_refused() {
    let (_dir, store) = store();
    store
        .record(
            &id("a"),
            &api(),
            crate::control::tests::tester(),
            "an update",
            UnixSeconds::new(1),
        )
        .unwrap();
    for state in [CommandState::Received, CommandState::Staged] {
        assert!(
            store
                .finish_in_journals(&id("a"), state, None, UnixSeconds::new(2), &[place(1, 1)])
                .is_err()
        );
    }
    let past = place(1, u64::MAX);
    assert!(
        store
            .finish_in_journals(
                &id("a"),
                CommandState::Activated,
                None,
                UnixSeconds::new(2),
                &[past]
            )
            .is_err()
    );
    assert_eq!(
        store.get(&id("a")).unwrap().unwrap().state,
        CommandState::Received
    );
    assert!(
        store
            .finish_in_journals(
                &id("nothing"),
                CommandState::Activated,
                None,
                UnixSeconds::new(2),
                &[place(1, 1)]
            )
            .is_err()
    );
    assert_eq!(store.highest_sequence([1; 16]).unwrap(), None);
}

/// The ledger refuses a row this build would not write: a journal id of another length, of
/// another type or missing, and a sequence that is negative or not an integer.
#[test]
fn the_tables_refuse_a_broken_place() {
    let (_dir, store) = store();
    store
        .record(
            &id("a"),
            &api(),
            crate::control::tests::tester(),
            "an update",
            UnixSeconds::new(1),
        )
        .unwrap();
    let connection = store.lock_for_tests();
    let good = "x'01010101010101010101010101010101'";
    for statement in [
        format!("INSERT INTO journal_places VALUES ('a', {good}, 1)"),
        format!("INSERT INTO journal_highest VALUES ({good}, 1)"),
        format!("INSERT INTO journal_first_revision VALUES ({good}, 1)"),
    ] {
        connection
            .execute(&statement, [])
            .expect("a row this build writes");
    }
    for statement in [
        "INSERT INTO journal_places VALUES ('a', x'0102', 2)",
        "INSERT INTO journal_places VALUES ('a', x'01010101010101010101010101010101', -1)",
        "INSERT INTO journal_highest VALUES (x'0102', 1)",
        "INSERT INTO journal_highest VALUES (x'01010101010101010101010101010101', -1)",
        "INSERT INTO journal_highest VALUES (NULL, 1)",
        "INSERT INTO journal_places VALUES ('a', '0123456789abcdef', 1)",
        "INSERT INTO journal_places VALUES ('a', x'01010101010101010101010101010101', 1.5)",
        "INSERT INTO journal_highest VALUES (x'01010101010101010101010101010101', 'x')",
        "INSERT INTO journal_first_revision VALUES (x'0102', 1)",
        "INSERT INTO journal_first_revision VALUES (x'02020202020202020202020202020202', 0)",
        "INSERT INTO journal_first_revision VALUES (x'02020202020202020202020202020202', NULL)",
        "INSERT INTO journal_first_revision VALUES (x'02020202020202020202020202020202', 'x')",
    ] {
        assert!(connection.execute(statement, []).is_err(), "{statement}");
    }
}

/// The first revision recorded for a journal stays, because a second record of the id is
/// refused. A journal with no record reads as `None`, and a revision outside the range writes
/// neither row.
#[test]
fn the_first_revision_of_a_journal_stays() {
    let (_dir, store) = store();
    assert_eq!(store.first_revision([1; 16]).unwrap(), None);
    store
        .record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(4))
        .unwrap();
    store
        .record_journal([2; 16], "a-test", 0, [0; 32], Revision::new(7))
        .unwrap();
    assert!(matches!(
        store.record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(9)),
        Err(StoreError::Refused { .. })
    ));
    assert_eq!(
        store.first_revision([1; 16]).unwrap(),
        Some(Revision::new(4))
    );
    assert_eq!(
        store.first_revision([2; 16]).unwrap(),
        Some(Revision::new(7))
    );
    for revision in [u64::MAX, 0] {
        assert!(matches!(
            store.record_journal([3; 16], "a-test", 0, [0; 32], Revision::new(revision)),
            Err(StoreError::Refused { .. })
        ));
    }
    assert_eq!(store.first_revision([3; 16]).unwrap(), None);
    assert_eq!(store.journal([3; 16]).unwrap(), None);
}

#[test]
fn a_fresh_database_has_no_commands() {
    let (_dir, store) = store();
    assert!(store.audit(UnixSeconds::new(0), 100).unwrap().is_empty());
    assert!(store.unfinished().unwrap().is_empty());
    assert!(store.get(&id("nothing")).unwrap().is_none());
}

/// Revisions go up, one per command, and start at one so that zero can mean
/// "no revision yet" everywhere else.
#[test]
fn every_command_gets_the_next_revision() {
    let (_dir, store) = store();
    for expected in 1..=5 {
        // The number that the record gives, read before it and written nowhere.
        assert_eq!(store.next_revision().unwrap(), expected);
        assert_eq!(store.next_revision().unwrap(), expected);
        let outcome = store
            .record(
                &id(&format!("c{expected}")),
                &api(),
                crate::control::tests::tester(),
                "set a thing",
                UnixSeconds::new(100),
            )
            .unwrap();
        assert_eq!(revision(outcome), expected);
    }
}

/// The identifier is what makes a retry safe. A repeated one writes nothing
/// and answers with what happened the first time.
#[test]
fn a_repeated_identifier_records_once_and_answers_the_same() {
    let (_dir, store) = store();
    let first = revision(
        store
            .record(
                &id("c1"),
                &api(),
                crate::control::tests::tester(),
                "set a thing",
                UnixSeconds::new(100),
            )
            .unwrap(),
    );
    store
        .set_state(
            &id("c1"),
            CommandState::Activated,
            None,
            UnixSeconds::new(101),
        )
        .unwrap();

    let again = store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "set a thing",
            UnixSeconds::new(200),
        )
        .unwrap();
    match again {
        Outcome::AlreadyRecorded(recorded) => {
            assert_eq!(recorded.revision, Some(Revision::new(first.value())));
            assert_eq!(recorded.state, CommandState::Activated);
            assert_eq!(
                recorded.received_at,
                UnixSeconds::new(100),
                "the retry rewrote the time"
            );
        }
        Outcome::Recorded(revision) => panic!("it applied twice, as revision {revision}"),
    }

    // And no second revision was allocated.
    let next = revision(
        store
            .record(
                &id("c2"),
                &api(),
                crate::control::tests::tester(),
                "another",
                UnixSeconds::new(300),
            )
            .unwrap(),
    );
    assert_eq!(next, first.value() + 1);
}

/// A command walks through its states, and the finishing time is written
/// only when it finishes.
#[test]
fn a_command_records_where_it_got_to() {
    let (_dir, store) = store();
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "set a thing",
            UnixSeconds::new(100),
        )
        .unwrap();

    let recorded = store.get(&id("c1")).unwrap().unwrap();
    assert_eq!(recorded.state, CommandState::Received);
    assert_eq!(recorded.finished_at, None);

    store.stage(&id("c1"), b"what was staged").unwrap();
    let recorded = store.get(&id("c1")).unwrap().unwrap();
    assert_eq!(recorded.state, CommandState::Staged);
    assert_eq!(
        recorded.finished_at, None,
        "staged is not finished, so it must not be stamped"
    );

    store
        .set_state(
            &id("c1"),
            CommandState::Activated,
            None,
            UnixSeconds::new(102),
        )
        .unwrap();
    let recorded = store.get(&id("c1")).unwrap().unwrap();
    assert_eq!(recorded.state, CommandState::Activated);
    assert_eq!(recorded.finished_at, Some(UnixSeconds::new(102)));
}

/// A refusal is written down like a success. A log holding only what worked
/// cannot answer "why did my change not happen".
#[test]
fn a_refusal_is_in_the_log_with_its_reason() {
    let (_dir, store) = store();
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "set a thing",
            UnixSeconds::new(100),
        )
        .unwrap();
    store
        .set_state(
            &id("c1"),
            CommandState::Failed,
            Some("cache_bytes is below 32768"),
            UnixSeconds::new(101),
        )
        .unwrap();

    let rows = store.audit(UnixSeconds::new(0), 100).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, CommandState::Failed);
    assert_eq!(
        rows[0].problem.as_deref(),
        Some("cache_bytes is below 32768")
    );
    assert_eq!(rows[0].finished_at, Some(UnixSeconds::new(101)));
}

/// A restart reads what is unfinished. `activated` and `failed` are done
/// and must not turn up.
#[test]
fn only_the_unfinished_commands_come_back_for_recovery() {
    let (_dir, store) = store();
    for (name, state) in [
        ("received", None),
        ("staged", Some(CommandState::Staged)),
        ("activated", Some(CommandState::Activated)),
        ("failed", Some(CommandState::Failed)),
    ] {
        store
            .record(
                &id(name),
                &api(),
                crate::control::tests::tester(),
                name,
                UnixSeconds::new(100),
            )
            .unwrap();
        if let Some(state) = state {
            match state {
                CommandState::Staged => store.stage(&id(name), b"staged").unwrap(),
                other => store
                    .set_state(&id(name), other, None, UnixSeconds::new(101))
                    .unwrap(),
            }
        }
    }

    let unfinished: Vec<String> = store
        .unfinished()
        .unwrap()
        .into_iter()
        .map(|recorded| recorded.id.to_string())
        .collect();
    assert_eq!(unfinished, vec!["received", "staged"]);
}

/// A hand edit and an API edit are the same shape, differing in origin.
#[test]
fn a_hand_edit_and_an_api_edit_differ_only_in_origin() {
    let (_dir, store) = store();
    store
        .record(
            &id("by-hand"),
            &ChangeOrigin::Filesystem,
            crate::control::tests::tester(),
            "server.toml",
            UnixSeconds::new(100),
        )
        .unwrap();
    store
        .record(
            &id("by-api"),
            &api(),
            crate::control::tests::tester(),
            "server.toml",
            UnixSeconds::new(100),
        )
        .unwrap();
    for name in ["by-hand", "by-api"] {
        store
            .set_state(
                &id(name),
                CommandState::Activated,
                None,
                UnixSeconds::new(101),
            )
            .unwrap();
    }

    let hand = store.get(&id("by-hand")).unwrap().unwrap();
    let api_row = store.get(&id("by-api")).unwrap().unwrap();

    assert_eq!(hand.origin, ChangeOrigin::Filesystem);
    assert_eq!(
        api_row.origin,
        ChangeOrigin::Api {
            user: "dfisenko".into()
        }
    );
    assert_eq!(hand.summary, api_row.summary);
    assert_eq!(hand.state, api_row.state);
}

/// The audit trail is newest first and bounded, so a caller cannot ask for
/// the whole history by accident.
#[test]
fn the_audit_trail_is_newest_first_and_bounded() {
    let (_dir, store) = store();
    for n in 1..=10 {
        store
            .record(
                &id(&format!("c{n}")),
                &api(),
                crate::control::tests::tester(),
                "a change",
                UnixSeconds::new(100 + n),
            )
            .unwrap();
    }

    let rows = store.audit(UnixSeconds::new(0), 3).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].received_at, UnixSeconds::new(110));
    assert_eq!(rows[2].received_at, UnixSeconds::new(108));

    // And `since` is a floor on the time.
    let recent = store.audit(UnixSeconds::new(108), 100).unwrap();
    assert_eq!(recent.len(), 3);
}

/// A row written by a version that knew more is a refusal, not a guess. An
/// audit trail that quietly reads an unknown origin as something else is
/// worse than one that stops.
#[test]
fn a_row_this_build_cannot_read_is_an_error_rather_than_a_guess() {
    let (dir, store) = store();
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(100),
        )
        .unwrap();

    // What a newer build might have written.
    store
        .lock_for_tests()
        .execute(
            "UPDATE commands SET origin = 'from-the-future' WHERE id = 'c1'",
            [],
        )
        .unwrap();

    let error = store.get(&id("c1")).expect_err("an unknown origin");
    assert!(error.to_string().contains("from-the-future"), "{error}");
    assert!(store.audit(UnixSeconds::new(0), 100).is_err());
    let _ = dir;
}

/// A row a newer build wrote is not walked past. Naming the states this
/// build calls unfinished would skip it silently and leave half-done work
/// on the disk; asking for everything that is not finished sends it to the
/// decoder, which refuses it.
#[test]
fn a_state_this_build_does_not_know_is_not_treated_as_finished() {
    let (_dir, store) = store();
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(100),
        )
        .unwrap();
    store
        .lock_for_tests()
        .execute(
            "UPDATE commands SET state = 'half-activated' WHERE id = 'c1'",
            [],
        )
        .unwrap();

    let error = store
        .unfinished()
        .expect_err("a state this build cannot read");
    assert!(error.to_string().contains("half-activated"), "{error}");
}

/// An audit limit is bounded. A `usize` reaching SQLite as a negative
/// number meant no limit at all, which read the whole history while holding
/// the writer's lock.
#[test]
fn the_audit_limit_cannot_become_no_limit() {
    let (_dir, store) = store();
    for n in 1..=20 {
        store
            .record(
                &id(&format!("c{n}")),
                &api(),
                crate::control::tests::tester(),
                "a change",
                UnixSeconds::new(100),
            )
            .unwrap();
    }

    assert!(
        store.audit(UnixSeconds::new(0), 0).unwrap().is_empty(),
        "zero is zero rows"
    );
    assert_eq!(store.audit(UnixSeconds::new(0), 5).unwrap().len(), 5);
    // The value that used to arrive as -1, meaning everything.
    assert_eq!(
        store.audit(UnixSeconds::new(0), usize::MAX).unwrap().len(),
        20
    );
}

/// Text a submitter chose is bounded rather than trusted.
#[test]
fn a_summary_and_a_reason_are_cut_rather_than_stored_whole() {
    let (_dir, store) = store();
    let huge = "x".repeat(MAX_TEXT * 3);
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            &huge,
            UnixSeconds::new(100),
        )
        .unwrap();
    store
        .set_state(
            &id("c1"),
            CommandState::Failed,
            Some(&huge),
            UnixSeconds::new(101),
        )
        .unwrap();

    let recorded = store.get(&id("c1")).unwrap().unwrap();
    assert_eq!(recorded.summary.len(), MAX_TEXT);
    assert_eq!(recorded.problem.unwrap().len(), MAX_TEXT);
}

/// Cutting happens on a character boundary, so a long name in another
/// script does not become invalid text.
#[test]
fn cutting_text_does_not_split_a_character() {
    let text = "\u{4e2d}".repeat(MAX_TEXT);
    let cut = truncated(&text, MAX_TEXT);
    assert!(cut.len() <= MAX_TEXT);
    assert!(text.starts_with(&cut), "it cut somewhere else");
}

/// What was staged is bounded too, so a bug upstream cannot fill the
/// database through one column.
#[test]
fn what_was_staged_is_bounded() {
    let (_dir, store) = store();
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(100),
        )
        .unwrap();

    let huge = vec![0u8; MAX_GENERATION_BYTES + 1];
    let error = store.stage(&id("c1"), &huge).expect_err("too large");
    assert!(error.to_string().contains("over the"), "{error}");

    // And the command did not move.
    assert_eq!(
        store.get(&id("c1")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A record is written once: a second stage of the same command is refused and keeps the first
/// record, and a command that is not there is refused too.
#[test]
fn a_record_is_written_once() {
    let (_dir, store) = store();
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(100),
        )
        .unwrap();
    store.stage(&id("c1"), b"the first").unwrap();
    let refused = store
        .stage(&id("c1"), b"the second")
        .expect_err("staged twice");
    assert!(refused.to_string().contains("written once"), "{refused}");
    let recorded = store.get(&id("c1")).unwrap().unwrap();
    assert_eq!(recorded.generation.as_deref(), Some(&b"the first"[..]));
    assert!(store.stage(&id("nothing"), b"a record").is_err());

    // A command that was refused is never staged, though it holds no record.
    store
        .record(
            &id("c2"),
            &api(),
            crate::control::tests::tester(),
            "a refused change",
            UnixSeconds::new(100),
        )
        .unwrap();
    store
        .set_state(
            &id("c2"),
            CommandState::Failed,
            Some("stale"),
            UnixSeconds::new(101),
        )
        .unwrap();
    assert!(store.stage(&id("c2"), b"a record").is_err());
    let refused = store.get(&id("c2")).unwrap().unwrap();
    assert_eq!(refused.state, CommandState::Failed);
    assert_eq!(refused.generation, None);
}

/// Two threads recording at once get two revisions, not one twice.
///
/// One store, so one mutex and one connection. The number comes from the
/// table inside the same transaction as the insert, and the lock is what
/// makes the read and the write one step.
#[test]
fn two_threads_recording_at_once_get_different_revisions() {
    let (_dir, store) = store();
    let writers = 16;

    std::thread::scope(|scope| {
        for n in 0..writers {
            let store = &store;
            scope.spawn(move || {
                store
                    .record(
                        &id(&format!("c{n}")),
                        &api(),
                        crate::control::tests::tester(),
                        "a change",
                        UnixSeconds::new(100),
                    )
                    .expect("recording failed under contention");
            });
        }
    });

    let mut revisions: Vec<Revision> = store
        .audit(UnixSeconds::new(0), 100)
        .unwrap()
        .into_iter()
        .filter_map(|recorded| recorded.revision)
        .collect();
    revisions.sort_unstable();
    assert_eq!(
        revisions,
        (1..=writers as u64).collect::<Vec<_>>(),
        "two commands shared a revision, or one was skipped"
    );
}

/// A panic while a command is being recorded does not stop the next one.
///
/// The lock is taken back rather than propagated: the database is not
/// damaged by a panic elsewhere, and refusing every later write would turn
/// one panic into a server that cannot record anything. The half-finished
/// transaction is rolled back as its guard unwinds.
#[test]
fn a_panic_while_recording_does_not_poison_the_store() {
    let (_dir, store) = store();
    store
        .record(
            &id("c1"),
            &api(),
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(100),
        )
        .unwrap();

    let panicked = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let _guard = store.lock();
                panic!("something went wrong holding the lock");
            })
            .join()
    });
    assert!(panicked.is_err(), "the thread did not panic");

    // The store still works, and the revision counter is where it was.
    let outcome = store
        .record(
            &id("c2"),
            &api(),
            crate::control::tests::tester(),
            "another",
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(revision(outcome), 2);
    assert_eq!(store.audit(UnixSeconds::new(0), 100).unwrap().len(), 2);
}

/// Moving a command that is not there is an error rather than a silent
/// nothing, because the caller believed it had recorded one.
#[test]
fn setting_the_state_of_a_command_that_is_not_there_is_an_error() {
    let (_dir, store) = store();
    let error = store
        .set_state(
            &id("never-recorded"),
            CommandState::Activated,
            None,
            UnixSeconds::new(100),
        )
        .expect_err("there is no such command");
    assert!(error.to_string().contains("no such command"), "{error}");
}

/// The database survives being closed and opened, which is the whole point
/// of it, and the revision counter carries on from where it was.
#[test]
fn everything_is_still_there_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        store
            .record(
                &id("c1"),
                &api(),
                crate::control::tests::tester(),
                "a change",
                UnixSeconds::new(100),
            )
            .unwrap();
        store.stage(&id("c1"), b"what was staged").unwrap();
    }

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let recorded = store.get(&id("c1")).unwrap().unwrap();
    assert_eq!(recorded.state, CommandState::Staged);
    assert_eq!(recorded.revision, Some(Revision::new(1)));
    assert_eq!(
        recorded.generation.as_deref(),
        Some(b"what was staged".as_slice()),
        "a restart cannot finish a staged command without what was staged"
    );

    let next = revision(
        store
            .record(
                &id("c2"),
                &api(),
                crate::control::tests::tester(),
                "another",
                UnixSeconds::new(200),
            )
            .unwrap(),
    );
    assert_eq!(next, 2, "the revision counter restarted");
}

/// Migration 5 records each journal that the ledger saw before as in place, with base 0 and no
/// zone, whichever of the three tables holds its id. It keeps every command. The rows take the
/// order of their ids, and a journal recorded after them takes the next number.
#[test]
fn migration_5_records_the_journals_it_finds_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..4]).unwrap();
    // 03 has a place and a highest sequence, as `finish_in_journals` writes them. 04 has a
    // place and nothing else, as a hand edit leaves it.
    connection
        .execute_batch(
            "INSERT INTO commands (id, origin, summary, state, received_at)
                   VALUES ('u1', 'filesystem', 'one', 'received', 70);
                 INSERT INTO journal_places (command, journal, sequence)
                   VALUES ('u1', x'03030303030303030303030303030303', 3);
                 INSERT INTO journal_places (command, journal, sequence)
                   VALUES ('u1', x'04040404040404040404040404040404', 1);
                 INSERT INTO journal_highest (journal, sequence)
                   VALUES (x'01010101010101010101010101010101', 9);
                 INSERT INTO journal_highest (journal, sequence)
                   VALUES (x'03030303030303030303030303030303', 3);
                 INSERT INTO journal_first_revision (journal, revision)
                   VALUES (x'02020202020202020202020202020202', 1);",
        )
        .unwrap();
    drop(connection);

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let connection = store.lock_for_tests();
    let mut statement = connection
        .prepare(
            "SELECT recorded, journal, zone, base, base_checksum, remake, in_place
                 FROM journals ORDER BY recorded",
        )
        .unwrap();
    #[allow(clippy::type_complexity)]
    let rows: Vec<(i64, Vec<u8>, Option<String>, i64, Vec<u8>, bool, bool)> = statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let expected: Vec<_> = [1u8, 2, 3, 4]
        .into_iter()
        .zip(1i64..)
        .map(|(last, number)| (number, vec![last; 16], None, 0, vec![0; 32], false, true))
        .collect();
    assert_eq!(rows, expected);
    drop(statement);
    connection
        .execute(
            "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (zeroblob(16), 'a-test', 0, zeroblob(32), 0, 0)",
            [],
        )
        .unwrap();
    let next: i64 = connection
        .query_row("SELECT MAX(recorded) FROM journals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(next, 5, "a new journal takes the next number");
    drop(connection);
    let row = store.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.summary, "one", "the command stayed");
    let places: i64 = store
        .lock_for_tests()
        .query_row("SELECT COUNT(*) FROM journal_places", [], |row| row.get(0))
        .unwrap();
    assert_eq!(places, 2, "the places stayed");
}

/// The tables refuse a bad row on their own, so a later writer cannot record one. Each table
/// first takes a good row, so that a refusal is the rule and not a missing table.
#[test]
fn the_tables_of_migration_5_hold_their_own_rules() {
    let (_dir, store) = store();
    let connection = store.lock_for_tests();
    connection
        .execute(
            "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES ('u1', 'filesystem', 'one', 'received', 1)",
            [],
        )
        .unwrap();
    let id = |last: u8| format!("x'{}'", format!("{last:02x}").repeat(16));
    let journal = |last: u8, tail: &str| {
        format!(
            "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES ({}, {tail})",
            id(last)
        )
    };
    // A link out of `replaces` and into `journal`, with the remake flag of `journal`.
    let link = |journal: &str, remake: u8, replaces: &str, point: i64| {
        format!("INSERT INTO journal_links VALUES ({journal}, {remake}, {replaces}, {point})")
    };
    let good = [
        journal(1, "'a-test', 0, zeroblob(32), 0, 1"),
        // 2 is a cut of 1 at 5, which keeps the base of 1, and 3 a remake of 2.
        journal(2, "'a-test', 0, zeroblob(32), 0, 0"),
        journal(3, "'a-test', 0, zeroblob(32), 1, 0"),
        journal(4, "'a-test', 0, zeroblob(32), 0, 0"),
        journal(6, "'a-test', 0, zeroblob(32), 1, 0"),
        "INSERT INTO command_zones VALUES ('u1', 'a-test')".to_string(),
        link(&id(2), 0, &id(1), 5),
        link(&id(3), 1, &id(2), 0),
    ];
    for statement in &good {
        connection.execute(statement, []).expect(statement);
    }
    let bad = [
        // A second link out of 1, and a second link into 2.
        link(&id(4), 0, &id(1), 5),
        link(&id(2), 0, &id(5), 5),
        // A link into a journal that has no row, and one whose flag is not its journal's.
        link(&id(7), 0, &id(5), 1),
        link(&id(4), 1, &id(5), 0),
        link(&id(6), 0, &id(5), 0),
        // A remake with a point, a link to itself, a negative point, and ids out of shape.
        link(&id(6), 1, &id(5), 1),
        link(&id(4), 0, &id(4), 1),
        link(&id(4), 0, &id(5), -1),
        link(&id(4), 0, "zeroblob(16)", 0),
        link(&id(4), 0, "x'0101'", 1),
        link("x'0404'", 0, &id(5), 1),
        link(&id(4), 2, &id(5), 0),
        // The journals: an id recorded before, with either flag.
        journal(1, "'a-test', 0, zeroblob(32), 0, 1"),
        journal(1, "'a-test', 0, zeroblob(32), 1, 1"),
        journal(9, "'', 0, zeroblob(32), 0, 1"),
        journal(9, "'a-test', -1, zeroblob(32), 0, 1"),
        journal(9, "'a-test', 0, zeroblob(31), 0, 1"),
        journal(9, "'a-test', 0, zeroblob(32), 2, 1"),
        journal(9, "'a-test', 0, zeroblob(32), 0, 2"),
        "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
             VALUES (x'0101', 'a-test', 0, zeroblob(32), 0, 1)"
            .to_string(),
        // A writer that leaves out `in_place`, `remake`, `base` or `base_checksum` fails.
        format!(
            "INSERT INTO journals (journal, zone, base, base_checksum, remake)
                 VALUES ({}, 'a-test', 0, zeroblob(32), 0)",
            id(9)
        ),
        format!(
            "INSERT INTO journals (journal, zone, base, base_checksum, in_place)
                 VALUES ({}, 'a-test', 0, zeroblob(32), 0)",
            id(9)
        ),
        format!(
            "INSERT INTO journals (journal, zone, base_checksum, remake, in_place)
                 VALUES ({}, 'a-test', zeroblob(32), 0, 0)",
            id(9)
        ),
        format!(
            "INSERT INTO journals (journal, zone, base, remake, in_place)
                 VALUES ({}, 'a-test', 0, 0, 0)",
            id(9)
        ),
        // The zones of a command.
        "INSERT INTO command_zones VALUES ('u1', '')".to_string(),
        "INSERT INTO command_zones VALUES ('u1', NULL)".to_string(),
        "INSERT INTO command_zones VALUES ('u1', 'a-test')".to_string(),
        "INSERT INTO command_zones VALUES ('nobody', 'a-test')".to_string(),
        // The row of a journal that a link goes into stays while the link does.
        format!("DELETE FROM journals WHERE journal = {}", id(3)),
    ];
    for statement in &bad {
        assert!(connection.execute(statement, []).is_err(), "{statement}");
    }
}

/// The zones of a command go in with its row, and go with it. A repeated identifier writes
/// none. An empty list and an empty name write nothing at all.
#[test]
fn a_command_records_its_zones_with_its_row() {
    let (_dir, store) = store();
    let update = ChangeOrigin::DynamicUpdate {
        zone: "home-arpa".into(),
    };
    let zones = ["b-test", "a-test", "a-test"];
    store
        .record_without_revision(
            &id("u1"),
            &update,
            crate::control::tests::tester(),
            "update",
            &zones,
            UnixSeconds::new(100),
        )
        .unwrap();
    assert_eq!(store.zones_of(&id("u1")).unwrap(), ["a-test", "b-test"]);
    store
        .record_without_revision(
            &id("u1"),
            &update,
            crate::control::tests::tester(),
            "update",
            &["c-test"],
            UnixSeconds::new(110),
        )
        .unwrap();
    assert_eq!(store.zones_of(&id("u1")).unwrap(), ["a-test", "b-test"]);

    for zones in [&["a-test", ""][..], &[][..]] {
        assert!(matches!(
            store.record_without_revision(
                &id("u2"),
                &update,
                crate::control::tests::tester(),
                "update",
                zones,
                UnixSeconds::new(120)
            ),
            Err(StoreError::Refused { .. })
        ));
        assert!(store.get(&id("u2")).unwrap().is_none(), "the row stayed");
    }

    store
        .lock_for_tests()
        .execute("DELETE FROM commands WHERE id = 'u1'", [])
        .unwrap();
    assert!(store.zones_of(&id("u1")).unwrap().is_empty());
}

/// The zones of a command land with its row: where they cannot be written, the row is gone
/// too.
#[test]
fn the_zones_of_a_command_land_with_its_row() {
    let (_dir, store) = store();
    store
        .lock_for_tests()
        .execute("ALTER TABLE command_zones RENAME TO command_zones_gone", [])
        .unwrap();
    let update = ChangeOrigin::DynamicUpdate {
        zone: "a-test".into(),
    };
    assert!(matches!(
        store.record_without_revision(
            &id("u1"),
            &update,
            crate::control::tests::tester(),
            "update",
            &["a-test"],
            UnixSeconds::new(100)
        ),
        Err(StoreError::Failed { .. })
    ));
    assert!(store.get(&id("u1")).unwrap().is_none(), "the row stayed");
}

/// A sync of a catalog zone makes a revision, so a row with no revision refuses it, and writes
/// nothing. The control: the same row from the API is recorded.
#[test]
fn a_sync_of_a_catalog_is_never_recorded_without_a_revision() {
    let (_dir, store) = store();
    let synced = ChangeOrigin::Catalog {
        zone: "catalog-test".into(),
    };
    let error = store
        .record_without_revision(
            &id("sync-1"),
            &synced,
            crate::control::tests::tester(),
            "sync",
            &["a-test"],
            UnixSeconds::new(100),
        )
        .expect_err("a sync makes a revision");
    assert!(error.to_string().contains("makes a revision"), "{error}");
    assert!(
        store.get(&id("sync-1")).unwrap().is_none(),
        "the row stayed"
    );
    let api = ChangeOrigin::Api {
        user: "operator".into(),
    };
    store
        .record_without_revision(
            &id("api-1"),
            &api,
            crate::control::tests::tester(),
            "edit",
            &["a-test"],
            UnixSeconds::new(100),
        )
        .expect("the control is recorded");
    assert!(store.get(&id("api-1")).unwrap().is_some());
}

/// A journal is recorded out of place with its zone, header and first revision, then in
/// place. A second record of the id and a place for an id that is not there are refused.
#[test]
fn a_journal_is_recorded_before_it_is_in_place() {
    let (_dir, store) = store();
    store
        .record_journal([1; 16], "a-test", 7, [9; 32], Revision::new(3))
        .unwrap();
    assert_eq!(
        store.journal([1; 16]).unwrap().unwrap(),
        JournalRow {
            zone: Some("a-test".into()),
            base: 7,
            base_checksum: [9; 32],
            remake: false,
            in_place: false,
            freeze_read: None,
        }
    );
    assert_eq!(
        store.first_revision([1; 16]).unwrap(),
        Some(Revision::new(3))
    );
    store.record_in_place([1; 16]).unwrap();
    store.record_in_place([1; 16]).unwrap();
    assert!(store.journal([1; 16]).unwrap().unwrap().in_place);

    let refused = |result: Result<(), StoreError>| {
        assert!(
            matches!(result, Err(StoreError::Refused { .. })),
            "{result:?}"
        );
    };
    refused(store.record_journal([1; 16], "b-test", 0, [0; 32], Revision::new(5)));
    refused(store.record_in_place([2; 16]));
    refused(store.record_journal([3; 16], "", 0, [0; 32], Revision::new(1)));
    refused(store.record_journal([3; 16], "a-test", u64::MAX, [0; 32], Revision::new(1)));
    assert!(store.journal([3; 16]).unwrap().is_none());
    assert_eq!(store.first_revision([3; 16]).unwrap(), None);
    // The refusal of the second record kept the first row whole.
    assert_eq!(
        store.first_revision([1; 16]).unwrap(),
        Some(Revision::new(3))
    );
    assert_eq!(
        store.journal([1; 16]).unwrap().unwrap().zone.as_deref(),
        Some("a-test")
    );
}

/// The row of a journal and its first revision land together: where the second write fails,
/// the first is gone too.
#[test]
fn the_row_of_a_journal_and_its_first_revision_land_together() {
    let (_dir, store) = store();
    store
        .lock_for_tests()
        .execute(
            "ALTER TABLE journal_first_revision RENAME TO journal_first_revision_gone",
            [],
        )
        .unwrap();
    assert!(matches!(
        store.record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(1)),
        Err(StoreError::Failed { .. })
    ));
    assert_eq!(store.journal([1; 16]).unwrap(), None);
}

/// `journal` reads each flag from its own column.
#[test]
fn a_journal_reads_its_remake_and_its_place_apart() {
    let (_dir, store) = store();
    store
        .lock_for_tests()
        .execute(
            "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (x'01010101010101010101010101010101', 'a-test', 0, zeroblob(32), 1, 0)",
            [],
        )
        .unwrap();
    let row = store.journal([1; 16]).unwrap().unwrap();
    assert_eq!((row.remake, row.in_place), (true, false));
}

/// The journals come back in the order they were recorded, and a number does not come back
/// after a row goes.
#[test]
fn journals_keep_the_order_they_were_recorded_in() {
    let (_dir, store) = store();
    for last in [9u8, 2, 5] {
        store
            .record_journal([last; 16], "a-test", 0, [0; 32], Revision::new(1))
            .unwrap();
    }
    let recorded = |store: &ControlStore| -> Vec<i64> {
        let connection = store.lock_for_tests();
        let mut statement = connection
            .prepare("SELECT recorded FROM journals ORDER BY recorded")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(recorded(&store), [1, 2, 3]);
    store
        .lock_for_tests()
        .execute("DELETE FROM journals WHERE recorded = 3", [])
        .unwrap();
    store
        .record_journal([7; 16], "a-test", 0, [0; 32], Revision::new(1))
        .unwrap();
    assert_eq!(recorded(&store), [1, 2, 4], "a number came back");
}

/// Every row of the three tables of journals, each column quoted, in a fixed order, to compare
/// a ledger before and after a refused write.
fn journal_tables(store: &ControlStore) -> Vec<String> {
    let connection = store.lock_for_tests();
    let mut rows = Vec::new();
    for query in [
        "SELECT quote(recorded) || '|' || quote(journal) || '|' || quote(zone) || '|' ||
                    quote(base) || '|' || quote(base_checksum) || '|' || quote(remake) || '|' ||
                    quote(in_place)
             FROM journals ORDER BY recorded",
        "SELECT quote(journal) || '|' || quote(remake) || '|' || quote(replaces) || '|' ||
                    quote(point)
             FROM journal_links ORDER BY journal",
        "SELECT quote(journal) || '|' || quote(revision) FROM journal_first_revision
             ORDER BY journal",
    ] {
        let mut statement = connection.prepare(query).unwrap();
        let found = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap);
        rows.extend(found);
    }
    rows
}

/// Migration 19 gives each journal of an older ledger no reading of its freeze state:
/// a first journal, a cut and a remake, written at migration 18 as an older build wrote them,
/// each read `None` after the open, and their links stay. The control: a remake recorded after
/// the open reads what its writer stated.
#[test]
fn migration_19_gives_each_journal_of_an_older_ledger_no_reading() {
    let dir = tempfile::tempdir().unwrap();
    let connection = open(&dir.path().join(FILE), Durability::Flush, &MIGRATIONS[..18]).unwrap();
    connection
        .execute_batch(
            "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'01010101010101010101010101010101', 'a-test', 0, zeroblob(32), 0, 1),
                          (x'02020202020202020202020202020202', 'a-test', 0, zeroblob(32), 0, 1),
                          (x'03030303030303030303030303030303', 'a-test', 0, zeroblob(32), 1, 1);
                 INSERT INTO journal_links (journal, remake, replaces, point)
                   VALUES (x'02020202020202020202020202020202', 0,
                           x'01010101010101010101010101010101', 4),
                          (x'03030303030303030303030303030303', 1,
                           x'02020202020202020202020202020202', 0);",
        )
        .unwrap();
    drop(connection);
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    for journal in [[1; 16], [2; 16], [3; 16]] {
        assert_eq!(store.journal(journal).unwrap().unwrap().freeze_read, None);
    }
    assert_eq!(
        store.replacement([2; 16]).unwrap(),
        Some(Replacement::Cut {
            from: [1; 16],
            at: 4
        })
    );
    assert_eq!(
        store.replacement([3; 16]).unwrap(),
        Some(Replacement::Remake {
            from: Some([2; 16])
        })
    );
    store
        .record_replacement(
            [4; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            Replacement::Remake {
                from: Some([3; 16]),
            },
            FreezeRead::Held,
        )
        .unwrap();
    assert_eq!(
        store.journal([4; 16]).unwrap().unwrap().freeze_read,
        Some(FreezeRead::Held)
    );
}

/// Each reading of a cut and of a remake is kept as its writer states it, in the words of the
/// column, and comes back as it went in. A first journal holds none.
#[test]
fn each_reading_of_a_replacement_is_kept_as_written() {
    let (_dir, store) = store();
    store
        .record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(1))
        .unwrap();
    let readings = [
        (FreezeRead::Read, "read"),
        (FreezeRead::Unread, "unread"),
        (FreezeRead::Held, "held"),
    ];
    let mut last = [1u8; 16];
    for (at, (reading, text)) in readings.into_iter().enumerate() {
        for remake in [false, true] {
            let journal = [u8::try_from(10 + at * 2 + usize::from(remake)).unwrap(); 16];
            let replacement = match remake {
                true => Replacement::Remake { from: Some(last) },
                false => Replacement::Cut { from: last, at: 0 },
            };
            store
                .record_replacement(
                    journal,
                    "a-test",
                    0,
                    [0; 32],
                    Revision::new(1),
                    replacement,
                    reading,
                )
                .unwrap();
            assert_eq!(
                store.journal(journal).unwrap().unwrap().freeze_read,
                Some(reading)
            );
            let column: String = store
                .lock_for_tests()
                .query_row(
                    "SELECT freeze_read FROM journals WHERE journal = ?1",
                    params![journal.as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(column, text);
            last = journal;
        }
    }
    assert_eq!(store.journal([1; 16]).unwrap().unwrap().freeze_read, None);
}

/// The ledger refuses a reading that it does not know. The control: a reading that it knows
/// is taken, and so is none, which a first journal holds.
#[test]
fn the_ledger_refuses_a_reading_that_it_does_not_know() {
    let (_dir, store) = store();
    store
        .record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(1))
        .unwrap();
    let set = |text: Option<&str>| {
        store.lock_for_tests().execute(
            "UPDATE journals SET freeze_read = ?1 WHERE journal = ?2",
            params![text, [1u8; 16].as_slice()],
        )
    };
    assert!(set(Some("maybe")).is_err());
    assert!(set(Some("Read")).is_err());
    assert_eq!(set(Some("read")).unwrap(), 1);
    assert_eq!(
        store.journal([1; 16]).unwrap().unwrap().freeze_read,
        Some(FreezeRead::Read)
    );
    assert_eq!(set(None).unwrap(), 1);
    assert_eq!(store.journal([1; 16]).unwrap().unwrap().freeze_read, None);
}

/// A ledger of migration 4 with one journal, `[9; 16]`, that the migration records with no
/// zone.
fn ledger_with_a_journal_before_migration_5() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let connection = open(&dir.path().join(FILE), Durability::Flush, &MIGRATIONS[..4]).unwrap();
    connection
        .execute(
            "INSERT INTO journal_highest (journal, sequence)
                 VALUES (x'09090909090909090909090909090909', 4)",
            [],
        )
        .unwrap();
    drop(connection);
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

/// A journal command records its audit row in the transaction of its journal and link:
/// `activated`, so it waits for nothing, finished when it ran, naming the zone, and
/// in the audit. A link that the ledger refuses writes no row and no journal. An identifier
/// recorded already, and the origin of a dynamic update, are refused with nothing written.
#[test]
fn a_journal_command_records_its_row_with_its_journal() {
    let (_dir, store) = store();
    store
        .record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(1))
        .unwrap();
    let origin = api();
    let command = |name| JournalCommand {
        id: name,
        origin: &origin,
        by: crate::control::tests::tester(),
        summary: "zone journal remake a-test",
        now: UnixSeconds::new(400),
    };
    let remake = Replacement::Remake {
        from: Some([1; 16]),
    };
    let first = id("remake-1");
    store
        .record_journal_command(
            &command(&first),
            [2; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            remake,
            FreezeRead::Unread,
        )
        .unwrap();
    let row = store.get(&first).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(row.revision, None);
    assert_eq!(
        (row.received_at, row.finished_at),
        (UnixSeconds::new(400), Some(UnixSeconds::new(400)))
    );
    assert_eq!(row.summary, "zone journal remake a-test");
    assert_eq!(row.origin, api());
    assert_eq!(store.zones_of(&first).unwrap(), vec!["a-test".to_string()]);
    let audit = store.audit(UnixSeconds::new(0), 10).unwrap();
    assert!(audit.iter().any(|row| row.id == first), "{audit:?}");
    assert_eq!(store.successor([1; 16]).unwrap(), Some([2; 16]));
    assert!(store.unfinished().unwrap().is_empty());

    // A second link out of journal 1 is refused, and its row goes with it.
    let refused = id("remake-2");
    store
        .record_journal_command(
            &command(&refused),
            [3; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            remake,
            FreezeRead::Unread,
        )
        .expect_err("journal 1 is replaced already");
    assert!(store.get(&refused).unwrap().is_none());
    assert!(store.journal([3; 16]).unwrap().is_none());

    // The identifier of the first run is refused, with no journal written.
    let again = Replacement::Remake {
        from: Some([2; 16]),
    };
    let error = store
        .record_journal_command(
            &command(&first),
            [4; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            again,
            FreezeRead::Unread,
        )
        .expect_err("the identifier is recorded already");
    assert!(error.to_string().contains("recorded already"), "{error}");
    assert!(store.journal([4; 16]).unwrap().is_none());
    assert_eq!(store.successor([2; 16]).unwrap(), None);

    // A journal command is no writer that the server runs for itself: neither an update, nor a
    // move of the serial witness, nor an expiry sweep, nor a sync of a catalog zone.
    let origins = [
        ChangeOrigin::DynamicUpdate {
            zone: "a-test".into(),
        },
        ChangeOrigin::Witness {
            zone: "a-test".into(),
        },
        ChangeOrigin::Expiry {
            zone: "a-test".into(),
        },
        ChangeOrigin::Catalog {
            zone: "a-test".into(),
        },
        ChangeOrigin::Signing {
            zone: "a-test".into(),
        },
    ];
    for origin in &origins {
        let hidden = id(&format!("remake-{}", origin.label()));
        let error = store
            .record_journal_command(
                &JournalCommand {
                    id: &hidden,
                    origin,
                    by: crate::control::tests::tester(),
                    summary: "zone journal remake a-test",
                    now: UnixSeconds::new(400),
                },
                [5; 16],
                "a-test",
                0,
                [0; 32],
                Revision::new(1),
                again,
                FreezeRead::Unread,
            )
            .expect_err("a journal command is no writer of the server");
        assert!(
            error.to_string().contains("the server writes for itself"),
            "{error}"
        );
        assert!(error.to_string().contains("no expiry sweep"), "{error}");
        assert!(store.get(&hidden).unwrap().is_none());
        assert!(store.journal([5; 16]).unwrap().is_none());
    }
}

/// A cut, a remake of the cut, and a remake with no journal to replace record their journals
/// and links, and the two reads give each link from either end.
#[test]
fn a_cut_and_a_remake_record_their_links() {
    let (_dir, store) = store();
    store
        .record_journal([1; 16], "a-test", 3, [3; 32], Revision::new(1))
        .unwrap();
    let cut = Replacement::Cut {
        from: [1; 16],
        at: 6,
    };
    store
        .record_replacement(
            [2; 16],
            "a-test",
            3,
            [3; 32],
            Revision::new(2),
            cut,
            FreezeRead::Unread,
        )
        .unwrap();
    let remake = Replacement::Remake {
        from: Some([2; 16]),
    };
    store
        .record_replacement(
            [3; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(2),
            remake,
            FreezeRead::Unread,
        )
        .unwrap();
    let alone = Replacement::Remake { from: None };
    store
        .record_replacement(
            [4; 16],
            "b-test",
            0,
            [0; 32],
            Revision::new(3),
            alone,
            FreezeRead::Unread,
        )
        .unwrap();

    assert_eq!(store.replacement([1; 16]).unwrap(), None);
    assert_eq!(store.replacement([2; 16]).unwrap(), Some(cut));
    assert_eq!(store.replacement([3; 16]).unwrap(), Some(remake));
    assert_eq!(store.replacement([4; 16]).unwrap(), Some(alone));
    assert_eq!(store.replacement([5; 16]).unwrap(), None);
    assert_eq!(store.successor([1; 16]).unwrap(), Some([2; 16]));
    assert_eq!(store.successor([2; 16]).unwrap(), Some([3; 16]));
    assert_eq!(store.successor([3; 16]).unwrap(), None);
    assert_eq!(store.successor([4; 16]).unwrap(), None);

    let row = store.journal([2; 16]).unwrap().unwrap();
    assert_eq!(
        (row.base, row.base_checksum, row.remake, row.in_place),
        (3, [3; 32], false, false)
    );
    assert!(store.journal([3; 16]).unwrap().unwrap().remake);
    assert_eq!(
        store.first_revision([3; 16]).unwrap(),
        Some(Revision::new(2))
    );
    assert_eq!(
        store.first_revision([4; 16]).unwrap(),
        Some(Revision::new(3))
    );
}

/// A prune raises the base of a journal in place, up alone: the ledger takes a higher base,
/// and the same base with its checksum again as no change. It refuses a lower base, the same
/// base with another checksum, a journal not in place and a journal it does not record, and
/// each refusal writes nothing.
#[test]
fn a_pruned_base_moves_up_alone() {
    let (_dir, store) = store();
    store
        .record_journal([1; 16], "a-test", 3, [3; 32], Revision::new(1))
        .unwrap();
    let refused = |result: Result<(), StoreError>| {
        assert!(
            matches!(result, Err(StoreError::Refused { .. })),
            "{result:?}"
        );
    };
    refused(store.record_pruned_base([1; 16], 7, [7; 32]));
    store.record_in_place([1; 16]).unwrap();
    store.record_pruned_base([1; 16], 7, [7; 32]).unwrap();
    store.record_pruned_base([1; 16], 7, [7; 32]).unwrap();
    let before = journal_tables(&store);
    refused(store.record_pruned_base([1; 16], 5, [5; 32]));
    refused(store.record_pruned_base([1; 16], 7, [8; 32]));
    refused(store.record_pruned_base([2; 16], 9, [9; 32]));
    refused(store.record_pruned_base([1; 16], u64::MAX, [9; 32]));
    assert_eq!(journal_tables(&store), before);
    let row = store.journal([1; 16]).unwrap().unwrap();
    assert_eq!((row.base, row.base_checksum), (7, [7; 32]));

    // A journal that a cut replaced stays in place, and takes no base.
    let cut = Replacement::Cut {
        from: [1; 16],
        at: 9,
    };
    store
        .record_replacement(
            [3; 16],
            "a-test",
            7,
            [7; 32],
            Revision::new(2),
            cut,
            FreezeRead::Unread,
        )
        .unwrap();
    let before = journal_tables(&store);
    refused(store.record_pruned_base([1; 16], 8, [8; 32]));
    assert_eq!(journal_tables(&store), before);
}

/// A cut of a file whose base a prune raised, where a crash came before the ledger took it,
/// keeps the base of the file. The ledger raises the row of the journal it replaces to that
/// base in the same transaction. A cut below the base that the ledger records, and one above
/// the base of a journal that was never in place, are refused, with nothing written.
#[test]
fn a_cut_takes_the_base_of_a_pruned_file() {
    let (_dir, store) = store();
    store
        .record_journal([1; 16], "a-test", 3, [3; 32], Revision::new(1))
        .unwrap();
    store.record_in_place([1; 16]).unwrap();
    let cut = Replacement::Cut {
        from: [1; 16],
        at: 9,
    };
    store
        .record_replacement(
            [2; 16],
            "a-test",
            7,
            [7; 32],
            Revision::new(2),
            cut,
            FreezeRead::Unread,
        )
        .unwrap();
    for journal in [[1; 16], [2; 16]] {
        let row = store.journal(journal).unwrap().unwrap();
        assert_eq!((row.base, row.base_checksum), (7, [7; 32]));
    }

    store
        .record_journal([4; 16], "b-test", 5, [5; 32], Revision::new(1))
        .unwrap();
    let before = journal_tables(&store);
    let below = Replacement::Cut {
        from: [4; 16],
        at: 9,
    };
    let result = store.record_replacement(
        [5; 16],
        "b-test",
        4,
        [4; 32],
        Revision::new(2),
        below,
        FreezeRead::Unread,
    );
    assert!(
        matches!(result, Err(StoreError::Refused { .. })),
        "{result:?}"
    );
    // A higher base of a journal that was never in place is no file that a prune wrote.
    let unplaced = Replacement::Cut {
        from: [4; 16],
        at: 9,
    };
    let result = store.record_replacement(
        [5; 16],
        "b-test",
        6,
        [6; 32],
        Revision::new(2),
        unplaced,
        FreezeRead::Unread,
    );
    assert!(
        matches!(result, Err(StoreError::Refused { .. })),
        "{result:?}"
    );
    assert_eq!(journal_tables(&store), before);
}

/// The zones of the journals come once each, and a row from before migration 5 gives none.
#[test]
fn the_zones_of_the_journals_leave_out_a_row_with_no_zone() {
    let (_dir, store) = ledger_with_a_journal_before_migration_5();
    assert!(store.zones_with_journals().unwrap().is_empty());
    for (journal, zone) in [(1, "b-test"), (2, "a-test"), (3, "b-test")] {
        store
            .record_journal([journal; 16], zone, 0, [0; 32], Revision::new(1))
            .unwrap();
    }
    assert_eq!(store.zones_with_journals().unwrap(), ["a-test", "b-test"]);
}

/// Each refusal of a link writes nothing: not the journal, not its first revision, not the
/// link, and not the zone of a journal from before migration 5.
#[test]
fn a_link_that_breaks_a_rule_writes_nothing() {
    let (_dir, store) = ledger_with_a_journal_before_migration_5();
    store
        .record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(1))
        .unwrap();
    let remake = |from| Replacement::Remake { from: Some(from) };
    let cut = |from, at| Replacement::Cut { from, at };
    store
        .record_replacement(
            [2; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            remake([1; 16]),
            FreezeRead::Unread,
        )
        .unwrap();
    store
        .record_journal([5; 16], "b-test", 0, [0; 32], Revision::new(1))
        .unwrap();
    let before = journal_tables(&store);

    let refused = |result: Result<(), StoreError>| {
        assert!(
            matches!(result, Err(StoreError::Refused { .. })),
            "{result:?}"
        );
    };
    let record = |journal: u8, zone: &str, base: u64, checksum: [u8; 32], how: Replacement| {
        store.record_replacement(
            [journal; 16],
            zone,
            base,
            checksum,
            Revision::new(1),
            how,
            FreezeRead::Unread,
        )
    };
    // A second link out of 1.
    refused(record(3, "a-test", 0, [0; 32], remake([1; 16])));
    // A link into a journal recorded before, with a link or without one.
    refused(record(2, "a-test", 0, [0; 32], remake([5; 16])));
    refused(record(5, "b-test", 0, [0; 32], remake([2; 16])));
    // A link between two zones.
    refused(record(3, "b-test", 0, [0; 32], remake([2; 16])));
    // A link of a journal to itself, and to the id of zeros.
    refused(record(3, "a-test", 0, [0; 32], remake([3; 16])));
    refused(record(3, "a-test", 0, [0; 32], remake([0; 16])));
    refused(record(3, "a-test", 0, [0; 32], cut([0; 16], 1)));
    // A remake that keeps a base or a checksum.
    refused(record(3, "a-test", 1, [0; 32], remake([2; 16])));
    refused(record(3, "a-test", 0, [1; 32], remake([2; 16])));
    refused(record(
        3,
        "a-test",
        1,
        [0; 32],
        Replacement::Remake { from: None },
    ));
    // A cut that keeps the base of the journal it replaces with another checksum, or cuts
    // below its own base. A base below the recorded one is in the test of the pruned base.
    refused(record(3, "a-test", 0, [1; 32], cut([2; 16], 4)));
    refused(record(3, "a-test", 5, [0; 32], cut([7; 16], 4)));
    // Refusals that name the journal from before migration 5 leave it with no zone.
    refused(record(3, "a-test", 0, [1; 32], cut([9; 16], 4)));
    refused(record(3, "a-test", 0, [1; 32], remake([9; 16])));
    refused(record(1, "a-test", 0, [0; 32], remake([9; 16])));
    // Values outside the ledger.
    refused(record(3, "", 0, [0; 32], remake([2; 16])));
    refused(record(
        0,
        "a-test",
        0,
        [0; 32],
        Replacement::Remake { from: None },
    ));
    refused(record(3, "a-test", 0, [0; 32], cut([2; 16], u64::MAX)));
    refused(store.record_replacement(
        [3; 16],
        "a-test",
        0,
        [0; 32],
        Revision::new(0),
        remake([2; 16]),
        FreezeRead::Unread,
    ));
    assert_eq!(journal_tables(&store), before);
    assert_eq!(store.journal([9; 16]).unwrap().unwrap().zone, None);
}

/// A row before migration 5 names no zone, and takes the zone of the journal that replaces
/// it. A journal that the ledger never recorded gets no row, only the link names it, and it
/// cannot be recorded later.
#[test]
fn a_link_gives_its_zone_to_a_row_without_one() {
    let (_dir, store) = ledger_with_a_journal_before_migration_5();
    let cut = Replacement::Cut {
        from: [9; 16],
        at: 4,
    };
    store
        .record_replacement(
            [2; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            cut,
            FreezeRead::Unread,
        )
        .unwrap();
    let row = store.journal([9; 16]).unwrap().unwrap();
    assert_eq!((row.zone.as_deref(), row.in_place), (Some("a-test"), true));

    let unknown = Replacement::Remake {
        from: Some([7; 16]),
    };
    store
        .record_replacement(
            [3; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            unknown,
            FreezeRead::Unread,
        )
        .unwrap();
    assert_eq!(store.journal([7; 16]).unwrap(), None);
    assert_eq!(store.successor([7; 16]).unwrap(), Some([3; 16]));
    // A journal that a link names as replaced comes before its replacement, so it cannot be
    // recorded after it, in this zone or another.
    for zone in ["a-test", "b-test"] {
        assert!(matches!(
            store.record_journal([7; 16], zone, 0, [0; 32], Revision::new(1)),
            Err(StoreError::Refused { .. })
        ));
    }
    assert_eq!(store.journal([7; 16]).unwrap(), None);
    assert!(matches!(
        store.record_journal([0; 16], "a-test", 0, [0; 32], Revision::new(1)),
        Err(StoreError::Refused { .. })
    ));
}

/// The journal, its first revision, its link and the zone it gives land together: where the
/// last write fails, the others are gone too.
#[test]
fn a_replacement_lands_whole_or_not_at_all() {
    let (_dir, store) = ledger_with_a_journal_before_migration_5();
    store
        .lock_for_tests()
        .execute_batch(
            "CREATE TRIGGER no_link BEFORE INSERT ON journal_links
                 BEGIN SELECT RAISE(ABORT, 'no link'); END;",
        )
        .unwrap();
    let before = journal_tables(&store);
    let cut = Replacement::Cut {
        from: [9; 16],
        at: 4,
    };
    assert!(matches!(
        store.record_replacement(
            [2; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(1),
            cut,
            FreezeRead::Unread
        ),
        Err(StoreError::Failed { .. })
    ));
    assert_eq!(journal_tables(&store), before);
}

/// Record `journal` in place where `place` says so and the ledger holds it, and say whether the
/// ledger holds it.
fn seed_in_place(store: &ControlStore, journal: [u8; 16], place: bool) -> bool {
    let held = store.journal(journal).unwrap().is_some();
    if held && place {
        store.record_in_place(journal).unwrap();
    }
    held
}

/// A random walk of records and links over many ids and two zones. After every step, a link
/// goes from an older journal to a newer one of the same zone, at most one link leaves a
/// journal, a remake keeps no point, and a refused step was a refusal of the ledger that
/// changed nothing. A cut keeps at least the base of the journal it replaces. A prune raises
/// the base of any journal in place that nothing replaces, a remake too, so the walk
/// holds no rule of the base of a remake.
#[test]
fn links_keep_their_rules_over_any_order_of_writes() {
    let (_dir, store) = store();
    let mut seed: u64 = 0x5eed_1234_abcd_0001;
    let mut next = |bound: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % bound
    };
    // An id from 1 to 1,000. Half the links name a journal recorded before, so a second link
    // out of a journal comes up.
    let id = |number: u64| {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&(number + 1).to_be_bytes());
        id
    };
    let mut recorded: Vec<[u8; 16]> = Vec::new();
    for _ in 0..2_000 {
        let journal = id(next(1_000));
        let from = match recorded.len() {
            0 => id(next(1_000)),
            count if next(2) == 0 => recorded[usize::try_from(next(count as u64)).unwrap()],
            _ => id(next(1_000)),
        };
        let zone = ["a-test", "b-test"][usize::try_from(next(2)).unwrap()];
        let (base, checksum) = if next(4) == 0 {
            (1, [1; 32])
        } else {
            (0, [0; 32])
        };
        let step = next(5);
        // A prune of a journal recorded before, placed or not, replaced or not. The place is
        // set before the ledger is read, so the checks below see the prune alone.
        let pruned = step == 4 && seed_in_place(&store, from, next(2) == 0);
        let before = journal_tables(&store);
        let result = match step {
            4 if pruned => {
                let raised = 1 + next(3);
                let checksum = [u8::try_from(raised).unwrap(); 32];
                store.record_pruned_base(from, raised, checksum)
            }
            4 => Err(StoreError::refused(&"no journal to prune")),
            0 => store.record_journal(journal, zone, base, checksum, Revision::new(1)),
            1 => {
                let cut = Replacement::Cut { from, at: next(3) };
                store.record_replacement(
                    journal,
                    zone,
                    base,
                    checksum,
                    Revision::new(1),
                    cut,
                    FreezeRead::Unread,
                )
            }
            2 => {
                let remake = Replacement::Remake { from: Some(from) };
                store.record_replacement(
                    journal,
                    zone,
                    base,
                    checksum,
                    Revision::new(1),
                    remake,
                    FreezeRead::Unread,
                )
            }
            _ => {
                let remake = Replacement::Remake { from: None };
                store.record_replacement(
                    journal,
                    zone,
                    base,
                    checksum,
                    Revision::new(1),
                    remake,
                    FreezeRead::Unread,
                )
            }
        };
        match result {
            Ok(()) if step == 4 => {}
            Ok(()) => recorded.push(journal),
            Err(StoreError::Refused { .. }) => {
                assert_eq!(
                    journal_tables(&store),
                    before,
                    "a refusal changed the ledger"
                );
            }
            Err(error) => panic!("a rule fell to the schema, not the ledger: {error}"),
        }
        let connection = store.lock_for_tests();
        let broken: i64 = connection
            .query_row(
                "SELECT
                       (SELECT COUNT(*) FROM journal_links l
                          JOIN journals a ON a.journal = l.journal
                          JOIN journals b ON b.journal = l.replaces
                          WHERE a.zone IS NOT b.zone OR a.recorded <= b.recorded)
                     + (SELECT COUNT(*) FROM journal_links l
                          JOIN journals a ON a.journal = l.journal
                          WHERE a.remake <> l.remake OR (l.remake = 1 AND l.point <> 0))
                     + (SELECT COUNT(*) FROM (SELECT replaces FROM journal_links
                          GROUP BY replaces HAVING COUNT(*) > 1))
                     + (SELECT COUNT(*) FROM journal_links WHERE journal = replaces)
                     + (SELECT COUNT(*) FROM journal_links l
                          JOIN journals a ON a.journal = l.journal
                          JOIN journals b ON b.journal = l.replaces
                          WHERE l.remake = 0 AND (a.base < b.base OR (a.base = b.base
                            AND a.base_checksum <> b.base_checksum)))",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(broken, 0, "a rule of the links broke");
    }
    let links: i64 = store
        .lock_for_tests()
        .query_row("SELECT COUNT(*) FROM journal_links", [], |row| row.get(0))
        .unwrap();
    assert!(
        links > 200,
        "the walk recorded too few links to prove anything: {links}"
    );
}

/// `journals_of` gives the journals of the zone in the order of recording, the rows from
/// before migration 5, the journals that the header names, and the journals of another zone
/// that a link joins to them, each with its first revision and its link. A journal of another
/// zone with no link to the zone stays out.
#[test]
fn the_journals_of_a_zone_come_with_what_links_to_them() {
    let (_dir, store) = ledger_with_a_journal_before_migration_5();
    store
        .record_journal([1; 16], "a-test", 0, [0; 32], Revision::new(2))
        .unwrap();
    let cut = Replacement::Cut {
        from: [1; 16],
        at: 4,
    };
    store
        .record_replacement(
            [2; 16],
            "a-test",
            0,
            [0; 32],
            Revision::new(3),
            cut,
            FreezeRead::Unread,
        )
        .unwrap();
    store
        .record_journal([5; 16], "b-test", 0, [0; 32], Revision::new(1))
        .unwrap();
    // A journal of another zone that names one of the zone: the ledger refuses the link
    // between two zones, so the row is written by hand, as a hand edit or an old build would.
    store
        .lock_for_tests()
        .execute_batch(
            "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'06060606060606060606060606060606', 'b-test', 0, zeroblob(32), 0, 0);
                 INSERT INTO journal_links (journal, remake, replaces, point)
                   VALUES (x'06060606060606060606060606060606', 0,
                           x'02020202020202020202020202020202', 7);",
        )
        .unwrap();
    // A journal of the zone that names one of another zone, written by hand for the same
    // reason.
    store
        .lock_for_tests()
        .execute_batch(
            "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'08080808080808080808080808080808', 'a-test', 0, zeroblob(32), 1, 0);
                 INSERT INTO journal_links (journal, remake, replaces, point)
                   VALUES (x'08080808080808080808080808080808', 1,
                           x'05050505050505050505050505050505', 0);",
        )
        .unwrap();
    let found = store.journals_of("a-test", &[]).unwrap();
    let ids: Vec<u8> = found.iter().map(|journal| journal.journal[0]).collect();
    assert_eq!(ids, [9, 1, 2, 5, 6, 8]);
    assert_eq!(found[0].row.zone, None);
    assert_eq!(found[0].first_revision, None);
    assert_eq!(
        (found[1].first_revision, found[1].replaces),
        (Some(Revision::new(2)), None)
    );
    assert_eq!(
        (found[2].first_revision, found[2].replaces),
        (Some(Revision::new(3)), Some(([1; 16], 4)))
    );
    assert_eq!(found[4].replaces, Some(([2; 16], 7)));
    assert_eq!(found[4].row.zone.as_deref(), Some("b-test"));
    let unrelated = store.journals_of("c-test", &[]).unwrap();
    assert!(unrelated.iter().all(|journal| journal.row.zone.is_none()));
    // A journal of another zone that the header of the file names comes along.
    let named = store.journals_of("c-test", &[[5; 16]]).unwrap();
    let ids: Vec<u8> = named.iter().map(|journal| journal.journal[0]).collect();
    assert_eq!(ids, [9, 5, 8]);
}

/// Opening twice is opening the same database, not two.
#[test]
fn migrations_run_once_however_often_it_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..3 {
        crate::state_file::testing::control(dir.path()).unwrap();
    }
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let versions: i64 = store
        .lock_for_tests()
        .query_row(
            "SELECT version FROM schema_parts WHERE part = 'control'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        versions,
        i64::from(MIGRATIONS.iter().map(|m| m.version).max().unwrap()),
        "a migration ran again"
    );
}

/// A ledger of the first version, with a command in it, takes the tables of the journal places
/// and keeps its command.
#[test]
fn a_first_ledger_takes_the_journal_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let first = open(&path, Durability::Flush, &MIGRATIONS[..1]).unwrap();
    first
        .execute(
            "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                 VALUES ('old', 1, 'filesystem', 'from before', 'received', 1)",
            [],
        )
        .unwrap();
    drop(first);
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(
        store.get(&id("old")).unwrap().unwrap().summary,
        "from before"
    );
    assert!(store.places_of(&id("old")).unwrap().is_empty());
    store
        .finish_in_journals(
            &id("old"),
            CommandState::Activated,
            None,
            UnixSeconds::new(2),
            &[place(4, 2)],
        )
        .unwrap();
    assert_eq!(store.highest_sequence([4; 16]).unwrap(), Some(2));
}

/// Migration 16 moves a ledger of 15 forward. Its rows keep what they hold and have no
/// changes, and a new row takes them.
#[test]
fn migration_16_keeps_the_rows_and_gives_them_no_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Flush, &MIGRATIONS[..15]).unwrap();
    connection
        .execute(
            "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                 VALUES ('old', 1, 'filesystem', 'from before', 'activated', 1)",
            [],
        )
        .unwrap();
    drop(connection);

    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let old = store
        .by_revision(Revision::new(1))
        .unwrap()
        .expect("the row stays");
    assert_eq!((old.summary.as_str(), old.changes), ("from before", None));
    let page = store.revisions(None, 10).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].changes, None);
    // A finished row from before is not written into afterwards.
    assert!(store.set_changes(&id("old"), "files = []\n").is_err());

    assert_eq!(
        revision(
            store
                .record(
                    &id("new"),
                    &api(),
                    crate::control::tests::tester(),
                    "new",
                    UnixSeconds::new(2)
                )
                .unwrap()
        ),
        2
    );
    store.set_changes(&id("new"), "files = []\n").unwrap();
    let new = store.get(&id("new")).unwrap().unwrap();
    assert_eq!(new.changes.as_deref(), Some("files = []\n"));
}

/// What a command changed is written once, from `received`, and every read of the row gives
/// it, a refusal after it included. A second write, a staged row, a command the ledger does
/// not hold, the id of a record change and a text past the bound are refused, and the first
/// text stays.
#[test]
fn changes_are_written_once_and_only_from_received() {
    let (_dir, store) = store();
    assert!(store.set_changes(&id("none"), "files = []\n").is_err());
    assert_eq!(
        revision(
            store
                .record(
                    &id("c1"),
                    &api(),
                    crate::control::tests::tester(),
                    "one",
                    UnixSeconds::new(100)
                )
                .unwrap()
        ),
        1
    );
    let long = "x".repeat(MAX_CHANGES_BYTES + 1);
    assert!(store.set_changes(&id("c1"), &long).is_err());
    assert_eq!(store.get(&id("c1")).unwrap().unwrap().changes, None);

    store.set_changes(&id("c1"), "first").unwrap();
    assert!(store.set_changes(&id("c1"), "second").is_err());
    store
        .set_state(
            &id("c1"),
            CommandState::Failed,
            Some("refused"),
            UnixSeconds::new(101),
        )
        .unwrap();
    let row = store.by_revision(Revision::new(1)).unwrap().unwrap();
    assert_eq!(row.changes.as_deref(), Some("first"), "a refusal keeps it");
    assert_eq!(store.revisions(None, 1).unwrap()[0].changes, row.changes);
    assert_eq!(store.get(&id("c1")).unwrap().unwrap().changes, row.changes);
    // The reads that do not use it do not carry it.
    assert_eq!(store.last_failure().unwrap().unwrap().changes, None);
    assert_eq!(
        store.audit(UnixSeconds::new(0), 10).unwrap()[0].changes,
        None
    );

    assert_eq!(
        revision(
            store
                .record(
                    &id("c2"),
                    &api(),
                    crate::control::tests::tester(),
                    "two",
                    UnixSeconds::new(102)
                )
                .unwrap()
        ),
        2
    );
    store.stage(&id("c2"), b"a generation").unwrap();
    assert!(store.set_changes(&id("c2"), "late").is_err(), "staged");
    assert_eq!(store.unfinished().unwrap()[0].changes, None);
}

/// The read of the ledger with no write meets a FIFO at the name of the ledger, or a link to one,
/// and refuses at once with `Unopenable`: its look opens the name with no link followed and with
/// no wait for a writer. The read runs on a thread with a bound, so a wait fails the test rather
/// than hang it. Breaks: drop `O_NONBLOCK` from the look, and the FIFO case waits. Drop
/// `O_NOFOLLOW`, and the link case names no link.
#[test]
fn a_read_with_no_write_refuses_a_fifo_or_a_link_to_one_at_once() {
    for linked in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let name = dir.path().join(FILE);
        let fifo = match linked {
            true => dir.path().join("elsewhere.fifo"),
            false => name.clone(),
        };
        // rustix has no `mknodat` on macOS, so the tool makes the pipe.
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(made.success(), "mkfifo: {made}");
        if linked {
            std::os::unix::fs::symlink(&fifo, &name).unwrap();
        }
        let root = dir.path().to_path_buf();
        let (sent, got) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(ControlStore::open_read_only(&root).map(drop));
        });
        let read = got
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{linked}: the read waits on the FIFO"));
        match read {
            Err(StoreError::Unopenable { path, problem }) => {
                assert_eq!(path, name, "{linked}");
                let words = match linked {
                    true => "is a link",
                    false => "is not a regular file",
                };
                assert!(problem.contains(words), "{linked}: {problem}");
            }
            other => panic!("{linked}: {other:?}"),
        }
    }
}
