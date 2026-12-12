//! The copy of the ledger of the node for the preflight of a restore: its three branches, the
//! refusals before any copy, and the check of the objects of each point read.

use std::path::Path;

use dns_proto::Serial;
use tadoru_core::UnixSeconds;

use super::{NodeLedger, NodeMark};
use crate::ControlStore;
use crate::error::StoreError;
use crate::witness::{
    AuditState, IntendedRow, IntentVersion, WitnessCommandKind, WitnessContent, WitnessFile,
    WitnessIntent, WitnessState,
};

const A: [u8; 16] = [0xA; 16];
const B: [u8; 16] = [0xB; 16];

/// [`ControlStore::node_copy`] of the ledger of `node` into `to`, with the copy of the files of
/// the node in the folder `files` of `to`, which lives as long as `to`.
fn copied(node: &Path, to: &Path) -> Result<super::NodeCopy, StoreError> {
    let files = to.join("files");
    std::fs::create_dir(&files).unwrap();
    ControlStore::node_copy(node, (to, &files))
}

/// An intent of version 1 of one row.
fn intent() -> WitnessIntent {
    WitnessIntent {
        kind: WitnessCommandKind::Raise,
        rows: vec![IntendedRow {
            apex: b"\x04home\x04arpa\x00".to_vec(),
            old: None,
            new: Some(WitnessContent {
                first: Serial::new(40),
                serial: Serial::new(40),
                digest: None,
                digest_version: 1,
                state: WitnessState::Served,
            }),
            stated: None,
            quarantine: None,
            stated_old: None,
        }],
        version: IntentVersion::One,
    }
}

/// A ledger in `root` with the mark at 77 and the audit rows of A and B, each with an actor that
/// fills most of a page, so each lies on a leaf page of its own. `states` are their states.
fn ledger(root: &Path, states: [AuditState; 2]) {
    let store = crate::state_file::testing::control(root).unwrap();
    store.mark_witness_since(UnixSeconds::new(77)).unwrap();
    let file = WitnessFile {
        made_at: UnixSeconds::new(1),
        lineage: [7; 16],
        history_lost: None,
    };
    let mut each: Vec<_> = [(A, "a"), (B, "b")].into_iter().zip(states).collect();
    // One audit row at `received` at a time, so it comes last.
    each.sort_by_key(|(_, state)| *state == AuditState::Received);
    for ((command, actor), state) in each {
        let actor = actor.repeat(3000);
        store
            .record_witness_command(command, &intent(), &actor, &file, UnixSeconds::new(10))
            .unwrap();
        if state != AuditState::Received {
            store
                .settle_witness_command(command, state, UnixSeconds::new(11))
                .unwrap();
        }
    }
    store.close().unwrap();
}

/// Damage the page of the ledger in `root` that holds `needle`, or the root page of the table
/// `table`: its type of page, so a read of it fails with `SQLITE_CORRUPT`.
fn damage(root: &Path, at: Damage<'_>) {
    let path = root.join(crate::state_file::STATE_FILE);
    let (page, size) = {
        let connection = rusqlite::Connection::open(&path).unwrap();
        let size: u64 = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .unwrap();
        let page = match at {
            Damage::Holding(needle) => {
                let bytes = std::fs::read(&path).unwrap();
                let offset = bytes
                    .windows(needle.len())
                    .position(|window| window == needle)
                    .unwrap();
                u64::try_from(offset).unwrap() / size + 1
            }
            Damage::Root(table) => connection
                .query_row(
                    "SELECT rootpage FROM sqlite_master WHERE name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap(),
        };
        (page, size)
    };
    let mut bytes = std::fs::read(&path).unwrap();
    let start = usize::try_from((page - 1) * size).unwrap();
    bytes[start] = 0xFF;
    std::fs::write(&path, bytes).unwrap();
}

enum Damage<'a> {
    Holding(&'a [u8]),
    Root(&'a str),
}

/// The state of the audit row of `command` in the copy, or `None` where the copy holds none.
fn state_of(store: &ControlStore, command: [u8; 16]) -> Option<AuditState> {
    store
        .witness_command(command)
        .unwrap()
        .map(|audit| audit.state)
}

/// f6: a page of B's audit row is damaged. The copy stops on it, so the branch is the damaged one,
/// the mark reads, A's row reads as `applied`, and B's row is left out. Breaks: refuse on damage;
/// make `audits_of` copy nothing.
#[test]
fn a_damaged_page_leaves_out_only_the_rows_on_it() {
    let node = tempfile::tempdir().unwrap();
    ledger(node.path(), [AuditState::Applied, AuditState::Applied]);
    damage(node.path(), Damage::Holding("b".repeat(3000).as_bytes()));
    let before = std::fs::read(node.path().join(crate::state_file::STATE_FILE)).unwrap();
    let to = tempfile::tempdir().unwrap();
    let copy = copied(node.path(), to.path()).unwrap();
    assert!(
        matches!(copy.ledger, NodeLedger::Damaged { .. }),
        "{:?}",
        copy.ledger
    );
    assert_eq!(copy.mark, NodeMark::Known(Some(UnixSeconds::new(77))));
    copy.audits_of(&[A, B]).unwrap();
    assert_eq!(state_of(&copy.store, A), Some(AuditState::Applied));
    assert_eq!(state_of(&copy.store, B), None);
    assert_eq!(
        std::fs::read(node.path().join(crate::state_file::STATE_FILE)).unwrap(),
        before
    );
}

/// f8: the page of the mark is damaged. The mark is unknown, and A's row still reads. Break: take a
/// failed read of the mark as no mark.
#[test]
fn a_damaged_page_under_the_mark_gives_an_unknown_mark() {
    let node = tempfile::tempdir().unwrap();
    ledger(node.path(), [AuditState::Applied, AuditState::Received]);
    damage(node.path(), Damage::Root("witness_since"));
    let to = tempfile::tempdir().unwrap();
    let copy = copied(node.path(), to.path()).unwrap();
    assert!(matches!(copy.ledger, NodeLedger::Damaged { .. }));
    assert_eq!(copy.mark, NodeMark::Unknown);
    // B is at `received`, so the read by the index of the state copied it.
    assert_eq!(state_of(&copy.store, B), Some(AuditState::Received));
    copy.audits_of(&[A]).unwrap();
    assert_eq!(state_of(&copy.store, A), Some(AuditState::Applied));
}

/// The page of the versions of the parts is damaged, so the read of the version of the ledger
/// meets the damage before any copy. The copy takes the damaged branch: the point reads of the
/// copy meet the same damage, so the mark is unknown and no row comes over, and the copy does not
/// refuse. Break: refuse a read of the version that meets damage.
#[test]
fn a_damaged_page_under_the_versions_of_the_parts_takes_the_damaged_branch() {
    let node = tempfile::tempdir().unwrap();
    ledger(node.path(), [AuditState::Applied, AuditState::Received]);
    damage(node.path(), Damage::Root("schema_parts"));
    let to = tempfile::tempdir().unwrap();
    let copy = copied(node.path(), to.path()).unwrap();
    assert!(
        matches!(&copy.ledger, NodeLedger::Damaged { problem } if problem.contains("malformed")),
        "{:?}",
        copy.ledger
    );
    assert_eq!(copy.mark, NodeMark::Unknown);
    assert_eq!(state_of(&copy.store, B), None);
    copy.audits_of(&[A]).unwrap();
    assert_eq!(state_of(&copy.store, A), None);
}

/// A valid ledger copies whole, with its mark. The node file keeps each byte.
#[test]
fn a_valid_ledger_copies_whole() {
    let node = tempfile::tempdir().unwrap();
    ledger(node.path(), [AuditState::Applied, AuditState::Received]);
    let before = std::fs::read(node.path().join(crate::state_file::STATE_FILE)).unwrap();
    let to = tempfile::tempdir().unwrap();
    let copy = copied(node.path(), to.path()).unwrap();
    assert_eq!(copy.ledger, NodeLedger::Copied);
    assert_eq!(copy.mark, NodeMark::Known(Some(UnixSeconds::new(77))));
    assert_eq!(state_of(&copy.store, A), Some(AuditState::Applied));
    assert_eq!(state_of(&copy.store, B), Some(AuditState::Received));
    copy.store
        .settle_witness_command(B, AuditState::Failed, UnixSeconds::new(12))
        .unwrap();
    assert_eq!(
        std::fs::read(node.path().join(crate::state_file::STATE_FILE)).unwrap(),
        before
    );
}

/// The names in `dir`, each file with its bytes.
fn names_of(dir: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            // A folder, such as `generations`, by its name alone.
            let bytes = match entry.file_type().unwrap().is_dir() {
                true => Vec::new(),
                false => std::fs::read(entry.path()).unwrap(),
            };
            (entry.file_name(), bytes)
        })
        .collect();
    names.sort();
    names
}

/// A ledger whose newest mark stands in its `-wal` alone, with no `-shm`, as a stop of the server
/// leaves it, copies whole with that mark, and each name of the node keeps its bytes, with no
/// `-shm` made. Break: read the files of the node in place.
#[test]
fn a_ledger_with_its_mark_in_its_log_copies_whole_and_leaves_the_node() {
    let live = tempfile::tempdir().unwrap();
    ledger(live.path(), [AuditState::Applied, AuditState::Applied]);
    let node = tempfile::tempdir().unwrap();
    let raw = rusqlite::Connection::open(live.path().join(crate::state_file::STATE_FILE)).unwrap();
    raw.execute_batch("PRAGMA wal_autocheckpoint = 0; UPDATE witness_since SET at = 99")
        .unwrap();
    for side in ["", "-wal"] {
        let name = format!("{}{side}", crate::state_file::STATE_FILE);
        std::fs::copy(live.path().join(&name), node.path().join(&name)).unwrap();
    }
    drop(raw);
    let before = names_of(node.path());
    let to = tempfile::tempdir().unwrap();
    let copy = copied(node.path(), to.path()).unwrap();
    assert_eq!(copy.ledger, NodeLedger::Copied);
    assert_eq!(copy.mark, NodeMark::Known(Some(UnixSeconds::new(99))));
    drop(copy);
    assert_eq!(names_of(node.path()), before);
    assert_eq!(
        std::fs::read_dir(to.path().join("files")).unwrap().count(),
        0
    );
}

/// f9 at the copy: a state file with no part `control` gives an unknown mark, and so does no state
/// file beside `generations/current` or an older ledger, while a root that shows a first start
/// gives no mark. Break: take every missing ledger as a first start.
#[test]
fn no_ledger_is_a_first_start_only_where_the_root_shows_one() {
    for (beside, mark) in [
        (Some(crate::state_file::STATE_FILE), NodeMark::Unknown),
        (Some("generations/current"), NodeMark::Unknown),
        (Some(crate::older_build::CONTROL), NodeMark::Unknown),
        (None, NodeMark::Known(None)),
    ] {
        let node = tempfile::tempdir().unwrap();
        if let Some(beside) = beside {
            let path = node.path().join(beside);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            match beside == crate::state_file::STATE_FILE {
                // A state file with every part but the ledger.
                true => drop(sqlite_base::part::make(&path).unwrap()),
                false => std::fs::write(&path, "").unwrap(),
            }
        }
        let before = names_of(node.path());
        let to = tempfile::tempdir().unwrap();
        let copy = copied(node.path(), to.path()).unwrap();
        assert_eq!(copy.ledger, NodeLedger::Absent, "{beside:?}");
        assert_eq!(copy.mark, mark, "{beside:?}");
        assert_eq!(copy.store.witness_since().unwrap(), None, "{beside:?}");
        assert_eq!(names_of(node.path()), before, "{beside:?}");
    }
}

/// f4: a ledger past the build refuses before any copy, whatever else is damaged. Break: read the
/// mark as unknown on any error.
#[test]
fn a_ledger_past_the_build_refuses() {
    let node = tempfile::tempdir().unwrap();
    ledger(node.path(), [AuditState::Applied, AuditState::Applied]);
    let later = super::MIGRATIONS.iter().map(|m| m.version).max().unwrap() + 1;
    rusqlite::Connection::open(node.path().join(crate::state_file::STATE_FILE))
        .unwrap()
        .execute(
            "UPDATE schema_parts SET version = ?1 WHERE part = 'control'",
            [later],
        )
        .unwrap();
    let to = tempfile::tempdir().unwrap();
    let refused = copied(node.path(), to.path()).err().unwrap();
    assert!(
        matches!(&refused, StoreError::PartFromTheFuture { found, path, .. }
            if *found == later && path == &node.path().join(crate::state_file::STATE_FILE)),
        "{refused}"
    );
}

/// f5: a read that fails for a cause outside the file refuses. Break: take a failed read as a
/// damaged ledger.
#[test]
fn an_error_of_the_disk_refuses() {
    let node = tempfile::tempdir().unwrap();
    ledger(node.path(), [AuditState::Applied, AuditState::Applied]);
    super::hooks::fail_next_node_read(5);
    let to = tempfile::tempdir().unwrap();
    let refused = copied(node.path(), to.path()).err().unwrap();
    assert!(
        refused.to_string().contains("Input/output error"),
        "{refused}"
    );
}

/// f5 inside SQLite: an error that shows no damage refuses, in the make of the copy of the ledger
/// and in a point read of the branch of damage. The copy goes into a directory that this user
/// cannot write, so the make of its state file fails, and the point read fails with
/// `SQLITE_IOERR`. Break: take every error as damage, and the point read gives no audit row.
#[test]
fn an_error_of_sqlite_that_shows_no_damage_refuses() {
    use std::os::unix::fs::PermissionsExt as _;
    let node = tempfile::tempdir().unwrap();
    ledger(node.path(), [AuditState::Applied, AuditState::Applied]);
    let to = tempfile::tempdir().unwrap();
    let files = to.path().join("files");
    std::fs::create_dir(&files).unwrap();
    let shut = to.path().join("shut");
    std::fs::create_dir(&shut).unwrap();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o500)).unwrap();
    let refused = ControlStore::node_copy(node.path(), (&shut, &files)).err();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
    let refused = refused.unwrap().to_string();
    assert!(
        refused.contains(&shut.display().to_string()) && refused.contains("Permission denied"),
        "{refused}"
    );
    damage(node.path(), Damage::Holding("b".repeat(3000).as_bytes()));
    let to = tempfile::tempdir().unwrap();
    let copy = copied(node.path(), to.path()).unwrap();
    assert!(matches!(copy.ledger, NodeLedger::Damaged { .. }));
    super::hooks::fail_next_point_read();
    let refused = copy.audits_of(&[A]).err().unwrap();
    assert!(refused.to_string().contains("disk I/O error"), "{refused}");
    assert_eq!(state_of(&copy.store, A), None);
}

/// f10: each change of the objects of a read makes its evidence unavailable. A view in the place of
/// the table of the mark that gives a mark that looks valid gives an unknown mark, never 123. A
/// generated column that reads `applied` for A, at `received`, and an extra index on the table of
/// the audit rows, each leave A out. Breaks: skip the check of the objects; hold the tables alone.
#[test]
fn a_changed_object_makes_its_read_unavailable() {
    let cases: [(&str, &str); 3] = [
        (
            "view",
            "DROP TABLE witness_since; CREATE VIEW witness_since AS SELECT 1 AS one, 123 AS at;",
        ),
        (
            "generated",
            "PRAGMA legacy_alter_table = ON;
             ALTER TABLE witness_commands RENAME TO old_commands;
             CREATE TABLE witness_commands (
                 command BLOB PRIMARY KEY, kind TEXT NOT NULL, actor TEXT NOT NULL,
                 lineage BLOB NOT NULL, history_lost INTEGER, intent_version INTEGER NOT NULL,
                 fingerprint BLOB NOT NULL, summary TEXT NOT NULL,
                 state TEXT GENERATED ALWAYS AS ('applied') VIRTUAL,
                 received_at INTEGER NOT NULL, settled_at INTEGER);
             INSERT INTO witness_commands (command, kind, actor, lineage, history_lost,
                 intent_version, fingerprint, summary, received_at, settled_at)
                 SELECT command, kind, actor, lineage, history_lost, intent_version, fingerprint,
                        summary, received_at, settled_at FROM old_commands;
             DROP TABLE old_commands;
             CREATE INDEX witness_commands_received ON witness_commands (state, received_at);",
        ),
        (
            "index",
            "CREATE INDEX witness_commands_extra ON witness_commands (command, state);",
        ),
    ];
    for (case, sql) in cases {
        let node = tempfile::tempdir().unwrap();
        ledger(node.path(), [AuditState::Received, AuditState::Applied]);
        rusqlite::Connection::open(node.path().join(crate::state_file::STATE_FILE))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        let to = tempfile::tempdir().unwrap();
        let copy = copied(node.path(), to.path()).unwrap();
        assert!(matches!(copy.ledger, NodeLedger::Damaged { .. }), "{case}");
        copy.audits_of(&[A]).unwrap();
        match case {
            "view" => {
                assert_eq!(copy.mark, NodeMark::Unknown, "{case}");
                assert_eq!(
                    state_of(&copy.store, A),
                    Some(AuditState::Received),
                    "{case}"
                );
            }
            _ => {
                assert_eq!(
                    copy.mark,
                    NodeMark::Known(Some(UnixSeconds::new(77))),
                    "{case}"
                );
                assert_eq!(state_of(&copy.store, A), None, "{case}");
            }
        }
    }
}
