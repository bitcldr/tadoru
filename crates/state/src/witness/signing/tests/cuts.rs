//! The tables of the signing over a crash, a migration, a copy and damage.

use std::path::Path;

use rusqlite::Connection;
use sqlite_base::part::{self, FILE, Part};

use super::restore::raised;
use super::*;
use crate::part_copy::fuzzing::{ROWS_OF_11, fill_signing};
use crate::state_file::{self, RestoreWitness, testing};
use crate::witness::{MIGRATIONS, WitnessFound};

/// The state file of `dir` and its log, with every page of an earlier write folded into the file.
fn folded(dir: &Path) {
    Connection::open(dir.join(FILE))
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
}

/// Each image of the file of `dir` with its log cut after each of its frames and inside each one, as
/// a power cut leaves it. The file must be open, so the log stands.
fn images(dir: &Path) -> Vec<tempfile::TempDir> {
    let file = std::fs::read(dir.join(FILE)).unwrap();
    let log = std::fs::read(dir.join(format!("{FILE}-wal"))).unwrap();
    let page = usize::try_from(u32::from_be_bytes(log[8..12].try_into().unwrap())).unwrap();
    let frame = 24 + page;
    let frames = (log.len() - 32) / frame;
    assert!(frames > 0);
    (0..=frames)
        .flat_map(|at| [32 + at * frame, 32 + at * frame + frame / 2])
        .filter(|end| *end <= log.len())
        .map(|end| {
            let image = tempfile::tempdir().unwrap();
            std::fs::write(image.path().join(FILE), &file).unwrap();
            std::fs::write(image.path().join(format!("{FILE}-wal")), &log[..end]).unwrap();
            image
        })
        .collect()
}

/// Every value of the signing, and the rows of the two zones.
type State = (Vec<String>, Option<(u32, u32, u8)>, Option<(u32, u32, u8)>);

fn state(store: &SerialWitness) -> State {
    let signing = dump(&store.lock());
    (signing, at(store, "a.test"), at(store, "b.test"))
}

/// A transaction that moves two rows and sets the fact of each, cut at each frame of the log: a
/// start finds all of it or none, and settles the rest to the same end. With no cleanup it ends the
/// decision too, so no image holds two settled targets beside an open decision. With an end of
/// signing it ends a hold, and the cleanup is left. Breaks: move the rows in a write of its own, and
/// an image holds a row that moved beside an owed target. End the decision in a second one.
#[test]
fn a_cut_of_a_settle_leaves_all_of_it_or_none() {
    for ends in [false, true] {
        let (dir, store) = store();
        serve(&store, "a.test", 1, 5);
        serve(&store, "b.test", 1, 5);
        let mut second = signed("b.test", Some(base(5)), 9);
        if ends {
            let first = signed("b.test", Some(base(5)), 6);
            store
                .decides(&decision("s", GENERATION, vec![first]), AT)
                .unwrap();
            store.settles(&command("s"), &[apex("b.test")], AT).unwrap();
            store
                .restore_signing(&restore_of(ID, true, &|_, _| HoldWord::Node), AT)
                .unwrap();
            store.holds(&[], HoldCause::LostFacts, AT).unwrap();
            let on = BaseRow {
                digest: Some([2; 32]),
                ..base(6)
            };
            second = SigningTarget {
                ends_hold: Some(Some(ID)),
                permission: Some(Permission::asked([6; 16])),
                ..unsigned("b.test", Some(on), 9, SignedFact::End)
            };
        }
        let targets = vec![signed("a.test", Some(base(5)), 8), second];
        store
            .decides(&decision("g", GENERATION, targets), AT)
            .unwrap();
        folded(dir.path());
        let both = [apex("a.test"), apex("b.test")];
        let before = state(&store);
        store.settles(&command("g"), &both, AT).unwrap();
        let after = state(&store);
        assert_eq!(states(&store, "g").1.is_some(), !ends);
        let digest = if ends { 4 } else { 2 };
        assert_eq!((after.1, after.2), (Some((1, 8, 2)), Some((1, 9, digest))));
        let (mut old, mut new) = (0, 0);
        for image in images(dir.path()) {
            let start = || {
                let store = SerialWitness::open(image.path()).unwrap();
                let found = state(&store);
                (store, found)
            };
            let (store, found) = start();
            match found == before {
                true => old += 1,
                false => {
                    assert_eq!(found, after, "a part of the transaction");
                    new += 1;
                }
            }
            store.settles(&command("g"), &both, AT).unwrap();
            drop(store);
            assert_eq!(start().1, after);
        }
        assert!(old > 0 && new > 0, "{old} {new}");
    }
}

/// The list that a person stated and its receipt, cut at each frame of the log: a start finds both of
/// them or none. A command that comes again after a cut with none of them keeps the list.
/// Break: the receipt goes in after the list, in a write of its own.
#[test]
fn a_cut_of_a_stated_list_leaves_the_list_with_its_receipt_or_none() {
    let (dir, store) = store();
    super::restore::sign(&store, "a.test");
    folded(dir.path());
    let (name, command) = (apex("a.test"), command("list"));
    let says = super::rollovers::said(&command, &name, 0);
    let servers = [std::net::SocketAddr::from(([192, 0, 2, 1], 53))];
    let states =
        |store: &SerialWitness| store.state_list(&says, &servers, &basis(store, AFTER), AT);
    states(&store).unwrap();
    let after = dump(&store.lock());
    let mut found = [0, 0];
    for image in images(dir.path()) {
        let store = SerialWitness::open(image.path()).unwrap();
        let has_list = !rows(&store).lists.is_empty();
        let has_receipt = store.decision(&command).unwrap().is_some();
        assert_eq!(has_list, has_receipt, "a part of the write");
        found[usize::from(has_list)] += 1;
        if !has_list {
            states(&store).unwrap();
        }
        assert_eq!(dump(&store.lock()), after);
    }
    assert!(found.iter().all(|count| *count > 0), "{found:?}");
}

/// A whole state file with the ledger, and the part `serials` at `version` with a row, as a start of
/// an older build left it.
fn older_root(version: u32) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    testing::state_file(root.path()).unwrap();
    testing::witness_dropped(root.path()).unwrap();
    let path = root.path().join(FILE);
    let connection = Connection::open(&path).unwrap();
    older_part(&connection, &path, version);
    connection.close().unwrap();
    root
}

fn older_part(connection: &Connection, path: &Path, version: u32) {
    let steps = usize::try_from(version).unwrap();
    part::migrate_part(connection, path, Part::Serials, &MIGRATIONS[..steps]).unwrap();
    connection
        .execute(
            "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                                  zone_id, served_at)
             VALUES (?1, 'a.test.', 1, 5, ?2, 1, 'served', 'zone', 7)",
            rusqlite::params![apex("a.test"), [1_u8; 32]],
        )
        .unwrap();
    if version >= 8 {
        connection.execute_batch(OLD_DECISIONS).unwrap();
        connection
            .execute(
                "INSERT INTO served_signed (apex, name, since) VALUES (?1, 'a.test.', 7)",
                rusqlite::params![apex("a.test")],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO signing_waits (apex, name, kind, serial, needed_ms, proved_ms,
                                            boot_id, boot_ms)
                 VALUES (?1, 'a.test.', 'ds', 5, 9, 8, zeroblob(16), 7)",
                rusqlite::params![apex("a.test")],
            )
            .unwrap();
    }
    if version >= 12 {
        connection
            .execute(
                "INSERT INTO signing_facts (apex, fact, address, port, key_identity, serial, goal,
                                            number, stated_at)
                 VALUES (?1, 'parent', x'', 0, zeroblob(32), 5, 0, 1, 8)",
                rusqlite::params![apex("a.test")],
            )
            .unwrap();
    }
}

/// What a build of version 8 to 13 left: an end of signing whose cleanup is left, one that ended with
/// its key file missing, and one with an ended decision that a restore ended.
const OLD_DECISIONS: &str = "
    INSERT INTO signing_decisions (command, kind, decided_at, result, problem, ended_at)
        VALUES ('old-left', 'leave', 1, NULL, NULL, NULL),
               ('old-missing', 'leave', 2, 'applied', NULL, 3),
               ('old-void', 'keys', 2, 'void', 'a restore ended it', 3);
    INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold, key_before,
                                 retired_name, audit, cleanup, state)
        VALUES ('old-left', x'0162047465737400', 'b.test.', 'b', 'stays', 'end', 0, zeroblob(32),
                'keys.retired-3.toml', zeroblob(16), 'left', 'done'),
               ('old-missing', x'0163047465737400', 'c.test.', 'c', 'stays', 'end', 0,
                zeroblob(32), 'keys.retired-3.toml', zeroblob(16), 'missing', 'done');
    INSERT INTO signing_targets (command, apex, name, zone_id, base_serial, base_digest,
                                 base_version, row, serial, digest, digest_version, max_expire,
                                 fact, ends_hold, source, key_after, journal, first_sequence,
                                 frames, evidence, evidence_at, cleanup, state, problem)
        VALUES ('old-void', x'0164047465737400', 'd.test.', 'd', 5, zeroblob(32), 1, 'signed', 6,
                zeroblob(32), 1, 3600, 'set', 0, zeroblob(32), zeroblob(32), zeroblob(16), 4,
                x'0102', 'seen', 9, 'none', 'failed', 'why');
";

/// Each old decision with its targets as it was, and nothing in a new column.
fn old_decisions_stand(store: &SerialWitness) {
    let found = |name: &str| store.decision(&command(name)).unwrap().unwrap();
    let ending = |name: &str, zone: &str| SigningTarget {
        zone_id: Some(String::from(zone)),
        key_before: Some([0; 32]),
        permission: Some(Permission::asked([0; 16])),
        ..leaves(name, None, None)
    };
    for (command, target, cleanup) in [
        ("old-left", ending("b.test", "b"), Cleanup::Left),
        ("old-missing", ending("c.test", "c"), Cleanup::Missing),
    ] {
        let expected = StoredTarget {
            target,
            state: TargetState::Done,
            cleanup,
            problem: None,
        };
        assert_eq!(found(command).targets, [expected], "{command}");
    }
    let void = found("old-void");
    let end = void.head.end.unwrap();
    assert_eq!((end.result, end.made), (DecisionResult::Void, None));
    let expected = StoredTarget {
        target: SigningTarget {
            zone_id: Some(String::from("d")),
            base: Some(BaseRow {
                digest: Some([0; 32]),
                ..base(5)
            }),
            row: TargetRow::Signed(NewRow {
                expire: 3600,
                ..new_row(6, 0)
            }),
            source: Some([0; 32]),
            key_after: Some([0; 32]),
            frames: Some(Frames {
                journal: [0; 16],
                first_sequence: 4,
                what: FramesOf::Octets(vec![1, 2]),
            }),
            permission: Some(Permission::shown(PermissionEvidence {
                text: String::from("seen"),
                at: UnixSeconds::new(9),
            })),
            ..signed("d.test", None, 6)
        },
        state: TargetState::Failed,
        cleanup: Cleanup::None,
        problem: Some(String::from("why")),
    };
    assert_eq!(void.targets, [expected]);
}

/// What a part of `version` holds of the signing once it is at this version: nothing before
/// version 8, and from it on the zone, the wait and the decisions of [`older_part`] with the defaults
/// of the new columns. A statement of version 12 about the parent is one about the DS records alone.
fn is_migrated(store: &SerialWitness, version: u32) {
    let signing = rows(store);
    if version >= 8 {
        old_decisions_stand(store);
    }
    if version < 8 {
        assert_eq!(signing, SigningRows::default(), "{version}");
        return;
    }
    let [served] = signing.served_signed.as_slice() else {
        panic!("{signing:?}");
    };
    assert_eq!((served.since, served.ds_ready), (UnixSeconds::new(7), None));
    assert_eq!((served.brought, served.zsk), (None, None));
    let [wait] = signing.waits.as_slice() else {
        panic!("{signing:?}");
    };
    assert_eq!(
        (wait.serial, wait.needed_ms, wait.proved_ms, wait.boot_ms),
        (Some(5), 9, 8, 7)
    );
    assert_eq!((wait.goal, wait.revision), (0, 1));
    let facts: Vec<_> = signing.facts.iter().map(|row| row.fact).collect();
    let by_ds = SaidFact::Parent {
        names_servers: false,
    };
    assert_eq!(facts, vec![by_ds; usize::from(version >= 12)], "{version}");
}

/// A part of every older version comes to this one at a start, in place, with its row as it was and
/// nothing in the new tables, and it takes a decision after that. So does the copy of an archive of
/// that version. Break: a step that needs a value that an older row does not have, or one that marks
/// the facts of the signing lost.
#[test]
fn every_older_version_migrates_with_its_rows_and_no_fact_of_a_signing() {
    for version in 1..=13 {
        let root = older_root(version);
        let mut opened = state_file::open_at_start(root.path(), &mut |_| {}).unwrap();
        let control = opened.control().unwrap();
        let started = opened.witness(&control).unwrap();
        assert!(
            !matches!(
                started.found,
                WitnessFound::Damaged { .. } | WitnessFound::Lost { .. }
            ),
            "{version}: {:?}",
            started.found
        );
        is_migrated(&started.store, version);
        assert_eq!(at(&started.store, "a.test"), Some((1, 5, 1)), "{version}");
        started
            .store
            .decides(
                &decision("g", GENERATION, vec![signed("a.test", Some(base(5)), 6)]),
                AT,
            )
            .unwrap();
        started
            .store
            .settles(&command("g"), &[apex("a.test")], AT)
            .unwrap();
        if version >= 8 {
            // The rules of the table came with it: one open target of an apex, and the cascade.
            let connection = started.store.lock();
            let second = "INSERT INTO signing_targets (command, apex, name, zone_id, row, fact,
                              ends_hold, cleanup, state)
                          VALUES ('g', x'0162047465737400', 'b.test.', 'b', 'stays', 'keep', 0,
                              'none', 'owed')";
            let refused = connection.execute(second, []).unwrap_err().to_string();
            assert!(refused.contains("UNIQUE"), "{version}: {refused}");
            drop(connection);
            started.store.forgets(&command("old-missing")).unwrap();
            let left: i64 = (started.store.lock())
                .query_row(
                    "SELECT COUNT(*) FROM signing_targets WHERE command = 'old-missing'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(left, 0, "{version}");
        }

        let place = tempfile::tempdir().unwrap();
        let archived = place.path().join("archived.sqlite");
        let connection = part::make(&archived).unwrap();
        older_part(&connection, &archived, version);
        connection.close().unwrap();
        let opened = place.path().join("opened");
        std::fs::create_dir(&opened).unwrap();
        let copy = SerialWitness::open_copy(&archived, &opened).unwrap();
        assert_eq!(at(&copy, "a.test"), Some((1, 5, 1)), "{version}");
        is_migrated(&copy, version);
    }
}

/// The steps after version 7 cut at each frame of their log: the file is whole at version 7, with
/// none of the new tables, or at a later version with all of the tables of that version, and its row
/// is as it was. The next start brings it to this version. Break: write the version in a transaction of
/// its own.
mod a_cut_of_the_step_leaves_a_whole_version {
    macro_rules! versions {
        ($($test:ident: $from:literal;)*) => {
            $(
                #[test]
                fn $test() {
                    super::cut_of_the_steps($from);
                }
            )*

            const FROM: &[u32] = &[$($from),*];
        };
    }

    versions! {
        from_version_7: 7;
        from_version_8: 8;
        from_version_9: 9;
        from_version_10: 10;
        from_version_11: 11;
        from_version_12: 12;
        from_version_13: 13;
    }

    /// Break: no test from the version before the newest.
    #[test]
    fn each_version_from_7_has_a_test() {
        let newest = u32::try_from(crate::witness::MIGRATIONS.len()).unwrap();
        assert!(FROM.iter().copied().eq(7..newest));
    }
}

fn cut_of_the_steps(from: u32) {
    let root = older_root(from);
    let path = root.path().join(FILE);
    let connection = Connection::open(&path).unwrap();
    connection
        .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .unwrap();
    folded(root.path());
    part::migrate_part(&connection, &path, Part::Serials, MIGRATIONS).unwrap();
    let mut found = std::collections::BTreeSet::new();
    for image in images(root.path()) {
        let read = Connection::open(image.path().join(FILE)).unwrap();
        let one = |select: &str| {
            read.query_row(select, [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        let version = one("SELECT version FROM schema_parts WHERE part = 'serials'");
        let objects = one("SELECT COUNT(*) FROM sqlite_master
             WHERE (name LIKE 'signing%' OR name = 'served_signed')
             AND tbl_name NOT IN ('signing_overrides', 'signing_cleared')");
        let columns = one("SELECT COUNT(*) FROM pragma_table_info('store')
             WHERE name IN ('last_restore', 'signing_lost')");
        let of_keys = one("SELECT COUNT(*) FROM pragma_table_info('served_signed')
             WHERE name IN ('brought', 'brought_at', 'zsk', 'zsk_since')");
        match version {
            7 => assert_eq!((objects, columns, of_keys), (0, 0, 0)),
            8 => assert_eq!((objects, columns, of_keys), (6, 2, 0)),
            9 | 10 => assert_eq!((objects, columns, of_keys), (8, 2, 0)),
            11 => assert_eq!((objects, columns, of_keys), (8, 2, 4)),
            12 | 13 => assert_eq!((objects, columns, of_keys), (10, 2, 4)),
            14 => assert_eq!((objects, columns, of_keys), (11, 2, 4)),
            other => panic!("version {other}"),
        }
        let made = one("SELECT COUNT(*) FROM pragma_table_info('signing_targets')
             WHERE name IN ('key_note', 'end_sequence', 'end_checksum')")
            + one(
                "SELECT COUNT(*) FROM pragma_table_info('signing_decisions') WHERE name = 'made'",
            );
        assert_eq!(made, if version >= 10 { 4 } else { 0 }, "{version}");
        let of_scope = one("SELECT COUNT(*) FROM pragma_table_info('signing_facts')
             WHERE name = 'names_servers'");
        assert_eq!(of_scope, i64::from(version >= 13), "{version}");
        let targets = |version| if version >= 8 && from >= 8 { 3 } else { 0 };
        if version >= 8 {
            assert_eq!(
                one("SELECT COUNT(*) FROM signing_targets"),
                targets(version)
            );
        }
        assert_eq!(one("SELECT serial FROM witness"), 5);
        found.insert(version);
        drop(read);
        let store = SerialWitness::open(image.path()).unwrap();
        assert_eq!(at(&store, "a.test"), Some((1, 5, 1)));
        is_migrated(&store, from);
    }
    let expected: Vec<i64> = (i64::from(from)..=14).collect();
    assert_eq!(found.into_iter().collect::<Vec<_>>(), expected);
}

/// Each column of version 11 with its values, of each table that the step after it changes. The rows are
/// in the order of the first two columns.
const OF_11: [(&str, &str); 5] = [
    (
        "store",
        "one, made_at, lineage, history_lost, last_restore, signing_lost, wait_revision",
    ),
    (
        "served_signed",
        "apex, name, since, key, ds_ready, ds_ready_at, brought, brought_at, zsk, zsk_since",
    ),
    (
        "signing_parent",
        "apex, name, largest_ds_ttl, lost_restore_id, lost_proved_ms, lost_boot_id, lost_boot_ms",
    ),
    (
        "signing_decisions",
        "command, kind, restore_id, revision, revision_before, decided_at, result, problem, \
         ended_at, made",
    ),
    (
        "signing_targets",
        "command, apex, name, zone_id, base_serial, base_digest, base_version, row, serial, digest, \
         digest_version, max_expire, fact, ends_hold, hold_restore, source, key_before, key_after, \
         journal, first_sequence, frames, frame_checksum, evidence, evidence_at, audit, \
         retired_name, cleanup, state, problem, key_note, end_sequence, end_checksum",
    ),
];

/// A part of version 11 with a row in each table comes to this version with each value as it was, also in
/// the decisions, whose table is made again. The new columns say nothing, but a DS set with no known TTL
/// has the mark. A restore takes the copy of an archive of that version, and the same mark comes in. With
/// the ledger of the archive, each decision that ended comes in too, with its target as it was.
/// Breaks: the new table of the decisions misses a column. The targets go with the old table. Each row
/// of the parent gets the mark. None gets it. The step starts a counter of the store row again. A
/// receipt comes in with no target.
#[test]
fn a_part_of_version_11_keeps_each_value() {
    let full_part = |connection: &Connection, path: &Path| {
        part::migrate_part(connection, path, Part::Serials, &MIGRATIONS[..11]).unwrap();
        connection.execute_batch(ROWS_OF_11).unwrap();
        // The random id is the same in the two files, so one dump is the one of both.
        // No build gives a change of keys the audit row of an override, and a restore takes none with one.
        connection
            .execute_batch(
                "UPDATE store SET made_at = 39, lineage = x'0f0e0d0c0b0a09080706050403020100',
                     history_lost = 40, wait_revision = 77;
                 UPDATE signing_targets SET audit = NULL WHERE command = 'full-ended'",
            )
            .unwrap();
        dump_of(connection, &OF_11)
    };
    let root = tempfile::tempdir().unwrap();
    testing::state_file(root.path()).unwrap();
    testing::witness_dropped(root.path()).unwrap();
    let path = root.path().join(FILE);
    let connection = Connection::open(&path).unwrap();
    let before = full_part(&connection, &path);
    assert_eq!(before.len(), 1 + 1 + 2 + 3 + 5);
    connection.close().unwrap();

    let kept = SerialWitness::open(root.path()).unwrap();
    assert_eq!(dump_of(&kept.lock(), &OF_11), before);
    let marks =
        |of: &SerialWitness| -> Vec<_> { rows(of).parents.iter().map(|row| row.ds_ttl).collect() };
    let expected = [known(3_600), NO_TTL];
    assert_eq!(marks(&kept), expected);
    let found = rows(&kept);
    assert_eq!((found.rollovers, found.facts), (vec![], vec![]));
    assert_eq!(found.served_signed[0].started, None);
    let nothing: i64 = (kept.lock())
        .query_row(
            "SELECT (SELECT COUNT(rollover) + COUNT(ready_key) FROM signing_targets)
                 + (SELECT rollover_goal FROM store)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(nothing, 0);

    let place = tempfile::tempdir().unwrap();
    let archived = place.path().join("archived.sqlite");
    let connection = part::make(&archived).unwrap();
    full_part(&connection, &archived);
    connection.close().unwrap();
    let opened = place.path().join("opened");
    std::fs::create_dir(&opened).unwrap();
    let copy = SerialWitness::open_copy(&archived, &opened).unwrap();
    assert_eq!(dump_of(&copy.lock(), &OF_11), before);
    let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    for keeps_ledger in [true, false] {
        let (_dir, local) = store();
        let restore = restore_of(ID2, keeps_ledger, &none);
        super::restore::merged(&local, &copy, &restore, AT);
        assert_eq!(marks(&local), expected, "{keeps_ledger}");
        let ended = |of: &SerialWitness| of.decision(&command("full-ended")).unwrap();
        match keeps_ledger {
            true => assert_eq!(ended(&local), None),
            false => {
                let receipt = ended(&local).unwrap();
                assert_eq!(receipt.targets.len(), 1);
                assert_eq!(Some(receipt), ended(&copy));
            }
        }
    }
}

/// A build that knows the steps up to 8 to 13 refuses the part and changes no octet of the file.
/// Break: put the tables into an older step, and the older build takes the file.
#[test]
fn an_older_build_refuses_the_part_and_changes_nothing() {
    for known in 8..=13 {
        let (dir, store) = store();
        fill_signing(&store.lock());
        folded(dir.path());
        drop(store);
        let before = std::fs::read(dir.path().join(FILE)).unwrap();
        let steps = &MIGRATIONS[..known];
        let read_only = part::open_part_read_only(dir.path(), Part::Serials, steps).err();
        let open = part::open_part(dir.path(), Part::Serials, steps, part::Busy::Handled).err();
        for refused in [read_only, open] {
            let Some(StoreError::PartFromTheFuture {
                found: 14,
                known: says,
                ..
            }) = refused
            else {
                panic!("{refused:?}");
            };
            assert_eq!(usize::try_from(says).unwrap(), known);
        }
        assert_eq!(std::fs::read(dir.path().join(FILE)).unwrap(), before);
    }
}

/// What the rules of the tables refuse, on any connection to a copy with [`fill_signing`]: a target
/// with no decision, a second owed target of one apex, and a value past its limit.
fn rules_hold(connection: &Connection, name: &str) {
    connection
        .execute_batch("PRAGMA foreign_keys = ON")
        .unwrap();
    let refused = |statement: &str, words: &str| {
        let error = connection.execute(statement, []).unwrap_err().to_string();
        assert!(error.contains(words), "{name}: {error}");
    };
    let target = |command: &str, apex: &str| {
        format!(
            "INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                                          cleanup, state)
             VALUES ('{command}', {apex}, 'x.', 'z', 'stays', 'keep', 0, 'none', 'owed')"
        )
    };
    refused(&target("nobody", "x'0178036f7200'"), "FOREIGN KEY");
    refused(&target("full-ended", "x'046c65667400'"), "UNIQUE");
    for long in [
        "UPDATE signing_targets SET frames = zeroblob(16385) WHERE frames IS NOT NULL",
        "UPDATE signing_targets SET evidence = printf('%4097s', '') WHERE evidence IS NOT NULL",
        "UPDATE signing_holds SET word = 'other'",
        "UPDATE store SET last_restore = zeroblob(15)",
        "UPDATE served_signed SET key = zeroblob(31)",
        "UPDATE served_signed SET ds_ready = zeroblob(31)",
        "UPDATE served_signed SET ds_ready_at = NULL WHERE ds_ready IS NOT NULL",
        "UPDATE served_signed SET brought = 4294967296",
        "UPDATE served_signed SET brought_at = NULL",
        "UPDATE served_signed SET zsk = zeroblob(31)",
        "UPDATE served_signed SET zsk_since = NULL",
        "UPDATE signing_waits SET revision = 0",
        "UPDATE signing_parent SET lost_boot_id = NULL WHERE lost_proved_ms IS NOT NULL",
        "UPDATE signing_servers SET address = zeroblob(5)",
        "UPDATE signing_servers SET port = 0",
        "UPDATE store SET rollover_goal = -1",
        "UPDATE served_signed SET started = zeroblob(31)",
        "UPDATE signing_parent SET ttl_unknown = 2",
        "UPDATE signing_rollovers SET choice = 'other'",
        "UPDATE signing_rollovers SET goal = 0",
        "UPDATE signing_facts SET fact = 'other'",
        "UPDATE signing_facts SET address = x'c0000202' WHERE fact = 'parent'",
        "UPDATE signing_facts SET address = x'' WHERE fact = 'server'",
        "UPDATE signing_facts SET port = 0 WHERE fact = 'server'",
        "UPDATE signing_facts SET key_identity = zeroblob(31)",
        "UPDATE signing_facts SET number = 0",
        "UPDATE signing_facts SET names_servers = 1 WHERE fact = 'server'",
        "UPDATE signing_facts SET names_servers = 2 WHERE fact = 'parent'",
        "UPDATE signing_lists SET servers = ''",
        "UPDATE signing_lists SET servers = printf('%4097s', '')",
        "UPDATE signing_lists SET number = 0",
        "UPDATE signing_lists SET void = 2",
        "UPDATE signing_targets SET rollover = 'other'",
        "UPDATE signing_targets SET ready_key = zeroblob(31) WHERE rollover = 'end'",
        "UPDATE signing_targets SET rollover = 'start' WHERE rollover = 'end'",
        "UPDATE signing_decisions SET kind = 'other'",
        "UPDATE signing_decisions SET made = 2 WHERE result = 'void'",
        "UPDATE signing_decisions SET made = 1 WHERE result IS NULL",
        "UPDATE signing_decisions SET made = 1 WHERE result = 'failed'",
        "UPDATE signing_targets SET key_note = NULL WHERE cleanup = 'stays'",
        "UPDATE signing_targets SET key_note = 'x' WHERE cleanup = 'none'",
        "UPDATE signing_targets SET key_note = replace(hex(zeroblob(257)), '00', 'öö')
             WHERE cleanup = 'stays'",
        "UPDATE signing_targets SET end_checksum = NULL WHERE end_sequence IS NOT NULL",
        "UPDATE signing_targets SET journal = NULL WHERE end_sequence IS NOT NULL",
        "UPDATE signing_targets SET end_sequence = NULL, end_checksum = NULL
             WHERE cleanup = 'stays'",
        "UPDATE signing_targets SET zone_id = NULL WHERE cleanup = 'stays'",
        "UPDATE signing_targets SET key_before = zeroblob(32) WHERE zone_id IS NULL",
    ] {
        refused(long, "CHECK");
    }
    let gone = connection
        .execute(
            "DELETE FROM signing_decisions WHERE command = 'full-ended'",
            [],
        )
        .unwrap();
    assert_eq!(gone, 1);
    let left: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM signing_targets WHERE command = 'full-ended'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(left, 0, "{name}: the targets go with their decision");
}

/// Each copy of the part keeps every value of a full row in each table, and the rules of the tables
/// with them: the copy of a backup with its open for a restore, the salvage of a start over a damaged
/// other part, and the build of a restore. The rewrite is held to it by its own fixture. Break: leave
/// a table out of the list of the part, and it stays empty in the copy.
#[test]
fn every_copy_of_the_part_keeps_the_full_rows_and_their_rules() {
    let made = || {
        let (dir, store) = store();
        fill_signing(&store.lock());
        let rows = dump(&store.lock());
        assert_eq!(rows.len(), 1 + 1 + 1 + 2 + 2 + 3 + 4 + 5 + 1 + 2 + 2);
        drop(store);
        (dir, rows)
    };
    let (dir, rows) = made();
    let place = tempfile::tempdir().unwrap();
    let copy = testing::witness_copy(dir.path(), place.path()).unwrap();
    assert_eq!(dump(&copy.lock()), rows);
    drop(copy);
    rules_hold(
        &Connection::open(place.path().join("opened").join(FILE)).unwrap(),
        "the copy of a backup",
    );

    let (dir, rows) = made();
    testing::restored_in_place(dir.path(), None, RestoreWitness::Kept, false).unwrap();
    let built = by_hand(&dir);
    assert_eq!(dump(&built), rows);
    rules_hold(&built, "the build of a restore");

    let (dir, rows) = made();
    {
        let hand = by_hand(&dir);
        hand.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             INSERT INTO points (zone, version, revision, record, files, journal, sequence)
             VALUES ('z', zeroblob(16), 1, zeroblob(32), zeroblob(32), NULL, 0);
             INSERT INTO times (zone, digest, ttl, off, at) VALUES ('z', zeroblob(32), 1, 2, 1);",
        )
        .unwrap();
    }
    let opened = state_file::open_at_start(dir.path(), &mut |_| {}).unwrap();
    drop(opened);
    assert!(
        dir.path().join("state.sqlite.damaged").exists(),
        "a salvage ran"
    );
    let salvaged = by_hand(&dir);
    assert_eq!(
        dump(&salvaged),
        rows,
        "a salvage of the same node ends no decision"
    );
    rules_hold(&salvaged, "the salvage of a start");
}

/// How many tests share [`DAMAGES`].
const PARTS: usize = 4;

/// Each value that does not hold, with the table that the start names. The first one is no damage.
const DAMAGES: &[(&str, &str)] = &[
    ("", ""),
    ("served_signed", "UPDATE served_signed SET apex = x'0141'"),
    (
        "served_signed",
        "UPDATE served_signed SET key = zeroblob(33)",
    ),
    ("signing_holds", "UPDATE signing_holds SET word = 'other'"),
    (
        "signing_holds",
        "UPDATE signing_holds SET word = CAST(x'ff' AS TEXT)",
    ),
    ("signing_waits", "UPDATE signing_waits SET proved_ms = -1"),
    ("signing_waits", "UPDATE signing_waits SET boot_id = x'01'"),
    (
        "signing_waits",
        "UPDATE signing_waits SET serial = 4294967296 WHERE kind = 'ds'",
    ),
    ("store", "UPDATE store SET last_restore = x'01'"),
    (
        "signing_decisions",
        "UPDATE signing_decisions SET kind = 'keys'",
    ),
    (
        "signing_decisions",
        "UPDATE signing_decisions SET command = 'a b' WHERE command = 'full-step'",
    ),
    (
        "signing_decisions",
        "UPDATE signing_decisions SET result = 'applied', ended_at = 1 WHERE result IS NULL",
    ),
    (
        "signing_decisions",
        "UPDATE signing_targets SET state = 'done', cleanup = 'none', key_note = NULL",
    ),
    (
        "signing_decisions",
        "UPDATE signing_decisions SET restore_id = zeroblob(16) WHERE result IS NULL",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET source = NULL WHERE row = 'signed'",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET evidence = NULL, evidence_at = NULL",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET evidence = NULL, evidence_at = NULL, ends_hold = 0,
                 hold_restore = NULL",
    ),
    (
        "signing_targets",
        "INSERT INTO signing_decisions (command, kind, restore_id, revision, decided_at)
                 SELECT 'second', kind, restore_id, 10, 1 FROM signing_decisions
                 WHERE command = 'full-open';
             UPDATE signing_targets SET command = 'second' WHERE apex = x'046c65667400'",
    ),
    (
        "signing_targets",
        "UPDATE signing_decisions SET kind = 'keys', revision = NULL, revision_before = NULL
                 WHERE command = 'full-open';
             UPDATE signing_targets SET fact = 'keep', ends_hold = 0, hold_restore = NULL,
                 retired_name = NULL, cleanup = 'none' WHERE cleanup = 'left'",
    ),
    (
        "signing_targets",
        "DELETE FROM signing_decisions WHERE command = 'full-ended'",
    ),
    (
        "signing_targets",
        "DELETE FROM signing_decisions WHERE command = 'full-open'",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET digest = NULL",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET row = 'stays'",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET ends_hold = 2",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET frames = zeroblob(16385)",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET journal = NULL",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET evidence_at = NULL",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET base_version = NULL",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET zone_id = printf('%256s', '')",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET problem = printf('%5000s', '')",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET key_note = NULL WHERE cleanup = 'stays'",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET end_checksum = NULL",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET zone_id = NULL",
    ),
    (
        "signing_decisions",
        "UPDATE signing_decisions SET made = 1 WHERE result = 'failed'",
    ),
    (
        "signing_decisions",
        "UPDATE signing_decisions SET made = 2 WHERE result = 'void'",
    ),
    ("signing_waits", "UPDATE signing_waits SET goal = -1"),
    ("signing_waits", "UPDATE signing_waits SET revision = 0"),
    (
        "served_signed",
        "UPDATE served_signed SET ds_ready = zeroblob(33) WHERE ds_ready IS NOT NULL",
    ),
    (
        "signing_parent",
        "UPDATE signing_parent SET largest_ds_ttl = 4294967296",
    ),
    (
        "signing_servers",
        "UPDATE signing_servers SET proved_ms = -1",
    ),
    ("store", "UPDATE store SET wait_revision = 0"),
    (
        "signing_parent",
        "UPDATE signing_parent SET ttl_unknown = 2",
    ),
    (
        "served_signed",
        "UPDATE served_signed SET started = zeroblob(31)",
    ),
    (
        "signing_rollovers",
        "UPDATE signing_rollovers SET choice = 'other'",
    ),
    (
        "signing_rollovers",
        "UPDATE signing_rollovers SET goal = -1",
    ),
    ("signing_facts", "UPDATE signing_facts SET fact = 'other'"),
    (
        "signing_facts",
        "UPDATE signing_facts SET address = x'01' WHERE fact = 'server'",
    ),
    ("signing_facts", "UPDATE signing_facts SET number = -1"),
    ("signing_facts", "UPDATE signing_facts SET serial = -1"),
    (
        "signing_facts",
        "UPDATE signing_facts SET names_servers = 2 WHERE fact = 'parent'",
    ),
    (
        "signing_lists",
        "UPDATE signing_lists SET servers = '192.0.2.1'",
    ),
    (
        "signing_lists",
        "UPDATE signing_lists SET servers = '192.0.2.2:53 192.0.2.1:53'",
    ),
    (
        "signing_lists",
        "UPDATE signing_lists SET servers = '192.0.2.1:0'",
    ),
    ("signing_lists", "UPDATE signing_lists SET number = -1"),
    ("signing_lists", "UPDATE signing_lists SET number = 0"),
    // The counter of the full rows is at 13.
    ("signing_lists", "UPDATE signing_lists SET number = 14"),
    ("signing_lists", "UPDATE signing_lists SET void = 2"),
    (
        "signing_targets",
        "UPDATE signing_targets SET rollover = 'start', ready_key = zeroblob(32)",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET rollover = 'cancel-zsk', ready_key = zeroblob(32)",
    ),
    (
        "signing_targets",
        "UPDATE signing_targets SET rollover = 'other'",
    ),
];

/// A value that does not hold, in each table, is damage of the part: a start salvages the part with
/// both marks, and every zone stops until a `raise`, which leaves the mark of the lost facts. The
/// control: the full rows with no damage start as they are. Break: map a value of another type to a
/// failure of the disk, and the start refuses for ever.
mod a_value_that_does_not_hold_loses_the_part_and_marks_the_facts_lost {
    macro_rules! parts {
        ($($test:ident: $part:literal;)*) => {
            $(
                #[test]
                fn $test() {
                    super::each_damage_of($part);
                }
            )*

            const EACH: &[usize] = &[$($part),*];
        };
    }

    parts! {
        from_the_first: 0;
        from_the_second: 1;
        from_the_third: 2;
        from_the_fourth: 3;
    }

    /// Break: a part that no test runs.
    #[test]
    fn each_part_has_a_test() {
        assert!(EACH.iter().copied().eq(0..super::PARTS));
    }
}

/// The damages of the list at `part`, and each fourth one after it.
fn each_damage_of(part: usize) {
    for (table, damage) in DAMAGES.iter().skip(part).step_by(PARTS) {
        let (dir, store) = store();
        serve(&store, "a.test", 1, 5);
        fill_signing(&store.lock());
        drop(store);
        by_hand(&dir)
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF; {damage}"
            ))
            .unwrap();
        let mut opened = state_file::open_at_start(dir.path(), &mut |_| {}).unwrap();
        let control = opened.control().unwrap();
        let started = opened.witness(&control).unwrap();
        if damage.is_empty() {
            assert!(!matches!(started.found, WitnessFound::Damaged { .. }));
            assert_eq!(started.rows.signing.holds.len(), 1);
            continue;
        }
        match &started.found {
            WitnessFound::Damaged { problem, .. } => {
                assert!(problem.contains(table), "{damage}: {problem}");
            }
            found => panic!("{damage}: {found:?}"),
        }
        let store = started.store;
        let file = store.file().unwrap();
        assert_eq!(rows(&store).lost, file.history_lost, "{damage}");
        assert!(file.history_lost.is_some(), "{damage}");
        raised(&store, "a.test", 9);
        assert!(
            rows(&store).lost.is_some(),
            "{damage}: a raise clears no mark"
        );
    }
}

/// An ordinary read of the witness, as a writer makes after a failed write, reads no frames and no
/// evidence: a target whose frames are past their limit stops the check of a start alone. Break: put
/// the full check into the ordinary read.
#[test]
fn an_ordinary_read_takes_no_frames_and_no_evidence() {
    let (dir, store) = store();
    fill_signing(&store.lock());
    by_hand(&dir)
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE signing_targets SET frames = zeroblob(16385) WHERE frames IS NOT NULL;
             UPDATE signing_targets SET evidence = printf('%4097s', '') WHERE evidence IS NOT NULL",
        )
        .unwrap();
    let read = rows(&store);
    assert_eq!(
        (read.holds.len(), read.waits.len(), read.decisions.len()),
        (1, 2, 4)
    );
    let problem = crate::state_file::witness_rows_read(&store.lock())
        .unwrap()
        .unwrap_err();
    assert!(problem.contains("signing_targets"), "{problem}");
}

/// The frames of all the targets together have a limit in the check of a start, and those of one
/// decision and its targets in its read. Break: count no octets, or no targets.
#[test]
fn a_store_past_the_limit_of_all_frames_does_not_read() {
    let (dir, store) = store();
    by_hand(&dir)
        .execute_batch(
            "INSERT INTO signing_decisions (command, kind, decided_at, result, ended_at)
                 VALUES ('c', 'keys', 1, 'applied', 1);
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 4096)
             INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                                          journal, first_sequence, frames, cleanup, state)
             SELECT 'c', CAST(char(6) || printf('%06d', i) || char(0) AS BLOB), 'x.', 'z', 'stays', 'keep',
                    0, zeroblob(16), 1, zeroblob(16384), 'none', 'done' FROM n",
        )
        .unwrap();
    let read = || crate::state_file::witness_rows_read(&store.lock()).unwrap();
    read().unwrap();
    let of_one = || store.decision(&command("c"));
    assert_eq!(of_one().unwrap().unwrap().targets.len(), 4_096);
    by_hand(&dir)
        .execute(
            "INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                                          journal, first_sequence, frames, cleanup, state)
             VALUES ('c', x'017800', 'x.', 'z', 'stays', 'keep', 0, zeroblob(16), 1, x'00',
                     'none', 'done')",
            [],
        )
        .unwrap();
    assert!(read().unwrap_err().contains("frames past the limit"));
    let whole = of_one().unwrap_err().to_string();
    assert!(whole.contains("frames past the limit"), "{whole}");
    // The same decision with few octets and one target past their number.
    by_hand(&dir)
        .execute_batch(
            "DELETE FROM signing_targets;
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100001)
             INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                                          cleanup, state)
             SELECT 'c', CAST(char(6) || printf('%06d', i) || char(0) AS BLOB), 'x.', 'z', 'stays',
                    'keep', 0, 'none', 'done' FROM n",
        )
        .unwrap();
    let whole = of_one().unwrap_err().to_string();
    assert!(whole.contains("a row past the limit"), "{whole}");
}
