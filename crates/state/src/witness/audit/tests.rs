use dns_proto::Serial;
use rusqlite::params;

use super::*;
use crate::error::StoreError;
use crate::witness::tests::{EXPIRE, NOW, apex, by_hand, served};
use crate::witness::{
    APPLIED_KEEP_SECONDS, FreezeHead, IntendedQuarantine, IntendedRow, IntentVersion,
    QuarantineContent, WitnessRow, WitnessState, WitnessWrite, new_command_id,
};

/// The two stores of one state root.
struct Root {
    dir: tempfile::TempDir,
    control: ControlStore,
    witness: SerialWitness,
}

fn root() -> Root {
    let dir = tempfile::tempdir().unwrap();
    let control = crate::state_file::testing::control(dir.path()).unwrap();
    let witness = crate::state_file::testing::witness(dir.path()).unwrap();
    Root {
        dir,
        control,
        witness,
    }
}

/// A raised row of `home.arpa` at F and W `serial`, with no EXPIRE: a raise keeps the one of the
/// row, and the command states one.
fn raised(serial: u32) -> WitnessRow {
    WitnessRow {
        digest: None,
        max_expire: None,
        ..served("home.arpa", serial, serial)
    }
}

/// A raise of `home.arpa` to F and W at `serial`.
fn raise(serial: u32) -> Vec<WitnessWrite> {
    vec![WitnessWrite::Raise {
        row: raised(serial),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(EXPIRE),
        stated_old: None,
    }]
}

/// A raise of the row of `home.arpa` of F at 40 to W at `serial`.
fn raise_on(serial: u32) -> Vec<WitnessWrite> {
    vec![WitnessWrite::Raise {
        row: WitnessRow {
            digest: None,
            max_expire: None,
            ..served("home.arpa", 40, serial)
        },
        head: FreezeHead::NotFrozen,
        stated_expire: Some(EXPIRE),
        stated_old: None,
    }]
}

/// Step 1: the audit row of `writes` at `received`, with the intent that the witness gives.
fn step_1(root: &Root, command: [u8; 16], writes: &[WitnessWrite]) -> WitnessAudit {
    let kind = writes.first().and_then(WitnessWrite::command_kind).unwrap();
    let intent = root
        .witness
        .intent_of(kind, writes, UnixSeconds::new(NOW))
        .unwrap();
    let file = root.witness.file().unwrap();
    root.control
        .record_witness_command(command, &intent, "uid:1000", &file, UnixSeconds::new(NOW))
        .unwrap()
}

/// Step 2: the rows and the entry, as the audit row names them, at the time of the command, which
/// the deadline of its quarantine rows counts from.
fn step_2(root: &Root, audit: &WitnessAudit, writes: &[WitnessWrite]) {
    root.witness
        .record_command(&audit.applied_command(), writes, UnixSeconds::new(NOW))
        .unwrap();
}

/// How the audit row of `command` settles against the witness of `root` now.
fn settle(root: &Root, command: [u8; 16]) -> AuditState {
    let audit = root.control.witness_command(command).unwrap().unwrap();
    let file = root.witness.file().unwrap();
    let entry = root.witness.applied(command).unwrap();
    settle_of(&audit, &file, entry.as_ref())
}

/// Each row of the table of crashes of the audit. Before step 1 the ledger holds no row. After
/// step 1, no entry: `failed`. After step 2, the entry: `applied`, and the settle of every writer
/// settles the audit row and its entry together. After step 3 the row keeps its settle, and an
/// entry left open copies it. After step 1 and a loss of the witness, another lineage: `unknown`.
#[test]
fn each_crash_of_an_audited_command_settles_by_its_id() {
    let root = root();
    assert_eq!(root.control.received_witness_commands().unwrap(), []);

    let audit = step_1(&root, [1; 16], &raise(40));
    assert_eq!(
        root.control.received_witness_commands().unwrap(),
        std::slice::from_ref(&audit)
    );
    assert_eq!(settle(&root, [1; 16]), AuditState::Failed);

    step_2(&root, &audit, &raise(40));
    assert_eq!(settle(&root, [1; 16]), AuditState::Applied);
    let settled =
        settle_witness_commands(&root.control, &root.witness, UnixSeconds::new(NOW + 2)).unwrap();
    assert_eq!(
        settled,
        [SettledCommand {
            command: [1; 16],
            state: AuditState::Applied,
            summary: Some(audit.summary.clone()),
        }]
    );
    let entry = root.witness.applied([1; 16]).unwrap().unwrap();
    assert_eq!(entry.settled, AppliedState::Applied);
    assert_eq!(settle(&root, [1; 16]), AuditState::Applied);

    // A crash between the settle of the audit row and the settle of its entry: the next settle
    // copies the state across.
    let between = self::root();
    let audit = step_1(&between, [5; 16], &raise(40));
    step_2(&between, &audit, &raise(40));
    between
        .control
        .settle_witness_command([5; 16], AuditState::Applied, UnixSeconds::new(NOW + 2))
        .unwrap();
    let copied = settle_witness_commands(
        &between.control,
        &between.witness,
        UnixSeconds::new(NOW + 3),
    )
    .unwrap();
    assert_eq!(
        copied,
        [SettledCommand {
            command: [5; 16],
            state: AuditState::Applied,
            summary: Some(audit.summary.clone()),
        }],
        "the log line of the copy keeps the intended rows"
    );
    let entry = between.witness.applied([5; 16]).unwrap().unwrap();
    assert_eq!(
        (entry.settled, entry.settled_at.map(UnixSeconds::value)),
        (AppliedState::Applied, Some(NOW + 3))
    );

    let lost = self::root();
    step_1(&lost, [2; 16], &raise(40));
    let Root {
        dir,
        control,
        witness,
    } = lost;
    drop(witness);
    for side in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(
            dir.path()
                .join(format!("{}{side}", sqlite_base::part::FILE)),
        );
    }
    let witness = crate::state_file::testing::witness(dir.path()).unwrap();
    let lost = Root {
        dir,
        control,
        witness,
    };
    assert_eq!(settle(&lost, [2; 16]), AuditState::Unknown);
}

/// A lost history marked on the same file after step 2 settles `unknown`, even beside the entry.
/// The control: a mark that stood before step 1 is part of the audit row, and the row settles by
/// the id.
#[test]
fn a_loss_marked_after_the_audit_row_settles_unknown() {
    for before in [false, true] {
        let root = root();
        let mark = || {
            by_hand(&root.dir)
                .execute("UPDATE store SET history_lost = 50", [])
                .unwrap();
        };
        if before {
            mark();
        }
        let audit = step_1(&root, [1; 16], &raise(40));
        step_2(&root, &audit, &raise(40));
        if !before {
            mark();
        }
        let expected = if before {
            AuditState::Applied
        } else {
            AuditState::Unknown
        };
        assert_eq!(settle(&root, [1; 16]), expected, "marked before: {before}");
    }
}

/// A restore that brings back an audit row at `received` after its entry settled `unknown` keeps
/// `unknown`. The entry settled so because its audit row was gone: a fresh ledger made the entry an
/// orphan, and the settle of every writer settled it `unknown` for good, which lets the next
/// command start. The controls: the audit row in place settles `applied`, and an entry of another
/// id settles `unknown`.
#[test]
fn an_orphan_entry_settles_unknown_and_keeps_it_when_its_audit_row_comes_back() {
    let Root {
        dir,
        control,
        witness,
    } = root();
    let root = Root {
        dir,
        control,
        witness,
    };
    let audit = step_1(&root, [1; 16], &raise(40));
    step_2(&root, &audit, &raise(40));
    let other = root
        .witness
        .applied([1; 16])
        .unwrap()
        .map(|entry| AppliedEntry {
            command: [2; 16],
            ..entry
        });
    let file = root.witness.file().unwrap();
    assert_eq!(
        settle_of(&audit, &file, other.as_ref()),
        AuditState::Unknown
    );
    assert_eq!(settle(&root, [1; 16]), AuditState::Applied);

    let Root {
        dir,
        control,
        witness,
    } = root;
    drop(control);
    // The ledger loses its audit, as a ledger of another history does: its rows go aside into a
    // file of their own, and come back below.
    let kept = dir.path().join("audit.kept");
    let file = dir.path().join(crate::state_file::STATE_FILE);
    let aside = |sql: &str| {
        let connection = rusqlite::Connection::open(&file).unwrap();
        connection
            .execute("ATTACH DATABASE ?1 AS kept", [kept.to_string_lossy()])
            .unwrap();
        connection.execute_batch(sql).unwrap();
    };
    aside(
        "CREATE TABLE kept.commands AS SELECT * FROM witness_commands;
         CREATE TABLE kept.command_rows AS SELECT * FROM witness_command_rows;
         DELETE FROM witness_command_rows;
         DELETE FROM witness_commands;",
    );
    let fresh = crate::state_file::testing::control(dir.path()).unwrap();
    let blocked = witness.record_command(
        &AppliedCommand {
            command: [3; 16],
            ..audit.applied_command()
        },
        &raise_on(41),
        UnixSeconds::new(NOW + 2),
    );
    assert!(
        matches!(blocked, Err(StoreError::WitnessCommandOpen { .. })),
        "{blocked:?}"
    );
    let settled = settle_witness_commands(&fresh, &witness, UnixSeconds::new(NOW + 3)).unwrap();
    assert_eq!(
        settled,
        [SettledCommand {
            command: [1; 16],
            state: AuditState::Unknown,
            summary: None,
        }]
    );
    assert_eq!(witness.open_applied().unwrap(), []);
    let next = Root {
        dir,
        control: fresh,
        witness,
    };
    let audit_next = step_1(&next, [4; 16], &raise_on(41));
    step_2(&next, &audit_next, &raise_on(41));

    let Root {
        dir,
        control,
        witness,
    } = next;
    drop(control);
    aside(
        "DELETE FROM witness_command_rows;
         DELETE FROM witness_commands;
         INSERT INTO witness_commands SELECT * FROM kept.commands;
         INSERT INTO witness_command_rows SELECT * FROM kept.command_rows;",
    );
    let restored = Root {
        control: crate::state_file::testing::control(dir.path()).unwrap(),
        dir,
        witness,
    };
    assert_eq!(settle(&restored, [1; 16]), AuditState::Unknown);
}

/// An audit row keeps its intent whole: each apex with F, W, the digest and its version and the
/// state of each side, read back equal after its entry is pruned from `applied`. A row of the
/// intent changed by hand no longer gives the fingerprint, and the read is refused.
#[test]
fn an_audit_row_keeps_its_intent_whole_after_its_entry_goes() {
    let root = root();
    root.witness
        .record(&[
            WitnessWrite::Serve(served("home.arpa", 10, 10)),
            WitnessWrite::Serve(served("lab.test", 3, 3)),
        ])
        .unwrap();
    let writes = vec![
        WitnessWrite::Accept {
            row: WitnessRow {
                digest: Some([9; 32]),
                ..served("home.arpa", 10, 12)
            },
            head: FreezeHead::NotFrozen,
            stated_expire: None,
        },
        WitnessWrite::Accept {
            row: WitnessRow {
                max_expire: None,
                ..served("new.test", 7, 7)
            },
            head: FreezeHead::NotFrozen,
            stated_expire: Some(EXPIRE),
        },
    ];
    let audit = step_1(&root, [1; 16], &writes);
    // Each row changed, so each has its quarantine row: the time of the command plus the EXPIRE
    // of the row, or the stated one, and every serial, as `accept` writes.
    let quarantine = Some(IntendedQuarantine {
        old: None,
        new: QuarantineContent {
            until: UnixSeconds::new(NOW + i64::from(EXPIRE)),
            max_expire: Some(EXPIRE),
            old: Some(crate::witness::OldSerials::EVERY),
        },
    });
    let expected = WitnessIntent {
        version: IntentVersion::Three,
        kind: WitnessCommandKind::Accept,
        rows: vec![
            IntendedRow {
                stated: None,
                quarantine,
                apex: apex("home.arpa"),
                old: Some(served("home.arpa", 10, 10).content()),
                new: Some(
                    WitnessRow {
                        digest: Some([9; 32]),
                        ..served("home.arpa", 10, 12)
                    }
                    .content(),
                ),
                stated_old: None,
            },
            IntendedRow {
                stated: Some(EXPIRE),
                quarantine,
                apex: apex("new.test"),
                old: None,
                new: Some(served("new.test", 7, 7).content()),
                stated_old: None,
            },
        ],
    };
    assert_eq!(audit.intent, expected);
    step_2(&root, &audit, &writes);
    settle_witness_commands(&root.control, &root.witness, UnixSeconds::new(NOW + 2)).unwrap();
    root.witness
        .prune_applied(UnixSeconds::new(NOW + 2 + APPLIED_KEEP_SECONDS))
        .unwrap();
    assert_eq!(root.witness.applied([1; 16]).unwrap(), None);

    let read = root.control.witness_command([1; 16]).unwrap().unwrap();
    assert_eq!(read.intent, expected);
    assert_eq!(read.state, AuditState::Applied);

    let connection =
        rusqlite::Connection::open(root.dir.path().join(crate::state_file::STATE_FILE)).unwrap();
    connection
        .execute(
            "UPDATE witness_command_rows SET new_version = 2 WHERE position = 0",
            [],
        )
        .unwrap();
    assert!(matches!(
        root.control.witness_command([1; 16]),
        Err(StoreError::Unreadable { .. })
    ));
}

/// A second audit row at `received` is refused while the first waits for its settle. The
/// control: once the first settles, the second is taken.
#[test]
fn one_audit_row_waits_at_received_at_a_time() {
    let root = root();
    step_1(&root, [1; 16], &raise(40));
    let intent = root
        .witness
        .intent_of(WitnessCommandKind::Raise, &raise(41), UnixSeconds::new(NOW))
        .unwrap();
    let file = root.witness.file().unwrap();
    let second = root.control.record_witness_command(
        [2; 16],
        &intent,
        "uid:0",
        &file,
        UnixSeconds::new(NOW),
    );
    assert!(
        matches!(second, Err(StoreError::WitnessCommandOpen { .. })),
        "{second:?}"
    );
    root.control
        .settle_witness_command([1; 16], AuditState::Failed, UnixSeconds::new(NOW))
        .unwrap();
    root.control
        .record_witness_command([2; 16], &intent, "uid:0", &file, UnixSeconds::new(NOW))
        .unwrap();
}

/// Two commands never share an id: 10,000 draws differ, and the ledger refuses an id it holds,
/// with nothing written. The control: another id is taken.
#[test]
fn two_commands_never_share_an_id() {
    let ids: std::collections::HashSet<[u8; 16]> = (0..10_000).map(|_| new_command_id()).collect();
    assert_eq!(ids.len(), 10_000);

    let root = root();
    let audit = step_1(&root, [1; 16], &raise(40));
    root.control
        .settle_witness_command([1; 16], AuditState::Failed, UnixSeconds::new(NOW))
        .unwrap();
    let file = root.witness.file().unwrap();
    let other = WitnessIntent {
        version: IntentVersion::Two,
        kind: WitnessCommandKind::Reset,
        rows: Vec::new(),
    };
    assert!(matches!(
        root.control.record_witness_command(
            [1; 16],
            &other,
            "uid:0",
            &file,
            UnixSeconds::new(NOW + 9)
        ),
        Err(StoreError::WitnessCommandTaken { .. })
    ));
    let kept = root.control.witness_command([1; 16]).unwrap().unwrap();
    assert_eq!(kept.intent, audit.intent);
    step_1(&root, [2; 16], &raise(40));
}

/// The summary names each side whole while it fits, and past [`MAX_SUMMARY`] it ends with the
/// count of the rows that it leaves out. The rows of the intent stay whole.
#[test]
fn the_summary_is_capped_and_the_intent_is_not() {
    let side = WitnessContent {
        first: Serial::new(10),
        serial: Serial::new(20),
        digest: None,
        digest_version: 1,
        state: WitnessState::Fenced,
    };
    let one = WitnessIntent {
        version: IntentVersion::Two,
        kind: WitnessCommandKind::Reset,
        rows: vec![IntendedRow {
            stated: None,
            quarantine: None,
            apex: apex("home.arpa"),
            old: Some(side),
            new: None,
            stated_old: None,
        }],
    };
    assert_eq!(
        summary(&one),
        "reset; home.arpa.: F 10 W 20 no digest version 1 fenced -> no row"
    );
    let many = WitnessIntent {
        version: IntentVersion::Two,
        kind: WitnessCommandKind::Reset,
        rows: (0..100)
            .map(|at| IntendedRow {
                stated: None,
                quarantine: None,
                apex: apex(&format!("h{at}.test")),
                old: Some(side),
                new: None,
                stated_old: None,
            })
            .collect(),
    };
    let text = summary(&many);
    assert!(text.len() <= MAX_SUMMARY, "{}", text.len());
    assert!(text.ends_with(" more"), "{text}");
    let root = root();
    let file = root.witness.file().unwrap();
    root.control
        .record_witness_command([1; 16], &many, "uid:0", &file, UnixSeconds::new(NOW))
        .unwrap();
    let read = root.control.witness_command([1; 16]).unwrap().unwrap();
    assert_eq!((read.intent.rows.len(), read.summary), (100, text));
}

/// The audit row settles once, and refuses a settle as `received`, of an id that the ledger does
/// not hold, and with another state.
#[test]
fn an_audit_row_settles_once() {
    let root = root();
    step_1(&root, [1; 16], &raise(40));
    root.control
        .settle_witness_command([1; 16], AuditState::Failed, UnixSeconds::new(NOW + 1))
        .unwrap();
    root.control
        .settle_witness_command([1; 16], AuditState::Failed, UnixSeconds::new(NOW + 2))
        .unwrap();
    let settled = root.control.witness_command([1; 16]).unwrap().unwrap();
    assert_eq!(
        (settled.state, settled.settled_at.map(UnixSeconds::value)),
        (AuditState::Failed, Some(NOW + 1))
    );
    for (id, state) in [
        ([1; 16], AuditState::Applied),
        ([1; 16], AuditState::Received),
        ([2; 16], AuditState::Failed),
    ] {
        assert!(matches!(
            root.control
                .settle_witness_command(id, state, UnixSeconds::new(NOW)),
            Err(StoreError::Refused { .. })
        ));
    }
    assert_eq!(AuditState::Failed.entry_state(), Some(AppliedState::Failed));
    assert_eq!(AuditState::Received.entry_state(), None);
}

/// The mark `witness_since` keeps the time of its first write, across a reopen. The tables refuse
/// a row at `received` with a time of settle, and a side of an intent that is half there.
#[test]
fn the_mark_keeps_its_first_time() {
    let root = root();
    assert_eq!(root.control.witness_since().unwrap(), None);
    assert_eq!(
        root.control
            .mark_witness_since(UnixSeconds::new(5))
            .unwrap(),
        UnixSeconds::new(5)
    );
    assert_eq!(
        root.control
            .mark_witness_since(UnixSeconds::new(9))
            .unwrap(),
        UnixSeconds::new(5)
    );
    let again = crate::state_file::testing::control(root.dir.path()).unwrap();
    assert_eq!(again.witness_since().unwrap(), Some(UnixSeconds::new(5)));

    let connection =
        rusqlite::Connection::open(root.dir.path().join(crate::state_file::STATE_FILE)).unwrap();
    let insert = |id: u8, state: &str, settled_at: Option<i64>| {
        connection.execute(
            "INSERT INTO witness_commands VALUES (?1, 'reset', 'uid:0', ?2, NULL, 1, ?3, '', ?4, 0,
               ?5)",
            params![
                [id; 16].as_slice(),
                [0u8; 16].as_slice(),
                [0u8; 32].as_slice(),
                state,
                settled_at
            ],
        )
    };
    assert!(insert(3, "received", Some(1)).is_err());
    assert!(insert(4, "applied", None).is_err());
    assert_eq!(insert(5, "received", None).unwrap(), 1);
    let half = connection.execute(
        "INSERT INTO witness_command_rows (command, position, apex, old_first)
         VALUES (?1, 0, ?2, 1)",
        params![[5u8; 16].as_slice(), apex("home.arpa")],
    );
    assert!(half.is_err());
}
