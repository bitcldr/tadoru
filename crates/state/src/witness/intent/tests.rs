use dns_proto::Serial;
use rusqlite::params;

use super::*;
use crate::ControlStore;
use crate::witness::tests::{EXPIRE, NOW, apex, by_hand, served};
use crate::witness::{AuditState, FreezeHead, WitnessRow, WitnessWrite, settle_of};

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

/// A raise of `home.arpa` to W at `serial`, with F at 40, and the stated EXPIRE `stated`.
fn raise(serial: u32, stated: u32) -> Vec<WitnessWrite> {
    vec![WitnessWrite::Raise {
        row: WitnessRow {
            digest: None,
            max_expire: None,
            ..served("home.arpa", 40, serial)
        },
        head: FreezeHead::NotFrozen,
        stated_expire: Some(stated),
        stated_old: None,
    }]
}

/// `intent` in the form that a build before version 2 wrote: no stated EXPIRE and no quarantine
/// row.
fn as_version_1(intent: &WitnessIntent) -> WitnessIntent {
    WitnessIntent {
        version: IntentVersion::One,
        rows: intent
            .rows
            .iter()
            .map(|row| IntendedRow {
                stated: None,
                quarantine: None,
                stated_old: None,
                ..row.clone()
            })
            .collect(),
        ..intent.clone()
    }
}

/// An audit row of version 1, as an older build left it at `received`, settles by its own
/// fingerprint: `applied` with the entry that the older build wrote, and `failed` with none. Its
/// control: the same row read as version 2 no longer gives its fingerprint, so the read refuses it.
/// Break: read a row of version 1 under the context of version 2, and both settles fail to read.
#[test]
fn an_audit_row_of_version_1_settles_by_its_own_fingerprint() {
    for landed in [true, false] {
        let root = root();
        let writes = raise(40, EXPIRE);
        let intent = as_version_1(
            &root
                .witness
                .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
                .unwrap(),
        );
        let file = root.witness.file().unwrap();
        let audit = root
            .control
            .record_witness_command([1; 16], &intent, "uid:1000", &file, UnixSeconds::new(NOW))
            .unwrap();
        assert_eq!(audit.intent.version, IntentVersion::One);
        if landed {
            // Step 2 of the older build: its entry holds the fingerprint of version 1.
            by_hand(&root.dir)
                .execute(
                    "INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
                     VALUES (?1, ?2, ?3, ?4, 'open', NULL)",
                    params![
                        [1u8; 16].as_slice(),
                        file.lineage.as_slice(),
                        intent.fingerprint().as_slice(),
                        NOW
                    ],
                )
                .unwrap();
        }
        let read = root.control.witness_command([1; 16]).unwrap().unwrap();
        assert_eq!(read.intent, intent);
        let entry = root.witness.applied([1; 16]).unwrap();
        let expected = match landed {
            true => AuditState::Applied,
            false => AuditState::Failed,
        };
        assert_eq!(settle_of(&read, &file, entry.as_ref()), expected);
    }

    let root = root();
    let writes = raise(40, EXPIRE);
    let intent = as_version_1(
        &root
            .witness
            .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
            .unwrap(),
    );
    let file = root.witness.file().unwrap();
    root.control
        .record_witness_command([2; 16], &intent, "uid:1000", &file, UnixSeconds::new(NOW))
        .unwrap();
    rusqlite::Connection::open(root.dir.path().join(crate::state_file::STATE_FILE))
        .unwrap()
        .execute("UPDATE witness_commands SET intent_version = 2", [])
        .unwrap();
    assert!(matches!(
        root.control.witness_command([2; 16]),
        Err(crate::StoreError::Unreadable { .. })
    ));
}

/// The fingerprint of version 2 changes with the stated EXPIRE and with each side of the quarantine
/// row. The control: version 1 changes with none of them. The id of the command in the quarantine
/// row is no part of it: the intent that `intent_of` reads with no id lands as step 2 with its id.
/// Break: leave the quarantine row out of the hash, and the cases of the quarantine compare equal.
#[test]
fn the_fingerprint_of_version_2_covers_the_stated_expire_and_the_quarantine_row() {
    let root = root();
    let writes = raise(40, EXPIRE);
    let base = root
        .witness
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
        .unwrap();
    let written = base.rows[0].quarantine.unwrap();
    assert_eq!(written.old, None);
    assert_eq!(written.new.until, UnixSeconds::new(NOW + i64::from(EXPIRE)));
    let with = |change: &dyn Fn(&mut IntendedRow)| {
        let mut intent = base.clone();
        change(&mut intent.rows[0]);
        intent
    };
    let side = QuarantineContent {
        until: UnixSeconds::new(NOW),
        max_expire: Some(1),
        ..written.new
    };
    let cases = [
        with(&|row| row.stated = Some(EXPIRE + 1)),
        with(&|row| row.stated = None),
        with(&|row| row.quarantine = None),
        with(&|row| {
            row.quarantine = Some(IntendedQuarantine {
                old: Some(side),
                ..written
            })
        }),
        with(&|row| {
            row.quarantine = Some(IntendedQuarantine {
                new: QuarantineContent {
                    until: UnixSeconds::new(written.new.until.value() + 1),
                    ..written.new
                },
                ..written
            });
        }),
        with(&|row| {
            row.quarantine = Some(IntendedQuarantine {
                new: QuarantineContent {
                    max_expire: None,
                    ..written.new
                },
                ..written
            });
        }),
    ];
    for case in &cases {
        assert_ne!(case.fingerprint(), base.fingerprint(), "{case:?}");
        assert_eq!(
            as_version_1(case).fingerprint(),
            as_version_1(&base).fingerprint(),
            "{case:?}"
        );
    }

    let file = root.witness.file().unwrap();
    let audit = root
        .control
        .record_witness_command([3; 16], &base, "uid:1000", &file, UnixSeconds::new(NOW))
        .unwrap();
    root.witness
        .record_command(&audit.applied_command(), &writes, UnixSeconds::new(NOW))
        .unwrap();
    let rows = root.witness.read_all().unwrap();
    assert_eq!(rows.quarantine[0].command, [3; 16]);
}

/// An audit row of version 2, as the build before version 3 left it at `received`, reads back with
/// no arc and settles by its own fingerprint: `applied` with the entry that the older build wrote.
/// Its control: the same row read as version 3 no longer gives its fingerprint, so the read refuses
/// it. Break: read a row of version 2 as one of version 3, and it fails to read.
#[test]
fn an_audit_row_of_version_2_settles_by_its_own_fingerprint() {
    let root = root();
    let writes = raise(40, EXPIRE);
    let mut intent = root
        .witness
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
        .unwrap();
    intent.version = IntentVersion::Two;
    for row in &mut intent.rows {
        row.quarantine = row.quarantine.map(|written| IntendedQuarantine {
            old: None,
            new: QuarantineContent {
                old: None,
                ..written.new
            },
        });
    }
    let file = root.witness.file().unwrap();
    root.control
        .record_witness_command([1; 16], &intent, "uid:1000", &file, UnixSeconds::new(NOW))
        .unwrap();
    // Step 2 of the older build: its entry holds the fingerprint of version 2.
    by_hand(&root.dir)
        .execute(
            "INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
             VALUES (?1, ?2, ?3, ?4, 'open', NULL)",
            params![
                [1u8; 16].as_slice(),
                file.lineage.as_slice(),
                intent.fingerprint().as_slice(),
                NOW
            ],
        )
        .unwrap();
    let read = root.control.witness_command([1; 16]).unwrap().unwrap();
    assert_eq!(read.intent, intent);
    let entry = root.witness.applied([1; 16]).unwrap();
    assert_eq!(settle_of(&read, &file, entry.as_ref()), AuditState::Applied);

    rusqlite::Connection::open(root.dir.path().join(crate::state_file::STATE_FILE))
        .unwrap()
        .execute("UPDATE witness_commands SET intent_version = 3", [])
        .unwrap();
    assert!(matches!(
        root.control.witness_command([1; 16]),
        Err(crate::StoreError::Unreadable { .. })
    ));
}

/// The fingerprint of version 3 changes with the stated arc and with the arc of each side of the
/// quarantine row. The control: version 2 changes with none of them. Break:
/// leave the arcs out of the hash, and the cases compare equal.
#[test]
fn the_fingerprint_of_version_3_covers_the_arcs_of_old_serials() {
    let root = root();
    let base = root
        .witness
        .intent_of(
            WitnessCommandKind::Raise,
            &raise(40, EXPIRE),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert_eq!(base.version, IntentVersion::Three);
    let written = base.rows[0].quarantine.unwrap();
    assert_eq!(
        written.new.old,
        Some(OldSerials::EVERY),
        "a raise with no statement"
    );
    let with = |change: &dyn Fn(&mut IntendedRow)| {
        let mut intent = base.clone();
        change(&mut intent.rows[0]);
        intent
    };
    let arc = OldSerials::new(Serial::new(10), Serial::new(20));
    let cases = [
        with(&|row| row.stated_old = Some(arc)),
        with(&|row| {
            row.quarantine = Some(IntendedQuarantine {
                new: QuarantineContent {
                    old: Some(arc),
                    ..written.new
                },
                ..written
            });
        }),
        with(&|row| {
            row.quarantine = Some(IntendedQuarantine {
                new: QuarantineContent {
                    old: None,
                    ..written.new
                },
                ..written
            });
        }),
    ];
    let with_old = |old: OldSerials| {
        with(&|row| {
            row.quarantine = Some(IntendedQuarantine {
                old: Some(QuarantineContent {
                    old: Some(old),
                    ..written.new
                }),
                ..written
            });
        })
    };
    assert_ne!(
        with_old(arc).fingerprint(),
        with_old(OldSerials::one(Serial::new(10))).fingerprint(),
        "the arc of the row before"
    );
    for case in &cases {
        assert_ne!(case.fingerprint(), base.fingerprint(), "{case:?}");
        let mut older = case.clone();
        older.version = IntentVersion::Two;
        let mut base_older = base.clone();
        base_older.version = IntentVersion::Two;
        assert_eq!(older.fingerprint(), base_older.fingerprint(), "{case:?}");
    }
}

/// A quarantine row that changes between the read of the intent and step 2 refuses step 2, and
/// nothing of the command lands. The control: with no change, step 2 lands. Break: leave the
/// quarantine row out of the fingerprint, and the step 2 of the changed case lands.
#[test]
fn a_quarantine_row_that_changed_since_step_1_refuses_step_2() {
    for changed in [false, true] {
        let root = root();
        // A first raise leaves a quarantine row of `home.arpa` that the second one meets.
        for (id, serial) in [([1; 16], 40), ([2; 16], 50)] {
            let writes = raise(serial, EXPIRE);
            let intent = root
                .witness
                .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
                .unwrap();
            let file = root.witness.file().unwrap();
            let audit = root
                .control
                .record_witness_command(id, &intent, "uid:1000", &file, UnixSeconds::new(NOW))
                .unwrap();
            if id == [2; 16] && changed {
                by_hand(&root.dir)
                    .execute("UPDATE quarantine SET until = until + 100", [])
                    .unwrap();
            }
            let landed = root.witness.record_command(
                &audit.applied_command(),
                &writes,
                UnixSeconds::new(NOW),
            );
            match (id == [2; 16], changed) {
                (true, true) => {
                    assert!(
                        matches!(landed, Err(crate::StoreError::WitnessIntentMismatch { .. })),
                        "{landed:?}"
                    );
                    assert_eq!(root.witness.read_all().unwrap().rows[0].serial, 40);
                    assert_eq!(root.witness.applied(id).unwrap(), None);
                }
                _ => {
                    landed.unwrap();
                    root.control
                        .settle_witness_command(id, AuditState::Applied, UnixSeconds::new(NOW))
                        .unwrap();
                    root.witness
                        .settle_applied(
                            id,
                            crate::witness::AppliedState::Applied,
                            UnixSeconds::new(NOW),
                        )
                        .unwrap();
                }
            }
        }
        if !changed {
            assert_eq!(root.witness.read_all().unwrap().rows[0].serial, 50);
        }
        assert_eq!(
            root.witness.read_all().unwrap().rows[0].apex,
            apex("home.arpa")
        );
    }
}

/// The read of an intent runs in a savepoint that rolls back, so it keeps neither its rows nor its
/// quarantine rows, also where that rollback fails: the error goes back, and the write around it
/// commits nothing. Break: give the intent with no rollback, and its rows stay in the witness.
#[test]
fn a_read_of_an_intent_keeps_nothing_also_where_its_rollback_fails() {
    let root = root();
    let writes = raise(40, EXPIRE);
    let before = root.witness.read_all().unwrap();

    crate::witness::tests::FAIL_UNDO.with(|fail| fail.set(true));
    let refused = root
        .witness
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("failed this rollback"), "{refused}");
    assert_eq!(root.witness.read_all().unwrap(), before);

    let intent = root
        .witness
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
        .unwrap();
    assert!(intent.rows[0].quarantine.is_some());
    assert_eq!(root.witness.read_all().unwrap(), before);
}

/// Where the read of an intent fails and its rollback fails too, the error of the rollback comes
/// first, with the error of the read in it, and nothing stays. Break: give the error of the read
/// alone, and the failed rollback is lost.
#[test]
fn where_an_intent_and_its_rollback_both_fail_the_rollback_comes_first() {
    let root = root();
    let before = root.witness.read_all().unwrap();
    // A write of a writer, which no command writes: the read of the intent refuses it.
    let writes = [WitnessWrite::Serve(served("home.arpa", 1, 1))];
    let refused = root
        .witness
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("no audited command"), "{refused}");

    crate::witness::tests::FAIL_UNDO.with(|fail| fail.set(true));
    let failed = root
        .witness
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(NOW))
        .unwrap_err();
    assert!(
        matches!(
            &failed,
            crate::StoreError::Failed { operation, problem }
                if operation.starts_with("rolling back")
                    && problem.starts_with("the test seam failed this rollback")
                    && problem.contains(&refused)
        ),
        "{failed:?}"
    );
    assert_eq!(root.witness.read_all().unwrap(), before);
}
