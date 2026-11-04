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
    let control = ControlStore::open(dir.path()).unwrap();
    let (witness, _) = SerialWitness::open(dir.path()).unwrap();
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
                .intent_of(WitnessCommandKind::Raise, &writes, NOW)
                .unwrap(),
        );
        let file = root.witness.file().unwrap();
        let audit = root
            .control
            .record_witness_command([1; 16], &intent, "uid:1000", &file, NOW)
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
            .intent_of(WitnessCommandKind::Raise, &writes, NOW)
            .unwrap(),
    );
    let file = root.witness.file().unwrap();
    root.control
        .record_witness_command([2; 16], &intent, "uid:1000", &file, NOW)
        .unwrap();
    rusqlite::Connection::open(root.dir.path().join(crate::control::FILE))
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
        .intent_of(WitnessCommandKind::Raise, &writes, NOW)
        .unwrap();
    let written = base.rows[0].quarantine.unwrap();
    assert_eq!(written.old, None);
    assert_eq!(written.new.until, NOW + i64::from(EXPIRE));
    let with = |change: &dyn Fn(&mut IntendedRow)| {
        let mut intent = base.clone();
        change(&mut intent.rows[0]);
        intent
    };
    let side = QuarantineContent {
        until: NOW,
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
                    until: written.new.until + 1,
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
        .record_witness_command([3; 16], &base, "uid:1000", &file, NOW)
        .unwrap();
    root.witness
        .record_command(&audit.applied_command(), &writes, NOW)
        .unwrap();
    let rows = root.witness.read_all().unwrap();
    assert_eq!(rows.quarantine[0].command, [3; 16]);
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
                .intent_of(WitnessCommandKind::Raise, &writes, NOW)
                .unwrap();
            let file = root.witness.file().unwrap();
            let audit = root
                .control
                .record_witness_command(id, &intent, "uid:1000", &file, NOW)
                .unwrap();
            if id == [2; 16] && changed {
                by_hand(&root.dir)
                    .execute("UPDATE quarantine SET until = until + 100", [])
                    .unwrap();
            }
            let landed = root
                .witness
                .record_command(&audit.applied_command(), &writes, NOW);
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
                        .settle_witness_command(id, AuditState::Applied, NOW)
                        .unwrap();
                    root.witness
                        .settle_applied(id, crate::witness::AppliedState::Applied, NOW)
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
