//! The decisions, their targets and their receipts.

use super::*;
use crate::witness::{AppliedCommand, AppliedState, FreezeHead, MAX_WITNESS_ROWS, WitnessState};

/// One transaction moves the rows of a signed zone, of an unsigned one and of a new one, keeps the
/// row of a zone that is held, sets "served signed" where the target says so, and ends the decision.
/// The first serial of a row stays, and a new row starts at its serial. Break: take the serial of the
/// target as the first serial of each row.
#[test]
fn a_settle_moves_every_row_and_ends_the_decision() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    serve(&store, "b.test", 1, 6);
    serve(&store, "d.test", 1, 7);
    let targets = vec![
        signed("a.test", Some(base(5)), 8),
        unsigned("b.test", Some(base(6)), 9, SignedFact::Keep),
        signed("c.test", None, 3),
        stays("d.test", Some(base(7))),
    ];
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    assert_eq!(
        at(&store, "a.test"),
        Some((1, 5, 1)),
        "a decision moves no row"
    );
    assert_eq!(signed_names(&store), Vec::<String>::new());

    let first = store
        .settles(&command("g"), &[apex("b.test"), apex("d.test")], AT)
        .unwrap();
    assert_eq!(first, Settled { owed: 2, left: 0 });
    assert_eq!(states(&store, "g").1, None);
    let last = store
        .settles(&command("g"), &[apex("a.test"), apex("c.test")], AT)
        .unwrap();
    assert!(last.is_ended());
    assert_eq!(at(&store, "a.test"), Some((1, 8, 2)));
    assert_eq!(at(&store, "b.test"), Some((1, 9, 4)));
    assert_eq!(at(&store, "c.test"), Some((3, 3, 2)));
    assert_eq!(at(&store, "d.test"), Some((1, 7, 1)));
    assert_eq!(signed_names(&store), ["a.test.", "c.test."]);
    let (targets, result) = states(&store, "g");
    assert_eq!(targets, [(TargetState::Done, Cleanup::None); 4]);
    assert_eq!(result, Some(DecisionResult::Applied));
}

/// A target whose row stays, and one whose new row equals the old one, is owed until a settle names
/// it: the row has the value of the target from the start and proves nothing. Break: count a target
/// as done where the row has its value.
#[test]
fn a_row_with_the_value_of_the_target_does_not_make_it_done() {
    let (_dir, store) = store();
    serve(&store, "gone.test", 1, 5);
    serve(&store, "thaw.test", 1, 6);
    let mut thaw = signed("thaw.test", Some(base(6)), 6);
    thaw.row = TargetRow::Signed(new_row(6, 1));
    thaw.frames = Some(Frames {
        journal: [7; 16],
        first_sequence: 12,
        what: FramesOf::Checksum([8; 32]),
    });
    store
        .decides(
            &decision(
                "g",
                GENERATION,
                vec![stays("gone.test", Some(base(5))), thaw],
            ),
            AT,
        )
        .unwrap();
    let owed = (TargetState::Owed, Cleanup::None);
    assert_eq!(states(&store, "g"), (vec![owed, owed], None));
    let left = store
        .settles(&command("g"), &[apex("thaw.test")], AT)
        .unwrap();
    assert_eq!(left, Settled { owed: 1, left: 0 });
    assert_eq!(
        states(&store, "g"),
        (vec![owed, (TargetState::Done, Cleanup::None)], None)
    );
    assert!(
        store
            .settles(&command("g"), &[apex("gone.test")], AT)
            .unwrap()
            .is_ended()
    );
}

/// A settle again writes nothing of a target that is done, also after its row moved on, and settles
/// the one that is owed. Break: settle a target again where it is done, and the row that moved on is
/// a conflict.
#[test]
fn a_second_settle_leaves_a_target_that_is_done() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    serve(&store, "b.test", 1, 5);
    let both = [apex("a.test"), apex("b.test")];
    store
        .decides(
            &decision(
                "g",
                GENERATION,
                vec![
                    signed("a.test", Some(base(5)), 8),
                    signed("b.test", Some(base(5)), 8),
                ],
            ),
            AT,
        )
        .unwrap();
    store.settles(&command("g"), &both[..1], AT).unwrap();
    // A renewal moved the row of the zone that is done.
    serve(&store, "a.test", 1, 11);
    assert!(store.settles(&command("g"), &both, AT).unwrap().is_ended());
    assert_eq!(at(&store, "a.test"), Some((1, 11, 1)));
    assert_eq!(at(&store, "b.test"), Some((1, 8, 2)));
    // The decision ended, and a third call finds nothing to do.
    let before = dump(&store.lock());
    assert!(
        store
            .settles(&command("g"), &both, UnixSeconds::new(NOW + 9))
            .unwrap()
            .is_ended()
    );
    assert_eq!(dump(&store.lock()), before);
}

/// The error of a write on a row that is owed, or a panic with what came instead.
fn owed<T: std::fmt::Debug>(result: Result<T, StoreError>) {
    match result {
        Err(StoreError::SigningOwed { command, .. }) => assert_eq!(command, "g"),
        other => panic!("not a row that is owed: {other:?}"),
    }
}

/// Only a write to the base or to the value of a target passes on a row that is owed, so the target
/// settles over it. Each audited command there is refused with the decision, also in the read of its
/// intent, whatever the row of the target does. After the decision each of them passes. Breaks: let
/// a serve pass, and the end of signing can never settle. Leave out one of the commands.
#[test]
fn no_other_write_moves_a_row_that_is_owed() {
    let (_dir, store) = store();
    let targets = vec![
        signed("a.test", Some(base(5)), 8),
        unsigned("b.test", Some(base(5)), 9, SignedFact::End),
        stays("c.test", Some(base(5))),
    ];
    let names = ["a.test", "b.test", "c.test"];
    for name in names {
        serve(&store, name, 1, 5);
    }
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    let before = dump(&store.lock());
    let row = |name: &str, serial: u32| WitnessRow {
        max_expire: None,
        ..served(name, 1, serial)
    };
    let head = FreezeHead::NotFrozen;
    let commands = |name: &str| {
        let apex = apex(name);
        [
            WitnessWrite::Accept {
                row: row(name, 9),
                head,
                stated_expire: Some(EXPIRE),
            },
            WitnessWrite::Raise {
                row: WitnessRow {
                    digest: None,
                    ..row(name, 9)
                },
                head,
                stated_expire: Some(EXPIRE),
                stated_old: None,
            },
            WitnessWrite::Reset { apex: apex.clone() },
            WitnessWrite::Forget { apex },
        ]
    };
    for name in names {
        owed(store.record(&[WitnessWrite::Serve(served(name, 1, 6))]));
        store
            .record(&[WitnessWrite::Serve(served(name, 1, 5))])
            .unwrap();
        for write in commands(name) {
            owed(ran(&store, write));
        }
        assert_eq!(at(&store, name), Some((1, 5, 1)));
    }
    let mut there = served("a.test", 1, 8);
    there.digest = Some([2; 32]);
    store.record(&[WitnessWrite::Serve(there)]).unwrap();
    assert_eq!(dump(&store.lock()), before);
    store.settles(&command("g"), &names.map(apex), AT).unwrap();
    // The cleanup of the end of signing is left, and it needs no row.
    assert_eq!(states(&store, "g").1, None);
    for write in [2, 3].map(|at| commands("b.test")[at].clone()) {
        ran(&store, write).unwrap();
    }
}

/// An ordinary read gives each name whose signing or whose hold a decision ended, once that is done. It
/// gives no name whose end is owed or failed, and none whose signing goes on.
/// Breaks: the state of a target does not count. The end of a hold is left out, or it counts as the end
/// of a signing.
#[test]
fn a_read_gives_each_name_whose_signing_or_hold_ended() {
    let (dir, store) = store();
    let targets = vec![
        signed("a.test", Some(base(5)), 8),
        unsigned("b.test", Some(base(5)), 9, SignedFact::End),
        stays("c.test", Some(base(5))),
        unsigned("d.test", Some(base(5)), 9, SignedFact::End),
    ];
    let names = ["a.test", "b.test", "c.test", "d.test"];
    for name in names {
        serve(&store, name, 1, 5);
    }
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    assert_eq!(rows(&store).ended, []);
    store.settles(&command("g"), &names.map(apex), AT).unwrap();
    by_hand(&dir)
        .execute_batch(
            "UPDATE signing_targets SET ends_hold = 1 WHERE name = 'c.test.';
             UPDATE signing_targets SET state = 'failed', cleanup = 'none' WHERE name = 'd.test.'",
        )
        .unwrap();
    let line = |name: &str, is_of_signing: bool| EndedLine {
        command: command("g"),
        apex: apex(name),
        is_of_signing,
    };
    assert_eq!(
        rows(&store).ended,
        [line("b.test", true), line("c.test", false)]
    );
}

/// A write of the writer that fences a row that is owed is refused whole, with a row of the same serial
/// too, and the target settles after it. A target that leaves its row as it stands settles under a
/// fence, so its row can go under one. Break: judge the values of the row alone.
#[test]
fn a_write_that_fences_a_row_that_is_owed_is_refused_whole() {
    let (_dir, store) = store();
    let targets = vec![
        signed("a.test", Some(base(5)), 8),
        unsigned("b.test", Some(base(5)), 9, SignedFact::End),
        stays("c.test", Some(base(5))),
    ];
    let names = ["a.test", "b.test", "c.test"];
    for name in names {
        serve(&store, name, 1, 5);
    }
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    store.settles(&command("g"), &[apex("a.test")], AT).unwrap();
    let fence = |name: &str| {
        WitnessWrite::Import(WitnessRow {
            state: WitnessState::Fenced,
            ..served(name, 1, 5)
        })
    };
    let before = dump(&store.lock());
    owed(store.record(&[
        WitnessWrite::Serve(served("new.test", 1, 1)),
        fence("b.test"),
    ]));
    assert_eq!(dump(&store.lock()), before);
    store.settles(&command("g"), &[apex("b.test")], AT).unwrap();
    store.record(&[fence("c.test")]).unwrap();
    store.settles(&command("g"), &[apex("c.test")], AT).unwrap();
}

/// Run `write` as its audited command does.
pub(super) fn ran(store: &SerialWitness, write: WitnessWrite) -> Result<(), StoreError> {
    let kind = write.command_kind().unwrap();
    let writes = [write];
    let fingerprint = store.intent_of(kind, &writes, AT)?.fingerprint();
    let file = store.file().unwrap();
    let id = RestoreId::random().octets();
    store.record_command(
        &AppliedCommand {
            command: id,
            kind,
            lineage: file.lineage,
            history_lost: file.history_lost,
            fingerprint,
        },
        &writes,
        AT,
    )?;
    store.settle_applied(id, AppliedState::Applied, AT)
}

/// A row that somebody changed by hand to neither the base nor the value of the target settles
/// nothing, not even the good target before it. A row that has the value already settles. Breaks: do
/// not compare the base, and the stray row goes to the target. Compare it alone, and the row that
/// has the value is a conflict.
#[test]
fn a_stray_row_is_a_conflict_and_settles_nothing() {
    let (dir, store) = store();
    for name in ["a.test", "b.test", "c.test"] {
        serve(&store, name, 1, 5);
    }
    let targets = vec![
        signed("a.test", Some(base(5)), 8),
        signed("b.test", Some(base(5)), 9),
        stays("c.test", Some(base(5))),
    ];
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    let mut there = served("a.test", 1, 8);
    there.digest = Some([2; 32]);
    store.record(&[WitnessWrite::Serve(there)]).unwrap();
    by_hand(&dir)
        .execute("UPDATE witness SET serial = 6 WHERE serial = 5", [])
        .unwrap();
    let before = dump(&store.lock());
    for stray in ["b.test", "c.test"] {
        let problem = conflict(store.settles(&command("g"), &[apex("a.test"), apex(stray)], AT));
        assert!(
            problem.contains("neither the base nor the value"),
            "{problem}"
        );
        assert_eq!(dump(&store.lock()), before);
    }
    store.settles(&command("g"), &[apex("a.test")], AT).unwrap();
    assert_eq!(states(&store, "g").0[0].0, TargetState::Done);
}

/// Each decision that could never settle is refused before it is written. The control of each is the
/// same decision without its fault, in the other tests. Break: leave one check out, and its case
/// writes a decision.
#[test]
fn a_decision_that_could_not_settle_is_refused() {
    let (dir, store) = store();
    serve(&store, "a.test", 1, 5);
    serve(&store, "held.test", 1, 5);
    serve(&store, "signed.test", 1, 5);
    store
        .record(&[WitnessWrite::Import(crate::witness::tests::row(
            "fenced.test",
            1,
            5,
            1,
            WitnessState::Fenced,
        ))])
        .unwrap();
    store
        .decides(
            &decision(
                "s",
                GENERATION,
                vec![signed("signed.test", Some(base(5)), 6)],
            ),
            AT,
        )
        .unwrap();
    store
        .settles(&command("s"), &[apex("signed.test")], AT)
        .unwrap();
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    store
        .holds(
            &[NewHold {
                apex: apex("held.test"),
                word: HoldWord::Node,
            }],
            HoldCause::KeyFile,
            AT,
        )
        .unwrap();
    store
        .decides(
            &decision("o", DecisionKind::Keys, vec![stays("owed.test", None)]),
            AT,
        )
        .unwrap();
    let held = Some(base(5));
    let frames = |octets: usize| {
        Some(Frames {
            journal: [1; 16],
            first_sequence: 1,
            what: FramesOf::Octets(vec![0; octets]),
        })
    };
    let cases: Vec<(&str, DecisionKind, Vec<SigningTarget>, &str)> = vec![
        ("no target", GENERATION, vec![], "has a target"),
        (
            "release",
            DecisionKind::Release,
            vec![stays("a.test", held)],
            "one transaction",
        ),
        (
            "no name",
            GENERATION,
            vec![SigningTarget {
                apex: vec![1],
                ..stays("a.test", held)
            }],
            "no name",
        ),
        (
            "twice",
            GENERATION,
            vec![stays("a.test", held), stays("a.test", held)],
            "two targets",
        ),
        (
            "base",
            GENERATION,
            vec![signed("a.test", Some(base(4)), 8)],
            "not the base",
        ),
        (
            "no row",
            GENERATION,
            vec![signed("a.test", None, 8)],
            "not the base",
        ),
        (
            "back",
            GENERATION,
            vec![signed("a.test", held, 4)],
            "not ahead",
        ),
        (
            "other records",
            GENERATION,
            vec![signed("a.test", held, 5)],
            "names other records",
        ),
        (
            "fenced",
            GENERATION,
            vec![signed("fenced.test", held, 8)],
            "fenced",
        ),
        (
            "held",
            GENERATION,
            vec![signed("held.test", held, 8)],
            "is held",
        ),
        (
            "held, left",
            GENERATION,
            vec![leaves("held.test", held, None)],
            "is held",
        ),
        (
            "other hold",
            GENERATION,
            vec![leaves("held.test", held, Some(ID))],
            "another restore",
        ),
        (
            "no hold",
            GENERATION,
            vec![leaves("a.test", held, Some(ID))],
            "another restore",
        ),
        (
            "still signed",
            GENERATION,
            vec![
                unsigned("signed.test", Some(on), 9, SignedFact::Keep),
                stays("b.test", None),
            ],
            "does not end that",
        ),
        (
            "owed",
            DecisionKind::Keys,
            vec![stays("owed.test", None)],
            "another open decision",
        ),
        (
            "signed, keeps",
            GENERATION,
            vec![SigningTarget {
                fact: SignedFact::Keep,
                ..signed("a.test", held, 8)
            }],
            "a signed target sets",
        ),
        (
            "no key",
            GENERATION,
            vec![SigningTarget {
                key_after: None,
                ..signed("a.test", held, 8)
            }],
            "a signed target sets",
        ),
        (
            "no source",
            GENERATION,
            vec![SigningTarget {
                source: None,
                ..signed("a.test", held, 8)
            }],
            "digest of its source",
        ),
        (
            "ends a hold, no permission",
            GENERATION,
            vec![SigningTarget {
                permission: None,
                ends_hold: Some(None),
                ..leaves("held.test", held, None)
            }],
            "has a permission",
        ),
        (
            "ends signing, no permission",
            GENERATION,
            vec![SigningTarget {
                permission: None,
                ..leaves("signed.test", Some(on), None)
            }],
            "has a permission",
        ),
        (
            "keys of two zones",
            DecisionKind::Keys,
            vec![signed("a.test", held, 8), stays("b.test", None)],
            "about one zone",
        ),
        (
            "keys, ends",
            DecisionKind::Keys,
            vec![leaves("a.test", held, None)],
            "ends no signing",
        ),
        (
            "itself",
            DecisionKind::Generation {
                revision: 8,
                before: BEFORE,
            },
            vec![stays("a.test", held)],
            "replaces itself",
        ),
        (
            "no signed zone",
            GENERATION,
            vec![unsigned("a.test", held, 9, SignedFact::Keep)],
            "no zone that is or was signed",
        ),
        (
            "stays, sets",
            GENERATION,
            vec![SigningTarget {
                fact: SignedFact::Set,
                ..stays("a.test", held)
            }],
            "only a signed target",
        ),
        (
            "keeps, ends hold",
            GENERATION,
            vec![SigningTarget {
                ends_hold: Some(None),
                ..stays("held.test", held)
            }],
            "end of signing alone",
        ),
        (
            "retires, keeps",
            GENERATION,
            vec![SigningTarget {
                fact: SignedFact::Keep,
                ..leaves("a.test", held, None)
            }],
            "only an end of signing",
        ),
        (
            "retires, no other key",
            DecisionKind::Keys,
            vec![SigningTarget {
                key_after: Some([5; 32]),
                ..replaces("a.test", held)
            }],
            "only an end of signing",
        ),
        (
            "retires, no new key",
            DecisionKind::Keys,
            vec![SigningTarget {
                key_after: None,
                ..replaces("a.test", held)
            }],
            "only an end of signing",
        ),
        (
            "retires, unsigned",
            GENERATION,
            vec![
                SigningTarget {
                    row: unsigned("a.test", held, 9, SignedFact::Keep).row,
                    ..replaces("a.test", held)
                },
                signed("b.test", None, 8),
            ],
            "only an end of signing",
        ),
        (
            "ends, replaces",
            GENERATION,
            vec![SigningTarget {
                key_after: Some([6; 32]),
                ..leaves("a.test", held, None)
            }],
            "only an end of signing",
        ),
        (
            "retires no key",
            DecisionKind::Keys,
            vec![SigningTarget {
                key_before: None,
                ..replaces("a.test", held)
            }],
            "names the file that goes",
        ),
        (
            "leave moves",
            DecisionKind::Leave,
            vec![unsigned("a.test", held, 9, SignedFact::End)],
            "keeps its row",
        ),
        (
            "no frames",
            GENERATION,
            vec![SigningTarget {
                frames: frames(0),
                ..stays("a.test", held)
            }],
            "frames",
        ),
        (
            "long frames",
            GENERATION,
            vec![SigningTarget {
                frames: frames(MAX_FRAMES + 1),
                ..stays("a.test", held)
            }],
            "frames",
        ),
        (
            "long evidence",
            GENERATION,
            vec![SigningTarget {
                permission: Some(Permission::shown(PermissionEvidence {
                    text: "e".repeat(MAX_EVIDENCE + 1),
                    at: AT,
                })),
                ..stays("a.test", held)
            }],
            "past its limit",
        ),
        (
            "long name",
            GENERATION,
            vec![SigningTarget {
                retired_name: Some("n".repeat(MAX_RETIRED_NAME + 1)),
                ..leaves("a.test", held, None)
            }],
            "past its limit",
        ),
        (
            "long zone",
            GENERATION,
            vec![SigningTarget {
                zone_id: Some("z".repeat(MAX_ZONE_ID + 1)),
                ..stays("a.test", held)
            }],
            "past its limit",
        ),
        (
            "revision",
            DecisionKind::Generation {
                revision: u64::MAX,
                before: None,
            },
            vec![stays("a.test", held)],
            "a revision past",
        ),
    ];
    let before = dump(&store.lock());
    for (name, kind, targets, words) in cases {
        let problem = refused(store.decides(&decision("x", kind, targets), AT));
        assert!(problem.contains(words), "{name}: {problem}");
        assert_eq!(dump(&store.lock()), before, "{name}");
    }
    let again = decision("s", DecisionKind::Keys, vec![stays("a.test", held)]);
    assert!(refused(store.decides(&again, AT)).contains("already"));
    // A lost history refuses a target that starts a row, and one whose row stands passes.
    by_hand(&dir)
        .execute("UPDATE store SET history_lost = 1", [])
        .unwrap();
    let new = decision("x", GENERATION, vec![signed("new.test", None, 8)]);
    assert!(refused(store.decides(&new, AT)).contains("history of the witness is lost"));
    let stands = decision("x", GENERATION, vec![signed("a.test", held, 8)]);
    store.decides(&stands, AT).unwrap();
}

/// A decision at the limit of each text and of the frames goes in and reads back equal. Break: a
/// limit one octet lower in the read or in a CHECK of the table.
#[test]
fn a_decision_at_its_limits_reads_back_as_it_went_in() {
    let (_dir, store) = store();
    let widest = SigningTarget {
        zone_id: Some("z".repeat(MAX_ZONE_ID)),
        frames: Some(Frames {
            journal: [7; 16],
            first_sequence: u64::try_from(i64::MAX).unwrap(),
            what: FramesOf::Octets(vec![9; MAX_FRAMES]),
        }),
        permission: Some(Permission::shown(PermissionEvidence {
            text: "e".repeat(MAX_EVIDENCE),
            at: AT,
        })),
        retired_name: Some("n".repeat(MAX_RETIRED_NAME)),
        ..leaves("wide.test", None, None)
    };
    let new = decision(
        &"c".repeat(CommandId::MAX_LEN),
        GENERATION,
        vec![widest.clone()],
    );
    store.decides(&new, AT).unwrap();
    let found = store.decision(&new.command).unwrap().unwrap();
    assert_eq!(found.head.kind, GENERATION);
    assert_eq!(found.head.decided_at, AT);
    assert_eq!(found.targets[0].target, widest);
    assert_eq!(rows(&store).decisions, [found.head]);
    crate::state_file::witness_rows_read(&store.lock())
        .unwrap()
        .unwrap();
    assert_eq!(store.decision(&command("none")).unwrap(), None);
}

/// A target that brings another key file names the retired name of the old one, with a row that stays
/// and with a signed one, also in a generation. It reads back while it is owed, it ends with its row,
/// and it has no cleanup. Break: allow the name for an end of signing alone, or give each target with
/// the name a cleanup.
#[test]
fn a_key_file_that_is_replaced_keeps_its_retired_name() {
    for (kind, target) in [
        (DecisionKind::Keys, replaces("a.test", None)),
        (GENERATION, replaces("a.test", None)),
        (
            GENERATION,
            SigningTarget {
                key_before: Some([5; 32]),
                key_after: Some([6; 32]),
                retired_name: Some(String::from("keys.retired-3.toml")),
                ..signed("a.test", None, 8)
            },
        ),
    ] {
        let (_dir, store) = store();
        let id = command("k");
        store
            .decides(&decision("k", kind, vec![target.clone()]), AT)
            .unwrap();
        let owed = store.decision(&id).unwrap().unwrap().targets.remove(0);
        assert_eq!((owed.target, owed.state), (target, TargetState::Owed));
        assert_eq!(owed.cleanup, Cleanup::None);
        store.settles(&id, &[apex("a.test")], AT).unwrap();
        let done = store.decision(&id).unwrap().unwrap();
        assert!(done.head.end.is_some());
        assert_eq!(done.targets[0].cleanup, Cleanup::None);
    }
}

/// A target whose row stays fails alone after the pointer where its key file changes, also a first
/// one, and its hold and its row stay. Any other one that is not signed stays owed. Breaks: only a
/// signed target fails alone; each one does; the hold goes with the failure.
#[test]
fn a_key_file_that_is_wrong_fails_its_target_alone() {
    let first = SigningTarget {
        key_before: None,
        retired_name: None,
        ..replaces("a.test", Some(base(5)))
    };
    for target in [replaces("a.test", Some(base(5))), first] {
        let (_dir, store) = store();
        serve(&store, "a.test", 1, 5);
        let hold = NewHold {
            apex: apex("a.test"),
            word: HoldWord::Node,
        };
        store.holds(&[hold], HoldCause::KeyFile, AT).unwrap();
        let others = [
            stays("b.test", None),
            unsigned("c.test", None, 9, SignedFact::Keep),
        ];
        let new = decision("g", GENERATION, [vec![target], others.to_vec()].concat());
        store.decides(&new, AT).unwrap();
        let before = rows(&store).holds;
        let (g, after) = (command("g"), basis(&store, AFTER));
        let fail = |name: &str| {
            store.fail_target(&g, &apex(name), ("p", Some(KeyStood::NotAfter)), &after, AT)
        };
        for other in ["b.test", "c.test"] {
            assert!(refused(fail(other).map(drop)).contains("can fail alone"));
        }
        assert_eq!(fail("a.test").unwrap().owed, 2);
        let settled = store.settle(&g, &[apex("b.test"), apex("c.test")], &after, AT);
        assert!(settled.unwrap().is_ended());
        let stored = store.decision(&g).unwrap().unwrap();
        assert_eq!(stored.targets[0].state, TargetState::Failed);
        assert_eq!(stored.targets[0].problem.as_deref(), Some("p"));
        assert_eq!(rows(&store).holds, before);
        assert_eq!(before.len(), 1);
    }
}

/// A signed zone goes on with the key file that is in place when its change fails, alone or as a
/// whole: with the one of before, no renewal takes the one of after. A failure that does not say
/// which one stands changes nothing. An apex that was never served signed gets no fact, and one whose
/// row stays keeps the key of the version that served. Breaks: the key of before stays; the failure
/// needs no word; the fact is added.
#[test]
fn a_change_that_failed_names_the_key_file_in_place() {
    const FROM: [u8; 32] = [5; 32];
    const TO: [u8; 32] = [6; 32];
    let key_of = |store: &SerialWitness| {
        let signed = rows(store).served_signed;
        signed.first().map(|signed| signed.key)
    };
    type Of = fn(Option<BaseRow>) -> SigningTarget;
    /// The target, whether the zone was served, the word, and the key that the zone then has.
    type Case = (Of, bool, KeyStood, Option<Option<[u8; 32]>>);
    let changed: Of = |base| SigningTarget {
        key_before: Some(FROM),
        key_after: Some(TO),
        retired_name: None,
        ..signed("a.test", base, 7)
    };
    let stays: Of = |base| replaces("a.test", base);
    let cases: [Case; 4] = [
        (changed, true, KeyStood::After, Some(Some(TO))),
        (changed, true, KeyStood::NotAfter, Some(Some(FROM))),
        (changed, false, KeyStood::After, None),
        (stays, true, KeyStood::After, Some(Some(FROM))),
    ];
    for (of, served, stood, key) in cases {
        for alone in [true, false] {
            let (_dir, store) = store();
            let mut on = None;
            if served {
                let first = decision("s", GENERATION, vec![signed("a.test", None, 6)]);
                store.decides(&first, AT).unwrap();
                store.settles(&command("s"), &[apex("a.test")], AT).unwrap();
                on = Some(BaseRow {
                    digest: Some([2; 32]),
                    ..base(6)
                });
            }
            let target = of(on);
            store
                .decides(&decision("k", GENERATION, vec![target.clone()]), AT)
                .unwrap();
            let (k, is) = (command("k"), apex("a.test"));
            let fail = |stood: Option<KeyStood>| match alone {
                true => {
                    let after = basis(&store, AFTER);
                    store
                        .fail_target(&k, &is, ("p", stood), &after, AT)
                        .map(drop)
                }
                false => {
                    let stood: Vec<_> =
                        stood.map(|stood| (is.clone(), stood)).into_iter().collect();
                    store.fail_decision(&k, ("p", &stood), &basis(&store, BEFORE), AT)
                }
            };
            let case = format!("{stood:?}, served: {served}, alone: {alone}");
            if matches!(target.row, TargetRow::Signed(_)) {
                let before = key_of(&store);
                assert!(refused(fail(None)).contains("which key file"), "{case}");
                assert_eq!(key_of(&store), before, "{case}");
                assert!(
                    store.decision(&k).unwrap().unwrap().head.end.is_none(),
                    "{case}"
                );
            }
            for _ in 0..2 {
                fail(Some(stood)).unwrap();
                assert_eq!(key_of(&store), key, "{case}");
            }
        }
    }
}

/// A change that fails as a whole gives each zone the word at its own apex, whatever the order of the
/// words. One word that is missing refuses the whole failure. A zone that was never signed needs a
/// word where its change brings a first key file, and an unsigned one with a frame needs none.
/// Breaks: the words are taken in their order; a target with no key file of before needs no word.
#[test]
fn a_change_that_failed_takes_each_word_at_its_apex() {
    const FROM: [u8; 32] = [5; 32];
    const TO: [u8; 32] = [6; 32];
    let names = ["a.test", "b.test", "c.test"];
    let (_dir, store) = store();
    let first = names.map(|name| signed(name, None, 6)).to_vec();
    store
        .decides(&decision("s", GENERATION, first), AT)
        .unwrap();
    store.settles(&command("s"), &names.map(apex), AT).unwrap();
    let on = Some(BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    });
    let changed = names.map(|name| SigningTarget {
        key_before: Some(FROM),
        key_after: Some(TO),
        ..signed(name, on, 7)
    });
    let mut targets = changed.to_vec();
    targets.push(signed("d.test", None, 7));
    targets.push(SigningTarget {
        frames: Some(Frames {
            journal: [1; 16],
            first_sequence: 1,
            what: FramesOf::Octets(vec![0; 8]),
        }),
        ..unsigned("e.test", None, 7, SignedFact::Keep)
    });
    store
        .decides(&decision("k", GENERATION, targets), AT)
        .unwrap();
    let (after, not) = (KeyStood::After, KeyStood::NotAfter);
    let words = [
        ("d.test", after),
        ("c.test", after),
        ("b.test", not),
        ("a.test", after),
    ]
    .map(|(name, stood)| (apex(name), stood));
    let k = command("k");
    let fail = |words: &[(Vec<u8>, KeyStood)]| {
        store.fail_decision(&k, ("p", words), &basis(&store, BEFORE), AT)
    };
    let stands = dump(&store.lock());
    for missing in 0..words.len() {
        let mut some = words.to_vec();
        let (gone, _) = some.remove(missing);
        assert!(refused(fail(&some)).contains("which key file"), "{gone:?}");
        assert_eq!(dump(&store.lock()), stands, "{gone:?}");
    }
    fail(&words).unwrap();
    let keys: Vec<_> = rows(&store)
        .served_signed
        .into_iter()
        .map(|signed| (signed.apex, signed.key))
        .collect();
    let expected = [("a.test", TO), ("b.test", FROM), ("c.test", TO)];
    assert_eq!(keys, expected.map(|(name, key)| (apex(name), Some(key))));
}

/// The end of signing of an apex that is held and gone is one transaction: the hold and the fact go,
/// the target is done, and the cleanup alone is left. The row of the witness stays. Break: leave the
/// hold, or write the target as owed.
#[test]
fn a_leave_ends_the_hold_at_once_and_leaves_the_cleanup() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    store
        .decides(
            &decision("s", GENERATION, vec![signed("a.test", Some(base(5)), 6)]),
            AT,
        )
        .unwrap();
    store.settles(&command("s"), &[apex("a.test")], AT).unwrap();
    store
        .restore_signing(&restore_of(ID, true, &|_, _| HoldWord::Node), AT)
        .unwrap();
    // With no copy in the archive the facts are lost, and a start holds each zone first.
    let early = decision("l", DecisionKind::Leave, vec![leaves("a.test", None, None)]);
    assert!(refused(store.decides(&early, AT)).contains("are lost"));
    store.holds(&[], HoldCause::LostFacts, AT).unwrap();
    assert_eq!(
        holds_of(&store),
        [(String::from("a.test."), HoldWord::Node, Some(ID))]
    );
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    store
        .decides(
            &decision(
                "l",
                DecisionKind::Leave,
                vec![leaves("a.test", Some(on), Some(ID))],
            ),
            AT,
        )
        .unwrap();
    assert_eq!(holds_of(&store), []);
    assert_eq!(signed_names(&store), Vec::<String>::new());
    assert_eq!(at(&store, "a.test"), Some((1, 6, 2)));
    assert_eq!(
        states(&store, "l"),
        (vec![(TargetState::Done, Cleanup::Left)], None)
    );
    assert_eq!(
        store.decision(&command("l")).unwrap().unwrap().head.restore,
        Some(ID)
    );
    // A cleanup that is left is a change that was made, so the decision cannot fail as a whole.
    assert!(refused(store.fails(&command("l"), "no", AT)).contains("change is made"));
}

/// A signed target of a generation can fail alone, with its problem, and its row stays. The decision
/// ends as applied once nothing else is owed. No other target can fail alone, and no target of a
/// change with no pointer. Break: let an unsigned target fail, and the end of a signing is lost.
#[test]
fn only_a_signed_target_of_a_generation_fails_alone() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    serve(&store, "b.test", 1, 5);
    let targets = vec![
        signed("a.test", Some(base(5)), 8),
        unsigned("b.test", Some(base(5)), 9, SignedFact::Keep),
    ];
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    let fail =
        |name: &str, at: &str| store.fails_target(&command(name), &apex(at), "it differs", AT);
    assert!(refused(fail("g", "b.test")).contains("only a signed target"));
    assert_eq!(fail("g", "a.test").unwrap(), Settled { owed: 1, left: 0 });
    assert_eq!(fail("g", "a.test").unwrap(), Settled { owed: 1, left: 0 });
    let settled = store
        .settles(&command("g"), &[apex("a.test"), apex("b.test")], AT)
        .unwrap();
    assert!(settled.is_ended());
    assert_eq!(
        at(&store, "a.test"),
        Some((1, 5, 1)),
        "a failed target moves no row"
    );
    let found = store.decision(&command("g")).unwrap().unwrap();
    assert_eq!(found.targets[0].state, TargetState::Failed);
    assert_eq!(found.targets[0].problem.as_deref(), Some("it differs"));
    assert_eq!(states(&store, "g").1, Some(DecisionResult::Applied));

    let done = BaseRow {
        digest: Some([4; 32]),
        ..base(9)
    };
    store
        .decides(
            &decision(
                "k",
                DecisionKind::Keys,
                vec![signed("b.test", Some(done), 12)],
            ),
            AT,
        )
        .unwrap();
    assert!(refused(fail("k", "b.test")).contains("fails as a whole"));
}

/// A decision fails as a whole before its pointer: what is owed fails, no cleanup is left, a row that
/// moved before the pointer stays, and the words of the problem are cut at a character. After a
/// signed row moved, it cannot fail. Break: leave the cleanup, and the decision is ended with work
/// left, which no read takes.
#[test]
fn a_decision_fails_as_a_whole_only_before_its_pointer() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    serve(&store, "b.test", 1, 5);
    let targets = |serial: u32| {
        vec![
            unsigned("a.test", Some(base(5)), serial, SignedFact::Keep),
            unsigned("b.test", Some(base(5)), serial, SignedFact::End),
        ]
    };
    store
        .decides(&decision("g", GENERATION, targets(8)), AT)
        .unwrap();
    store.settles(&command("g"), &[apex("a.test")], AT).unwrap();
    let words = "\u{e9}".repeat(MAX_PROBLEM);
    store.fails(&command("g"), &words, AT).unwrap();
    assert_eq!(
        states(&store, "g"),
        (
            vec![
                (TargetState::Done, Cleanup::None),
                (TargetState::Failed, Cleanup::None)
            ],
            Some(DecisionResult::Failed)
        )
    );
    assert_eq!(at(&store, "a.test"), Some((1, 8, 4)));
    let end = rows(&store).decisions[0].end.clone().unwrap();
    assert_eq!(end.problem.unwrap(), "\u{e9}".repeat(MAX_PROBLEM / 2));
    // A second call keeps the first end.
    store
        .fails(&command("g"), "other", UnixSeconds::new(NOW + 1))
        .unwrap();
    assert_eq!(rows(&store).decisions[0].end.clone().unwrap().at, AT);

    store
        .decides(
            &decision(
                "h",
                GENERATION,
                vec![signed("b.test", Some(base(5)), 6), stays("c.test", None)],
            ),
            AT,
        )
        .unwrap();
    store.settles(&command("h"), &[apex("b.test")], AT).unwrap();
    assert!(refused(store.fails(&command("h"), "no", AT)).contains("change is made"));
}

/// A receipt goes with its targets, an open decision does not, and one that is gone is no error.
/// Break: delete whatever stands.
#[test]
fn only_an_ended_decision_is_forgotten() {
    let (_dir, store) = store();
    store
        .decides(&decision("g", GENERATION, vec![stays("a.test", None)]), AT)
        .unwrap();
    assert!(refused(store.forgets(&command("g"))).contains("open"));
    store.settles(&command("g"), &[apex("a.test")], AT).unwrap();
    store.forgets(&command("g")).unwrap();
    store.forgets(&command("g")).unwrap();
    assert_eq!(rows(&store).decisions, []);
    let targets: i64 = store
        .lock()
        .query_row("SELECT COUNT(*) FROM signing_targets", [], |row| row.get(0))
        .unwrap();
    assert_eq!(targets, 0);
}

/// Each write that a caller planned before a restore, a loss or a move of the pointer writes nothing.
/// The base row of the decision stays the same in each, so nothing else tells. Breaks: compare no
/// restore, and an old plan becomes a decision of the new restore. Compare no mark, and an old list
/// of holds takes the mark of a new loss away.
#[test]
fn a_write_with_an_older_basis_is_refused() {
    let (dir, store) = store();
    serve(&store, "a.test", 1, 5);
    let new = decision("g", GENERATION, vec![signed("a.test", Some(base(5)), 8)]);
    let (this, at_a) = (command("g"), apex("a.test"));
    let every = |old: &SigningBasis, what: &str| {
        let before = dump(&store.lock());
        for error in [
            store.decide(&new, old, AT),
            store
                .settle(&this, std::slice::from_ref(&at_a), old, AT)
                .map(drop),
            store
                .fail_target(&this, &at_a, ("p", Some(KeyStood::NotAfter)), old, AT)
                .map(drop),
            store.fail_decision(
                &this,
                ("p", &[(apex("a.test"), KeyStood::NotAfter)]),
                old,
                AT,
            ),
            store
                .clean(&this, &at_a, &DebtEnd::NoFile, old, AT)
                .map(drop),
            store.forget_decision(&this, old),
            store.hold(&[], HoldCause::LostFacts, old, AT),
        ] {
            assert!(
                matches!(&error, Err(StoreError::SigningStale { what: found }) if *found == what),
                "{error:?}"
            );
        }
        assert_eq!(dump(&store.lock()), before);
    };
    let first = basis(&store, BEFORE);
    let (_copy_dir, copy) = super::store();
    let (_ledger_dir, ledger) = super::restore::ledger();
    store
        .merge(
            &copy,
            &ledger,
            &restore_of(ID, true, &|_, _| HoldWord::Node),
            AT,
        )
        .unwrap();
    every(&first, "last restore");
    let second = basis(&store, BEFORE);
    store
        .restore_signing(&restore_of(ID2, true, &|_, _| HoldWord::Node), AT)
        .unwrap();
    every(&second, "last restore");
    let third = SigningBasis {
        lost: None,
        ..basis(&store, BEFORE)
    };
    every(&third, "loss of the facts");
    by_hand(&dir)
        .execute("UPDATE store SET signing_lost = signing_lost + 1", [])
        .unwrap();
    assert!(rows(&store).lost.is_some());
    store.holds(&[], HoldCause::LostFacts, AT).unwrap();
    store.decides(&new, AT).unwrap();
}

/// Each write on a decision of a generation needs the pointer of its phase. A signed target settles
/// and fails after the pointer moved alone, an unsigned one settles before it too, and the whole
/// decision fails before it alone, also where a target failed. No write passes on an unrelated
/// revision. Break: leave the revision out of one write, or let a target that failed count as
/// before the pointer: the end of signing of `c.test` is then lost.
#[test]
fn each_write_on_a_generation_needs_its_phase() {
    let (_dir, store) = store();
    for name in ["a.test", "b.test", "c.test"] {
        serve(&store, name, 1, 5);
    }
    let targets = vec![
        signed("a.test", Some(base(5)), 8),
        unsigned("b.test", Some(base(5)), 9, SignedFact::Keep),
        unsigned("c.test", Some(base(5)), 9, SignedFact::End),
    ];
    let new = decision("g", GENERATION, targets);
    let g = command("g");
    let stale = |result: Result<(), StoreError>| {
        assert!(
            matches!(
                result,
                Err(StoreError::SigningStale {
                    what: "active revision"
                })
            ),
            "{result:?}"
        );
    };
    let (before, after) = (basis(&store, BEFORE), basis(&store, AFTER));
    for other in [Some(7), None, AFTER] {
        stale(store.decide(&new, &basis(&store, other), AT));
    }
    store.decide(&new, &before, AT).unwrap();
    let settle =
        |name: &str, with: &SigningBasis| store.settle(&g, &[apex(name)], with, AT).map(drop);
    for other in [Some(7), None] {
        let other = basis(&store, other);
        for name in ["a.test", "b.test", "c.test"] {
            stale(settle(name, &other));
        }
        stale(
            store
                .fail_target(
                    &g,
                    &apex("a.test"),
                    ("p", Some(KeyStood::NotAfter)),
                    &other,
                    AT,
                )
                .map(drop),
        );
        stale(store.fail_decision(
            &g,
            ("p", &[(apex("a.test"), KeyStood::NotAfter)]),
            &other,
            AT,
        ));
    }
    stale(settle("a.test", &before));
    stale(settle("c.test", &before));
    stale(
        store
            .fail_target(
                &g,
                &apex("a.test"),
                ("p", Some(KeyStood::NotAfter)),
                &before,
                AT,
            )
            .map(drop),
    );
    stale(store.fail_decision(
        &g,
        ("p", &[(apex("a.test"), KeyStood::NotAfter)]),
        &after,
        AT,
    ));
    settle("b.test", &before).unwrap();

    store
        .fail_target(
            &g,
            &apex("a.test"),
            ("p", Some(KeyStood::NotAfter)),
            &after,
            AT,
        )
        .unwrap();
    let stands = dump(&store.lock());
    for with in [&before, &after] {
        assert!(
            refused(store.fail_decision(
                &g,
                ("p", &[(apex("a.test"), KeyStood::NotAfter)]),
                with,
                AT
            ))
            .contains("change is made")
        );
    }
    assert_eq!(dump(&store.lock()), stands);
    settle("c.test", &after).unwrap();
    assert!(store.cleans(&g, &apex("c.test"), None).unwrap().is_ended());
}

/// A generation beside one that owes a target is refused: the pointer could never name both. A
/// change of keys of another zone is not, and a cleanup that is left stops no generation. Break: let
/// the second one in.
#[test]
fn one_generation_at_a_time_owes_a_target() {
    let (_dir, store) = store();
    let ends = decision("g", GENERATION, vec![leaves("a.test", None, None)]);
    let next = decision("h", GENERATION, vec![signed("b.test", None, 3)]);
    store.decides(&ends, AT).unwrap();
    assert!(refused(store.decides(&next, AT)).contains("another generation"));
    let keys = decision("k", DecisionKind::Keys, vec![signed("c.test", None, 3)]);
    store.decides(&keys, AT).unwrap();
    store.settles(&command("g"), &[apex("a.test")], AT).unwrap();
    store.decides(&next, AT).unwrap();
}

/// The cleanup of an end of signing ends the decision, after the row alone. It says "missing" where
/// the record has a key file and none is there, and it refuses a key file that is not the one of the
/// record, which somebody changed. Break: do not compare the identity, and the caller learns nothing
/// of the file that it is about to call retired.
#[test]
fn a_cleanup_ends_the_decision_and_compares_the_key_file() {
    let key = Some([5; 32]);
    let no_key = SigningTarget {
        key_before: None,
        retired_name: None,
        ..leaves("a.test", None, None)
    };
    for (target, wrong, found, over) in [
        (
            leaves("a.test", None, None),
            Some(Some([6; 32])),
            key,
            Cleanup::Done,
        ),
        (leaves("a.test", None, None), None, None, Cleanup::Missing),
        (no_key, Some(key), None, Cleanup::Done),
    ] {
        let (_dir, store) = store();
        let (g, a) = (command("g"), apex("a.test"));
        store
            .decides(&decision("g", GENERATION, vec![target]), AT)
            .unwrap();
        assert!(refused(store.cleans(&g, &a, found)).contains("is owed"));
        store.settles(&g, std::slice::from_ref(&a), AT).unwrap();
        if let Some(wrong) = wrong {
            assert!(refused(store.cleans(&g, &a, wrong)).contains("not the one of the record"));
        }
        assert!(store.cleans(&g, &a, found).unwrap().is_ended());
        let ended = (
            vec![(TargetState::Done, over)],
            Some(DecisionResult::Applied),
        );
        assert_eq!(states(&store, "g"), ended);
        assert!(store.cleans(&g, &a, Some([9; 32])).unwrap().is_ended());
        assert_eq!(states(&store, "g"), ended);
    }
}

/// A start holds a zone whose key file changed while its end of signing is owed, after another
/// target of the generation settled. With the permission in the record, the end takes the hold with
/// it. With none, as for a zone that was never served signed, the row moves and the hold stays. Both
/// end. Break: leave the target as it was, and no call ends the decision.
#[test]
fn an_end_of_signing_goes_past_a_hold_that_came_after_it() {
    for permitted in [true, false] {
        let (dir, store) = store();
        serve(&store, "b.test", 1, 5);
        let ends = SigningTarget {
            permission: permitted.then_some(Permission::asked([6; 16])),
            ..unsigned("b.test", Some(base(5)), 9, SignedFact::End)
        };
        let targets = vec![signed("a.test", None, 3), ends];
        store
            .decides(&decision("g", GENERATION, targets), AT)
            .unwrap();
        store.settles(&command("g"), &[apex("a.test")], AT).unwrap();
        let hold = NewHold {
            apex: apex("b.test"),
            word: HoldWord::Node,
        };
        store.holds(&[hold], HoldCause::KeyFile, AT).unwrap();
        drop(store);
        let store = crate::state_file::testing::witness(dir.path()).unwrap();
        crate::state_file::witness_rows_read(&store.lock())
            .unwrap()
            .unwrap();
        store.settles(&command("g"), &[apex("b.test")], AT).unwrap();
        assert_eq!(at(&store, "b.test"), Some((1, 9, 4)));
        assert_eq!(holds_of(&store).is_empty(), permitted);
        assert!(
            store
                .cleans(&command("g"), &apex("b.test"), None)
                .unwrap()
                .is_ended()
        );
    }
}

/// A decision from before the last restore never runs, and its receipt can go. A command that the
/// store does not hold is its own error. Break: compare no id of the decision, and a settle says
/// that a void decision is applied.
#[test]
fn a_decision_of_an_older_restore_never_runs_and_its_receipt_goes() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    let (this, gone, at_a) = (command("g"), command("none"), apex("a.test"));
    store
        .decides(
            &decision("g", GENERATION, vec![signed("a.test", Some(base(5)), 8)]),
            AT,
        )
        .unwrap();
    store
        .restore_signing(&restore_of(ID, true, &|_, _| HoldWord::None), AT)
        .unwrap();
    let before = dump(&store.lock());
    let each = |command: &CommandId| {
        [
            store
                .settles(command, std::slice::from_ref(&at_a), AT)
                .map(drop),
            store.fails_target(command, &at_a, "p", AT).map(drop),
            store.fails(command, "p", AT),
            store.cleans(command, &at_a, None).map(drop),
        ]
    };
    for error in each(&this) {
        assert!(
            matches!(&error, Err(StoreError::DecisionOfAnotherRestore { command }) if command == "g"),
            "{error:?}"
        );
    }
    for error in each(&gone) {
        assert!(
            matches!(error, Err(StoreError::DecisionUnknown { .. })),
            "{error:?}"
        );
    }
    assert_eq!(dump(&store.lock()), before);
    assert_eq!(states(&store, "g").1, Some(DecisionResult::Void));
    store.forgets(&this).unwrap();
    assert_eq!(rows(&store).decisions, []);
}

/// Fill the table `witness` by hand to `rows` rows.
pub(super) fn filled(dir: &tempfile::TempDir, rows: usize) {
    by_hand(dir)
        .execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                                  served_at, max_expire)
             SELECT CAST(char(6) || printf('%06d', i) || char(0) AS BLOB), 'x.', 1, 1, zeroblob(32), 1,
                    'served', 1, 1 FROM n",
            [i64::try_from(rows).unwrap()],
        )
        .unwrap();
}

/// With one place left in the witness, a decision that owes a new row keeps it: a serve of another
/// new apex is refused, a second decision for a new row too, a write of a row that stands passes, and
/// the settle takes the place. Where the decision fails, the place is free again. Break: count the
/// rows alone in the write of a batch, and the serve takes the place.
#[test]
fn a_decision_keeps_the_place_of_the_row_that_it_owes() {
    for settles in [true, false] {
        let (dir, store) = store();
        filled(&dir, MAX_WITNESS_ROWS - 2);
        serve(&store, "here.test", 1, 5);
        store
            .decides(
                &decision("g", GENERATION, vec![signed("new.test", None, 3)]),
                AT,
            )
            .unwrap();
        let other = [WitnessWrite::Serve(served("other.test", 1, 1))];
        let full = |result: Result<(), StoreError>| {
            assert!(
                matches!(
                    result,
                    Err(StoreError::WitnessFull {
                        rows: 100_001,
                        limit: 100_000
                    })
                ),
                "{result:?}"
            );
        };
        full(store.record(&other));
        full(store.decides(
            &decision("h", DecisionKind::Keys, vec![signed("more.test", None, 3)]),
            AT,
        ));
        serve(&store, "here.test", 1, 6);
        match settles {
            true => {
                store
                    .settles(&command("g"), &[apex("new.test")], AT)
                    .unwrap();
                assert_eq!(at(&store, "new.test"), Some((3, 3, 2)));
                full(store.record(&other));
            }
            false => {
                store.fails(&command("g"), "p", AT).unwrap();
                store.record(&other).unwrap();
            }
        }
    }
}

/// The limits of the decisions and of what they hold together: the last one goes in, and one more is
/// refused with nothing written. Break: a limit that is off by one.
#[test]
fn a_decision_past_a_limit_is_refused() {
    let full = |result: Result<(), StoreError>, words: &str| match result {
        Err(StoreError::SigningFull { what, count, limit }) => {
            assert_eq!((what, count > limit), (words, true));
        }
        other => panic!("{other:?}"),
    };
    let one = |name: &str, target: SigningTarget| decision(name, DecisionKind::Keys, vec![target]);
    let (dir, store) = store();
    by_hand(&dir)
        .execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 999)
             INSERT INTO signing_decisions (command, kind, decided_at, result, ended_at)
             SELECT 'c' || i, 'keys', 1, 'applied', 1 FROM n",
            [],
        )
        .unwrap();
    store
        .decides(&one("last", stays("a.test", None)), AT)
        .unwrap();
    full(
        store.decides(&one("more", stays("b.test", None)), AT),
        "decisions",
    );
    assert_eq!(rows(&store).decisions.len(), 1_000);

    by_hand(&dir)
        .execute_batch(
            "DELETE FROM signing_decisions WHERE command <> 'last' AND command <> 'c1';
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 99999)
             INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
                                          cleanup, state)
             SELECT 'c1', CAST(char(6) || printf('%06d', i) || char(0) AS BLOB), 'x.', 'z', 'stays', 'keep',
                    0, 'none', 'done' FROM n",
        )
        .unwrap();
    full(
        store.decides(&one("more", stays("b.test", None)), AT),
        "targets",
    );

    by_hand(&dir)
        .execute_batch(
            "DELETE FROM signing_targets WHERE command = 'c1' AND rowid > 4097;
             UPDATE signing_targets SET journal = zeroblob(16), first_sequence = 1,
                 frames = zeroblob(16384) WHERE command = 'c1';
             UPDATE signing_targets SET frames = zeroblob(16284) WHERE rowid = 4097",
        )
        .unwrap();
    let with = |octets: usize| SigningTarget {
        frames: Some(Frames {
            journal: [1; 16],
            first_sequence: 1,
            what: FramesOf::Octets(vec![0; octets]),
        }),
        ..stays("b.test", None)
    };
    full(
        store.decides(&one("more", with(101)), AT),
        "octets of frames",
    );
    store.decides(&one("more", with(100)), AT).unwrap();
}

/// The facts "served signed" of the decisions that are owed count against their limit, so no settle
/// meets a full table. Break: count the table alone at a decision.
#[test]
fn a_decision_keeps_the_place_of_the_fact_that_it_sets() {
    let (dir, store) = store();
    by_hand(&dir)
        .execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 99999)
             INSERT INTO served_signed (apex, name, since)
             SELECT CAST(char(6) || printf('%06d', i) || char(0) AS BLOB), 'x.', 1 FROM n",
            [],
        )
        .unwrap();
    store
        .decides(
            &decision("g", GENERATION, vec![signed("a.test", None, 3)]),
            AT,
        )
        .unwrap();
    let more = store.decides(
        &decision("h", DecisionKind::Keys, vec![signed("b.test", None, 3)]),
        AT,
    );
    assert!(
        matches!(
            more,
            Err(StoreError::SigningFull {
                what: "apexes served signed",
                ..
            })
        ),
        "{more:?}"
    );
    store.settles(&command("g"), &[apex("a.test")], AT).unwrap();
}

/// A start holds the apexes that it names and leaves a hold that stands. The mark of the lost facts
/// goes only with the holds of a start for that loss. Break: clear the mark with every hold.
#[test]
fn a_hold_of_a_start_keeps_a_hold_that_stands() {
    let (dir, store) = store();
    by_hand(&dir)
        .execute("UPDATE store SET signing_lost = 5", [])
        .unwrap();
    let hold = |name: &str, word: HoldWord| NewHold {
        apex: apex(name),
        word,
    };
    store
        .holds(&[hold("a.test", HoldWord::Archive)], HoldCause::KeyFile, AT)
        .unwrap();
    assert_eq!(rows(&store).lost, Some(UnixSeconds::new(5)));
    store
        .holds(
            &[
                hold("a.test", HoldWord::Node),
                hold("b.test", HoldWord::None),
            ],
            HoldCause::LostFacts,
            UnixSeconds::new(NOW + 1),
        )
        .unwrap();
    assert_eq!(rows(&store).lost, None);
    assert_eq!(
        holds_of(&store),
        [
            (String::from("a.test."), HoldWord::Archive, None),
            (String::from("b.test."), HoldWord::None, None)
        ]
    );
    assert_eq!(rows(&store).holds[0].since, AT);
    let bad = NewHold {
        apex: vec![9],
        word: HoldWord::Node,
    };
    store.holds(&[bad], HoldCause::KeyFile, AT).unwrap_err();
}

/// A write of the signing that fails before its commit writes nothing, and one that fails after it is
/// on the disk: the caller reads the decision again, and a second call comes to the same end. Break:
/// ignore the seams, as a write outside the shared path would.
#[test]
fn a_failed_write_leaves_the_decision_to_a_second_call() {
    let (_dir, store) = store();
    serve(&store, "a.test", 1, 5);
    let new = decision("g", GENERATION, vec![signed("a.test", Some(base(5)), 8)]);
    store.fail_next_write();
    store.decides(&new, AT).unwrap_err();
    assert_eq!(store.decision(&new.command).unwrap(), None);
    store.fail_next_write_after_commit();
    store.decides(&new, AT).unwrap_err();
    assert!(store.decision(&new.command).unwrap().is_some());
    let at_a = [apex("a.test")];
    store.fail_next_write();
    store.settles(&new.command, &at_a, AT).unwrap_err();
    assert_eq!(at(&store, "a.test"), Some((1, 5, 1)));
    store.fail_next_write_after_commit();
    store.settles(&new.command, &at_a, AT).unwrap_err();
    assert!(store.settles(&new.command, &at_a, AT).unwrap().is_ended());
    assert_eq!(at(&store, "a.test"), Some((1, 8, 2)));
}

/// The list of the open apexes holds each apex with a target that is owed or a cleanup that is
/// left, once, and it is empty after the last of them. The applier lets no unsigned zone answer
/// there. Break: read the owed targets alone, and the apex of the old key file goes out too early.
#[test]
fn the_open_apexes_last_until_the_cleanup() {
    let (_dir, store) = store();
    let g = command("g");
    let (a, b) = (apex("a.test"), apex("b.test"));
    let targets = vec![leaves("a.test", None, None), signed("b.test", None, 3)];
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    let mut both = vec![a.clone(), b.clone()];
    both.sort();
    assert_eq!(rows(&store).open().cloned().collect::<Vec<_>>(), both);
    store.settles(&g, &[b], AT).unwrap();
    assert_eq!(
        rows(&store).open().cloned().collect::<Vec<_>>(),
        vec![a.clone()],
        "the target is owed"
    );
    store.settles(&g, std::slice::from_ref(&a), AT).unwrap();
    assert_eq!(
        rows(&store).open().cloned().collect::<Vec<_>>(),
        vec![a.clone()],
        "the cleanup is left"
    );
    assert!(store.cleans(&g, &a, Some([5; 32])).unwrap().is_ended());
    assert_eq!(rows(&store).open().count(), 0);
}
