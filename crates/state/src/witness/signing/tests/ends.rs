//! What an end of signing keeps in the store: an apex with no zone, a key file that stays, the end
//! of a journal, other frames than those of the decision, and whether a change that a restore ended
//! was made.

use super::restore::{asks, ledger_with, merged_with, wait};
use super::*;
use crate::OverrideWay;

const NOTE: &str = "it is a key of other.";
const LATER: UnixSeconds = UnixSeconds::new(NOW + 500);

fn end_at(sequence: u64) -> JournalEnd {
    JournalEnd {
        journal: [1; 16],
        sequence,
        checksum: [8; 32],
    }
}

fn frames(first_sequence: u64) -> Frames {
    Frames {
        journal: [1; 16],
        first_sequence,
        what: FramesOf::Octets(vec![7; 20]),
    }
}

fn seen() -> PermissionEvidence {
    PermissionEvidence {
        text: String::from("the parent has no DS"),
        at: AT,
    }
}

/// The end of signing of the zone of `name`, which goes on unsigned at `serial`.
pub(super) fn ends(name: &str, on: BaseRow, serial: u32) -> SigningTarget {
    SigningTarget {
        frames: Some(frames(4)),
        end: Some(end_at(5)),
        key_before: Some([5; 32]),
        retired_name: Some(String::from("keys.retired-3.toml")),
        permission: Some(Permission::shown(seen()).and_asked([6; 16])),
        ..unsigned(name, Some(on), serial, SignedFact::End)
    }
}

/// The end of signing of `name`, whose key file stays.
fn keeps(name: &str) -> SigningTarget {
    SigningTarget {
        key_before: None,
        retired_name: None,
        key_note: Some(String::from(NOTE)),
        rollover: None,
        ..leaves(name, None, None)
    }
}

/// The end of signing of `name`, which has no zone and no files here.
fn nowhere(name: &str) -> SigningTarget {
    SigningTarget {
        zone_id: None,
        key_before: None,
        retired_name: None,
        ..leaves(name, None, None)
    }
}

fn target_of(store: &SerialWitness, name: &str) -> StoredTarget {
    let mut decision = store.decision(&command(name)).unwrap().unwrap();
    assert_eq!(decision.targets.len(), 1);
    decision.targets.pop().unwrap()
}

fn made_of(store: &SerialWitness, name: &str) -> (DecisionResult, Option<bool>) {
    let head = store.decision(&command(name)).unwrap().unwrap().head;
    let end = head.end.unwrap();
    (end.result, end.made)
}

/// The waits of an apex go with the end of its signing, by a generation and by a decision that moves
/// no pointer, and those of another apex stay. Break: the waits stay, and a later start of signing
/// counts an old one.
#[test]
fn an_end_of_signing_takes_its_waits_away() {
    for kind in [GENERATION, DecisionKind::Leave] {
        let (dir, store) = store();
        for name in ["a.test", "b.test"] {
            super::restore::sign(&store, name);
            wait(&dir, name);
        }
        let on = BaseRow {
            digest: Some([2; 32]),
            ..base(6)
        };
        let target = match kind {
            DecisionKind::Leave => leaves("a.test", Some(on), None),
            _ => ends("a.test", on, 7),
        };
        store
            .decides(&decision("e", kind, vec![target]), AT)
            .unwrap();
        if kind == GENERATION {
            assert_eq!(rows(&store).waits.len(), 2, "nothing of the zone changed");
            store.settles(&command("e"), &[apex("a.test")], AT).unwrap();
        }
        let left: Vec<Vec<u8>> = rows(&store)
            .waits
            .into_iter()
            .map(|wait| wait.apex)
            .collect();
        assert_eq!(left, [apex("b.test")], "{kind:?}");
    }
}

/// An apex with no zone here ends its signing in the transaction of the decision: no cleanup is left,
/// so the decision ends. Such a target has no file, no source and no row that moves, and it stands in
/// no generation. Breaks: the cleanup is left, and no file ends it. The decision stays open.
#[test]
fn an_apex_with_no_zone_ends_at_once() {
    let (_dir, store) = store();
    super::restore::sign(&store, "a.test");
    let on = Some(BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    });
    let target = SigningTarget {
        base: on,
        ..nowhere("a.test")
    };
    for (kind, wrong) in [
        (GENERATION, target.clone()),
        (
            DecisionKind::Leave,
            SigningTarget {
                key_before: Some([5; 32]),
                ..target.clone()
            },
        ),
        (
            DecisionKind::Leave,
            SigningTarget {
                source: Some([3; 32]),
                ..target.clone()
            },
        ),
        (
            DecisionKind::Leave,
            SigningTarget {
                key_note: Some(String::from(NOTE)),
                rollover: None,
                ..target.clone()
            },
        ),
    ] {
        let before = dump(&store.lock());
        let problem = refused(store.decides(&decision("e", kind, vec![wrong]), AT));
        assert!(problem.contains("no zone"), "{problem}");
        assert_eq!(dump(&store.lock()), before);
    }
    let leave = decision("e", DecisionKind::Leave, vec![target.clone()]);
    store.decides(&leave, AT).unwrap();
    assert_eq!(
        states(&store, "e"),
        (
            vec![(TargetState::Done, Cleanup::None)],
            Some(DecisionResult::Applied)
        )
    );
    assert_eq!(target_of(&store, "e").target, target);
    assert_eq!(signed_names(&store), Vec::<String>::new());
    assert_eq!(rows(&store).targets, []);
    let refused = refused(store.cleans(&command("e"), &apex("a.test"), None));
    assert!(refused.contains("no cleanup"), "{refused}");
}

/// Each end of a cleanup, for a record with a key file to retire, for one with none and for one that
/// says why the key file stays. An end that is written stays, whatever comes after it. Breaks: a key
/// file that stays counts as missing. The second look writes over the first end.
#[test]
fn a_cleanup_ends_as_the_record_says_and_once() {
    let bare = SigningTarget {
        key_before: None,
        retired_name: None,
        ..leaves("a.test", None, None)
    };
    let stays = |why: &str| DebtEnd::Stays(String::from(why));
    let long = "ö".repeat(MAX_KEY_NOTE);
    let retires = leaves("a.test", None, None);
    type End<'a> = Result<(Cleanup, Option<&'a str>), &'a str>;
    let cases: [(&SigningTarget, DebtEnd, End<'_>); 13] = [
        (
            &retires,
            DebtEnd::Retired([5; 32]),
            Ok((Cleanup::Done, None)),
        ),
        (&retires, DebtEnd::Retired([6; 32]), Err("not the one")),
        (&retires, DebtEnd::Missing, Ok((Cleanup::Missing, None))),
        (&retires, DebtEnd::NoFile, Err("names a key file")),
        (&retires, stays("why"), Ok((Cleanup::Stays, Some("why")))),
        (&retires, stays(""), Err("nothing says why")),
        (
            &retires,
            stays(&long),
            Ok((Cleanup::Stays, Some(&long[..MAX_KEY_NOTE]))),
        ),
        (&bare, DebtEnd::NoFile, Ok((Cleanup::Done, None))),
        (&bare, DebtEnd::Missing, Err("names no key file")),
        (&bare, DebtEnd::Retired([5; 32]), Err("not the one")),
        (&bare, stays("why"), Ok((Cleanup::Stays, Some("why")))),
        (
            &keeps("a.test"),
            stays("another look"),
            Ok((Cleanup::Stays, Some(NOTE))),
        ),
        (&keeps("a.test"), DebtEnd::NoFile, Err("names a key file")),
    ];
    for (target, debt, expected) in cases {
        let (_dir, store) = store();
        let new = decision("e", DecisionKind::Leave, vec![target.clone()]);
        store.decides(&new, AT).unwrap();
        let before = target_of(&store, "e");
        assert_eq!(before.cleanup, Cleanup::Left);
        assert_eq!(before.target.key_note, target.key_note);
        let (this, at) = (command("e"), apex("a.test"));
        let clean = |debt: &DebtEnd| store.clean(&this, &at, debt, &basis(&store, AFTER), AT);
        let (cleanup, note) = match expected {
            Ok(end) => end,
            Err(words) => {
                let problem = refused(clean(&debt));
                assert!(problem.contains(words), "{debt:?}: {problem}");
                assert_eq!(target_of(&store, "e"), before);
                continue;
            }
        };
        assert!(clean(&debt).unwrap().is_ended());
        for later in [DebtEnd::Missing, stays("later"), DebtEnd::Retired([5; 32])] {
            let found = target_of(&store, "e");
            assert_eq!(found.cleanup, cleanup, "{debt:?}");
            assert_eq!(found.target.key_note.as_deref(), note, "{debt:?}");
            clean(&later).unwrap();
        }
    }
}

/// The reason of a key file that stays goes with a cleanup that is taken away: by a restore, and by a
/// decision that fails before its pointer. Break: the reason stays, and the rule of the table refuses
/// the whole restore.
#[test]
fn a_reason_goes_with_its_cleanup() {
    for restores in [true, false] {
        let (_dir, store) = store();
        let new = decision("e", GENERATION, vec![keeps("a.test")]);
        store.decides(&new, AT).unwrap();
        assert_eq!(target_of(&store, "e").cleanup, Cleanup::Left);
        match restores {
            true => {
                let restore = restore_of(ID, true, &|_, _| HoldWord::Node);
                store.restore_signing(&restore, AT).unwrap();
            }
            false => store.fails(&command("e"), "no", AT).unwrap(),
        }
        let found = target_of(&store, "e");
        assert_eq!(
            (found.state, found.cleanup, found.target.key_note),
            (TargetState::Failed, Cleanup::None, None),
            "{restores}"
        );
    }
}

/// A target takes the unsigned version of other frames while it is owed after its pointer: the
/// version, the source, the frames and the end of the journal, and nothing else. It settles to that
/// version. Breaks: the base moves too. The check of the parts is left out.
#[test]
fn other_frames_take_the_place_of_the_decided_ones() {
    let (_dir, store) = store();
    super::restore::sign(&store, "a.test");
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let old = ends("a.test", on, 8);
    let other = signed("b.test", None, 3);
    let new = decision("e", GENERATION, vec![old.clone(), other]);
    store.decides(&new, AT).unwrap();
    let (this, at) = (command("e"), apex("a.test"));
    let source = |serial| NewSource {
        row: new_row(serial, 9),
        source: [4; 32],
        frames: None,
        end: end_at(6),
    };
    let change = |at: &[u8], source: NewSource, active| {
        store.change_frames(&this, at, source, &basis(&store, active), AT)
    };
    let before = dump(&store.lock());
    let early = change(&at, source(9), BEFORE);
    assert!(
        matches!(early, Err(StoreError::SigningStale { .. })),
        "{early:?}"
    );
    let not_ending = refused(change(&apex("b.test"), source(9), AFTER));
    assert!(not_ending.contains("serves unsigned"), "{not_ending}");
    let elsewhere = NewSource {
        frames: Some(Frames {
            journal: [2; 16],
            ..frames(6)
        }),
        ..source(9)
    };
    let elsewhere = refused(change(&at, elsewhere, AFTER));
    assert!(elsewhere.contains("another journal"), "{elsewhere}");
    let after_the_end = NewSource {
        frames: Some(frames(7)),
        ..source(9)
    };
    assert!(refused(change(&at, after_the_end, AFTER)).contains("after it"));
    // The version is not past the row, so no serve can take it.
    let behind = change(&at, source(5), AFTER);
    assert!(behind.is_err(), "{behind:?}");
    assert_eq!(dump(&store.lock()), before);

    let with_frames = NewSource {
        frames: Some(frames(6)),
        ..source(9)
    };
    for new in [with_frames, source(10)] {
        change(&at, new.clone(), AFTER).unwrap();
        let found = store.decision(&this).unwrap().unwrap().targets.remove(0);
        let expected = SigningTarget {
            row: TargetRow::Unsigned(new.row),
            source: Some(new.source),
            frames: new.frames,
            end: Some(new.end),
            ..old.clone()
        };
        assert_eq!(found.target, expected);
        assert_eq!(
            (found.state, found.cleanup),
            (TargetState::Owed, Cleanup::Left)
        );
    }
    store.settles(&this, std::slice::from_ref(&at), AT).unwrap();
    assert_eq!(super::at(&store, "a.test"), Some((6, 10, 9)));
    let done = refused(change(&at, source(11), AFTER));
    assert!(done.contains("not owed"), "{done}");
}

/// A target is bound to the end of a journal with no frame of its own, and it has evidence beside an
/// override. Both read back. An end of a zone with no source is refused.
/// Break: an end needs frames.
#[test]
fn a_target_is_bound_to_a_journal_with_no_frame() {
    let (_dir, store) = store();
    let mut target = SigningTarget {
        frames: None,
        ..ends("a.test", base(5), 8)
    };
    serve(&store, "a.test", 1, 5);
    let new = decision("e", GENERATION, vec![target.clone()]);
    store.decides(&new, AT).unwrap();
    assert_eq!(target_of(&store, "e").target, target);
    target.apex = apex("b.test");
    target.base = None;
    target.source = None;
    let new = decision("f", GENERATION, vec![target]);
    let problem = refused(store.decides(&new, AT));
    assert!(problem.contains("no journal"), "{problem}");
}

/// The ordinary read gives each open target, with its zone, its state and its cleanup, and the target
/// of an ended change of keys, but no other ended one. Breaks: the ended change of keys is left out.
/// It counts as open.
#[test]
fn the_ordinary_read_gives_each_target_under_way() {
    let (_dir, store) = store();
    let owed = vec![
        signed("d.test", None, 3),
        SigningTarget {
            zone_id: Some(String::from("left")),
            ..leaves("b.test", None, None)
        },
    ];
    store.decides(&decision("g", GENERATION, owed), AT).unwrap();
    store.settles(&command("g"), &[apex("b.test")], AT).unwrap();
    let keys = decision("k", DecisionKind::Keys, vec![stays("c.test", None)]);
    store.decides(&keys, AT).unwrap();
    store.settles(&command("k"), &[apex("c.test")], AT).unwrap();
    let over = decision("l", DecisionKind::Leave, vec![nowhere("a.test")]);
    store.decides(&over, AT).unwrap();
    let line = |name: &str, at: &str, zone: &str, state, cleanup| TargetLine {
        command: command(name),
        apex: apex(at),
        zone_id: Some(String::from(zone)),
        state,
        cleanup,
        is_key_alone: false,
    };
    let (done, owed) = (TargetState::Done, TargetState::Owed);
    assert_eq!(
        rows(&store).targets,
        [
            line("g", "b.test", "left", done, Cleanup::Left),
            line("k", "c.test", "zone", done, Cleanup::None),
            line("g", "d.test", "zone", owed, Cleanup::None),
        ]
    );
    let open: Vec<Vec<u8>> = rows(&store).open().cloned().collect();
    assert_eq!(open, [apex("b.test"), apex("d.test")]);
}

/// Bring the store to what `case` says of the generation "g", which goes from 8 to 9.
fn seed(store: &SerialWitness, case: &str) {
    let early = unsigned("a.test", None, 3, SignedFact::Keep);
    let targets = vec![early, signed("b.test", None, 3), keeps("c.test")];
    store
        .decides(&decision("g", GENERATION, targets), AT)
        .unwrap();
    let this = command("g");
    match case {
        "nothing" => {}
        "early" => {
            let before = basis(store, BEFORE);
            store.settle(&this, &[apex("a.test")], &before, AT).unwrap();
        }
        "late" => drop(store.settles(&this, &[apex("c.test")], AT).unwrap()),
        "failed alone" => {
            store.fails_target(&this, &apex("b.test"), "p", AT).unwrap();
        }
        "failed" => {
            let before = basis(store, BEFORE);
            store.settle(&this, &[apex("a.test")], &before, AT).unwrap();
            store.fails(&this, "p", AT).unwrap();
        }
        "applied" => {
            let all = ["a.test", "b.test", "c.test"].map(apex);
            store.settles(&this, &all, AT).unwrap();
            let debt = DebtEnd::Stays(String::from("why"));
            let after = basis(store, AFTER);
            store
                .clean(&this, &apex("c.test"), &debt, &after, AT)
                .unwrap();
        }
        other => panic!("{other}"),
    }
}

/// Whether the change of a generation was made, for each state that a restore can find it in and
/// each answer of the pointer, on the side of the node and on that of the archive. A target of before
/// the pointer proves nothing, and neither does an older pointer of the archive. Breaks: it is read after the targets changed, so each one failed. A
/// target of before the pointer counts. A decision that failed counts by its targets. The older
/// pointer of an archive counts as one that ran no such change.
#[test]
fn a_restore_says_whether_a_change_was_made() {
    let (none, no, yes) = (None, Some(false), Some(true));
    let pointers = [
        RanPointer::At(BEFORE),
        RanPointer::At(None),
        RanPointer::At(AFTER),
        RanPointer::Unknown,
    ];
    for (case, expected) in [
        ("nothing", [no, no, yes, none]),
        ("early", [no, no, yes, none]),
        ("late", [yes; 4]),
        ("failed alone", [yes; 4]),
        ("failed", [no; 4]),
        ("applied", [yes; 4]),
    ] {
        for (pointer, made) in pointers.into_iter().zip(expected) {
            let words = format!("{case}, {pointer:?}");
            let (_copy_dir, empty) = store();
            let (_ledger_dir, other) = ledger_with([]);
            let (_dir, node) = store();
            seed(&node, case);
            let restore = RestoreSigning {
                ran: RanBefore {
                    node: pointer,
                    archive: RanPointer::Unknown,
                },
                ..restore_of(ID, false, &|_, _| HoldWord::None)
            };
            merged_with(&node, &empty, &other, &restore, LATER);
            assert_eq!(made_of(&node, "g"), (DecisionResult::Void, made), "{words}");
            // A second run of the restore, and a later one, change no answer.
            for id in [ID, ID2] {
                let again = RestoreSigning {
                    id,
                    ..restore_of(ID, false, &|_, _| HoldWord::None)
                };
                merged_with(&node, &empty, &other, &again, LATER);
                assert_eq!(made_of(&node, "g"), (DecisionResult::Void, made), "{words}");
            }

            let (_dir, archive) = store();
            seed(&archive, case);
            let (_node_dir, node) = store();
            let (_ledger_dir, its) = ledger_with([("g", AFTER)]);
            let restore = RestoreSigning {
                ran: RanBefore {
                    node: RanPointer::Unknown,
                    archive: pointer,
                },
                ..restore_of(ID, false, &|_, _| HoldWord::None)
            };
            merged_with(&node, &archive, &its, &restore, LATER);
            let expected = match case {
                "failed" => (DecisionResult::Failed, None),
                "applied" => (DecisionResult::Applied, None),
                // The copy of the witness is younger than the pointer of its archive.
                _ => (DecisionResult::Void, made.filter(|made| *made)),
            };
            assert_eq!(made_of(&node, "g"), expected, "{words}");
            assert!(
                states(&node, "g")
                    .0
                    .iter()
                    .all(|(_, left)| *left != Cleanup::Left)
            );
        }
    }
}

/// An end of signing with no pointer did its change with its record, so a restore says that it was
/// made, whatever the pointer says. Nothing says it of an open change of keys.
/// Break: each kind goes by the pointer.
#[test]
fn a_change_with_no_pointer_is_made_with_its_record() {
    let (_dir, store) = store();
    let leave = decision("l", DecisionKind::Leave, vec![keeps("a.test")]);
    store.decides(&leave, AT).unwrap();
    let keys = decision("k", DecisionKind::Keys, vec![stays("b.test", None)]);
    store.decides(&keys, AT).unwrap();
    let restore = RestoreSigning {
        ran: RanBefore {
            node: RanPointer::At(BEFORE),
            archive: RanPointer::Unknown,
        },
        ..restore_of(ID, true, &|_, _| HoldWord::None)
    };
    store.restore_signing(&restore, AT).unwrap();
    assert_eq!(made_of(&store, "l"), (DecisionResult::Void, Some(true)));
    assert_eq!(made_of(&store, "k"), (DecisionResult::Void, None));
}

/// A receipt of an archive keeps what a later start asks for: the zone, the state, the reason of a key
/// file that stays, its identity and its retired name, the journal with its end, and the audit id. It
/// drops the frames, the evidence, and the reason of a cleanup that a restore takes away. Each value
/// reads back by the ordinary read and by the decision.
/// Breaks: the journal is left out, and the row breaks a rule of the table. The reason is left out. A
/// target with no zone does not read.
#[test]
fn a_receipt_of_an_archive_keeps_each_value_that_a_start_asks_for() {
    let (_copy_dir, copy) = store();
    super::restore::sign(&copy, "a.test");
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let whole = ends("a.test", on, 8);
    let cleaned = |name: &str, at: &str, debt: &DebtEnd| {
        let after = basis(&copy, AFTER);
        copy.clean(&command(name), &apex(at), debt, &after, AT)
            .unwrap();
    };
    copy.decides(&decision("stays", GENERATION, vec![whole.clone()]), AT)
        .unwrap();
    copy.settles(&command("stays"), &[apex("a.test")], AT)
        .unwrap();
    cleaned("stays", "a.test", &DebtEnd::Stays(String::from(NOTE)));
    let gone = nowhere("b.test");
    copy.decides(
        &decision("gone", DecisionKind::Leave, vec![gone.clone()]),
        AT,
    )
    .unwrap();
    let left = keeps("c.test");
    copy.decides(
        &decision("left", DecisionKind::Leave, vec![left.clone()]),
        AT,
    )
    .unwrap();

    let (_ledger_dir, ledger) = ledger_with([("stays", AFTER)]);
    for (name, audit) in [("gone", [b'b'; 16]), ("left", [b'c'; 16])] {
        let at = if name == "gone" { "b.test" } else { "c.test" };
        asks(&ledger, name, &apex(at), OverrideWay::Leave, audit);
    }
    let (_dir, node) = store();
    let restore = restore_of(ID, false, &|_, _| HoldWord::None);
    merged_with(&node, &copy, &ledger, &restore, LATER);

    let receipt = |target, cleanup| StoredTarget {
        target,
        state: TargetState::Done,
        cleanup,
        problem: None,
    };
    let stays = SigningTarget {
        frames: None,
        permission: Some(Permission::asked([6; 16])),
        key_note: Some(String::from("it is a key of other.")),
        rollover: None,
        ..whole
    };
    assert_eq!(stays.end, Some(end_at(5)));
    assert_eq!(target_of(&node, "stays"), receipt(stays, Cleanup::Stays));
    assert_eq!(target_of(&node, "gone"), receipt(gone, Cleanup::None));
    // Its cleanup did not end, and it keeps the reason for which its key file was to stay.
    assert_eq!(left.key_note.as_deref(), Some(NOTE));
    let left = SigningTarget {
        rollover: None,
        ..left
    };
    assert_eq!(target_of(&node, "left"), receipt(left, Cleanup::Stays));
    assert_eq!(made_of(&node, "stays"), (DecisionResult::Applied, None));
    assert_eq!(made_of(&node, "left"), (DecisionResult::Void, Some(true)));
    assert_eq!(rows(&node).decisions.len(), 3);
    assert_eq!(rows(&node).targets, []);
}

/// A writer put the version of an owed target into the row of its apex. The target still takes another
/// end of its journal with that version, and nothing else of it moves, and it settles. A version that
/// is neither the one of the row nor past its base is refused. Break: the row has to be the base.
#[test]
fn another_end_goes_in_where_the_row_has_the_version_already() {
    let (_dir, store) = store();
    super::restore::sign(&store, "a.test");
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let old = ends("a.test", on, 8);
    let new = decision("e", GENERATION, vec![old.clone()]);
    store.decides(&new, AT).unwrap();
    let version = old.row.new_row().unwrap();
    let mut row = store.read_all().unwrap().rows.remove(0);
    (row.serial, row.digest) = (version.serial, Some(version.digest));
    row.digest_version = version.digest_version;
    store.record(&[WitnessWrite::Serve(row)]).unwrap();
    let (this, at) = (command("e"), apex("a.test"));
    let to = |row| NewSource {
        row,
        source: old.source.unwrap(),
        frames: None,
        end: end_at(9),
    };
    let change = |row| store.change_frames(&this, &at, to(row), &basis(&store, AFTER), AT);
    let other = refused(change(new_row(9, 9)));
    assert!(other.contains("neither the base"), "{other}");
    change(version).unwrap();
    let found = target_of(&store, "e");
    let expected = SigningTarget {
        frames: None,
        end: Some(end_at(9)),
        ..old
    };
    assert_eq!(found.target, expected);
    assert_eq!(
        (found.state, found.cleanup),
        (TargetState::Owed, Cleanup::Left)
    );
    store.settles(&this, std::slice::from_ref(&at), AT).unwrap();
    assert_eq!(target_of(&store, "e").state, TargetState::Done);
}
