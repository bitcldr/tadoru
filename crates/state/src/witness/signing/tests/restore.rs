//! What a restore does with the facts of the signing.

use super::*;
use crate::witness::{FreezeHead, WitnessMerge, WitnessState};
use crate::{AuditState, ControlStore, NewOverride, OverrideWay};

const LATER: UnixSeconds = UnixSeconds::new(NOW + 100);

pub(super) fn ledger() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, ledger)
}

/// A ledger with a row for each command of `commands`, with its revision.
pub(super) fn ledger_with<'a>(
    commands: impl IntoIterator<Item = (&'a str, Option<u64>)>,
) -> (tempfile::TempDir, ControlStore) {
    let (dir, ledger) = ledger();
    let connection = Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap();
    for (command, revision) in commands {
        connection
            .execute(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                 VALUES (?1, ?2, 'filesystem', 's', 'received', 1)",
                rusqlite::params![
                    command,
                    revision.map(|revision| i64::try_from(revision).unwrap())
                ],
            )
            .unwrap();
    }
    (dir, ledger)
}

/// Put the audit row of an override into `ledger`.
pub(super) fn asks(
    ledger: &ControlStore,
    name: &str,
    at: &[u8],
    asked: OverrideWay,
    audit: [u8; 16],
) {
    let new = NewOverride {
        audit,
        command: &command(name),
        apex: at,
        asked,
        actor: "uid:0",
        by: &tadoru_core::Acting::socket("uid:0"),
        shown: "held",
        said: "serve it",
    };
    ledger.record_override(&new, AT).unwrap();
}

/// Merge `copy` into `local` with a ledger that has a row for each decision of `copy`, and an audit
/// row for each end of signing: [`merged_with`].
pub(super) fn merged(
    local: &SerialWitness,
    copy: &SerialWitness,
    restore: &RestoreSigning<'_>,
    now: UnixSeconds,
) -> WitnessMerge {
    let decisions = rows(copy).decisions;
    let (_dir, ledger) = ledger_with(decisions.iter().map(|head| {
        let revision = match head.kind {
            DecisionKind::Generation { revision, .. } => Some(revision),
            _ => None,
        };
        (head.command.as_str(), revision)
    }));
    for head in decisions
        .iter()
        .filter(|head| head.kind == DecisionKind::Leave)
    {
        let target = &copy.decision(&head.command).unwrap().unwrap().targets[0].target;
        if let Some(audit) = target.permission.as_ref().and_then(Permission::audit) {
            asks(
                &ledger,
                head.command.as_str(),
                &target.apex,
                OverrideWay::Leave,
                audit,
            );
        }
    }
    merged_with(local, copy, &ledger, restore, now)
}

/// Merge `copy` into `local` after a preview, whose answer must be the same and which must keep
/// nothing. `ledger` is the one that the restore puts in place.
pub(super) fn merged_with(
    local: &SerialWitness,
    copy: &SerialWitness,
    ledger: &ControlStore,
    restore: &RestoreSigning<'_>,
    now: UnixSeconds,
) -> WitnessMerge {
    let before = dump(&local.lock());
    let preview = local.preview_merge(copy, ledger, restore, now).unwrap();
    assert_eq!(dump(&local.lock()), before, "a preview keeps nothing");
    let merge = local.merge(copy, ledger, restore, now).unwrap();
    assert_eq!(preview, merge);
    merge
}

/// [`merged`] for an archive with no copy.
pub(super) fn alone(local: &SerialWitness, restore: &RestoreSigning<'_>) -> RestoredSigning {
    let before = dump(&local.lock());
    let preview = local.preview_restore_signing(restore, LATER).unwrap();
    assert_eq!(dump(&local.lock()), before, "a preview keeps nothing");
    let restored = local.restore_signing(restore, LATER).unwrap();
    assert_eq!(preview, restored);
    restored
}

/// Sign `name`, which has no row, at serial 6.
pub(super) fn sign(store: &SerialWitness, name: &str) {
    let command = format!("sign-{name}");
    store
        .decides(
            &decision(&command, GENERATION, vec![signed(name, None, 6)]),
            AT,
        )
        .unwrap();
    store
        .settles(&super::command(&command), &[apex(name)], AT)
        .unwrap();
    store.forgets(&super::command(&command)).unwrap();
}

/// An open end of signing: a cut after the one transaction of a leave, with the retirement of the
/// key file left.
fn open_leave(store: &SerialWitness, name: &str, at: &str) {
    store
        .decides(
            &decision(name, DecisionKind::Leave, vec![leaves(at, None, None)]),
            AT,
        )
        .unwrap();
    assert_eq!(states(store, name).0, [(TargetState::Done, Cleanup::Left)]);
}

fn of(side: DecisionSide, name: &str) -> EndedDecision {
    EndedDecision {
        side,
        command: command(name),
    }
}

pub(super) fn wait(dir: &tempfile::TempDir, name: &str) {
    by_hand(dir)
        .execute(
            "INSERT INTO signing_waits (apex, name, kind, needed_ms, proved_ms, boot_id, boot_ms)
             VALUES (?1, 'x.', ?2, 9, 8, zeroblob(16), 7)",
            rusqlite::params![apex(name), WaitKind::Ds.word()],
        )
        .unwrap();
}

fn word_of(name: &'static str, word: HoldWord) -> impl Fn(&[u8], Option<&[u8; 32]>) -> HoldWord {
    move |at, _| match at == apex(name) {
        true => word,
        false => HoldWord::None,
    }
}

/// Each apex that either side served signed or held is held after a merge, with the id of the restore
/// and the word of the caller. The facts of both sides stay. The waits of both sides are gone.
/// Breaks: hold the apexes of this node alone, or of the archive alone. Keep the waits.
#[test]
fn a_restore_holds_every_zone_that_either_side_served_signed() {
    let (dir, local) = store();
    let (copy_dir, copy) = store();
    sign(&local, "both.test");
    sign(&local, "here.test");
    sign(&copy, "both.test");
    sign(&copy, "there.test");
    for (store, name) in [(&local, "held-here.test"), (&copy, "held-there.test")] {
        let hold = NewHold {
            apex: apex(name),
            word: HoldWord::Archive,
        };
        store.holds(&[hold], HoldCause::KeyFile, AT).unwrap();
    }
    wait(&dir, "here.test");
    wait(&copy_dir, "there.test");
    let word = word_of("there.test", HoldWord::Archive);
    let merge = merged(&local, &copy, &restore_of(ID, true, &word), LATER);
    let name = |text: &str| String::from(text);
    assert_eq!(
        holds_of(&local),
        [
            (name("both.test."), HoldWord::None, Some(ID)),
            (name("here.test."), HoldWord::None, Some(ID)),
            (name("there.test."), HoldWord::Archive, Some(ID)),
            (name("held-here.test."), HoldWord::Archive, Some(ID)),
            // The word of the hold of an archive speaks of the disk of that node.
            (name("held-there.test."), HoldWord::None, Some(ID)),
        ]
    );
    assert_eq!(merge.signing.held, rows(&local).holds);
    assert_eq!(
        signed_names(&local),
        ["both.test.", "here.test.", "there.test."]
    );
    assert_eq!(rows(&local).waits, []);
    assert_eq!(rows(&local).last_restore, Some(ID));
    assert_eq!(rows(&local).lost, None);
    assert!(!merge.signing.lost);
}

/// A hold that says `archive` keeps that word in a later restore, and its time, and gets the new id.
/// Every other word is judged again. Break: take the new verdict for every hold.
#[test]
fn a_hold_of_an_archive_keeps_its_word_in_a_later_restore() {
    let (_dir, local) = store();
    sign(&local, "a.test");
    sign(&local, "b.test");
    let word = word_of("a.test", HoldWord::Archive);
    alone(&local, &restore_of(ID, true, &word));
    let since = rows(&local).holds[0].since;
    let restored = local
        .restore_signing(
            &restore_of(ID2, true, &|_, _| HoldWord::Node),
            UnixSeconds::new(NOW + 900),
        )
        .unwrap();
    assert_eq!(
        holds_of(&local),
        [
            (String::from("a.test."), HoldWord::Archive, Some(ID2)),
            (String::from("b.test."), HoldWord::Node, Some(ID2)),
        ]
    );
    assert_eq!(rows(&local).holds[0].since, since);
    assert_eq!(restored.held, rows(&local).holds);
}

/// This node as the source: an open end of signing, cut before the key file is retired,
/// then a restore, with a copy in the archive and with none. The decision ends void with a key file that
/// stays, so no start retires it. Breaks: leave the cleanup, and the read refuses the decision.
/// Run the step only with a copy, and the decision stays open.
#[test]
fn a_restore_ends_the_open_leave_of_this_node() {
    for with_copy in [true, false] {
        let (_dir, local) = store();
        open_leave(&local, "leave", "a.test");
        local
            .decides(
                &decision("g", GENERATION, vec![signed("b.test", None, 3)]),
                AT,
            )
            .unwrap();
        let restore = restore_of(ID, true, &|_, _| HoldWord::Node);
        let ended = match with_copy {
            true => {
                let (_copy_dir, copy) = store();
                sign(&copy, "a.test");
                merged(&local, &copy, &restore, LATER).signing.ended
            }
            false => alone(&local, &restore).ended,
        };
        let own = |name: &str| of(DecisionSide::Node, name);
        assert_eq!(ended, [own("g"), own("leave")], "{with_copy}");
        assert_eq!(
            states(&local, "leave"),
            (
                vec![(TargetState::Done, Cleanup::Stays)],
                Some(DecisionResult::Void)
            )
        );
        assert_eq!(
            states(&local, "g"),
            (
                vec![(TargetState::Failed, Cleanup::None)],
                Some(DecisionResult::Void)
            )
        );
        let error = local.settles(&command("g"), &[apex("b.test")], LATER);
        assert!(
            matches!(error, Err(StoreError::DecisionOfAnotherRestore { .. })),
            "{error:?}"
        );
        let held: Vec<String> = holds_of(&local).into_iter().map(|hold| hold.0).collect();
        match with_copy {
            true => assert_eq!(held, ["a.test."]),
            false => assert_eq!(held, Vec::<String>::new()),
        }
        assert_eq!(rows(&local).lost, (!with_copy).then_some(LATER));
    }
}

/// The archive as the source, with its ledger: each decision comes in as a receipt. An open one is
/// void, and no target of it can run. An ended one keeps its result, because the ledger was copied
/// before it and can still wait for that result. The id of the audit row stays, so a start can
/// settle that row. Where the ledger of this node stays, none comes in. Breaks: leave the ended ones
/// out, and an override that was carried out reads as not carried out. Bring the open ones in open,
/// and a start retires the key file of this node.
#[test]
fn the_decisions_of_an_archive_come_in_as_receipts_with_its_ledger() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = store();
    open_leave(&copy, "leave", "a.test");
    merged(
        &local,
        &copy,
        &restore_of(ID2, true, &|_, _| HoldWord::None),
        LATER,
    );
    assert_eq!(rows(&local).decisions, []);
    let mut target = signed("b.test", None, 3);
    target.frames = Some(Frames {
        journal: [1; 16],
        first_sequence: 4,
        what: FramesOf::Octets(vec![1; 200]),
    });
    target.permission = Some(Permission::shown(PermissionEvidence {
        text: String::from("seen"),
        at: AT,
    }));
    copy.decides(&decision("g", GENERATION, vec![target]), AT)
        .unwrap();
    open_leave(&copy, "ended", "c.test");
    copy.cleans(&command("ended"), &apex("c.test"), None)
        .unwrap();

    let restore = restore_of(ID, false, &|_, _| HoldWord::None);
    let merge = merged(&local, &copy, &restore, LATER);
    let there = |name: &str| of(DecisionSide::Archive, name);
    assert_eq!(merge.signing.ended, [there("g"), there("leave")]);
    let heads = rows(&local).decisions;
    assert_eq!(heads.len(), 3);
    let ended = local.decision(&command("ended")).unwrap().unwrap();
    assert_eq!(ended.head.end, rows(&copy).decisions[0].end);
    assert_eq!(
        ended.head.end.as_ref().unwrap().result,
        DecisionResult::Applied
    );
    assert_eq!(ended.targets[0].cleanup, Cleanup::Missing);
    assert_eq!(
        ended.targets[0].target.permission,
        Some(Permission::asked([b'c'; 16]))
    );
    let leave = local.decision(&command("leave")).unwrap().unwrap();
    assert_eq!(
        leave.head.end.as_ref().unwrap().result,
        DecisionResult::Void
    );
    assert_eq!(leave.head.end.as_ref().unwrap().at, LATER);
    assert_eq!(leave.targets[0].cleanup, Cleanup::Stays);
    assert_eq!(
        leave.targets[0].target.permission,
        Some(Permission::asked([b'a'; 16]))
    );
    let generation = local.decision(&command("g")).unwrap().unwrap();
    assert_eq!(generation.head.kind, GENERATION);
    assert_eq!(generation.targets[0].state, TargetState::Failed);
    assert_eq!(generation.targets[0].target.frames, None);
    assert_eq!(generation.targets[0].target.permission, None);
    // The archive still holds its own as they were.
    assert_eq!(states(&copy, "leave").1, None);
    local.forgets(&command("leave")).unwrap();
    // A target that is void owes nothing, so the apex takes a new decision.
    local
        .decides(
            &decision("again", GENERATION, vec![signed("b.test", None, 3)]),
            LATER,
        )
        .unwrap();
}

/// Where both sides hold a command, the receipt goes with the ledger that has it. With the ledger of
/// the archive in place, an unrelated decision of this node gives way, and the audit row of the
/// archive finds its own id. A receipt of this node alone stays void. Break: skip a command that
/// stands here, and the audit row of the archive finds the id of another one.
#[test]
fn a_receipt_goes_with_its_ledger() {
    for keeps in [true, false] {
        let (_dir, local) = store();
        let (_copy_dir, copy) = store();
        for (store, audit) in [(&local, [7; 16]), (&copy, [8; 16])] {
            let target = SigningTarget {
                permission: Some(Permission::asked(audit)),
                ..signed("a.test", None, 3)
            };
            store
                .decides(&decision("g", GENERATION, vec![target]), AT)
                .unwrap();
        }
        local.settles(&command("g"), &[apex("a.test")], AT).unwrap();
        open_leave(&local, "own", "b.test");
        local
            .cleans(&command("own"), &apex("b.test"), None)
            .unwrap();
        let merge = merged(
            &local,
            &copy,
            &restore_of(ID, keeps, &|_, _| HoldWord::Node),
            LATER,
        );
        let (audit, state, result, ended) = match keeps {
            true => ([7; 16], TargetState::Done, DecisionResult::Applied, vec![]),
            false => (
                [8; 16],
                TargetState::Failed,
                DecisionResult::Void,
                vec![of(DecisionSide::Archive, "g")],
            ),
        };
        assert_eq!(merge.signing.ended, ended);
        assert_eq!(
            states(&local, "g"),
            (vec![(state, Cleanup::None)], Some(result))
        );
        let found = local.decision(&command("g")).unwrap().unwrap();
        assert_eq!(
            found.targets[0].target.permission,
            Some(Permission::asked(audit))
        );
        assert_eq!(states(&local, "own").1, Some(result));
    }
}

/// A backup copies the ledger before the witness. A change that ended between the two has its row in
/// the ledger, still open, so its receipt comes in. A change that began between the two has none, so
/// its receipt stays out, and a new change with its command goes in. A row with another revision, and
/// an audit row with another command, id, apex or way, are of another change. So is a command with no
/// revision beside an override. A generation that ended a signing by an override also comes in where the
/// row of the command has no such revision.
/// The generation can keep the zone or delete it.
/// Breaks: take each receipt of the archive. Leave one of the four parts of the audit row out. Ask a
/// generation for its revision alone.
#[test]
fn a_receipt_comes_in_only_with_its_row_in_the_ledger() {
    let leave = leaves("b.test", None, None);
    let generation = signed("a.test", None, 3);
    let keys = stays("c.test", None);
    let cases = [
        (GENERATION, generation.clone(), Some(AFTER), true),
        (GENERATION, generation.clone(), Some(Some(10)), false),
        (GENERATION, generation, None, false),
        (DecisionKind::Leave, leave.clone(), None, false),
        (DecisionKind::Leave, leave.clone(), Some(None), false),
        (DecisionKind::Keys, keys.clone(), Some(None), true),
        (DecisionKind::Keys, keys.clone(), Some(AFTER), false),
        (DecisionKind::Keys, keys, None, false),
    ]
    .map(|(kind, target, row, comes)| (kind, target, row, None, comes));
    let asked = |name: &'static str, at: &str, asked, audit| Some((name, apex(at), asked, audit));
    let of_an_override = [
        (asked("c", "b.test", OverrideWay::Leave, [b'b'; 16]), true),
        (asked("d", "b.test", OverrideWay::Leave, [b'b'; 16]), false),
        (asked("c", "c.test", OverrideWay::Leave, [b'b'; 16]), false),
        (asked("c", "b.test", OverrideWay::Serve, [b'b'; 16]), false),
        (asked("c", "b.test", OverrideWay::Delete, [b'b'; 16]), false),
        (asked("c", "b.test", OverrideWay::Leave, [7; 16]), false),
    ]
    .map(|(row, comes)| (DecisionKind::Leave, leave.clone(), None, row, comes));
    // A generation that ends a signing by an override comes in by its revision or by its audit row.
    let ends_it = |asked, comes| (GENERATION, leave.clone(), Some(Some(10)), asked, comes);
    let of_a_generation = [
        ends_it(asked("c", "b.test", OverrideWay::Leave, [b'b'; 16]), true),
        ends_it(asked("c", "b.test", OverrideWay::Delete, [b'b'; 16]), true),
        ends_it(asked("c", "b.test", OverrideWay::Serve, [b'b'; 16]), false),
        ends_it(asked("c", "b.test", OverrideWay::Leave, [7; 16]), false),
        ends_it(None, false),
        (GENERATION, leave.clone(), Some(AFTER), None, true),
    ];
    let cases = cases.into_iter().chain(of_an_override);
    for (kind, target, row, audit, comes) in cases.chain(of_a_generation) {
        for ends in [true, false] {
            let (_dir, local) = store();
            let (_copy_dir, copy) = store();
            let at = target.apex.clone();
            copy.decides(&decision("c", kind, vec![target.clone()]), AT)
                .unwrap();
            if ends && kind != DecisionKind::Leave {
                copy.settles(&command("c"), std::slice::from_ref(&at), AT)
                    .unwrap();
            }
            if ends && target.retired_name.is_some() {
                copy.cleans(&command("c"), &at, None).unwrap();
            }
            assert_eq!(states(&copy, "c").1.is_some(), ends);
            let (_ledger_dir, ledger) = ledger_with(row.map(|revision| ("c", revision)));
            if let Some((name, at, asked, audit)) = &audit {
                asks(&ledger, name, at, *asked, *audit);
            }
            let restore = restore_of(ID, false, &|_, _| HoldWord::None);
            let merge = merged_with(&local, &copy, &ledger, &restore, LATER);
            let case = format!("{kind:?} {row:?} {audit:?} {ends}");
            let result = match ends {
                true => DecisionResult::Applied,
                false => DecisionResult::Void,
            };
            let open = || vec![of(DecisionSide::Archive, "c")];
            match comes {
                true => {
                    assert_eq!(states(&local, "c").1, Some(result), "{case}");
                    let ended = if ends { Vec::new() } else { open() };
                    assert_eq!(merge.signing.ended, ended, "{case}");
                }
                false => {
                    assert_eq!(rows(&local).decisions, [], "{case}");
                    assert_eq!(merge.signing.ended, [], "{case}");
                    let new = signed("new.test", None, 3);
                    local
                        .decides(&decision("c", GENERATION, vec![new]), LATER)
                        .unwrap();
                }
            }
        }
    }
}

/// A backup takes its pointer and its ledger while an override waits, and its witness once the node had
/// moved on to the change. The archive then has the older pointer with the open decision, and nothing says
/// that the change was not made. A repeat of the restore says the same.
/// Break: the older pointer of the archive counts as the word that nothing was made.
#[test]
fn an_older_pointer_of_an_archive_does_not_say_that_an_override_failed() {
    let (_ledger_dir, ledger) = ledger();
    asks(
        &ledger,
        "c",
        &apex("b.test"),
        OverrideWay::Leave,
        [b'b'; 16],
    );
    let ran = RanBefore {
        node: RanPointer::Unknown,
        archive: RanPointer::At(BEFORE),
    };
    // The witness comes after both.
    let (_copy_dir, copy) = store();
    let target = leaves("b.test", None, None);
    copy.decides(&decision("c", GENERATION, vec![target]), AT)
        .unwrap();
    assert_eq!(
        settle_restored_overrides(&ledger, Some(&copy), LATER).unwrap(),
        0
    );
    let (_dir, local) = store();
    for _ in 0..2 {
        let restore = RestoreSigning {
            ran,
            ..restore_of(ID, false, &|_, _| HoldWord::None)
        };
        merged_with(&local, &copy, &ledger, &restore, LATER);
        let receipt = local.decision(&command("c")).unwrap().unwrap();
        let row = ledger.signing_override(&command("c")).unwrap().unwrap();
        assert!(receipt.carried_out(&row).is_some());
        let end = receipt.head.end.unwrap();
        assert_eq!((end.result, end.made), (DecisionResult::Void, None));
    }
}

/// A restore ends each override of the ledger that comes in as unknown, where the witness of the archive
/// has no receipt that fits it. One with a receipt stays for the next start, also where the restore ends
/// that receipt. A receipt of this node counts for nothing, and a row with an end keeps it.
/// The receipt can be the one of a generation, whose target then ends the signing of the name.
/// Breaks: leave one of the four parts of the row out. Ask the witness of this node. End each row. Take
/// each target of a generation that has a permission. Take no generation.
#[test]
fn an_override_of_an_archive_that_nothing_proves_ends_unknown() {
    let of_archive = |kind: DecisionKind, fact, ends: bool, audit: [u8; 16]| {
        let (dir, copy) = store();
        let target = SigningTarget {
            permission: Some(Permission::asked(audit)),
            ..match fact {
                SignedFact::End => leaves("b.test", None, None),
                _ => stays("b.test", None),
            }
        };
        let at = target.apex.clone();
        copy.decides(&decision("c", kind, vec![target]), AT)
            .unwrap();
        if ends && kind != DecisionKind::Leave {
            copy.settles(&command("c"), std::slice::from_ref(&at), AT)
                .unwrap();
        }
        if ends && fact == SignedFact::End {
            copy.cleans(&command("c"), &at, None).unwrap();
        }
        (dir, copy)
    };
    let kinds = [
        (DecisionKind::Leave, SignedFact::End),
        (GENERATION, SignedFact::End),
        (GENERATION, SignedFact::Keep),
    ];
    let rows = [
        ("c", "b.test", OverrideWay::Leave, [b'b'; 16], true),
        ("d", "b.test", OverrideWay::Leave, [b'b'; 16], false),
        ("c", "c.test", OverrideWay::Leave, [b'b'; 16], false),
        ("c", "b.test", OverrideWay::Serve, [b'b'; 16], false),
        ("c", "b.test", OverrideWay::Delete, [b'b'; 16], true),
        ("c", "b.test", OverrideWay::Leave, [7; 16], false),
    ];
    let cases = kinds.iter().flat_map(|kind| rows.map(|row| (*kind, row)));
    for ((kind, fact), (name, at, asked, audit, fits)) in cases {
        // A deletion is a generation alone.
        let is_kind = asked != OverrideWay::Delete || kind == GENERATION;
        let fits = fits && fact == SignedFact::End && is_kind;
        for ends in [Some(true), Some(false), None] {
            let case = format!("{kind:?} {fact:?} {name} {at} {asked:?} {audit:?} {ends:?}");
            // This node has a receipt of its own in each case.
            let (_dir, local) = of_archive(kind, fact, true, [9; 16]);
            let copy = ends.map(|ends| of_archive(kind, fact, ends, [b'b'; 16]));
            let copy = copy.as_ref().map(|(_dir, copy)| copy);
            let (_ledger_dir, ledger) = ledger();
            asks(&ledger, "done", &apex("z.test"), asked, [1; 16]);
            let row = ledger.signing_override(&command("done")).unwrap().unwrap();
            let end = crate::OverrideEnd::Failed("as it was said");
            let done = ledger.settle_override(&row, end, AT).unwrap();
            asks(&ledger, name, &apex(at), asked, audit);

            let comes = fits && ends.is_some();
            let expected = (usize::from(!comes), 0);
            let settles = || settle_restored_overrides(&ledger, copy, LATER).unwrap();
            assert_eq!((settles(), settles()), expected, "{case}");
            let row = ledger.signing_override(&command(name)).unwrap().unwrap();
            let state = match comes {
                true => (AuditState::Received, None),
                false => (AuditState::Unknown, Some(LATER)),
            };
            assert_eq!((row.state, row.settled_at), state, "{case}");
            let kept = ledger.signing_override(&command("done")).unwrap();
            assert_eq!(kept, Some(done), "{case}");
            if let Some(copy) = copy {
                let restore = restore_of(ID, false, &|_, _| HoldWord::None);
                merged_with(&local, copy, &ledger, &restore, LATER);
                let receipt = local.decision(&command("c")).unwrap().unwrap();
                // The one of the archive took the place of the one here, or that one is void.
                let row = ledger.signing_override(&command(name)).unwrap().unwrap();
                assert_eq!(receipt.carried_out(&row).is_some(), comes, "{case}");
                let end = receipt.head.end.unwrap();
                if comes {
                    let is_whole = end.result == DecisionResult::Applied;
                    assert_eq!(is_whole, ends == Some(true), "{case}");
                    // Nothing here says which revision the archive ran.
                    let made = (kind == DecisionKind::Leave).then_some(true);
                    assert!(is_whole || end.made == made, "{case}: {end:?}");
                } else {
                    assert_eq!(end.result, DecisionResult::Void, "{case}");
                }
            }
        }
    }
}

/// The receipt of a goal or of a statement comes in with its row in the ledger of the archive, so the next
/// start ends that row as applied. A row of another way, id, apex or command is of another act: it ends as
/// unknown, and the receipt stays out. The goal and the statement themselves never come in.
/// Breaks: no row of the ledger fits such a receipt. Each way fits it.
#[test]
fn the_receipt_of_what_a_person_said_comes_in_with_its_row() {
    const PARENT: SaidFact = SaidFact::Parent {
        names_servers: false,
    };
    use OverrideWay::{
        CancelRollover, Delete, Finish, Leave, Serve, StateList, StateParent, StateServer,
    };
    let server = SaidFact::Server(std::net::SocketAddr::from(([192, 0, 2, 1], 53)));
    // `None` is a list of servers.
    let says: [(OverrideWay, Option<Result<GoalChoice, SaidFact>>); 5] = [
        (Finish, Some(Ok(GoalChoice::Finish))),
        (CancelRollover, Some(Ok(GoalChoice::Cancel))),
        (StateServer, Some(Err(server))),
        (StateParent, Some(Err(PARENT))),
        (StateList, None),
    ];
    let own = |way| ("c", "a.test", way, [3; 16]);
    for (way, says) in says {
        for (name, at, asked, audit) in [
            own(way),
            own(Serve),
            own(Leave),
            own(Delete),
            ("c", "a.test", way, [7; 16]),
            ("c", "b.test", way, [3; 16]),
            ("d", "a.test", way, [3; 16]),
        ] {
            let case = format!("{way:?}: {name} {at} {asked:?} {audit:?}");
            let fits = (name, at, asked, audit) == own(way);
            let (_dir, local) = store();
            let (_copy_dir, copy) = store();
            sign(&copy, "a.test");
            let (command, name_of, now) = (command("c"), apex("a.test"), basis(&copy, AFTER));
            let said = SaidStep {
                command: &command,
                audit: [3; 16],
                apex: &name_of,
                zone_id: "zone",
                key_identity: [5; 32],
                serial: Some(Serial::new(6)),
                goal: 0,
            };
            match says {
                Some(Ok(choice)) => copy.choose_goal(&said, choice, &now, AT).unwrap(),
                Some(Err(fact)) => copy.state_fact(&said, fact, &now, AT).unwrap(),
                None => {
                    let servers = [std::net::SocketAddr::from(([192, 0, 2, 1], 53))];
                    copy.state_list(&said, &servers, &now, AT).unwrap()
                }
            };
            let (_ledger_dir, ledger) = ledger();
            asks(&ledger, name, &apex(at), asked, audit);
            let unknown = settle_restored_overrides(&ledger, Some(&copy), LATER).unwrap();
            assert_eq!(unknown, usize::from(!fits), "{case}");
            let restore = restore_of(ID, false, &|_, _| HoldWord::None);
            merged_with(&local, &copy, &ledger, &restore, LATER);
            let held = rows(&local);
            assert_eq!((held.rollovers, held.facts), (vec![], vec![]), "{case}");
            assert_eq!(held.lists, [], "{case}");
            let receipt = local.decision(&command).unwrap();
            assert_eq!(receipt.is_some(), fits, "{case}");
            if let Some(receipt) = receipt {
                let row = ledger.signing_override(&command).unwrap().unwrap();
                assert_eq!(row.state, AuditState::Received, "{case}");
                assert!(receipt.carried_out(&row).is_some(), "{case}");
                assert_eq!(receipt.head.kind, DecisionKind::Said, "{case}");
                assert_eq!(receipt.head.end.unwrap().result, DecisionResult::Applied);
            }
        }
    }
}

/// The merge of a restore moves a row that an open decision of this node owes, and fences it, because
/// the restore ends that decision. The same row through a write of the writer is refused. Break: the
/// merge writes its rows as the writer does, and no restore goes over an open decision.
#[test]
fn a_restore_moves_a_row_that_a_decision_owes() {
    for fenced in [true, false] {
        let (_dir, local) = store();
        let (_copy_dir, copy) = store();
        serve(&local, "a.test", 1, 5);
        let mut row = served("a.test", 1, 9);
        if fenced {
            row.state = WitnessState::Fenced;
        }
        copy.record(&[WitnessWrite::Import(row.clone())]).unwrap();
        let targets = vec![signed("a.test", Some(base(5)), 8)];
        local
            .decides(&decision("g", GENERATION, targets), AT)
            .unwrap();
        let refused = local.record(&[WitnessWrite::Import(row)]);
        assert!(
            matches!(refused, Err(StoreError::SigningOwed { .. })),
            "{refused:?}"
        );
        let restore = restore_of(ID, false, &|_, _| HoldWord::None);
        let merge = merged(&local, &copy, &restore, LATER);
        assert_eq!(merge.signing.ended, [of(DecisionSide::Node, "g")]);
        assert_eq!(states(&local, "g").1, Some(DecisionResult::Void));
        let rows = local.read_all().unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].serial, Serial::new(9), "{fenced}");
        assert_eq!(
            rows[0].state,
            WitnessState::Fenced,
            "a copy of another lineage"
        );
    }
}

/// Both sides have an open decision of one command. The report names both, each with its side. Break:
/// name the command alone, and the two lines are the same.
#[test]
fn a_restore_says_whose_decision_it_ended() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = store();
    open_leave(&local, "c", "a.test");
    open_leave(&copy, "c", "b.test");
    let merge = merged(
        &local,
        &copy,
        &restore_of(ID, false, &|_, _| HoldWord::None),
        LATER,
    );
    let ended = [DecisionSide::Node, DecisionSide::Archive].map(|side| of(side, "c"));
    assert_eq!(merge.signing.ended, ended);
}

/// A second run of one restore, with the same id and the same verdicts, comes to the same end, with a
/// copy and with none, also at a later time. Break: write the time of each run into a hold or a mark
/// that stands.
#[test]
fn a_merge_twice_with_one_id_gives_the_same_end() {
    for with_copy in [true, false] {
        let (dir, local) = store();
        let (_copy_dir, copy) = store();
        sign(&local, "a.test");
        sign(&copy, "b.test");
        open_leave(&local, "here", "c.test");
        open_leave(&copy, "there", "d.test");
        open_leave(&copy, "here", "e.test");
        open_leave(&copy, "ended", "f.test");
        copy.cleans(&command("ended"), &apex("f.test"), None)
            .unwrap();
        wait(&dir, "a.test");
        let word = word_of("a.test", HoldWord::Archive);
        let restore = restore_of(ID, false, &word);
        let run = |now: i64| match with_copy {
            true => {
                merged(&local, &copy, &restore, UnixSeconds::new(now));
            }
            false => {
                local
                    .restore_signing(&restore, UnixSeconds::new(now))
                    .unwrap();
            }
        };
        run(NOW + 100);
        let once = dump(&local.lock());
        run(NOW + 5_000);
        assert_eq!(dump(&local.lock()), once, "{with_copy}");
    }
}

/// The facts of the signing are lost after a restore of an archive with no copy that reads, and after
/// one whose copy lost them. The mark keeps its first time. A `raise` frees the row and leaves the
/// mark, and only the holds of a start for the loss clear it. Break: clear the mark in `raise`, or
/// leave it out where the archive has no copy.
#[test]
fn a_restore_with_no_known_facts_marks_them_lost_through_a_raise() {
    for lost_copy in [true, false] {
        let (_dir, local) = store();
        serve(&local, "a.test", 1, 5);
        let restore = restore_of(ID, true, &|_, _| HoldWord::None);
        match lost_copy {
            true => {
                let (copy_dir, copy) = store();
                by_hand(&copy_dir)
                    .execute("UPDATE store SET signing_lost = 5", [])
                    .unwrap();
                assert!(merged(&local, &copy, &restore, LATER).signing.lost);
            }
            false => assert!(alone(&local, &restore).lost),
        }
        assert_eq!(rows(&local).lost, Some(LATER));
        raised(&local, "a.test", 50);
        assert_eq!(rows(&local).lost, Some(LATER), "a raise clears no mark");
        local
            .restore_signing(
                &restore_of(ID2, true, &|_, _| HoldWord::None),
                UnixSeconds::new(NOW + 900),
            )
            .unwrap();
        assert_eq!(rows(&local).lost, Some(LATER));
        local.holds(&[], HoldCause::LostFacts, LATER).unwrap();
        assert_eq!(rows(&local).lost, None);
    }
}

/// Raise the row of `name` to `serial`, as the audited command does.
pub(super) fn raised(store: &SerialWitness, name: &str, serial: u32) {
    use crate::witness::{AppliedCommand, AppliedState, WitnessCommandKind, WitnessWrite};
    let old = store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == apex(name));
    let row = WitnessRow {
        first: old.map_or(Serial::new(serial), |old| old.first),
        digest: None,
        max_expire: None,
        ..served(name, serial, serial)
    };
    let writes = [WitnessWrite::Raise {
        row,
        head: FreezeHead::NotFrozen,
        stated_expire: Some(EXPIRE),
        stated_old: None,
    }];
    let kind = WitnessCommandKind::Raise;
    let file = store.file().unwrap();
    let command = AppliedCommand {
        command: [0x77; 16],
        kind,
        lineage: file.lineage,
        history_lost: file.history_lost,
        fingerprint: store.intent_of(kind, &writes, LATER).unwrap().fingerprint(),
    };
    store.record_command(&command, &writes, LATER).unwrap();
    store
        .settle_applied([0x77; 16], AppliedState::Applied, LATER)
        .unwrap();
}

/// A reset and a forget of an apex leave what the signing knows of it: "served signed" outlives the
/// row of the witness. Break: delete the fact with the row.
#[test]
fn the_facts_outlive_the_row_of_the_witness() {
    let (dir, store) = store();
    sign(&store, "a.test");
    by_hand(&dir).execute("DELETE FROM witness", []).unwrap();
    assert_eq!(signed_names(&store), ["a.test."]);
    alone(&store, &restore_of(ID, true, &|_, _| HoldWord::Node));
    assert_eq!(holds_of(&store).len(), 1);
}

/// A union of the holds or of the decisions past the limit refuses the merge, which changes nothing.
/// Break: count one side alone.
#[test]
fn a_restore_past_a_limit_is_refused_and_changes_nothing() {
    let (dir, local) = store();
    let (_copy_dir, copy) = store();
    let (_ledger_dir, ledger) = ledger();
    asks(
        &ledger,
        "leave",
        &apex("b.test"),
        OverrideWay::Leave,
        [b'b'; 16],
    );
    sign(&copy, "a.test");
    open_leave(&copy, "leave", "b.test");
    by_hand(&dir)
        .execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
             INSERT INTO served_signed (apex, name, since)
             SELECT CAST(char(6) || printf('%06d', i) || char(0) AS BLOB), 'x.', 1 FROM n",
            [],
        )
        .unwrap();
    let restore = restore_of(ID, false, &|_, _| HoldWord::None);
    let refused = |what: &str| match local.merge(&copy, &ledger, &restore, LATER) {
        Err(StoreError::SigningFull {
            what: found,
            count,
            limit,
        }) => {
            assert_eq!((found, count), (what, limit + 1));
            assert_eq!(rows(&local).last_restore, None);
            assert_eq!(rows(&local).holds, []);
        }
        other => panic!("{other:?}"),
    };
    refused("holds");
    by_hand(&dir)
        .execute_batch(
            "DELETE FROM served_signed;
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
             INSERT INTO signing_decisions (command, kind, decided_at, result, ended_at)
             SELECT 'c' || i, 'keys', 1, 'applied', 1 FROM n",
        )
        .unwrap();
    refused("decisions");
}

/// The key of a fact "served signed" is the one with which this node last committed a signed version.
/// The settle of the first version sets it, a later one with another key replaces it, and a target
/// that signs nothing leaves it. Break: keep the key of the first version.
#[test]
fn a_settle_keeps_the_key_of_the_last_signed_version() {
    let (_dir, store) = store();
    let key = || rows(&store).served_signed[0].key;
    let since = |store: &SerialWitness| rows(store).served_signed[0].since;
    let keys = |serial: u32, key: u8, base: Option<BaseRow>| SigningTarget {
        key_after: Some([key; 32]),
        ..signed("a.test", base, serial)
    };
    let settled = |target: SigningTarget, now: UnixSeconds| {
        store
            .decides(&decision("k", DecisionKind::Keys, vec![target]), now)
            .unwrap();
        store
            .settles(&command("k"), &[apex("a.test")], now)
            .unwrap();
        store.forgets(&command("k")).unwrap();
    };
    let on = |serial: u32| {
        Some(BaseRow {
            digest: Some([2; 32]),
            ..base(serial)
        })
    };
    settled(keys(3, 7, None), AT);
    assert_eq!(key(), Some([7; 32]));
    settled(keys(4, 8, on(3)), LATER);
    assert_eq!(key(), Some([8; 32]));
    assert_eq!(since(&store), AT, "the first signed serve keeps its time");
    settled(stays("a.test", on(4)), LATER);
    assert_eq!(key(), Some([8; 32]));
}

/// A row that comes from an archive has no key, also where the archive holds one, and a row of this
/// node keeps its own in a merge with the same apex. The word of each apex is judged with the key of
/// this node, and with none for an apex of the archive. Break: copy the key of the archive, and a later
/// restore takes the key file of an archive for one of this node.
#[test]
fn a_row_of_an_archive_brings_no_key() {
    let (_dir, local) = store();
    let (copy_dir, copy) = store();
    sign(&local, "both.test");
    sign(&copy, "both.test");
    sign(&copy, "there.test");
    by_hand(&copy_dir)
        .execute("UPDATE served_signed SET key = x'0909090909090909090909090909090909090909090909090909090909090909'", [])
        .unwrap();
    let word = |_: &[u8], key: Option<&[u8; 32]>| match key {
        Some([5, ..]) => HoldWord::Node,
        Some(_) => HoldWord::None,
        None => HoldWord::Archive,
    };
    merged(&local, &copy, &restore_of(ID, true, &word), LATER);
    let words: Vec<HoldWord> = holds_of(&local).into_iter().map(|hold| hold.1).collect();
    assert_eq!(words, [HoldWord::Node, HoldWord::Archive]);
    let keys: Vec<Option<[u8; 32]>> = rows(&local)
        .served_signed
        .iter()
        .map(|served| served.key)
        .collect();
    assert_eq!(keys, [Some([5; 32]), None]);
}

/// Break: take the parents of one side alone, take the TTL of one side always, write the mark of
/// the archive over that of the node, or take the key of the archive.
#[test]
fn a_restore_keeps_what_either_side_saw_of_the_parents() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = store();
    let [first, second] = [apex("a.test"), apex("b.test")];
    let [one, two, both] =
        ["192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"].map(|at| at.parse().unwrap());
    let begun = |boot_ms| RunningWait {
        restore: None,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms,
    };
    for (store, ttls, at, key, boot) in [
        (&local, [60, 7_200], [one, both], 1, 100),
        (&copy, [3_600, 30], [two, both], 2, 200),
    ] {
        for (name, ttl) in [("a.test", ttls[0]), ("b.test", ttls[1])] {
            sign(store, name);
            let name = apex(name);
            let look = ParentLook {
                apex: &name,
                ds_ttl: known(ttl),
                named: &at,
                begun: begun(boot),
                cut: false,
            };
            store.saw_parent(&basis(store, AFTER), &look).unwrap();
        }
        let wait = SigningWait {
            apex: apex("a.test"),
            kind: WaitKind::Dnskey,
            restore: None,
            key_identity: Some([5; 32]),
            serial: None,
            needed_ms: 1,
            proved_ms: 0,
            boot_id: [7; 16],
            boot_ms: 1,
            goal: 0,
            revision: 0,
        };
        store
            .put_wait(&basis(store, AFTER), &wait, None, DsTtlSeen::default())
            .unwrap();
        let wait = rows(store).waits.remove(0);
        store
            .end_wait(&basis(store, AFTER), &wait, Some([key; 32]), AT)
            .unwrap();
        // Both sides mark the list of the first apex.
        by_hand_lost(store, &first, begun(boot));
    }
    by_hand_lost(&copy, &second, begun(200));
    // The archive alone holds a key of the second apex, and it does not come in.
    let wait = SigningWait {
        apex: second.clone(),
        kind: WaitKind::Dnskey,
        restore: None,
        key_identity: Some([5; 32]),
        serial: None,
        needed_ms: 1,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms: 1,
        goal: 0,
        revision: 0,
    };
    copy.put_wait(&basis(&copy, AFTER), &wait, None, DsTtlSeen::default())
        .unwrap();
    let wait = rows(&copy).waits.remove(0);
    copy.end_wait(&basis(&copy, AFTER), &wait, Some([3; 32]), AT)
        .unwrap();
    let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    merged(&local, &copy, &restore_of(ID, true, &none), LATER);
    let held = rows(&local);
    let ttls: Vec<_> = held.parents.iter().map(|row| row.ds_ttl.largest).collect();
    assert_eq!(ttls, [Some(3_600), Some(7_200)]);
    let marks: Vec<_> = held
        .parents
        .iter()
        .map(|row| row.lost.map(|wait| wait.boot_ms))
        .collect();
    assert_eq!(marks, [Some(100), Some(200)]);
    let listed: Vec<_> = held
        .servers
        .iter()
        .filter(|row| row.apex == first)
        .map(|row| (row.server, row.wait.boot_ms))
        .collect();
    assert_eq!(listed, [(one, 100), (two, 200), (both, 200)]);
    let keys: Vec<_> = held
        .served_signed
        .iter()
        .map(|row| row.ds_ready.map(|ready| ready.key))
        .collect();
    assert_eq!(keys, [Some([1; 32]), None]);
}

/// A DS set whose TTL no look could read, on this node or in the archive, keeps its mark. A known TTL of
/// the other side stands beside it.
/// Breaks: the mark of the archive does not come in. The one of this node goes.
#[test]
fn a_restore_keeps_that_a_ttl_is_not_known() {
    for (here, archived) in [(NO_TTL, known(60)), (known(60), NO_TTL)] {
        let ((_dir, local), (_copy_dir, copy)) = (store(), store());
        let name = apex("a.test");
        for (store, ds_ttl) in [(&local, here), (&copy, archived)] {
            sign(store, "a.test");
            let look = ParentLook {
                apex: &name,
                ds_ttl,
                named: &[],
                begun: RunningWait {
                    restore: None,
                    proved_ms: 0,
                    boot_id: [7; 16],
                    boot_ms: 1,
                },
                cut: false,
            };
            store.saw_parent(&basis(store, AFTER), &look).unwrap();
        }
        let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
        merged(&local, &copy, &restore_of(ID, true, &none), LATER);
        let expected = DsTtlSeen {
            is_unknown: true,
            ..known(60)
        };
        assert_eq!(rows(&local).parents[0].ds_ttl, expected);
    }
}

/// A restore ends the step of each rollover: no goal, no stated fact, no wait and no mark of a start
/// stays, and none of the archive comes in. The counter of the goals stays, so no later goal has the
/// number of one from before. The end of the first DS wait of this node stays.
/// Breaks: a restore keeps the goals. It keeps the facts. It keeps the mark of the start. The counter
/// begins again.
#[test]
fn a_restore_leaves_no_step_of_a_rollover() {
    for with_archive in [false, true] {
        let ((_dir, local), (_copy_dir, copy)) = (store(), store());
        for store in [&local, &copy] {
            sign(store, "a.test");
            super::in_use::chosen(store, "a.test");
            store
                .lock()
                .execute_batch(
                    "INSERT INTO signing_waits (apex, name, kind, needed_ms, proved_ms, boot_id,
                                                boot_ms)
                         SELECT apex, name, 'ds', 9, 8, zeroblob(16), 7 FROM served_signed;
                     UPDATE served_signed SET ds_ready = zeroblob(32), ds_ready_at = 43",
                )
                .unwrap();
            assert_eq!(rows(store).facts.len(), 2);
        }
        let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
        let restore = restore_of(ID, true, &none);
        match with_archive {
            false => drop(alone(&local, &restore)),
            true => drop(merged(&local, &copy, &restore, LATER)),
        }
        let held = rows(&local);
        assert_eq!(
            (held.rollovers, held.facts, held.waits),
            (vec![], vec![], vec![])
        );
        let served = &held.served_signed[0];
        assert_eq!(served.started, None);
        assert_eq!(served.ds_ready.map(|ready| ready.key), Some([0; 32]));
        let goals: i64 = (local.lock())
            .query_row("SELECT rollover_goal FROM store", [], |row| row.get(0))
            .unwrap();
        assert_eq!(goals, 3);
    }
}

/// Mark the list of `apex` as not whole, as a look with one server too many leaves it.
fn by_hand_lost(store: &SerialWitness, apex: &[u8], wait: RunningWait) {
    store
        .signing_write(crate::witness::Length::Short, |transaction| {
            crate::witness::signing::looks::set_lost(transaction, apex, Some(wait))
        })
        .unwrap();
}

/// Break: keep more addresses than an apex has places for, or leave one out with no mark.
#[test]
fn a_restore_past_the_servers_of_an_apex_marks_the_list() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = store();
    let name = apex("a.test");
    let begun = RunningWait {
        restore: None,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms: 100,
    };
    for (store, net) in [(&local, 1), (&copy, 2)] {
        sign(store, "a.test");
        let named: Vec<std::net::SocketAddr> = (0..40)
            .map(|at| std::net::SocketAddr::from(([192, 0, net, at], 53)))
            .collect();
        let look = ParentLook {
            apex: &name,
            ds_ttl: DsTtlSeen::default(),
            named: &named,
            begun,
            cut: false,
        };
        store.saw_parent(&basis(store, AFTER), &look).unwrap();
    }
    let none = |_: &[u8], _: Option<&[u8; 32]>| HoldWord::None;
    merged(&local, &copy, &restore_of(ID, true, &none), LATER);
    let held = rows(&local);
    assert_eq!(held.servers.len(), MAX_SERVERS_OF_APEX);
    assert!(held.parents[0].lost.is_some());
}

/// The key file of a signing that ended stays out of use after a restore, by the record of either side,
/// also where its cleanup did not end before. A record with no key file and one of a target that did not
/// end its signing keep none.
/// Breaks: the restore takes the cleanup away. The receipt of the archive has none. A target that failed
/// keeps the key file.
#[test]
fn a_restore_keeps_the_key_file_of_an_ended_signing_out_of_use() {
    let names = ["left", "stays", "bare", "owed"];
    let at = |name: &str| apex(&format!("{name}.test"));
    let g = command("g");
    for is_archive in [false, true] {
        let (_dir, node) = store();
        let (_copy_dir, copy) = store();
        let from = if is_archive { &copy } else { &node };
        let targets = names.map(|name| {
            let mut target = unsigned(&format!("{name}.test"), None, 3, SignedFact::End);
            target.permission = Some(Permission::asked([6; 16]));
            if name != "bare" {
                target.key_before = Some([5; 32]);
                target.retired_name = Some(String::from("keys.retired-3.toml"));
            }
            target
        });
        let new = decision("g", GENERATION, targets.to_vec());
        from.decides(&new, AT).unwrap();
        from.settles(&g, &[at("left"), at("stays"), at("bare")], AT)
            .unwrap();
        let taken = String::from("its name is taken");
        let why = DebtEnd::Stays(taken.clone());
        from.clean(&g, &at("stays"), &why, &basis(from, AFTER), AT)
            .unwrap();
        let (_ledger_dir, ledger) = ledger_with([("g", AFTER)]);
        let restore = restore_of(ID, false, &|_, _| HoldWord::None);
        merged_with(&node, &copy, &ledger, &restore, LATER);

        let targets = node.decision(&g).unwrap().unwrap().targets;
        let kept = |name: &str| {
            let own = targets.iter().find(|stored| stored.target.apex == at(name));
            let own = own.unwrap();
            let note = own.target.key_note.as_deref();
            (own.cleanup, own.target.key_before, note)
        };
        let key = Some([5; 32]);
        let cancelled = Some(crate::witness::CLEANUP_CANCELLED);
        assert_eq!(
            kept("left"),
            (Cleanup::Stays, key, cancelled),
            "{is_archive}"
        );
        let taken = Some(taken.as_str());
        assert_eq!(kept("stays"), (Cleanup::Stays, key, taken), "{is_archive}");
        assert_eq!(kept("bare"), (Cleanup::None, None, None), "{is_archive}");
        assert_eq!(kept("owed"), (Cleanup::None, key, None), "{is_archive}");
    }
}

/// The one record of `store` that a restore made of what this node says of the key file of `at`, beside
/// the receipt `name` of the archive.
fn own_record(store: &SerialWitness, name: &str, at: &[u8]) -> SigningDecision {
    let own = (rows(store).decisions.into_iter()).filter(|head| head.command != command(name));
    let own: Vec<DecisionHead> = own.collect();
    let [head] = own.as_slice() else {
        panic!("{own:?}");
    };
    let own = store.decision(&head.command).unwrap().unwrap();
    assert!(own.targets.iter().all(|stored| stored.target.apex == at));
    assert_eq!(own.targets.len(), 1);
    assert_eq!(own.head.end.as_ref().unwrap().result, DecisionResult::Void);
    own
}

/// A backup from the middle of an end of signing has the target as owed, and the node carried it out
/// after that. The restore takes the receipt of the archive for the same command as it is, and the key
/// file stays out of use by a record of its own, with the cleanup left or with a key file that stays.
/// Breaks: the receipt of the archive takes the place of each target of the node. The target of the
/// node goes into that receipt.
#[test]
fn a_receipt_of_an_archive_does_not_free_the_key_file_of_this_node() {
    let g = command("g");
    let (gone, other) = (apex("gone.test"), apex("other.test"));
    for note in [None, Some("its name is taken")] {
        let (_dir, node) = store();
        let (_copy_dir, copy) = store();
        let mut target = unsigned("gone.test", None, 3, SignedFact::End);
        target.permission = Some(Permission::asked([6; 16]));
        target.key_before = Some([5; 32]);
        target.retired_name = Some(String::from("keys.retired-3.toml"));
        let more = unsigned("other.test", None, 3, SignedFact::Keep);
        let new = decision("g", GENERATION, vec![target, more]);
        for store in [&node, &copy] {
            store.decides(&new, AT).unwrap();
        }
        node.settles(&g, &[gone.clone(), other.clone()], AT)
            .unwrap();
        if let Some(note) = note {
            let why = DebtEnd::Stays(note.to_owned());
            node.clean(&g, &gone, &why, &basis(&node, AFTER), AT)
                .unwrap();
        }
        let (_ledger_dir, ledger) = ledger_with([("g", AFTER)]);
        let restore = restore_of(ID, false, &|_, _| HoldWord::None);
        merged_with(&node, &copy, &ledger, &restore, LATER);

        let found = node.decision(&g).unwrap().unwrap();
        assert_eq!(found.head.end.unwrap().result, DecisionResult::Void);
        let of_archive = |own: &StoredTarget| (own.state, own.cleanup);
        let failed = (TargetState::Failed, Cleanup::None);
        let there: Vec<_> = found.targets.iter().map(of_archive).collect();
        assert_eq!(there, [failed, failed]);

        let own = own_record(&node, "g", &gone);
        assert_eq!(own.head.kind, GENERATION);
        let kept = &own.targets[0];
        assert_eq!(
            (kept.state, kept.cleanup),
            (TargetState::Done, Cleanup::Stays)
        );
        assert_eq!(kept.target.key_before, Some([5; 32]));
        let note = note.unwrap_or(crate::witness::CLEANUP_CANCELLED);
        assert_eq!(kept.target.key_note.as_deref(), Some(note));

        // A second run of the same restore, and then another one, make no second record.
        merged_with(&node, &copy, &ledger, &restore, LATER);
        assert_eq!(own_record(&node, "g", &gone), own);
        let next = RestoreId::new([0x77; 16]);
        let restore = restore_of(next, false, &|_, _| HoldWord::None);
        merged_with(&node, &copy, &ledger, &restore, LATER);
        assert_eq!(own_record(&node, "g", &gone).targets, own.targets);
    }
}

/// An end of the signing of `gone.test` in `store`, whose key file `key` stays at its place.
fn stays_with(store: &SerialWitness, name: &str, audit: u8, key: [u8; 32]) {
    let mut target = leaves("gone.test", None, None);
    target.permission = Some(Permission::asked([audit; 16]));
    target.key_before = Some(key);
    let new = decision(name, DecisionKind::Leave, vec![target]);
    store.decides(&new, AT).unwrap();
    let why = DebtEnd::Stays(String::from("its name is taken"));
    let basis = basis(store, AFTER);
    store
        .clean(&command(name), &apex("gone.test"), &why, &basis, AT)
        .unwrap();
}

/// Both sides say under one command that a key file of an ended signing stays. For the same key the
/// archive says it alone. For another key each side keeps its record, and that of this node outlives the
/// clean-up of the receipts with no row, also where its command has the full length of an id.
/// Breaks: the record of the archive counts for each key of the apex. The clean-up takes the record. The
/// new id holds the old one.
#[test]
fn a_record_of_another_key_file_stays_beside_the_one_of_the_archive() {
    let long = "a".repeat(CommandId::MAX_LEN);
    for (key, count) in [([5; 32], 1), ([4; 32], 2)] {
        let (_dir, node) = store();
        let (_copy_dir, copy) = store();
        stays_with(&node, &long, 6, key);
        stays_with(&copy, &long, 7, [5; 32]);
        let (_ledger_dir, ledger) = ledger();
        let gone = apex("gone.test");
        asks(&ledger, &long, &gone, OverrideWay::Leave, [7; 16]);
        let restore = restore_of(ID, false, &|_, _| HoldWord::None);
        merged_with(&node, &copy, &ledger, &restore, LATER);
        assert_eq!(rows(&node).decisions.len(), count);
        let of_archive = node.decision(&command(&long)).unwrap().unwrap();
        assert_eq!(of_archive.targets[0].target.key_before, Some([5; 32]));

        let now = basis(&node, AFTER);
        assert_eq!(node.forget_voided(&ledger, &now).unwrap(), 0);
        assert_eq!(rows(&node).decisions.len(), count);
        if count == 2 {
            let own = own_record(&node, &long, &gone);
            assert_eq!(own.head.kind, DecisionKind::Leave);
            assert_eq!(own.targets[0].target.key_before, Some(key));
        }
    }
}

/// The record of its own counts for the limit of the decisions. A restore past it changes nothing.
/// Break: the limit is asked before the record goes in.
#[test]
fn a_restore_with_no_room_for_a_record_of_its_own_is_refused() {
    let (dir, node) = store();
    let (_copy_dir, copy) = store();
    stays_with(&node, "g", 6, [4; 32]);
    stays_with(&copy, "g", 7, [5; 32]);
    let (_ledger_dir, ledger) = ledger();
    asks(
        &ledger,
        "g",
        &apex("gone.test"),
        OverrideWay::Leave,
        [7; 16],
    );
    by_hand(&dir)
        .execute_batch(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 999)
             INSERT INTO signing_decisions (command, kind, decided_at, result, ended_at)
             SELECT 'c' || i, 'keys', 1, 'applied', 1 FROM n",
        )
        .unwrap();
    let before = dump(&node.lock());
    let restore = restore_of(ID, false, &|_, _| HoldWord::None);
    let refused = node.merge(&copy, &ledger, &restore, LATER);
    assert!(
        matches!(
            refused,
            Err(StoreError::SigningFull {
                what: "decisions",
                count: 1_001,
                limit: MAX_DECISIONS
            })
        ),
        "{refused:?}"
    );
    assert_eq!(dump(&node.lock()), before);
}
