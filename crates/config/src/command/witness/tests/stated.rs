//! The statements of a freeze state in the doubt of a start. The statements here are written into
//! the ledger as the command writes them, so the tests hold the reading alone.

use super::freeze::{ahead_by_five, example_journal, remade, seeded_pair};
use super::*;
use crate::command::witness::freeze::ReplacedBy;
use crate::command::witness::{MoveOutcome, STOP_FREEZE_UNCERTAIN};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// How a test states the freeze state of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Settle {
    /// No statement.
    None,
    /// A statement whose command is still at `received`.
    Received,
    /// A statement that holds.
    Activated,
}

/// State `example-test` not frozen in the ledger of `dir`, bound to `journal`, made over a
/// journal that read whole, as `settle`, under the command `name`.
pub(super) fn stated(
    dir: &tempfile::TempDir,
    name: &str,
    journal: Option<[u8; 16]>,
    settle: Settle,
) {
    stated_over(dir, name, journal, state::StatedOn::Read, settle);
}

/// [`stated`], made over a journal as `on` says.
pub(super) fn stated_over(
    dir: &tempfile::TempDir,
    name: &str,
    journal: Option<[u8; 16]>,
    on: state::StatedOn,
    settle: Settle,
) {
    stated_in(
        &ControlStore::open(&state_root(dir)).unwrap(),
        "example-test",
        name,
        (journal, on),
        settle,
    );
}

/// [`stated`] for zone `zone` of the ledger `control`.
pub(super) fn stated_in(
    control: &ControlStore,
    zone: &str,
    name: &str,
    (journal, on): (Option<[u8; 16]>, state::StatedOn),
    settle: Settle,
) {
    let command = crate::command::tests::id(name);
    let statement = state::FreezeStating {
        command: &command,
        zone,
        journal,
        sequence: 0,
        on,
        stated: state::Stated::NotFrozen,
        actor: "uid:1000",
        by: &tadoru_core::Acting::server(),
        now: UnixSeconds::new(NOW + 70),
    };
    match settle {
        Settle::None => {}
        Settle::Received => {
            control.record_freeze_statement(&statement).unwrap();
        }
        Settle::Activated => {
            control.activate_freeze_statement(&statement).unwrap();
        }
    }
}

/// A remade journal whose old journal did not read, behind its row: an activated statement that
/// binds it lets the start serve the zone, and a `SerialMove` moves it past its row once. The
/// controls: with no statement, and with a statement whose command is still at `received`, the
/// zone stops `freeze-uncertain` and nothing moves. A statement of another journal of the zone, the
/// one that the remake replaced, stops it too. Breaks: the walk that reads no statement, and a
/// statement matched by its zone alone.
#[test]
fn a_statement_that_binds_the_journal_lets_the_zone_serve_and_move() {
    for (settle, other) in [
        (Settle::Activated, false),
        (Settle::None, false),
        (Settle::Received, false),
        (Settle::Activated, true),
    ] {
        let dir = seeded_pair();
        let before = ControlStore::open(&state_root(&dir))
            .unwrap()
            .journals_of("example-test", &[])
            .unwrap()
            .last()
            .unwrap()
            .journal;
        ahead_by_five(&dir);
        let journal = remade(&dir);
        let bound = if other { before } else { journal };
        stated(&dir, "settle", Some(bound), settle);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 110));
        let stop = stop_in(&live, "example-test").unwrap();
        let holds = settle == Settle::Activated && !other;
        match holds {
            true => {
                assert!(
                    matches!(moved.as_slice(), [(_, MoveOutcome::Moved { .. })]),
                    "{moved:?}"
                );
                assert_eq!(stop, None);
            }
            false => {
                assert_eq!(moved, Vec::new(), "{settle:?} {other}");
                let stop = stop.unwrap();
                assert!(
                    stop.starts_with(STOP_FREEZE_UNCERTAIN) && stop.contains("by a remake"),
                    "{stop}"
                );
            }
        }
    }
}

/// A journal that is gone, with a statement made over the gone journal that binds the journal
/// that the ledger records last for the zone: the zone serves its files, its next update makes the journal again as `held`, and
/// a later start serves it with the statement bound to no journal that it reads. The controls: no
/// statement stops the zone, and so does a statement of a journal that the ledger does not hold
/// for it. Break: the arm of a gone journal that reads no statement.
#[test]
fn a_statement_of_a_gone_journal_lets_the_zone_serve_its_files() {
    for (settle, other) in [
        (Settle::Activated, false),
        (Settle::None, false),
        (Settle::Activated, true),
    ] {
        let dir = seeded_pair();
        std::fs::remove_file(example_journal(&dir)).unwrap();
        let last = ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .gone_journal(&super::waits::example());
        assert!(last.is_some());
        let bound = if other { Some([0xee; 16]) } else { last };
        stated_over(&dir, "settle", bound, state::StatedOn::Gone, settle);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        if settle == Settle::None || other {
            let stop = stop.unwrap();
            assert!(
                stop.starts_with(&format!(
                    "{STOP_FREEZE_UNCERTAIN}: the journal of zone example-test is gone"
                )),
                "{stop}"
            );
            continue;
        }
        assert_eq!(stop, None);
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 150))
            .unwrap();
        let current = manager
            .control
            .journals_of("example-test", &[])
            .unwrap()
            .last()
            .unwrap()
            .journal;
        assert_ne!(Some(current), last);
        assert_eq!(
            manager
                .control
                .journal(current)
                .unwrap()
                .unwrap()
                .freeze_read,
            Some(state::FreezeRead::Held)
        );
        drop(manager);
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None));
    }
}

/// A statement made over a journal that read never lifts the doubt that its journal went later:
/// `example-test` over a remade journal is stated not frozen, serves at a start, and then its file
/// goes with the server stopped. The next start stops it: the journal is gone, and the frames that
/// it took after the statement can have held a freeze. The control: a statement made over the gone
/// journal lifts it. Break: the arm of a gone journal that takes any statement.
#[test]
fn a_statement_over_a_journal_that_read_does_not_lift_its_loss() {
    for over_gone in [false, true] {
        let dir = seeded_pair();
        let journal = remade(&dir);
        stated(&dir, "read", Some(journal), Settle::Activated);
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        drop(live);
        std::fs::remove_file(example_journal(&dir)).unwrap();
        if over_gone {
            let last = ConfigManager::open(&roots_of(&dir))
                .unwrap()
                .gone_journal(&super::waits::example());
            assert_eq!(last, Some(journal));
            stated_over(&dir, "gone", last, state::StatedOn::Gone, Settle::Activated);
        }
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        match over_gone {
            true => assert_eq!(stop, None),
            false => assert!(
                stop.as_deref()
                    .is_some_and(|stop| stop.starts_with(&format!(
                        "{STOP_FREEZE_UNCERTAIN}: the journal of zone example-test is gone"
                    ))),
                "{stop:?}"
            ),
        }
    }
}

/// The state that a restore leaves, after a freeze that came after a statement over a journal that
/// read: `example-test` over a remade journal is stated not frozen, serves, and is frozen, so a
/// freeze frame lands after the statement. Then a rollback with the server stopped lists the zone
/// with no anchor, as the revision of a restore does, and the journal file goes. The next start
/// stops the zone with `freeze-uncertain`, "is gone": the statement says nothing of the freeze that
/// went with the file. The control: a statement made over the gone journal lifts the doubt. Break:
/// the arm of a gone journal that takes any statement.
#[test]
fn a_restore_after_a_freeze_does_not_take_a_statement_over_a_journal_that_read() {
    for over_gone in [false, true] {
        let dir = seeded_pair();
        let journal = remade(&dir);
        stated(&dir, "read", Some(journal), Settle::Activated);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        super::thaws::freeze(&manager, "example-test", NOW + 110);
        drop((manager, live));
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        generation(
            &manager,
            "restored",
            Payload::Rollback {
                to: Revision::new(running.value() - 1),
            },
            NOW + 120,
        );
        let record = manager
            .recorded_generation(Revision::new(running.value() + 1))
            .unwrap()
            .unwrap();
        assert!(record.unmarked.iter().any(|zone| zone == "example-test"));
        assert!(
            record
                .journals
                .iter()
                .all(|marks| marks.zone != "example-test")
        );
        drop(manager);
        std::fs::remove_file(example_journal(&dir)).unwrap();
        if over_gone {
            let last = ConfigManager::open(&roots_of(&dir))
                .unwrap()
                .gone_journal(&super::waits::example());
            assert_eq!(last, Some(journal));
            stated_over(&dir, "gone", last, state::StatedOn::Gone, Settle::Activated);
        }
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        match over_gone {
            true => assert_eq!(stop, None),
            false => assert!(
                stop.as_deref()
                    .is_some_and(|stop| stop.starts_with(&format!(
                        "{STOP_FREEZE_UNCERTAIN}: the journal of zone example-test is gone"
                    ))),
                "{stop:?}"
            ),
        }
    }
}

/// A zone made again under its id over a stated journal: the generation that reads the fresh id
/// takes the statement, and the zone serves. The control: the same zone unstated stops. Break:
/// the arm of a generation that reads no statement.
#[test]
fn a_zone_made_again_over_a_stated_journal_takes_the_statement() {
    for settle in [Settle::Activated, Settle::None] {
        let dir = seeded_pair();
        let journal = remade(&dir);
        stated(&dir, "settle", Some(journal), settle);
        let file = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
        let text = |name: &str| {
            std::fs::read_to_string(dir.path().join("config").join(file(name))).unwrap()
        };
        let make = Payload::Batch(vec![
            Payload::CreateFile {
                path: file("zone.toml"),
                content: text("zone.toml"),
            },
            Payload::CreateFile {
                path: file("records.zone"),
                content: text("records.zone"),
            },
        ]);
        let delete = Payload::Batch(vec![
            Payload::DeleteFile {
                path: file("records.zone"),
            },
            Payload::DeleteFile {
                path: file("zone.toml"),
            },
        ]);
        offline(&dir, NOW + 60, |manager| {
            generation(manager, "delete", delete, NOW + 60);
        });
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        generation(&manager, "again", make, NOW + 110);
        let stop = stop_in(&live, "example-test").unwrap();
        match settle {
            Settle::Activated => assert_eq!(stop, None),
            _ => assert!(
                stop.as_deref()
                    .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN)),
                "{stop:?}"
            ),
        }
    }
}

/// One link of a chain for the walk: a cut or a remake, the reading of its writer, and whether a
/// statement binds the journal that it made.
#[cfg(debug_assertions)]
type Link = (bool, Option<state::FreezeRead>, bool);

/// The doubt that a chain of `links` after a first journal gives, by a rule that folds forward: a
/// statement makes the history certain at its journal, a remake starts the history again, in doubt
/// where it did not read, and a cut that did not read puts the history in doubt from it on. The
/// newest journal that put it in doubt is the one that the doubt names.
#[cfg(debug_assertions)]
fn folded(links: &[Link]) -> Option<(usize, ReplacedBy)> {
    let mut doubt = None;
    for (at, (remake, reading, stated)) in links.iter().enumerate() {
        if *stated {
            doubt = None;
            continue;
        }
        let by = match reading {
            Some(state::FreezeRead::Read | state::FreezeRead::Held) => None,
            Some(state::FreezeRead::Unread) if *remake => Some(ReplacedBy::Remake),
            Some(state::FreezeRead::Unread) => Some(ReplacedBy::Cut),
            None => Some(ReplacedBy::OlderBuild),
        };
        match (remake, by) {
            (true, by) => doubt = by.map(|by| (at, by)),
            (false, Some(by)) => doubt = Some((at, by)),
            (false, None) => {}
        }
    }
    doubt
}

/// The walk with statements, over the hand cases and a seeded sample of chains of up to six cuts
/// and remakes, each with a statement or none: it gives the doubt that [`folded`] gives. The
/// control: a statement that binds a journal that is not on the chain changes nothing, and the
/// sample holds chains that a statement made certain and chains in doubt. Break: the walk that
/// reads the field of a journal before its statement, which a stated cut that did not read fails.
#[cfg(debug_assertions)]
#[test]
fn the_walk_ends_at_a_journal_that_a_statement_binds() {
    use state::FreezeRead::{Held, Read, Unread};
    let (_dir, manager, _live) = serving();
    let chain_test = zone::ZoneId::new("chain-test").unwrap();
    let mut next = 1u8;
    let mut statements = 0u32;
    let mut chain = |links: &[Link]| -> Vec<[u8; 16]> {
        let mut ids = vec![[next; 16]];
        manager
            .control
            .record_journal([next; 16], "chain-test", 0, [0; 32], Revision::new(1))
            .unwrap();
        for (remake, reading, stated) in links {
            next = next.wrapping_add(1);
            let from = *ids.last().unwrap();
            let replacement = match remake {
                true => state::Replacement::Remake { from: Some(from) },
                false => state::Replacement::Cut { from, at: 0 },
            };
            manager
                .control
                .record_replacement(
                    [next; 16],
                    "chain-test",
                    0,
                    [0; 32],
                    Revision::new(1),
                    replacement,
                    Unread,
                )
                .unwrap();
            let text = reading.map(|reading| match reading {
                Read => "read",
                Unread => "unread",
                Held => "held",
            });
            manager
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE journals SET freeze_read = ?1 WHERE journal = ?2",
                    rusqlite::params![text, [next; 16].as_slice()],
                )
                .unwrap();
            if *stated {
                statements += 1;
                stated_in(
                    &manager.control,
                    "chain-test",
                    &format!("stated-{statements}"),
                    (Some([next; 16]), state::StatedOn::Read),
                    Settle::Activated,
                );
            }
            ids.push([next; 16]);
        }
        next = next.wrapping_add(1);
        ids
    };
    let doubt = |ids: &[[u8; 16]], links: &[Link]| {
        let walked = manager.replacement_doubt(&chain_test, *ids.last().unwrap());
        let want = folded(links).map(|(at, by)| FreezeDoubt::Replaced {
            journal: ids[at + 1],
            by,
        });
        assert_eq!(walked, want, "{links:?}");
        walked
    };
    // By hand: a stated remake that did not read; a stated cut that did not read; a cut that read
    // after a stated remake that did not read; a cut that did not read after a stated one.
    let cases: [&[Link]; 4] = [
        &[(true, Some(Unread), true)],
        &[(false, Some(Unread), true)],
        &[(true, Some(Unread), true), (false, Some(Read), false)],
        &[(true, Some(Unread), true), (false, Some(Unread), false)],
    ];
    for (case, links) in cases.iter().enumerate() {
        let ids = chain(links);
        assert_eq!(doubt(&ids, links).is_some(), case == 3, "{links:?}");
    }
    // A statement of a journal that is not on the chain changes nothing.
    let links: &[Link] = &[(true, Some(Unread), false)];
    let ids = chain(links);
    stated_in(
        &manager.control,
        "chain-test",
        "elsewhere",
        (Some([0xee; 16]), state::StatedOn::Read),
        Settle::Activated,
    );
    assert!(doubt(&ids, links).is_some());
    // The sample, from a fixed seed.
    let readings = [Some(Read), Some(Unread), Some(Held), None];
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut draw = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let (mut doubted, mut certain_by_statement) = (0, 0);
    for _ in 0..40 {
        let length = draw(7);
        let links: Vec<Link> = (0..length)
            .map(|_| {
                (
                    draw(2) == 1,
                    readings[usize::try_from(draw(4)).unwrap_or(0)],
                    draw(4) == 0,
                )
            })
            .collect();
        let ids = chain(&links);
        let walked = doubt(&ids, &links);
        doubted += usize::from(walked.is_some());
        let unstated: Vec<Link> = links
            .iter()
            .map(|(remake, reading, _)| (*remake, *reading, false))
            .collect();
        certain_by_statement += usize::from(walked.is_none() && folded(&unstated).is_some());
    }
    assert!(
        doubted > 0 && certain_by_statement > 0,
        "{doubted} {certain_by_statement}"
    );
}

/// The reason of each doubt names the command with its flags: `--not-frozen` for each, and
/// `--frozen-at <serial>` for a journal that does not read and for a replaced one, not for a gone
/// journal, which no freeze can be stated for. Each command takes an ID with a dash in front. Break: the
/// reasons without the flags.
#[test]
fn the_reason_of_each_doubt_names_the_command_with_its_flags() {
    let dashed = super::super::journal_aside(&zone::ZoneId::new("-x").unwrap());
    for command in [
        "remake -- -x`",
        "settle-freeze --not-frozen -- -x`",
        "settle-freeze --frozen-at <serial> -- -x`",
    ] {
        assert!(dashed.contains(command), "{dashed}");
    }
    let id = super::waits::example();
    let command = "tadoru zone journal settle-freeze";
    for (doubt, frozen_at) in [
        (FreezeDoubt::Unread, true),
        (FreezeDoubt::Gone, false),
        (
            FreezeDoubt::Replaced {
                journal: [3; 16],
                by: ReplacedBy::Remake,
            },
            true,
        ),
    ] {
        let reason = doubt.reason(&id);
        assert!(
            reason.contains(&format!("`{command} --not-frozen example-test`")),
            "{reason}"
        );
        assert_eq!(
            reason.contains(&format!("`{command} --frozen-at <serial> example-test`")),
            frozen_at,
            "{reason}"
        );
    }
}
