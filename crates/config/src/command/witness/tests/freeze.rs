//! `freeze-uncertain`.

#[cfg(debug_assertions)]
use super::thaws::{freeze, thaw};
use super::*;
#[cfg(debug_assertions)]
use crate::command::witness::freeze::ReplacedBy;
use crate::command::witness::{MoveOutcome, STOP_FREEZE_UNCERTAIN};
#[cfg(debug_assertions)]
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// The journal of `example-test` in `dir`.
pub(super) fn example_journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    state_root(dir)
        .join(crate::ZONES_DIR)
        .join("example-test")
        .join(zone_store::journal::FILE)
}

/// A start over `dir` at `now` that holds no serial witness, as the binary starts before it opens
/// one: the recovery, then the replay and its publish into a new live snapshot.
fn started_without_witness(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(now)).unwrap();
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

/// A checkpoint of `example.test` by hand, so its files hold every transaction of its journal, and
/// a journal that goes is not lost by the rule of a lost journal.
pub(super) fn checkpointed(manager: &ConfigManager) {
    manager
        .zones()
        .checkpoint(
            &super::waits::example(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(205),
        )
        .unwrap();
}

/// `example.test` with one update in its journal, checkpointed, and a static zone `lab.test` at 3,
/// after a first start that seeds their rows, with the server stopped.
pub(super) fn seeded_pair() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    checkpointed(&manager);
    add_zone(&manager, "lab", 3, 210);
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    drop(manager);
    dir
}

/// A journal that is gone stops its zone with `freeze-uncertain`: `example.test` took an update and
/// a checkpoint, and its journal is deleted with the server stopped. A process with no witness
/// serves such a zone at its files, since the files hold every known transaction, and the next
/// update makes the journal again. A freeze in it would be gone with no word. With the witness
/// held, the zone stops, no move is queued for it though its row is ahead of the files, and a
/// second start stops it too. The controls: a static zone that never had a journal serves beside
/// it, and a start that holds no witness serves the zone at its files, as it does without the
/// witness.
#[test]
fn a_journal_that_is_gone_stops_its_zone_freeze_uncertain() {
    for witness in [true, false] {
        let dir = seeded_pair();
        std::fs::remove_file(example_journal(&dir)).unwrap();
        match witness {
            true => {
                for now in [NOW + 100, NOW + 200] {
                    let (manager, live, _witness, replayed) = started(&dir, now, |_| {});
                    replayed.unwrap();
                    let stop = stop_in(&live, "example-test").unwrap().unwrap();
                    assert!(
                        stop.starts_with(&format!(
                            "{STOP_FREEZE_UNCERTAIN}: the journal of zone example-test is gone"
                        )),
                        "{stop}"
                    );
                    assert!(
                        stop.contains(
                            "tadoru zone journal settle-freeze --not-frozen example-test"
                        )
                    );
                    assert_eq!(manager.witness_wait_of(&super::waits::example()), None);
                    assert_eq!(
                        manager.witness().run_serial_moves(UnixSeconds::new(now)),
                        Vec::new()
                    );
                    assert_eq!(stop_in(&live, "lab-test"), Some(None));
                }
            }
            false => {
                let (_manager, live) = started_without_witness(&dir, NOW + 100);
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(served(&live, "example-test").0, 2);
            }
        }
    }
}

/// A journal that does not read stops its zone for its journal, as it does without the witness, and
/// the start adds `freeze-uncertain` to the reason, so an operator learns at once that a statement
/// is owed after the cut or the remake. The control: the same zone with its journal whole serves.
#[test]
fn a_journal_that_does_not_read_adds_freeze_uncertain_to_its_stop() {
    for damaged in [true, false] {
        let dir = seeded_pair();
        if damaged {
            let path = example_journal(&dir);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes.extend_from_slice(&[0xff; 64]);
            std::fs::write(&path, &bytes).unwrap();
        }
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        match damaged {
            true => {
                let stop = stop.unwrap();
                let (journal, uncertain) = stop
                    .split_once(". The serial witness stops it too: ")
                    .unwrap();
                assert!(!journal.contains(STOP_FREEZE_UNCERTAIN), "{stop}");
                assert!(
                    uncertain.starts_with(&format!(
                        "{STOP_FREEZE_UNCERTAIN}: the journal of zone example-test does not read \
                         to its end"
                    )),
                    "{stop}"
                );
            }
            false => assert_eq!(stop, None),
        }
    }
}

/// A thaw that the running generation commits and that the start could not append holds the freeze
/// state of its zone, thawed, so that stop of its journal is no doubt: `lab.test` is frozen, its
/// thaw stops after the flip and before its append, and the append of the recovery fails, so the
/// start stops the zone for the thaw that its journal lacks. A second start whose append fails
/// stops it the same way, and a third start appends the thaw, and the zone serves. The control: the
/// thaw lands, a second freeze follows it, and the journal is then damaged past that freeze. The
/// running generation still commits the thaw, and the stop of the journal is a doubt, since the
/// freeze that it can have lost came after the thaw.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_the_start_could_not_append_is_no_doubt() {
    for pending in [true, false] {
        let (dir, manager, live) = super::generation::running(1);
        freeze(&manager, "lab-test", NOW + 10);
        match pending {
            true => {
                crate::command::CRASH_BEFORE.with(|crash| {
                    crash.set(Some(crate::command::CrashBefore::UnmovedWarning));
                });
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    thaw(&manager, "lab-test", NOW + 20, true)
                }));
                crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
                assert!(crashed.is_err());
            }
            false => {
                thaw(&manager, "lab-test", NOW + 20, true).unwrap();
                freeze(&manager, "lab-test", NOW + 30);
            }
        }
        drop((manager, live));
        if !pending {
            let path = state_root(&dir)
                .join(crate::ZONES_DIR)
                .join("lab-test")
                .join(zone_store::journal::FILE);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes.extend_from_slice(&[0xff; 64]);
            std::fs::write(&path, &bytes).unwrap();
        }
        let starts = match pending {
            true => 2,
            false => 1,
        };
        for start in 0..starts {
            if pending {
                // The recovery tries the thaw twice, and neither appends it.
                crate::command::zone_files::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(true));
                crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
            }
            let (_manager, live, _witness, replayed) =
                started(&dir, NOW + 100 + start * 10, |_| {});
            replayed.unwrap();
            let stop = stop_in(&live, "lab-test").unwrap().unwrap_or_default();
            assert_eq!(
                stop.contains("the start could not append it"),
                pending,
                "{stop}"
            );
            assert_eq!(stop.contains(STOP_FREEZE_UNCERTAIN), !pending, "{stop}");
        }
        if pending {
            let (_manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
            replayed.unwrap();
            assert_eq!(stop_in(&live, "lab-test"), Some(None));
        }
    }
}

/// The stop of an uncertain freeze lasts until the process ends: a generation that changes another
/// file keeps it. A command that deletes the zone is refused, as for a frozen zone, and names the
/// statement, so the zone and its stop stay. The control: `lab.test`, with no doubt, serves through
/// the same generations. Break: a delete of a zone in doubt that lands, which drops what the stop
/// holds.
#[test]
fn a_generation_keeps_the_stop_of_an_uncertain_freeze() {
    let dir = seeded_pair();
    std::fs::remove_file(example_journal(&dir)).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    let uncertain = |live: &Live| {
        stop_in(live, "example-test")
            .flatten()
            .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN))
    };
    assert!(uncertain(&live));
    add_zone(&manager, "other", 5, NOW + 110);
    assert!(uncertain(&live));
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    let file = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    let refused = manager
        .submit(
            crate::command::tests::command(
                "delete",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: file("records.zone"),
                    },
                    Payload::DeleteFile {
                        path: file("zone.toml"),
                    },
                ]),
            ),
            UnixSeconds::new(NOW + 120),
        )
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("is not deleted while its freeze state is not certain")
            && refused.contains("settle-freeze --not-frozen example-test"),
        "{refused}"
    );
    assert!(uncertain(&live));
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
}

/// A zone in doubt is neither judged nor seeded: at a first start, `example.test` with its journal
/// gone gets no row and no wait, while `lab.test` beside it gets its row. The control: the same
/// first start with the journal in place seeds both.
#[test]
fn a_zone_in_doubt_is_neither_judged_nor_seeded() {
    for gone in [true, false] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        checkpointed(&manager);
        add_zone(&manager, "lab", 3, 210);
        drop(manager);
        if gone {
            std::fs::remove_file(example_journal(&dir)).unwrap();
        }
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let rows = rows_of(&dir);
        assert_eq!(row(&rows, "example.test").is_some(), !gone, "gone {gone}");
        assert!(row(&rows, "lab.test").is_some());
        assert_eq!(manager.witness_wait_of(&super::waits::example()), None);
        assert_eq!(
            stop_in(&live, "example-test")
                .flatten()
                .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN)),
            gone
        );
    }
}

/// Make the journal of `example.test` again with the server stopped, as `tadoru zone journal
/// remake` does, after a damaged tail stops the zone. Gives the id of the new journal.
pub(super) fn remade(dir: &tempfile::TempDir) -> [u8; 16] {
    let path = example_journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, &bytes).unwrap();
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let id = crate::command::tests::id("remake");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(NOW + 50),
    };
    let crate::command::RemakeDecision::Remake(made) = manager
        .stopped()
        .decide_remake(&super::waits::example())
        .unwrap()
    else {
        panic!("a remake");
    };
    manager.stopped().make_remake(made, &command).unwrap()
}

/// Cut the journal of `example.test` at its last good frame with the server stopped, after a
/// damaged tail, as `tadoru zone journal cut` does.
pub(super) fn cut_after_damage(dir: &tempfile::TempDir) {
    let path = example_journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, &bytes).unwrap();
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let id = crate::command::tests::id("cut");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal cut example-test",
        now: UnixSeconds::new(NOW + 60),
    };
    let crate::command::CutDecision::Cut(cut) = manager
        .stopped()
        .decide_cut(&super::waits::example(), None)
        .unwrap()
    else {
        panic!("a cut");
    };
    manager.stopped().make_cut(cut, &command).unwrap();
}

/// Raise the row of `example.test` by five serials with the server stopped, as a crash between
/// the row of a writer and its append leaves it.
pub(super) fn ahead_by_five(dir: &tempfile::TempDir) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let mut ahead = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    ahead.serial = ahead.serial.plus(5);
    store.record(&[state::WitnessWrite::Import(ahead)]).unwrap();
}

/// A remade journal whose old journal did not read stops its zone with `freeze-uncertain`, which
/// names the remake. The row lies ahead of the zone, and no `SerialMove` comes:
/// the start judges no zone in doubt. A second start keeps the stop. Then the remade journal is
/// damaged and cut, and the zone stays `freeze-uncertain`: a cut does not lift it. The control:
/// the same zone with its first journal whole, behind the same row, moves at its start.
#[test]
fn a_remade_journal_whose_old_journal_did_not_read_stops_freeze_uncertain() {
    for remake in [true, false] {
        let dir = seeded_pair();
        ahead_by_five(&dir);
        let journal = remake.then(|| remade(&dir));
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let moved = manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 110));
        let stop = stop_in(&live, "example-test").unwrap();
        drop(manager);
        let Some(journal) = journal else {
            assert!(
                matches!(moved.as_slice(), [(_, MoveOutcome::Moved { .. })]),
                "{moved:?}"
            );
            assert_eq!(stop, None);
            continue;
        };
        assert_eq!(moved, Vec::new());
        let hex = crate::command::stopped::remake::hex(&journal);
        let stop = stop.unwrap();
        assert!(
            stop.starts_with(&format!(
                "{STOP_FREEZE_UNCERTAIN}: journal {hex} of zone example-test was made by a remake \
                 that did not read"
            )),
            "{stop}"
        );
        let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 210)),
            Vec::new()
        );
        assert_eq!(stop_in(&live, "example-test"), Some(Some(stop)));
        drop(manager);
        cut_after_damage(&dir);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 300, |_| {});
        replayed.unwrap();
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 310)),
            Vec::new()
        );
        let stop = stop_in(&live, "example-test").unwrap().unwrap();
        assert!(
            stop.starts_with(STOP_FREEZE_UNCERTAIN) && stop.contains("was made by a cut"),
            "{stop}"
        );
    }
}

/// A cut or a remake of an older build holds no reading, and the start reads it as one that did not
/// read: the row of the remake set back to no reading, as a ledger of migration 18 left it, stops
/// the zone with the cause `older-build`. The control: the same row set to `read` serves.
#[cfg(debug_assertions)]
#[test]
fn a_remake_of_an_older_build_reads_as_one_that_did_not_read() {
    for older in [true, false] {
        let dir = seeded_pair();
        let journal = remade(&dir);
        let reading = if older { None } else { Some("read") };
        ControlStore::open(&state_root(&dir))
            .unwrap()
            .lock_for_tests()
            .execute(
                "UPDATE journals SET freeze_read = ?1 WHERE journal = ?2",
                rusqlite::params![reading, journal.as_slice()],
            )
            .unwrap();
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        match older {
            true => {
                let stop = stop.unwrap();
                assert!(
                    stop.contains("by a cut or a remake of an older build"),
                    "{stop}"
                );
            }
            false => assert_eq!(stop, None),
        }
    }
}

/// One link of a chain of journals for the walk: a cut or a remake, and the reading of its writer,
/// `None` as an older build left it.
#[cfg(debug_assertions)]
type Link = (bool, Option<state::FreezeRead>);

/// The doubt that a chain of `links` after a first journal gives, by a second rule: from the
/// first journal forward, a remake starts the history again, in doubt where it did not read, and
/// a cut that did not read puts the history in doubt from it on. The newest journal that put it in
/// doubt is the one that the doubt names.
#[cfg(debug_assertions)]
fn folded(links: &[Link]) -> Option<(usize, ReplacedBy)> {
    let mut doubt = None;
    for (at, (remake, reading)) in links.iter().enumerate() {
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

/// The walk of the ledger back from the journal of a zone, over a seeded sample of
/// chains of up to six cuts and remakes after a first journal, with each reading and none: it
/// gives the doubt that [`folded`] gives, naming the same journal. A journal that the ledger does
/// not hold is a doubt too. The hand-written cases come first.
#[cfg(debug_assertions)]
#[test]
fn the_walk_follows_cuts_to_the_journal_that_began_the_numbering() {
    use state::FreezeRead::{Held, Read, Unread};
    let (_dir, manager, _live) = serving();
    let chain_test = zone::ZoneId::new("chain-test").unwrap();
    let mut next = 1u8;
    let mut chain = |links: &[Link]| -> Vec<[u8; 16]> {
        let mut ids = vec![[next; 16]];
        manager
            .control
            .record_journal([next; 16], "chain-test", 0, [0; 32], Revision::new(1))
            .unwrap();
        for (remake, reading) in links {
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
    // By hand: a first journal alone; two cuts that read; a remake that did not read before a cut
    // that read; a cut that did not read before a remake that read.
    let cases: [&[Link]; 4] = [
        &[],
        &[(false, Some(Read)), (false, Some(Held))],
        &[(true, Some(Unread)), (false, Some(Read))],
        &[(false, Some(Unread)), (true, Some(Read))],
    ];
    let ids = chain(cases[0]);
    assert_eq!(doubt(&ids, cases[0]), None);
    let ids = chain(cases[1]);
    assert_eq!(doubt(&ids, cases[1]), None);
    let ids = chain(cases[2]);
    assert_eq!(
        doubt(&ids, cases[2]),
        Some(FreezeDoubt::Replaced {
            journal: ids[1],
            by: ReplacedBy::Remake
        })
    );
    let ids = chain(cases[3]);
    assert_eq!(doubt(&ids, cases[3]), None);
    // A journal that the ledger does not hold.
    assert!(matches!(
        manager.replacement_doubt(&chain_test, [0xee; 16]),
        Some(FreezeDoubt::Replaced {
            by: ReplacedBy::Unknown(_),
            ..
        })
    ));
    // The sample, from a fixed seed.
    let readings = [Some(Read), Some(Unread), Some(Held), None];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut draw = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let mut doubted = 0;
    for _ in 0..30 {
        let length = draw(7);
        let links: Vec<Link> = (0..length)
            .map(|_| {
                (
                    draw(2) == 1,
                    readings[usize::try_from(draw(4)).unwrap_or(0)],
                )
            })
            .collect();
        let ids = chain(&links);
        doubted += usize::from(doubt(&ids, &links).is_some());
    }
    assert!(doubted > 0 && doubted < 30, "{doubted}");
}

/// The walk holds every row of its way back to the zone that it walks for: a row that the ledger
/// holds for another zone is a doubt, whether it is the journal that the zone reads or the first
/// journal behind a cut that read. The ledger refuses a replacement across two zones, so the test
/// sets the zone of the row by hand, as a restore of another ledger or a damaged one can leave it.
/// The control: the same chain with each row of the zone gives no doubt.
#[cfg(debug_assertions)]
#[test]
fn the_walk_holds_each_row_to_its_zone() {
    let (_dir, manager, _live) = serving();
    let mine = zone::ZoneId::new("chain-test").unwrap();
    for (n, other) in [None, Some(false), Some(true)].into_iter().enumerate() {
        let base = u8::try_from(n * 2 + 1).unwrap();
        let (from, cut) = ([base; 16], [base + 1; 16]);
        manager
            .control
            .record_journal(from, "chain-test", 0, [0; 32], Revision::new(1))
            .unwrap();
        manager
            .control
            .record_replacement(
                cut,
                "chain-test",
                0,
                [0; 32],
                Revision::new(1),
                state::Replacement::Cut { from, at: 0 },
                state::FreezeRead::Read,
            )
            .unwrap();
        // `Some(true)` puts the cut under another zone, and `Some(false)` the first journal.
        let named = other.map(|current| if current { cut } else { from });
        if let Some(journal) = named {
            manager
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE journals SET zone = 'other-test' WHERE journal = ?1",
                    rusqlite::params![journal.as_slice()],
                )
                .unwrap();
        }
        let walked = manager.replacement_doubt(&mine, cut);
        match named {
            Some(journal) => assert!(
                matches!(
                    &walked,
                    Some(FreezeDoubt::Replaced { journal: at, by: ReplacedBy::Unknown(why) })
                        if *at == journal && why.contains("zone other-test")
                ),
                "{other:?}: {walked:?}"
            ),
            None => assert_eq!(walked, None),
        }
    }
}

/// A row that names no zone, as a row from before migration 5 does, counts only as the journal that
/// the zone reads, whose header the caller read: behind a cut of the zone that read, it is a doubt
/// that names it, since a restored or damaged ledger can link the cut to a journal of another zone.
/// The controls: a first journal of an older build that names no zone, read as the current journal,
/// gives no doubt, and so does a cut that names no zone in front of a first journal of the zone.
#[cfg(debug_assertions)]
#[test]
fn the_walk_reads_a_row_with_no_zone_only_as_the_current_journal() {
    let (_dir, manager, _live) = serving();
    let mine = zone::ZoneId::new("chain-test").unwrap();
    let no_zone = |journal: [u8; 16]| {
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE journals SET zone = NULL WHERE journal = ?1",
                rusqlite::params![journal.as_slice()],
            )
            .unwrap();
    };
    let chain = |base: u8| {
        let (from, cut) = ([base; 16], [base + 1; 16]);
        manager
            .control
            .record_journal(from, "chain-test", 0, [0; 32], Revision::new(1))
            .unwrap();
        manager
            .control
            .record_replacement(
                cut,
                "chain-test",
                0,
                [0; 32],
                Revision::new(1),
                state::Replacement::Cut { from, at: 0 },
                state::FreezeRead::Read,
            )
            .unwrap();
        (from, cut)
    };
    // A cut of the zone in front of a row that names no zone.
    let (from, cut) = chain(0x41);
    no_zone(from);
    let walked = manager.replacement_doubt(&mine, cut);
    assert!(
        matches!(
            &walked,
            Some(FreezeDoubt::Replaced { journal, by: ReplacedBy::Unknown(why) })
                if *journal == from && why.contains("names no zone")
        ),
        "{walked:?}"
    );
    // The first journal of an older build, read as the current journal.
    assert_eq!(manager.replacement_doubt(&mine, from), None);
    // A cut that names no zone, in front of a first journal of the zone.
    let (_, cut) = chain(0x51);
    no_zone(cut);
    assert_eq!(manager.replacement_doubt(&mine, cut), None);
}

/// What the ledger keeps of the reading of journal `journal`.
fn reading_of(dir: &tempfile::TempDir, journal: [u8; 16]) -> Option<state::FreezeRead> {
    ControlStore::open(&state_root(dir))
        .unwrap()
        .journal(journal)
        .unwrap()
        .unwrap()
        .freeze_read
}

/// The rule of what a cut or a remake records, over every case by hand: `read`
/// only where it read the journal whole, that journal was certain, and the freeze state carried
/// over.
#[test]
fn a_replacement_records_read_only_where_all_three_hold() {
    use crate::command::witness::read_of;
    use state::FreezeRead::{Read, Unread};
    let cases = [
        ((true, true, true), Read),
        ((false, true, true), Unread),
        ((true, false, true), Unread),
        ((true, true, false), Unread),
        ((false, false, true), Unread),
        ((false, true, false), Unread),
        ((true, false, false), Unread),
        ((false, false, false), Unread),
    ];
    for ((whole, certain, kept), want) in cases {
        assert_eq!(
            read_of(whole, certain, kept),
            want,
            "{whole} {certain} {kept}"
        );
    }
}

/// A remake of a damaged journal records `unread`, and the next start stops its zone. A remake of
/// a whole journal of a zone with no anchor, which a generation lists after a hand edit of the
/// dynamic zone, records `read`, and the next start serves its zone: it read every frame of the
/// journal that it replaced, a first journal, and that journal ended thawed.
#[test]
fn a_remake_records_what_it_read() {
    let dir = seeded_pair();
    let journal = remade(&dir);
    assert_eq!(reading_of(&dir, journal), Some(state::FreezeRead::Unread));

    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(
        &manager,
        "records",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        },
        210,
    );
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let crate::command::RemakeDecision::Remake(made) = manager
        .stopped()
        .decide_remake(&super::waits::example())
        .unwrap()
    else {
        panic!("a listed zone takes a remake");
    };
    assert!(
        matches!(made.gone, crate::command::Gone::Replaced { .. }),
        "{made:?}"
    );
    let id = crate::command::tests::id("remake-listed");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(250),
    };
    let journal = manager.stopped().make_remake(made, &command).unwrap();
    drop(manager);
    assert_eq!(reading_of(&dir, journal), Some(state::FreezeRead::Read));
    let (_manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
}

/// A cut of a damaged tail records `unread`, so the cut of a remade journal does not lift a doubt
/// that the remake left, nor make one go: the test of a remade journal above holds the stop after
/// it.
#[test]
fn a_cut_of_a_damaged_tail_records_unread() {
    let dir = seeded_pair();
    cut_after_damage(&dir);
    let current = ControlStore::open(&state_root(&dir))
        .unwrap()
        .journals_of("example-test", &[])
        .unwrap()
        .last()
        .unwrap()
        .journal;
    assert_eq!(reading_of(&dir, current), Some(state::FreezeRead::Unread));
}

/// A listed `example.test`, as a hand edit of the dynamic zone leaves it with no anchor, remade
/// with the server stopped, with the reading of its remake set to `unread` where `doubt`, and a
/// second hand edit and remake. Gives the reading of the second remake.
#[cfg(debug_assertions)]
fn remade_twice(doubt: bool) -> state::FreezeRead {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let edit = |manager: &ConfigManager, host: u8, now: i64| {
        generation(
            manager,
            &format!("records-{now}"),
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: format!("{ZONE_RECORDS}host IN A 192.0.2.{host}\n"),
            },
            now,
        );
    };
    edit(&manager, 80, 210);
    drop(manager);
    let remake = |name: &str, now: i64| {
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        let crate::command::RemakeDecision::Remake(made) = manager
            .stopped()
            .decide_remake(&super::waits::example())
            .unwrap()
        else {
            panic!("a listed zone takes a remake");
        };
        let id = crate::command::tests::id(name);
        let origin = crate::command::tests::by_hand();
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "zone journal remake example-test",
            now: UnixSeconds::new(now),
        };
        manager.stopped().make_remake(made, &command).unwrap()
    };
    let first = remake("remake-1", 250);
    if doubt {
        ControlStore::open(&state_root(&dir))
            .unwrap()
            .lock_for_tests()
            .execute(
                "UPDATE journals SET freeze_read = 'unread' WHERE journal = ?1",
                rusqlite::params![first.as_slice()],
            )
            .unwrap();
    }
    let (manager, _live) = started_without_witness(&dir, 300);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
        .unwrap();
    edit(&manager, 81, 320);
    drop(manager);
    let second = remake("remake-2", 350);
    reading_of(&dir, second).unwrap()
}

/// A replacement that reads a whole journal still records `unread` where that journal is itself in
/// doubt: the second remake of a listed zone reads every frame of the journal of
/// the first, and records `unread` where the first recorded `unread`. The control: where the first
/// recorded `read`, the second records `read` too.
#[cfg(debug_assertions)]
#[test]
fn a_replacement_of_a_journal_in_doubt_records_unread() {
    assert_eq!(remade_twice(true), state::FreezeRead::Unread);
    assert_eq!(remade_twice(false), state::FreezeRead::Read);
}

/// The command applier records `held` where it makes a missing journal again in a process whose
/// start read the zone with no doubt: the journal goes while the server runs,
/// and an update makes it again. The next start serves the zone. The control: a start with no
/// witness that finds the journal gone serves the zone at its files, and its first update makes
/// the journal again as `unread`, which a later start with the witness stops.
#[test]
fn an_update_that_makes_a_missing_journal_again_records_held() {
    for at_start in [false, true] {
        let dir = seeded_pair();
        let (manager, live) = match at_start {
            false => {
                let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
                replayed.unwrap();
                std::fs::remove_file(example_journal(&dir)).unwrap();
                (manager, live)
            }
            true => {
                std::fs::remove_file(example_journal(&dir)).unwrap();
                started_without_witness(&dir, NOW + 100)
            }
        };
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 150))
            .unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        let current = manager
            .control
            .journals_of("example-test", &[])
            .unwrap()
            .last()
            .unwrap()
            .journal;
        drop(manager);
        let want = match at_start {
            false => state::FreezeRead::Held,
            true => state::FreezeRead::Unread,
        };
        assert_eq!(reading_of(&dir, current), Some(want));
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        assert_eq!(
            stop.as_deref()
                .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN)),
            at_start,
            "{stop:?}"
        );
    }
}

/// The files of `example-test` in the configuration root of `dir`, as a batch that makes the zone
/// again, and the batch that deletes it.
fn example_files(dir: &tempfile::TempDir) -> (Payload, Payload) {
    let file = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    let text =
        |name: &str| std::fs::read_to_string(dir.path().join("config").join(file(name))).unwrap();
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
    (make, delete)
}

/// A generation that makes a zone again under an id that the start did not read finds the doubt of
/// its freeze state from its own reading: `example-test`, whose journal a remake of a damaged one
/// made, is deleted with the server stopped, and its journal is kept. The start does not read it. A
/// generation of the running server makes it again over that journal, and the zone stops with
/// `freeze-uncertain`, writes no row, and stays stopped through the next generation. The control:
/// the same zone over its first journal serves.
#[test]
fn a_zone_made_again_over_a_journal_that_a_remake_left_unread_stops() {
    for remake in [true, false] {
        let dir = seeded_pair();
        if remake {
            remade(&dir);
        }
        let (make, delete) = example_files(&dir);
        offline(&dir, NOW + 60, |manager| {
            generation(manager, "delete", delete, NOW + 60);
        });
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), None);
        let rows = rows_of(&dir);
        generation(&manager, "again", make, NOW + 110);
        let stop = stop_in(&live, "example-test").unwrap();
        match remake {
            true => {
                let stop = stop.unwrap();
                assert!(
                    stop.starts_with(STOP_FREEZE_UNCERTAIN) && stop.contains("by a remake"),
                    "{stop}"
                );
                assert_eq!(rows_of(&dir), rows, "no row is written for it");
                add_zone(&manager, "other", 5, NOW + 120);
                assert!(
                    stop_in(&live, "example-test")
                        .flatten()
                        .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN))
                );
            }
            false => assert_eq!(stop, None),
        }
    }
}

/// An id that the start read keeps the answer of the start: `example-test` is read with no doubt,
/// its journal goes while the server runs, and a generation that changes another file reads it
/// missing. The zone serves on, since only this process wrote its journal since its start, and the
/// next update makes the journal again as `held`. The control is the start with no witness of
/// [`an_update_that_makes_a_missing_journal_again_records_held`], whose remake records `unread`.
#[test]
fn an_id_that_the_start_read_keeps_the_answer_of_the_start() {
    let dir = seeded_pair();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    std::fs::remove_file(example_journal(&dir)).unwrap();
    add_zone(&manager, "other", 5, NOW + 110);
    assert_eq!(stop_in(&live, "example-test"), Some(None));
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
    assert_eq!(reading_of(&dir, current), Some(state::FreezeRead::Held));
}

/// A generation that makes a zone again under an id that the start did not read, over a journal
/// that the ledger knows and that is gone, stops it with `freeze-uncertain`. The control: the same
/// zone made again with its journal in place serves.
#[test]
fn a_zone_made_again_over_a_journal_that_is_gone_stops() {
    for gone in [true, false] {
        let dir = seeded_pair();
        let (make, delete) = example_files(&dir);
        offline(&dir, NOW + 60, |manager| {
            generation(manager, "delete", delete, NOW + 60);
        });
        if gone {
            std::fs::remove_file(example_journal(&dir)).unwrap();
        }
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        generation(&manager, "again", make, NOW + 110);
        let stop = stop_in(&live, "example-test").unwrap();
        assert_eq!(
            stop.as_deref()
                .is_some_and(|stop| stop.starts_with(STOP_FREEZE_UNCERTAIN)),
            gone,
            "{stop:?}"
        );
    }
}

/// The texts of `zone.toml` and `records.zone` of `example-test` in the configuration root of
/// `dir`.
fn example_texts(dir: &tempfile::TempDir) -> (String, String) {
    let text = |name: &str| {
        std::fs::read_to_string(
            dir.path()
                .join("config")
                .join(format!("zones/example-test/{name}")),
        )
        .unwrap()
    };
    (text("zone.toml"), text("records.zone"))
}

/// A batch that writes `zone.toml` of `example-test` as `meta`, and `records.zone` as `records`
/// where it is given, each made where `make` and else replaced.
fn example_batch(make: bool, meta: String, records: Option<String>) -> Payload {
    let file = |name: &str, content: String| {
        let path = std::path::PathBuf::from(format!("zones/example-test/{name}"));
        match make {
            true => Payload::CreateFile { path, content },
            false => Payload::ReplaceFile { path, content },
        }
    };
    let mut files = vec![file("zone.toml", meta)];
    files.extend(records.map(|records| file("records.zone", records)));
    Payload::Batch(files)
}

/// A zone made again turned off keeps the doubt that its reading found, and stops with it once it
/// is turned on: `example-test`, whose journal a remake of a damaged one made, is deleted with the
/// server stopped and its journal kept, and a generation of the running server makes it again with
/// `enabled = false`. The gate judges no zone that is off, and the process keeps the reading with
/// its doubt all the same. A command of the running server that turns it on is refused, as for a
/// frozen zone, and names the statement. Turned on with the server stopped, the next start finds it
/// in doubt, so the zone stops with `freeze-uncertain`, and gets no row and no wait. The control:
/// the same zone over its first journal is turned on by the running server, and serves.
#[test]
fn a_zone_made_again_turned_off_keeps_its_doubt_once_it_is_on() {
    for remake in [true, false] {
        let dir = seeded_pair();
        if remake {
            remade(&dir);
        }
        let (meta, records) = example_texts(&dir);
        let (_, delete) = example_files(&dir);
        offline(&dir, NOW + 60, |manager| {
            generation(manager, "delete", delete, NOW + 60);
        });
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let rows = rows_of(&dir);
        let off = format!("enabled = false\n{meta}");
        generation(
            &manager,
            "off",
            example_batch(true, off, Some(records)),
            NOW + 110,
        );
        assert_eq!(
            manager.freeze_doubt_of(&super::waits::example()).is_some(),
            remake
        );
        let on = example_batch(false, meta, None);
        if !remake {
            generation(&manager, "on", on, NOW + 120);
            assert_eq!(stop_in(&live, "example-test"), Some(None));
            continue;
        }
        let refused = manager
            .submit(
                crate::command::tests::command("on", on.clone()),
                UnixSeconds::new(NOW + 120),
            )
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("while its freeze state is not certain")
                && refused.contains("settle-freeze --not-frozen example-test"),
            "{refused}"
        );
        drop(manager);
        offline(&dir, NOW + 130, |manager| {
            generation(manager, "on-stopped", on, NOW + 130);
        });
        let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap();
        match remake {
            true => {
                let stop = stop.unwrap();
                assert!(
                    stop.starts_with(STOP_FREEZE_UNCERTAIN) && stop.contains("by a remake"),
                    "{stop}"
                );
                assert_eq!(rows_of(&dir), rows, "no row is written for it");
                assert_eq!(manager.witness_wait_of(&super::waits::example()), None);
            }
            false => assert_eq!(stop, None),
        }
    }
}

/// A zone made again over a kept journal that does not read keeps the doubt `unread`, though the
/// gate judges no zone that its journal stops: its tail is damaged with the server stopped, and a
/// generation of the running server makes it again. The control: the same zone over its whole
/// journal gets no doubt.
#[test]
fn a_zone_made_again_over_a_journal_that_does_not_read_keeps_its_doubt() {
    for damaged in [true, false] {
        let dir = seeded_pair();
        let (make, delete) = example_files(&dir);
        offline(&dir, NOW + 60, |manager| {
            generation(manager, "delete", delete, NOW + 60);
        });
        if damaged {
            let path = example_journal(&dir);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes.extend_from_slice(&[0xff; 64]);
            std::fs::write(&path, &bytes).unwrap();
        }
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        generation(&manager, "again", make, NOW + 110);
        let want = damaged.then_some(FreezeDoubt::Unread);
        assert_eq!(manager.freeze_doubt_of(&super::waits::example()), want);
        assert_eq!(
            stop_in(&live, "example-test")
                .flatten()
                .is_some_and(|stop| stop.contains(STOP_FREEZE_UNCERTAIN)),
            damaged
        );
    }
}

/// A process that holds no witness keeps the reading of a zone made again under a fresh id too, so
/// an update that makes its missing journal again records `held` where the reading found no doubt:
/// `example-test` is deleted with the server stopped and made again by a generation of a process
/// with no witness, a checkpoint binds its files, and its journal then goes while the server runs.
/// The control: where a remake left the kept journal unread, the update records `unread`.
#[test]
fn a_process_with_no_witness_keeps_the_reading_of_a_fresh_zone() {
    for remake in [false, true] {
        let dir = seeded_pair();
        if remake {
            remade(&dir);
        }
        let (make, delete) = example_files(&dir);
        offline(&dir, NOW + 60, |manager| {
            generation(manager, "delete", delete, NOW + 60);
        });
        let (manager, live) = started_without_witness(&dir, NOW + 100);
        generation(&manager, "again", make, NOW + 110);
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        // The files of the zone made again hold an unknown part of its journal until a checkpoint
        // binds them, and a journal of such a zone that goes is lost.
        checkpointed(&manager);
        std::fs::remove_file(example_journal(&dir)).unwrap();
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
        drop(manager);
        let want = match remake {
            false => state::FreezeRead::Held,
            true => state::FreezeRead::Unread,
        };
        assert_eq!(reading_of(&dir, current), Some(want));
    }
}
