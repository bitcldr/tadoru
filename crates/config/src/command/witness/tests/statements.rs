//! The decision of a statement of a freeze state with the server stopped.

use super::freeze::{example_journal, remade, seeded_pair};
use super::*;
use crate::command::{JournalCommandError, Stated, StatementDecision};
use dns_proto::Serial;
use tadoru_core::Revision;
#[cfg(debug_assertions)]
use tadoru_core::UnixSeconds;

/// The time of a statement in these tests.
const AT: i64 = NOW + 80;

/// The decision of `stated` for `example-test` over `dir`, by a process of the command line.
pub(super) fn decide(
    dir: &tempfile::TempDir,
    stated: Stated,
) -> Result<StatementDecision, JournalCommandError> {
    ConfigManager::open(&roots_of(dir))
        .unwrap()
        .stopped()
        .decide_statement(&super::waits::example(), stated, UnixSeconds::new(AT))
}

/// The refusal of a decision, as its text.
pub(super) fn refusal(decided: Result<StatementDecision, JournalCommandError>) -> String {
    match decided {
        Err(JournalCommandError::Refused(text)) => text,
        other => panic!("a refusal, not {other:?}"),
    }
}

/// `example-test` over a journal that a remake of a damaged journal made, which leaves its freeze
/// state in doubt. The zone serves serial 2, and its row holds 2.
pub(super) fn in_doubt() -> tempfile::TempDir {
    let dir = seeded_pair();
    remade(&dir);
    dir
}

/// Set the row of `example.test` by hand to the first and last serial `serial`.
pub(super) fn row_at(dir: &tempfile::TempDir, serial: u32) {
    let connection = rusqlite::Connection::open(state_root(dir).join(state::STATE_FILE)).unwrap();
    let changed = connection
        .execute(
            "UPDATE witness SET first = ?1, serial = ?1 WHERE apex = ?2",
            rusqlite::params![i64::from(serial), wire("example.test")],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// `--frozen-at` with a serial that is not the serial at the head of the journal is refused, and
/// names the head serial. The control: the head serial is taken, and appends a frame after the
/// head of the remade journal.
#[test]
fn a_freeze_at_another_serial_is_refused_with_the_head_serial() {
    let dir = in_doubt();
    assert_eq!(
        refusal(decide(&dir, Stated::FrozenAt(Serial::new(3)))),
        "zone example-test holds serial 2 at the head of its journal"
    );
    let StatementDecision::Statement(statement) =
        decide(&dir, Stated::FrozenAt(Serial::new(2))).unwrap()
    else {
        panic!("a statement");
    };
    assert!(statement.appends());
    assert_eq!(
        (statement.serial(), statement.sequence()),
        (Serial::new(2), 1)
    );
}

/// A freeze is not stated over an older text of the server in the config root, because its thaw would
/// take the changes since then away. A start does not correct it. The copy that the refusal names does.
/// The other statement leaves the zone thawed, so it is taken at once.
/// Break: no look at the files.
#[test]
fn a_freeze_is_not_stated_over_an_older_text_of_the_server() {
    let dir = in_doubt();
    let path = std::path::Path::new("zones/example-test/records.zone");
    leaves_an_older_text(&dir);
    let frozen = Stated::FrozenAt(Serial::new(2));
    let refused = refusal(decide(&dir, frozen));
    assert!(
        refused.contains("is as this server left it before revision 3, and a thaw"),
        "{refused}"
    );
    let other = decide(&dir, Stated::NotFrozen);
    assert!(
        matches!(other, Ok(StatementDecision::Statement(_))),
        "{other:?}"
    );
    drop(started(&dir, NOW + 90, |_| {}));
    assert_eq!(refusal(decide(&dir, frozen)), refused);
    let named = refused.split_once("Copy ").unwrap().1;
    let named = named.split_once(" there").unwrap().0;
    std::fs::copy(named, dir.path().join("config").join(path)).unwrap();
    let decided = decide(&dir, frozen);
    assert!(
        matches!(decided, Ok(StatementDecision::Statement(_))),
        "{decided:?}"
    );
}

/// The statement looks at the files of its own zone alone. A link and a directory of another zone stop
/// it at nothing, and an older text of its own zone still does. Where its own files do not read, it is
/// taken, because the thaw looks again.
/// Breaks: the look reads the whole root. A look that fails refuses the statement.
#[test]
fn a_statement_looks_at_the_files_of_its_own_zone_alone() {
    let dir = in_doubt();
    let zones = dir.path().join("config/zones");
    let stray = |zone: &str| {
        std::fs::create_dir_all(zones.join(zone).join("old")).unwrap();
        std::os::unix::fs::symlink("/nowhere", zones.join(zone).join("link.zone")).unwrap();
    };
    let frozen = Stated::FrozenAt(Serial::new(2));
    let is_taken = || {
        let decided = decide(&dir, frozen);
        assert!(
            matches!(decided, Ok(StatementDecision::Statement(_))),
            "{decided:?}"
        );
    };
    stray("other-test");
    is_taken();
    let right = leaves_an_older_text(&dir);
    let refused = refusal(decide(&dir, frozen));
    assert!(refused.contains("is as this server left it"), "{refused}");
    std::fs::write(zones.join("example-test/records.zone"), right).unwrap();
    stray("example-test");
    is_taken();
}

/// A freeze that stands is stated over an older text of the server too, because the statement writes no
/// freeze. The later thaw refuses that text until the file is right.
/// Break: the statement looks at the files before it knows of the freeze.
#[test]
fn a_freeze_that_stands_is_stated_over_an_older_text_and_the_thaw_refuses_it() {
    let dir = frozen_in_doubt();
    let right = leaves_an_older_text(&dir);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let decided = decide(&dir, Stated::FrozenAt(Serial::new(2)));
    let Ok(StatementDecision::Statement(statement)) = decided else {
        panic!("{decided:?}");
    };
    assert!(!statement.appends());
    let (states, at) = (crate::command::tests::id("states"), UnixSeconds::new(AT));
    let made = (manager.stopped()).make_statement(
        statement,
        &states,
        ("uid:1000", &tadoru_core::Acting::socket("uid:1000")),
        at,
    );
    assert!(made.is_ok(), "{made:?}");
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 90, |_| {});
    replayed.unwrap();
    let made = super::thaws::thaw(&manager, "example-test", NOW + 100, false);
    assert!(matches!(made, Err(CommandError::ZoneState(_))), "{made:?}");
    let there = dir.path().join("config/zones/example-test/records.zone");
    std::fs::write(there, right).unwrap();
    let made = super::thaws::thaw(&manager, "example-test", NOW + 101, false);
    assert!(
        matches!(made, Ok(crate::command::Thaw::Made(_))),
        "{made:?}"
    );
}

/// Put an older text in the place of the records of `example-test` in the config root, as the last one
/// that the server wrote there. Gives the right one.
fn leaves_an_older_text(dir: &tempfile::TempDir) -> Vec<u8> {
    use crate::projected::Record;
    let path = std::path::Path::new("zones/example-test/records.zone");
    let (state, there) = (state_root(dir), dir.path().join("config").join(path));
    let right = std::fs::read(&there).unwrap();
    let old = "; an older text\n";
    std::fs::write(there, old).unwrap();
    let mut record = Record::read(&state).usable().unwrap();
    record.set(path, old.as_bytes());
    record.write(&state).unwrap();
    right
}

/// `--frozen-at H` is refused where no thaw frame from H passes the serial W that the zone served:
/// W - H of 2^31 - 1, 2^31 and 2^31 + 1, modulo 2^32. The controls: W - H of 2^31 - 2, and W one
/// behind H, as a crash of a `SerialMove` leaves it, are each taken. Break: the rule of
/// the store for `accept` and `raise`, W - H < 2^31 - 1, which refuses a W behind H.
#[test]
fn a_freeze_that_no_thaw_frame_passes_the_served_serial_is_refused() {
    const H: u32 = 2;
    for (distance, taken) in [
        (0x7fff_fffe_u32, true),
        (0x7fff_ffff, false),
        (0x8000_0000, false),
        (0x8000_0001, false),
        (u32::MAX, true),
    ] {
        let dir = in_doubt();
        row_at(&dir, H.wrapping_add(distance));
        let decided = decide(&dir, Stated::FrozenAt(Serial::new(H)));
        match taken {
            true => assert!(
                matches!(decided, Ok(StatementDecision::Statement(_))),
                "{distance:#x} {decided:?}"
            ),
            false => assert_eq!(
                refusal(decided),
                format!(
                    "zone example-test served serial {}, too far past the head 2 to freeze \
                     there: state --not-frozen, or restore a backup",
                    H.wrapping_add(distance)
                ),
                "{distance:#x}"
            ),
        }
    }
}

/// A zone whose freeze state is certain is refused with either flag. The control: the zone in
/// doubt is taken.
#[test]
fn a_zone_whose_freeze_state_is_certain_is_refused() {
    for doubt in [false, true] {
        let dir = match doubt {
            true => in_doubt(),
            false => seeded_pair(),
        };
        for stated in [Stated::NotFrozen, Stated::FrozenAt(Serial::new(2))] {
            let decided = decide(&dir, stated);
            match doubt {
                true => assert!(matches!(decided, Ok(StatementDecision::Statement(_)))),
                false => assert_eq!(
                    refusal(decided),
                    "the freeze state of zone example-test is certain: nothing to settle"
                ),
            }
        }
    }
}

/// A journal that does not read whole is refused with either flag, and the refusal names the cut
/// or the remake. The control: after the remake, `--not-frozen` is taken.
#[test]
fn a_journal_that_does_not_read_is_refused_with_either_flag() {
    let dir = seeded_pair();
    let path = example_journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, &bytes).unwrap();
    for stated in [Stated::NotFrozen, Stated::FrozenAt(Serial::new(2))] {
        assert_eq!(
            refusal(decide(&dir, stated)),
            "cut or remake the journal of zone example-test first, then state its freeze"
        );
    }
    std::fs::write(&path, &bytes[..bytes.len() - 64]).unwrap();
    remade(&dir);
    assert!(matches!(
        decide(&dir, Stated::NotFrozen),
        Ok(StatementDecision::Statement(_))
    ));
}

/// `--frozen-at` over a journal that holds updates past the files of the zone is refused: a freeze
/// writes them into its files first, so the zone was not frozen at the head of its journal.
/// `--not-frozen` is taken there. The control: the same zone with no update past its files takes
/// `--frozen-at`. Break: no check of the updates past the files.
#[test]
fn a_freeze_over_updates_past_the_files_is_refused() {
    for updates in [true, false] {
        let dir = in_doubt();
        if updates {
            let (manager, _live, _witness, replayed) = started(&dir, NOW + 60, |_| {});
            replayed.unwrap();
            drop(manager);
            // The zone is stopped in doubt, so an update reaches it only from a process that holds
            // no witness, where a doubt stops no zone.
            let live = Arc::new(Live::starting());
            let manager = ConfigManager::open(&roots_of(&dir))
                .unwrap()
                .with_live(Arc::clone(&live));
            manager.recover(UnixSeconds::new(NOW + 65)).unwrap();
            replay(&manager, &live, true).unwrap();
            manager
                .zones()
                .submit_update(command("u9", add("c", 3)), UnixSeconds::new(NOW + 70))
                .unwrap();
        }
        let head = if updates { 3 } else { 2 };
        let before = std::fs::read(example_journal(&dir)).unwrap();
        let decided = decide(&dir, Stated::FrozenAt(Serial::new(head)));
        match updates {
            true => {
                assert_eq!(
                    refusal(decided),
                    "zone example-test holds updates past its files, and a freeze writes them \
                     into its files first, so it was not frozen at the head of its journal: state \
                     --not-frozen, or restore a backup"
                );
                assert_eq!(std::fs::read(example_journal(&dir)).unwrap(), before);
                assert!(super::statement_steps::statements_of(&dir).is_empty());
                assert!(matches!(
                    decide(&dir, Stated::NotFrozen),
                    Ok(StatementDecision::Statement(_))
                ));
            }
            false => assert!(matches!(decided, Ok(StatementDecision::Statement(_)))),
        }
    }
}

/// A journal that is gone takes `--not-frozen` alone, bound to the journal of the zone that the
/// ledger records last, at the floor. `--frozen-at` is refused, and names `--not-frozen` and a
/// restore.
#[test]
fn a_gone_journal_takes_a_statement_that_it_is_not_frozen_alone() {
    let dir = seeded_pair();
    std::fs::remove_file(example_journal(&dir)).unwrap();
    assert_eq!(
        refusal(decide(&dir, Stated::FrozenAt(Serial::new(2)))),
        "the journal of zone example-test is gone, so no freeze can stand in it: state \
         --not-frozen, or restore a backup"
    );
    let StatementDecision::Statement(statement) = decide(&dir, Stated::NotFrozen).unwrap() else {
        panic!("a statement");
    };
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    assert_eq!(
        statement.journal(),
        manager.gone_journal(&super::waits::example())
    );
    assert!(statement.journal().is_some());
    assert!(!statement.appends());
}

/// A thaw that waits for the start, and an update that the next start decides, each refuse a
/// statement, and name a start first. The control: the same zone with the ledger settled is taken.
#[cfg(debug_assertions)]
#[test]
fn work_that_the_next_start_decides_refuses_a_statement() {
    for waiting in [true, false] {
        let dir = in_doubt();
        if waiting {
            let connection = ControlStore::open(&state_root(&dir)).unwrap();
            let id = crate::command::tests::id("waiting-update");
            connection
                .record_without_revision(
                    &id,
                    &tadoru_core::ChangeOrigin::DynamicUpdate {
                        zone: "example.test".into(),
                    },
                    &tadoru_core::Acting::server(),
                    "an update",
                    &["example-test"],
                    UnixSeconds::new(NOW + 70),
                )
                .unwrap();
        }
        let decided = decide(&dir, Stated::NotFrozen);
        match waiting {
            true => assert_eq!(
                refusal(decided),
                "command waiting-update is received, which the next start decides. Start the \
                 server once, stop it, and run this again"
            ),
            false => assert!(matches!(decided, Ok(StatementDecision::Statement(_)))),
        }
    }
}

/// `example-test` frozen at serial 2 by the running server, then a damaged tail after the freeze
/// and a cut that keeps the freeze: the cut did not read the journal whole, so the freeze state is
/// in doubt, and the journal ends in a freeze that stands.
pub(super) fn frozen_in_doubt() -> tempfile::TempDir {
    let dir = seeded_pair();
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 20, |_| {});
    replayed.unwrap();
    super::thaws::freeze(&manager, "example-test", NOW + 30);
    drop(manager);
    super::freeze::cut_after_damage(&dir);
    dir
}

/// A journal that ends in a freeze that stands: `--not-frozen` is refused, and names `--frozen-at`
/// at the serial of the freeze and a thaw. `--frozen-at` at that serial writes no frame and binds
/// the freeze where it stands; another serial is refused with it. The control: a journal that ends
/// thawed takes `--not-frozen`, and `--frozen-at` there appends.
#[test]
fn a_journal_that_ends_in_a_freeze_that_stands_takes_that_freeze_alone() {
    let dir = frozen_in_doubt();
    assert_eq!(
        refusal(decide(&dir, Stated::NotFrozen)),
        "the journal of zone example-test ends in the freeze at serial 2: state --frozen-at 2, \
         and thaw the zone once it serves"
    );
    assert_eq!(
        refusal(decide(&dir, Stated::FrozenAt(Serial::new(3)))),
        "zone example-test holds serial 2 at the head of its journal"
    );
    let StatementDecision::Statement(statement) =
        decide(&dir, Stated::FrozenAt(Serial::new(2))).unwrap()
    else {
        panic!("a statement");
    };
    assert!(!statement.appends());
    let bytes = std::fs::read(example_journal(&dir)).unwrap();
    let frozen = zone::journal::outline(&bytes).unwrap().state().unwrap();
    let zone::journal::Freezing::Frozen(frozen) = frozen else {
        panic!("frozen");
    };
    assert_eq!(statement.sequence(), frozen.sequence);
    let thawed = in_doubt();
    assert!(matches!(
        decide(&thawed, Stated::NotFrozen),
        Ok(StatementDecision::Statement(_))
    ));
    let StatementDecision::Statement(appends) =
        decide(&thawed, Stated::FrozenAt(Serial::new(2))).unwrap()
    else {
        panic!("a statement");
    };
    assert!(appends.appends());
}

/// Over a freeze that stands, the two refusals never point at each other: where no thaw frame from
/// the freeze passes the serial W that the zone served, `--not-frozen` names `--frozen-at` and the
/// thaw with the server stopped, and `--frozen-at` at the freeze is taken, since it writes no
/// frame. Neither refusal writes a statement. The control: W at the freeze names the thaw once the
/// zone serves. Break: the bound from the head checked over a freeze that stands, which refuses
/// `--frozen-at` there and names `--not-frozen`.
#[test]
fn the_refusals_over_a_freeze_that_stands_do_not_point_at_each_other() {
    for far in [true, false] {
        let dir = frozen_in_doubt();
        if far {
            row_at(&dir, 2_u32.wrapping_add(0x7fff_ffff));
        }
        let thaw = match far {
            true => {
                "then thaw it with the server stopped, `tadoru zone thaw example-test \
                     --serial-bump`, and start the server"
            }
            false => "and thaw the zone once it serves",
        };
        assert_eq!(
            refusal(decide(&dir, Stated::NotFrozen)),
            format!(
                "the journal of zone example-test ends in the freeze at serial 2: state \
                 --frozen-at 2, {thaw}"
            )
        );
        let decided = decide(&dir, Stated::FrozenAt(Serial::new(2)));
        assert!(
            matches!(&decided, Ok(StatementDecision::Statement(statement)) if !statement.appends()),
            "{decided:?}"
        );
        assert!(
            ControlStore::open(&state_root(&dir))
                .unwrap()
                .freeze_statements_of("example-test")
                .unwrap()
                .is_empty()
        );
    }
}

/// A thaw of the zone that waits for the start refuses a statement, and so does a command that
/// names no zone, as a row from before migration 5 leaves it. A thaw that stopped after its flip
/// leaves its command staged, which every journal command refuses first. The control: the same
/// zone with neither takes the statement. Break: the refusals that read only the commands of the
/// zone, which take the command of no zone.
#[cfg(debug_assertions)]
#[test]
fn a_waiting_thaw_and_a_command_of_no_zone_refuse_a_statement() {
    // A command at `received` that names no zone.
    let dir = in_doubt();
    ControlStore::open(&state_root(&dir))
        .unwrap()
        .lock_for_tests()
        .execute(
            "INSERT INTO commands (id, origin, actor, summary, state, received_at)
             VALUES ('no-zone', 'dynamic-update', 'example.test', 'an update', 'received', 1)",
            [],
        )
        .unwrap();
    assert_eq!(
        refusal(decide(&dir, Stated::NotFrozen)),
        "command no-zone is received, which the next start decides. Start the server once, stop \
         it, and run this again"
    );
    // A thaw that the running generation commits and the journal lacks.
    let dir = frozen_in_doubt();
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    crate::command::CRASH_BEFORE.with(|crash| {
        crash.set(Some(crate::command::CrashBefore::UnmovedWarning));
    });
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::thaws::thaw(&manager, "example-test", NOW + 90, true)
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err());
    drop(manager);
    // The thaw stopped after its flip, so its command is still staged, and the shared refusal of
    // every journal command meets it before the check of the thaw that waits.
    let refused = refusal(decide(&dir, Stated::FrozenAt(Serial::new(2))));
    assert!(
        refused.starts_with(&format!("command thaw-{} of revision ", NOW + 90))
            && refused.ends_with("is staged, and a start settles it first"),
        "{refused}"
    );
    // The control.
    assert!(matches!(
        decide(&in_doubt(), Stated::NotFrozen),
        Ok(StatementDecision::Statement(_))
    ));
}

/// `--frozen-at` on a zone that serves its files is refused, and `--not-frozen` is taken: a
/// rollback with the server stopped lists `example-test`, whose journal a remake of a damaged one
/// made under an older revision, so nothing places its files against that journal, and its freeze
/// state is in doubt. The control: the same zone before the rollback takes `--frozen-at`. Break: no
/// check of a zone that serves its files.
#[test]
fn a_freeze_of_a_zone_that_serves_its_files_is_refused() {
    let dir = in_doubt();
    assert!(matches!(
        decide(&dir, Stated::FrozenAt(Serial::new(2))),
        Ok(StatementDecision::Statement(_))
    ));
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(running.value() - 1),
        },
        NOW + 85,
    );
    drop(manager);
    let refused = refusal(decide(&dir, Stated::FrozenAt(Serial::new(2))));
    assert!(
        refused.starts_with("zone example-test serves its files, because ")
            && refused.ends_with(
                ", so a freeze cannot stand at the head of its journal: state --not-frozen, or \
                 restore a backup"
            ),
        "{refused}"
    );
    assert!(matches!(
        decide(&dir, Stated::NotFrozen),
        Ok(StatementDecision::Statement(_))
    ));
}
