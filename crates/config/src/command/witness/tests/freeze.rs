//! `freeze-uncertain` (task 12 of `01-serial-witness.md`, ADR-194 Decision 9, ADR-309).
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::thaws::{freeze, thaw};
use super::*;
use crate::command::witness::STOP_FREEZE_UNCERTAIN;

/// The journal of `example-test` in `dir`.
fn example_journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    state_root(dir)
        .join(crate::zones::DIR)
        .join("example-test")
        .join(crate::journal::FILE)
}

/// A start over `dir` at `now` that holds no serial witness, as the binary starts before it opens
/// one: the recovery, then the replay and its publish into a new live snapshot.
fn started_without_witness(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(now).unwrap();
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

/// A checkpoint of `example.test` by hand, so its files hold every transaction of its journal, and
/// a journal that goes is not lost by ADR-079.
fn checkpointed(manager: &ConfigManager) {
    manager
        .checkpoint(
            &super::waits::example(),
            crate::command::tests::by_hand(),
            205,
        )
        .unwrap();
}

/// `example.test` with one update in its journal, checkpointed, and a static zone `lab.test` at 3,
/// after a first start that seeds their rows, with the server stopped.
fn seeded_pair() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    manager
        .submit_update(command("u1", add("a", 1)), 200)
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

/// A journal that is gone stops its zone with `freeze-uncertain` (ADR-309): `example.test` took an
/// update and a checkpoint, and its journal is deleted with the server stopped. Phase 09 serves such a zone at its
/// files, since the files hold every known transaction, and the next update makes the journal
/// again. A freeze in it would be gone with no word. With the witness held, the zone stops, no
/// move is queued for it though its row is ahead of the files, and a second start stops it too.
/// The controls: a static zone that never had a journal serves beside it, and a start that holds
/// no witness serves the zone at its files, as phase 09 does.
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
                    assert!(stop.contains("tadoru zone journal settle-freeze example-test"));
                    assert_eq!(manager.witness_wait_of(&super::waits::example()), None);
                    assert_eq!(manager.run_serial_moves(now), Vec::new());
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

/// A journal that does not read stops its zone for its journal, as phase 09 does, and the start
/// adds `freeze-uncertain` to the reason, so an operator learns at once that a statement is owed
/// after the cut or the remake. The control: the same zone with its journal whole serves.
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
/// state of its zone, thawed, so that stop of its journal is no doubt (ADR-309 point 4, D12 of task
/// 12): `lab.test` is frozen, its thaw stops after the flip and before its append, and the append
/// of the recovery fails, so the start stops the zone for the thaw that its journal lacks. A second
/// start whose append fails stops it the same way, and a third start appends the thaw, and the zone
/// serves. The control: the thaw lands, a second freeze follows it, and the journal is then damaged
/// past that freeze. The running generation still commits the thaw, and the stop of the journal is
/// a doubt, since the freeze that it can have lost came after the thaw (R-W12-003).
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
                .join(crate::zones::DIR)
                .join("lab-test")
                .join(crate::journal::FILE);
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
                crate::command::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(true));
                crate::command::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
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

/// The stop of an uncertain freeze lasts until the process ends: a generation that changes
/// another file keeps it, and so does one that deletes the zone and one that makes it again under
/// its id, over the same journal (D13 of task 12). The control: `lab.test`, with no doubt, serves
/// through the same generations.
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
    let text =
        |name: &str| std::fs::read_to_string(dir.path().join("config").join(file(name))).unwrap();
    let (meta, records) = (text("zone.toml"), text("records.zone"));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: file("records.zone"),
            },
            Payload::DeleteFile {
                path: file("zone.toml"),
            },
        ]),
        NOW + 120,
    );
    assert_eq!(stop_in(&live, "example-test"), None);
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: file("zone.toml"),
                content: meta,
            },
            Payload::CreateFile {
                path: file("records.zone"),
                content: records,
            },
        ]),
        NOW + 130,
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
            .submit_update(command("u1", add("a", 1)), 200)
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
