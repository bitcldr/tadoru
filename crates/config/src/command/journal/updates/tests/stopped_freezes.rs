//! A frozen zone that this process stops, for its journal or for another cause: its files wait as they
//! waited before the stop, and only a deletion passes.

use super::*;
use crate::command::journal::hooks::updates::NO_ROOM_FOR;
use crate::command::zone_files::freeze::Held;
use crate::watcher::{Reconciled, Reconciler};

const META: &str = "zones/example-test/zone.toml";
const RECORDS: &str = "zones/example-test/records.zone";
/// What the hold says of the freeze, whatever the command.
const HOLD: &str = "is stopped (a test) and it was frozen before";

/// A frozen zone that its process stopped, after a save of another file passed. Gives the serial of
/// its freeze.
fn stopped_while_frozen() -> (tempfile::TempDir, Arc<ConfigManager>, u32) {
    let (dir, manager, _live, frozen) = frozen_serving();
    crate::stop_zone_for_tests(&manager, &example_test());
    generation(&manager, "note", note(), 305);
    assert_eq!(manager.files_held(&example_test()), Held::Stopped(frozen));
    (dir, Arc::new(manager), frozen.serial.value())
}

/// Add a line of a person to file `path` of the configuration root, and give the whole text.
fn edited_by_hand(dir: &tempfile::TempDir, path: &str) -> String {
    let file = dir.path().join("config").join(path);
    let text = format!("{}; a person\n", std::fs::read_to_string(&file).unwrap());
    let text = match path {
        META => text.replace("; a person", "# a person"),
        _ => text,
    };
    std::fs::write(&file, &text).unwrap();
    text
}

fn on_disk(dir: &tempfile::TempDir, path: &str) -> Option<String> {
    std::fs::read_to_string(dir.path().join("config").join(path)).ok()
}

fn pass(manager: &Arc<ConfigManager>) -> Reconciled {
    Reconciler::new(Arc::clone(manager))
        .reconcile(UnixSeconds::new(310))
        .unwrap()
}

fn copies(dir: &tempfile::TempDir) -> Vec<String> {
    let kept = dir.path().join("state").join("overwritten");
    let Ok(read) = std::fs::read_dir(kept) else {
        return Vec::new();
    };
    read.map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect()
}

fn whole_deletion() -> Payload {
    Payload::Batch(vec![
        Payload::DeleteFile { path: META.into() },
        Payload::DeleteFile {
            path: RECORDS.into(),
        },
    ])
}

/// A save of another file writes nothing over an edit that waits in the directory of the zone.
/// Break: the files of a stopped zone are free.
#[test]
fn a_save_of_another_file_leaves_the_edit_of_a_stopped_frozen_zone() {
    let (dir, manager, _serial) = stopped_while_frozen();
    let edits = [META, RECORDS].map(|path| (path, edited_by_hand(&dir, path)));
    let other = Payload::CreateFile {
        path: "notes/b.md".into(),
        content: "y\n".into(),
    };
    generation(&manager, "other", other, 320);
    for (path, text) in edits {
        assert_eq!(on_disk(&dir, path), Some(text), "{path}");
    }
    assert_eq!(copies(&dir), [""; 0]);
}

/// A pass over the configuration root takes no edit of the zone, and puts none back.
#[test]
fn a_pass_leaves_the_edit_of_a_stopped_frozen_zone_waiting() {
    for path in [META, RECORDS] {
        let (dir, manager, _serial) = stopped_while_frozen();
        let running = manager.generations.current().unwrap();
        let text = edited_by_hand(&dir, path);
        let done = pass(&manager);
        assert_eq!(done.waiting, [example_test()], "{path}: {done:?}");
        assert!(
            done.applied.is_empty() && done.refused.is_empty(),
            "{path}: {done:?}"
        );
        assert!(done.restored.is_empty(), "{path}: {done:?}");
        assert_eq!(on_disk(&dir, path), Some(text), "{path}");
        assert_eq!(manager.generations.current().unwrap(), running, "{path}");
    }
}

/// A directory that a person removes deletes no such zone. The command that deletes it does.
#[test]
fn a_removed_directory_deletes_no_stopped_frozen_zone() {
    let (dir, manager, _serial) = stopped_while_frozen();
    let running = manager.generations.current().unwrap().unwrap();
    std::fs::remove_dir_all(dir.path().join("config/zones/example-test")).unwrap();
    let done = pass(&manager);
    assert_eq!(done.waiting, [example_test()], "{done:?}");
    assert!(done.applied.is_empty(), "{done:?}");
    assert_eq!(manager.generations.current().unwrap(), Some(running));
    assert!(
        manager
            .running_text(running, std::path::Path::new(META))
            .is_some()
    );

    generation(&manager, "delete", whole_deletion(), 330);
    let running = manager.generations.current().unwrap().unwrap();
    assert_eq!(
        manager.running_text(running, std::path::Path::new(META)),
        None
    );
}

/// Each command that changes the zone is refused with the stop and the freeze, and a new zone waits
/// while the directory of the zone is gone.
#[test]
fn a_command_changes_no_stopped_frozen_zone() {
    let (dir, manager, _serial) = stopped_while_frozen();
    let text = edited_by_hand(&dir, META);
    for path in [META, RECORDS] {
        let refused = refused_edit(
            &manager,
            "edit",
            crate::command::tests::replace(path, "x\n"),
        );
        assert!(refused.contains(HOLD), "{path}: {refused}");
        assert!(
            refused.contains("takes no change of its files"),
            "{refused}"
        );
    }
    let convert = super::convert::convert_of(&manager, super::convert::learned(), None);
    let refused = refused_edit(&manager, "convert", convert);
    assert!(refused.contains(HOLD), "{refused}");
    assert!(refused.contains("takes no change of its kind"), "{refused}");
    assert_eq!(on_disk(&dir, META), Some(text));

    std::fs::remove_dir_all(dir.path().join("config/zones/example-test")).unwrap();
    let new = Payload::CreateFile {
        path: "zones/moved/zone.toml".into(),
        content: "name = \"moved.test.\"\n".into(),
    };
    let refused = refused_edit(&manager, "new", new);
    let gone = "zone example-test, which is stopped and frozen, is gone";
    assert!(refused.contains(gone), "{refused}");
    assert!(refused.contains(HOLD), "{refused}");
}

/// The deletion passes, the log says what goes with the zone, and nothing of the freeze stays in the
/// process. Each edited file has a copy among the overwritten ones.
#[test]
fn a_deletion_of_a_stopped_frozen_zone_says_that_its_freeze_goes() {
    let (dir, manager, serial) = stopped_while_frozen();
    let edits = [META, RECORDS].map(|path| edited_by_hand(&dir, path));
    let zones = manager.zones();
    let dropped = zones.freeze_that_a_deletion_drops(&example_test());
    assert_eq!(dropped, Some(Serial::new(serial)));
    let said = warnings("a stopped zone was deleted with its freeze", || {
        generation(&manager, "delete", whole_deletion(), 320);
    });
    assert_eq!(said, 1);
    assert_eq!(on_disk(&dir, META), None);
    assert_eq!(manager.files_held(&example_test()), Held::Free);
    assert_eq!(zones.freeze_that_a_deletion_drops(&example_test()), None);
    let mut copies = copies(&dir);
    copies.sort();
    let mut edits = edits.to_vec();
    edits.sort();
    assert_eq!(copies, edits);
}

/// A frozen zone that is not stopped is not deleted, so no deletion drops its freeze.
#[test]
fn a_deletion_drops_no_freeze_of_a_zone_that_runs() {
    let (_dir, manager, _live, _frozen) = frozen_serving();
    let zones = manager.zones();
    assert_eq!(zones.freeze_that_a_deletion_drops(&example_test()), None);
    let refused = refused_edit(&manager, "delete", whole_deletion());
    assert!(refused.contains("thaw it first"), "{refused}");
}

/// The stop itself moves the hold: a deletion passes before any other save, and no trigger reads the
/// freeze any more. Break: the stop leaves the freeze where the triggers read it.
#[test]
fn a_stop_moves_the_freeze_at_once() {
    let (_dir, manager, _live, frozen) = frozen_serving();
    assert_eq!(manager.files_held(&example_test()), Held::Frozen(frozen));
    crate::stop_zone_for_tests(&manager, &example_test());
    assert_eq!(manager.files_held(&example_test()), Held::Stopped(frozen));
    assert!(manager.frozen.lock().unwrap().is_empty());
    generation(&manager, "delete", whole_deletion(), 310);
}

/// A rollback that leaves the zone as it is passes, and the hold stays.
#[test]
fn a_rollback_of_another_file_keeps_the_hold_of_a_stopped_zone() {
    let (_dir, manager, _serial) = stopped_while_frozen();
    let before = manager.generations.current().unwrap().unwrap();
    let other = Payload::CreateFile {
        path: "notes/b.md".into(),
        content: "y\n".into(),
    };
    generation(&manager, "other", other, 320);
    generation(&manager, "back", Payload::Rollback { to: before }, 330);
    assert!(matches!(
        manager.files_held(&example_test()),
        Held::Stopped(_)
    ));
}

/// How the journal of the frozen zone does not read.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Unread {
    /// Octets of no frame stand after the freeze.
    Damaged,
    /// The file is whole, and each read of it fails.
    Fails,
    /// The file is not there.
    Gone,
}

impl Unread {
    fn begins(self, dir: &tempfile::TempDir) {
        match self {
            Self::Damaged => {
                let mut bytes = std::fs::read(journal(dir)).unwrap();
                bytes.extend_from_slice(&[0xff; 64]);
                std::fs::write(journal(dir), bytes).unwrap();
            }
            Self::Fails => NO_ROOM_FOR.set(Some("example-test/updates.jnl".into())),
            Self::Gone => std::fs::remove_file(journal(dir)).unwrap(),
        }
    }
}

fn save_of_another_file(manager: &ConfigManager, name: &str, at: i64) {
    let other = Payload::CreateFile {
        path: format!("notes/{name}.md").into(),
        content: "y\n".into(),
    };
    generation(manager, name, other, at);
}

/// The save that finds the journal unread stops the zone, and keeps the freeze that the process knew.
/// So no save after it writes over an edit, no pass takes one, and a removed directory deletes nothing.
/// Break: a generation keeps only the freezes that it read.
#[test]
fn a_save_that_cannot_read_the_journal_keeps_the_hold_of_its_freeze() {
    for unread in [Unread::Damaged, Unread::Fails, Unread::Gone] {
        let (dir, manager, live, frozen) = frozen_serving();
        let manager = Arc::new(manager);
        let edits = [META, RECORDS].map(|path| (path, edited_by_hand(&dir, path)));
        unread.begins(&dir);
        for (name, at) in [("first", 310), ("second", 320)] {
            save_of_another_file(&manager, name, at);
            assert!(example_served(&live).stopped().is_some(), "{unread:?}");
            let held = manager.files_held(&example_test());
            assert_eq!(held, Held::Stopped(frozen), "{unread:?} {name}");
            for (path, text) in &edits {
                assert_eq!(
                    on_disk(&dir, path).as_ref(),
                    Some(text),
                    "{unread:?} {name}"
                );
            }
            assert_eq!(copies(&dir), [""; 0], "{unread:?} {name}");
        }
        let running = manager.generations.current().unwrap();
        let done = pass(&manager);
        assert_eq!(done.waiting, [example_test()], "{unread:?}: {done:?}");
        std::fs::remove_dir_all(dir.path().join("config/zones/example-test")).unwrap();
        let done = pass(&manager);
        assert_eq!(done.waiting, [example_test()], "{unread:?}: {done:?}");
        assert_eq!(
            manager.generations.current().unwrap(),
            running,
            "{unread:?}"
        );
        NO_ROOM_FOR.set(None);
    }
}

/// The same for a zone that this process stopped before for another cause, whose journal does not
/// read from then on.
#[test]
fn a_stopped_zone_whose_journal_does_not_read_later_keeps_its_hold() {
    for unread in [Unread::Damaged, Unread::Fails] {
        let (dir, manager, _serial) = stopped_while_frozen();
        let held = manager.files_held(&example_test());
        let text = edited_by_hand(&dir, META);
        unread.begins(&dir);
        save_of_another_file(&manager, "first", 310);
        assert_eq!(manager.files_held(&example_test()), held, "{unread:?}");
        NO_ROOM_FOR.set(None);
        // One read that failed is no end of the freeze, and one that works finds it again.
        save_of_another_file(&manager, "second", 320);
        assert_eq!(manager.files_held(&example_test()), held, "{unread:?}");
        assert_eq!(on_disk(&dir, META), Some(text), "{unread:?}");
        generation(&manager, "delete", whole_deletion(), 330);
        assert_eq!(
            manager.files_held(&example_test()),
            Held::Free,
            "{unread:?}"
        );
    }
}

/// A reading that works and gives no freeze ends the hold, also of a stopped zone. One that did not
/// work gives no hold to a zone that had none.
#[test]
fn only_a_reading_that_works_ends_the_hold() {
    let (_dir, manager, _serial) = stopped_while_frozen();
    let held = manager.files_held(&example_test());
    let settled = |unread: &[ZoneId]| {
        let mut freezes = manager.frozen.lock().unwrap();
        let stopped = [(example_test(), Arc::from("a test"))].into();
        freezes.replace(&[], unread, &stopped);
    };
    settled(&[example_test()]);
    assert_eq!(manager.files_held(&example_test()), held);
    settled(&[]);
    assert_eq!(manager.files_held(&example_test()), Held::Free);
    settled(&[example_test()]);
    assert_eq!(manager.files_held(&example_test()), Held::Free);
}

/// A zone made again over its frozen journal has no place in it, so the revision does not mark it, and
/// a journal that is gone stops no such zone by itself. The process knew the freeze, so the files wait
/// on the doubt that a start gives, also where the zone was stopped before for another cause.
/// Break: only an id that this process did not read takes the doubt of a reading.
#[test]
fn a_zone_made_again_over_its_freeze_waits_once_its_journal_is_gone() {
    for stopped in [false, true] {
        for writer in super::freezes::makes_example() {
            let case = format!("{} stopped {stopped}", writer.0);
            let (dir, manager, serial) = super::freezes::deleted_over_a_frozen_journal();
            let manager = Arc::new(manager);
            super::freezes::lands_frozen(&dir, &manager, writer, serial, &case);
            manager
                .witness()
                .open_witness(UnixSeconds::new(290))
                .unwrap();
            if stopped {
                crate::stop_zone_for_tests(&manager, &example_test());
            }
            let config = dir.path().join("config");
            std::fs::create_dir_all(config.join("zones/example-test")).unwrap();
            let edits = [
                (META, format!("{ZONE_META}# a person\n")),
                (RECORDS, format!("{ZONE_RECORDS}; a person\n")),
            ];
            for (path, text) in &edits {
                std::fs::write(config.join(path), text).unwrap();
            }
            std::fs::remove_file(journal(&dir)).unwrap();
            for (name, at) in [("first", 310), ("second", 320)] {
                save_of_another_file(&manager, name, at);
                let held = manager.files_held(&example_test());
                assert!(held.waits(), "{case} {name}");
                assert!(matches!(held, Held::Doubted(_)), "{case} {name}: {held:?}");
                for (path, text) in &edits {
                    let now = on_disk(&dir, path);
                    assert_eq!(now.as_ref(), Some(text), "{case} {name}");
                }
                assert_eq!(copies(&dir), [""; 0], "{case} {name}");
            }
            let live = manager.live.as_ref().unwrap();
            let served = example_served(live);
            let why = served.stopped().unwrap_or_default();
            let expected = ["freeze-uncertain", "a test"][usize::from(stopped)];
            assert!(why.contains(expected), "{case}: {why}");
            let running = manager.generations.current().unwrap();
            std::fs::remove_dir_all(config.join("zones/example-test")).unwrap();
            let done = pass(&manager);
            assert_eq!(done.waiting, [example_test()], "{case}: {done:?}");
            assert_eq!(manager.generations.current().unwrap(), running, "{case}");
        }
    }
}
