//! What a freeze rests on: the files of the running revision in the config root, which the thaw takes
//! as the edit of a person, and a pointer that a power cut keeps.

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::ThawSerial;
use crate::command::{FAIL_NEXT_PROJECTION, Freeze, Thaw};
use crate::generation::BEFORE_POINTER;
use crate::generation::pointer_sync::fail_pointer_sync_for_tests;
use crate::walk::fail_sync_after;

fn freeze(manager: &ConfigManager, name: &str) -> Result<Freeze, CommandError> {
    let by = (
        operator(),
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let zones = manager.zones();
    zones.freeze_keyed(&example_test(), id(name), by, UnixSeconds::new(300))
}

fn thaw(manager: &ConfigManager, serial: ThawSerial) -> Result<Thaw, CommandError> {
    let by = (
        operator(),
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let zones = manager.zones();
    zones.thaw(
        &example_test(),
        id("thaw"),
        by,
        UnixSeconds::new(400),
        serial,
    )
}

const BOTH: [ThawSerial; 2] = [ThawSerial::AsWritten, ThawSerial::Bump];

/// Let the server write into the directory of `example-test` in the config root, or not. A user who
/// is root writes there in each case.
fn root_takes(dir: &tempfile::TempDir, takes: bool) {
    let path = root_records(dir);
    let mode = if takes { 0o755 } else { 0o555 };
    let mode = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path.parent().unwrap(), mode).unwrap();
}

/// [`root_takes`] with false, and whether it holds: a user who is root writes there all the same.
fn root_is_closed(dir: &tempfile::TempDir) -> bool {
    root_takes(dir, false);
    std::fs::write(root_records(dir).with_extension("probe"), "").is_err()
}

fn record_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("state").join(crate::projected::FILE)
}

/// The texts in `overwritten`, in no order.
fn copies(dir: &tempfile::TempDir) -> Vec<String> {
    let Ok(copies) = std::fs::read_dir(dir.path().join("state").join(crate::command::RESCUED))
    else {
        return Vec::new();
    };
    copies
        .map(|copy| std::fs::read_to_string(copy.unwrap().path()).unwrap())
        .collect()
}

fn checkpoint(manager: &ConfigManager, now: i64) {
    let by = (
        operator(),
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let now = UnixSeconds::new(now);
    manager
        .zones()
        .checkpoint(&example_test(), by, now)
        .unwrap();
}

/// The freeze is made, the root then holds the files of the running revision, and a thaw with no
/// edit keeps the zone.
fn made_and_thawed(
    dir: &tempfile::TempDir,
    manager: &ConfigManager,
    name: &str,
    serial: ThawSerial,
) {
    let made = freeze(manager, name);
    assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
    let running = manager
        .generations
        .directory(manager.generations.current().unwrap().unwrap());
    let zone = "zones/example-test";
    let texts = |root: std::path::PathBuf| crate::command::read_set(&root).unwrap();
    let of_zone = |root| {
        let files = texts(root).into_iter();
        let files = files.filter(|(path, _)| path.starts_with(zone));
        files
            .map(|(path, (bytes, _))| (path, bytes))
            .collect::<Vec<_>>()
    };
    assert_eq!(of_zone(dir.path().join("config")), of_zone(running));
    let made = thaw(manager, serial);
    assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
}

/// The freeze is refused with `why`, which no key keeps, and it left no frame and no row.
fn refused(dir: &tempfile::TempDir, manager: &ConfigManager, name: &str, why: &str) {
    let frames = journal_of(dir).len();
    let error = freeze(manager, name).unwrap_err();
    assert!(matches!(error, CommandError::ZoneState(_)), "{error:?}");
    assert!(error.to_string().contains(why), "{error}");
    assert_eq!(journal_of(dir).len(), frames);
    assert!(manager.control.get(&id(name)).unwrap().is_none());
}

/// The text of a checkpoint that did not reach the config root. The freeze writes it itself. Where that
/// fails too, it is refused, also on a retry and after a restart, which make no checkpoint. Once the
/// root takes it, the same key freezes the zone, and a thaw with no edit keeps each update.
/// Break: no write after the checkpoint.
#[test]
fn a_freeze_puts_its_checkpoint_in_the_config_root() {
    for (tries, restarts) in [(0, false), (1, false), (2, false), (2, true)] {
        for serial in BOTH {
            let (dir, mut manager, mut live) = serving();
            update_n(&manager, 0, 200);
            let old = std::fs::read(root_records(&dir)).unwrap();
            if tries == 0 {
                FAIL_NEXT_PROJECTION.set(true);
            } else if !root_is_closed(&dir) {
                return;
            }
            for _ in 0..tries {
                refused(&dir, &manager, "freeze", "not safe in the configuration");
                assert_eq!(std::fs::read(root_records(&dir)).unwrap(), old);
                if restarts {
                    drop((manager, live));
                    (manager, live, _) = restarted(&dir);
                }
            }
            root_takes(&dir, true);
            made_and_thawed(&dir, &manager, "freeze", serial);
            assert!(!FAIL_NEXT_PROJECTION.get());
            assert!(serves(&live, "h0"), "{tries}, {restarts}, {serial:?}");
        }
    }
}

/// The disk does not confirm the pointer of the checkpoint that the freeze made. The freeze is
/// refused, also on a retry and after a restart, and the checkpoint alone stays. Once the disk
/// confirms it, the same key freezes the zone, and a thaw with no edit keeps the update.
/// Break: no sync of the pointer before the row.
#[test]
fn a_freeze_waits_for_the_pointer_of_its_checkpoint() {
    for restarts in [false, true] {
        let (dir, mut manager, mut live) = serving();
        update_n(&manager, 0, 200);
        let before = manager.generations.current().unwrap().unwrap();
        BEFORE_POINTER.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
        });
        for _ in 0..2 {
            refused(&dir, &manager, "freeze", "not safe in the configuration");
            let now = manager.generations.current().unwrap().unwrap();
            assert_eq!(now.value(), before.value() + 1);
            if restarts {
                drop((manager, live));
                (manager, live, _) = restarted(&dir);
            }
        }
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        fail_pointer_sync_for_tests(false);
        made_and_thawed(&dir, &manager, "freeze", ThawSerial::AsWritten);
        assert!(serves(&live, "h0"));
    }
}

/// The disk does not confirm the name of a file in the config root. The freeze is refused at each
/// directory from the file up to the root, also where the write came before it and the new text is
/// already there to read. The error is the one of a file system that is read only since a fault.
/// Breaks: no sync of the directories, or only where the freeze wrote a file. That error passes where
/// the freeze wrote nothing.
#[test]
fn a_freeze_waits_for_the_names_in_the_config_root() {
    for lands in [true, false] {
        let (dir, manager, live) = serving();
        update_n(&manager, 0, 200);
        FAIL_NEXT_PROJECTION.set(!lands);
        // With a file to write, the copy of the old one takes the first two syncs.
        let copy = if lands { 0 } else { 2 };
        fail_sync_after(copy);
        refused(&dir, &manager, "freeze", "not safe in the configuration");
        for passed in 0..3 {
            fail_sync_after(passed);
            refused(&dir, &manager, "freeze", "not safe in the configuration");
        }
        made_and_thawed(&dir, &manager, "freeze", ThawSerial::Bump);
        assert!(serves(&live, "h0"));
    }
}

/// An edit from before the freeze, a file that is gone and a file that the revision does not have. The
/// freeze puts back the files of the revision and keeps each text, with a record of its writes and
/// with none. A file of another zone and a setting stay as they are.
/// Breaks: no copy, no removal, and the files of each zone.
#[test]
fn a_freeze_keeps_a_copy_of_an_edit_from_before() {
    for has_record in [true, false] {
        for updates in [false, true] {
            let (dir, manager, live) = serving();
            static_zone(&manager);
            if updates {
                update_n(&manager, 0, 320);
            }
            let edit = records_at(20, "hand IN A 192.0.2.86\n");
            let zone = root_records(&dir).with_file_name("");
            let meta = std::fs::read(zone.join("zone.toml")).unwrap();
            std::fs::write(root_records(&dir), &edit).unwrap();
            std::fs::write(zone.join("more.zone"), "; more\n").unwrap();
            std::fs::remove_file(zone.join("zone.toml")).unwrap();
            let server = dir.path().join("config/server.toml");
            std::fs::write(&server, "# by hand\n").unwrap();
            let other = dir.path().join("config/zones/static-test/records.zone");
            std::fs::write(&other, "; of another zone\n").unwrap();
            if !has_record {
                std::fs::remove_file(record_path(&dir)).unwrap();
            }
            FAIL_NEXT_PROJECTION.set(updates);
            let made = freeze(&manager, "freeze");
            assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
            let kept = copies(&dir);
            assert_eq!(kept.len(), 2, "{kept:?}");
            assert!(kept.contains(&edit) && kept.contains(&"; more\n".to_string()));
            assert_eq!(std::fs::read(zone.join("zone.toml")).unwrap(), meta);
            assert!(!zone.join("more.zone").exists());
            assert_eq!(std::fs::read_to_string(&server).unwrap(), "# by hand\n");
            let kept = std::fs::read_to_string(&other).unwrap();
            assert_eq!(kept, "; of another zone\n");
            let made = thaw(&manager, ThawSerial::Bump);
            assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
            assert_eq!(serves(&live, "h0"), updates);
            assert!(!serves(&live, "hand"));
        }
    }
}

/// A person edits a file of the zone and one of another zone, updates land, and the checkpoint of the
/// freeze writes the config root. Each text of the person is there or has a copy afterwards.
/// Break: the checkpoint writes over an edit with no copy.
#[test]
fn a_freeze_with_updates_keeps_the_edits_of_each_zone() {
    let (dir, manager, live) = serving();
    static_zone(&manager);
    let other = dir.path().join("config/zones/static-test/records.zone");
    let edits = [
        (root_records(&dir), records_at(20, "hand IN A 192.0.2.86\n")),
        (other, "; of another zone\n".to_string()),
    ];
    for (path, edit) in &edits {
        std::fs::write(path, edit).unwrap();
    }
    update_n(&manager, 0, 320);
    made_and_thawed(&dir, &manager, "freeze", ThawSerial::AsWritten);
    assert!(serves(&live, "h0"));
    let copies = copies(&dir);
    for (path, edit) in &edits {
        let in_root = std::fs::read_to_string(path).unwrap() == *edit;
        assert!(in_root || copies.contains(edit), "{path:?}: {copies:?}");
    }
}

/// A person edits the file, updates land, and then the zone is frozen while the root takes no write.
/// The edit rests on the text from before the updates, so it is no reason to freeze over it: the freeze
/// is refused, also on a retry and after a restart. Later the edit goes to a copy.
/// Break: a file that is not the one of the record passes.
#[test]
fn an_edit_from_before_the_updates_does_not_hide_a_write_that_failed() {
    for restarts in [false, true] {
        for serial in BOTH {
            let (dir, mut manager, mut live) = serving();
            let edit = records_at(20, "hand IN A 192.0.2.86\n");
            std::fs::write(root_records(&dir), &edit).unwrap();
            update_n(&manager, 0, 200);
            if !root_is_closed(&dir) {
                return;
            }
            for _ in 0..2 {
                refused(&dir, &manager, "freeze", "not safe in the configuration");
                if restarts {
                    drop((manager, live));
                    (manager, live, _) = restarted(&dir);
                }
            }
            root_takes(&dir, true);
            made_and_thawed(&dir, &manager, "freeze", serial);
            assert!(copies(&dir).contains(&edit));
            assert!(serves(&live, "h0") && !serves(&live, "hand"));
        }
    }
}

/// The record of what the server wrote is one write behind, gone, damaged, or without the file. The
/// checkpoint of the freeze does not reach the root. The freeze is refused, also on a retry and after
/// a restart, and it goes through once the root takes the write.
/// Break: the record decides whether a file is an edit.
#[test]
fn a_freeze_needs_no_record_of_what_the_server_wrote() {
    for record in ["behind", "gone", "damaged", "without the file"] {
        for restarts in [false, true] {
            for serial in BOTH {
                let (dir, mut manager, mut live) = serving();
                let old = std::fs::read(record_path(&dir)).unwrap();
                update_n(&manager, 0, 200);
                checkpoint(&manager, 250);
                match record {
                    "behind" => std::fs::write(record_path(&dir), old).unwrap(),
                    "gone" => std::fs::remove_file(record_path(&dir)).unwrap(),
                    "damaged" => std::fs::write(record_path(&dir), "files = ").unwrap(),
                    _ => std::fs::write(record_path(&dir), "[files]\n").unwrap(),
                }
                update_n(&manager, 1, 300);
                if !root_is_closed(&dir) {
                    return;
                }
                for _ in 0..2 {
                    refused(&dir, &manager, "freeze", "not safe in the configuration");
                    if restarts {
                        drop((manager, live));
                        (manager, live, _) = restarted(&dir);
                    }
                }
                root_takes(&dir, true);
                made_and_thawed(&dir, &manager, "freeze", serial);
                assert!(serves(&live, "h0") && serves(&live, "h1"), "{record}");
            }
        }
    }
}

/// The text that a bumped thaw took stays in the config root, because its write failed. Then another
/// revision runs, which knows that text no more, and an update lands. The next freeze is refused until
/// the root takes the write, and the next bumped thaw keeps the update.
/// Break: the text of the thaw passes as an edit.
#[test]
fn a_revision_between_a_bumped_thaw_and_a_freeze_hides_no_old_text() {
    for between in [false, true] {
        let (dir, manager, live, frozen) = frozen_serving();
        let (edit, _) = bump_edit(&dir, frozen);
        if !root_is_closed(&dir) {
            return;
        }
        let made = thaw(&manager, ThawSerial::Bump);
        assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
        assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
        if between {
            let server = crate::command::tests::replace("server.toml", "# another\n");
            generation(&manager, "another", server, 450);
        }
        update_n(&manager, 1, 500);
        for _ in 0..2 {
            refused(&dir, &manager, "again", "not safe in the configuration");
        }
        root_takes(&dir, true);
        let made = freeze(&manager, "again");
        assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        assert!(text.contains("h1") && text.contains("new"), "{text}");
        let by = (
            operator(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let now = UnixSeconds::new(700);
        let zones = manager.zones();
        let made = zones.thaw(&example_test(), id("last"), by, now, ThawSerial::Bump);
        assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
        assert!(serves(&live, "h1"));
    }
}

/// With no record of what the server wrote, a person puts back a text that the server knows: the one
/// that a bumped thaw replaced, or the one of an older revision. The freeze keeps a copy of it, and it
/// refuses no zone for it.
/// Break: no copy of a text that the server knows.
#[test]
fn a_freeze_keeps_a_copy_of_a_text_that_the_server_knows() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, _) = bump_edit(&dir, frozen);
    let made = thaw(&manager, ThawSerial::Bump);
    assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
    std::fs::write(root_records(&dir), &edit).unwrap();
    std::fs::remove_file(record_path(&dir)).unwrap();
    let made = freeze(&manager, "again");
    assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
    assert_eq!(copies(&dir), [edit]);

    let (dir, manager, live) = serving();
    let old = std::fs::read_to_string(root_records(&dir)).unwrap();
    update_n(&manager, 0, 200);
    checkpoint(&manager, 250);
    std::fs::write(root_records(&dir), &old).unwrap();
    std::fs::remove_file(record_path(&dir)).unwrap();
    made_and_thawed(&dir, &manager, "freeze", ThawSerial::AsWritten);
    assert_eq!(copies(&dir), [old]);
    assert!(serves(&live, "h0"));
}

/// A config root that takes no write holds the files of the running revision. The freeze passes and
/// writes nothing, also where the record of what the server wrote is behind.
/// Break: each freeze writes the files.
#[test]
fn a_freeze_over_the_exact_files_writes_none() {
    let (dir, manager, _live) = serving();
    std::fs::write(record_path(&dir), "[files]\n").unwrap();
    if !root_is_closed(&dir) {
        return;
    }
    let made = freeze(&manager, "freeze");
    root_takes(&dir, true);
    assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
    assert!(copies(&dir).is_empty());
    let record = std::fs::read_to_string(record_path(&dir)).unwrap();
    assert!(
        record.contains("zones/example-test/records.zone"),
        "{record}"
    );
}

/// A person saves the file while the freeze reads, writes and syncs it, at each look at its name. No
/// save is lost, and none stays under a freeze: it goes to a copy, or the freeze is refused.
/// Break: no read of the files after the last sync.
#[test]
fn a_save_in_the_middle_of_a_freeze_does_not_stay_under_it() {
    let mut refusals = 0;
    for nth in 1.. {
        let (dir, manager, _live) = serving();
        std::fs::write(root_records(&dir), records_at(20, "old IN A 192.0.2.85\n")).unwrap();
        let edit = records_at(21, "hand IN A 192.0.2.86\n");
        let (path, text) = (root_records(&dir), edit.clone());
        let left = std::rc::Rc::new(std::cell::Cell::new(nth));
        let counts = std::rc::Rc::clone(&left);
        let hooked = crate::walk::hook(move |at, point| {
            if point == crate::walk::Point::File && at == path && counts.get() > 0 {
                counts.set(counts.get() - 1);
                if counts.get() == 0 {
                    std::fs::write(&path, &text).unwrap();
                }
            }
        });
        let made = freeze(&manager, "freeze");
        drop(hooked);
        if left.get() > 0 {
            assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
            break;
        }
        let in_root = std::fs::read_to_string(root_records(&dir)).unwrap() == edit;
        assert!(in_root || copies(&dir).contains(&edit), "{nth}");
        assert_eq!(made.is_err(), in_root, "{nth}: {made:?}");
        refusals += u32::from(in_root);
    }
    assert!(refusals > 0);
}
