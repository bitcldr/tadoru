//! Tests of the readers of a generation through held directories. A hook makes each change between
//! two steps of the read.

use std::os::unix::fs::symlink;
use std::path::PathBuf;

use super::tests::{command, manager};
use super::*;

/// A manager whose running revision holds `notes/a.md` and the zone `home-arpa`, and the number of
/// that revision.
fn with_a_note_and_a_zone() -> (tempfile::TempDir, ConfigManager, u64) {
    let (dir, manager) = manager();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    let create = |path: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(path),
        content: content.into(),
    };
    let applied = manager
        .submit(
            command(
                "c1",
                Payload::Batch(vec![
                    create("notes/a.md", "# a note\n"),
                    create("zones/home-arpa/zone.toml", "name = \"home.arpa\"\n"),
                    create(
                        "zones/home-arpa/records.zone",
                        "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 \
                         300 )\n\
                         @ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n",
                    ),
                ]),
            ),
            UnixSeconds::new(200),
        )
        .unwrap();
    (dir, manager, applied.revision.value())
}

/// A file of a generation swapped for a pipe before its read is refused at once. The read by path
/// after a look waited on the pipe for a writer where the swap came between the two.
#[test]
fn a_generation_file_swapped_for_a_pipe_is_refused_without_waiting() {
    let (dir, manager, revision) = with_a_note_and_a_zone();
    let generation = manager
        .recorded_generation(Revision::new(revision))
        .unwrap()
        .unwrap();
    let notes = manager
        .generations()
        .directory(Revision::new(revision))
        .join("notes");
    let (sent, got) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut once = true;
        let _hooked = crate::walk::hook(move |path, point| {
            // At the open of its directory, which every reader of the file passes.
            if once && point == crate::walk::Point::Directory && path == notes {
                let file = notes.join("a.md");
                once = false;
                std::fs::remove_file(&file).unwrap();
                let made = std::process::Command::new("mkfifo")
                    .arg(&file)
                    .status()
                    .expect("mkfifo runs on every Unix");
                assert!(made.success(), "mkfifo said {made}");
            }
        });
        let done = manager.generations().verify(&generation);
        let _ = sent.send(done.map_err(|error| error.to_string()));
        drop(dir);
    });
    let done = got
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the check waited on the pipe");
    let error = done.expect_err("a pipe is no file of a generation");
    assert!(
        error.contains("notes/a.md") && error.contains("not a regular file"),
        "{error}"
    );
}

/// The directory of a zone in a generation swapped for a link to a copy of itself, right before
/// it opens, is refused. The copy holds the recorded bytes, so the reads by path that followed the
/// link passed.
#[test]
fn a_zone_directory_of_a_generation_swapped_for_a_link_is_refused() {
    let (dir, manager, revision) = with_a_note_and_a_zone();
    let record = manager
        .recorded_generation(Revision::new(revision))
        .unwrap()
        .unwrap();
    let id = zone::ZoneId::new("home-arpa").unwrap();
    assert_eq!(manager.zone_files_in(&record, &id).unwrap().len(), 2);

    let at = manager
        .generations()
        .directory(Revision::new(revision))
        .join("zones/home-arpa");
    let moved = dir.path().join("moved");
    let _hooked = {
        let (at, moved) = (at.clone(), moved.clone());
        let mut once = true;
        crate::walk::hook(move |path, point| {
            if once && point == crate::walk::Point::Directory && path == at {
                once = false;
                std::fs::rename(&at, &moved).unwrap();
                symlink(&moved, &at).unwrap();
            }
        })
    };
    let error = manager
        .zone_files_in(&record, &id)
        .expect_err("the link was followed")
        .to_string();
    assert!(
        error.contains("zones/home-arpa") && error.contains("symbolic link"),
        "{error}"
    );
}

/// Move `at` to `moved` and make a fresh directory in its place that holds files of the same
/// names, each with other bytes.
fn replace_with_other_bytes(at: &std::path::Path, moved: &std::path::Path) {
    std::fs::rename(at, moved).unwrap();
    std::fs::create_dir(at).unwrap();
    for entry in std::fs::read_dir(moved).unwrap() {
        let name = entry.unwrap().file_name();
        std::fs::write(at.join(&name), "# other bytes\n").unwrap();
    }
}

/// A directory of a generation replaced, right before the check reads a file in it, by one with
/// the same names and other bytes does not verify. The check reads each file once in one walk
/// through held directories and looks at the name of the directory again. A check of each entry
/// and then a walk of the names read the file from the directory that was opened, and the names
/// from the one put in its place, and both agreed.
#[test]
fn a_generation_directory_replaced_while_it_is_checked_does_not_verify() {
    let (dir, manager, revision) = with_a_note_and_a_zone();
    let generation = manager
        .recorded_generation(Revision::new(revision))
        .unwrap()
        .unwrap();
    manager.generations().verify(&generation).unwrap();

    let notes = manager
        .generations()
        .directory(Revision::new(revision))
        .join("notes");
    let moved = dir.path().join("moved");
    let _hooked = {
        let notes = notes.clone();
        let mut once = true;
        crate::walk::hook(move |path, point| {
            if once && point == crate::walk::Point::File && path == notes.join("a.md") {
                once = false;
                replace_with_other_bytes(&notes, &moved);
            }
        })
    };
    let error = manager
        .generations()
        .verify(&generation)
        .expect_err("a directory of other bytes verified")
        .to_string();
    assert!(
        error.contains("notes") && error.contains("changed while it was read"),
        "{error}"
    );
}

/// The files of one zone of a generation are refused where the zone directory is replaced after
/// its open, by one with the same names and other bytes. The reader that did not look at the name
/// again answered with the files of the directory moved away.
#[test]
fn the_files_of_a_zone_whose_directory_is_replaced_after_its_open_are_refused() {
    let (dir, manager, revision) = with_a_note_and_a_zone();
    let record = manager
        .recorded_generation(Revision::new(revision))
        .unwrap()
        .unwrap();
    let id = zone::ZoneId::new("home-arpa").unwrap();
    let zone = manager
        .generations()
        .directory(Revision::new(revision))
        .join("zones/home-arpa");
    let moved = dir.path().join("moved");
    let _hooked = {
        let zone = zone.clone();
        let mut once = true;
        crate::walk::hook(move |path, point| {
            if once && point == crate::walk::Point::File && path == zone.join("zone.toml") {
                once = false;
                replace_with_other_bytes(&zone, &moved);
            }
        })
    };
    let error = manager
        .zone_files_in(&record, &id)
        .expect_err("the files of a replaced directory were taken")
        .to_string();
    assert!(
        error.contains("zones/home-arpa") && error.contains("changed while it was read"),
        "{error}"
    );
}

/// A generation that an older build recorded with `.notes`, a name the walk skips, does not
/// verify where a file of it is renamed over between the walk and the read of `.notes`: the check
/// holds the directories of such names from before the walk and looks at their times and at the
/// times of the root once all is read. The read of `.notes` after the walk, with no look after it,
/// verified bytes that never stood together. The same generation with no change verifies. The
/// switch of an older build needs debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_generation_changed_before_its_skipped_names_are_read_does_not_verify() {
    let (dir, manager) = manager();
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    crate::older_build_for_tests(&manager, true);
    let applied = manager
        .submit(
            command(
                "legacy",
                Payload::CreateFile {
                    path: PathBuf::from(".notes"),
                    content: "# a note\n".into(),
                },
            ),
            UnixSeconds::new(200),
        )
        .unwrap();
    crate::older_build_for_tests(&manager, false);
    let generation = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    manager.generations().verify(&generation).unwrap();

    let directory = manager.generations().directory(applied.revision);
    let _hooked = {
        let directory = directory.clone();
        let mut once = true;
        crate::walk::hook(move |path, point| {
            if once && point == crate::walk::Point::File && path == directory.join(".notes") {
                once = false;
                // A tick of a coarse clock, so the times of the directory can differ.
                std::thread::sleep(std::time::Duration::from_millis(20));
                let beside = directory.join("server.toml.new");
                std::fs::write(&beside, "# other bytes\n").unwrap();
                std::fs::rename(&beside, directory.join("server.toml")).unwrap();
            }
        })
    };
    let error = manager
        .generations()
        .verify(&generation)
        .expect_err("bytes that never stood together verified")
        .to_string();
    assert!(error.contains("changed while it was read"), "{error}");
    drop(dir);
}
