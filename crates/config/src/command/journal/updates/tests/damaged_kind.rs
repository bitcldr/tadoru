//! A rollback with the server stopped where the `zone.toml` of the running revision does not read.
//! A primary with a journal goes back and keeps its journal, by each proof that it is no stub. A
//! stub stays refused, a zone that nothing tells is refused with that reason, and a rollback that
//! drops the zone lands.

use super::stub_patch::{
    LEARNED, SERVERS, STATIC_STUB, create, delete, replace, running, set, submitted,
};
use super::*;

/// The words of a refusal over a stub.
const STUB: &str = "this stub holds the journal of a primary zone";

/// The words of a refusal where nothing says what the zone is.
const NOBODY: &str = "No kept revision tells whether the zone is a primary or a stub";

/// How the `zone.toml` of a revision is damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Damage {
    /// Octets that are no text.
    Octets,
    /// Text that is no TOML.
    Text,
    /// A `zone.toml` of a primary that reads, and is not the recorded one.
    OtherFile,
    Gone,
    Link,
    Pipe,
}

/// The `zone.toml` of `example-test` in revision `revision`.
fn meta_of(dir: &tempfile::TempDir, revision: u64) -> std::path::PathBuf {
    dir.path().join(format!(
        "state/generations/{revision}/zones/example-test/zone.toml"
    ))
}

/// Damage the `zone.toml` of revision `revision`. The revisions share the octets of a file that
/// they hold alike, so the damage is always a new entry in its place.
fn damage(dir: &tempfile::TempDir, revision: u64, how: Damage) {
    let file = meta_of(dir, revision);
    std::fs::remove_file(&file).unwrap();
    match how {
        Damage::Octets => std::fs::write(&file, b"\xff damaged by hand\n").unwrap(),
        Damage::Text => std::fs::write(&file, b"kind = \n").unwrap(),
        Damage::OtherFile => std::fs::write(&file, format!("{ZONE_META}# by hand\n")).unwrap(),
        Damage::Gone => {}
        Damage::Link => {
            std::os::unix::fs::symlink(meta_of(dir, 1), &file).unwrap();
        }
        Damage::Pipe => {
            let made = std::process::Command::new("mkfifo")
                .arg(&file)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
        }
    }
}

/// The rollback to `to` with the server stopped, as the command line runs it.
fn back(dir: &tempfile::TempDir, name: &str, to: u64) -> Result<(), String> {
    let to = Revision::new(to);
    submitted(&stopped(dir), name, Payload::Rollback { to }, 400)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// `example-test` deleted, and made again with `meta` and one record more than it had, because a
/// zone that takes updates takes no edit of its records. Two revisions.
fn made_again(manager: &ConfigManager, meta: &str) {
    let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
    generation(manager, "gone", whole, 105);
    let records = format!("{ZONE_RECORDS}more IN A 192.0.2.77\n");
    let again = vec![create("zone.toml", meta), create("records.zone", &records)];
    generation(manager, "again", Payload::Batch(again), 110);
}

/// The one proof that a primary at the running revision leaves, with every other one taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// The running record marks the journal, and no revision holds a file of the zone alike.
    Marks,
    /// The running record lists the zone as one with no mark.
    Unmarked,
    /// Revision 1 holds the same `zone.toml` and another `records.zone`.
    SameMeta,
    /// Revision 1 holds the same `records.zone` and another `zone.toml`.
    SameRecords,
}

/// `example-test` with one update in its journal, whose kind only `proof` tells, and which
/// revision 1 holds with other files. Gives the running revision too.
fn primary_told_by(proof: Proof) -> (tempfile::TempDir, u64) {
    let (dir, manager, _live) = serving();
    let update = || update_n(&manager, 0, 200);
    match proof {
        Proof::Marks => {
            made_again(&manager, &policy_meta());
            update();
            generation(&manager, "on", set("enabled", "true"), 210);
        }
        Proof::Unmarked => {
            made_again(&manager, &policy_meta());
            update();
            generation(&manager, "on", set("enabled", "true"), 210);
            let to = Revision::new(3);
            generation(&manager, "back-3", Payload::Rollback { to }, 220);
        }
        Proof::SameMeta => {
            made_again(&manager, ZONE_META);
            update();
        }
        Proof::SameRecords => {
            generation(
                &manager,
                "policy",
                replace("zone.toml", &policy_meta()),
                110,
            );
            update();
        }
    }
    let now = running(&manager);
    let (marks, unmarked) = running_record(&manager);
    assert_eq!(!marks.is_empty(), proof == Proof::Marks, "{proof:?}");
    assert_eq!(!unmarked.is_empty(), proof == Proof::Unmarked, "{proof:?}");
    drop(manager);
    // The revisions between the target and the running one tell nothing.
    for between in (2..now).filter(|between| meta_of(&dir, *between).exists()) {
        damage(&dir, between, Damage::Octets);
    }
    (dir, now)
}

/// A primary whose running `zone.toml` is damaged in each way goes back with the server stopped,
/// by each proof alone. The octets of its journal stay, and the next start serves the zone. Breaks:
/// each proof taken out; the damage of one way read as a zone that nothing tells.
#[test]
fn a_primary_with_a_damaged_zone_toml_goes_back_and_keeps_its_journal() {
    let proofs = [
        Proof::Marks,
        Proof::Unmarked,
        Proof::SameMeta,
        Proof::SameRecords,
    ];
    let every = [
        Damage::Octets,
        Damage::Text,
        Damage::OtherFile,
        Damage::Gone,
        Damage::Link,
        Damage::Pipe,
    ];
    for proof in proofs {
        for how in every {
            // Each kind of damage once, and each proof once.
            if proof != Proof::SameRecords && how != Damage::Octets {
                continue;
            }
            let case = format!("{proof:?} {how:?}");
            let (dir, now) = primary_told_by(proof);
            let before = std::fs::read(journal(&dir)).unwrap();
            damage(&dir, now, how);
            back(&dir, "back", 1).unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(std::fs::read(journal(&dir)).unwrap(), before, "{case}");
            let (manager, live, _replayed) = restarted(&dir);
            assert_eq!(running(&manager), now + 1, "{case}");
            assert_eq!(example_served(&live).stopped(), None, "{case}");
            assert_eq!(std::fs::read(journal(&dir)).unwrap(), before, "{case}");
        }
    }
}

/// Where nothing tells the kind, the refusal says so, with the reason, the revision and the digest
/// of the recorded file, and it calls the zone no stub. The revision and the journal stay. Both
/// ways out of the words work: the drop and then the rollback, and the recorded file put back.
/// Breaks: the kind of the nearest revision taken; the old words.
#[test]
fn a_zone_that_nothing_tells_is_refused_with_the_true_reason() {
    for drop_first in [true, false] {
        let (dir, manager, _live) = serving();
        made_again(&manager, &policy_meta());
        update_n(&manager, 0, 200);
        drop(manager);
        let right = std::fs::read(meta_of(&dir, 3)).unwrap();
        let before = std::fs::read(journal(&dir)).unwrap();
        damage(&dir, 3, Damage::Octets);
        let words = back(&dir, "back", 1).unwrap_err();
        let digest: String = crate::generation::digest_of(&right)
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect();
        for part in [
            "zone example-test holds a journal (found: a journal file in the state root)",
            "does not match what was recorded for it",
            NOBODY,
            "generations/3/zones/example-test/zone.toml of the state root",
            &digest,
        ] {
            assert!(words.contains(part), "{part}: {words}");
        }
        assert!(!words.contains("stub holds"), "{words}");
        assert_eq!(running(&stopped(&dir)), 3);
        if drop_first {
            back(&dir, "drop", 2).unwrap();
        } else {
            std::fs::remove_file(meta_of(&dir, 3)).unwrap();
            std::fs::write(meta_of(&dir, 3), &right).unwrap();
        }
        back(&dir, "back-again", 1).unwrap();
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), before);
        let (_manager, live, _replayed) = restarted(&dir);
        assert_eq!(example_served(&live).stopped(), None);
    }
}

/// The rollback that drops the zone makes one more revision, so it deletes the oldest one that is
/// kept. The words say it where that one is the target, and they name the file first. Break: the
/// words with no limit.
#[test]
fn the_words_say_that_the_drop_can_delete_the_target() {
    let (dir, manager, _live) = serving();
    for note in 2..=9 {
        generation(
            &manager,
            &format!("note-{note}"),
            note_at(&note.to_string()),
            100,
        );
    }
    made_again(&manager, &policy_meta());
    update_n(&manager, 0, 200);
    assert_eq!(running(&manager), 11);
    drop(manager);
    damage(&dir, 11, Damage::Octets);
    let words = back(&dir, "back", 1).unwrap_err();
    assert!(words.contains(NOBODY), "{words}");
    let place = |part: &str| {
        words
            .find(part)
            .unwrap_or_else(|| panic!("{part}: {words}"))
    };
    assert!(
        place("put the right file back at generations/11/")
            < place("Or roll back first to a revision that does not hold the zone")
    );
    place(
        "the server keeps 10 before the one that runs. If this one is the oldest that is kept, the \
         first rollback deletes it, so only the way by hand is safe",
    );
    assert!(meta_of(&dir, 1).exists());
    back(&dir, "drop", 10).unwrap();
    assert!(!meta_of(&dir, 1).exists(), "the drop kept revision 1");
    back(&dir, "back-again", 1).unwrap_err();
}

/// A journal that ends in a freeze, under a zone that nothing tells: the words of the change name no
/// drop, the words of the drop name no thaw, and both name the file. With the file back, the words
/// name the stub and its drop lands, or they name the thaw of the primary. Breaks: the words of a
/// zone that is not frozen; the words of a frozen primary.
#[test]
fn a_frozen_zone_that_nothing_tells_names_the_file_alone() {
    for stub in [true, false] {
        let (dir, manager, _live) = serving();
        // The primary has its journal only after its last revision, so no record names it.
        if !stub {
            made_again(&manager, &policy_meta());
        }
        update_n(&manager, 0, 200);
        if stub {
            let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
            generation(&manager, "gone", whole, 210);
            generation(&manager, "stub", create("zone.toml", LEARNED), 220);
        }
        let serial = Serial::new(last_serial(&dir));
        let freeze = Transaction::freeze(2, serial, 1_791_374_400, [6; 16]);
        append_marks(&dir, &manager, &[freeze]);
        drop(manager);
        let right = std::fs::read(meta_of(&dir, 3)).unwrap();
        damage(&dir, 3, Damage::Octets);
        let change = back(&dir, "change", 1).unwrap_err();
        let dropped = back(&dir, "drop", 2).unwrap_err();
        assert!(change.contains(NOBODY), "{change}");
        assert!(!change.contains("roll back first"), "{change}");
        assert!(
            dropped.contains("nothing tells whether the zone is a primary or a stub"),
            "{dropped}"
        );
        assert!(!dropped.contains("thaw"), "{dropped}");
        for words in [&change, &dropped] {
            assert!(
                words.contains("put the right file back at generations/3/zones/example-test/")
                    && words.ends_with("then roll back again"),
                "{words}"
            );
        }
        std::fs::remove_file(meta_of(&dir, 3)).unwrap();
        std::fs::write(meta_of(&dir, 3), &right).unwrap();
        let next = back(&dir, "next", 1).unwrap_err();
        match stub {
            true => {
                assert!(next.contains(STUB), "{next}");
                back(&dir, "drop-again", 2).unwrap();
            }
            false => assert!(
                next.contains("thaw it first with tadoru zone thaw example-test"),
                "{next}"
            ),
        }
    }
}

/// The words where the revisions do not list hold that reason.
#[test]
fn the_words_name_a_listing_that_fails() {
    let (_dir, manager, _live) = serving();
    let record = manager
        .recorded_generation(Revision::new(1))
        .unwrap()
        .unwrap();
    let told = crate::command::damaged_kind::Told::Nobody {
        why: Some("no permission".into()),
    };
    let words = told.refused(&record, &example_test(), "is a link", "a file", false);
    assert!(
        words.contains("The kept revisions do not list (no permission), so none tells whether"),
        "{words}"
    );
}

/// A stub with a trace of a journal and a damaged `zone.toml` is refused with the words of a stub
/// and the reason, by the same `zone.toml` in an older revision for a stub that learns its servers,
/// and by the same `records.zone` for a static one. A rollback that drops it lands, also where the
/// journal ends in a freeze, because no thaw takes a stub. Breaks: each file found read as one of
/// a primary; the drop of a stub held to its freeze.
#[test]
fn a_stub_with_a_damaged_zone_toml_is_refused_and_can_be_dropped() {
    for learned in [true, false] {
        for frozen in [false, true] {
            let case = format!("learned {learned} frozen {frozen}");
            let (dir, manager, _live) = serving();
            update_n(&manager, 0, 200);
            let gone = || match learned {
                true => delete("zone.toml"),
                false => Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
            };
            let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
            generation(&manager, "gone", whole, 210);
            // A stub with a trace takes no change of its settings, so it is made again with them.
            let made = |more: &str| match learned {
                true => create("zone.toml", &format!("{LEARNED}{more}")),
                false => Payload::Batch(vec![
                    create("zone.toml", &format!("{STATIC_STUB}{more}")),
                    create("records.zone", SERVERS),
                ]),
            };
            generation(&manager, "stub", made(""), 220);
            generation(&manager, "stub-gone", gone(), 230);
            generation(&manager, "stub-off", made("enabled = false\n"), 240);
            if learned {
                generation(&manager, "note", note_at("1"), 250);
            }
            if frozen {
                let serial = Serial::new(last_serial(&dir));
                let freeze = Transaction::freeze(2, serial, 1_791_374_400, [6; 16]);
                append_marks(&dir, &manager, &[freeze]);
            }
            let before = std::fs::read(journal(&dir)).unwrap();
            let now = running(&manager);
            drop(manager);
            damage(&dir, now, Damage::Octets);
            let words = back(&dir, "back", 3).unwrap_err();
            assert!(words.contains(STUB), "{case}: {words}");
            assert!(words.contains("does not read"), "{case}: {words}");
            assert_eq!(running(&stopped(&dir)), now, "{case}");
            back(&dir, "drop", 2).unwrap_or_else(|error| panic!("{case}: {error}"));
            assert_eq!(std::fs::read(journal(&dir)).unwrap(), before, "{case}");
        }
    }
}

/// A zone that was a primary in revision 1 and is a stub in the running one is not taken for a
/// primary, though the nearest revision that holds it says primary. Break: the kind of the nearest
/// revision with the zone.
#[test]
fn a_kind_that_changed_since_is_not_believed() {
    for stub in [
        create("zone.toml", LEARNED),
        Payload::Batch(vec![
            create("zone.toml", STATIC_STUB),
            create("records.zone", SERVERS),
        ]),
    ] {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
        generation(&manager, "gone", whole, 210);
        generation(&manager, "stub", stub, 220);
        drop(manager);
        let before = std::fs::read(journal(&dir)).unwrap();
        damage(&dir, 3, Damage::Octets);
        let words = back(&dir, "back", 1).unwrap_err();
        assert!(words.contains(NOBODY), "{words}");
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), before);
        assert_eq!(running(&stopped(&dir)), 3);
    }
}

/// An older revision whose own `zone.toml` was changed on the disk tells nothing, though the file
/// reads as one of a primary and its `records.zone` is the running one. Break: the older file read
/// with no digest.
#[test]
fn an_older_revision_changed_on_the_disk_is_not_believed() {
    let (dir, manager, _live) = serving();
    made_again(&manager, &policy_meta());
    generation(&manager, "note", note_at("1"), 120);
    update_n(&manager, 0, 200);
    drop(manager);
    damage(&dir, 4, Damage::Octets);
    damage(&dir, 3, Damage::OtherFile);
    let words = back(&dir, "back", 1).unwrap_err();
    assert!(words.contains(NOBODY), "{words}");
}

/// A `zone.toml` in the running directory that its record does not name is no zone of the
/// revision, and the words name its directory as what to move away, which works. Break: the words
/// of a recorded file, which name no digest.
#[test]
fn a_file_that_the_record_does_not_name_is_moved_away() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
    generation(&manager, "gone", whole, 210);
    drop(manager);
    let stray = meta_of(&dir, 2);
    std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
    std::fs::write(&stray, ZONE_META).unwrap();
    let words = back(&dir, "back", 1).unwrap_err();
    assert!(
        words.contains(
            "tell the kind, move generations/2/zones/example-test of the state root away"
        ),
        "{words}"
    );
    std::fs::remove_dir_all(stray.parent().unwrap()).unwrap();
    back(&dir, "back-again", 1).unwrap();
}

/// A frozen primary with a damaged `zone.toml` is refused for its freeze, by a rollback that
/// changes it and by one that drops it. The words name the file to put back first, because a thaw
/// reads it too, and that way works: the file, the thaw, and the rollback. Breaks: the drop passes
/// over the checks of a freeze; the words that name the thaw alone.
#[test]
fn a_frozen_zone_with_a_damaged_zone_toml_is_refused() {
    let (dir, manager, _live) = serving();
    let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
    generation(&manager, "gone", whole, 105);
    let to = Revision::new(1);
    generation(&manager, "again", Payload::Rollback { to }, 106);
    let policy = replace("zone.toml", &policy_meta());
    generation(&manager, "policy", policy, 110);
    update_n(&manager, 0, 200);
    let frozen = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert!(matches!(frozen, crate::command::Freeze::Made(_)));
    // The freeze writes the files in a revision of its own.
    let now = running(&manager);
    drop(manager);
    let right = std::fs::read(meta_of(&dir, now)).unwrap();
    damage(&dir, now, Damage::Octets);
    for (name, to) in [("change", 1), ("drop", 2)] {
        let words = back(&dir, name, to).unwrap_err();
        assert!(words.contains("zone example-test is frozen"), "{words}");
        assert!(
            words.contains("First put the right file back at generations/5/zones/example-test/"),
            "{words}"
        );
    }
    assert_eq!(running(&stopped(&dir)), now);
    let thaw = |name: &str| {
        let manager = stopped(&dir);
        let at = UnixSeconds::new(410);
        let serial = crate::ThawSerial::AsWritten;
        manager
            .zones()
            .thaw(
                &example_test(),
                id(name),
                (
                    operator(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                at,
                serial,
            )
            .map(|_| ())
    };
    assert!(thaw("thaw-1").is_err(), "a thaw reads the damaged file");
    std::fs::remove_file(meta_of(&dir, now)).unwrap();
    std::fs::write(meta_of(&dir, now), right).unwrap();
    thaw("thaw-2").unwrap();
    back(&dir, "back", 1).unwrap();
}
