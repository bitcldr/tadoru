//! A hand edit of a zone that takes updates.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// A zone with an update policy takes no hand edit of a `*.zone` file, and the refusal names
/// the freeze: a `ReplaceFile` of `records.zone`, a `CreateFile` of a file that it does not
/// include, and a `DeleteFile` of one. A change of `zone.toml` that keeps the apex passes, and
/// a new apex is refused.
#[test]
fn a_hand_edit_of_a_zone_with_an_update_policy_is_refused() {
    let (_dir, manager, _live) = serving();
    let freeze = "freeze the zone first: tadoru zone freeze example-test";
    let replace = crate::command::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
    );
    let text = refused_edit(&manager, "replace", replace);
    assert!(text.contains(freeze), "{text}");
    let create = Payload::CreateFile {
        path: zone_file("example-test", "spare.zone"),
        content: "spare IN A 192.0.2.81\n".into(),
    };
    assert!(refused_edit(&manager, "create", create).contains(freeze));

    // A zone made with a file that it does not include, in one command, which passes.
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: zone_file("spare-test", name),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "spare.test");
    let records = ZONE_RECORDS.replace("example.test", "spare.test");
    generation(
        &manager,
        "spare",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
            files("old.zone", "old IN A 192.0.2.82\n"),
        ]),
        300,
    );
    let delete = Payload::DeleteFile {
        path: zone_file("spare-test", "old.zone"),
    };
    let text = refused_edit(&manager, "delete", delete);
    assert!(text.contains("tadoru zone freeze spare-test"), "{text}");

    // `zone.toml`: the policy alone changes no record, and a new apex is an edit.
    let policy = ZONE_META.replace("types = [\"*\"]", "types = [\"A\"]");
    assert_ne!(policy, ZONE_META);
    generation(
        &manager,
        "policy",
        crate::command::tests::replace("zones/example-test/zone.toml", &policy),
        310,
    );
    let apex = crate::command::tests::replace(
        "zones/example-test/zone.toml",
        &ZONE_META.replace("example.test", "other.test"),
    );
    assert!(refused_edit(&manager, "apex", apex).contains(freeze));
}

/// A command that deletes a whole zone passes and keeps its journal, and so does one that
/// makes it again where no zone of the id is. A `Batch` that deletes the zone and makes it again
/// under the same id is an edit, whatever its bytes.
#[test]
fn a_zone_deleted_and_made_again_in_one_command_is_a_hand_edit() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let file = |name: &str| zone_file("example-test", name);
    let delete = || {
        vec![
            Payload::DeleteFile {
                path: file("zone.toml"),
            },
            Payload::DeleteFile {
                path: file("records.zone"),
            },
        ]
    };
    let create = || {
        vec![
            Payload::CreateFile {
                path: file("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: file("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ]
    };
    let again = Payload::Batch(delete().into_iter().chain(create()).collect());
    let text = refused_edit(&manager, "again", again);
    assert!(text.contains("tadoru zone freeze example-test"), "{text}");
    generation(&manager, "delete", Payload::Batch(delete()), 300);
    assert!(
        journal(&dir).exists(),
        "the journal of a deleted zone is kept"
    );
    generation(&manager, "create", Payload::Batch(create()), 310);
}

/// A zone of the running revision whose files do not read refuses a hand edit with the reason,
/// because nothing says what the edit changes.
#[test]
fn a_hand_edit_over_a_zone_that_does_not_read_is_refused() {
    let (_dir, manager, _live) = serving();
    let revision = manager.generations.current().unwrap().unwrap();
    // The record of the running revision holds another digest of `zone.toml` than its file,
    // so its zone does not read.
    let mut parent = manager.recorded_generation(revision).unwrap().unwrap();
    let meta = std::path::Path::new("zones/example-test/zone.toml");
    parent
        .manifest
        .iter_mut()
        .find(|entry| entry.path == meta)
        .unwrap()
        .digest = [0; 32];
    let content = format!("{ZONE_RECORDS}host IN A 192.0.2.80\n");
    let mut files = manager.files_of(revision).unwrap();
    let path = std::path::PathBuf::from("zones/example-test/records.zone");
    let scope = crate::command::scope_of(&path);
    files.insert(path.clone(), (content.clone().into_bytes(), scope));
    let payload = Payload::ReplaceFile { path, content };
    let error = manager.locked_for_tests(|locked| {
        locked
            .check_hand_edit(&payload, Some(&parent), &files)
            .expect_err("nothing says what the edit changes")
    });
    assert!(
        error
            .to_string()
            .contains("zone example-test of the running revision does not read"),
        "{error}"
    );
}

/// A zone that the running generation lists in `unmarked` serves its files with no replay, so
/// it takes a hand edit, update policy and all.
#[test]
fn a_listed_zone_takes_a_hand_edit() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    // The setup lists the zone through a hand edit that the check refuses, on a thread of its
    // own, so this thread still checks.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            with_records(&manager, "host IN A 192.0.2.80\n");
        });
    });
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    generation(
        &manager,
        "listed",
        crate::command::tests::replace(
            "zones/example-test/records.zone",
            &format!("{text}other IN A 192.0.2.84\n"),
        ),
        300,
    );
}

/// A zone with an update policy that the start stops, or whose journal does not read, takes no
/// freeze, so the refusal of its hand edit names the way back to a journal, not the freeze.
#[test]
fn a_stopped_zone_refuses_a_hand_edit_with_the_way_back_to_its_journal() {
    let edit = crate::command::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.88\n"),
    );
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    std::fs::write(journal(&dir), b"not a journal").unwrap();
    // A fresh process reads the journal itself.
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let text = refused_edit(&manager, "unread", edit.clone());
    assert!(
        text.contains("tadoru zone journal remake") && !text.contains("freeze the zone first"),
        "{text}"
    );
    drop(manager);
    // The start stops the zone for its journal.
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let text = refused_edit(&manager, "stopped", edit);
    assert!(
        text.contains("is stopped")
            && text.contains("tadoru zone journal remake")
            && !text.contains("freeze the zone first"),
        "{text}"
    );
}

/// An `Unset` of a key of `zone.toml` of a zone with an update policy meets the rule of a hand
/// edit as a `Set` does. Through a command, both of the same key pass, because neither moves
/// the apex, and the zone keeps its policy. No `Unset` can move an apex, so the refusal is
/// shown where the rule reads the zone of the running revision and it does not read: the
/// rule reads the path of the `Unset`, and refuses it as it refuses a `Set`.
#[test]
fn an_unset_of_a_dynamic_zone_meets_the_rule_of_a_hand_edit() {
    let (_dir, manager, live) = serving();
    let meta = zone_file("example-test", "zone.toml");
    let set = Payload::Set {
        path: meta.clone(),
        setting: String::from("default_ttl"),
        value: String::from("600"),
    };
    let unset = Payload::Unset {
        path: meta.clone(),
        setting: String::from("default_ttl"),
    };
    generation(&manager, "set", set.clone(), 300);
    generation(&manager, "unset", unset.clone(), 310);
    let revision = manager.generations.current().unwrap().unwrap();
    let text = manager.files_of(revision).unwrap()[&meta].0.clone();
    assert_eq!(String::from_utf8(text).unwrap(), ZONE_META);
    let id = zone::ZoneId::new("example-test").unwrap();
    let served = live.load();
    let zone = served.zones.iter().find(|zone| zone.id() == &id).unwrap();
    assert!(zone.policy().is_some());

    let mut parent = manager.recorded_generation(revision).unwrap().unwrap();
    parent
        .manifest
        .iter_mut()
        .find(|entry| entry.path == meta)
        .unwrap()
        .digest = [0; 32];
    let files = manager.files_of(revision).unwrap();
    for payload in [set, unset] {
        let error = manager.locked_for_tests(|locked| {
            locked
                .check_hand_edit(&payload, Some(&parent), &files)
                .expect_err("nothing says what the edit changes")
        });
        assert!(
            error
                .to_string()
                .contains("zone example-test of the running revision does not read"),
            "{payload:?}: {error}"
        );
    }
}

/// A hand edit that moves the serial to where the journal ended does not make the file hold
/// the journal. For a marked zone, the journal no longer replays onto the edited file, so the
/// generation is refused. After such an edit checked against its files alone, and for a zone
/// listed as unmarked, the next update is refused.
#[cfg(debug_assertions)]
#[test]
fn a_hand_edit_at_the_serial_of_the_journal_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    for marked in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        let edit = || crate::command::tests::replace("zones/example-test/records.zone", &at_two);
        if marked {
            generation(&manager, "note", note(), 250);
            let error = manager
                .submit(
                    crate::command::tests::command("edit", edit()),
                    UnixSeconds::new(300),
                )
                .expect_err("the journal does not replay onto the edit");
            assert!(error.to_string().contains("would stop it"), "{error}");
            // An earlier build checked the edit against its files alone, and the marks moved.
            generation_of_files(&manager, "edit-of-the-files", edit(), 310);
        } else {
            generation(&manager, "edit", edit(), 300);
        }
        let error = manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(400))
            .expect_err("the file does not hold the journal");
        assert!(
            matches!(error, UpdateFailed::Failed { .. }),
            "{marked}: {error}"
        );
        assert_eq!(transactions(&dir), [(1, 1, 2)], "{marked}");
    }
}
