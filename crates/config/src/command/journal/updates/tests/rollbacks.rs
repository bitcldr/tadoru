//! A rollback or a staged generation over a zone that takes updates.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// Rewrite the `zone.toml` of `example.test` in the generation of `revision` on the disk, with
/// the same apex, so it no longer matches its manifest.
fn rewrite_zone_toml(manager: &ConfigManager, revision: u64) {
    let meta = manager
        .generations
        .directory(Revision::new(revision))
        .join("zones/example-test/zone.toml");
    std::fs::remove_file(&meta).unwrap();
    std::fs::write(&meta, format!("{ZONE_META}# rewritten\n")).unwrap();
}

/// A rollback to the MX is refused while it lists the zone. The MX of `example.test` at
/// `mail.other.test` passed, because the journal of `other.test` turns `mail` into an address.
/// A rollback to that revision lists `other.test`, which then counts at its files, where
/// `mail` is an alias. So the rollback is refused, and the revision before it stays.
#[test]
fn a_rollback_to_the_mx_is_refused_while_it_lists_the_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o1", delete), UnixSeconds::new(200))
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", address), UnixSeconds::new(201))
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    let with_mx = manager.generations.current().unwrap().unwrap();
    generation(&manager, "note", note(), 310);
    let before = manager.generations.current().unwrap().unwrap();
    let rollback = crate::command::tests::command("back", Payload::Rollback { to: with_mx });
    let error = manager
        .submit(rollback, UnixSeconds::new(320))
        .expect_err("the rollback lists other.test");
    assert!(error.to_string().contains("is an alias"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), Some(before));
}

/// The `zone.toml` of the running generation is rewritten on the disk. The write path refuses
/// every change first, because the running generation does not verify. A generation left
/// staged that does not touch the zone still finishes: its `zone.toml` has the recorded digest,
/// so the test of a change reads no file. The next start replays the journal of the zone.
#[cfg(debug_assertions)]
#[test]
fn a_staged_generation_beside_a_rewritten_zone_toml_finishes() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    let running = manager.generations.current().unwrap().unwrap();
    let mut files = manager.current_files(Some(running)).unwrap();
    files.insert(
        std::path::PathBuf::from("server.toml"),
        (b"# staged\n".to_vec(), crate::generation::Scope::Shared),
    );
    left_staged(
        &manager,
        running.value(),
        &files,
        marks_of(&manager, running.value()),
    );
    rewrite_zone_toml(&manager, running.value());
    let toml = crate::command::tests::replace("server.toml", "# refused\n");
    let error = manager
        .submit(
            crate::command::tests::command("refused", toml),
            UnixSeconds::new(305),
        )
        .expect_err("the running generation does not verify");
    assert!(
        error
            .to_string()
            .contains("does not match what was recorded"),
        "{error}"
    );
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let recovered = manager.recover(UnixSeconds::new(310)).unwrap();
    assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
}

/// A rollback is the way off a running generation that does not verify. That revision changed
/// only the update policy of `example.test`, and its `zone.toml` is then rewritten on the disk.
/// The rollback to the revision before activates, live and from a crash before its flip. A
/// rollback marks nothing from the parent, so a parent file that does not verify counts its
/// zone as changed rather than refusing.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_off_a_rewritten_zone_toml_activates() {
    for live in [true, false] {
        let (dir, manager, _live) = serving();
        let before = manager.generations.current().unwrap().unwrap();
        let policy = crate::command::tests::replace("zones/example-test/zone.toml", &policy_meta());
        generation(&manager, "policy", policy, 150);
        let running = manager.generations.current().unwrap().unwrap();
        rewrite_zone_toml(&manager, running.value());
        if live {
            let back = Payload::Rollback { to: before };
            manager
                .submit(
                    crate::command::tests::command("back", back),
                    UnixSeconds::new(160),
                )
                .unwrap();
            assert_ne!(manager.generations.current().unwrap(), Some(running));
            continue;
        }
        let files = manager.files_of(before).unwrap();
        let revision = left_staged(&manager, running.value(), &files, Default::default());
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(UnixSeconds::new(170)).unwrap();
        assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(Revision::new(revision))
        );
    }
}

/// A policy edit of `example.test` left staged, over a parent whose `zone.toml` is then
/// rewritten on the disk. The staged file differs from the parent's, and the parent's does not
/// verify. The recovery computes no marks, so it counts the zone as changed. With its journal
/// whole, the generation finishes. With its journal damaged, the zone changes and its journal
/// stops, so the recovery writes the command off, and the parent stays current.
///
/// The arm of a rollback that counts such a zone as changed has no such test. A rollback marks
/// only an empty journal that reads, and such a journal replays, so its refusal never fires.
#[cfg(debug_assertions)]
#[test]
fn a_staged_policy_edit_over_a_rewritten_zone_toml_counts_as_a_change() {
    for damaged in [false, true] {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .zones()
                .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
                .unwrap();
        }
        generation(&manager, "note", note(), 250);
        let running = manager.generations.current().unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        files.insert(
            std::path::PathBuf::from("zones/example-test/zone.toml"),
            (policy_meta().into_bytes(), crate::generation::Scope::Shared),
        );
        let revision = left_staged(
            &manager,
            running.value(),
            &files,
            marks_of(&manager, running.value()),
        );
        rewrite_zone_toml(&manager, running.value());
        drop(manager);
        if damaged {
            let mut bytes = std::fs::read(journal(&dir)).unwrap();
            let at = bytes.len() - 40;
            bytes[at] ^= 0x01;
            std::fs::write(journal(&dir), &bytes).unwrap();
        }
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(UnixSeconds::new(310)).unwrap();
        let current = manager.generations.current().unwrap();
        if damaged {
            assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
            let reason = &recovered.unfinishable[0].1;
            assert!(reason.contains("changes, and the next start"), "{reason}");
            assert_eq!(current, Some(running));
        } else {
            assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
            assert_eq!(current, Some(Revision::new(revision)));
        }
    }
}

/// A rollback lists the zone of such a forward and serves its files, which lack the
/// cut. So a rollback to the generation of the forward is refused while it lists the zone.
#[test]
fn a_rollback_that_lists_the_zone_of_such_a_forward_is_refused() {
    let (_dir, manager, _live) = serving();
    forward_at_added_cut(&manager);
    let to = manager.generations.current().unwrap().unwrap();
    let toml = crate::command::tests::replace("server.toml", "# no forward\n");
    generation(&manager, "no-forward", toml, 270);
    let error = manager
        .submit(
            crate::command::tests::command("back", Payload::Rollback { to }),
            UnixSeconds::new(280),
        )
        .expect_err("the files of the zone hold no cut");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
}
