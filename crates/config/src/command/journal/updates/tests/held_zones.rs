//! The zones that an update holds, and the files that it reads for them.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// An update of a zone that the set does not hold is answered as the query path answers it: NOTAUTH
/// to a sender that a rule of the zone above its zone section names, and REFUSED to a stranger.
/// A sender that the rule names and `query_from` leaves out is a stranger too.
#[test]
fn an_update_of_a_zone_not_held_is_answered_as_the_query_path_answers() {
    let (_dir, manager, _live) = serving();
    let nowhere = |name: &str, from: std::net::IpAddr| {
        let command = Command {
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new("nothing-here").unwrap(),
                update: add_host(),
                sender: zone::Sender::new(from, zone::Transport::Stream),
                transport: Transport::Tcp,
            },
            ..command(name, add_host())
        };
        manager
            .zones()
            .submit_update(command, UnixSeconds::new(200))
            .expect_err("no such zone")
            .rcode()
    };
    assert_eq!(nowhere("n1", sender()), Rcode::NOTAUTH);
    assert_eq!(nowhere("n2", stranger()), Rcode::REFUSED);
    generation(
        &manager,
        "narrow",
        narrowed_table("[zones]\nquery_from = [\"198.51.100.0/24\"]\n"),
        300,
    );
    assert_eq!(
        nowhere("n3", sender()),
        Rcode::REFUSED,
        "outside query_from"
    );
}

/// A zone whose journal the next start repairs first, here a torn append that it cuts, counts
/// at its files in the serve of the command line, because that write can fail and stop the
/// zone. So the serve never counts more room than the start. It cuts nothing.
#[test]
fn the_serve_with_the_server_stopped_holds_back_a_zone_whose_journal_the_start_repairs() {
    let (dir, manager, _live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(other_command("o1", 1), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(220))
        .unwrap();
    drop(manager);
    let other = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("other-test")
        .join(FILE);
    let whole = std::fs::read(&other).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[whole.len() - 3..]);
    std::fs::write(&other, &torn).unwrap();
    let caps = (1_000_000, 1_500_000);

    let (offline, live) = stopped_manager(&dir);
    offline.set_room_for_tests(caps.0, caps.1);
    let revision = offline.generations.current().unwrap().unwrap();
    {
        let applying = offline.hold_applying().unwrap();
        applying
            .locked()
            .serve_without_writes(&live, revision.value())
            .unwrap();
    }
    assert_eq!(
        std::fs::read(&other).unwrap(),
        torn,
        "the serve cuts nothing"
    );
    let reason = offline.at_files.lock().unwrap().get(&other_test()).cloned();
    assert!(
        reason
            .as_deref()
            .is_some_and(|reason| reason.contains("cuts a torn append")),
        "{reason:?}"
    );
    let room_offline = {
        offline.locked_for_tests(|locked| {
            locked
                .checkpoint_room(&example_test(), &live.snapshot())
                .unwrap()
        })
    };
    drop(offline);

    let (online, live, _replayed) = restarted(&dir);
    online.set_room_for_tests(caps.0, caps.1);
    let room_online = {
        online.locked_for_tests(|locked| {
            locked
                .checkpoint_room(&example_test(), &live.snapshot())
                .unwrap()
        })
    };
    assert!(room_offline < room_online, "{room_offline} {room_online}");
}

/// The check of an update, the check of a generation and the start read a stopped zone by its
/// name alone. The rules of a set do so too. With `other.test` stopped, an update of
/// `example.test` names `mail.other.test`, which its files hold as an alias. The update passes,
/// a generation after it is not refused, and the next start keeps the replay. Review found the
/// generation and the start reading the files of the stopped zone, so the start stopped
/// `example.test`.
#[test]
fn a_host_of_a_stopped_zone_holds_through_a_generation_and_a_start() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    for (name, last) in [("o1", 26), ("o2", 27)] {
        let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
        let more = update_in(OTHER, &address, b"\x04more");
        manager
            .zones()
            .submit_update(command_other(name, more), UnixSeconds::new(200))
            .unwrap();
    }
    drop(manager);
    damage_other(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let outcome = manager
        .zones()
        .submit_update(command("e1", mx_at_other_mail()), UnixSeconds::new(300));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    generation(&manager, "note", note(), 400);
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    other_alone_stopped(&replayed);
}

/// The set that an update publishes shares each held zone with the set served before it,
/// rather than a copy. `other.test` is `Unsettled`, and an update of `example.test` applies.
/// The zone `other.test` that the new set holds is the one the set before held, at the same
/// address, and `example.test` is a new zone.
#[test]
fn an_update_publishes_a_held_zone_by_its_arc() {
    let (_dir, manager, live) = unsettled_alias();
    let before = live.snapshot();
    let outcome = manager
        .zones()
        .submit_update(command("e1", add("a", 1)), UnixSeconds::new(300));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let after = live.snapshot();
    let zone = |snapshot: &settings::live::Snapshot, id: zone::ZoneId| {
        let held = snapshot.zones.iter().find(|zone| *zone.id() == id);
        std::ptr::from_ref(held.expect("the zone is held"))
    };
    assert_eq!(zone(&after, other_test()), zone(&before, other_test()));
    assert_ne!(zone(&after, example_test()), zone(&before, example_test()));
}

/// A held zone whose journal cannot be read fails the update with SERVFAIL, before its row.
/// The same identifier then applies once the journal reads again. An update of a zone that
/// this server does not hold reads nothing, and gets NOTAUTH. One that the policy refuses reads
/// nothing either, and gets REFUSED.
#[cfg(unix)]
#[test]
fn a_held_journal_that_cannot_be_read_fails_the_update_before_its_row() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, manager, _live) = unsettled_alias();
    let directory = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("other-test");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&directory, mode(0o311)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::File::open(&directory).is_ok() {
        std::fs::set_permissions(&directory, mode(0o755)).unwrap();
        return;
    }
    let outcome = manager
        .zones()
        .submit_update(command("e1", add("a", 1)), UnixSeconds::new(300));
    let nowhere = Command {
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("nowhere-test").unwrap(),
            update: add("a", 1),
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
        ..command("n1", add("a", 1))
    };
    let nowhere = manager
        .zones()
        .submit_update(nowhere, UnixSeconds::new(300));
    let refused = sent_by(command("s1", add("a", 1)), stranger(), Transport::Tcp);
    let refused = manager
        .zones()
        .submit_update(refused, UnixSeconds::new(300));
    std::fs::set_permissions(&directory, mode(0o755)).unwrap();
    let error = nowhere.expect_err("a zone that this server does not hold");
    assert_eq!(error.rcode(), Rcode::NOTAUTH, "{error}");
    let error = refused.expect_err("a sender that no rule names");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    let error = outcome.expect_err("nothing says whether the journal replays");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert_eq!(error.rcode(), Rcode::SERVFAIL);
    assert!(error.to_string().contains("other-test"), "{error}");
    assert!(manager.control.get(&id("e1")).unwrap().is_none());
    let outcome = manager
        .zones()
        .submit_update(command("e1", add("a", 1)), UnixSeconds::new(400));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
}

/// Set up `other.test` held, change the running generation with `damage`, and send an update
/// of `example.test`. It must fail with SERVFAIL and a reason that `says` names, before its
/// row, with nothing in the journal of `example.test` and the set served the same one.
fn refused_for_a_held_zone(
    name: &str,
    says: &str,
    damage: impl FnOnce(&tempfile::TempDir, &std::path::Path),
) {
    let (dir, manager, live) = unsettled_alias();
    let revision = manager.generations.current().unwrap().unwrap();
    damage(&dir, &manager.generations.directory(revision));
    // The journal of `example.test`, by its length, which no update has made yet.
    let journal_file = dir.path().join("state/zones/example-test/updates.jnl");
    let journal = || std::fs::metadata(&journal_file).map(|file| file.len()).ok();
    let before = journal();
    // A publication of zones keeps the revision, so the set served is compared by identity.
    let served = live.snapshot();

    let error = manager
        .zones()
        .submit_update(command(name, add("a", 1)), UnixSeconds::new(300))
        .expect_err("a held zone that is not as recorded");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{name}: {error}");
    assert!(error.to_string().contains(says), "{name}: {error}");
    assert!(
        manager.control.get(&id(name)).unwrap().is_none(),
        "{name}: the update has a row"
    );
    assert_eq!(journal(), before, "{name}: the journal grew");
    assert!(
        Arc::ptr_eq(&live.snapshot(), &served),
        "{name}: another set was published"
    );
}

/// Make a file of a generation writable, as damage finds it.
fn writable(path: &std::path::Path) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions).unwrap();
}

/// A held zone is built from its files as they were recorded. A file of it that is not, by a
/// comment line more, fails the update with SERVFAIL before its row, and so does a file in its
/// directory that the manifest does not name. The whole running set was read with no check of
/// either, so both built the zone and the update applied.
#[test]
fn a_held_zone_that_is_not_as_recorded_fails_the_update_before_its_row() {
    refused_for_a_held_zone(
        "changed",
        "does not match what was recorded for it",
        |_, running| {
            let file = running.join("zones/other-test/records.zone");
            writable(&file);
            let mut text = std::fs::read_to_string(&file).unwrap();
            text.push_str("; changed on the disk\n");
            std::fs::write(&file, text).unwrap();
        },
    );
    refused_for_a_held_zone(
        "unrecorded",
        "is in the generation and not in what was recorded for it",
        |_, running| {
            let extra = running.join("zones/other-test/extra.zone");
            std::fs::write(extra, "; not recorded\n").unwrap();
        },
    );
}

/// A link in place of the directory of a held zone, or of `zones` itself, fails the update
/// with SERVFAIL before its row. Each link leads to a copy of what it replaced, outside the
/// generation, so every file read through it matches its record. The walk of the whole set
/// refused a link, and the first read of the files of one held zone (`zone_files_in`)
/// followed it. Review found it.
#[cfg(unix)]
#[test]
fn a_held_zone_behind_a_link_fails_the_update_before_its_row() {
    /// Copy the tree at `from` to `to`, and put a link to the copy where `from` was.
    fn linked(from: &std::path::Path, to: &std::path::Path) {
        fn copy(from: &std::path::Path, to: &std::path::Path) {
            std::fs::create_dir(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    copy(&entry.path(), &to.join(entry.file_name()));
                } else {
                    std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
                }
            }
        }
        copy(from, to);
        std::fs::remove_dir_all(from).unwrap();
        std::os::unix::fs::symlink(to, from).unwrap();
    }
    refused_for_a_held_zone("zone", "is a symbolic link", |dir, running| {
        linked(
            &running.join("zones/other-test"),
            &dir.path().join("copy-of-other-test"),
        );
    });
    refused_for_a_held_zone("zones", "is a symbolic link", |dir, running| {
        linked(&running.join("zones"), &dir.path().join("copy-of-zones"));
    });
}

/// The update path holds the files of the zones it holds, not the running set. The child
/// makes the zone `other.test` held, as `unsettled_alias` does, under a revision with 32 MiB of
/// notes, and the peak is measured over the update of `example.test` alone. The control holds
/// the running set once, after the same setup. Measured on Linux: nothing past what the
/// process held now, 32 MiB with the whole running set read, and the control reaches the set,
/// less what the measure misses (`peak::missed`).
#[cfg(target_os = "linux")]
#[test]
fn an_update_holds_the_files_of_its_held_zones_alone() {
    use crate::peak::{
        can_measure, child_step, control_reaches, in_a_child, note, peak_of, report,
    };
    const TEST: &str = "command::journal::updates::tests::held_zones::an_update_holds_the_files_of_its_held_zones_alone";
    const FILE_BYTES: usize = 4 * 1024 * 1024;
    const FILES: usize = 8;
    const SET_BYTES: u64 = (FILE_BYTES * FILES) as u64;

    if let Some((step, _)) = child_step() {
        let (_dir, manager, _live) = unsettled_alias();
        let notes = (0..FILES)
            .map(|at| Payload::CreateFile {
                path: std::path::PathBuf::from(format!("notes/fill-{at}.md")),
                content: "#".repeat(FILE_BYTES),
            })
            .collect();
        generation(&manager, "notes", Payload::Batch(notes), 250);
        // Still held, or the step would measure an update that reads no zone.
        assert!(matches!(
            manager.head(&other_test()),
            Some(Head::Unsettled { .. })
        ));
        let revision = manager.generations.current().unwrap().unwrap();
        let running = manager.generations.directory(revision);
        match step.as_str() {
            "one set" => report(peak_of(|| {
                let held = crate::command::read_set(&running).unwrap();
                assert!(held.len() >= FILES);
            })),
            "update" => report(peak_of(|| {
                let outcome = manager
                    .zones()
                    .submit_update(command("e1", add("a", 1)), UnixSeconds::new(300));
                assert_eq!(outcome.unwrap(), UpdateDone::Applied);
            })),
            other => panic!("no step {other}"),
        }
        return;
    }
    if !can_measure() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let Some(control) = in_a_child(TEST, "one set", dir.path()) else {
        return;
    };
    let Some(reaches) = control_reaches(control, SET_BYTES) else {
        return;
    };
    assert!(
        reaches,
        "holding one set of {SET_BYTES} bytes raised the peak by {control}, so the measure \
         does not see a held set{}",
        note()
    );
    let Some(peak) = in_a_child(TEST, "update", dir.path()) else {
        return;
    };
    assert!(
        peak < SET_BYTES / 2,
        "the update held {peak} bytes at once, for a running set of {SET_BYTES}{}",
        note()
    );
}

/// Every path that checks a set reads the `node.toml` of its revision in the check of an ANAME
/// behind a forward. A zone whose ANAME target goes to a `[[forward]]` is
/// refused while `allow_recursion` is the default and the zone answers everybody, and it passes
/// once `allow_recursion` holds everybody. Under the open list:
/// - the check of a generation whose zones replay a journal passes;
/// - an update passes;
/// - the start passes;
/// - the check after a remake passes.
///
/// An edit of `node.toml` that narrows the list again is refused, and so is a start of the same
/// files under a narrow `node.toml`. Each of them would refuse with the default `node.toml` in
/// place of the one of its revision.
#[test]
fn every_path_holds_an_aname_behind_a_forward_to_node_toml() {
    let (dir, manager, _live) = serving();
    // A journal, so the check of each generation replays it.
    update_n(&manager, 0, 105);
    generation(
        &manager,
        "forward",
        crate::command::tests::replace(
            "server.toml",
            "resolution = \"recurse\"\n[[forward]]\nsuffix = \"example.net\"\n\
             to = [\"192.168.1.1\"]\n",
        ),
        110,
    );
    let other = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let zone = || {
        Payload::Batch(vec![
            other(
                "zone.toml",
                "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            other(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME lb.example.net.\n",
            ),
        ])
    };
    let refusal = |error: CommandError| {
        let said = error.to_string();
        assert!(
            said.contains("goes to the [[forward]] for example.net.")
                && said.contains("allow_recursion does not cover"),
            "{said}"
        );
    };
    refusal(
        manager
            .submit(
                crate::command::tests::command("refused", zone()),
                UnixSeconds::new(120),
            )
            .expect_err("the default allow_recursion"),
    );
    let open = "allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n";
    generation(
        &manager,
        "open",
        crate::command::tests::replace("node.toml", open),
        130,
    );
    generation(&manager, "zone", zone(), 140);
    // The check of an update reads the node of the revision in force.
    update_n(&manager, 1, 145);
    refusal(
        manager
            .submit(
                crate::command::tests::command(
                    "narrow",
                    crate::command::tests::replace("node.toml", ""),
                ),
                UnixSeconds::new(150),
            )
            .expect_err("allow_recursion narrowed again"),
    );
    // The start reads the node of the revision that it starts.
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    // The same files under a narrow `node.toml`, as a build before the rule took them, refuse
    // the start.
    let running = manager.generations.current().unwrap().unwrap();
    let mut narrow = manager.snapshot_of(running).unwrap();
    narrow.node = settings::node::Node::default();
    let refused = manager
        .zones()
        .replay_and_publish(narrow, |_| Ok::<(), CommandError>(()))
        .expect_err("a narrow node.toml");
    refusal(refused);
    drop(manager);
    // The check after a remake reads it too: a damaged tail stops the zone at the start, and
    // the remake of its journal is decided.
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    drop(manager);
    let decided = stopped(&dir).stopped().decide_cut(&example_test(), None);
    assert!(decided.is_ok(), "{decided:?}");
}

/// The same paths with a narrow `node.toml`, so that a path that read no node would pass what
/// they refuse. `other.test` holds `@ ANAME t.other.test.`, which its own zone answers.
/// - An update that makes `t` an alias of a name behind the forward is refused with the
///   default `allow_recursion`, and passes once the list is open.
/// - A narrow list put in force by a check of the files alone, as a build before the rule made
///   it, leaves the journal holding that alias. The start then stops `other.test` for the rule.
/// - The check after a cut of that journal, damaged at its tail, keeps the alias, and is
///   refused.
///
/// Review asked for a narrow failure beside each open success.
#[test]
fn every_path_refuses_an_aname_behind_a_forward_under_a_narrow_node_toml() {
    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "forward",
        crate::command::tests::replace(
            "server.toml",
            "resolution = \"recurse\"\n[[forward]]\nsuffix = \"example.net\"\n\
             to = [\"192.168.1.1\"]\n",
        ),
        110,
    );
    let other = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            other("zone.toml", &meta("other.test")),
            other(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME t.other.test.\n",
            ),
        ]),
        120,
    );
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    alias.extend_from_slice(b"\x02lb\x07example\x03net\x00");
    let update = |name: &str| command_other(name, update_in(OTHER, &alias, b"\x01t"));
    let refused = manager
        .zones()
        .submit_update(update("u-narrow"), UnixSeconds::new(200))
        .expect_err("the default allow_recursion");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
    assert!(
        refused
            .to_string()
            .contains("allow_recursion does not cover"),
        "{refused}"
    );
    let open = "allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n";
    generation(
        &manager,
        "open",
        crate::command::tests::replace("node.toml", open),
        210,
    );
    assert_eq!(
        manager
            .zones()
            .submit_update(update("u-open"), UnixSeconds::new(220))
            .unwrap(),
        UpdateDone::Applied
    );
    generation_of_files(
        &manager,
        "narrow-files",
        crate::command::tests::replace("node.toml", ""),
        230,
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    let stops: Vec<_> = replayed
        .stopped
        .iter()
        .filter(|(id, reason)| {
            id.as_str() == "other-test" && reason.contains("allow_recursion does not cover")
        })
        .collect();
    assert_eq!(stops.len(), 1, "{:?}", replayed.stopped);
    drop(manager);
    // A damaged tail stops the zone for its journal at the next start, and the cut keeps
    // every whole transaction, the alias included.
    let path = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("other-test")
        .join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(id, _)| id.as_str() == "other-test"),
        "{:?}",
        replayed.stopped
    );
    drop(manager);
    let decided = stopped(&dir).stopped().decide_cut(&other_test(), None);
    assert!(
        decided
            .as_ref()
            .is_err_and(|error| error.to_string().contains("allow_recursion does not cover")),
        "{decided:?}"
    );
}

/// A kept revision from before the checkpoint anchors the zone at the base of its journal, so
/// the prune drops nothing while it is kept. Review found no test with a kept revision behind
/// the base.
#[test]
fn a_kept_revision_behind_the_base_holds_it() {
    let (dir, manager, _live, _journal) = checkpointed_then(2);
    assert_eq!(prune_now(&manager), None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
}

/// A revision whose row failed never ran, so its directory on the disk holds no base back.
#[test]
fn a_revision_that_never_ran_holds_no_base() {
    let (dir, manager, _live, _journal) = checkpointed_then(2);
    // Every revision before the one of the checkpoint, read as failed.
    let marked: Vec<Revision> = manager
        .generations
        .revisions()
        .iter()
        .copied()
        .filter(|revision| {
            manager
                .recorded_generation(*revision)
                .ok()
                .flatten()
                .is_some_and(|record| {
                    !record
                        .journals
                        .iter()
                        .any(|marks| marks.zone == "example-test")
                })
        })
        .collect();
    assert!(!marked.is_empty());
    for revision in marked {
        let row = manager.control.by_revision(revision).unwrap().unwrap();
        manager
            .control
            .set_state(
                &row.id,
                CommandState::Failed,
                Some("a test"),
                UnixSeconds::new(600),
            )
            .unwrap();
    }
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(journal_frames(&dir), (5, vec![6]));
}
