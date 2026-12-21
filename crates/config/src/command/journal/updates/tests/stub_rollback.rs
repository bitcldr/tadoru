//! A rollback over a stub zone that holds a trace of a journal of a primary. A rollback that
//! changes such a stub, or turns it into a primary, is refused, and one that drops it, or leaves
//! it, lands. The way out is the deletion of the stub, after which the rollback makes the zone
//! again.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::stub_patch::{
    LEARNED, Trace, When, create, delete, frames, frozen_stub, leave, running, set, stub_of,
    submitted,
};
use super::*;

/// The words of every refusal of a rollback over such a stub.
const ROLLBACK_WORDS: &str = "this stub holds the journal of a primary zone, and this rollback \
                              changes it";

/// What a refused rollback must leave as it was: the revision that runs, every file of the zone in
/// the configuration root, the journal file, and the rows of the history of journals.
fn kept(dir: &tempfile::TempDir, manager: &ConfigManager) -> (u64, Vec<Vec<u8>>, String) {
    let zone = dir.path().join("config/zones/example-test");
    let mut files: Vec<Vec<u8>> = ["zone.toml", "records.zone"]
        .iter()
        .filter_map(|name| std::fs::read(zone.join(name)).ok())
        .collect();
    files.push(std::fs::read(manager.journal_path(&example_test())).unwrap_or_default());
    let rows: String = rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
        .unwrap()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM journals) || ' ' ||
                    (SELECT COUNT(*) FROM journal_highest) || ' ' ||
                    (SELECT COUNT(*) FROM journal_first_revision) || ' ' ||
                    (SELECT COUNT(*) FROM journal_links) || ' ' ||
                    (SELECT COUNT(*) FROM freeze_statements)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    (running(manager), files, rows)
}

/// Where the rollback goes from a running stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// The same stub with other settings.
    OtherSettings,
    /// A primary zone at the id.
    Primary,
}

/// A stub at the running revision 3 or 2 over the history of `target`, and the revision that the
/// rollback goes back to.
fn stub_over(target: Target) -> (tempfile::TempDir, ConfigManager, Arc<Live>, u64) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    match target {
        Target::OtherSettings => {
            generation(&manager, "stub", create("zone.toml", LEARNED), 100);
            generation(&manager, "off", set("enabled", "false"), 110);
        }
        Target::Primary => {
            let primary = Payload::Batch(vec![
                create("zone.toml", ZONE_META),
                create("records.zone", ZONE_RECORDS),
            ]);
            generation(&manager, "primary", primary, 100);
            let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
            generation(&manager, "gone", whole, 105);
            generation(&manager, "stub", create("zone.toml", LEARNED), 110);
        }
    }
    (dir, manager, live, 1)
}

/// A rollback that changes a stub with each trace of a journal, to other stub settings or to a
/// primary, is refused with the words that name the deletion of the stub as the way out and leaves
/// the revision, the files, the journal and the rows of the history as they were. The refused
/// rollback is a row that says `failed`, with its revision spent. Control: the same rollback with
/// no trace lands. Breaks: the rule of a stub left out of the rollback; the trace of a rollback
/// read from `files_held` alone, which reads no file and no ledger.
#[test]
fn a_rollback_that_changes_a_stub_with_a_trace_is_refused() {
    let traces = [
        None,
        Some(Trace::File),
        Some(Trace::Ledger),
        Some(Trace::Statement),
        Some(Trace::OrphanStatement),
        Some(Trace::Look),
        Some(Trace::Placed),
        Some(Trace::Stray),
    ];
    for target in [Target::OtherSettings, Target::Primary] {
        for trace in traces {
            let (dir, manager, live, to) = stub_over(target);
            if let Some(trace) = trace {
                leave(trace, &dir, &manager);
            }
            let before = kept(&dir, &manager);
            let next = manager.control.next_revision().unwrap();
            let answer = submitted(
                &manager,
                "back",
                Payload::Rollback {
                    to: Revision::new(to),
                },
                200,
            );
            let case = format!("{target:?} {trace:?}: {answer:?}");
            match trace {
                None => {
                    answer.unwrap_or_else(|error| panic!("{case}: {error}"));
                    let primary = live
                        .load()
                        .zones
                        .iter()
                        .any(|zone| zone.id().as_str() == "example-test");
                    assert_eq!(primary, target == Target::Primary, "{case}");
                }
                Some(_) => {
                    let Err(CommandError::Invalid(refused)) = &answer else {
                        panic!("{case}");
                    };
                    let words = refused.to_string();
                    assert!(words.contains(ROLLBACK_WORDS), "{case}: {words}");
                    assert!(
                        words.contains("then roll back: the rollback then makes the zone again"),
                        "{words}"
                    );
                    assert!(!words.contains("thaw"), "{case}: {words}");
                    assert!(kept(&dir, &manager) == before, "{case}: something changed");
                    assert!(stub_of(&live).is_some(), "{case}");
                    let row = manager.control.get(&id("back")).unwrap().unwrap();
                    assert_eq!(row.state, CommandState::Failed, "{case}");
                    assert_eq!(row.revision, Some(next), "{case}: the revision is spent");
                    assert_eq!(
                        manager.control.next_revision().unwrap(),
                        next.value() + 1,
                        "{case}"
                    );
                }
            }
        }
    }
}

/// A rollback that drops a stub with a trace, or leaves it as it is, lands, and the journal stays,
/// in the process, before the replay of a start and after it; over a frozen journal, before the
/// replay, the drop names no thaw. Breaks: a drop of a stub left to the freeze checks, which
/// refuses it before the replay with the words of a thaw; an equal stub counted as changed.
#[test]
fn a_rollback_that_drops_or_keeps_a_stub_lands() {
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        // Revision 1 is the stub, 2 drops it, 3 is the primary, 4 the stub over the frozen journal.
        // Revision 5 adds a zone beside it, so a rollback to 4 leaves the stub as it is.
        let (dir, manager, _live) = frozen_stub();
        let other = Payload::CreateFile {
            path: "zones/other-test/zone.toml".into(),
            content: "name = \"other.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.7\"]\n".into(),
        };
        generation(&manager, "other", other, 150);
        let back = |manager: &ConfigManager| {
            submitted(
                manager,
                "keep",
                Payload::Rollback {
                    to: Revision::new(4),
                },
                300,
            )
            .unwrap_or_else(|error| panic!("{when:?}: keep: {error}"));
            submitted(
                manager,
                "drop",
                Payload::Rollback {
                    to: Revision::new(2),
                },
                310,
            )
            .unwrap_or_else(|error| panic!("{when:?}: drop: {error}"));
        };
        match when {
            When::InProcess => back(&manager),
            When::BeforeReplay => {
                drop(manager);
                restarted_with(&dir, back);
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, _live, _replayed) = restarted(&dir);
                back(&manager);
            }
        }
        assert!(
            !dir.path()
                .join("config/zones/example-test/zone.toml")
                .exists(),
            "{when:?}: the stub is gone"
        );
        assert_eq!(
            frames(&dir).last(),
            Some(&Kind::Freeze),
            "the journal stays"
        );
    }
}

/// The way out of a rollback over a stub on a frozen journal, in the process, before the replay of
/// a start and after it (it was a rollback that landed before): the rollback to the primary that
/// froze is refused with no thaw, and the deletion of the stub lands. The rollback then makes the
/// primary again, and it is published frozen, so an update is refused as frozen. Before the replay
/// of a new start, it is the first write of that process, which reads the freeze from the journal
/// file, and it lands as a command that makes the zone does. Breaks: the rule of a stub left out of
/// the rollback, which lands the first rollback; the freeze of a zone that the rollback makes
/// refused, which refuses the rollback sent again before the replay.
#[test]
fn a_rollback_over_a_frozen_stub_needs_its_deletion_first() {
    use crate::command::zone_files::freeze::Held;
    let refused_then_dropped = |manager: &ConfigManager, when: When| {
        let refused = submitted(
            manager,
            "back-3",
            Payload::Rollback {
                to: Revision::new(3),
            },
            300,
        )
        .unwrap_err();
        let CommandError::Invalid(refused) = &refused else {
            panic!("{when:?}: {refused:?}");
        };
        let words = refused.to_string();
        assert!(words.contains(ROLLBACK_WORDS), "{when:?}: {words}");
        assert!(!words.contains("thaw"), "{when:?}: {words}");
        submitted(manager, "drop", delete("zone.toml"), 310).unwrap();
    };
    let back_again = |manager: &ConfigManager, when: When| {
        submitted(
            manager,
            "back-again",
            Payload::Rollback {
                to: Revision::new(3),
            },
            320,
        )
        .unwrap_or_else(|error| panic!("{when:?}: {error}"));
    };
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        let (dir, manager, _live) = frozen_stub();
        match when {
            When::InProcess => {
                refused_then_dropped(&manager, when);
                drop(manager);
            }
            When::BeforeReplay => {
                drop(manager);
                restarted_with(&dir, |manager| refused_then_dropped(manager, when));
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, _live, _replayed) = restarted(&dir);
                refused_then_dropped(&manager, when);
            }
        }
        // The deletion set the freezes that the process reads, so the rollback is sent again by a
        // new process: before its replay, as its first write, or after it.
        let (manager, live, _replayed) = match when {
            When::AfterReplay => {
                let started = restarted(&dir);
                back_again(&started.0, when);
                started
            }
            _ => restarted_with(&dir, |manager| {
                let held = manager.files_held(&example_test());
                assert!(matches!(held, Held::Frozen(_)), "{when:?}: {held:?}");
                back_again(manager, when);
            }),
        };
        let frozen = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .and_then(zone::Zone::frozen);
        assert!(frozen.is_some(), "{when:?}: published frozen");
        let refused = manager
            .zones()
            .submit_update(command("u2", add("b", 8)), UnixSeconds::new(330))
            .unwrap_err();
        assert!(matches!(refused, UpdateFailed::Frozen { .. }), "{refused}");
    }
}

/// What can stand at the place of a zone in the running generation directory that its record does
/// not name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// A `zone.toml`, written there by hand.
    Meta,
    /// A link at the directory of the zone that points to nothing.
    Link,
    /// A link in place of the `zones` directory that points to nothing, so the look at the place
    /// of the zone fails.
    Parent,
}

/// Put `entry` at the place of `example-test` in the directory of `revision` under `dir`, and give
/// what takes it away again.
fn plant(dir: &tempfile::TempDir, revision: u64, entry: Entry) -> impl FnOnce() {
    let zones = dir
        .path()
        .join(format!("state/generations/{revision}"))
        .join(crate::ZONES_DIR);
    let made_zones = std::fs::symlink_metadata(&zones).is_err();
    let place = zones.join("example-test");
    match entry {
        Entry::Meta => {
            std::fs::create_dir_all(&place).unwrap();
            std::fs::write(place.join("zone.toml"), ZONE_META).unwrap();
        }
        Entry::Link => {
            std::fs::create_dir_all(&zones).unwrap();
            std::os::unix::fs::symlink("nowhere", &place).unwrap();
        }
        Entry::Parent => {
            assert!(made_zones, "the revision holds no zone");
            std::os::unix::fs::symlink("nowhere", &zones).unwrap();
        }
    }
    move || {
        match entry {
            Entry::Meta => std::fs::remove_dir_all(&place).unwrap(),
            Entry::Link => std::fs::remove_file(&place).unwrap(),
            Entry::Parent => std::fs::remove_file(&zones).unwrap(),
        }
        if made_zones && entry != Entry::Parent {
            std::fs::remove_dir(&zones).unwrap();
        }
    }
}

/// A rollback that makes a zone over a frozen journal, where the running generation directory
/// holds something at the place of the zone that its record does not name, is refused: that zone
/// can run. A `zone.toml` there is a zone that does not read, which can be a stub, so the trace of
/// the journal refuses it with the words of a stub, in the process, before the replay of a start
/// and after it. A link at the place of the zone that points to nothing is a zone that runs, and so
/// is a link in place of `zones`, where the look fails. The freeze refuses both before the replay,
/// where the journal says that the zone is frozen, with words that name the entry and no thaw.
/// Either way the revision, the files and the journal stay. The start reads the generation
/// directory, so the entry stands only around the rollback. Breaks: a zone that the rollback makes
/// skipped before the rule of a stub; the directory left out of whether the rollback makes the
/// zone, which looks at the `zone.toml` by its path through the link; a look that fails taken as
/// no entry; the words of a thaw for such a zone.
#[cfg(unix)]
#[test]
fn a_rollback_over_an_entry_of_the_running_directory_is_refused() {
    use crate::command::zone_files::freeze::Held;
    let cases = [
        (Entry::Meta, When::InProcess),
        (Entry::Meta, When::BeforeReplay),
        (Entry::Meta, When::AfterReplay),
        (Entry::Link, When::BeforeReplay),
        (Entry::Parent, When::BeforeReplay),
    ];
    for (entry, when) in cases {
        let case = format!("{entry:?} {when:?}");
        let (dir, manager, _live) = frozen_stub();
        submitted(&manager, "drop", delete("zone.toml"), 200).unwrap();
        let revision = running(&manager);
        let refused = |manager: &ConfigManager| {
            let removed = plant(&dir, revision, entry);
            if when == When::BeforeReplay {
                let held = manager.files_held(&example_test());
                assert!(matches!(held, Held::Frozen(_)), "{case}: {held:?}");
            }
            let before = kept(&dir, manager);
            let answer = submitted(
                manager,
                "back-3",
                Payload::Rollback {
                    to: Revision::new(3),
                },
                300,
            );
            match entry {
                Entry::Meta => {
                    let Err(CommandError::Invalid(error)) = &answer else {
                        panic!("{case}: {answer:?}");
                    };
                    let words = error.to_string();
                    assert!(
                        words.contains("this stub holds the journal of a primary zone")
                            && words
                                .contains("its zone.toml of the running revision does not read"),
                        "{case}: {words}"
                    );
                }
                Entry::Link | Entry::Parent => {
                    let Err(CommandError::Frozen(error)) = &answer else {
                        panic!("{case}: {answer:?}");
                    };
                    let words = error.to_string();
                    assert!(
                        words.contains(
                            "zone example-test is frozen by its journal, and zones/example-test \
                             of the directory of the running revision holds an entry that its \
                             record does not name"
                        ) && !words.contains("thaw"),
                        "{case}: {words}"
                    );
                }
            }
            assert_eq!(kept(&dir, manager), before, "{case}");
            removed();
        };
        match when {
            When::InProcess => refused(&manager),
            When::BeforeReplay => {
                drop(manager);
                restarted_with(&dir, refused);
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, _live, _replayed) = restarted(&dir);
                refused(&manager);
            }
        }
    }
}

/// A rollback whose running record does not read, the blind check, over a stub with a trace of a
/// journal: refused, because nothing proves that it leaves the stub. Control: with no trace, the
/// blind check of today lets it through. Break: the stub left out of the blind check.
#[test]
fn a_blind_rollback_over_a_stub_with_a_trace_is_refused() {
    for trace in [None, Some(Trace::File)] {
        let (dir, manager, _live, to) = stub_over(Target::OtherSettings);
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        // The record of the running revision does not read.
        rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
            .unwrap()
            .execute_batch("UPDATE commands SET generation = x'00' WHERE revision = 2")
            .unwrap();
        assert!(
            manager.recorded_generation(Revision::new(2)).is_err()
                || manager
                    .recorded_generation(Revision::new(2))
                    .unwrap()
                    .is_none()
        );
        let answer = submitted(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(to),
            },
            200,
        );
        match trace {
            None => assert!(
                !answer
                    .as_ref()
                    .is_err_and(|error| error.to_string().contains("this stub holds")),
                "{answer:?}"
            ),
            Some(_) => {
                let words = answer.unwrap_err().to_string();
                assert!(
                    words.contains("the record of the running revision cannot be read, so nothing proves that this rollback leaves it"),
                    "{words}"
                );
                assert_eq!(running(&manager), 2);
            }
        }
    }
}

/// A crash between the record of a refused rollback and its refusal leaves a row that the next
/// start settles, and no revision that runs it; a crash after the refusal leaves the `failed` row.
/// Either way the stub and its files stay, and the rollback sent again is refused again.
#[test]
fn a_crash_around_the_refusal_of_a_rollback_changes_no_stub() {
    for crash in [true, false] {
        let (dir, manager, _live, to) = stub_over(Target::OtherSettings);
        leave(Trace::File, &dir, &manager);
        let before = kept(&dir, &manager);
        if crash {
            crate::command::CRASH_BEFORE
                .with(|at| at.set(Some(crate::command::CrashBefore::Judge)));
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                submitted(
                    &manager,
                    "back",
                    Payload::Rollback {
                        to: Revision::new(to),
                    },
                    200,
                )
            }));
            crate::command::CRASH_BEFORE.with(|at| at.set(None));
            assert!(crashed.is_err(), "the crash came");
        } else {
            submitted(
                &manager,
                "back",
                Payload::Rollback {
                    to: Revision::new(to),
                },
                200,
            )
            .unwrap_err();
        }
        drop(manager);
        let (manager, live, _replayed) = restarted(&dir);
        assert!(
            kept(&dir, &manager) == before,
            "crash {crash}: something changed"
        );
        assert!(!stub_of(&live).unwrap().enabled(), "crash {crash}");
        let row = manager.control.get(&id("back")).unwrap().unwrap();
        assert_ne!(row.state, CommandState::Activated, "crash {crash}");
        let words = submitted(
            &manager,
            "back-again",
            Payload::Rollback {
                to: Revision::new(to),
            },
            300,
        )
        .unwrap_err()
        .to_string();
        assert!(words.contains(ROLLBACK_WORDS), "crash {crash}: {words}");
    }
}

/// The accepted limit of the rule of a stub with a trace of a journal: a rollback over a stub with
/// a trace that a build from before the rule staged, and a crash cut off before its flip, is
/// finished by the start of this build without the rule, because its staged row holds no payload to
/// check. Here the rule is off on the thread that stages it, as such a build had none. Break: a
/// check of staged rows at the start, which this pin would then show.
#[test]
fn a_rollback_staged_before_the_rule_finishes_at_the_start() {
    let (dir, manager, _live, to) = stub_over(Target::OtherSettings);
    leave(Trace::File, &dir, &manager);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                crate::command::CRASH_BEFORE
                    .with(|at| at.set(Some(crate::command::CrashBefore::Flip)));
                let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    submitted(
                        &manager,
                        "old-build",
                        Payload::Rollback {
                            to: Revision::new(to),
                        },
                        200,
                    )
                }));
                crate::command::CRASH_BEFORE.with(|at| at.set(None));
                assert!(crashed.is_err(), "the crash came");
            })
            .join()
            .unwrap();
    });
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    assert!(
        stub_of(&live).unwrap().enabled(),
        "the staged rollback landed"
    );
    let row = manager.control.get(&id("old-build")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
}

/// A static stub at revisions 1 (on) and 2 (off), with a trace of a journal.
fn static_stub_over(dir: &tempfile::TempDir, manager: &ConfigManager) {
    generation(
        manager,
        "static",
        Payload::Batch(vec![
            create("zone.toml", super::stub_patch::STATIC_STUB),
            create("records.zone", super::stub_patch::SERVERS),
        ]),
        100,
    );
    generation(manager, "off", set("enabled", "false"), 110);
    leave(Trace::File, dir, manager);
}

/// A stub whose other files of the running generation do not read, here a `records.zone` that no
/// longer matches its record, is still a stub by its `zone.toml`, so a rollback that changes it is
/// refused for its trace; and one whose `zone.toml` does not read can be a stub, so a trace refuses
/// any change of it, its drop included. Breaks: the stub read from every file of the zone, which
/// reads the damaged stub as no stub and lands the rollback; an unread `zone.toml` read as a
/// primary.
#[test]
fn a_rollback_over_a_stub_whose_files_do_not_read_is_refused() {
    for damaged in ["records.zone", "zone.toml"] {
        let (dir, manager) = manager();
        static_stub_over(&dir, &manager);
        let file = dir
            .path()
            .join("state/generations/2/zones/example-test")
            .join(damaged);
        // The generations share the bytes of a file that they hold alike, so the damage is a new
        // file in its place.
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, b"\xff damaged by hand\n").unwrap();
        for (name, to) in [("back", 1), ("drop", 0)] {
            if to == 0 && damaged == "records.zone" {
                continue;
            }
            let payload = match to {
                0 => Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
                to => Payload::Rollback {
                    to: Revision::new(to),
                },
            };
            let answer = submitted(&manager, &format!("{name}-{damaged}"), payload, 200);
            let case = format!("{damaged} {name}: {answer:?}");
            if to == 0 {
                // The drop is a command, not a rollback: the rule of a stub reads the files, and
                // the command meets the check of its files.
                continue;
            }
            let words = answer.unwrap_err().to_string();
            assert!(
                words.contains("this stub holds the journal of a primary zone"),
                "{case}: {words}"
            );
            if damaged == "zone.toml" {
                assert!(words.contains("does not read"), "{case}: {words}");
            }
            assert_eq!(running(&manager), 2, "{case}");
        }
    }
}

/// A blind rollback, whose running record does not read, judges its zones one at a time, so a zone
/// of the running directory whose files do not read hides no stub with a trace. Break: the stubs
/// read from the whole set of the running directory, which a link of another zone refuses, so no
/// stub is judged.
#[test]
fn a_blind_rollback_judges_its_zones_one_at_a_time() {
    let (dir, manager, _live, to) = stub_over(Target::OtherSettings);
    leave(Trace::File, &dir, &manager);
    rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
        .unwrap()
        .execute_batch("UPDATE commands SET generation = x'00' WHERE revision = 2")
        .unwrap();
    let junk = dir.path().join("state/generations/2/zones/junk-test");
    std::os::unix::fs::symlink("/nonexistent", &junk).unwrap();
    assert!(
        manager.files_of(Revision::new(2)).is_err(),
        "the set of the running directory does not read"
    );
    let words = submitted(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(to),
        },
        200,
    )
    .unwrap_err()
    .to_string();
    assert!(
        words.contains("this stub holds the journal of a primary zone"),
        "{words}"
    );
    assert_eq!(running(&manager), 2);
}

/// Before the replay of a start, the reconciler holds a hand edit of a stub over a frozen journal,
/// and the line of the wait names the start, not a thaw; after the replay, the same edit is refused
/// with the words that name the deletion of the stub as the way out and the revision stays. Break:
/// the line of a frozen primary for a stub.
#[test]
fn the_reconciler_holds_a_hand_edit_of_a_frozen_stub_until_the_start() {
    let (dir, manager, _live) = frozen_stub();
    drop(manager);
    let roots = crate::command::tests::roots_of(&dir);
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    manager.recover(UnixSeconds::new(190)).unwrap();
    let file = dir.path().join("config/zones/example-test/zone.toml");
    std::fs::write(&file, format!("{LEARNED}enabled = false\n")).unwrap();
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let before = running(&manager);
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.waiting, [example_test()], "{done:?}");
    assert!(
        done.applied.is_empty() && done.refused.is_empty(),
        "{done:?}"
    );
    assert!(
        manager.runs_as_stub_now(&example_test()),
        "the line of a stub is the one logged"
    );
    assert!(!crate::watcher::STUB_WAITS.contains("thaw"));
    drop(reconciler);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    let manager = Arc::new(manager);
    let reconciler = crate::watcher::Reconciler::new(Arc::clone(&manager));
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    let refused: Vec<&String> = done.refused.iter().map(|(_, why)| why).collect();
    assert!(
        refused
            .iter()
            .any(|why| why.contains(super::stub_patch::STUB_WORDS)),
        "{done:?}"
    );
    assert_eq!(running(&manager), before);
}

/// A blind rollback over a running directory whose stub lost its `zone.toml` reads that zone as one
/// that does not read, not as no zone, so its trace refuses the rollback. Break: a directory with
/// no `zone.toml` read as no zone, which lands the rollback.
#[test]
fn a_blind_rollback_over_a_zone_with_no_metadata_is_refused() {
    let (dir, manager, _live, to) = stub_over(Target::OtherSettings);
    leave(Trace::File, &dir, &manager);
    rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
        .unwrap()
        .execute_batch("UPDATE commands SET generation = x'00' WHERE revision = 2")
        .unwrap();
    std::fs::remove_file(
        dir.path()
            .join("state/generations/2/zones/example-test/zone.toml"),
    )
    .unwrap();
    let words = submitted(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(to),
        },
        200,
    )
    .unwrap_err()
    .to_string();
    assert!(
        words.contains("this stub holds the journal of a primary zone"),
        "{words}"
    );
    assert!(words.contains("holds no zone.toml"), "{words}");
    assert_eq!(running(&manager), 2);
}
