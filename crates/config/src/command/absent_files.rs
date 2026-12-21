//! Tests of a `blocking.toml` or a `clients.toml` that the running generation does not hold, which
//! `apply_payload` reads as the empty file (`reads_empty_when_absent`).

use std::path::{Path, PathBuf};

use dns_proto::Serial;

use super::tests::{against, command, id, manager, replace, roots_of};
use super::*;

const NAMES: [&str; 2] = [settings::blocking::FILE, settings::clients::FILE];

/// A `Set` of each file that writes a value the file can hold, and the text that it leaves in the
/// empty file.
fn set_of(name: &str) -> (Payload, &'static str) {
    match name {
        settings::blocking::FILE => (
            Payload::Set {
                path: PathBuf::from(name),
                setting: "refresh_hours".into(),
                value: "12".into(),
            },
            "refresh_hours = 12\n",
        ),
        _ => (
            Payload::Set {
                path: PathBuf::from(name),
                setting: "client".into(),
                value: r#"[{ name = "tv", addresses = ["192.168.1.20"] }]"#.into(),
            },
            "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n",
        ),
    }
}

/// A manager whose running revision is the defaults without `name`, and that revision.
fn without(name: &str) -> (tempfile::TempDir, ConfigManager, u64) {
    let (dir, manager) = manager();
    let applied = manager
        .submit(
            command(
                "gone",
                Payload::DeleteFile {
                    path: PathBuf::from(name),
                },
            ),
            UnixSeconds::new(100),
        )
        .unwrap();
    assert!(!holds(&manager, applied.revision.value(), name));
    assert!(!manager.roots.config.path.join(name).exists());
    (dir, manager, applied.revision.value())
}

fn holds(manager: &ConfigManager, revision: u64, name: &str) -> bool {
    manager
        .files_of(Revision::new(revision))
        .unwrap()
        .contains_key(Path::new(name))
}

fn running(manager: &ConfigManager) -> u64 {
    (manager.generations.current().unwrap().unwrap()).value()
}

/// The file in the running generation, with its scope, and in the config root.
fn text_of(manager: &ConfigManager, name: &str) -> (String, Scope, String) {
    let files = manager.files_of(Revision::new(running(manager))).unwrap();
    let (bytes, scope) = files.get(Path::new(name)).expect("the generation holds it");
    let root = std::fs::read_to_string(manager.roots.config.path.join(name)).unwrap();
    (String::from_utf8(bytes.clone()).unwrap(), *scope, root)
}

/// A `Set` and a `ReplaceFile` of each absent file create it, as a shared file, in the generation
/// and in the config root.
#[test]
fn a_set_or_a_replace_of_an_absent_blocking_or_clients_file_creates_it() {
    for name in NAMES {
        let (_dir, manager, before) = without(name);
        let (set, written) = set_of(name);
        let applied = manager
            .submit(command("set", set), UnixSeconds::new(200))
            .unwrap();
        assert_eq!(applied.revision, before + 1, "{name}");
        assert_eq!(
            text_of(&manager, name),
            (written.to_string(), Scope::Shared, written.to_string()),
            "{name}"
        );

        let (_dir, manager, before) = without(name);
        let content = "# written whole\n";
        let applied = manager
            .submit(
                command("put", replace(name, content)),
                UnixSeconds::new(200),
            )
            .unwrap();
        assert_eq!(applied.revision, before + 1, "{name}");
        assert_eq!(
            text_of(&manager, name),
            (content.to_string(), Scope::Shared, content.to_string()),
            "{name}"
        );
    }
}

/// An `Unset` of an absent file is no change: no file joins the set, and a save without a key
/// answers that the content runs already. Each file is asked about a key it takes.
#[test]
fn an_unset_of_an_absent_file_is_no_change() {
    for (name, setting) in [
        (settings::blocking::FILE, "refresh_hours"),
        (settings::clients::FILE, "client"),
    ] {
        let (_dir, manager, before) = without(name);
        let unset = Payload::Unset {
            path: PathBuf::from(name),
            setting: setting.into(),
        };
        match manager.submit_if_changed(command("unset", unset.clone()), UnixSeconds::new(200)) {
            Err(CommandError::AlreadyApplied(applied)) => assert_eq!(applied.revision, before),
            other => panic!("{name}: {other:?}"),
        }
        let applied = manager
            .submit(command("unset-key", unset), UnixSeconds::new(200))
            .unwrap();
        assert!(!holds(&manager, applied.revision.value(), name), "{name}");
    }
}

/// A `Set` of an absent file that leaves it empty, an empty list of tables, is no change as an
/// `Unset` is: no file joins the set, and a save without a key answers that the content runs
/// already. A `Set` that writes text is the control, in the first test.
#[test]
fn a_set_that_leaves_an_absent_file_empty_is_no_change() {
    for (name, setting) in [
        (settings::blocking::FILE, "block"),
        (settings::clients::FILE, "client"),
        (settings::clients::FILE, "group"),
    ] {
        let (_dir, manager, before) = without(name);
        let set = Payload::Set {
            path: PathBuf::from(name),
            setting: setting.into(),
            value: "[]".into(),
        };
        match manager.submit_if_changed(command("empty-list", set.clone()), UnixSeconds::new(200)) {
            Err(CommandError::AlreadyApplied(applied)) => assert_eq!(applied.revision, before),
            other => panic!("{name}: {other:?}"),
        }
        let applied = manager
            .submit(command("empty-key", set), UnixSeconds::new(200))
            .unwrap();
        assert!(!holds(&manager, applied.revision.value(), name), "{name}");
        assert!(!manager.roots.config.path.join(name).exists(), "{name}");
    }
}

/// An `Unset` of an absent file is refused where it is refused on the present file: a key that the
/// file does not take, and a name of more parts than any setting. A save with a key, one without,
/// and a dry run all refuse it, and the present file is the control. Both files: `clients.toml`
/// refuses a key it does not take since it has its rules.
#[test]
fn an_unset_that_the_present_file_refuses_is_refused_on_the_absent_one() {
    for name in NAMES {
        refused_present_and_absent(name);
    }
}

/// An `Unset` of `nonsense` and of a key too deep is refused on `name` present and absent, by
/// each of the three ways in. A key that `clients.toml` does not take is refused since its rules.
fn refused_present_and_absent(name: &str) {
    let unset = |setting: &str| Payload::Unset {
        path: PathBuf::from(name),
        setting: setting.into(),
    };
    let settings = ["nonsense", "a.b.c.d"];
    let (_dir, present) = manager();
    let (_dir, absent, before) = without(name);
    for (at, setting) in settings.into_iter().enumerate() {
        let refused = present.submit(
            command(&format!("c{at}"), unset(setting)),
            UnixSeconds::new(100),
        );
        assert!(
            matches!(refused, Err(CommandError::Invalid(_))),
            "{setting}: {refused:?}"
        );

        let saved = absent.submit(
            command(&format!("k{at}"), unset(setting)),
            UnixSeconds::new(200),
        );
        assert!(
            matches!(saved, Err(CommandError::Invalid(_))),
            "{setting}: {saved:?}"
        );
        let saved = absent.submit_if_changed(
            command(&format!("n{at}"), unset(setting)),
            UnixSeconds::new(200),
        );
        assert!(
            matches!(saved, Err(CommandError::Invalid(_))),
            "{setting}: {saved:?}"
        );
        let checked = absent.check(
            &command(&format!("d{at}"), unset(setting)),
            true,
            UnixSeconds::new(200),
        );
        assert!(
            matches!(checked.outcome, Err(CommandError::Invalid(_))),
            "{setting}: {:?}",
            checked.outcome
        );
        assert_eq!(running(&absent), before, "{setting}");
    }
}

/// An empty replace of an absent file adds an empty file, with a key and without: absent and empty
/// are two states of the set on purpose.
#[test]
fn an_empty_replace_of_an_absent_file_adds_an_empty_file() {
    let name = settings::clients::FILE;
    let (_dir, manager, before) = without(name);
    let applied = manager
        .submit_if_changed(command("empty", replace(name, "")), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(applied.revision, before + 1);
    assert_eq!(text_of(&manager, name).0, "");

    let (_dir, manager, before) = without(name);
    let applied = manager
        .submit(
            command("empty-key", replace(name, "")),
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(applied.revision, before + 1);
    assert_eq!(text_of(&manager, name).0, "");
}

/// Every other absent path, and every other spelling of the two names, is still refused, and no
/// revision is spent. The control is the first test, with the two names spelt as they are.
#[test]
fn an_absent_zone_or_other_path_is_still_refused() {
    let (_dir, manager, before) = without(settings::blocking::FILE);
    let paths = [
        "zones/home/zone.toml",
        "notes.toml",
        "./blocking.toml",
        "blocking.toml/",
        "sub/blocking.toml",
        "zones/blocking.toml",
        "Blocking.toml",
        "../blocking.toml",
        "/tmp/blocking.toml",
    ];
    for (at, path) in paths.into_iter().enumerate() {
        let payloads = [
            replace(path, "refresh_hours = 12\n"),
            Payload::Set {
                path: PathBuf::from(path),
                setting: "refresh_hours".into(),
                value: "12".into(),
            },
            Payload::Unset {
                path: PathBuf::from(path),
                setting: "refresh_hours".into(),
            },
        ];
        for (kind, payload) in payloads.into_iter().enumerate() {
            let refused = manager.submit(
                command(&format!("p{at}-{kind}"), payload),
                UnixSeconds::new(200),
            );
            assert!(
                matches!(refused, Err(CommandError::Invalid(_))),
                "{path} {kind}: {refused:?}"
            );
            assert_eq!(running(&manager), before, "{path}");
        }
    }
}

/// A path that is not text is never one of the two names.
#[cfg(unix)]
#[test]
fn a_path_that_is_not_text_is_still_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    let (_dir, manager, before) = without(settings::blocking::FILE);
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"blocking\xff.toml"));
    let refused = manager.submit(
        command(
            "not-text",
            Payload::ReplaceFile {
                path,
                content: "refresh_hours = 12\n".into(),
            },
        ),
        UnixSeconds::new(200),
    );
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    assert_eq!(running(&manager), before);
}

/// `CreateFile` and `DeleteFile` keep their rules.
#[test]
fn create_and_delete_keep_their_rules() {
    let name = settings::clients::FILE;
    let (_dir, manager, _) = without(name);
    let delete = Payload::DeleteFile {
        path: PathBuf::from(name),
    };
    let refused = manager.submit(command("delete", delete), UnixSeconds::new(200));
    assert!(
        matches!(refused, Err(CommandError::Missing(_))),
        "{refused:?}"
    );
    let create = |content: &str| Payload::CreateFile {
        path: PathBuf::from(name),
        content: content.into(),
    };
    manager
        .submit(command("create", create("")), UnixSeconds::new(200))
        .unwrap();
    let refused = manager.submit(command("again", create("")), UnixSeconds::new(300));
    assert!(
        matches!(refused, Err(CommandError::Exists(_))),
        "{refused:?}"
    );
}

/// A change of an absent file that the checks refuse creates nothing.
#[test]
fn an_invalid_change_of_an_absent_file_creates_nothing() {
    let name = settings::blocking::FILE;
    let (_dir, manager, before) = without(name);
    let refused = [
        Payload::Set {
            path: PathBuf::from(name),
            setting: "refresh_hours".into(),
            value: "\"often\"".into(),
        },
        replace(name, "refresh_hours = \n"),
    ];
    for (at, payload) in refused.into_iter().enumerate() {
        let answer = manager.submit(command(&format!("bad{at}"), payload), UnixSeconds::new(200));
        assert!(
            matches!(answer, Err(CommandError::Invalid(_))),
            "{answer:?}"
        );
        assert_eq!(running(&manager), before);
    }
}

/// A batch creates both absent files as one revision, and a batch with a refused member creates
/// neither and spends no generation.
#[test]
fn a_batch_creates_both_absent_files_or_neither() {
    let (_dir, manager) = manager();
    let gone = |name: &str| Payload::DeleteFile {
        path: PathBuf::from(name),
    };
    let before = manager
        .submit(
            command("gone", Payload::Batch(NAMES.map(gone).to_vec())),
            UnixSeconds::new(100),
        )
        .unwrap()
        .revision;
    let generations = manager.generations.revisions().len();

    let broken = Payload::Batch(vec![
        set_of(settings::clients::FILE).0,
        replace(settings::blocking::FILE, "refresh_hours = \n"),
    ]);
    let refused = manager.submit(command("broken", broken), UnixSeconds::new(200));
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    assert_eq!(running(&manager), before);
    assert_eq!(manager.generations.revisions().len(), generations);
    for name in NAMES {
        assert!(!holds(&manager, before.value(), name));
        assert!(!manager.roots.config.path.join(name).exists(), "{name}");
    }

    let both = Payload::Batch(NAMES.map(|name| set_of(name).0).to_vec());
    let applied = manager
        .submit(command("both", both), UnixSeconds::new(300))
        .unwrap();
    // The refusal spent its number, and made no generation of it.
    assert_eq!(applied.revision, before.value() + 2);
    for name in NAMES {
        assert_eq!(text_of(&manager, name).0, set_of(name).1, "{name}");
    }
}

/// A thaw changes the files of its zone alone, so a member that names one of the two absent files
/// is refused before the rule could add it.
#[test]
fn a_thaw_does_not_reach_an_absent_blocking_file() {
    let (_dir, manager, before) = without(settings::blocking::FILE);
    let mut files = manager.files_of(Revision::new(before)).unwrap();
    let thaw = Payload::Thaw {
        zone: zone::ZoneId::new("home-arpa").unwrap(),
        files: vec![replace(settings::blocking::FILE, "refresh_hours = 12\n")],
        thaw: crate::generation::ThawRecord {
            zone: "home-arpa".into(),
            sequence: 1,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 0,
            command: [0; 16],
            bumped_from: None,
        },
    };
    let refused = apply_payload(&thaw, &mut files, &manager.roots);
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    assert!(!files.contains_key(Path::new(settings::blocking::FILE)));
}

/// A dry run of a change of an absent file passes, and keeps nothing: no row, no generation, no
/// file. The save after it, against the revision it read, applies.
#[test]
fn a_dry_run_of_an_absent_file_passes_and_keeps_nothing() {
    let name = settings::clients::FILE;
    let (_dir, manager, before) = without(name);
    let mut change = command("dry", set_of(name).0);
    change.revision = Some(against(&manager, before));
    match manager.check(&change, true, UnixSeconds::new(200)).outcome {
        Ok(CheckedChange::Passed { revision, .. }) => {
            assert_eq!(revision, Some(Revision::new(before)))
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(manager.control.get(&id("dry")).unwrap(), None);
    assert_eq!(running(&manager), before);
    assert!(!holds(&manager, before, name));
    assert!(!manager.roots.config.path.join(name).exists());

    let applied = manager
        .submit_if_changed(change, UnixSeconds::new(300))
        .unwrap();
    assert_eq!(applied.revision, before + 1);
}

/// The serialized write path orders two writers that both send a change of the absent file with
/// no revision: both apply, as two revisions, and the file holds the text of the later one. Neither
/// meets a refusal about a file it never saw. It fixes the payloads, so it proves the order of the
/// applier and not the choice of a handler, which the route tasks test.
#[test]
fn the_write_path_applies_two_writers_of_an_absent_file_in_order() {
    let name = settings::clients::FILE;
    for round in 0..16 {
        let (_dir, manager, before) = without(name);
        let barrier = std::sync::Barrier::new(2);
        let texts = ["# one\n", "# two\n"];
        let answers: Vec<Applied> = std::thread::scope(|scope| {
            let writers: Vec<_> = texts
                .iter()
                .enumerate()
                .map(|(at, text)| {
                    let (manager, barrier) = (&manager, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        let change = command(&format!("w{round}-{at}"), replace(name, text));
                        match at {
                            0 => manager.submit(change, UnixSeconds::new(200)),
                            _ => manager.submit_if_changed(change, UnixSeconds::new(200)),
                        }
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|writer| writer.join().unwrap().expect("a writer was refused"))
                .collect()
        });
        let mut revisions: Vec<u64> = answers
            .iter()
            .map(|applied| applied.revision.value())
            .collect();
        revisions.sort_unstable();
        assert_eq!(revisions, vec![before + 1, before + 2]);
        let later = usize::from(answers[1].revision > answers[0].revision);
        assert_eq!(text_of(&manager, name).0, texts[later]);
    }

    // Two `Set`s of different keys: both keys are in the file, whichever applied first.
    let name = settings::blocking::FILE;
    let (_dir, manager, _) = without(name);
    let set = |setting: &str, value: &str| Payload::Set {
        path: PathBuf::from(name),
        setting: setting.into(),
        value: value.into(),
    };
    std::thread::scope(|scope| {
        for (at, (setting, value)) in [("refresh_hours", "12"), ("canary", "false")]
            .into_iter()
            .enumerate()
        {
            let manager = &manager;
            scope.spawn(move || {
                manager
                    .submit(
                        command(&format!("s{at}"), set(setting, value)),
                        UnixSeconds::new(200),
                    )
                    .expect("a writer was refused");
            });
        }
    });
    let text = text_of(&manager, name).0;
    assert!(text.contains("refresh_hours = 12\n"), "{text}");
    assert!(text.contains("canary = false\n"), "{text}");
}

/// Two writers against the revision without the file: one applies and the other is stale, naming
/// the revision that now holds the file.
#[test]
fn two_writers_with_one_revision_see_one_stale() {
    let name = settings::clients::FILE;
    let (_dir, manager, before) = without(name);
    let against = |at: &str, text: &str| {
        let mut change = command(at, replace(name, text));
        change.revision = Some(against(&manager, before));
        change
    };
    manager
        .submit(against("first", "# first\n"), UnixSeconds::new(200))
        .unwrap();
    match manager.submit(against("second", "# second\n"), UnixSeconds::new(200)) {
        Err(CommandError::Stale { current, .. }) => {
            assert_eq!(current, (before + 1).to_string());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(text_of(&manager, name).0, "# first\n");
}

/// A rollback to the revision without the file takes it out of the generation and the config root,
/// and a `Set` then creates it again.
#[test]
fn a_rollback_takes_a_created_file_away_and_a_set_brings_it_back() {
    let name = settings::clients::FILE;
    let (_dir, manager, before) = without(name);
    let (set, written) = set_of(name);
    manager
        .submit(command("set", set.clone()), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(text_of(&manager, name).0, written);

    manager
        .submit(
            command(
                "back",
                Payload::Rollback {
                    to: Revision::new(before),
                },
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert!(!holds(&manager, running(&manager), name));
    assert!(!manager.roots.config.path.join(name).exists());

    manager
        .submit(command("again", set), UnixSeconds::new(400))
        .unwrap();
    assert_eq!(
        text_of(&manager, name),
        (written.to_string(), Scope::Shared, written.to_string())
    );
}

/// A crash after the flip and before the projection, and a projection that fails: the start
/// recovers, the pass of the watcher takes the absent file in the config root as the unfinished
/// write of this server and not as a deletion, and the root then holds it.
#[test]
fn a_created_file_whose_projection_did_not_land_is_written_at_the_next_pass() {
    let name = settings::clients::FILE;
    for crash in [true, false] {
        let (dir, manager, before) = without(name);
        let (set, written) = set_of(name);
        if crash {
            CRASH_BEFORE.with(|at| at.set(Some(CrashBefore::Projection)));
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                manager.submit(command("set", set), UnixSeconds::new(200))
            }));
            assert!(crashed.is_err());
            CRASH_BEFORE.with(|at| at.set(None));
        } else {
            FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
            manager
                .submit(command("set", set), UnixSeconds::new(200))
                .unwrap();
        }
        assert!(!manager.roots.config.path.join(name).exists(), "{crash}");
        drop(manager);

        let manager = Arc::new(ConfigManager::open(&roots_of(&dir)).unwrap());
        manager.recover(UnixSeconds::new(300)).unwrap();
        assert_eq!(running(&manager), before + 1, "{crash}");
        let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(400))
            .unwrap();
        assert!(done.applied.is_empty(), "{crash}: {done:?}");
        assert!(done.refused.is_empty(), "{crash}: {done:?}");
        assert_eq!(running(&manager), before + 1, "{crash}");
        assert_eq!(
            text_of(&manager, name),
            (written.to_string(), Scope::Shared, written.to_string()),
            "{crash}"
        );
    }
}

/// `already_running` answers as the whole set does for a change of an absent file.
#[test]
fn already_running_agrees_with_the_whole_set_for_an_absent_file() {
    let name = settings::blocking::FILE;
    let (_dir, manager, before) = without(name);
    let payloads = [
        set_of(name).0,
        replace(name, ""),
        Payload::Unset {
            path: PathBuf::from(name),
            setting: "refresh_hours".into(),
        },
    ];
    for (at, payload) in payloads.into_iter().enumerate() {
        let running = manager.files_of(Revision::new(before)).unwrap();
        let mut next = running.clone();
        let whole = apply_payload(&payload, &mut next, &manager.roots).is_ok() && next == running;
        let found = manager
            .already_running(&command(&format!("a{at}"), payload.clone()))
            .unwrap()
            .is_some();
        assert_eq!(found, whole, "{payload:?}");
        assert_eq!(found, at == 2, "{payload:?}");
    }
}
