//! A change of the settings of a stub zone, as `PATCH /api/zones/{id}` makes it (review ZRP-P-001,
//! decisions 14 and 130). A stub with no trace of a journal under its id takes it. A stub with any
//! trace takes no change of its settings, and its deletion always lands; the zone made again over
//! a journal that ends in a freeze is published frozen. A hand edit of a stub's files, and a
//! rollback over a stub, keep the checks that they had before.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// A stub of `example.test` that learns its servers from one primary.
const LEARNED: &str = "name = \"example.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
/// A static stub of `example.test`, whose servers are in [`SERVERS`].
const STATIC_STUB: &str = "name = \"example.test\"\nkind = \"stub\"\n";
/// The `records.zone` of [`STATIC_STUB`].
const SERVERS: &str =
    "example.test. 300 IN NS ns.example.test.\nns.example.test. 300 IN A 192.0.2.9\n";

fn path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/example-test/{name}"))
}

fn create(name: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: path(name),
        content: content.into(),
    }
}

fn replace(name: &str, content: &str) -> Payload {
    Payload::ReplaceFile {
        path: path(name),
        content: content.into(),
    }
}

fn delete(name: &str) -> Payload {
    Payload::DeleteFile { path: path(name) }
}

/// Submit `payload` as the command `name`, with its outcome.
fn submitted(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) -> Result<u64, CommandError> {
    manager
        .submit(crate::command::tests::command(name, payload), now)
        .map(|applied| applied.revision)
}

fn running(manager: &ConfigManager) -> u64 {
    manager.generations.current().unwrap().unwrap()
}

/// A manager that serves to a live pointer, with no zone yet.
fn empty() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    (dir, manager, live)
}

/// The stub `example-test` that `live` serves, if it serves one.
fn stub_of(live: &Live) -> Option<zone::StubZone> {
    live.load()
        .stubs
        .iter()
        .find(|stub| stub.id().as_str() == "example-test")
        .cloned()
}

/// The kinds of change frames in the journal of `example-test`.
fn frames(dir: &tempfile::TempDir) -> Vec<Kind> {
    let bytes = std::fs::read(journal(dir)).unwrap();
    zone::journal::outline(&bytes)
        .unwrap()
        .frames
        .iter()
        .map(|frame| frame.kind)
        .collect()
}

/// The words of every refusal of a change of the settings of a stub that holds a journal.
const STUB_WORDS: &str = "this stub holds the journal of a primary zone; delete the stub first, then make the zone again";

/// A `Set` of `setting` to `value` in the `zone.toml` of `example-test`, as a `PATCH` makes it.
fn set(setting: &str, value: &str) -> Payload {
    Payload::Set {
        path: path("zone.toml"),
        setting: setting.into(),
        value: value.into(),
    }
}

/// An `Unset` of `setting` in the `zone.toml` of `example-test`, the `null` of a `PATCH`.
fn unset(setting: &str) -> Payload {
    Payload::Unset {
        path: path("zone.toml"),
        setting: setting.into(),
    }
}

/// A learned stub and a static stub with no trace of a journal take a `Set` and an `Unset` of their
/// settings, each in one revision. The learned stub takes new primaries, and the static stub keeps
/// its servers. Break: the pass of a stub dropped from the check of a hand edit, which reads the
/// stub as a zone with records and refuses it as a revision that does not read.
#[test]
fn a_change_of_the_settings_of_a_stub_with_no_journal_lands() {
    let (_dir, manager, live) = empty();
    generation(&manager, "stub", create("zone.toml", LEARNED), 100);
    assert_eq!(
        submitted(&manager, "off", set("enabled", "false"), 110).unwrap(),
        2
    );
    assert!(!stub_of(&live).unwrap().enabled());
    assert_eq!(submitted(&manager, "on", unset("enabled"), 120).unwrap(), 3);
    assert!(stub_of(&live).unwrap().enabled());
    assert_eq!(
        submitted(&manager, "moved", set("primaries", "[\"192.0.2.10\"]"), 130).unwrap(),
        4
    );
    let stub = stub_of(&live).unwrap();
    let zone::StubSource::Learned { primaries } = stub.source() else {
        panic!("{:?}", stub.source());
    };
    assert_eq!(primaries, &["192.0.2.10:53".parse().unwrap()]);

    let (dir, manager, live) = empty();
    generation(
        &manager,
        "static",
        Payload::Batch(vec![
            create("zone.toml", STATIC_STUB),
            create("records.zone", SERVERS),
        ]),
        100,
    );
    assert_eq!(
        submitted(&manager, "off", set("enabled", "false"), 110).unwrap(),
        2
    );
    assert!(!stub_of(&live).unwrap().enabled());
    let records = dir.path().join("config/zones/example-test/records.zone");
    assert_eq!(std::fs::read_to_string(records).unwrap(), SERVERS);
}

/// One trace of a journal under the id `example-test`, made beside a running stub.
#[derive(Debug, Clone, Copy)]
enum Trace {
    /// A file in the place of its journal, which holds no journal at all.
    File,
    /// A row of the ledger of a journal of the zone, with no file.
    Ledger,
    /// A statement of its freeze state, with no file and no journal row.
    Statement,
    /// A statement of its freeze state whose command row is gone, as a ledger damaged by hand with
    /// its foreign keys off leaves one (review R-SN-002).
    OrphanStatement,
    /// A place of its journal that cannot be looked at: its directory in the state root is a file.
    Look,
}

/// Leave `trace` beside the stub of `manager`.
fn leave(trace: Trace, dir: &tempfile::TempDir, manager: &ConfigManager) {
    let journal = manager.journal_path(&example_test());
    match trace {
        Trace::File => {
            std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
            std::fs::write(&journal, b"not a journal").unwrap();
        }
        Trace::Ledger => {
            manager
                .control
                .record_journal(new_id().octets(), "example-test", 0, [0; 32], 1)
                .unwrap();
        }
        Trace::Statement | Trace::OrphanStatement => {
            let command = crate::command::tests::id("stated");
            let statement = state::FreezeStating {
                command: &command,
                zone: "example-test",
                journal: None,
                sequence: 0,
                on: state::StatedOn::Gone,
                stated: state::Stated::NotFrozen,
                actor: "uid:1000",
                now: 105,
            };
            manager
                .control
                .activate_freeze_statement(&statement)
                .unwrap();
            if let Trace::OrphanStatement = trace {
                // A connection of its own, as a hand with a tool of SQLite has one.
                rusqlite::Connection::open(dir.path().join("state/control.sqlite"))
                    .unwrap()
                    .execute_batch(
                        "PRAGMA foreign_keys = OFF; DELETE FROM commands WHERE id = 'stated';",
                    )
                    .unwrap();
            }
        }
        Trace::Look => {
            let place = journal.parent().unwrap();
            std::fs::create_dir_all(place.parent().unwrap()).unwrap();
            std::fs::write(place, b"a file where the directory of the journal goes").unwrap();
        }
    }
    assert!(
        dir.path()
            .join("config/zones/example-test/zone.toml")
            .exists()
    );
}

/// A stub with each trace of a journal takes no change of its settings, a `Set` or an `Unset`, and
/// writes nothing: the refusal names the deletion and the trace. Its deletion then lands. Control:
/// the same stub with no trace takes both. Breaks: each source of a trace left out of the look,
/// which lets its case land; a look that fails read as no trace.
#[test]
fn a_stub_with_a_trace_of_a_journal_takes_no_change_of_its_settings() {
    for trace in [
        None,
        Some(Trace::File),
        Some(Trace::Ledger),
        Some(Trace::Statement),
        Some(Trace::OrphanStatement),
        Some(Trace::Look),
    ] {
        let (dir, manager, live) = empty();
        generation(&manager, "stub", create("zone.toml", LEARNED), 100);
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        let file = dir.path().join("config/zones/example-test/zone.toml");
        for (step, change) in [(0, set("enabled", "false")), (1, unset("enabled"))] {
            let before = running(&manager);
            let text = std::fs::read(&file).unwrap();
            let answer = submitted(&manager, &format!("change-{step}"), change, 110 + step);
            match trace {
                None => assert_eq!(answer.unwrap(), before + 1, "control"),
                Some(trace) => {
                    let Err(CommandError::Invalid(refused)) = &answer else {
                        panic!("{trace:?}: {answer:?}");
                    };
                    let words = refused.to_string();
                    assert!(words.contains(STUB_WORDS), "{trace:?}: {words}");
                    assert_eq!(running(&manager), before, "{trace:?}");
                    assert_eq!(std::fs::read(&file).unwrap(), text, "{trace:?}");
                }
            }
        }
        submitted(&manager, "drop", delete("zone.toml"), 130).unwrap();
        assert!(stub_of(&live).is_none(), "{trace:?}");
    }
}

/// A stub over a journal that ends in a freeze, left from its primary life, by a learned stub at
/// revision 1, deleted at 2, a primary made at 3 and frozen, and a rollback to revision 1 at 4. No
/// command makes one, because a rollback over a frozen zone is refused, so the rollback skips the
/// checks on a thread of its own, and every later command runs with every check.
fn frozen_stub() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = empty();
    generation(&manager, "stub", create("zone.toml", LEARNED), 100);
    generation(&manager, "gone", delete("zone.toml"), 110);
    generation(
        &manager,
        "primary",
        Payload::Batch(vec![
            create("zone.toml", ZONE_META),
            create("records.zone", ZONE_RECORDS),
        ]),
        120,
    );
    manager
        .freeze(&example_test(), id("freeze"), operator(), 130)
        .unwrap();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                submitted(&manager, "back", Payload::Rollback { to: 1 }, 140).unwrap()
            })
            .join()
            .unwrap()
    });
    assert!(stub_of(&live).is_some());
    assert_eq!(
        frames(&dir).last(),
        Some(&Kind::Freeze),
        "{:?}",
        frames(&dir)
    );
    (dir, manager, live)
}

/// A change of the settings of a stub whose files do not build, here a value that does not read as
/// TOML, meets the traces of a journal first, as a frozen zone meets its freeze: with a trace, the
/// refusal is the one of a stub that holds a journal; with none, it is the value that does not
/// read. Break: the traces left out of the check of a command whose files do not build.
#[test]
fn a_change_of_a_stub_that_does_not_build_meets_the_traces_first() {
    for trace in [None, Some(Trace::File)] {
        let (dir, manager, _live) = empty();
        generation(&manager, "stub", create("zone.toml", LEARNED), 100);
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        let refused = submitted(&manager, "bad", set("enabled", "[not toml"), 110).unwrap_err();
        assert_eq!(
            refused.to_string().contains(STUB_WORDS),
            trace.is_some(),
            "{trace:?}: {refused}"
        );
        assert_eq!(running(&manager), 1);
    }
}

/// When a stub over a frozen journal meets its change and its deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    /// In the process that made it.
    InProcess,
    /// In a new process, before the replay of its start, where the freeze is read from the file.
    BeforeReplay,
    /// In a new process, after the replay of its start.
    AfterReplay,
}

/// A change of the settings of the stub of `manager`, which is refused with the words of a stub
/// that holds a journal, and its deletion, which lands and keeps the journal.
fn refused_then_deleted(dir: &tempfile::TempDir, manager: &ConfigManager, when: When) {
    let answer = submitted(manager, "patch", set("enabled", "false"), 200);
    let Err(CommandError::Invalid(refused)) = &answer else {
        panic!("{when:?}: {answer:?}");
    };
    assert!(
        refused.to_string().contains(STUB_WORDS),
        "{when:?}: {refused}"
    );
    submitted(manager, "drop", delete("zone.toml"), 210)
        .unwrap_or_else(|error| panic!("{when:?}: {error}"));
    assert_eq!(frames(dir).last(), Some(&Kind::Freeze), "the journal stays");
}

/// The way out of a stub over a frozen journal, in the process, before the replay of a new start
/// and after it: a change of its settings is refused with the words of a stub that holds a
/// journal, its deletion lands and keeps the journal, and the primary made again under its id is
/// published frozen, so an update is refused as frozen (decisions 8 and 14). Breaks: the deletion
/// of a stub refused, which meets the freeze before the replay; the journal file left out of the
/// traces.
#[test]
fn a_frozen_stub_deleted_and_made_again_is_published_frozen() {
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        let (dir, manager, live) = frozen_stub();
        let (manager, live) = match when {
            When::InProcess => {
                refused_then_deleted(&dir, &manager, when);
                (manager, live)
            }
            When::BeforeReplay => {
                drop(manager);
                let (manager, live, _replayed) =
                    restarted_with(&dir, |manager| refused_then_deleted(&dir, manager, when));
                (manager, live)
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, live, _replayed) = restarted(&dir);
                refused_then_deleted(&dir, &manager, when);
                (manager, live)
            }
        };
        assert!(stub_of(&live).is_none(), "{when:?}");
        let made = Payload::Batch(vec![
            create("zone.toml", ZONE_META),
            create("records.zone", ZONE_RECORDS),
        ]);
        submitted(&manager, "make", made, 220).unwrap();
        let frozen = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .and_then(zone::Zone::frozen);
        assert!(frozen.is_some(), "{when:?}: published frozen");
        let refused = manager
            .submit_update(command("u2", add("b", 8)), 230)
            .unwrap_err();
        assert!(matches!(refused, UpdateFailed::Frozen { .. }), "{refused}");
    }
}

/// A hand edit of a stub's files keeps the refusal that it had before (decision 130). A static
/// stub with no trace of a journal refuses an edit of its `zone.toml`, an edit of its
/// `records.zone`, a batch that mixes a `Set` with a whole file, and the turn into a primary in one
/// command, each as a running revision that does not read as a zone with records, and writes
/// nothing. Each set of files reads, so the check of the revision lets each one through to that
/// refusal. Control: the `Set` alone of the same stub lands. Break: the pass of a change of
/// settings taken for any change of a stub, which lands each hand edit.
#[test]
fn a_hand_edit_of_a_stub_keeps_its_refusal() {
    let (dir, manager, live) = empty();
    generation(
        &manager,
        "static",
        Payload::Batch(vec![
            create("zone.toml", STATIC_STUB),
            create("records.zone", SERVERS),
        ]),
        100,
    );
    let more = format!(
        "{SERVERS}example.test. 300 IN NS ns2.example.test.\nns2.example.test. 300 IN A 192.0.2.10\n"
    );
    let file = dir.path().join("config/zones/example-test/zone.toml");
    let edits = [
        replace("zone.toml", &format!("{STATIC_STUB}enabled = false\n")),
        replace("records.zone", &more),
        Payload::Batch(vec![
            set("enabled", "false"),
            replace("records.zone", &more),
        ]),
        Payload::Batch(vec![
            replace("zone.toml", ZONE_META),
            replace("records.zone", ZONE_RECORDS),
        ]),
    ];
    for (step, edit) in (0..).zip(edits) {
        let text = std::fs::read(&file).unwrap();
        let answer = submitted(&manager, &format!("edit-{step}"), edit, 110 + step);
        let Err(refused) = &answer else {
            panic!("{step}: {answer:?}");
        };
        assert!(
            refused
                .to_string()
                .contains("of the running revision does not read"),
            "{step}: {refused}"
        );
        assert_eq!(running(&manager), 1, "{step}");
        assert_eq!(std::fs::read(&file).unwrap(), text, "{step}");
    }
    assert!(stub_of(&live).unwrap().enabled());
    submitted(&manager, "patch", set("enabled", "false"), 120).unwrap();
    assert!(!stub_of(&live).unwrap().enabled());
}

/// A rollback over a stub keeps the check of a rollback, which this change does not reach
/// (decision 130): a rollback has no edited path, so the branch of a stub never meets it. Here the
/// rollback turns a stub over a frozen journal into the primary that froze it, and lands as it did
/// before, with the freeze in force: the primary is published frozen, and an update is refused as
/// frozen. Control: a rollback of a stub with no journal to its earlier settings lands.
#[test]
fn a_rollback_over_a_stub_keeps_the_check_of_a_rollback() {
    let (_dir, manager, live) = frozen_stub();
    submitted(&manager, "back-to-3", Payload::Rollback { to: 3 }, 200).unwrap();
    assert!(stub_of(&live).is_none());
    let frozen = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .and_then(zone::Zone::frozen);
    assert!(frozen.is_some(), "published frozen");
    let refused = manager
        .submit_update(command("u2", add("b", 8)), 210)
        .unwrap_err();
    assert!(matches!(refused, UpdateFailed::Frozen { .. }), "{refused}");

    let (_dir, manager, live) = empty();
    generation(&manager, "stub", create("zone.toml", LEARNED), 100);
    submitted(&manager, "off", set("enabled", "false"), 110).unwrap();
    assert!(!stub_of(&live).unwrap().enabled());
    submitted(&manager, "back-to-1", Payload::Rollback { to: 1 }, 120).unwrap();
    assert!(stub_of(&live).unwrap().enabled());
}

/// A restore over a stub keeps the check of a restore (decision 130): a stub over a frozen journal
/// holds that journal, which refuses a restore until a thaw, as a frozen zone does. Once the stub
/// is deleted, the journal is an orphan, which no thaw takes, and which the restore names with a
/// warning. Break: a deletion of a stub that takes its journal with it.
#[test]
fn a_restore_over_a_stub_keeps_the_check_of_a_restore() {
    let (_dir, manager, _live) = frozen_stub();
    let held = manager.frozen_at_restore().unwrap();
    assert!(
        matches!(held.as_slice(), [(id, crate::journal::FrozenAtRestore::Held(_))] if *id == example_test()),
        "{held:?}"
    );
    submitted(&manager, "drop", delete("zone.toml"), 210).unwrap();
    let orphan = manager.frozen_at_restore().unwrap();
    assert!(
        matches!(
            orphan.as_slice(),
            [(_, crate::journal::FrozenAtRestore::Orphan(_))]
        ),
        "{orphan:?}"
    );
}

/// A change of the settings of a stub that equals the files that run, an equal `Set` or an `Unset`
/// of a key that the file does not hold, meets the traces of a journal too, with a key and without
/// one: with a trace it is refused, as a change that changes something is, and with none it is the
/// answer of no change (review R-SN-001). Break: the answer of no change given before the traces,
/// which answers 200 to the refused change.
#[test]
fn an_equal_change_of_a_stub_meets_the_traces_of_a_journal() {
    for trace in [
        None,
        Some(Trace::File),
        Some(Trace::Ledger),
        Some(Trace::OrphanStatement),
    ] {
        let (dir, manager, _live) = empty();
        generation(&manager, "stub", create("zone.toml", LEARNED), 100);
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        let equal = [set("primaries", "[\"192.0.2.9\"]"), unset("default_ttl")];
        for (step, change) in (0..).zip(equal) {
            for keyed in [false, true] {
                let command = crate::command::tests::command(
                    &format!("equal-{step}-{keyed}"),
                    change.clone(),
                );
                let answer = match keyed {
                    true => manager.submit(command, 110 + step),
                    false => manager.submit_if_changed(command, 110 + step),
                };
                match trace {
                    None if keyed => assert!(answer.is_ok(), "{answer:?}"),
                    None => assert!(
                        matches!(answer, Err(CommandError::AlreadyApplied(_))),
                        "{answer:?}"
                    ),
                    Some(trace) => {
                        let Err(CommandError::Invalid(refused)) = &answer else {
                            panic!("{trace:?} {step} {keyed}: {answer:?}");
                        };
                        assert!(refused.to_string().contains(STUB_WORDS), "{refused}");
                    }
                }
            }
        }
    }
}

/// A stub made where a primary with an update lived holds that journal, so it takes no change of
/// its settings, and a stub made again after its deletion holds the same journal and takes none
/// either (decision 137): only the settings of its creation stand, until that journal is deleted.
/// The refusal says so. Break: the ledger row and the file of the journal left out of the traces.
#[test]
fn a_stub_made_again_over_a_journal_still_takes_no_change() {
    let (_dir, manager, live) = empty();
    let primary = Payload::Batch(vec![
        create("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ]);
    generation(&manager, "primary", primary, 100);
    let done = manager
        .submit_update(command("u1", add("a", 7)), 110)
        .unwrap();
    assert_eq!(done, UpdateDone::Applied);
    let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
    generation(&manager, "gone", whole, 120);
    for round in 0..2 {
        generation(
            &manager,
            &format!("stub-{round}"),
            create("zone.toml", LEARNED),
            130 + round,
        );
        let answer = submitted(
            &manager,
            &format!("patch-{round}"),
            set("enabled", "false"),
            140 + round,
        );
        let Err(CommandError::Invalid(refused)) = &answer else {
            panic!("{round}: {answer:?}");
        };
        let words = refused.to_string();
        assert!(words.contains(STUB_WORDS), "{words}");
        assert!(
            words.contains("A stub made again under this id holds the same journal"),
            "{words}"
        );
        assert!(stub_of(&live).unwrap().enabled());
        generation(
            &manager,
            &format!("drop-{round}"),
            delete("zone.toml"),
            150 + round,
        );
    }
}

/// A stub whose one trace is the freeze state that this process holds for its id, with no journal
/// file, no journal row and no statement: here the process notes the freeze of a frozen stub, as a
/// replay notes one, and the stub then loses its journal file and, through a connection of its
/// own, its rows in `journals`. A change of its settings and
/// an equal one are each refused, and the revision and the file stay (review R-SN2-001). Break:
/// the freeze state left out of the traces.
#[test]
fn a_stub_held_frozen_by_the_process_alone_takes_no_change() {
    let (dir, manager, _live) = frozen_stub();
    let bytes = std::fs::read(manager.journal_path(&example_test())).unwrap();
    let freeze = crate::command::updates::freeze_in(&example_test(), &bytes)
        .unwrap()
        .expect("the journal of the fixture ends in a freeze");
    // The process holds the freeze, as the replay of a start notes the freezes that it reads.
    manager
        .frozen
        .lock()
        .unwrap()
        .insert(example_test(), freeze);
    manager
        .frozen_read
        .store(true, std::sync::atomic::Ordering::Release);
    std::fs::remove_file(manager.journal_path(&example_test())).unwrap();
    rusqlite::Connection::open(dir.path().join("state/control.sqlite"))
        .unwrap()
        .execute_batch(
            "PRAGMA foreign_keys = OFF; DELETE FROM journals WHERE zone = 'example-test';",
        )
        .unwrap();
    assert!(matches!(
        manager.files_held(&example_test()),
        crate::command::freeze::Held::Frozen(_)
    ));
    assert!(
        !manager
            .control
            .journals_of("example-test", &[])
            .unwrap()
            .iter()
            .any(|journal| journal.row.zone.as_deref() == Some("example-test"))
    );
    assert!(
        !manager
            .control
            .holds_freeze_statement("example-test")
            .unwrap()
    );
    let file = dir.path().join("config/zones/example-test/zone.toml");
    let text = std::fs::read(&file).unwrap();
    let before = running(&manager);
    for (step, change) in [set("enabled", "false"), set("primaries", "[\"192.0.2.9\"]")]
        .into_iter()
        .enumerate()
    {
        let command = crate::command::tests::command(&format!("held-{step}"), change);
        let answer = manager.submit_if_changed(command, 300 + i64::try_from(step).unwrap());
        let Err(CommandError::Invalid(refused)) = &answer else {
            panic!("{step}: {answer:?}");
        };
        assert!(refused.to_string().contains(STUB_WORDS), "{refused}");
        assert_eq!(running(&manager), before);
        assert_eq!(std::fs::read(&file).unwrap(), text);
    }
}
