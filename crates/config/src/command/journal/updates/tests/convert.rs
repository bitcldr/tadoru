//! A change of the kind of a zone through the applier: each pair of kinds and sources, the trace
//! of a journal on the id that the zone leaves and on the new id, the freeze state of a primary,
//! the gates of a hand edit that let the convert alone through, its dry run, and the lists that its
//! row keeps.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::stub_patch::{
    HAND_WORDS, LEARNED, SERVERS, STATIC_STUB, STUB_WORDS, Trace, When, create, delete, empty,
    frozen_stub, leave, replace, running, stub_of, submitted,
};
use super::*;
use crate::command::convert::{ConvertLists, ConvertZone, Target, convert_lists};
use crate::error::Rule;
use tadoru_core::{Revision, UnixSeconds};

/// A primary of `example.test` that takes no update, with a key and a table that a stub drops.
const PRIMARY: &str = "name = \"example.test\"\nkind = \"primary\"\n# the lifetime of a new record\n\
                       default_ttl = 600\n\n[transfer]\nallow = []\n";

/// What `example-test` is before a convert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Was {
    Primary,
    Static,
    Learned,
}

/// A manager that serves `example-test` as `kind`: [`PRIMARY`], or a stub of that source whose
/// validation is `insecure`, which a change of source carries.
fn made(kind: Was) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = empty();
    let payload = match kind {
        Was::Primary => Payload::Batch(vec![
            create("zone.toml", PRIMARY),
            create("records.zone", ZONE_RECORDS),
        ]),
        Was::Static => Payload::Batch(vec![
            create(
                "zone.toml",
                &format!("{STATIC_STUB}dnssec = \"insecure\"\n"),
            ),
            create("records.zone", SERVERS),
        ]),
        Was::Learned => create("zone.toml", &format!("{LEARNED}dnssec = \"insecure\"\n")),
    };
    generation(&manager, "made", payload, 100);
    (dir, manager, live)
}

fn learned() -> Target {
    Target::LearnedStub {
        primaries: vec![String::from("192.0.2.53")],
    }
}

fn primary() -> Target {
    Target::Primary { serial: None }
}

/// The convert of `example-test` into `target`, at the new id `to` where one is named, with the
/// files that the running revision records for it, as the route sends it.
fn convert_of(manager: &ConfigManager, target: Target, to: Option<&str>) -> Payload {
    let record = manager
        .recorded_generation(running(manager))
        .unwrap()
        .unwrap();
    let files = record
        .manifest
        .iter()
        .map(|entry| entry.path.clone())
        .filter(|path| path.starts_with("zones/example-test"))
        .collect();
    let records = match &target {
        Target::Primary { .. } => Some(ZONE_RECORDS),
        Target::StaticStub => Some(SERVERS),
        Target::LearnedStub { .. } => None,
    };
    Payload::ConvertZone(ConvertZone {
        zone: example_test(),
        to: to.map(|to| zone::ZoneId::new(to).unwrap()),
        target,
        records: records.map(String::from),
        files,
    })
}

/// The files of the zone `id` in the running revision, by name, as text.
fn files_of(manager: &ConfigManager, id: &str) -> std::collections::BTreeMap<String, String> {
    let directory = std::path::Path::new("zones").join(id);
    manager
        .files_of(running(manager))
        .unwrap()
        .into_iter()
        .filter_map(|(path, (bytes, _))| {
            let name = path.strip_prefix(&directory).ok()?.display().to_string();
            Some((name, String::from_utf8(bytes).unwrap()))
        })
        .collect()
}

/// What `live` serves at `example-test` and at `example-two`: a primary, a stub, or nothing.
fn served(live: &Live, id: &str) -> Option<&'static str> {
    let snapshot = live.load();
    if snapshot.zones.iter().any(|zone| zone.id().as_str() == id) {
        return Some("primary");
    }
    snapshot
        .stubs
        .iter()
        .any(|stub| stub.id().as_str() == id)
        .then_some("stub")
}

/// The rule and the setting of a refusal of the configuration, or the words of any other answer.
fn rule_of(answer: &Result<u64, CommandError>) -> (Option<Rule>, Option<String>) {
    match answer {
        Err(CommandError::Invalid(error)) => (error.rule, error.setting.clone()),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// The text of each zone directory of the running revision and of the config root, to show that a
/// refusal wrote nothing.
fn written(dir: &tempfile::TempDir, manager: &ConfigManager) -> (u64, Vec<String>) {
    let mut texts: Vec<String> = Vec::new();
    for id in ["example-test", "example-two"] {
        texts.extend(
            files_of(manager, id)
                .into_iter()
                .map(|(name, text)| format!("{id}/{name}: {text}")),
        );
        let root = dir.path().join("config/zones").join(id);
        for name in ["zone.toml", "records.zone"] {
            texts.push(std::fs::read_to_string(root.join(name)).unwrap_or_default());
        }
    }
    (running(manager), texts)
}

/// Each of the six pairs converts at its id where no journal left a trace: the new `zone.toml`
/// holds the keys of the table, `records.zone` follows the table of the files, the new kind serves,
/// the dry run gives the lists that the save keeps in its row, and a repeat of the same command
/// answers the revision of the first. Breaks: the skip of the check of a hand edit for the stub
/// that a convert leaves (every convert out of a stub is refused as a zone that does not read), and
/// `dnssec` dropped between the two sources of a stub.
#[test]
fn each_pair_converts_at_its_id_with_no_trace() {
    let cases = [
        (
            Was::Primary,
            Target::StaticStub,
            &["default_ttl", "transfer"][..],
            &[][..],
        ),
        (Was::Primary, learned(), &["default_ttl", "transfer"], &[]),
        (Was::Static, primary(), &["dnssec"], &[]),
        (Was::Learned, primary(), &["primaries", "dnssec"], &[]),
        (Was::Static, learned(), &[], &["dnssec"]),
        (
            Was::Learned,
            Target::StaticStub,
            &["primaries"],
            &["dnssec"],
        ),
    ];
    for (kind, target, dropped, carried) in cases {
        let (_dir, manager, live) = made(kind);
        let payload = convert_of(&manager, target.clone(), None);
        let lists = ConvertLists {
            carried: carried.iter().map(ToString::to_string).collect(),
            dropped: dropped.iter().map(ToString::to_string).collect(),
        };
        let checked = manager.check(
            &crate::command::tests::command("convert", payload.clone()),
            false,
            200,
        );
        let Ok(crate::CheckedChange::Passed { convert, .. }) = checked.outcome else {
            panic!("{kind:?} to {target:?}: {:?}", checked.outcome);
        };
        assert_eq!(convert.as_ref(), Some(&lists), "{kind:?} to {target:?}");
        let revision = submitted(&manager, "convert", payload.clone(), 200)
            .unwrap_or_else(|error| panic!("{kind:?} to {target:?}: {error}"));
        assert_eq!(revision, 2);
        let row = manager.control.get(&id("convert")).unwrap().unwrap();
        assert_eq!(convert_lists(&row), Some(lists), "{kind:?} to {target:?}");
        let files = files_of(&manager, "example-test");
        let meta: toml::Table = files["zone.toml"].parse().unwrap();
        let kind_after = meta.get("kind").and_then(toml::Value::as_str);
        match &target {
            Target::Primary { .. } => {
                assert_eq!(kind_after, Some("primary"));
                assert!(files["records.zone"].contains("SOA"), "{files:?}");
                assert_eq!(served(&live, "example-test"), Some("primary"));
            }
            Target::StaticStub => {
                assert_eq!(kind_after, Some("stub"));
                assert_eq!(files["records.zone"], SERVERS);
                assert_eq!(served(&live, "example-test"), Some("stub"));
            }
            Target::LearnedStub { .. } => {
                assert_eq!(kind_after, Some("stub"));
                assert!(!files.contains_key("records.zone"), "{files:?}");
                assert_eq!(
                    meta["primaries"],
                    toml::Value::Array(vec!["192.0.2.53".into()])
                );
                assert_eq!(served(&live, "example-test"), Some("stub"));
            }
        }
        for key in dropped {
            assert!(
                !meta.contains_key(*key),
                "{kind:?} to {target:?}: {key} stays"
            );
        }
        for key in carried {
            assert!(
                meta.contains_key(*key),
                "{kind:?} to {target:?}: {key} goes"
            );
        }
        // A primary keeps the comment above a key that it drops.
        if kind == Was::Primary {
            assert!(files["zone.toml"].contains("# the lifetime of a new record"));
        }
        let again = manager.submit(crate::command::tests::command("convert", payload), 210);
        assert!(
            matches!(&again, Err(CommandError::AlreadyApplied(applied)) if applied.revision == 2),
            "{again:?}"
        );
    }
}

/// A convert out of a stub over each source of a trace is refused at its id with
/// `zone-journal`, which names a new id and no thaw, and writes nothing. The same convert with a
/// new id lands: the zone serves at the new id, its old directory is gone, and the trace stays
/// under the old id. A primary with a journal takes the same rule. Break: a trace under the id that
/// the zone leaves refused with a new id too, so the convert that moves answers `zone-journal`.
#[test]
fn a_trace_under_the_id_that_a_zone_leaves_needs_a_new_id() {
    let stubs = [
        (Was::Static, primary()),
        (Was::Learned, primary()),
        (Was::Static, learned()),
        (Was::Learned, Target::StaticStub),
    ];
    for (kind, target) in stubs {
        for trace in [Trace::File, Trace::Ledger, Trace::Statement, Trace::Placed] {
            let (dir, manager, live) = made(kind);
            leave(trace, &dir, &manager);
            let before = written(&dir, &manager);
            let refused = submitted(
                &manager,
                "same",
                convert_of(&manager, target.clone(), None),
                200,
            );
            assert_eq!(
                rule_of(&refused),
                (Some(Rule::ZoneJournal), Some("id".into()))
            );
            let words = refused.unwrap_err().to_string();
            assert!(
                words.contains("Name a new id"),
                "{kind:?} {trace:?}: {words}"
            );
            assert!(!words.contains("thaw"), "{words}");
            assert_eq!(written(&dir, &manager), before, "{kind:?} {trace:?}");
            let moved = convert_of(&manager, target.clone(), Some("example-two"));
            submitted(&manager, "moved", moved, 210)
                .unwrap_or_else(|error| panic!("{kind:?} {trace:?}: {error}"));
            assert!(files_of(&manager, "example-test").is_empty());
            assert!(files_of(&manager, "example-two").contains_key("zone.toml"));
            assert!(served(&live, "example-two").is_some());
            assert_eq!(served(&live, "example-test"), None);
            assert!(
                manager.journal_trace(&example_test()).is_some(),
                "{trace:?} stays"
            );
        }
    }
    // A primary that took an update holds its journal under its id.
    for target in [Target::StaticStub, learned()] {
        let (dir, manager, live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), 150)
            .unwrap();
        let refused = submitted(
            &manager,
            "same",
            convert_of(&manager, target.clone(), None),
            200,
        );
        assert_eq!(
            rule_of(&refused),
            (Some(Rule::ZoneJournal), Some("id".into()))
        );
        let moved = convert_of(&manager, target, Some("example-two"));
        submitted(&manager, "moved", moved, 210).unwrap();
        assert_eq!(served(&live, "example-two"), Some("stub"));
        assert!(journal(&dir).exists());
    }
}

/// A stub over a journal that ends in a freeze, in the process, before the replay of a new start
/// and after it: a convert at its id is refused with `zone-journal`, a convert with a new id lands,
/// and no answer names a thaw. Breaks: the freeze state of a stub judged by the check of a frozen
/// zone (before the replay its words name a journal that is not read yet, and in the process they
/// name a thaw), and the rule of a stub of the gates left without the convert.
#[test]
fn a_frozen_stub_converts_to_a_new_id_alone_and_no_answer_names_a_thaw() {
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        let (dir, manager, _live) = frozen_stub();
        let both = |manager: &ConfigManager| {
            let same = submitted(manager, "same", convert_of(manager, primary(), None), 200);
            assert_eq!(
                rule_of(&same),
                (Some(Rule::ZoneJournal), Some("id".into())),
                "{when:?}"
            );
            let words = same.unwrap_err().to_string();
            assert!(!words.contains("thaw"), "{when:?}: {words}");
            let moved = convert_of(manager, Target::StaticStub, Some("example-two"));
            submitted(manager, "moved", moved, 210)
                .unwrap_or_else(|error| panic!("{when:?}: {error}"));
        };
        match when {
            When::InProcess => both(&manager),
            When::BeforeReplay => {
                drop(manager);
                restarted_with(&dir, |manager| both(manager));
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, _live, _replayed) = restarted(&dir);
                both(&manager);
            }
        }
        assert_eq!(
            super::stub_patch::frames(&dir).last(),
            Some(&Kind::Freeze),
            "{when:?}"
        );
    }
}

/// A convert out of a stub over a frozen journal where the record of the running revision does not
/// read is refused as a configuration that does not read, with no thaw in its words, at its id and
/// with a new id, in the process and before the replay of a new start: a record that does not
/// decode, which the check of a waiting thaw meets before the convert, and a running revision with
/// no record, which the convert meets in its first step and names the way out. Nothing is written.
/// Break: the stub judged by the files that the command makes where the record does not read, so
/// that the check of a frozen zone meets the freeze before the replay and names a thaw.
#[test]
fn a_damaged_record_refuses_a_convert_out_of_a_frozen_stub_with_no_thaw() {
    for when in [When::InProcess, When::BeforeReplay] {
        for damage in ["x'00'", "NULL"] {
            let (dir, manager, _live) = frozen_stub();
            let at_id = convert_of(&manager, primary(), None);
            let moved = convert_of(&manager, Target::StaticStub, Some("example-two"));
            let revision = running(&manager);
            let ledger =
                || rusqlite::Connection::open(dir.path().join("state/control.sqlite")).unwrap();
            let kept: Vec<u8> = ledger()
                .query_row(
                    "SELECT generation FROM commands WHERE revision = ?1",
                    [revision],
                    |row| row.get(0),
                )
                .unwrap();
            let refused_both = |manager: &ConfigManager| {
                ledger()
                    .execute(
                        &format!("UPDATE commands SET generation = {damage} WHERE revision = ?1"),
                        [revision],
                    )
                    .unwrap();
                for (name, payload) in [("at-id", at_id.clone()), ("moved", moved.clone())] {
                    let refused = submitted(manager, name, payload, 200);
                    assert_eq!(rule_of(&refused).0, None, "{when:?} {damage}");
                    let words = refused.unwrap_err().to_string();
                    assert!(!words.contains("thaw"), "{when:?} {damage}: {words}");
                    // A record that does not decode is refused before the row of the command,
                    // as for every command, so a repeat of the key is judged again.
                    if damage == "x'00'" {
                        assert!(
                            words.contains("could not be read back"),
                            "{when:?}: {words}"
                        );
                        assert!(manager.control.get(&id(name)).unwrap().is_none());
                    }
                    if damage == "NULL" {
                        assert!(
                            words.contains("the record of the running revision has none")
                                && words.contains("Roll back to a revision that verifies"),
                            "{when:?}: {words}"
                        );
                    }
                    assert_eq!(running(manager), revision);
                }
                // The record back, so a start can replay the revision.
                ledger()
                    .execute(
                        "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                        rusqlite::params![kept, revision],
                    )
                    .unwrap();
            };
            match when {
                When::BeforeReplay => {
                    drop(manager);
                    restarted_with(&dir, |manager| refused_both(manager));
                }
                _ => refused_both(&manager),
            }
        }
    }
}

/// A step that leaves a trace of a journal under `example-two`.
type Leave = fn(&tempfile::TempDir, &ConfigManager);

/// A trace under the new id refuses the convert, with `zone-journal`, words that name the trace and
/// another id, and nothing written: a row of `journals`, a journal file and a statement of a freeze
/// state. Break: the look under the new id left out.
#[test]
fn a_new_id_with_a_trace_is_refused_and_writes_nothing() {
    let two = "example-two";
    let cases: [(&str, Leave); 3] = [
        ("a journal that the ledger records", |_dir, manager| {
            manager
                .control
                .record_journal([7; 16], "example-two", 0, [0; 32], Revision::new(1))
                .unwrap();
        }),
        ("a journal file in the state root", |dir, _manager| {
            let place = dir.path().join("state/zones/example-two");
            std::fs::create_dir_all(&place).unwrap();
            std::fs::write(place.join(zone_store::journal::FILE), b"not a journal").unwrap();
        }),
        ("a statement of its freeze state", |_dir, manager| {
            let command = id("stated");
            let statement = state::FreezeStating {
                command: &command,
                zone: "example-two",
                journal: None,
                sequence: 0,
                on: state::StatedOn::Gone,
                stated: state::Stated::NotFrozen,
                actor: "uid:1000",
                now: UnixSeconds::new(105),
            };
            manager
                .control
                .activate_freeze_statement(&statement)
                .unwrap();
        }),
    ];
    for (trace, leave_it) in cases {
        let (dir, manager, _live) = made(Was::Learned);
        leave_it(&dir, &manager);
        let before = written(&dir, &manager);
        let refused = submitted(
            &manager,
            "moved",
            convert_of(&manager, primary(), Some(two)),
            200,
        );
        assert_eq!(
            rule_of(&refused),
            (Some(Rule::ZoneJournal), Some("id".into()))
        );
        let words = refused.unwrap_err().to_string();
        assert!(words.contains(trace) && words.contains(two), "{words}");
        assert!(words.contains("Choose another id"), "{words}");
        assert_eq!(written(&dir, &manager), before, "{trace}");
    }
}

/// A look for a trace that fails, under the id that the zone leaves or under the new one, refuses
/// the convert with `zone-journal`, whose words name the failure and no other id. Break: a look that
/// failed read as a trace that was found, which says to name a new id.
#[test]
fn a_look_that_fails_refuses_and_names_no_other_id() {
    for (old, to) in [
        (true, None),
        (true, Some("example-two")),
        (false, Some("example-two")),
    ] {
        let (dir, manager, _live) = made(Was::Static);
        let at = match old {
            true => "example-test",
            false => "example-two",
        };
        // The directory of the journal is a file, so the look at the journal cannot be made.
        let place = dir.path().join("state/zones").join(at);
        std::fs::create_dir_all(place.parent().unwrap()).unwrap();
        std::fs::write(&place, b"a file where the directory of the journal goes").unwrap();
        let refused = submitted(
            &manager,
            "convert",
            convert_of(&manager, learned(), to),
            200,
        );
        assert_eq!(
            rule_of(&refused),
            (Some(Rule::ZoneJournal), Some("id".into()))
        );
        let words = refused.unwrap_err().to_string();
        assert!(
            words.contains("cannot be looked at") && words.contains("Try again"),
            "{words}"
        );
        assert!(
            !words.contains("new id") && !words.contains("another id"),
            "{words}"
        );
    }
}

/// After a move, the journal stays under the old id with its frames and its row, and a rollback to
/// the revision before the convert brings the old zone back at the old id, with its journal, and
/// takes the new one away. Break: a trace under the id that the zone leaves refused with a new id
/// too, so the move answers `zone-journal`.
#[test]
fn after_a_move_the_journal_stays_and_a_rollback_brings_the_zone_back() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 150)
        .unwrap();
    let frames_before = super::stub_patch::frames(&dir);
    let before = running(&manager);
    let moved = convert_of(&manager, Target::StaticStub, Some("example-two"));
    submitted(&manager, "moved", moved, 200).unwrap();
    assert_eq!(super::stub_patch::frames(&dir), frames_before);
    let journals = manager.control.journals_of("example-test", &[]).unwrap();
    assert!(
        journals
            .iter()
            .any(|journal| journal.row.zone.as_deref() == Some("example-test"))
    );
    assert_eq!(served(&live, "example-two"), Some("stub"));
    submitted(&manager, "back", Payload::Rollback { to: before }, 210).unwrap();
    assert_eq!(served(&live, "example-test"), Some("primary"));
    assert_eq!(served(&live, "example-two"), None);
    assert_eq!(super::stub_patch::frames(&dir), frames_before);
}

/// A frozen primary is refused with `zone-frozen`, whose words say to thaw it and then convert it,
/// at its id and with a new id, and nothing is written. Break: the freeze of a primary left to the
/// trace, which answers `zone-journal`.
#[test]
fn a_frozen_primary_is_refused_with_words_about_a_convert() {
    for to in [None, Some("example-two")] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .freeze(&example_test(), id("freeze"), operator(), 130)
            .unwrap();
        let before = written(&dir, &manager);
        let refused = submitted(
            &manager,
            "convert",
            convert_of(&manager, learned(), to),
            200,
        );
        let Err(CommandError::Frozen(error)) = &refused else {
            panic!("{refused:?}");
        };
        assert!(
            error
                .problem
                .contains("thaw it first with tadoru zone thaw example-test, then convert it"),
            "{error}"
        );
        assert_eq!(written(&dir, &manager), before);
    }
}

/// A primary that takes updates and has no journal converts at its id. Break: the refusal of a
/// hand edit of a zone that takes updates kept for the convert.
#[test]
fn a_primary_that_takes_updates_with_no_journal_converts_at_its_id() {
    let (dir, manager, live) = serving();
    assert!(!journal(&dir).exists());
    submitted(
        &manager,
        "convert",
        convert_of(&manager, Target::StaticStub, None),
        200,
    )
    .unwrap();
    assert_eq!(served(&live, "example-test"), Some("stub"));
}

/// A convert sent on a base that moved is sent back with nothing recorded, and goes through when
/// sent again on the base that runs. The converted zone serves after a restart. Break: the check of
/// the base left out of `submit_on`.
#[test]
fn a_convert_on_a_moved_base_goes_back_and_one_on_the_running_base_lands() {
    let (dir, manager, _live) = made(Was::Static);
    let payload = convert_of(&manager, learned(), None);
    let base = running(&manager);
    generation(&manager, "note", note(), 160);
    let moved = manager.submit_on(
        crate::command::tests::command("convert", payload.clone()),
        base,
        false,
        200,
    );
    assert!(
        matches!(moved, Err(CommandError::Moved { .. })),
        "{moved:?}"
    );
    assert!(manager.control.get(&id("convert")).unwrap().is_none());
    let running_base = running(&manager);
    manager
        .submit_on(
            crate::command::tests::command("convert", payload),
            running_base,
            false,
            210,
        )
        .unwrap();
    drop(manager);
    let (_manager, live, _replayed) = restarted(&dir);
    assert_eq!(served(&live, "example-test"), Some("stub"));
    let stub = stub_of(&live).unwrap();
    assert_eq!(stub.id().as_str(), "example-test");
}

/// A `Batch` that writes the files of a convert meets each refusal of a hand edit as before, with
/// the words of before: over a stub, over a zone that takes updates, and over a frozen zone.
/// Break: the exceptions of the convert given to every payload that writes the same files.
#[test]
fn a_batch_of_the_same_files_meets_the_refusals_of_before() {
    let (_dir, manager, _live) = made(Was::Static);
    let batch = Payload::Batch(vec![
        delete("records.zone"),
        replace("zone.toml", &format!("{LEARNED}dnssec = \"insecure\"\n")),
    ]);
    let refused = submitted(&manager, "batch", batch, 200)
        .unwrap_err()
        .to_string();
    assert!(refused.contains(HAND_WORDS), "{refused}");

    let primary_to_stub = || {
        Payload::Batch(vec![
            replace("zone.toml", STATIC_STUB),
            replace("records.zone", SERVERS),
        ])
    };
    let (_dir, manager, _live) = serving();
    let refused = submitted(&manager, "batch", primary_to_stub(), 200)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("takes dynamic updates"), "{refused}");

    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .freeze(&example_test(), id("freeze"), operator(), 130)
        .unwrap();
    let refused = submitted(&manager, "batch", primary_to_stub(), 200)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("is frozen: edit the files in the configuration root"),
        "{refused}"
    );

    // A stub with a trace keeps the words of a stub that holds a journal.
    let (dir, manager, _live) = made(Was::Static);
    leave(Trace::File, &dir, &manager);
    let refused = submitted(
        &manager,
        "batch",
        Payload::Batch(vec![delete("records.zone"), replace("zone.toml", LEARNED)]),
        200,
    )
    .unwrap_err()
    .to_string();
    assert!(refused.contains(STUB_WORDS), "{refused}");
}

/// The dry run of a convert passes where the save passes, and gives the refusal of the save where
/// that refuses, and records nothing, so the save of the same command lands after it. Break: the
/// convert no hand edit to the dry run, which refuses every check of it.
#[test]
fn a_dry_run_of_a_convert_judges_what_its_save_judges() {
    let (dir, manager, _live) = made(Was::Learned);
    leave(Trace::Ledger, &dir, &manager);
    let at_id = crate::command::tests::command("same", convert_of(&manager, primary(), None));
    let checked = manager
        .check(&at_id, false, 200)
        .outcome
        .unwrap_err()
        .to_string();
    let saved = manager.submit(at_id, 200).unwrap_err().to_string();
    assert_eq!(checked, saved);
    let moved = crate::command::tests::command(
        "moved",
        convert_of(&manager, primary(), Some("example-two")),
    );
    let checked = manager.check(&moved, false, 210);
    assert!(
        matches!(
            &checked.outcome,
            Ok(crate::CheckedChange::Passed {
                convert: Some(_),
                ..
            })
        ),
        "{:?}",
        checked.outcome
    );
    assert!(manager.control.get(&id("moved")).unwrap().is_none());
    manager.submit(moved, 210).unwrap();
}

/// A write of the lists that fails fails the convert before its stage: no revision is published,
/// the zone keeps its files, the row is failed with the words of the failure, and a repeat of the
/// key answers that refusal. Break: the failure of the write logged and the convert landed.
#[test]
fn a_failed_write_of_the_lists_fails_the_convert() {
    let (dir, manager, live) = made(Was::Static);
    let before = written(&dir, &manager);
    let published = live.revision();
    let payload = convert_of(&manager, learned(), None);
    crate::command::row_changes::fail_next_converted();
    let refused = submitted(&manager, "convert", payload.clone(), 200);
    assert!(
        matches!(refused, Err(CommandError::Storage(_))),
        "{refused:?}"
    );
    assert_eq!(live.revision(), published);
    assert_eq!(written(&dir, &manager), before);
    let row = manager.control.get(&id("convert")).unwrap().unwrap();
    assert_eq!(row.state, tadoru_core::CommandState::Failed);
    assert!(row.problem.unwrap().contains("the test failed the write"));
    let again = submitted(&manager, "convert", payload, 210);
    assert!(
        matches!(again, Err(CommandError::AlreadyFailed { .. })),
        "{again:?}"
    );
}

/// Each refusal of a convert carries what tells it apart: no zone is `Missing` with the setting
/// `id`, the same kind takes the rule `same-kind` and the setting `kind`, a new id that a zone holds
/// is `Exists` with the setting `id`, and a trace takes the rule `zone-journal` and the setting
/// `id`. A list of files that is not the files of the zone is refused too. Break: a rule left off.
#[test]
fn each_refusal_of_a_convert_carries_its_rule_and_its_setting() {
    let (_dir, manager, _live) = made(Was::Static);
    let mut gone = convert_of(&manager, learned(), None);
    if let Payload::ConvertZone(convert) = &mut gone {
        convert.zone = zone::ZoneId::new("not-there").unwrap();
    }
    let refused = submitted(&manager, "gone", gone, 200);
    assert!(
        matches!(&refused, Err(CommandError::Missing(error)) if error.setting.as_deref() == Some("id")),
        "{refused:?}"
    );
    let same = submitted(
        &manager,
        "same",
        convert_of(&manager, Target::StaticStub, None),
        200,
    );
    assert_eq!(rule_of(&same), (Some(Rule::SameKind), Some("kind".into())));
    let same_moved = submitted(
        &manager,
        "same-moved",
        convert_of(&manager, Target::StaticStub, Some("x-test")),
        200,
    );
    assert_eq!(
        rule_of(&same_moved),
        (Some(Rule::SameKind), Some("kind".into()))
    );
    generation(
        &manager,
        "other",
        Payload::Batch(vec![Payload::CreateFile {
            path: "zones/example-two/zone.toml".into(),
            content: "name = \"two.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n".into(),
        }]),
        210,
    );
    let exists = submitted(
        &manager,
        "exists",
        convert_of(&manager, learned(), Some("example-two")),
        220,
    );
    assert!(
        matches!(&exists, Err(CommandError::Exists(error)) if error.setting.as_deref() == Some("id")),
        "{exists:?}"
    );
    let mut fewer = convert_of(&manager, primary(), None);
    if let Payload::ConvertZone(convert) = &mut fewer {
        convert.files.pop();
    }
    let refused = submitted(&manager, "fewer", fewer, 230)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("are not the files that the running revision records"),
        "{refused}"
    );
}

/// A primary that this process stops, with no journal, converts at its id to a static stub and to
/// a learned stub: the convert met no trace of a journal there, so the refusal of a stopped zone,
/// whose words name a journal command, is not its. Break: the skip of a convert below the branch
/// of a stopped zone.
#[test]
fn a_stopped_primary_with_no_journal_converts_at_its_id() {
    for target in [Target::StaticStub, learned()] {
        let (dir, manager, live) = made(Was::Primary);
        manager.locked_for_tests(|locked| {
            locked
                .zone_book()
                .stopped
                .lock()
                .unwrap()
                .insert(example_test(), Arc::from("a test stops it"))
        });
        assert!(!journal(&dir).exists());
        submitted(
            &manager,
            "convert",
            convert_of(&manager, target.clone(), None),
            200,
        )
        .unwrap_or_else(|error| panic!("{target:?}: {error}"));
        assert_eq!(served(&live, "example-test"), Some("stub"), "{target:?}");
    }
}

/// A stub over a frozen journal whose directory is gone from the configuration root converts to a
/// new id, in the process, before the replay and after it, and no answer names a thaw: the stub
/// that a convert leaves is no frozen zone moved by hand. Break: the check of a vanished frozen
/// zone judging the stub that the convert leaves, which names a thaw before the replay.
#[test]
fn a_frozen_stub_with_its_directory_gone_converts_to_a_new_id() {
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        let (dir, manager, live) = frozen_stub();
        let gone = dir.path().join("config/zones/example-test");
        let moved = |manager: &ConfigManager| {
            std::fs::remove_dir_all(&gone).ok();
            let payload = convert_of(manager, Target::StaticStub, Some("example-two"));
            let answer = submitted(manager, "moved", payload, 210);
            assert!(answer.is_ok(), "{when:?}: {answer:?}");
        };
        let live = match when {
            When::InProcess => {
                moved(&manager);
                live
            }
            When::BeforeReplay => {
                drop(manager);
                restarted_with(&dir, |manager| moved(manager)).1
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, live, _replayed) = restarted(&dir);
                moved(&manager);
                live
            }
        };
        assert_eq!(served(&live, "example-two"), Some("stub"), "{when:?}");
    }
}

/// History of a journal that no zone is tied to counts under every id, so a convert is refused at
/// its id and with a new id alike, with `zone-journal` and words that name that history and no
/// other id. Nothing is written. Break: that history read as a trace found under the id, which
/// says to name a new id and lets the move through.
#[test]
fn history_that_no_zone_is_tied_to_names_no_other_id() {
    for to in [None, Some("example-two")] {
        let (dir, manager, _live) = made(Was::Static);
        leave(Trace::Stray, &dir, &manager);
        let before = written(&dir, &manager);
        let refused = submitted(
            &manager,
            "convert",
            convert_of(&manager, learned(), to),
            200,
        );
        assert_eq!(
            rule_of(&refused),
            (Some(Rule::ZoneJournal), Some("id".into())),
            "{to:?}"
        );
        let words = refused.unwrap_err().to_string();
        assert!(words.contains("counts under every id"), "{to:?}: {words}");
        assert!(
            !words.contains("new id") && !words.contains("another id"),
            "{words}"
        );
        assert_eq!(written(&dir, &manager), before);
    }
}

/// A secondary that writes `zonemd` is refused a convert to each kind, naming `kind`, and its
/// `zone.toml` runs as it was, with the key. No pair takes a secondary yet, so the key neither goes
/// over to the new kind nor is dropped from the old file. Break: the refusal of a secondary taken
/// out of the convert, which then writes a primary or a stub that drops the key.
#[test]
fn a_secondary_with_zonemd_keeps_its_kind_and_its_key() {
    let (_dir, manager, live) = super::secondaries::taking();
    let meta = format!("{}zonemd = \"require\"\n", super::secondaries::SECONDARY);
    generation(&manager, "made", create("zone.toml", &meta), 100);
    let before = files_of(&manager, "example-test");
    assert_eq!(before.get("zone.toml"), Some(&meta));
    for (id, target) in [
        ("to-primary", primary()),
        ("to-static", Target::StaticStub),
        ("to-learned", learned()),
    ] {
        let refused = submitted(
            &manager,
            id,
            convert_of(&manager, target.clone(), None),
            200,
        );
        assert_eq!(rule_of(&refused).1.as_deref(), Some("kind"), "{target:?}");
        let words = refused.unwrap_err().to_string();
        assert!(words.contains("is a secondary zone"), "{target:?}: {words}");
        assert_eq!(files_of(&manager, "example-test"), before, "{target:?}");
    }
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .expect("the secondary still serves");
    assert_eq!(zone.stopped(), Some(zone::Zone::UNLOADED));
}
