//! Tests of the refusal of a backslash at the very end of a new text of a zone file (ADR-173).

use std::path::PathBuf;

use super::super::tests::{command, manager, replace};
use super::super::{CheckedChange, CommandError, ConfigManager, Payload};

/// The `zone.toml` of `static-test`, a zone with no update rule, so a hand edit of it is taken.
const META: &str = "name = \"static.test\"\nkind = \"primary\"\n";

/// The words of the refusal, written by hand.
const REFUSAL: &str = "the file ends in a backslash that escapes nothing. Remove it if it was not \
                       meant, or write \"\" for an empty word or \\\\ for a backslash";

/// The records of `static-test`, four lines, with `extra` after them.
fn records(extra: &str) -> String {
    format!(
        "$TTL 300\n\
         @  IN SOA ns.static.test. admin.static.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.static.test.\n\
         ns IN A   192.0.2.1\n{extra}"
    )
}

/// The path of the file `name` of `static-test` in the config root.
fn zone_file(name: &str) -> String {
    format!("zones/static-test/{name}")
}

fn create(name: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: PathBuf::from(zone_file(name)),
        content: content.to_owned(),
    }
}

/// Assert that `refused` refuses a new text of the file `name` of `static-test` at line `line`.
fn refused_at<T: std::fmt::Debug>(
    manager: &ConfigManager,
    refused: Result<T, CommandError>,
    name: &str,
    line: usize,
) {
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("a refusal of the backslash at the end of {name}: {refused:?}");
    };
    assert_eq!(error.file, manager.roots.config.path.join(zone_file(name)));
    assert_eq!(error.line, Some(line));
    assert_eq!(error.problem, REFUSAL);
}

/// A first boot of a config root that holds `zone.toml` and the files `files` of `static-test`, as
/// a start adopts it. An adoption takes text that a start already holds, so it takes such a file.
fn adopted(files: &[(&str, &str)]) -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    let zone = manager.roots.config.path.join("zones/static-test");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), META).unwrap();
    for (name, content) in files {
        std::fs::write(zone.join(name), content).unwrap();
    }
    assert_eq!(
        manager.adopt(100).unwrap(),
        Some(1),
        "the adoption takes it"
    );
    (dir, manager)
}

/// The warnings of a backslash at the end of a file of `static-test` in revision `revision`, by
/// file and line.
fn warned(manager: &ConfigManager, revision: u64) -> Vec<(String, usize)> {
    let unserved = manager.snapshot_of(revision).unwrap();
    let zone = unserved
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "static-test")
        .expect("the zone");
    zone.warnings()
        .iter()
        .filter_map(|warning| match warning {
            zone::ZoneWarning::DanglingEscape { file, line, .. } => Some((file.clone(), *line)),
            _ => None,
        })
        .collect()
}

/// A command that writes a `.zone` file whose text ends in a backslash that escapes nothing is
/// refused, with the file and the line, in a batch and alone. A file that no `$INCLUDE` reads is
/// a new text too (BSP-001). Two backslashes are one escaped backslash, and pass.
#[test]
fn a_written_zone_file_that_ends_in_a_lone_backslash_is_refused() {
    let (_dir, manager) = manager();
    let made = |text: &str| {
        Payload::Batch(vec![
            create("zone.toml", META),
            create("records.zone", text),
        ])
    };
    let refused = manager.submit(command("made", made(&records("note IN TXT a\\"))), 100);
    refused_at(&manager, refused, "records.zone", 5);
    assert_eq!(
        manager.generations.current().unwrap(),
        None,
        "nothing applied"
    );
    manager
        .submit(command("made-2", made(&records("note IN TXT a\\\\"))), 110)
        .expect("an escaped backslash");

    let spare = |name: &str, text: &str| command(name, create("spare.zone", text));
    let unread = manager.submit(spare("spare", "spare IN A 192.0.2.8\\"), 120);
    refused_at(&manager, unread, "spare.zone", 1);
    // An error before the end hides nothing, on the same line or on a line above it (review
    // RBS-001).
    for (name, text, line) in [
        ("spare-open", "spare IN TXT ( a\\", 1),
        (
            "spare-quote",
            "bad IN TXT \"open\nspare IN A 192.0.2.8\\",
            2,
        ),
    ] {
        let refused = manager.submit(spare(name, text), 125);
        refused_at(&manager, refused, "spare.zone", line);
    }
    manager
        .submit(spare("spare-2", "spare IN A 192.0.2.8\n"), 130)
        .expect("a file that no line reads, with no backslash at its end");
}

/// The watcher sends a file that an editor wrote into the config root as a command. So a new text
/// that ends in such a backslash is refused with the file and the line, with an earlier error of
/// the text or without one, and what ran keeps running (review RBS-001).
#[test]
fn the_watcher_refuses_such_a_file_of_the_config_root() {
    let (_dir, manager) = adopted(&[("records.zone", &records(""))]);
    let manager = std::sync::Arc::new(manager);
    let reconciler = crate::watcher::Reconciler::new(std::sync::Arc::clone(&manager));
    let spare = manager.roots.config.path.join(zone_file("spare.zone"));
    std::fs::write(&spare, "bad IN TXT \"open\nspare IN A 192.0.2.8\\").unwrap();
    let done = reconciler.reconcile(200).unwrap();
    assert_eq!(done.refused.len(), 1, "{done:?}");
    let said = format!("{}, line 2: {REFUSAL}", spare.display());
    assert_eq!(done.refused[0].1, said, "{done:?}");
    assert_eq!(manager.generations.current().unwrap(), Some(1));
    std::fs::write(&spare, "spare IN A 192.0.2.8\n").unwrap();
    let done = reconciler.reconcile(210).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(done.applied.len(), 1, "the mended file: {done:?}");
}

/// The same text again is refused, and is no answer of no change: a save without a key, a save
/// against a base with the test of no change, and the dry run with that test and without it
/// (BSP-002). The control is `zone.toml` with its own text, which is no change.
#[test]
fn the_same_text_again_is_refused_and_not_unchanged() {
    let ended = records("note IN TXT a\\");
    let (_dir, manager) = adopted(&[("records.zone", &ended)]);
    assert_eq!(warned(&manager, 1), [(String::from("records.zone"), 5)]);
    let same = |name: &str| command(name, replace(&zone_file("records.zone"), &ended));

    let saved = manager.submit_if_changed(same("same-1"), 200);
    refused_at(&manager, saved, "records.zone", 5);
    let based = manager.submit_on(same("same-2"), 1, true, 200);
    refused_at(&manager, based, "records.zone", 5);
    let dry = manager.check(&same("same-3"), true, 200).outcome;
    refused_at(&manager, dry, "records.zone", 5);
    let keyed = manager.check(&same("same-4"), false, 200).outcome;
    refused_at(&manager, keyed, "records.zone", 5);
    assert_eq!(manager.generations.current().unwrap(), Some(1));

    let meta = |name: &str| command(name, replace(&zone_file("zone.toml"), META));
    assert!(matches!(
        manager.submit_if_changed(meta("meta-1"), 210),
        Err(CommandError::AlreadyApplied(applied)) if applied.revision == 1
    ));
    assert!(matches!(
        manager.check(&meta("meta-2"), true, 210).outcome,
        Ok(CheckedChange::Unchanged { revision: 1 })
    ));
}

/// The `records.zone` of a static stub is a `.zone` file, and a new text of it is refused too.
#[test]
fn a_new_text_of_a_static_stub_is_refused() {
    let (_dir, manager) = manager();
    let stub = |records: String| {
        Payload::Batch(vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/lab/zone.toml"),
                content: String::from("name = \"lab.example\"\nkind = \"stub\"\n"),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/lab/records.zone"),
                content: records,
            },
        ])
    };
    let text = "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9";
    let refused = manager.submit(command("stub", stub(format!("{text}\\"))), 100);
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("a refusal of the stub: {refused:?}");
    };
    let path = manager.roots.config.path.join("zones/lab/records.zone");
    assert_eq!(error.file, path);
    assert_eq!((error.line, error.problem.as_str()), (Some(2), REFUSAL));
    manager
        .submit(command("stub-2", stub(format!("{text}\n"))), 110)
        .expect("a stub with a line end");
}

/// A thaw takes the files of a frozen zone from the config root, and a new text of its
/// `records.zone` that ends in such a backslash is refused, with the file and the line (BSP-001).
/// The same thaw of a text with a line end at its end passes.
#[test]
fn a_thaw_that_writes_such_a_file_is_refused() {
    let (dir, manager, _live) = crate::command::updates::tests::serving();
    let zone = zone::ZoneId::new("example-test").unwrap();
    let origin = || tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let frozen = match manager
        .freeze(&zone, super::super::tests::id("freeze"), origin(), 300)
        .unwrap()
    {
        super::super::Freeze::Made(frozen) => frozen,
        other => panic!("a freeze is made: {other:?}"),
    };
    let at = |extra: &str| {
        let serial = frozen.serial + 1;
        format!(
            "$TTL 300\n\
             @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.example.test.\n\
             ns IN A   192.0.2.1\n{extra}"
        )
    };
    let path = dir.path().join("config/zones/example-test/records.zone");
    let thaw = |name: &str| {
        manager.thaw(
            &zone,
            super::super::tests::id(name),
            origin(),
            400,
            crate::ThawSerial::AsWritten,
        )
    };
    std::fs::write(&path, at("note IN TXT a\\")).unwrap();
    let Err(CommandError::Invalid(error)) = thaw("thaw-1") else {
        panic!("a refusal of the thaw");
    };
    assert_eq!(error.file, path);
    assert_eq!((error.line, error.problem.as_str()), (Some(5), REFUSAL));
    std::fs::write(&path, at("note IN TXT a\n")).unwrap();
    thaw("thaw-2").expect("the thaw of a text with a line end");
}
