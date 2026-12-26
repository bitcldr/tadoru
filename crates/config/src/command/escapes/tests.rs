//! Tests of the check of the escapes of a new text of a zone file: a backslash at the very end
//! that escapes nothing, and a backslash right before a CRLF line end.

use std::path::{Path, PathBuf};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use super::super::tests::{command, manager, replace, roots_of};
use super::super::{
    CRASH_BEFORE, CheckedChange, CommandError, ConfigManager, CrashBefore, Payload,
};
use super::{PARENT_READS, check_escapes_again, uncheck_escapes};

/// The `zone.toml` of `static-test`, a zone with no update rule, so a hand edit of it is taken.
const META: &str = "name = \"static.test\"\nkind = \"primary\"\n";

/// The words of the refusal, written by hand.
const REFUSAL: &str = "the file ends in a backslash that escapes nothing. Remove it if it was not \
                       meant, or write \"\" for an empty word or \\\\ for a backslash";

/// The words of the refusal of a backslash right before a CRLF line end, which a backslash before
/// an LF line end gets too, written by hand.
const CRLF_REFUSAL: &str = "a backslash escapes the end of the line";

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
    refused_with(manager, refused, (name, line), REFUSAL);
}

/// Assert that `refused` refuses a new text of the file `name` of `static-test` at line `line`,
/// with the words `words`.
fn refused_with<T: std::fmt::Debug>(
    manager: &ConfigManager,
    refused: Result<T, CommandError>,
    (name, line): (&str, usize),
    words: &str,
) {
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("a refusal of a backslash of {name}: {refused:?}");
    };
    assert_eq!(error.file, manager.roots.config.path.join(zone_file(name)));
    assert_eq!(error.line, Some(line));
    assert_eq!(error.problem, words);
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
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1)),
        "the adoption takes it"
    );
    (dir, manager)
}

/// The warnings of a backslash at the end of a file of `static-test` in revision `revision`, by
/// file and line.
fn warned(manager: &ConfigManager, revision: u64) -> Vec<(String, usize)> {
    let unserved = manager.snapshot_of(Revision::new(revision)).unwrap();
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

/// The warnings of a backslash right before a CRLF line end of a file of `static-test` in
/// revision `revision`, by file, first line and count.
fn warned_crlf(manager: &ConfigManager, revision: u64) -> Vec<(String, usize, usize)> {
    let unserved = manager.snapshot_of(Revision::new(revision)).unwrap();
    let zone = unserved
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "static-test")
        .expect("the zone");
    zone.warnings()
        .iter()
        .filter_map(|warning| match warning {
            zone::ZoneWarning::EscapedCrlf {
                file, line, lines, ..
            } => Some((file.clone(), *line, *lines)),
            _ => None,
        })
        .collect()
}

/// A command that writes a `.zone` file whose text ends in a backslash that escapes nothing is
/// refused, with the file and the line, in a batch and alone. A file that no `$INCLUDE` reads is a
/// new text too. Two backslashes are one escaped backslash, and pass.
#[test]
fn a_written_zone_file_that_ends_in_a_lone_backslash_is_refused() {
    let (_dir, manager) = manager();
    let made = |text: &str| {
        Payload::Batch(vec![
            create("zone.toml", META),
            create("records.zone", text),
        ])
    };
    let refused = manager.submit(
        command("made", made(&records("note IN TXT a\\"))),
        UnixSeconds::new(100),
    );
    refused_at(&manager, refused, "records.zone", 5);
    assert_eq!(
        manager.generations.current().unwrap(),
        None,
        "nothing applied"
    );
    manager
        .submit(
            command("made-2", made(&records("note IN TXT a\\\\"))),
            UnixSeconds::new(110),
        )
        .expect("an escaped backslash");

    let spare = |name: &str, text: &str| command(name, create("spare.zone", text));
    let unread = manager.submit(
        spare("spare", "spare IN A 192.0.2.8\\"),
        UnixSeconds::new(120),
    );
    refused_at(&manager, unread, "spare.zone", 1);
    // An error before the end hides nothing, on the same line or on a line above it.
    for (name, text, line) in [
        ("spare-open", "spare IN TXT ( a\\", 1),
        (
            "spare-quote",
            "bad IN TXT \"open\nspare IN A 192.0.2.8\\",
            2,
        ),
    ] {
        let refused = manager.submit(spare(name, text), UnixSeconds::new(125));
        refused_at(&manager, refused, "spare.zone", line);
    }
    manager
        .submit(
            spare("spare-2", "spare IN A 192.0.2.8\n"),
            UnixSeconds::new(130),
        )
        .expect("a file that no line reads, with no backslash at its end");
}

/// The watcher sends a file that an editor wrote into the config root as a command. So a new text
/// that ends in such a backslash is refused with the file and the line, with an earlier error of
/// the text or without one, and what ran keeps running.
#[test]
fn the_watcher_refuses_such_a_file_of_the_config_root() {
    let (_dir, manager) = adopted(&[("records.zone", &records(""))]);
    let manager = std::sync::Arc::new(manager);
    let reconciler = crate::watcher::Reconciler::new(std::sync::Arc::clone(&manager));
    let spare = manager.roots.config.path.join(zone_file("spare.zone"));
    std::fs::write(&spare, "bad IN TXT \"open\nspare IN A 192.0.2.8\\").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.refused.len(), 1, "{done:?}");
    let said = format!("{}, line 2: {REFUSAL}", spare.display());
    assert_eq!(done.refused[0].1, said, "{done:?}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(1))
    );
    std::fs::write(&spare, "spare IN A 192.0.2.8\n").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(210)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(done.applied.len(), 1, "the mended file: {done:?}");
}

/// The same text again is refused, and is no answer of no change: a save without a key, a save
/// against a base with the test of no change, and the dry run with that test and without it. The
/// control is `zone.toml` with its own text, which is no change.
#[test]
fn the_same_text_again_is_refused_and_not_unchanged() {
    let ended = records("note IN TXT a\\");
    let (_dir, manager) = adopted(&[("records.zone", &ended)]);
    assert_eq!(warned(&manager, 1), [(String::from("records.zone"), 5)]);
    let same = |name: &str| command(name, replace(&zone_file("records.zone"), &ended));

    let saved = manager.submit_if_changed(same("same-1"), UnixSeconds::new(200));
    refused_at(&manager, saved, "records.zone", 5);
    let based = manager.submit_on(
        same("same-2"),
        Revision::new(1),
        true,
        UnixSeconds::new(200),
    );
    refused_at(&manager, based, "records.zone", 5);
    let dry = manager
        .check(&same("same-3"), true, UnixSeconds::new(200))
        .outcome;
    refused_at(&manager, dry, "records.zone", 5);
    let keyed = manager
        .check(&same("same-4"), false, UnixSeconds::new(200))
        .outcome;
    refused_at(&manager, keyed, "records.zone", 5);
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(1))
    );

    let meta = |name: &str| command(name, replace(&zone_file("zone.toml"), META));
    assert!(matches!(
        manager.submit_if_changed(meta("meta-1"), UnixSeconds::new(210)),
        Err(CommandError::AlreadyApplied(applied)) if applied.revision == 1
    ));
    assert!(matches!(
        manager.check(&meta("meta-2"), true, UnixSeconds::new(210)).outcome,
        Ok(CheckedChange::Unchanged { revision, .. }) if revision == 1
    ));
}

/// A file that the command does not write and that the zone already reads keeps its warning, and
/// blocks no edit of another file of the zone or of the set. A new text of that file that keeps the
/// backslash is refused.
#[test]
fn an_edit_of_a_zone_keeps_the_warning_of_a_file_that_it_does_not_write() {
    let ended = "plug IN A 192.0.2.7\nnote IN TXT a\\";
    let (_dir, manager) = adopted(&[
        ("records.zone", &records("$INCLUDE a.zone\n")),
        ("a.zone", ended),
    ]);
    let edit = replace(
        &zone_file("records.zone"),
        &records("$INCLUDE a.zone\nwww IN A 192.0.2.9\n"),
    );
    let edited = manager
        .submit(command("edit", edit), UnixSeconds::new(200))
        .expect("an edit of another file of the zone");
    assert_eq!(
        warned(&manager, edited.revision.value()),
        [(String::from("a.zone"), 2)]
    );
    let meta = format!("{META}# kept by hand\n");
    let edited = manager
        .submit(
            command("meta", replace(&zone_file("zone.toml"), &meta)),
            UnixSeconds::new(210),
        )
        .expect("an edit of zone.toml");
    assert_eq!(
        warned(&manager, edited.revision.value()),
        [(String::from("a.zone"), 2)]
    );
    let set = Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: "5".into(),
    };
    let edited = manager
        .submit(command("set", set), UnixSeconds::new(220))
        .expect("an edit of server.toml");
    assert_eq!(
        warned(&manager, edited.revision.value()),
        [(String::from("a.zone"), 2)]
    );

    let kept = format!("www2 IN A 192.0.2.10\n{ended}");
    let refused = manager.submit(
        command("kept", replace(&zone_file("a.zone"), &kept)),
        UnixSeconds::new(230),
    );
    refused_at(&manager, refused, "a.zone", 3);
}

/// A file that a written file makes the zone read for the first time is a new text, though the
/// command does not write it: a new `$INCLUDE` line reads it. The same edit with the file mended in
/// one batch passes.
#[test]
fn a_file_that_an_edit_makes_the_zone_read_is_refused() {
    let (_dir, manager) = adopted(&[
        ("records.zone", &records("")),
        ("a.zone", "note IN TXT a\\"),
    ]);
    assert_eq!(warned(&manager, 1), [], "no line reads a.zone yet");
    let included = || replace(&zone_file("records.zone"), &records("$INCLUDE a.zone\n"));
    let refused = manager.submit(command("include", included()), UnixSeconds::new(200));
    refused_at(&manager, refused, "a.zone", 1);
    let dry = manager
        .check(
            &command("include-dry", included()),
            true,
            UnixSeconds::new(200),
        )
        .outcome;
    refused_at(&manager, dry, "a.zone", 1);
    let mended = Payload::Batch(vec![
        included(),
        replace(&zone_file("a.zone"), "note IN TXT a\n"),
    ]);
    manager
        .submit(command("mended", mended), UnixSeconds::new(210))
        .expect("the include with the file mended");
}

/// An edit of a zone reads the zone of the running generation once, though three files that it does
/// not write end in such a backslash, and that reading logs nothing: the edit logs as much with the
/// check as without it. An edit that writes no `.zone` file reads none.
#[test]
fn an_edit_reads_the_running_zone_once_and_logs_nothing_of_it() {
    let includes = "$INCLUDE a.zone\n$INCLUDE b.zone\n$INCLUDE c.zone\n";
    let (_dir, manager) = adopted(&[
        ("records.zone", &records(includes)),
        ("a.zone", "a IN TXT a\\"),
        ("b.zone", "b IN TXT b\\"),
        ("c.zone", "c IN TXT c\\"),
    ]);
    assert_eq!(warned(&manager, 1).len(), 3);
    let reads = || PARENT_READS.with(std::cell::Cell::get);
    let edit = |name: &str, host: &str| {
        let text = records(&format!("{includes}{host} IN A 192.0.2.9\n"));
        command(name, replace(&zone_file("records.zone"), &text))
    };
    let warnings_of_a = |logged: &str| logged.matches("the file a.zone ends on line 1").count();

    uncheck_escapes();
    let unchecked = crate::testing::logged(|| {
        manager
            .submit(edit("edit-1", "www"), UnixSeconds::new(200))
            .expect("an edit");
    });
    check_escapes_again();
    let before = reads();
    let checked = crate::testing::logged(|| {
        manager
            .submit(edit("edit-2", "www2"), UnixSeconds::new(210))
            .expect("an edit");
    });
    assert_eq!(reads() - before, 1, "one read of the running zone");
    assert!(
        warnings_of_a(&unchecked) > 0,
        "the control logs: {unchecked}"
    );
    assert_eq!(
        warnings_of_a(&checked),
        warnings_of_a(&unchecked),
        "{checked}"
    );

    let set = Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: "5".into(),
    };
    manager
        .submit(command("set", set), UnixSeconds::new(220))
        .expect("an edit of server.toml");
    assert_eq!(reads() - before, 1, "no read for an edit of no .zone file");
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
    let refused = manager.submit(
        command("stub", stub(format!("{text}\\"))),
        UnixSeconds::new(100),
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("a refusal of the stub: {refused:?}");
    };
    let path = manager.roots.config.path.join("zones/lab/records.zone");
    assert_eq!(error.file, path);
    assert_eq!((error.line, error.problem.as_str()), (Some(2), REFUSAL));
    manager
        .submit(
            command("stub-2", stub(format!("{text}\n"))),
            UnixSeconds::new(110),
        )
        .expect("a stub with a line end");
}

/// A generation that a build before this check staged with such a file activates at the recovery of
/// a start, with the warning: a start never refuses it. The check is off while it is staged, as no
/// such check ran in that build.
#[test]
fn a_staged_generation_of_an_older_build_activates_with_the_warning() {
    let (dir, manager) = adopted(&[("records.zone", &records(""))]);
    uncheck_escapes();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    let ended = replace(&zone_file("records.zone"), &records("note IN TXT a\\"));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(command("older", ended), UnixSeconds::new(200))
    }));
    CRASH_BEFORE.with(|crash| crash.set(None));
    check_escapes_again();
    assert!(crashed.is_err(), "the crash came");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(1)),
        "staged, not active"
    );
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(300)).unwrap();
    let active = manager.generations.current().unwrap().expect("a revision");
    assert_ne!(active, 1, "the recovery activated the staged revision");
    assert_eq!(
        warned(&manager, active.value()),
        [(String::from("records.zone"), 5)]
    );
}

/// The files of an archive with such a file pass the check of a restore, as the generation that the
/// restore makes active and as a generation of its history.
#[test]
fn the_check_of_a_restore_takes_such_a_file() {
    let ended = records("note IN TXT a\\");
    let meta = zone_file("zone.toml");
    let records_path = zone_file("records.zone");
    let pairs = [
        ("node.toml", settings::ConfigFile::Node.default_text()),
        ("server.toml", settings::ConfigFile::Server.default_text()),
        (meta.as_str(), META),
        (records_path.as_str(), ended.as_str()),
    ];
    let root = Path::new("/restored");
    settings::check_set(root, &pairs).expect("the active generation of an archive");
    settings::check_set_of_history(root, &pairs).expect("a generation of its history");
}

/// A rollback to a generation that holds such a file is taken, and the zone keeps its warning. The
/// edit before it mends the file, with the same records and serial, so the rollback writes the file
/// back as it was.
#[test]
fn a_rollback_to_such_a_file_is_taken() {
    let ended = records("note IN TXT a\\");
    let (_dir, manager) = adopted(&[("records.zone", &ended)]);
    let mend = replace(&zone_file("records.zone"), &records("note IN TXT a\n"));
    manager
        .submit(command("mend", mend), UnixSeconds::new(200))
        .expect("the mended file");
    let back = manager
        .submit(
            command(
                "back",
                Payload::Rollback {
                    to: Revision::new(1),
                },
            ),
            UnixSeconds::new(210),
        )
        .expect("a rollback to the first revision");
    assert_eq!(
        warned(&manager, back.revision.value()),
        [(String::from("records.zone"), 5)]
    );
    let files = manager.files_of(back.revision).unwrap();
    let path = PathBuf::from(zone_file("records.zone"));
    assert_eq!(files[&path].0, ended.as_bytes());
}

/// A freeze checkpoints a zone only where updates sit past the base of its journal. With one, the
/// checkpoint writes a backslash right before a CRLF line end as `\013` in place, and the warning
/// goes. With none, the freeze writes no file, so the backslash and its warning stay. The zone is
/// made with the check off, as a build before the check made it.
#[test]
fn a_freeze_writes_a_backslash_before_a_crlf_line_end_only_where_it_checkpoints() {
    let zone = zone::ZoneId::new("example-test").unwrap();
    let origin = || tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    for updated in [false, true] {
        let (dir, manager) = manager();
        let live = std::sync::Arc::new(settings::live::Live::starting());
        let manager = manager.with_live(std::sync::Arc::clone(&live));
        let escaped = format!("{}note IN TXT a\\\r\n", super::super::tests::ZONE_RECORDS);
        let made = Payload::Batch(vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/example-test/zone.toml"),
                content: super::super::tests::ZONE_META.to_owned(),
            },
            Payload::CreateFile {
                path: PathBuf::from("zones/example-test/records.zone"),
                content: escaped.clone(),
            },
        ]);
        uncheck_escapes();
        let made = manager.submit(command("add-zone", made), UnixSeconds::new(100));
        check_escapes_again();
        made.expect("the zone, as an older build made it");
        if updated {
            let update = crate::command::journal::updates::tests::command(
                "u1",
                crate::command::journal::updates::tests::add_host(),
            );
            manager
                .zones()
                .submit_update(update, UnixSeconds::new(200))
                .expect("an update");
        }
        match manager
            .zones()
            .freeze(
                &zone,
                super::super::tests::id("freeze"),
                (
                    origin(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .unwrap()
        {
            super::super::Freeze::Made(_) => {}
            other => panic!("a freeze is made: {other:?}"),
        }
        let path = dir.path().join("config/zones/example-test/records.zone");
        let written = std::fs::read_to_string(&path).unwrap();
        let current = manager.generations.current().unwrap().expect("a revision");
        let warned = manager
            .snapshot_of(current)
            .unwrap()
            .zones
            .iter()
            .find(|held| held.id() == &zone)
            .expect("the zone")
            .warnings()
            .iter()
            .any(|warning| matches!(warning, zone::ZoneWarning::EscapedCrlf { .. }));
        if updated {
            assert!(written.contains("note IN TXT a\\013\r\n"), "{written:?}");
            assert!(!warned, "the checkpoint takes the warning away");
        } else {
            assert_eq!(written, escaped, "a freeze with no update writes no file");
            assert!(warned, "the warning stays");
        }
    }
}

/// `check_file`, which `tadoru config apply` runs before its test of no change, refuses such a
/// text of a `.zone` file of a zone, by its path, and leaves every other file to its own rules.
#[test]
fn check_file_refuses_such_a_text_of_a_zone_file() {
    for name in ["records.zone", "a.zone"] {
        let path = PathBuf::from(zone_file(name));
        let error = settings::check_file(&path, "note IN TXT a\\").expect_err("such a text");
        assert_eq!((&error.file, error.line), (&path, Some(1)));
        assert_eq!(error.problem, REFUSAL);
        settings::check_file(&path, "note IN TXT a\\\\").expect("an escaped backslash");
    }
    settings::check_file(Path::new(&zone_file("zone.toml")), META).expect("a zone.toml");
    settings::check_file(Path::new("notes/a.zone"), "note IN TXT a\\").expect("no file of a zone");
}

/// A thaw takes the files of a frozen zone from the config root, and a new text of its
/// `records.zone` that ends in such a backslash is refused, with the file and the line. The same
/// thaw of a text with a line end at its end passes.
#[test]
fn a_thaw_that_writes_such_a_file_is_refused() {
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    let zone = zone::ZoneId::new("example-test").unwrap();
    let origin = || tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let frozen = match manager
        .zones()
        .freeze(
            &zone,
            super::super::tests::id("freeze"),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    {
        super::super::Freeze::Made(frozen) => frozen,
        other => panic!("a freeze is made: {other:?}"),
    };
    let at = |extra: &str| {
        let serial = frozen.serial.plus(1);
        format!(
            "$TTL 300\n\
             @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.example.test.\n\
             ns IN A   192.0.2.1\n{extra}"
        )
    };
    let path = dir.path().join("config/zones/example-test/records.zone");
    let thaw = |name: &str| {
        manager.zones().thaw(
            &zone,
            super::super::tests::id(name),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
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

/// A thaw that moves the serial writes it into the text of `records.zone`, which a text that ends
/// in such a backslash cannot take. The thaw names the backslash, with the file and the line, and
/// not an `$INCLUDE` line. The same thaw of a text with a line end at its end moves the serial.
#[test]
fn a_thaw_that_moves_a_serial_names_such_a_backslash() {
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    let zone = zone::ZoneId::new("example-test").unwrap();
    let origin = || tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let frozen = match manager
        .zones()
        .freeze(
            &zone,
            super::super::tests::id("freeze"),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    {
        super::super::Freeze::Made(frozen) => frozen,
        other => panic!("a freeze is made: {other:?}"),
    };
    let at = |extra: &str| {
        let serial = frozen.serial;
        format!(
            "$TTL 300\n\
             @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.example.test.\n\
             ns IN A   192.0.2.1\n{extra}"
        )
    };
    let path = dir.path().join("config/zones/example-test/records.zone");
    let thaw = |name: &str| {
        manager.zones().thaw(
            &zone,
            super::super::tests::id(name),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
    };
    std::fs::write(&path, at("note IN TXT a\\")).unwrap();
    let Err(CommandError::Invalid(error)) = thaw("thaw-1") else {
        panic!("a refusal of the thaw");
    };
    assert_eq!(error.file, path);
    assert_eq!((error.line, error.problem.as_str()), (Some(5), REFUSAL));
    std::fs::write(&path, at("note IN TXT a\n")).unwrap();
    thaw("thaw-2").expect("the thaw moves the serial of a text with a line end");
}

/// A command that writes a `.zone` file with a backslash right before a CRLF line end is refused at
/// the first such line, with the words of a backslash before an LF line end, in a batch, in a file
/// that no `$INCLUDE` reads, and where an error comes before it. An escaped
/// backslash and `\013` pass.
#[test]
fn a_written_zone_file_with_a_backslash_before_a_crlf_line_end_is_refused() {
    let (_dir, manager) = manager();
    let made = |text: &str| {
        Payload::Batch(vec![
            create("zone.toml", META),
            create("records.zone", text),
        ])
    };
    let text = records("note IN TXT a\\\r\nmore IN TXT b\\\r\n");
    let refused = manager.submit(command("made", made(&text)), UnixSeconds::new(100));
    refused_with(&manager, refused, ("records.zone", 5), CRLF_REFUSAL);
    // A file that the zone reads, with the CRLF case on line 5 and an LF case on line 6. The reader
    // takes line 5 with a warning and refuses line 6, so the check comes first and names line 5.
    let both = records("note IN TXT a\\\r\nmore IN TXT b\\\n");
    let refused = manager.submit(command("made-both", made(&both)), UnixSeconds::new(105));
    refused_with(&manager, refused, ("records.zone", 5), CRLF_REFUSAL);
    assert_eq!(manager.generations.current().unwrap(), None);
    manager
        .submit(
            command("made-2", made(&records("note IN TXT a\\\\\r\n"))),
            UnixSeconds::new(110),
        )
        .expect("an escaped backslash");

    let spare = |name: &str, text: &str| command(name, create("spare.zone", text));
    for (name, text, line) in [
        ("spare", "spare IN TXT a\\\r\nmore IN A 192.0.2.8\n", 1),
        (
            "spare-quote",
            "bad IN TXT \"open\r\nspare IN TXT a\\\r\n",
            2,
        ),
        // A file that no line reads is held to a backslash before an LF too, and the first line of
        // either line end is named.
        ("spare-lf", "spare IN TXT a\\\nmore IN A 192.0.2.8\n", 1),
        (
            "spare-both",
            "ok IN A 192.0.2.8\nspare IN TXT a\\\nmore IN TXT b\\\r\n",
            2,
        ),
        ("spare-both-2", "spare IN TXT a\\\r\nmore IN TXT b\\\n", 1),
    ] {
        let refused = manager.submit(spare(name, text), UnixSeconds::new(120));
        refused_with(&manager, refused, ("spare.zone", line), CRLF_REFUSAL);
    }
    manager
        .submit(
            spare("spare-2", "spare IN TXT a\\013\r\n"),
            UnixSeconds::new(130),
        )
        .expect("the CR written as a decimal escape");
}

/// The same text with such a backslash again is refused, and is no answer of no change, by each
/// shortcut: a save without a key, a save against a base, and the dry run with the test of no
/// change and without it.
#[test]
fn the_same_text_with_a_backslash_before_a_crlf_line_end_is_refused_again() {
    let escaped = records("note IN TXT a\\\r\n");
    let (_dir, manager) = adopted(&[("records.zone", &escaped)]);
    assert_eq!(
        warned_crlf(&manager, 1),
        [(String::from("records.zone"), 5, 1)]
    );
    let same = |name: &str| command(name, replace(&zone_file("records.zone"), &escaped));
    let at = ("records.zone", 5);
    let saved = manager.submit_if_changed(same("same-1"), UnixSeconds::new(200));
    refused_with(&manager, saved, at, CRLF_REFUSAL);
    let based = manager.submit_on(
        same("same-2"),
        Revision::new(1),
        true,
        UnixSeconds::new(200),
    );
    refused_with(&manager, based, at, CRLF_REFUSAL);
    let dry = manager
        .check(&same("same-3"), true, UnixSeconds::new(200))
        .outcome;
    refused_with(&manager, dry, at, CRLF_REFUSAL);
    let keyed = manager
        .check(&same("same-4"), false, UnixSeconds::new(200))
        .outcome;
    refused_with(&manager, keyed, at, CRLF_REFUSAL);
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A file with such a backslash that the zone already reads and that the command does not write
/// keeps its warning, and blocks no edit of another file. A new text of it that keeps the backslash
/// is refused. A file with one that a new `$INCLUDE` line makes the zone read is a new text, and is
/// refused, by the save and by the dry run; the same edit with the file mended in one batch passes.
#[test]
fn a_file_with_a_backslash_before_a_crlf_line_end_is_old_where_it_runs_and_new_where_it_is_included()
 {
    let escaped = "plug IN A 192.0.2.7\r\nnote IN TXT a\\\r\n";
    let (_dir, manager) = adopted(&[
        ("records.zone", &records("$INCLUDE a.zone\n")),
        ("a.zone", escaped),
        ("b.zone", "spare IN TXT b\\\r\n"),
    ]);
    let edit = replace(
        &zone_file("records.zone"),
        &records("$INCLUDE a.zone\nwww IN A 192.0.2.9\n"),
    );
    let edited = manager
        .submit(command("edit", edit), UnixSeconds::new(200))
        .expect("an edit of another file of the zone");
    assert_eq!(
        warned_crlf(&manager, edited.revision.value()),
        [(String::from("a.zone"), 2, 1)]
    );
    let kept = format!("www2 IN A 192.0.2.10\r\n{escaped}");
    let refused = manager.submit(
        command("kept", replace(&zone_file("a.zone"), &kept)),
        UnixSeconds::new(210),
    );
    refused_with(&manager, refused, ("a.zone", 3), CRLF_REFUSAL);

    let included = || {
        replace(
            &zone_file("records.zone"),
            &records("$INCLUDE a.zone\n$INCLUDE b.zone\n"),
        )
    };
    let refused = manager.submit(command("include", included()), UnixSeconds::new(220));
    refused_with(&manager, refused, ("b.zone", 1), CRLF_REFUSAL);
    let dry = manager
        .check(
            &command("include-dry", included()),
            true,
            UnixSeconds::new(220),
        )
        .outcome;
    refused_with(&manager, dry, ("b.zone", 1), CRLF_REFUSAL);
    let mended = Payload::Batch(vec![
        included(),
        replace(&zone_file("b.zone"), "spare IN TXT b\\013\r\n"),
    ]);
    manager
        .submit(command("mended", mended), UnixSeconds::new(230))
        .expect("the include with the file mended");
}

/// A generation that a build before this check staged with such a backslash activates at the
/// recovery of a start, with the warning; the check of a restore takes the files of an archive with
/// one; and a rollback to it is taken, with the warning.
#[test]
fn a_file_with_a_backslash_before_a_crlf_line_end_loads_where_it_runs() {
    let escaped = records("note IN TXT a\\\r\n");
    let (dir, manager) = adopted(&[("records.zone", &records(""))]);
    uncheck_escapes();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    let older = replace(&zone_file("records.zone"), &escaped);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(command("older", older), UnixSeconds::new(200))
    }));
    CRASH_BEFORE.with(|crash| crash.set(None));
    check_escapes_again();
    assert!(crashed.is_err(), "the crash came");
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(300)).unwrap();
    let active = manager.generations.current().unwrap().expect("a revision");
    assert_ne!(active, 1, "the recovery activated the staged revision");
    assert_eq!(
        warned_crlf(&manager, active.value()),
        [(String::from("records.zone"), 5, 1)]
    );
    let mend = replace(
        &zone_file("records.zone"),
        &records("note IN TXT a\\013\r\n"),
    );
    manager
        .submit(command("mend", mend), UnixSeconds::new(400))
        .expect("the mended file");
    let back = manager
        .submit(
            command("back", Payload::Rollback { to: active }),
            UnixSeconds::new(410),
        )
        .expect("a rollback to such a file");
    assert_eq!(
        warned_crlf(&manager, back.revision.value()),
        [(String::from("records.zone"), 5, 1)]
    );

    let meta = zone_file("zone.toml");
    let records_path = zone_file("records.zone");
    let pairs = [
        ("node.toml", settings::ConfigFile::Node.default_text()),
        ("server.toml", settings::ConfigFile::Server.default_text()),
        (meta.as_str(), META),
        (records_path.as_str(), escaped.as_str()),
    ];
    let root = Path::new("/restored");
    settings::check_set(root, &pairs).expect("the active generation of an archive");
    settings::check_set_of_history(root, &pairs).expect("a generation of its history");
}

/// `check_file`, which `tadoru config apply` runs before its test of no change, refuses such a
/// text of a `.zone` file of a zone, and the import refuses it as a line that does not read.
#[test]
fn check_file_and_the_import_refuse_a_backslash_before_a_crlf_line_end() {
    for name in ["records.zone", "a.zone"] {
        let path = PathBuf::from(zone_file(name));
        let error = settings::check_file(&path, "note IN TXT a\\\r\n").expect_err("such a text");
        assert_eq!((&error.file, error.line), (&path, Some(1)));
        assert_eq!(error.problem, CRLF_REFUSAL);
        settings::check_file(&path, "note IN TXT a\\013\r\n").expect("a decimal escape");
        // The first line of either line end, in order.
        let both = "a IN TXT b\\\nc IN TXT d\\\r\n";
        let error = settings::check_file(&path, both).expect_err("both line ends");
        assert_eq!(
            (error.line, error.problem.as_str()),
            (Some(1), CRLF_REFUSAL)
        );
    }
    let id = zone::ZoneId::new("static-test").unwrap();
    let apex = dns_proto::Name::from_text("static.test").unwrap();
    let escaped = records("note IN TXT a\\\r\n");
    assert!(
        zone::Zone::read(id.clone(), apex.clone(), &escaped).is_ok(),
        "it loads"
    );
    assert_eq!(
        crate::zone_import::checked(&id, apex.clone(), &escaped),
        Err(crate::zone_import::ImportRefused::Line {
            line: 5,
            problem: String::from(CRLF_REFUSAL),
        })
    );
    // The CRLF case on line 5 and an LF case on line 6: the import names line 5, before the reader
    // refuses line 6.
    let both = records("note IN TXT a\\\r\nmore IN TXT b\\\n");
    assert_eq!(
        crate::zone_import::checked(&id, apex, &both),
        Err(crate::zone_import::ImportRefused::Line {
            line: 5,
            problem: String::from(CRLF_REFUSAL),
        })
    );
}

/// A thaw that writes such a backslash into `records.zone` is refused at its line, without the bump
/// and with it: the bump writes such a backslash as `\013`, so the thaw checks the files of the
/// operator before it. The same thaw with `\013` moves the serial with the bump, and the file keeps
/// its comment and its CR.
#[test]
fn a_thaw_refuses_a_backslash_before_a_crlf_line_end_with_the_bump_or_without() {
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    let zone = zone::ZoneId::new("example-test").unwrap();
    let origin = || tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let frozen = match manager
        .zones()
        .freeze(
            &zone,
            super::super::tests::id("freeze"),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    {
        super::super::Freeze::Made(frozen) => frozen,
        other => panic!("a freeze is made: {other:?}"),
    };
    let at = |serial: u32, extra: &str| {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.example.test.\n\
             ns IN A   192.0.2.1\n; kept by hand\r\n{extra}"
        )
    };
    let path = dir.path().join("config/zones/example-test/records.zone");
    let thaw = |name: &str, serial| {
        manager.zones().thaw(
            &zone,
            super::super::tests::id(name),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            serial,
        )
    };
    for (name, serial, how) in [
        ("thaw-1", frozen.serial, crate::ThawSerial::Bump),
        (
            "thaw-2",
            frozen.serial.plus(1),
            crate::ThawSerial::AsWritten,
        ),
    ] {
        std::fs::write(&path, at(serial.value(), "note IN TXT a\\\r\n")).unwrap();
        let Err(CommandError::Invalid(error)) = thaw(name, how) else {
            panic!("a refusal of the thaw {name}");
        };
        assert_eq!(error.file, path);
        assert_eq!(
            (error.line, error.problem.as_str()),
            (Some(6), CRLF_REFUSAL),
            "{name}"
        );
    }
    std::fs::write(&path, at(frozen.serial.value(), "note IN TXT a\\013\r\n")).unwrap();
    thaw("thaw-3", crate::ThawSerial::Bump).expect("the thaw moves the serial");
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(
        written.contains("; kept by hand\r\nnote IN TXT a\\013\r\n"),
        "{written:?}"
    );
    assert!(
        !written.contains(&format!("( {} 3600", frozen.serial)),
        "{written:?}"
    );
}
