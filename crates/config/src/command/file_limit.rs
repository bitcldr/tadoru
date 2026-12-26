//! The count of a new set and the record of a generation agree with what the ledger holds. A new
//! set holds [`MAX_FILES`], a set that a build before it left with more keeps its count or shrinks,
//! and a record past `state::MAX_GENERATION_BYTES` is refused before the stage, by a dry run and a
//! save alike.
//!
//! Each file of a stage is flushed to the disk, so a set of thousands takes minutes. The tests of
//! the room of a larger set run at a count of [`SMALL`] that the test gives, and a set of 125
//! files stands for the 2,500 of an older build. A new set at the real count, an older set at the
//! start and one in the recovery stay at 2,000 and 2,500 files: the start and the recovery read
//! the count of a recorded set, which no small count can stand for.

use std::path::{Path, PathBuf};
use tadoru_core::Revision;

use dns_proto::Serial;

use super::tests::{command, manager, roots_of};
use super::*;
use crate::generation::{
    JournalMark, Marks, MoveRecord, ThawRecord, ZoneMarks, admit_record, manifest_of, record_bound,
};

/// The path of a note of a test. A list file that no source names, which the server carries and
/// does not read: a stage links it to the file of the generation before it rather than copy it, so
/// a generation of thousands of them costs no write of each.
fn note(prefix: &str, at: usize) -> PathBuf {
    PathBuf::from(format!("blocklists/{prefix}{at:05}.txt"))
}

/// Each note from `from` to `to`, made by one command.
fn notes(prefix: &str, from: usize, to: usize) -> Payload {
    Payload::Batch(
        (from..to)
            .map(|at| Payload::CreateFile {
                path: note(prefix, at),
                content: "x\n".into(),
            })
            .collect(),
    )
}

/// The count of files that the running generation of `manager` records.
fn running_count(manager: &ConfigManager) -> usize {
    let revision = manager
        .generations
        .current()
        .unwrap()
        .expect("a revision runs");
    manager
        .recorded_generation(revision)
        .unwrap()
        .expect("its record reads")
        .manifest
        .len()
}

/// Make the running set of `manager` hold `total` files with notes, as a build before the file
/// limit could, and give its revision.
fn older_set_of(manager: &ConfigManager, total: usize, prefix: &str) -> u64 {
    admit_any_count_for_tests(true);
    if manager.generations.current().unwrap().is_none() {
        manager
            .submit(
                command(&format!("{prefix}-first"), notes(prefix, 0, 1)),
                UnixSeconds::new(100),
            )
            .unwrap();
    }
    let have = running_count(manager);
    let applied = manager
        .submit(
            command(
                &format!("{prefix}-older"),
                notes(prefix, 1, 1 + total - have),
            ),
            UnixSeconds::new(110),
        )
        .unwrap();
    admit_any_count_for_tests(false);
    assert_eq!(running_count(manager), total);
    applied.revision.value()
}

/// The count of a new set that a test of the room of a larger set gives, in place of
/// [`MAX_FILES`].
const SMALL: usize = 100;

/// The count of [`SMALL`] on this thread while this is held, and the real count again after.
struct SmallLimit;

impl SmallLimit {
    fn set() -> Self {
        limit_files_for_tests(Some(SMALL));
        Self
    }
}

impl Drop for SmallLimit {
    fn drop(&mut self) {
        limit_files_for_tests(None);
    }
}

/// The real count holds where no test gives one, and a count that a test gives holds on its
/// thread alone until it goes. Break: `MAX_FILES` at 2,001, or the count of the test left in
/// place.
#[test]
fn the_count_of_a_new_set_is_2000_where_no_test_gives_one() {
    assert_eq!(MAX_FILES, 2_000);
    assert_eq!(hooks::max_files(), MAX_FILES);
    {
        let _small = SmallLimit::set();
        assert_eq!(hooks::max_files(), SMALL);
        let elsewhere = std::thread::spawn(hooks::max_files).join().unwrap();
        assert_eq!(elsewhere, MAX_FILES, "another thread keeps the real count");
    }
    assert_eq!(hooks::max_files(), MAX_FILES);
}

/// The lines of `lines` where code, not a comment, names `MAX_FILES` itself, not `MAX_FILES_READ`
/// nor the count of a list of changes, each with its number from 1.
fn reads_of_the_count<'a>(lines: impl Iterator<Item = (usize, &'a str)>) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (number, line) in lines {
        let code = line.split("//").next().unwrap_or_default();
        let mut rest = code;
        while let Some(at) = rest.find("MAX_FILES") {
            let after = &rest[at + "MAX_FILES".len()..];
            let named = !after.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                && !rest[..at].ends_with("Changes::");
            if named {
                found.push((number, line.trim().to_owned()));
            }
            rest = after;
        }
    }
    found
}

/// Each `.rs` file under `dir`, with its text.
fn sources_under(dir: &Path, into: &mut Vec<(PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources_under(&path, into);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            into.push((path, text));
        }
    }
}

/// Whether the inside of a `cfg`, such as `test` or `all(test, unix)`, holds in a test build
/// alone. A `cfg` that this does not read counts as one that holds outside a test too, so its
/// code is read.
fn needs_test(inside: &str) -> bool {
    let inside = inside.trim();
    if inside == "test" {
        return true;
    }
    let Some(parts) = inside
        .strip_prefix("all(")
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return false;
    };
    let (mut depth, mut start) = (0usize, 0);
    for (at, c) in parts.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if parts[start..at].trim() == "test" {
                    return true;
                }
                start = at + 1;
            }
            _ => {}
        }
    }
    parts[start..].trim() == "test"
}

/// The attributes above line `at` of `lines`, joined: the lines up to the end of the item before.
fn attributes_above(lines: &[&str], at: usize) -> String {
    let mut first = at;
    while first > 0 {
        let line = lines[first - 1].trim();
        if line.is_empty()
            || line.starts_with("//")
            || line.ends_with(';')
            || line.ends_with('{')
            || line.ends_with('}')
        {
            break;
        }
        first -= 1;
    }
    lines[first..at].concat()
}

/// Whether a `cfg` of `attributes` needs a test build.
fn under_test(attributes: &str) -> bool {
    let mut rest = attributes;
    while let Some(at) = rest.find("#[cfg(") {
        let after = &rest[at + "#[cfg(".len()..];
        let mut depth = 1usize;
        let end = after.char_indices().find_map(|(at, c)| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(at)
        });
        let Some(end) = end else { return false };
        if needs_test(&after[..end]) {
            return true;
        }
        rest = &after[end..];
    }
    false
}

/// The name of the module that `line` declares, and whether its body is in a file of its own.
fn declared(line: &str) -> Option<(&str, bool)> {
    let mut rest = line.trim();
    if let Some(after) = rest.strip_prefix("pub") {
        rest = match after.strip_prefix('(') {
            Some(scope) => scope.split_once(')')?.1,
            None => after,
        }
        .trim_start();
    }
    let rest = rest.strip_prefix("mod ")?;
    if let Some(name) = rest.strip_suffix(';') {
        return Some((name.trim(), true));
    }
    rest.strip_suffix('{').map(|name| (name.trim(), false))
}

/// The file of the module `name` that `parent` declares, where `attributes` are its attributes.
fn module_file(parent: &Path, name: &str, attributes: &str) -> PathBuf {
    let here = parent.parent().unwrap();
    if let Some(at) = attributes.find("#[path = \"") {
        let given = &attributes[at + "#[path = \"".len()..];
        return here.join(given.split('"').next().unwrap());
    }
    let stem = parent.file_stem().unwrap();
    let children = if ["lib", "main", "mod"].iter().any(|root| stem == *root) {
        here.to_path_buf()
    } else {
        here.join(stem)
    };
    let alone = children.join(format!("{name}.rs"));
    if alone.exists() {
        alone
    } else {
        children.join(name).join("mod.rs")
    }
}

/// The files of the modules that a test build alone compiles: each module that a `cfg` of a test
/// declares, and each module that one of them declares in turn.
fn test_files(sources: &[(PathBuf, String)]) -> std::collections::BTreeSet<PathBuf> {
    let mut tests = std::collections::BTreeSet::new();
    loop {
        let before = tests.len();
        for (path, text) in sources {
            let lines: Vec<&str> = text.lines().collect();
            let whole = tests.contains(path);
            for (at, line) in lines.iter().enumerate() {
                let Some((name, true)) = declared(line) else {
                    continue;
                };
                let attributes = attributes_above(&lines, at);
                if whole || under_test(&attributes) {
                    tests.insert(module_file(path, name, &attributes));
                }
            }
        }
        if tests.len() == before {
            return tests;
        }
    }
}

/// The lines of `text` outside each module of its own text that a test build alone compiles, each
/// with its number from 1. Such a module ends at the first `}` at the indent of its start.
fn outside_inline_tests(text: &str) -> Vec<(usize, &str)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut kept = Vec::new();
    let mut close: Option<String> = None;
    for (at, line) in lines.iter().enumerate() {
        if let Some(end) = &close {
            if *line == end.as_str() {
                close = None;
            }
            continue;
        }
        if let Some((_, false)) = declared(line)
            && under_test(&attributes_above(&lines, at))
        {
            let indent = &line[..line.len() - line.trim_start().len()];
            close = Some(format!("{indent}}}"));
            continue;
        }
        kept.push((at + 1, *line));
    }
    kept
}

/// Each check of the count of a new set reads it through `hooks::max_files`, so no check passes by
/// the count that a test gives and goes untested. The code outside the tests of `config` and of
/// the server names `MAX_FILES` in four places alone: its definition in `command.rs`, the body of
/// `max_files` in `hooks.rs` and of its fallback in `command.rs`, and the count of a list of
/// changes, a constant of its own, in `changes.rs`. Break: `admit_files` with `MAX_FILES`, or a
/// read of `super::MAX_FILES` in another file of `command`.
#[test]
fn each_check_of_the_count_reads_it_through_the_hook() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = crate_dir.parent().unwrap().parent().unwrap();
    let mut sources = Vec::new();
    sources_under(&crate_dir.join("src"), &mut sources);
    sources_under(&workspace.join("crates/settings/src"), &mut sources);
    sources_under(&workspace.join("tadoru/src"), &mut sources);
    let tests = test_files(&sources);
    for (file, test) in [
        ("crates/config/src/command/file_limit.rs", true),
        ("crates/config/src/command/tests.rs", true),
        ("tadoru/src/cli/tests/restore.rs", true),
        ("crates/config/src/command.rs", false),
        ("crates/config/src/command/hooks.rs", false),
        ("tadoru/src/cli.rs", false),
    ] {
        assert_eq!(tests.contains(&workspace.join(file)), test, "{file}");
    }
    assert!(sources.len() > 300, "the walk found the sources");
    let mut found = std::collections::BTreeMap::new();
    for (path, text) in sources.iter().filter(|(path, _)| !tests.contains(path)) {
        let reads = reads_of_the_count(outside_inline_tests(text).into_iter());
        if !reads.is_empty() {
            let name = path.strip_prefix(workspace).unwrap();
            found.insert(name.to_string_lossy().replace('\\', "/"), reads);
        }
    }
    let lines = |file: &str| -> Vec<String> {
        found
            .get(file)
            .into_iter()
            .flatten()
            .map(|(_, line)| line.clone())
            .collect()
    };
    assert_eq!(
        found.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "crates/config/src/command.rs",
            "crates/config/src/command/hooks.rs",
            "crates/settings/src/changes.rs",
        ],
        "a file outside the tests reads the count past the hook: {found:?}"
    );
    assert_eq!(
        lines("crates/config/src/command.rs"),
        ["pub const MAX_FILES: usize = 2_000;", "super::MAX_FILES"]
    );
    assert_eq!(
        lines("crates/settings/src/changes.rs"),
        ["pub const MAX_FILES: usize = 64;"]
    );
    assert_eq!(
        lines("crates/config/src/command/hooks.rs"),
        ["FILE_LIMIT.with(Cell::get).unwrap_or(super::MAX_FILES)"]
    );
    let hooks = std::fs::read_to_string(crate_dir.join("src/command/hooks.rs")).unwrap();
    let hooks: Vec<&str> = hooks.lines().collect();
    let start = hooks
        .iter()
        .position(|line| line.starts_with("pub(super) fn max_files() -> usize {"))
        .unwrap();
    let end = start + hooks[start..].iter().position(|line| *line == "}").unwrap();
    let read = found["crates/config/src/command/hooks.rs"][0].0;
    assert!(
        start < read && read <= end,
        "hooks.rs reads the count outside max_files, at line {read}"
    );
    // The fallback of a build without the hooks reads it in its own `max_files` alone.
    let applier = std::fs::read_to_string(crate_dir.join("src/command.rs")).unwrap();
    let applier: Vec<&str> = applier.lines().collect();
    let start = applier
        .iter()
        .position(|line| line.starts_with("    pub(super) fn max_files() -> usize {"))
        .unwrap();
    let read = found["crates/config/src/command.rs"][1].0;
    assert!(
        start < read && read <= start + 2,
        "command.rs reads the count outside the fallback max_files, at line {read}"
    );
}

/// The words of a refusal that must be a configuration that does not validate.
fn invalid(error: CommandError) -> String {
    match error {
        CommandError::Invalid(inner) => inner.to_string(),
        other => panic!("a refusal of the set, not {other:?}"),
    }
}

/// A start of a server that an older build left with 2,500 files builds its snapshot and opens
/// again. Break: `validate` with the count of a new set, and the snapshot is refused.
#[test]
fn an_older_set_past_the_count_still_starts() {
    let (dir, manager) = manager();
    let revision = older_set_of(&manager, 2_500, "s");
    manager
        .snapshot_of(Revision::new(revision))
        .expect("the start reads it");
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(revision))
    );
    manager
        .snapshot_of(Revision::new(revision))
        .expect("and again after a stop");
}

/// A record of 2,500 files that an older build left staged, with a stop before its flip, is
/// finished by the recovery of this build. Break: the recovery with the count of a new set.
#[test]
fn an_older_staged_record_past_the_count_is_finished() {
    let (dir, manager) = manager();
    older_set_of(&manager, 1_000, "r");
    admit_any_count_for_tests(true);
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            command("r-crash", notes("r", 1_000, 2_500)),
            UnixSeconds::new(120),
        )
    }));
    CRASH_BEFORE.with(|crash| crash.set(None));
    admit_any_count_for_tests(false);
    assert!(crashed.is_err(), "the crash came");
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.finished.len(), 1, "{recovered:?}");
    assert_eq!(running_count(&manager), 2_500);
}

/// A new set holds `MAX_FILES` files and no more, in a save and in its dry run.
#[test]
fn a_new_set_holds_the_count_and_no_more() {
    let (_dir, manager) = manager();
    manager
        .submit(command("first", notes("a", 0, 1)), UnixSeconds::new(100))
        .unwrap();
    let have = running_count(&manager);
    manager
        .submit(
            command("full", notes("a", 1, 1 + MAX_FILES - have)),
            UnixSeconds::new(110),
        )
        .unwrap();
    assert_eq!(running_count(&manager), MAX_FILES);

    let one_more = command("one-more", notes("b", 0, 1));
    let words = "would hold 2001 files, and a configuration holds 2000 at most";
    let checked = manager
        .check(&one_more, false, UnixSeconds::new(120))
        .outcome
        .unwrap_err();
    assert!(invalid(checked).ends_with(words));
    let saved = manager.submit(one_more, UnixSeconds::new(120)).unwrap_err();
    assert!(invalid(saved).ends_with(words));
    assert_eq!(running_count(&manager), MAX_FILES);
}

/// A server that an older build left with more files than the count keeps its count: at the count
/// of [`SMALL`], with 125 files, an edit by hand and a checkpoint of a zone pass, and a growth to
/// 126 is refused. A pass of the watcher that removes five notes takes each one out with a command
/// of its own, and a change that removes 20 more brings the set down to the count, each step under
/// the bound of its record. `record_bound` of the
/// parts of each record is never below the record that the ledger holds, and at most 32 bytes past
/// it. Then the count of a new set holds again. Break: no room for a larger set that keeps its
/// count or shrinks, and the edit, the checkpoint and the first deletion are refused. Break: the
/// nonce of the bound at its shortest, and the bound falls below a record.
#[test]
fn an_older_set_keeps_its_count_or_shrinks_and_never_grows() {
    let _small = SmallLimit::set();
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    older_set_of(&manager, 125, "k");

    manager
        .submit(
            command(
                "edit",
                super::tests::replace("blocklists/k00001.txt", "y\n"),
            ),
            UnixSeconds::new(200),
        )
        .expect("an edit keeps the count");
    manager
        .zones()
        .submit_update(
            crate::command::journal::updates::tests::command(
                "u1",
                crate::command::journal::updates::tests::add("h1", 1),
            ),
            UnixSeconds::new(210),
        )
        .unwrap();
    match manager.zones().checkpoint(
        &zone::ZoneId::new("example-test").unwrap(),
        (
            super::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(220),
    ) {
        Ok(Checkpointed::Made(_)) => {}
        other => panic!("a checkpoint is made at 125 files: {other:?}"),
    }
    assert_eq!(running_count(&manager), 125);

    let grown = manager
        .submit(command("grow", notes("g", 0, 1)), UnixSeconds::new(230))
        .unwrap_err();
    assert!(invalid(grown).ends_with(
        "would hold 126 files, and a configuration holds 100 at most. The 125 files that run \
             now can keep their count or shrink: remove files until fewer than 100 are left"
    ));

    let config = &roots_of(&dir).config.path;
    for at in 1..=5 {
        std::fs::remove_file(config.join(note("k", at))).unwrap();
    }
    let manager = Arc::new(manager);
    let reconciled = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(300))
        .unwrap();
    assert!(reconciled.refused.is_empty(), "{:?}", reconciled.refused);
    assert_eq!(reconciled.applied.len(), 5, "a command for each deletion");
    assert_eq!(running_count(&manager), 120);
    let rest = Payload::Batch(
        (6..=25)
            .map(|at| Payload::DeleteFile {
                path: note("k", at),
            })
            .collect(),
    );
    let down = manager
        .submit(command("down", rest), UnixSeconds::new(310))
        .unwrap();
    assert_eq!(running_count(&manager), SMALL);
    let again = manager
        .submit(command("again", notes("g", 0, 1)), UnixSeconds::new(320))
        .unwrap_err();
    assert!(
        invalid(again).ends_with("would hold 101 files, and a configuration holds 100 at most")
    );
    let rows = manager.control.revisions(None, 1_000).unwrap();
    let steps = reconciled.applied.iter().map(|(_, revision)| revision);
    for revision in steps.chain([&down.revision]) {
        let row = rows
            .iter()
            .find(|row| row.revision == Some(*revision))
            .expect("the row of each step");
        let stored = row.generation.as_ref().expect("a record");
        let record = ConfigGeneration::from_bytes(stored).unwrap();
        let marks = Marks {
            zones: record.journals,
            unmarked: record.unmarked,
            thaws: record.thaws,
            moves: record.moves,
            catalogs: Default::default(),
        };
        let bound = record_bound(
            record.revision,
            record.parent_revision,
            record.manifest,
            &record.deletions,
            &marks,
        )
        .unwrap();
        assert!(
            (stored.len()..=stored.len() + 32).contains(&bound),
            "{bound} against {}",
            stored.len()
        );
    }
}

/// A rollback has the room of any command: at the count of [`SMALL`], from 130 files to a target
/// of 125 it passes, and from 50 files to that target it is refused, because the set would grow. Break: the strict
/// rollback, and the first rollback is refused.
#[test]
fn a_rollback_keeps_the_room_of_a_command_and_never_grows() {
    let _small = SmallLimit::set();
    let (_dir, manager) = manager();
    let target = older_set_of(&manager, 125, "o");
    older_set_of(&manager, 130, "p");
    manager
        .submit(
            command(
                "back",
                Payload::Rollback {
                    to: Revision::new(target),
                },
            ),
            UnixSeconds::new(300),
        )
        .expect("a rollback that shrinks the set");
    assert_eq!(running_count(&manager), 125);

    let down = Payload::Batch(
        (1..=75)
            .map(|at| Payload::DeleteFile {
                path: note("o", at),
            })
            .collect(),
    );
    manager
        .submit(command("down", down), UnixSeconds::new(310))
        .unwrap();
    assert_eq!(running_count(&manager), 50);
    let refused = manager
        .submit(
            command(
                "grow",
                Payload::Rollback {
                    to: Revision::new(target),
                },
            ),
            UnixSeconds::new(320),
        )
        .unwrap_err();
    assert!(invalid(refused).ends_with(&format!(
        "revision {target} holds 125 files, more than the files that run now, and a \
         configuration holds 100 at most, so a rollback cannot put it back"
    )));
    assert_eq!(running_count(&manager), 50);
}

/// A server that an older build left with more files than the count (125 at the count of
/// [`SMALL`]), whose running directory is damaged, refuses an edit, and a rollback to an earlier
/// revision of as many files is the way out: the count of the
/// running set comes from its record in the ledger, not from the directory. Then the server starts.
/// Break: the strict rollback, and the rollback is refused.
#[test]
fn a_rollback_is_the_way_out_of_a_damaged_set_past_the_count() {
    let _small = SmallLimit::set();
    let (dir, manager) = manager();
    let target = older_set_of(&manager, 125, "d");
    let edited = manager
        .submit(
            command(
                "edit",
                super::tests::replace("blocklists/d00001.txt", "y\n"),
            ),
            UnixSeconds::new(200),
        )
        .unwrap()
        .revision;
    let directory = roots_of(&dir)
        .state
        .path
        .join(crate::generation::DIRECTORY)
        .join(edited.to_string());
    std::fs::write(directory.join(settings::node::FILE), "# damaged\n").unwrap();
    manager
        .submit(
            command(
                "refused",
                super::tests::replace("blocklists/d00002.txt", "z\n"),
            ),
            UnixSeconds::new(210),
        )
        .expect_err("an edit over a damaged generation");

    let back = manager
        .submit(
            command(
                "back",
                Payload::Rollback {
                    to: Revision::new(target),
                },
            ),
            UnixSeconds::new(220),
        )
        .expect("the way out")
        .revision;
    assert_eq!(running_count(&manager), 125);
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(manager.generations.current().unwrap(), Some(back));
    manager.snapshot_of(back).expect("the start reads it");
}

/// The ledger's bound holds a record of exactly its size, and refuses one byte more. Break: `>=` in
/// place of `>`.
#[test]
fn the_record_holds_its_bound_and_not_a_byte_more() {
    let store = Path::new("state/generations");
    admit_record(store, state::MAX_GENERATION_BYTES).expect("at the bound");
    let error = admit_record(store, state::MAX_GENERATION_BYTES + 1).unwrap_err();
    assert_eq!(
        error.to_string(),
        "state/generations, setting generation: would need a record of up to 1048577 bytes, and \
         the ledger records 1048576 for one revision at most. Hold fewer files, or give the files \
         that the server does not read shorter paths"
    );
}

/// A name of four parts, each of 245 control characters and a five-digit number. TOML writes six
/// bytes for each control character.
fn escaped_path(at: usize) -> PathBuf {
    escaped_under(0, at)
}

/// [`escaped_path`] under the three directories of the numbers `first` to `first + 2`. Four parts
/// are as deep as a path of the configuration goes.
fn escaped_under(first: usize, at: usize) -> PathBuf {
    let part = |n: usize| {
        let mut text: String = std::iter::repeat_n('\u{1}', 245).collect();
        text.push_str(&format!("{n:05}"));
        text
    };
    [part(first), part(first + 1), part(first + 2), part(at)]
        .iter()
        .collect()
}

/// The bound of the record of `files` with `deletions`, as the next save of `manager` stages them
/// with no marks.
fn bound_of(manager: &ConfigManager, files: &FileSet, deletions: &[PathBuf]) -> usize {
    let current = manager.generations.current().unwrap();
    let next = manager.control.next_revision().unwrap();
    record_bound(
        next,
        current,
        manifest_of(files),
        deletions,
        &Marks::default(),
    )
    .unwrap()
}

/// 200 files under names that TOML escapes need a record past the bound of the ledger. A dry run
/// and a save of the same change refuse it with the same words: the dry run writes nothing, and the
/// save leaves no directory, the same pointer and a failed row. Break: no check of the record in
/// the judgment, and the dry run passes.
#[test]
fn a_record_past_the_bound_is_refused_by_a_dry_run_and_a_save_alike() {
    let (dir, manager) = manager();
    manager
        .submit(command("first", notes("a", 0, 1)), UnixSeconds::new(100))
        .unwrap();
    let before = manager.generations.current().unwrap();
    let payload = Payload::Batch(
        (0..200)
            .map(|at| Payload::CreateFile {
                path: escaped_path(at),
                content: "x\n".into(),
            })
            .collect(),
    );
    let mut files = manager.files_of(before.unwrap()).unwrap();
    for at in 0..200 {
        files.insert(escaped_path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let bound = bound_of(&manager, &files, &[]);
    assert!(bound > state::MAX_GENERATION_BYTES, "{bound}");

    let words = "would need a record of up to";
    let rows = manager.control.revisions(None, 100).unwrap().len();
    let checked = manager
        .check(
            &command("long", payload.clone()),
            false,
            UnixSeconds::new(110),
        )
        .outcome
        .unwrap_err();
    let checked = invalid(checked);
    assert!(checked.contains(words), "{checked}");
    assert_eq!(manager.control.revisions(None, 100).unwrap().len(), rows);
    assert!(!roots_of(&dir).config.path.join(escaped_path(0)).exists());

    let saved = invalid(
        manager
            .submit(command("long", payload), UnixSeconds::new(120))
            .unwrap_err(),
    );
    assert_eq!(saved, checked, "the same words");
    assert_eq!(manager.generations.current().unwrap(), before);
    let generations = roots_of(&dir).state.path.join(crate::generation::DIRECTORY);
    let listed: Vec<String> = std::fs::read_dir(&generations)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        listed.iter().all(|name| !name.starts_with(".staging.")),
        "{listed:?}"
    );
    let next = before.unwrap().value() + 1;
    assert!(!generations.join(next.to_string()).exists());
    let row = manager
        .control
        .get(&super::tests::id("long"))
        .unwrap()
        .unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(row.problem.unwrap().contains(words));
}

/// A step down from an older set past the count deletes more files than the count, and the
/// deletions take the record past the bound where its manifest alone fits. A dry run says so
/// before the stage. At the count of [`SMALL`], 125 old files under names that TOML escapes step
/// down to 80 others: the old record and the new manifest each fit the bound, and the new manifest
/// with the deletions does not. Break: the deletions left out of the bound, and the dry run passes.
#[test]
fn the_deletions_of_a_step_down_count_in_the_record() {
    let _small = SmallLimit::set();
    let (_dir, manager) = manager();
    let old = |at: usize| escaped_under(0, at);
    let new = |at: usize| escaped_under(10, at);
    let base = manager
        .current_files(manager.generations.current().unwrap())
        .unwrap()
        .len();
    admit_any_count_for_tests(true);
    let staged = manager.submit(
        command(
            "old",
            Payload::Batch(
                (0..125)
                    .map(|at| Payload::CreateFile {
                        path: old(at),
                        content: "x\n".into(),
                    })
                    .collect(),
            ),
        ),
        UnixSeconds::new(100),
    );
    admit_any_count_for_tests(false);
    let running = manager.files_of(staged.unwrap().revision).unwrap();
    assert_eq!(running.len(), base + 125, "the old set staged whole");
    assert!((0..125).all(|at| running.contains_key(&old(at))));
    let olds: BTreeSet<PathBuf> = (0..125).map(old).collect();
    let mut files: FileSet = running
        .into_iter()
        .filter(|(path, _)| !olds.contains(path))
        .collect();
    for at in 0..80 {
        files.insert(new(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let deletions: Vec<PathBuf> = olds.into_iter().collect();
    let alone = bound_of(&manager, &files, &[]);
    assert!(alone <= state::MAX_GENERATION_BYTES, "{alone}");
    let bound = bound_of(&manager, &files, &deletions);
    assert!(bound > state::MAX_GENERATION_BYTES, "{bound}");

    let mut step: Vec<Payload> = (0..125)
        .map(|at| Payload::DeleteFile { path: old(at) })
        .collect();
    step.extend((0..80).map(|at| Payload::CreateFile {
        path: new(at),
        content: "x\n".into(),
    }));
    let step = command("step", Payload::Batch(step));
    let checked = invalid(
        manager
            .check(&step, false, UnixSeconds::new(110))
            .outcome
            .unwrap_err(),
    );
    assert!(
        checked.contains("would need a record of up to"),
        "{checked}"
    );
    let refused = invalid(manager.submit(step, UnixSeconds::new(110)).unwrap_err());
    assert_eq!(refused, checked);
}

/// A stage below the judgment of a command checks its own record before the rename, and leaves no
/// directory and the same pointer. Break: no check in the stage, and it passes.
#[test]
fn a_stage_refuses_a_record_past_the_bound() {
    let (dir, manager) = manager();
    manager
        .submit(command("first", notes("a", 0, 1)), UnixSeconds::new(100))
        .unwrap();
    let current = manager.generations.current().unwrap();
    let mut files = manager.files_of(current.unwrap()).unwrap();
    for at in 0..200 {
        files.insert(escaped_path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    assert!(bound_of(&manager, &files, &[]) > state::MAX_GENERATION_BYTES);
    let error = manager
        .generations
        .stage(Revision::new(90), current, &files, Vec::new())
        .unwrap_err();
    assert!(
        error.to_string().contains("would need a record of"),
        "{error}"
    );
    let generations = roots_of(&dir).state.path.join(crate::generation::DIRECTORY);
    assert!(!generations.join("90").exists());
    assert!(!generations.join(".staging.90").exists());
    assert_eq!(manager.generations.current().unwrap(), current);
}

/// A test of the TOML alone: the longest record that `MAX_FILES` files at paths of 71 bytes write,
/// with as many deletions, 200 zones of ids of 40 at their longest marks, a thaw and a move each,
/// the longest digests, nonce, revision and parent, and files of 134,217 bytes, which keep the set
/// within its 256 MiB. It fits the ledger. Break: `MAX_FILES` at 4,000.
#[test]
fn the_longest_record_of_short_paths_fits_the_ledger() {
    let path = |kind: &str, at: usize| PathBuf::from(format!("{kind}/{}{at:05}", "p".repeat(64)));
    assert_eq!(path("a", 0).as_os_str().len(), 71);
    let files: FileSet = (0..MAX_FILES)
        .map(|at| (path("a", at), (vec![b'x'; 134_217], Scope::Shared)))
        .collect();
    let mut manifest = manifest_of(&files);
    for entry in &mut manifest {
        entry.digest = [u8::MAX; 32];
    }
    let deletions: Vec<PathBuf> = (0..MAX_FILES).map(|at| path("d", at)).collect();
    let most = JournalMark {
        journal: [u8::MAX; 16],
        sequence: u64::MAX,
        checksum: [u8::MAX; 32],
    };
    let zones: Vec<String> = (0..200)
        .map(|at| format!("{}{at:05}", "z".repeat(35)))
        .collect();
    let marks = Marks {
        zones: zones
            .iter()
            .map(|zone| ZoneMarks {
                zone: zone.clone(),
                base: most,
                head: most,
            })
            .collect(),
        unmarked: Vec::new(),
        thaws: zones
            .iter()
            .map(|zone| ThawRecord {
                zone: zone.clone(),
                sequence: u64::MAX,
                serial_before: Serial::new(u32::MAX),
                serial_after: Serial::new(u32::MAX),
                time: u64::MAX,
                command: [u8::MAX; 16],
                bumped_from: Some([u8::MAX; 32]),
            })
            .collect(),
        moves: zones
            .iter()
            .map(|zone| MoveRecord {
                zone: zone.clone(),
                serial_before: Serial::new(u32::MAX),
                serial_after: Serial::new(u32::MAX),
                replaced: [u8::MAX; 32],
            })
            .collect(),
        catalogs: Default::default(),
    };
    let bound = record_bound(
        Revision::new(u64::MAX),
        Some(Revision::new(u64::MAX)),
        manifest,
        &deletions,
        &marks,
    )
    .unwrap();
    assert!(bound <= state::MAX_GENERATION_BYTES, "{bound}");
}

/// A restore admits an active set of `MAX_FILES` files, refuses one more, and refuses a set under
/// the count whose adoption record passes the bound. It admits a larger set that the record of the
/// archive names. Break: no count, or no record, in `admit_restored`, or no room for a recorded
/// set.
#[test]
fn a_restored_set_holds_the_count_and_the_record() {
    let name = Path::new("generations/7");
    let short: FileSet = (0..MAX_FILES)
        .map(|at| {
            (
                PathBuf::from(format!("notes/{at:05}")),
                (b"x\n".to_vec(), Scope::Shared),
            )
        })
        .collect();
    admit_restored(name, &short, None).expect("at the count");
    let mut over = short.clone();
    over.insert(
        PathBuf::from("notes/one-more"),
        (b"x\n".to_vec(), Scope::Shared),
    );
    assert_eq!(
        admit_restored(name, &over, None).unwrap_err().to_string(),
        "generations/7, setting configuration: holds 2001 files, and a restored configuration \
         holds 2000 at most where the ledger of the archive does not record them"
    );
    // A set that the record of the archive names, as an older build left it, at the count of a set
    // already recorded. A record that leaves out one file of the set holds no room.
    let record = |files: &FileSet| ConfigGeneration {
        revision: Revision::new(7),
        parent_revision: None,
        manifest: manifest_of(files),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Default::default(),
        nonce: None,
    };
    let mut older = over.clone();
    for at in 0..500 {
        older.insert(
            PathBuf::from(format!("notes/older{at:05}")),
            (b"x\n".to_vec(), Scope::Shared),
        );
    }
    admit_restored(name, &older, Some(&record(&older))).expect("the record holds it");
    let mut partial = older.clone();
    partial.remove(Path::new("notes/one-more"));
    let error = admit_restored(name, &older, Some(&record(&partial))).unwrap_err();
    assert!(error.to_string().contains("holds 2501 files"), "{error}");
    let long: FileSet = (0..200)
        .map(|at| (escaped_path(at), (b"x\n".to_vec(), Scope::Shared)))
        .collect();
    let error = admit_restored(name, &long, None).unwrap_err().to_string();
    assert!(error.starts_with("generations/7, setting generation: would need a record of up to"));
}

/// The marks that a restore counts for each zone are those of its longest journal mark and one
/// move, so a set of zones meets a bound that names them. Break: no marks in the bound of a
/// restore, and the set of 200 zones and 1,600 notes passes.
#[test]
fn a_restore_counts_the_marks_of_each_zone() {
    let name = Path::new("generations/7");
    let zone = |at: usize| format!("{}{at:05}", "z".repeat(35));
    let mut files: FileSet = FileSet::new();
    for at in 0..200 {
        for file in ["zone.toml", "records.zone"] {
            files.insert(
                PathBuf::from(format!("zones/{}/{file}", zone(at))),
                (b"x\n".to_vec(), Scope::Shared),
            );
        }
    }
    let path = |at: usize| {
        PathBuf::from(format!(
            "notes/{}/{}{at:05}",
            "p".repeat(250),
            "q".repeat(15)
        ))
    };
    for at in 0..1_600 {
        files.insert(path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let alone = record_bound(
        Revision::new(u64::MAX),
        Some(Revision::new(u64::MAX)),
        manifest_of(&files),
        &[],
        &Marks::default(),
    )
    .unwrap();
    assert!(alone <= state::MAX_GENERATION_BYTES, "{alone}");
    let error = admit_restored(name, &files, None).unwrap_err().to_string();
    assert!(error.contains("would need a record of up to"), "{error}");
}

/// The adoption of a restore carries each move of the record of the archive that no projection
/// landed, so the bound counts them: a record of four moves for each of 200 zones takes the bound
/// past the ledger's, where one move for each zone fits. Break: the moves of the record left out of
/// the bound, and the set passes.
#[test]
fn a_restore_counts_the_moves_that_its_record_carries() {
    let name = Path::new("generations/7");
    let zone = |at: usize| format!("{}{at:05}", "z".repeat(35));
    let mut files = FileSet::new();
    for at in 0..200 {
        for file in ["zone.toml", "records.zone"] {
            files.insert(
                PathBuf::from(format!("zones/{}/{file}", zone(at))),
                (b"x\n".to_vec(), Scope::Shared),
            );
        }
    }
    let path = |at: usize| PathBuf::from(format!("notes/{}{at:05}", "p".repeat(245)));
    for at in 0..1_250 {
        files.insert(path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let moves: Vec<MoveRecord> = (0..200)
        .flat_map(|at| {
            (0..4).map(move |n| MoveRecord {
                zone: zone(at),
                serial_before: Serial::new(n),
                serial_after: Serial::new(n + 1),
                replaced: [u8::MAX; 32],
            })
        })
        .collect();
    let mut record = ConfigGeneration {
        revision: Revision::new(7),
        parent_revision: Some(Revision::new(6)),
        manifest: manifest_of(&files),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Default::default(),
        nonce: Some([7; 16]),
    };
    admit_restored(name, &files, Some(&record)).expect("one move for each zone fits");
    record.moves = moves;
    assert!(record.to_bytes().unwrap().len() <= state::MAX_GENERATION_BYTES);
    let error = admit_restored(name, &files, Some(&record))
        .unwrap_err()
        .to_string();
    assert!(error.contains("would need a record of up to"), "{error}");
}
