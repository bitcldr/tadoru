//! A pass of the watcher makes one command for each file, and the projection after one command
//! leaves the files of every other command of the pass, which that command decides. So a stop
//! between two commands loses no file of the pass, and the next start takes the rest, but for a
//! list of bytes whose source the pass took away (task 10d). Task 10c of
//! `11-console-parity/02-allow-and-block-lists.md`, reviews LY-P-001, WP-P-002 and WP-P-003.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::*;
use crate::command::BEFORE_COMMAND;

/// The roots of `dir`, as `setup` makes them.
fn roots_of(dir: &tempfile::TempDir) -> Roots {
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// The manager of `dir` opened again and recovered, as a start does before its pass.
fn reopened(dir: &tempfile::TempDir) -> (Arc<ConfigManager>, Reconciler) {
    let manager = Arc::new(ConfigManager::open(&roots_of(dir)).unwrap());
    manager.recover(900).unwrap();
    let reconciler = Reconciler::new(Arc::clone(&manager));
    (manager, reconciler)
}

/// The copies of overwritten edits in the state root, sorted.
fn copies(dir: &tempfile::TempDir) -> Vec<Vec<u8>> {
    let mut kept: Vec<Vec<u8>> = match std::fs::read_dir(dir.path().join("state/overwritten")) {
        Ok(listing) => listing
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .collect(),
        Err(_) => Vec::new(),
    };
    kept.sort();
    kept
}

/// Run `step` before the command at place `at` of each `apply_all` under `f`.
fn before(at: usize, mut step: impl FnMut() + 'static, f: impl FnOnce()) {
    BEFORE_COMMAND.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |place| {
            if place == at {
                step();
            }
        }))
    });
    f();
    BEFORE_COMMAND.with(|hook| *hook.borrow_mut() = None);
}

const CRASH: &str = "a crash before a command of the pass, for a test";

/// A pass of `reconciler` that crashes before the command at place `at`, with that crash asserted.
fn crashed_before(at: usize, reconciler: &Reconciler) {
    let mut result = None;
    before(
        at,
        || std::panic::panic_any(CRASH),
        || {
            result = Some(catch_unwind(AssertUnwindSafe(|| reconciler.reconcile(200))));
        },
    );
    let error = result.unwrap().expect_err("the pass did not crash");
    assert_eq!(error.downcast_ref::<&str>(), Some(&CRASH));
}

/// The rows of the ledger, oldest first: the revision, the state and the summary of each.
fn rows(manager: &ConfigManager) -> Vec<(Option<u64>, CommandState, String)> {
    let mut rows: Vec<_> = manager
        .audit(0, 100)
        .unwrap()
        .into_iter()
        .map(|row| (row.revision, row.state, row.summary))
        .collect();
    rows.reverse();
    rows
}

fn current(manager: &ConfigManager) -> u64 {
    manager.generations().current().unwrap().unwrap()
}

fn at(manager: &ConfigManager, revision: u64, path: &str) -> Option<Vec<u8>> {
    manager.file_of(revision, Path::new(path)).unwrap()
}

fn root(dir: &tempfile::TempDir, path: &str) -> Option<Vec<u8>> {
    std::fs::read(config(dir).join(path)).ok()
}

fn write(dir: &tempfile::TempDir, path: &str, bytes: &[u8]) {
    let path = config(dir).join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A manager whose running `blocking.toml` is `blocking`, with the list `blocklists/x.txt` running
/// as `list` where it is some.
fn running_with(blocking: &str, list: Option<&[u8]>) -> (tempfile::TempDir, Arc<ConfigManager>) {
    let (dir, manager, _) = reading(blocking);
    if let Some(list) = list {
        write(&dir, "blocklists/x.txt", list);
        Reconciler::new(Arc::clone(&manager))
            .reconcile(160)
            .unwrap();
        assert_eq!(
            running_file(&manager, "blocklists/x.txt").as_deref(),
            Some(list)
        );
    }
    (dir, manager)
}

const OLD: &[u8] = b"old.example\n";
const TEXT: &[u8] = b"ads.example\n";

/// The source `home` reads `blocklists/x.txt`. One save adds or replaces that list, as text or as
/// Latin-1 bytes, and changes `blocking.toml`. A crash comes before the second command of the pass.
/// The first command is in a revision and the second is not: the ledger holds one row more, at
/// `activated`, and the file of the second is still the old one in that revision, or absent. The
/// config root still holds the save, and no copy is kept. The start then takes the rest, with no
/// step by hand: the list is in the running revision byte for byte, with its digest, and one more
/// pass finds nothing. A pass with no crash ends the same. Break: an empty set of carried files,
/// and the root lacks the list after the crash.
#[test]
fn a_stop_after_the_first_command_keeps_the_list_for_the_start() {
    let saved = format!("{}# saved\n", source("blocklists/x.txt"));
    for (list, replaced) in [(TEXT, false), (TEXT, true), (LATIN, false), (LATIN, true)] {
        let case = format!("{:?} replaced {replaced}", String::from_utf8_lossy(list));
        let mut ends = Vec::new();
        for crash in [true, false] {
            let (dir, manager) = match replaced {
                true => running_with(&source("blocklists/x.txt"), Some(OLD)),
                false => running_with("", None),
            };
            let reconciler = Reconciler::new(Arc::clone(&manager));
            let base = current(&manager);
            let old_list = at(&manager, base, "blocklists/x.txt");
            let ledger = rows(&manager).len();
            write(&dir, "blocking.toml", saved.as_bytes());
            write(&dir, "blocklists/x.txt", list);
            if !crash {
                assert_eq!(
                    reconciler.reconcile(200).unwrap().applied.len(),
                    2,
                    "{case}"
                );
            } else {
                crashed_before(1, &reconciler);
                assert_eq!(current(&manager), base + 1, "{case}");
                let rows = rows(&manager);
                assert_eq!(rows.len(), ledger + 1, "{case}: {rows:?}");
                assert_eq!(rows[ledger].0, Some(base + 1), "{case}");
                assert_eq!(rows[ledger].1, CommandState::Activated, "{case}");
                // The saved `blocking.toml` names the list, so the order of the paths holds:
                // `blocking.toml` first, and the list is old or absent in its revision.
                assert_eq!(
                    at(&manager, base + 1, "blocking.toml").as_deref(),
                    Some(saved.as_bytes()),
                    "{case}"
                );
                assert_eq!(
                    at(&manager, base + 1, "blocklists/x.txt"),
                    old_list,
                    "{case}"
                );
                assert_eq!(root(&dir, "blocklists/x.txt").as_deref(), Some(list));
                assert_eq!(
                    root(&dir, "blocking.toml").as_deref(),
                    Some(saved.as_bytes())
                );
                assert!(copies(&dir).is_empty(), "{case}");
                drop((reconciler, manager));
                let (manager, reconciler) = reopened(&dir);
                let done = reconciler.reconcile_at_start(1000).unwrap();
                assert_eq!(done.applied.len(), 1, "{case}: {:?}", done.refused);
                assert!(reconciler.reconcile(1100).unwrap().applied.is_empty());
                ends.push(end_of(&manager));
                assert!(copies(&dir).is_empty(), "{case}");
                continue;
            }
            assert!(copies(&dir).is_empty(), "{case}");
            ends.push(end_of(&manager));
        }
        assert_eq!(ends[0], ends[1], "{case}");
        assert_eq!(ends[0].0.as_deref(), Some(list), "{case}");
        assert!(ends[0].2, "{case}: the source has no digest");
    }
}

/// The running list and `blocking.toml`, and whether the source has a digest.
fn end_of(manager: &ConfigManager) -> (Option<Vec<u8>>, Option<Vec<u8>>, bool) {
    let revision = current(manager);
    let digest = manager
        .snapshot_of(revision)
        .unwrap()
        .blocking
        .sources()
        .first()
        .is_some_and(|source| source.list_digest().is_some());
    (
        at(manager, revision, "blocklists/x.txt"),
        at(manager, revision, "blocking.toml"),
        digest,
    )
}

/// The behavior of today that task 10d changes (review WP-P-001, decision 644). The running source
/// names `blocklists/x.txt`. One save replaces the list with Latin-1 bytes and takes the source away
/// from `blocking.toml`. The commands keep the order of their paths, so `blocking.toml` goes first.
/// A crash before the list leaves the bytes in the root, and no copy. But after the change no
/// `blocking.toml` names the list, so the pass of the start leaves it out, with its warning, and the
/// running revision keeps the old list. Task 10d keeps a record of the pending list before its
/// source goes, and then turns this test round.
#[test]
fn a_stop_before_a_list_whose_source_the_save_took_away_leaves_it_out_until_task_10d() {
    let (dir, manager) = running_with(&source("blocklists/x.txt"), Some(OLD));
    let reconciler = Reconciler::new(Arc::clone(&manager));
    let base = current(&manager);
    write(&dir, "blocking.toml", b"");
    write(&dir, "blocklists/x.txt", LATIN);
    crashed_before(1, &reconciler);
    assert_eq!(current(&manager), base + 1);
    assert_eq!(
        at(&manager, base + 1, "blocking.toml").as_deref(),
        Some(&b""[..])
    );
    assert_eq!(
        at(&manager, base + 1, "blocklists/x.txt").as_deref(),
        Some(OLD)
    );
    assert_eq!(root(&dir, "blocklists/x.txt").as_deref(), Some(LATIN));
    assert!(copies(&dir).is_empty());
    drop((reconciler, manager));

    let (manager, reconciler) = reopened(&dir);
    let said = logged(|| {
        let done = reconciler.reconcile_at_start(1000).unwrap();
        assert!(done.applied.is_empty(), "{done:?}");
    });
    assert!(
        said.contains("an edited file is not text and no path source names it"),
        "{said}"
    );
    assert_eq!(
        running_file(&manager, "blocklists/x.txt").as_deref(),
        Some(OLD)
    );
    assert_eq!(root(&dir, "blocklists/x.txt").as_deref(), Some(LATIN));
}

/// The five files of one save, in the order of their commands: an edit, an added list, an edit, a
/// deletion of a running file and an edit. `None` is the deletion.
const FIVE: [(&str, Option<&[u8]>); 5] = [
    ("blocking.toml", Some(b"# saved\n")),
    ("blocklists/x.txt", Some(TEXT)),
    ("node.toml", Some(b"# two\n")),
    ("notes/old.md", None),
    ("server.toml", Some(b"# one\n")),
];

/// One pass of five commands, with a crash before each command after the first in turn. Before the
/// reopen, the revision holds the commands before the crash and none after it, and the ledger holds
/// a row for each of the first ones alone. The root holds the whole save, and no copy is kept. The
/// start takes the rest: the running revision holds every file of the save, and the deletion.
/// Break: carry the files that the pass adds alone, and the deletion is undone.
#[test]
fn a_stop_at_each_command_of_a_pass_loses_no_file() {
    for crash_at in 1..FIVE.len() {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        write(&dir, "notes/old.md", b"# a note\n");
        reconciler.reconcile(150).unwrap();
        let base = current(&manager);
        let ledger = rows(&manager).len();
        let olds: Vec<_> = FIVE
            .iter()
            .map(|(path, _)| at(&manager, base, path))
            .collect();
        for (path, bytes) in FIVE {
            match bytes {
                Some(bytes) => write(&dir, path, bytes),
                None => std::fs::remove_file(config(&dir).join(path)).unwrap(),
            }
        }
        crashed_before(crash_at, &reconciler);
        let revision = base + crash_at as u64;
        assert_eq!(current(&manager), revision, "{crash_at}");
        let rows = rows(&manager);
        assert_eq!(rows.len(), ledger + crash_at, "{crash_at}: {rows:?}");
        assert!(
            rows[ledger..]
                .iter()
                .all(|row| row.1 == CommandState::Activated),
            "{crash_at}: {rows:?}"
        );
        for (place, ((path, bytes), old)) in FIVE.iter().zip(&olds).enumerate() {
            let wanted = match place < crash_at {
                true => bytes.map(<[u8]>::to_vec),
                false => old.clone(),
            };
            assert_eq!(at(&manager, revision, path), wanted, "{crash_at} {path}");
            assert_eq!(root(&dir, path).as_deref(), *bytes, "{crash_at} {path}");
        }
        assert!(copies(&dir).is_empty(), "{crash_at}");
        drop((reconciler, manager));

        let (manager, reconciler) = reopened(&dir);
        let done = reconciler.reconcile_at_start(1000).unwrap();
        assert_eq!(done.applied.len(), FIVE.len() - crash_at, "{crash_at}");
        for (path, bytes) in FIVE {
            assert_eq!(
                at(&manager, current(&manager), path).as_deref(),
                bytes,
                "{crash_at} {path}"
            );
        }
        assert!(copies(&dir).is_empty(), "{crash_at}");
        assert!(reconciler.reconcile(1100).unwrap().applied.is_empty());
    }
}

/// Two files saved together become two revisions, with no copy and no line of an overwrite. The
/// control: a change of the API over a save by hand still keeps its copy. Break: an empty set of
/// carried files, and the first projection keeps a copy of the second file.
#[test]
fn a_pass_of_two_files_keeps_no_copy() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    write(&dir, "node.toml", b"# two\n");
    write(&dir, "server.toml", b"# one\n");
    let said = logged(|| assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 2));
    assert!(copies(&dir).is_empty());
    assert!(!said.contains("an edit was overwritten"), "{said}");

    write(&dir, "server.toml", b"# by hand\n");
    api_edit(&manager, "api", 300);
    assert_eq!(copies(&dir), vec![b"# by hand\n".to_vec()]);
}

/// A refused file beside an applied one keeps its text in the root, with no copy, in either order
/// of their names, as a refused edit does in a pass of one command. Break: carry the files of the
/// later commands alone, and the first order loses the text of `node.toml`.
#[test]
fn a_refused_file_beside_an_applied_one_keeps_its_text() {
    for (refused, applied) in [("node.toml", "server.toml"), ("server.toml", "node.toml")] {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let bad = b"listen = \n";
        write(&dir, refused, bad);
        write(&dir, applied, b"# fine\n");
        let done = reconciler.reconcile(200).unwrap();
        assert_eq!(done.applied.len(), 1, "{refused}: {done:?}");
        assert_eq!(done.refused.len(), 1, "{refused}: {done:?}");
        assert_eq!(root(&dir, refused).as_deref(), Some(&bad[..]), "{refused}");
        assert_eq!(
            running_file(&manager, applied).as_deref(),
            Some(&b"# fine\n"[..])
        );
        assert!(copies(&dir).is_empty(), "{refused}");
    }
}

/// A refused deletion beside a file added after it in one pass comes back from the running
/// revision, once, with no empty copy. Break: carry nothing, and the projection of the added file
/// writes `server.toml` back and keeps an empty copy.
#[test]
fn a_refused_deletion_beside_an_applied_edit_comes_back_once() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    std::fs::remove_file(config(&dir).join("server.toml")).unwrap();
    write(&dir, "zz-notes.md", b"# a note\n");
    let done = reconciler.reconcile(200).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(done.refused.len(), 1, "{done:?}");
    assert_eq!(done.restored, vec![PathBuf::from("server.toml")]);
    assert_eq!(
        root(&dir, "server.toml").as_deref(),
        Some(&b"# the beginning\n"[..])
    );
    assert!(copies(&dir).is_empty());
    assert_eq!(
        running_file(&manager, "zz-notes.md").as_deref(),
        Some(&b"# a note\n"[..])
    );
}

/// A save of a file after the walk and before the projection of its own command: the command
/// writes the bytes that the walk read, keeps the later save as a copy and says so, as for any
/// edit that a command beats (ADR-014). Break: carry the paths of the command itself too, and the
/// later save stays with no copy (review WP-P-003).
#[test]
fn a_save_before_the_projection_of_its_own_command_is_kept_as_a_copy() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    write(&dir, "node.toml", b"# two\n");
    write(&dir, "server.toml", b"# one\n");
    let later = dir.path().join("config/server.toml");
    let said = logged(|| {
        before(
            1,
            move || std::fs::write(&later, b"# later\n").unwrap(),
            || assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 2),
        );
    });
    assert_eq!(
        running_file(&manager, "server.toml").as_deref(),
        Some(&b"# one\n"[..])
    );
    assert_eq!(root(&dir, "server.toml").as_deref(), Some(&b"# one\n"[..]));
    assert_eq!(copies(&dir), vec![b"# later\n".to_vec()]);
    assert!(
        said.contains("an edit was overwritten by the configuration that is running"),
        "{said}"
    );
}

/// A save of a file whose command applied already, before a later command of the same pass: the
/// later projection leaves it, and the next pass takes it. So does a file made again after its
/// deletion applied (review WP-P-003). Break: carry the files of the later commands alone, and the
/// projection of `server.toml` writes over the save and keeps a copy.
#[test]
fn a_save_of_an_applied_file_before_a_later_command_waits_for_the_next_pass() {
    for (path, first) in [("node.toml", Some(&b"# two\n"[..])), ("notes/old.md", None)] {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        write(&dir, "notes/old.md", b"# a note\n");
        reconciler.reconcile(150).unwrap();
        match first {
            Some(bytes) => write(&dir, path, bytes),
            None => std::fs::remove_file(config(&dir).join(path)).unwrap(),
        }
        write(&dir, "server.toml", b"# one\n");
        let again = config(&dir).join(path);
        before(
            1,
            move || std::fs::write(&again, b"# again\n").unwrap(),
            || assert_eq!(reconciler.reconcile(200).unwrap().applied.len(), 2),
        );
        assert_eq!(running_file(&manager, path).as_deref(), first, "{path}");
        assert_eq!(root(&dir, path).as_deref(), Some(&b"# again\n"[..]));
        assert!(copies(&dir).is_empty(), "{path}");
        assert_eq!(reconciler.reconcile(300).unwrap().applied.len(), 1);
        assert_eq!(
            running_file(&manager, path).as_deref(),
            Some(&b"# again\n"[..]),
            "{path}"
        );
    }
}

/// The running source names an absent `blocklists/x.txt`. One save deletes `a-note.txt`, adds the
/// list as Latin-1 bytes and takes the source away. The walk finds the list named by the running
/// source, and the commands keep the order of their paths: the deletion, `blocking.toml`, then the
/// list, which needs no source to apply. A deletion can be what makes room for the list under a
/// bound of the whole set, so it stays before the list (review WP-C-001). The pass refuses nothing,
/// and after a restart and another pass the list still runs. Break: every list of bytes first, and
/// the list comes before the deletion.
#[test]
fn a_list_whose_source_the_save_takes_away_enters_in_the_order_of_the_paths() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    write(&dir, "a-note.txt", b"# a note\n");
    reconciler.reconcile(120).unwrap();
    let source = source("blocklists/x.txt");
    api_blocking(&manager, &source);
    let base = current(&manager);

    std::fs::remove_file(config(&dir).join("a-note.txt")).unwrap();
    write(&dir, "blocklists/x.txt", LATIN);
    write(&dir, "blocking.toml", b"");
    let done = reconciler.reconcile(200).unwrap();
    assert!(done.refused.is_empty(), "{:?}", done.refused);
    assert_eq!(done.applied.len(), 3);
    assert_eq!(at(&manager, base + 1, "a-note.txt"), None);
    assert_eq!(
        at(&manager, base + 1, "blocking.toml").as_deref(),
        Some(source.as_bytes())
    );
    assert_eq!(
        at(&manager, base + 2, "blocking.toml").as_deref(),
        Some(&b""[..])
    );
    assert_eq!(at(&manager, base + 2, "blocklists/x.txt"), None);
    assert_eq!(
        at(&manager, base + 3, "blocklists/x.txt").as_deref(),
        Some(LATIN)
    );
    drop((reconciler, manager));

    let (manager, reconciler) = reopened(&dir);
    let done = reconciler.reconcile_at_start(1000).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert!(reconciler.reconcile(1100).unwrap().is_empty());
    assert_eq!(
        running_file(&manager, "blocklists/x.txt").as_deref(),
        Some(LATIN)
    );
    assert_eq!(root(&dir, "blocklists/x.txt").as_deref(), Some(LATIN));
    assert!(copies(&dir).is_empty());
}

/// A change of `blocking.toml` through the API, as `reading` makes it.
fn api_blocking(manager: &ConfigManager, text: &str) {
    let command = Command {
        id: CommandId::new("api-blocking").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("blocking.toml"),
            content: text.into(),
        },
    };
    manager.submit(command, 150).unwrap();
}

/// The running source names an absent `blocklists/X.txt`. One save corrects the path to
/// `blocklists/x.txt` and adds that list as Latin-1 bytes. Only the changed `blocking.toml` names
/// the list, which comes after `blocking.toml` in the order of the paths, and meets the source that
/// names it. Both enter in one pass, with no refusal (review WP-C-001). Break: every list of bytes
/// first,
/// and the check refuses the list, because the running source names it in another case.
#[test]
fn a_list_that_only_the_changed_source_names_comes_after_it() {
    let (dir, manager, reconciler) = reading(&source("blocklists/X.txt"));
    write(&dir, "blocking.toml", source("blocklists/x.txt").as_bytes());
    write(&dir, "blocklists/x.txt", LATIN);
    let done = reconciler.reconcile(200).unwrap();
    assert!(done.refused.is_empty(), "{:?}", done.refused);
    assert_eq!(done.applied.len(), 2);
    assert_eq!(
        running_file(&manager, "blocklists/x.txt").as_deref(),
        Some(LATIN)
    );
    assert_eq!(
        running_file(&manager, "blocking.toml").as_deref(),
        Some(source("blocklists/x.txt").as_bytes())
    );
    assert!(copies(&dir).is_empty());
}
