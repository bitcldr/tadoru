//! A pass of the watcher makes one command for each file, and the projection after one command
//! leaves the files of every other command of the pass, which that command decides. So a stop
//! between two commands loses no file of the pass, and the next start takes the rest. A list of
//! bytes whose source the pass took away is the business of `owed.rs`.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::*;
use crate::command::BEFORE_COMMAND;

/// The roots of `dir`, as `setup` makes them.
pub(super) fn roots_of(dir: &tempfile::TempDir) -> Roots {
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
pub(super) fn reopened(dir: &tempfile::TempDir) -> (Arc<ConfigManager>, Reconciler) {
    let manager = Arc::new(ConfigManager::open(&roots_of(dir)).unwrap());
    manager.recover(UnixSeconds::new(900)).unwrap();
    let reconciler = Reconciler::new(Arc::clone(&manager));
    (manager, reconciler)
}

/// The copies of overwritten edits in the state root, sorted.
pub(super) fn copies(dir: &tempfile::TempDir) -> Vec<Vec<u8>> {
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
pub(super) fn before(at: usize, mut step: impl FnMut() + 'static, f: impl FnOnce()) {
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

pub(super) const CRASH: &str = "a crash before a command of the pass, for a test";

/// A pass of `reconciler` that crashes before the command at place `at`, with that crash asserted.
pub(super) fn crashed_before(at: usize, reconciler: &Reconciler) {
    let mut result = None;
    before(
        at,
        || std::panic::panic_any(CRASH),
        || {
            result = Some(catch_unwind(AssertUnwindSafe(|| {
                reconciler.reconcile(UnixSeconds::new(200))
            })));
        },
    );
    let error = result.unwrap().expect_err("the pass did not crash");
    assert_eq!(error.downcast_ref::<&str>(), Some(&CRASH));
}

/// The rows of the ledger, oldest first: the revision, the state and the summary of each.
pub(super) fn rows(manager: &ConfigManager) -> Vec<(Option<u64>, CommandState, String)> {
    let mut rows: Vec<_> = manager
        .audit(UnixSeconds::new(0), 100)
        .unwrap()
        .into_iter()
        .map(|row| (row.revision.map(Revision::value), row.state, row.summary))
        .collect();
    rows.reverse();
    rows
}

pub(super) fn current(manager: &ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

pub(super) fn at(manager: &ConfigManager, revision: u64, path: &str) -> Option<Vec<u8>> {
    manager
        .file_of(Revision::new(revision), Path::new(path))
        .unwrap()
}

pub(super) fn root(dir: &tempfile::TempDir, path: &str) -> Option<Vec<u8>> {
    std::fs::read(config(dir).join(path)).ok()
}

pub(super) fn write(dir: &tempfile::TempDir, path: &str, bytes: &[u8]) {
    let path = config(dir).join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A manager whose running `blocking.toml` is `blocking`, with the list `blocklists/x.txt` running
/// as `list` where it is some.
pub(super) fn running_with(
    blocking: &str,
    list: Option<&[u8]>,
) -> (tempfile::TempDir, Arc<ConfigManager>) {
    let (dir, manager, _) = reading(blocking);
    if let Some(list) = list {
        write(&dir, "blocklists/x.txt", list);
        Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(160))
            .unwrap();
        assert_eq!(
            running_file(&manager, "blocklists/x.txt").as_deref(),
            Some(list)
        );
    }
    (dir, manager)
}

pub(super) const OLD: &[u8] = b"old.example\n";
pub(super) const TEXT: &[u8] = b"ads.example\n";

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
                    reconciler
                        .reconcile(UnixSeconds::new(200))
                        .unwrap()
                        .applied
                        .len(),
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
                let done = reconciler
                    .reconcile_at_start(UnixSeconds::new(1000))
                    .unwrap();
                assert_eq!(done.applied.len(), 1, "{case}: {:?}", done.refused);
                assert!(
                    reconciler
                        .reconcile(UnixSeconds::new(1100))
                        .unwrap()
                        .applied
                        .is_empty()
                );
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
pub(super) fn end_of(manager: &ConfigManager) -> (Option<Vec<u8>>, Option<Vec<u8>>, bool) {
    let revision = current(manager);
    let digest = manager
        .snapshot_of(Revision::new(revision))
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
        reconciler.reconcile(UnixSeconds::new(150)).unwrap();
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
        let done = reconciler
            .reconcile_at_start(UnixSeconds::new(1000))
            .unwrap();
        assert_eq!(done.applied.len(), FIVE.len() - crash_at, "{crash_at}");
        for (path, bytes) in FIVE {
            assert_eq!(
                at(&manager, current(&manager), path).as_deref(),
                bytes,
                "{crash_at} {path}"
            );
        }
        assert!(copies(&dir).is_empty(), "{crash_at}");
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(1100))
                .unwrap()
                .applied
                .is_empty()
        );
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
    let said = logged(|| {
        assert_eq!(
            reconciler
                .reconcile(UnixSeconds::new(200))
                .unwrap()
                .applied
                .len(),
            2
        )
    });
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
        let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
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
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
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
/// edit that a command beats. Break: carry the paths of the command itself too, and the
/// later save stays with no copy.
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
            || {
                assert_eq!(
                    reconciler
                        .reconcile(UnixSeconds::new(200))
                        .unwrap()
                        .applied
                        .len(),
                    2
                )
            },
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
/// deletion applied. Break: carry the files of the later commands alone, and the
/// projection of `server.toml` writes over the save and keeps a copy.
#[test]
fn a_save_of_an_applied_file_before_a_later_command_waits_for_the_next_pass() {
    for (path, first) in [("node.toml", Some(&b"# two\n"[..])), ("notes/old.md", None)] {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        write(&dir, "notes/old.md", b"# a note\n");
        reconciler.reconcile(UnixSeconds::new(150)).unwrap();
        match first {
            Some(bytes) => write(&dir, path, bytes),
            None => std::fs::remove_file(config(&dir).join(path)).unwrap(),
        }
        write(&dir, "server.toml", b"# one\n");
        let again = config(&dir).join(path);
        before(
            1,
            move || std::fs::write(&again, b"# again\n").unwrap(),
            || {
                assert_eq!(
                    reconciler
                        .reconcile(UnixSeconds::new(200))
                        .unwrap()
                        .applied
                        .len(),
                    2
                )
            },
        );
        assert_eq!(running_file(&manager, path).as_deref(), first, "{path}");
        assert_eq!(root(&dir, path).as_deref(), Some(&b"# again\n"[..]));
        assert!(copies(&dir).is_empty(), "{path}");
        assert_eq!(
            reconciler
                .reconcile(UnixSeconds::new(300))
                .unwrap()
                .applied
                .len(),
            1
        );
        assert_eq!(
            running_file(&manager, path).as_deref(),
            Some(&b"# again\n"[..]),
            "{path}"
        );
    }
}

/// The server of `dir`, whose next generation runs `save` once: after the flip of the pointer and
/// before the projection, where a person can save too.
fn saving_after_the_flip(
    dir: &tempfile::TempDir,
    save: impl Fn() + Send + Sync + 'static,
) -> (Arc<ConfigManager>, Reconciler) {
    let once = std::sync::atomic::AtomicBool::new(false);
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_commit(Box::new(move |_: &settings::Snapshot| {
            if !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                save();
            }
        }));
    let manager = Arc::new(manager);
    let reconciler = Reconciler::new(Arc::clone(&manager));
    (manager, reconciler)
}

/// `node.toml` and `notes/old.md` running beside `server.toml`.
fn three_files() -> tempfile::TempDir {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    write(&dir, "node.toml", b"# node\n");
    write(&dir, "notes/old.md", b"# a note\n");
    let done = reconciler.reconcile(UnixSeconds::new(150)).unwrap();
    assert_eq!(done.applied.len(), 2, "{done:?}");
    dir
}

/// What a person does to one file: the new text, or `None` for a deletion.
fn act(root: &Path, path: &str, text: Option<&[u8]>) {
    let path = root.join(path);
    match text {
        Some(text) => {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        None => std::fs::remove_file(path).unwrap(),
    }
}

/// Files that a person saves, each with its new text, or `None` for a deletion.
type Saves = &'static [(&'static str, Option<&'static [u8]>)];

/// The saves of a second file: an edit, a new file, a new zone of two files, and a deletion.
const SECOND: [Saves; 4] = [
    &[("node.toml", Some(b"# later\n"))],
    &[("notes/new.md", Some(b"# new\n"))],
    &[
        (
            "zones/late-test/zone.toml",
            Some(b"name = \"late.test\"\n"),
        ),
        (
            "zones/late-test/records.zone",
            Some(b"$TTL 300\n@ IN SOA ns.late.test. root.late.test. 1 300 300 300 300\n@ IN NS ns.late.test.\nns IN A 192.0.2.1\n"),
        ),
    ],
    &[("notes/old.md", None)],
];

/// A person saves `server.toml`, and a second file once the revision of the first runs and before
/// its projection. The second save stays on the disk as it was made, with no copy and no line of
/// an overwrite, and the next pass makes it a revision of its own, one after the first. A further
/// pass finds nothing. Break: the projection of a pass writes over every edit, and the root holds
/// the text of before.
#[test]
fn a_save_of_another_file_before_the_projection_becomes_its_own_revision() {
    for second in SECOND {
        let case = second[0].0;
        let dir = three_files();
        let root_path = config(&dir);
        let (manager, reconciler) = saving_after_the_flip(&dir, move || {
            for (path, text) in second {
                act(&root_path, path, *text);
            }
        });
        let base = current(&manager);
        write(&dir, "server.toml", b"# first\n");
        let said = logged(|| {
            let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
            assert_eq!(done.applied.len(), 1, "{case}: {done:?}");
            assert!(done.restored.is_empty(), "{case}: {done:?}");
        });
        assert_eq!(current(&manager), base + 1, "{case}");
        for (path, text) in second {
            assert_eq!(root(&dir, path).as_deref(), *text, "{path} in the root");
            assert_eq!(
                at(&manager, base + 1, path),
                at(&manager, base, path),
                "{path} in the revision of the first file"
            );
        }
        assert!(copies(&dir).is_empty(), "{case}");
        assert!(!said.contains("the text is kept"), "{case}: {said}");

        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(done.refused.is_empty(), "{case}: {done:?}");
        assert_eq!(done.applied.len(), 1, "{case}: {done:?}");
        assert_eq!(current(&manager), base + 2, "{case}");
        for (path, text) in second {
            assert_eq!(at(&manager, base + 2, path).as_deref(), *text, "{path}");
            assert_eq!(root(&dir, path).as_deref(), *text, "{path} after");
        }
        assert_eq!(
            at(&manager, base + 2, "server.toml").as_deref(),
            Some(&b"# first\n"[..]),
            "{case}"
        );
        assert!(copies(&dir).is_empty(), "{case}");
        let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
        assert!(done.is_empty(), "{case}: {done:?}");
    }
}

/// The same with the thread of the watcher: the event of the second save starts the next pass, so
/// nobody has to save the file again.
#[test]
fn the_watcher_takes_a_save_made_before_the_projection_of_another() {
    let dir = three_files();
    let root_path = config(&dir);
    let (manager, _) = saving_after_the_flip(&dir, move || {
        act(&root_path, "node.toml", Some(b"# later\n"));
    });
    let base = current(&manager);
    // Saved before the start. The pass of the start waits for no quiet moment, and a save empties its
    // file before it writes. So a save beside that pass can be read empty, and its text then comes
    // before the projection of the empty file and goes to a copy.
    write(&dir, "server.toml", b"# first\n");
    let watcher = Watcher::start(Arc::clone(&manager), || UnixSeconds::new(200));
    super::wait_until("both saves to be running", || {
        running_file(&manager, "node.toml").as_deref() == Some(&b"# later\n"[..])
            && running_file(&manager, "server.toml").as_deref() == Some(&b"# first\n"[..])
    });
    drop(watcher);
    assert_eq!(
        current(&manager),
        base + 2,
        "the second save came with a pass of its own"
    );
    assert!(copies(&dir).is_empty());
}

/// A bad second file in that moment stays on the disk, and the next pass refuses it with its
/// reason. The revision of the first file keeps running.
#[test]
fn a_bad_save_before_the_projection_of_another_is_refused_at_the_next_pass() {
    let dir = three_files();
    let root_path = config(&dir);
    let (manager, reconciler) = saving_after_the_flip(&dir, move || {
        act(&root_path, "node.toml", Some(b"listen = \n"));
    });
    let base = current(&manager);
    write(&dir, "server.toml", b"# first\n");
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!((done.applied.len(), done.refused.len()), (1, 0), "{done:?}");
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!((done.applied.len(), done.refused.len()), (0, 1), "{done:?}");
    assert!(done.refused[0].1.contains("node.toml"), "{done:?}");
    assert_eq!(
        root(&dir, "node.toml").as_deref(),
        Some(&b"listen = \n"[..])
    );
    assert_eq!(current(&manager), base + 1);
    assert!(copies(&dir).is_empty());
}

/// A second change of the file of the command itself in that moment: a later text, a file made again
/// after the command deleted it, and each change that puts back what ran before, which is what the
/// record names. The command wins, the later text goes to a copy, an empty one for a deletion, and
/// the log warns. Break: the pass leaves every edit, and the later text stays in the root. Break:
/// the record alone says whose file it is, and what ran before is written over with no copy.
#[test]
fn a_second_save_of_the_same_file_before_its_projection_is_kept_as_a_copy() {
    const FIRST: &[u8] = b"# first\n";
    const LATER: &[u8] = b"# later\n";
    for (path, first, second) in [
        ("server.toml", Some(FIRST), Some(LATER)),
        ("notes/old.md", None, Some(LATER)),
        ("server.toml", Some(FIRST), Some(&b"# the beginning\n"[..])),
        ("notes/new.md", Some(FIRST), None),
        ("notes/old.md", None, Some(b"# a note\n")),
    ] {
        let case = format!("{path} {:?}", second.map(String::from_utf8_lossy));
        let dir = three_files();
        let root_path = config(&dir);
        let (manager, reconciler) = saving_after_the_flip(&dir, move || {
            act(&root_path, path, second);
        });
        let base = current(&manager);
        act(&config(&dir), path, first);
        let said = logged(|| {
            let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
            assert_eq!(done.applied.len(), 1, "{case}: {done:?}");
        });
        assert_eq!(root(&dir, path).as_deref(), first, "{case}");
        assert_eq!(
            copies(&dir),
            [second.unwrap_or_default().to_vec()],
            "{case}"
        );
        assert!(said.contains("the text is kept"), "{case}: {said}");
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(done.is_empty(), "{case}: {done:?}");
        assert_eq!(current(&manager), base + 1, "{case}");
    }
}

/// A person edits `records.zone` of the zone `a`, and renames its directory to `b` before the
/// projection. The file of the command comes back in `a` alone, so the next pass refuses half a
/// zone and puts `a/zone.toml` back too. The pass after it finds two zones of one apex, and names
/// both. Both texts of `b` stay. Once `a` is deleted, the next pass takes `b`.
#[test]
fn a_zone_renamed_before_the_projection_of_its_edit_waits_for_the_old_directory_to_go() {
    let records = |serial: u32| {
        format!(
            "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. {serial} 3600 600 604800 300\n\
             @ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n"
        )
    };
    let dir = three_files();
    let zones = config(&dir).join("zones");
    let (from, to) = (zones.join("a"), zones.join("b"));
    write(&dir, "zones/a/zone.toml", b"name = \"home.arpa\"\n");
    write(&dir, "zones/a/records.zone", records(1).as_bytes());
    {
        let (_, reconciler) = reopened(&dir);
        let done = reconciler.reconcile(UnixSeconds::new(160)).unwrap();
        assert_eq!(done.applied.len(), 1, "{done:?}");
    }
    let old = from.clone();
    let (manager, reconciler) =
        saving_after_the_flip(&dir, move || std::fs::rename(&old, &to).unwrap());
    write(&dir, "zones/a/records.zone", records(2).as_bytes());
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");

    let whole = |case: &str| {
        assert_eq!(
            root(&dir, "zones/b/zone.toml").as_deref(),
            Some(&b"name = \"home.arpa\"\n"[..]),
            "{case}"
        );
        assert_eq!(
            root(&dir, "zones/b/records.zone"),
            Some(records(2).into_bytes()),
            "{case}"
        );
    };
    whole("after the edit");
    for (now, why) in [
        (300, "zones/a/zone.toml, setting zones: is missing"),
        (400, "zones a and b are both called home.arpa"),
    ] {
        let done = reconciler.reconcile(UnixSeconds::new(now)).unwrap();
        assert_eq!((done.applied.len(), done.refused.len()), (0, 1), "{done:?}");
        assert!(done.refused[0].1.contains(why), "{now}: {done:?}");
        whole("after a refusal");
    }
    std::fs::remove_dir_all(&from).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(500)).unwrap();
    assert_eq!((done.applied.len(), done.refused.len()), (1, 0), "{done:?}");
    whole("at the end");
    assert_eq!(
        running_file(&manager, "zones/b/records.zone"),
        Some(records(2).into_bytes())
    );
    assert_eq!(running_file(&manager, "zones/a/zone.toml"), None);
}

/// A change by the API keeps its rule: it wins over the save of any file in that moment, an edit,
/// a new file or a deletion, and each text goes to a copy. Break: the rule of a pass for every
/// command, and the saves stay in the root.
#[test]
fn a_change_by_the_api_wins_over_a_save_of_another_file_before_its_projection() {
    let dir = three_files();
    let root_path = config(&dir);
    let (manager, reconciler) = saving_after_the_flip(&dir, move || {
        act(&root_path, "node.toml", Some(b"# later\n"));
        act(&root_path, "notes/new.md", Some(b"# new\n"));
        act(&root_path, "notes/old.md", None);
    });
    let base = current(&manager);
    api_edit(&manager, "api", 200);
    assert_eq!(root(&dir, "node.toml").as_deref(), Some(&b"# node\n"[..]));
    assert_eq!(root(&dir, "notes/new.md"), None);
    assert_eq!(
        root(&dir, "notes/old.md").as_deref(),
        Some(&b"# a note\n"[..])
    );
    // The empty copy is the one of the deletion.
    assert_eq!(
        copies(&dir),
        [b"".to_vec(), b"# later\n".to_vec(), b"# new\n".to_vec()]
    );
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(current(&manager), base + 1);
}

/// A new file and an edited one that are not text, and that no source names, make no command, and
/// the log says that they are left alone. The projection of another file of the pass leaves them
/// too. A change by the API writes the running text back and keeps both texts as copies.
#[test]
fn a_pass_leaves_a_file_that_is_not_text_and_makes_no_command() {
    let dir = three_files();
    let (manager, reconciler) = saving_after_the_flip(&dir, || {});
    write(&dir, "server.toml", b"# first\n");
    for path in ["notes/new.md", "notes/old.md"] {
        write(&dir, path, LATIN);
    }
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!((done.applied.len(), done.refused.len()), (1, 0), "{done:?}");
    for path in ["notes/new.md", "notes/old.md"] {
        assert_eq!(root(&dir, path).as_deref(), Some(LATIN), "{path}");
    }
    assert!(copies(&dir).is_empty());

    api_edit(&manager, "api", 300);
    assert_eq!(root(&dir, "notes/new.md"), None);
    assert_eq!(
        root(&dir, "notes/old.md").as_deref(),
        Some(&b"# a note\n"[..])
    );
    assert_eq!(copies(&dir), [LATIN.to_vec(), LATIN.to_vec()]);
}

/// The record of what the server wrote is lost or damaged between the walk and the projection of a
/// pass, and a person saves, adds and deletes other files in that moment. Nothing then tells that
/// work from a write of the server, so the projection writes the running text over it, keeps a copy,
/// an empty one for the deletion, warns with the name of each file, and builds the record again. The
/// next pass judges the files as before. The same holds in a pass of two files, whose last projection
/// builds the record. Break: the pass leaves the save with no record too, and each later pass judges
/// nothing. Break: a missing file is no work of a person, and the deletion is undone with no word.
#[test]
fn a_pass_that_lost_the_record_builds_it_again() {
    for (damaged, files) in [
        (false, &["server.toml"][..]),
        (true, &["server.toml"]),
        (false, &["blocking.toml", "server.toml"]),
    ] {
        let case = format!("damaged {damaged}, {files:?}");
        let dir = three_files();
        let root_path = config(&dir);
        let kept = dir.path().join("state").join(crate::projected::FILE);
        let (manager, reconciler) = saving_after_the_flip(&dir, move || {
            match damaged {
                true => std::fs::write(&kept, "files = ").unwrap(),
                false => std::fs::remove_file(&kept).unwrap(),
            }
            act(&root_path, "node.toml", Some(b"# later\n"));
            act(&root_path, "notes/new.md", Some(b"# new\n"));
            act(&root_path, "notes/old.md", None);
        });
        for path in files {
            write(&dir, path, b"# first\n");
        }
        let said = logged(|| {
            let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
            assert_eq!(done.applied.len(), files.len(), "{case}: {done:?}");
        });
        assert_eq!(
            root(&dir, "node.toml").as_deref(),
            Some(&b"# node\n"[..]),
            "{case}"
        );
        assert_eq!(root(&dir, "notes/new.md"), None, "{case}");
        assert_eq!(
            root(&dir, "notes/old.md").as_deref(),
            Some(&b"# a note\n"[..]),
            "{case}"
        );
        assert_eq!(
            copies(&dir),
            [b"".to_vec(), b"# later\n".to_vec(), b"# new\n".to_vec()],
            "{case}"
        );
        for path in ["node.toml", "notes/new.md", "notes/old.md"] {
            assert!(
                said.lines()
                    .any(|line| line.contains("the text is kept") && line.contains(path)),
                "{case}: {path}: {said}"
            );
        }
        assert!(
            said.contains("rebuilt the record of what this server wrote"),
            "{case}: {said}"
        );

        write(&dir, "node.toml", b"# again\n");
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert_eq!(done.unjudged, None, "{case}");
        assert_eq!(done.applied.len(), 1, "{case}: {done:?}");
        assert_eq!(
            running_file(&manager, "node.toml").as_deref(),
            Some(&b"# again\n"[..]),
            "{case}"
        );
    }
}

/// A change of the API that adds a file while there is no record writes the file with no copy and no
/// warning: the revision before did not hold it, so nobody deleted it. Break: every missing file
/// counts as a deletion with no record.
#[test]
fn a_file_that_the_api_adds_with_no_record_is_no_deletion() {
    let dir = three_files();
    let (manager, _) = saving_after_the_flip(&dir, || {});
    std::fs::remove_file(dir.path().join("state").join(crate::projected::FILE)).unwrap();
    let command = Command {
        id: CommandId::new("api-add").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::CreateFile {
            path: PathBuf::from("notes/new.md"),
            content: "# new\n".into(),
        },
    };
    let said = logged(|| {
        manager.submit(command, UnixSeconds::new(200)).unwrap();
    });
    assert_eq!(root(&dir, "notes/new.md").as_deref(), Some(&b"# new\n"[..]));
    assert!(copies(&dir).is_empty());
    assert!(!said.contains("the text is kept"), "{said}");
}

/// A file that this server wrote and did not finish writing is no save of a person, so the
/// projection of a pass still brings it up to the running revision. Break: a pass leaves every file
/// that its command does not carry, and the old text stays after the projection.
#[test]
fn a_pass_still_finishes_what_the_server_did_not_write_back() {
    let dir = three_files();
    let root_path = config(&dir);
    let later = root_path.join("node.toml");
    let (manager, reconciler) = saving_after_the_flip(&dir, || {});
    // The API writes `node.toml`, and the root then gets the text of before again, which the
    // record is made to name as this server's.
    let command = Command {
        id: CommandId::new("api-node").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("node.toml"),
            content: "# by the api\n".into(),
        },
    };
    manager.submit(command, UnixSeconds::new(160)).unwrap();
    std::fs::write(&later, b"# node\n").unwrap();
    record_as_ours(&manager, "node.toml", Some(b"# node\n"));
    write(&dir, "server.toml", b"# first\n");
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    // Written by the projection of the command, so nothing is left for the put-back of the pass.
    assert!(done.restored.is_empty(), "{done:?}");
    assert_eq!(
        root(&dir, "node.toml").as_deref(),
        Some(&b"# by the api\n"[..])
    );
    assert!(copies(&dir).is_empty());
}

/// The running source names an absent `blocklists/x.txt`. One save deletes `a-note.txt`, adds the
/// list as Latin-1 bytes and takes the source away. The walk finds the list named by the running
/// source, and the commands keep the order of their paths: the deletion, `blocking.toml`, then the
/// list, which needs no source to apply. A deletion can be what makes room for the list under a
/// bound of the whole set, so it stays before the list. The pass refuses nothing,
/// and after a restart and another pass the list still runs. Break: every list of bytes first, and
/// the list comes before the deletion.
#[test]
fn a_list_whose_source_the_save_takes_away_enters_in_the_order_of_the_paths() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    write(&dir, "a-note.txt", b"# a note\n");
    reconciler.reconcile(UnixSeconds::new(120)).unwrap();
    let source = source("blocklists/x.txt");
    api_blocking(&manager, &source);
    let base = current(&manager);

    std::fs::remove_file(config(&dir).join("a-note.txt")).unwrap();
    write(&dir, "blocklists/x.txt", LATIN);
    write(&dir, "blocking.toml", b"");
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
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
    let done = reconciler
        .reconcile_at_start(UnixSeconds::new(1000))
        .unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(1100))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        running_file(&manager, "blocklists/x.txt").as_deref(),
        Some(LATIN)
    );
    assert_eq!(root(&dir, "blocklists/x.txt").as_deref(), Some(LATIN));
    assert!(copies(&dir).is_empty());
}

/// A change of `blocking.toml` through the API, as `reading` makes it.
pub(super) fn api_blocking(manager: &ConfigManager, text: &str) {
    let command = Command {
        id: CommandId::new("api-blocking").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("blocking.toml"),
            content: text.into(),
        },
    };
    manager.submit(command, UnixSeconds::new(150)).unwrap();
}

/// The running source names an absent `blocklists/X.txt`. One save corrects the path to
/// `blocklists/x.txt` and adds that list as Latin-1 bytes. Only the changed `blocking.toml` names
/// the list, which comes after `blocking.toml` in the order of the paths, and meets the source that
/// names it. Both enter in one pass, with no refusal. Break: every list of bytes
/// first,
/// and the check refuses the list, because the running source names it in another case.
#[test]
fn a_list_that_only_the_changed_source_names_comes_after_it() {
    let (dir, manager, reconciler) = reading(&source("blocklists/X.txt"));
    write(&dir, "blocking.toml", source("blocklists/x.txt").as_bytes());
    write(&dir, "blocklists/x.txt", LATIN);
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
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
