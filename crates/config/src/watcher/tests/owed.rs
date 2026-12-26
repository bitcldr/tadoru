//! A list of bytes whose source the same save takes away enters after a stop between its command
//! and the command of `blocking.toml`, by the record of the lists that a pass owes. Each case runs
//! once with no stop, as the control, and once for each stop, and the two end the same.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::pass::{
    OLD, at as file_at, before, copies, crashed_before, current, reopened, root, rows,
    running_with, write,
};
use super::*;
use crate::command::{AFTER_COMMAND, BEFORE_COMMAND, CRASH_BEFORE, CrashBefore};
use crate::watcher::pending::{self, Pending};

/// Latin-1 bytes other than `LATIN`.
const OTHER: &[u8] = b"na\xefve.example\n";

/// Where a pass stops.
#[derive(Debug, Clone, Copy)]
enum Stop {
    /// It does not.
    None,
    /// Before the command at this place.
    Before(usize),
    /// Inside the command at this place, at this point of the write path.
    Inside(usize, CrashBefore),
    /// After the outcome of the command at this place, before its lists leave the record.
    After(usize),
}

/// What the record of the lists that a pass owes holds in the state root of `dir`.
fn owed(dir: &tempfile::TempDir) -> Option<Pending> {
    match pending::Record::read(&dir.path().join("state")) {
        pending::Record::Absent => None,
        pending::Record::Kept(_, owed) => Some(owed),
        pending::Record::Unusable(why) | pending::Record::Unreadable(why) => {
            panic!("the record does not read: {why}")
        }
    }
}

fn owes(dir: &tempfile::TempDir, path: &str, bytes: &[u8]) -> bool {
    owed(dir).is_some_and(|owed| owed.owes(Path::new(path), &digest_of(bytes)))
}

/// A pass of `reconciler` that panics at `stop`, with the panic asserted.
fn stopped(stop: Stop, reconciler: &Reconciler) {
    match stop {
        Stop::None => {
            reconciler.reconcile(UnixSeconds::new(200)).unwrap();
        }
        Stop::Before(at) => crashed_before(at, reconciler),
        Stop::Inside(at, point) => {
            let mut result = None;
            before(
                at,
                move || CRASH_BEFORE.with(|crash| crash.set(Some(point))),
                || {
                    result = Some(catch_unwind(AssertUnwindSafe(|| {
                        reconciler.reconcile(UnixSeconds::new(200))
                    })))
                },
            );
            CRASH_BEFORE.with(|crash| crash.set(None));
            let error = result.unwrap().expect_err("the pass did not stop");
            let said = error.downcast_ref::<String>().unwrap();
            assert!(said.contains(&format!("{point:?}")), "{said}");
        }
        Stop::After(at) => {
            AFTER_COMMAND.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |place| {
                    if place == at {
                        std::panic::panic_any("a stop after an outcome, for a test");
                    }
                }))
            });
            let result = catch_unwind(AssertUnwindSafe(|| {
                reconciler.reconcile(UnixSeconds::new(200))
            }));
            AFTER_COMMAND.with(|hook| *hook.borrow_mut() = None);
            assert!(result.is_err(), "the pass did not stop");
        }
    }
}

/// The running bytes of each path of `paths`, the bytes of the root at each, and whether the
/// record is gone and no copy is kept.
type End = Vec<(String, Option<Vec<u8>>, Option<Vec<u8>>)>;

fn end(dir: &tempfile::TempDir, manager: &ConfigManager, paths: &[&str]) -> End {
    assert!(owed(dir).is_none(), "the record stays: {:?}", owed(dir));
    assert!(copies(dir).is_empty());
    paths
        .iter()
        .map(|path| {
            (
                path.to_string(),
                running_file(manager, path),
                root(dir, path),
            )
        })
        .collect()
}

/// Save `save` (`None` deletes) over what `made` makes, run one pass that stops at `stop`, open the
/// roots again where it stopped, and run the pass of a start and one more pass. Before the reopen:
/// the commands before the stop are in their revisions and the ledger, the list `owed_list` is
/// still owed by the record, and the root holds the save. Then the end, for the paths of `save`.
fn run(
    made: &dyn Fn() -> (tempfile::TempDir, Arc<ConfigManager>),
    save: &[(&str, Option<&[u8]>)],
    owed_list: (&str, &[u8]),
    stop: Stop,
) -> End {
    let (dir, manager) = made();
    let reconciler = Reconciler::new(Arc::clone(&manager));
    let base = current(&manager);
    let ledger = rows(&manager).len();
    for (path, bytes) in save {
        match bytes {
            Some(bytes) => write(&dir, path, bytes),
            None => std::fs::remove_file(config(&dir).join(path)).unwrap(),
        }
    }
    stopped(stop, &reconciler);
    let paths: Vec<&str> = save.iter().map(|(path, _)| *path).collect();
    if let Stop::None = stop {
        return end(&dir, &manager, &paths);
    }
    // What a stop at that place leaves: the revision, the rows and the state of the last.
    let (added, revisions, last) = match stop {
        Stop::None => unreachable!(),
        Stop::Before(at) => (at, at, None),
        Stop::Inside(at, CrashBefore::Mark) => (at + 1, at, Some(CommandState::Received)),
        Stop::Inside(at, CrashBefore::Flip) => (at + 1, at, Some(CommandState::Staged)),
        Stop::Inside(at, _) | Stop::After(at) => (at + 1, at + 1, Some(CommandState::Activated)),
    };
    assert_eq!(current(&manager), base + revisions as u64, "{stop:?}");
    let after = rows(&manager);
    assert_eq!(after.len(), ledger + added, "{stop:?}: {after:?}");
    if let Some(last) = last {
        assert_eq!(after.last().unwrap().1, last, "{stop:?}: {after:?}");
    }
    // The change of `blocking.toml` is in, and the list is still owed.
    assert_eq!(
        file_at(&manager, base + 1, "blocking.toml"),
        save.iter()
            .find(|(path, _)| *path == "blocking.toml")
            .and_then(|(_, bytes)| bytes.map(<[u8]>::to_vec)),
        "{stop:?}"
    );
    assert!(
        owes(&dir, owed_list.0, owed_list.1),
        "{stop:?}: {:?}",
        owed(&dir)
    );
    for (path, bytes) in save {
        assert_eq!(root(&dir, path).as_deref(), *bytes, "{stop:?} {path}");
    }
    drop((reconciler, manager));

    let (manager, reconciler) = reopened(&dir);
    let done = reconciler
        .reconcile_at_start(UnixSeconds::new(1000))
        .unwrap();
    assert!(done.refused.is_empty(), "{stop:?}: {:?}", done.refused);
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(1100))
            .unwrap()
            .is_empty(),
        "{stop:?}"
    );
    end(&dir, &manager, &paths)
}

/// Each stop of `stops`, against the control with no stop: the same end, with the list running as
/// `list` at its own spelling.
fn each_stop(
    made: &dyn Fn() -> (tempfile::TempDir, Arc<ConfigManager>),
    save: &[(&str, Option<&[u8]>)],
    list: (&str, &[u8]),
    stops: &[Stop],
) {
    let control = run(made, save, list, Stop::None);
    let running = control
        .iter()
        .find(|(path, _, _)| path == list.0)
        .map(|(_, running, _)| running.clone());
    assert_eq!(running, Some(Some(list.1.to_vec())), "{control:?}");
    for stop in stops {
        assert_eq!(run(made, save, list, *stop), control, "{stop:?}");
    }
}

const X: &str = "blocklists/x.txt";

/// The stops of a pass whose list is its command at `at`, the last one: before it, inside it before
/// its row says `staged`, before its flip and before its projection, and after its outcome.
fn stops_at(at: usize) -> Vec<Stop> {
    vec![
        Stop::Before(at),
        Stop::Inside(at, CrashBefore::Mark),
        Stop::Inside(at, CrashBefore::Flip),
        Stop::Inside(at, CrashBefore::Projection),
        Stop::After(at),
    ]
}

/// The running source names `blocklists/x.txt`. One save makes the list Latin-1 and takes the
/// source away, or points it at another list. Each stop between `blocking.toml` and the list, and
/// in the list, ends as the pass with no stop: the list runs byte for byte. Break: write the record
/// after the commands, or take the list out of it before its command, and the start leaves the list
/// out.
#[test]
fn a_list_whose_source_the_save_takes_away_survives_a_stop() {
    let made = || running_with(&source(X), Some(OLD));
    for blocking in [String::new(), source("blocklists/y.txt")] {
        each_stop(
            &made,
            &[
                ("blocking.toml", Some(blocking.as_bytes())),
                (X, Some(LATIN)),
            ],
            (X, LATIN),
            &stops_at(1),
        );
    }
}

/// A deletion between `blocking.toml` and the list: a stop before the deletion, before the list and
/// inside it.
#[test]
fn a_deletion_between_the_source_and_the_list_keeps_the_list() {
    let made = || {
        let (dir, manager) = running_with(&source(X), Some(OLD));
        write(&dir, "blocklists/a.txt", b"a.example\n");
        Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(170))
            .unwrap();
        (dir, manager)
    };
    let mut stops = vec![Stop::Before(1)];
    stops.extend(stops_at(2));
    each_stop(
        &made,
        &[
            ("blocking.toml", Some(b"")),
            ("blocklists/a.txt", None),
            (X, Some(LATIN)),
        ],
        (X, LATIN),
        &stops,
    );
}

/// Two lists, where the first keeps its source and the second loses it: a stop before the second.
#[test]
fn the_second_of_two_lists_keeps_its_place_when_only_it_loses_its_source() {
    let both = format!(
        "{}{}",
        source(X),
        source("blocklists/y.txt").replace("home", "next")
    );
    let made = || {
        let (dir, manager) = running_with(&both, Some(OLD));
        write(&dir, "blocklists/y.txt", OLD);
        Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(170))
            .unwrap();
        (dir, manager)
    };
    let kept = source(X);
    each_stop(
        &made,
        &[
            ("blocking.toml", Some(kept.as_bytes())),
            (X, Some(LATIN)),
            ("blocklists/y.txt", Some(OTHER)),
        ],
        ("blocklists/y.txt", OTHER),
        &stops_at(2),
    );
}

/// `blocking.toml` deleted rather than emptied, with the list added.
#[test]
fn a_list_added_with_the_deletion_of_blocking_toml_survives_a_stop() {
    let made = || running_with(&source(X), None);
    each_stop(
        &made,
        &[("blocking.toml", None), (X, Some(LATIN))],
        (X, LATIN),
        &stops_at(1),
    );
}

/// Two sources name absent `blocklists/x.txt` and `blocklists/X.txt`. One save empties
/// `blocking.toml` and adds Latin-1 `x.txt`. A stop between the two ends as the control: the list
/// runs at the spelling `x.txt`, and nothing at `X.txt`.
#[test]
fn a_list_that_another_source_names_in_another_case_survives_a_stop() {
    let both = format!(
        "{}{}",
        source(X),
        source("blocklists/X.txt").replace("home", "next")
    );
    let made = || running_with(&both, None);
    let save: &[(&str, Option<&[u8]>)] = &[("blocking.toml", Some(b"")), (X, Some(LATIN))];
    each_stop(&made, save, (X, LATIN), &stops_at(1));
    let (dir, manager) = made();
    for (path, bytes) in save {
        match bytes {
            Some(bytes) => write(&dir, path, bytes),
            None => unreachable!(),
        }
    }
    crashed_before(1, &Reconciler::new(Arc::clone(&manager)));
    drop(manager);
    let (manager, reconciler) = reopened(&dir);
    reconciler
        .reconcile_at_start(UnixSeconds::new(1000))
        .unwrap();
    let revision = current(&manager);
    let paths: Vec<PathBuf> = manager
        .recorded_digests(Revision::new(revision))
        .unwrap()
        .into_keys()
        .filter(|path| path.starts_with("blocklists"))
        .collect();
    assert_eq!(paths, [PathBuf::from(X)]);
}

/// A second stop, in the pass of the start: the save stops before its deletion, and the start
/// stops again before the list. The record still owes the list, and the second start takes it.
/// Break: owe only the lists after a change of `blocking.toml`, and the second start leaves it out.
#[test]
fn a_second_stop_in_the_pass_of_the_start_keeps_the_list() {
    let (dir, manager) = running_with(&source(X), Some(OLD));
    write(&dir, "blocklists/a.txt", b"a.example\n");
    let reconciler = Reconciler::new(Arc::clone(&manager));
    reconciler.reconcile(UnixSeconds::new(170)).unwrap();
    write(&dir, "blocking.toml", b"");
    std::fs::remove_file(config(&dir).join("blocklists/a.txt")).unwrap();
    write(&dir, X, LATIN);
    crashed_before(1, &reconciler);
    drop((reconciler, manager));

    let (manager, reconciler) = reopened(&dir);
    let base = current(&manager);
    crashed_before(1, &reconciler);
    assert_eq!(current(&manager), base + 1);
    assert_eq!(file_at(&manager, base + 1, X).as_deref(), Some(OLD));
    assert!(owes(&dir, X, LATIN), "{:?}", owed(&dir));
    drop((reconciler, manager));

    let (manager, reconciler) = reopened(&dir);
    assert_eq!(
        reconciler
            .reconcile_at_start(UnixSeconds::new(1000))
            .unwrap()
            .applied
            .len(),
        1
    );
    assert_eq!(running_file(&manager, X).as_deref(), Some(LATIN));
    assert!(owed(&dir).is_none());
}

/// The record is on disk before the first command of the pass, owes the list with the digest of its
/// bytes before each command, and is gone after the pass. A list of bytes with no change of
/// `blocking.toml`, and a change of `blocking.toml` with a list of text, write none. Break: write
/// the record after the commands, and the step before the first command finds none.
#[test]
fn the_record_is_written_before_the_source_goes_and_only_then() {
    let (dir, manager) = running_with(&source(X), Some(OLD));
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "blocking.toml", b"");
    write(&dir, X, LATIN);
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let kept = std::rc::Rc::clone(&seen);
    let state = dir.path().join("state");
    BEFORE_COMMAND.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |place| {
            let owes = match pending::Record::read(&state) {
                pending::Record::Kept(_, owed) => owed.owes(Path::new(X), &digest_of(LATIN)),
                _ => false,
            };
            kept.borrow_mut().push((place, owes));
        }))
    });
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .applied
            .len(),
        2
    );
    BEFORE_COMMAND.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(*seen.borrow(), [(0, true), (1, true)]);
    assert!(owed(&dir).is_none());

    for (blocking, list) in [
        (None, LATIN),
        (Some(&b"# saved\n"[..]), OTHER),
        (Some(b""), TEXT_LIST),
    ] {
        let (dir, manager) = running_with(&source(X), Some(OLD));
        let reconciler = Reconciler::new(Arc::clone(&manager));
        if let Some(blocking) = blocking {
            write(&dir, "blocking.toml", blocking);
        }
        write(&dir, X, list);
        let found = std::rc::Rc::new(std::cell::Cell::new(false));
        let kept = std::rc::Rc::clone(&found);
        let state = dir.path().join("state");
        BEFORE_COMMAND.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_| {
                if !matches!(pending::Record::read(&state), pending::Record::Absent) {
                    kept.set(true);
                }
            }))
        });
        reconciler.reconcile(UnixSeconds::new(200)).unwrap();
        BEFORE_COMMAND.with(|hook| *hook.borrow_mut() = None);
        let wanted = list == OTHER;
        assert_eq!(found.get(), wanted, "{blocking:?}");
        assert_eq!(running_file(&manager, X).as_deref(), Some(list));
    }
}

/// A list of text.
const TEXT_LIST: &[u8] = b"text.example\n";

/// Sources on `x.txt` and `X.txt`. One save keeps only `X.txt`, adds Latin-1 `x.txt`, and edits
/// `server.toml`. The check refuses the list for the other case, and the list leaves the record
/// with its outcome: a stop before `server.toml` finds it owed no more, and the start does not
/// judge it again, as the control does not. The projection of `server.toml` leaves the list in the
/// root, in the start as in the control. Break: no removal after an outcome, and the start judges it
/// again.
#[test]
fn a_refused_list_leaves_the_record_with_its_outcome() {
    let both = format!(
        "{}{}",
        source(X),
        source("blocklists/X.txt").replace("home", "next")
    );
    let only = source("blocklists/X.txt").replace("home", "next");
    for stop in [false, true] {
        let (dir, manager) = running_with(&both, None);
        let reconciler = Reconciler::new(Arc::clone(&manager));
        write(&dir, "blocking.toml", only.as_bytes());
        write(&dir, X, LATIN);
        write(&dir, "server.toml", b"# saved\n");
        let ledger = rows(&manager).len();
        match stop {
            true => crashed_before(2, &reconciler),
            false => {
                let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
                assert_eq!(done.refused.len(), 1, "{done:?}");
            }
        }
        assert!(!owes(&dir, X, LATIN), "{stop}: {:?}", owed(&dir));
        drop((reconciler, manager));
        let (manager, reconciler) = reopened(&dir);
        reconciler
            .reconcile_at_start(UnixSeconds::new(1000))
            .unwrap();
        let rows = rows(&manager);
        let judged = rows[ledger..]
            .iter()
            .filter(|row| row.2.contains("x.txt"))
            .count();
        assert_eq!(judged, 1, "{stop}: {rows:?}");
        assert_eq!(running_file(&manager, X), None);
        // In one pass, the command of `server.toml` leaves the file of another command. After a
        // stop, no command of the pass of the start takes the list, and that pass leaves it too.
        assert_eq!(root(&dir, X).as_deref(), Some(LATIN), "{stop}");
        assert!(copies(&dir).is_empty(), "{stop}");
        assert!(owed(&dir).is_none(), "{stop}");
    }
}

/// After a stop, the list is saved again with other bytes, then with the bytes of the record again,
/// or deleted and made again. The walk that sees it changed or gone retires it, so the bytes of the
/// record that come back later are a list that no source names, left out with the warning of task
/// 10b. Break: no retirement in a pass with no command, and the bytes that come back enter.
#[test]
fn a_list_changed_or_deleted_after_the_stop_is_owed_no_more() {
    for deleted in [false, true] {
        let (dir, manager) = running_with(&source(X), None);
        let reconciler = Reconciler::new(Arc::clone(&manager));
        write(&dir, "blocking.toml", b"");
        write(&dir, X, LATIN);
        crashed_before(1, &reconciler);
        drop((reconciler, manager));
        match deleted {
            true => std::fs::remove_file(config(&dir).join(X)).unwrap(),
            false => write(&dir, X, OTHER),
        }
        let (manager, reconciler) = reopened(&dir);
        assert!(
            reconciler
                .reconcile_at_start(UnixSeconds::new(1000))
                .unwrap()
                .applied
                .is_empty()
        );
        assert!(owed(&dir).is_none(), "{deleted}");
        write(&dir, X, LATIN);
        let said = logged(|| {
            assert!(
                reconciler
                    .reconcile(UnixSeconds::new(1100))
                    .unwrap()
                    .applied
                    .is_empty()
            )
        });
        assert!(said.contains("no path source names it"), "{said}");
        assert_eq!(running_file(&manager, X), None);
    }
}

/// The list applies and its removal from the record fails, so the record still names it. This
/// process takes it as spent, and the next pass writes the record without it. A change of the API
/// after that writes the generation over the root, and its row in the ledger spends the record, so
/// after a restart the bytes of the record saved again are no list that a pass owes. Break: take
/// the row of the change of the API as one of a pass, and the bytes saved again enter.
#[test]
fn a_judged_list_whose_removal_failed_is_not_owed_again() {
    let (dir, manager) = running_with(&source(X), Some(OLD));
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "blocking.toml", b"");
    write(&dir, X, LATIN);
    AFTER_COMMAND.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|place| {
            if place == 1 {
                pending::FAIL_NEXT_PUBLISH.with(|fail| fail.set(true));
            }
        }))
    });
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
    AFTER_COMMAND.with(|hook| *hook.borrow_mut() = None);
    assert!(said.contains("takes it as spent"), "{said}");
    assert!(owes(&dir, X, LATIN));
    assert!(manager.list_spent(Path::new(X), &digest_of(LATIN)));

    // The API writes the list over, and the root follows. The next pass finds the record gone.
    let command = Command {
        id: CommandId::new("api-list").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from(X),
            content: "api.example\n".into(),
        },
    };
    manager.submit(command, UnixSeconds::new(300)).unwrap();
    // The record still names the list, and the ledger spends it: a process with no spent set, as
    // after a restart, owes it no more either.
    assert!(owes(&dir, X, LATIN));
    drop((reconciler, manager));
    let (manager, reconciler) = reopened(&dir);
    write(&dir, X, LATIN);
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(400))
            .unwrap()
            .applied
            .is_empty()
    );
    assert_eq!(
        running_file(&manager, X).as_deref(),
        Some(&b"api.example\n"[..])
    );
    assert!(owed(&dir).is_none());

    // With no change of the API, the next pass takes the spent list out of the record.
    let (dir, manager) = running_with(&source(X), None);
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "blocking.toml", b"");
    write(&dir, X, LATIN);
    AFTER_COMMAND.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|place| {
            if place == 1 {
                pending::FAIL_NEXT_PUBLISH.with(|fail| fail.set(true));
            }
        }))
    });
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    AFTER_COMMAND.with(|hook| *hook.borrow_mut() = None);
    assert!(owes(&dir, X, LATIN));
    let ledger = rows(&manager).len();
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(300))
            .unwrap()
            .is_empty()
    );
    assert_eq!(rows(&manager).len(), ledger);
    assert!(owed(&dir).is_none());
    assert!(!manager.list_spent(Path::new(X), &digest_of(LATIN)));
}

/// A refused list whose removal from the record fails: this process takes it as spent, so the next
/// pass does not judge it again, writes the record without it, and forgets it, as a pass with no
/// failure. Break: no spent set, and the next pass judges it again.
#[test]
fn a_refused_list_whose_removal_failed_is_not_judged_again() {
    let both = format!(
        "{}{}",
        source(X),
        source("blocklists/X.txt").replace("home", "next")
    );
    let only = source("blocklists/X.txt").replace("home", "next");
    let (dir, manager) = running_with(&both, None);
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "blocking.toml", only.as_bytes());
    write(&dir, X, LATIN);
    AFTER_COMMAND.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|place| {
            if place == 1 {
                pending::FAIL_NEXT_PUBLISH.with(|fail| fail.set(true));
            }
        }))
    });
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    AFTER_COMMAND.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(done.refused.len(), 1, "{done:?}");
    assert!(owes(&dir, X, LATIN));
    let ledger = rows(&manager).len();
    // The revision is the same, so a judged list made again would be answered by the ledger:
    // `Again::Below` of a start is what would judge it again.
    let done = reconciler
        .reconcile_at_start(UnixSeconds::new(300))
        .unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(rows(&manager).len(), ledger);
    assert!(owed(&dir).is_none());
    assert!(!manager.list_spent(Path::new(X), &digest_of(LATIN)));
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(400))
            .unwrap()
            .is_empty()
    );
}

/// The record cannot be written before the first command, or its flush fails after its rename: the
/// pass starts no command, so no revision and no row, and the root keeps the save. Where the flush
/// failed, the record that readers see is unconfirmed: the next pass flushes before its first
/// command, and where that flush fails too, it starts no command either. Once the disk takes it,
/// the next pass flushes first and then takes the save. Breaks: go on where the write fails, and
/// the change of `blocking.toml` runs; skip the flush where the record on disk is the one wanted,
/// and the second pass runs its commands.
#[test]
fn a_record_that_does_not_last_starts_no_command() {
    for flush in [false, true] {
        let (dir, manager) = running_with(&source(X), Some(OLD));
        let reconciler = Reconciler::new(Arc::clone(&manager));
        write(&dir, "blocking.toml", b"");
        write(&dir, X, LATIN);
        let base = current(&manager);
        let ledger = rows(&manager).len();
        let nothing_ran = |manager: &ConfigManager, step: &str| {
            assert_eq!(current(manager), base, "{flush} {step}");
            assert_eq!(rows(manager).len(), ledger, "{flush} {step}");
            assert_eq!(root(&dir, X).as_deref(), Some(LATIN), "{flush} {step}");
        };
        match flush {
            true => pending::FAIL_NEXT_FLUSH.with(|fail| fail.set(true)),
            false => pending::FAIL_NEXT_PUBLISH.with(|fail| fail.set(true)),
        }
        let error = reconciler
            .reconcile(UnixSeconds::new(200))
            .expect_err("the pass went on");
        assert!(error.to_string().contains(pending::FILE), "{error}");
        nothing_ran(&manager, "first");
        // A flush that failed after the rename published the record, so what readers see owes it.
        assert_eq!(owes(&dir, X, LATIN), flush);
        if flush {
            // The record on disk is the one the pass wants, and its flush fails again.
            pending::FAIL_NEXT_FLUSH.with(|fail| fail.set(true));
            let error = reconciler
                .reconcile(UnixSeconds::new(250))
                .expect_err("the pass went on");
            assert!(error.to_string().contains(pending::FILE), "{error}");
            nothing_ran(&manager, "second");
        }
        // The flushes before the first command of the next pass, which a step of the test counts.
        let flushed = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = std::rc::Rc::clone(&flushed);
        let before_flushes = pending::FLUSHES.with(std::cell::Cell::get);
        BEFORE_COMMAND.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |place| {
                if place == 0 {
                    seen.set(Some(
                        pending::FLUSHES.with(std::cell::Cell::get) - before_flushes,
                    ));
                }
            }))
        });
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        BEFORE_COMMAND.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(done.applied.len(), 2, "{flush}");
        assert!(
            flushed.get().is_some_and(|count| count >= 1),
            "{flush}: {flushed:?}"
        );
        assert_eq!(running_file(&manager, X).as_deref(), Some(LATIN));
        assert!(owed(&dir).is_none());
    }
}

/// A damage done to the record in a state root.
type Damage<'d> = &'d dyn Fn(&Path);

/// After the source goes and before the list, the record is damaged, made too large, made a link,
/// or made of another history (another command at its revision, or a revision past the one that
/// runs), and a note added by hand waits too. The start runs no command: the revision, the ledger,
/// the list, the note and the record stay as they are, and the warning names `tadoru config
/// recover-pending`. A change of the API leaves the record, and its projection leaves the list and
/// the note, as any file that this server does not read as text. Once the record is set aside, the
/// next pass takes the note, and the list is a file that no source names, with its warning: that
/// pass leaves it, and the next change of the API writes over it and keeps its copy. Break: read a
/// record that does not read as empty, and the note applies at the start.
#[cfg(unix)]
#[test]
fn a_record_that_does_not_read_holds_every_file() {
    let damages: [(&str, Damage); 5] = [
        ("damaged", &|state: &Path| {
            std::fs::write(state.join(pending::FILE), "lists = [").unwrap()
        }),
        ("too large", &|state: &Path| {
            let mut text = std::fs::read(state.join(pending::FILE)).unwrap();
            text.resize(usize::try_from(pending::MAX_BYTES).unwrap() + 1, b'#');
            std::fs::write(state.join(pending::FILE), text).unwrap();
        }),
        ("a link", &|state: &Path| {
            std::fs::rename(state.join(pending::FILE), state.join("elsewhere.toml")).unwrap();
            std::os::unix::fs::symlink("elsewhere.toml", state.join(pending::FILE)).unwrap();
        }),
        ("another history", &|state: &Path| {
            let text = std::fs::read_to_string(state.join(pending::FILE)).unwrap();
            let command = text
                .lines()
                .find(|line| line.starts_with("command"))
                .unwrap()
                .to_string();
            std::fs::write(
                state.join(pending::FILE),
                text.replace(&command, "command = \"fs:another\""),
            )
            .unwrap();
        }),
        ("a later revision", &|state: &Path| {
            let text = std::fs::read_to_string(state.join(pending::FILE)).unwrap();
            let revision = text
                .lines()
                .find(|line| line.starts_with("revision"))
                .unwrap()
                .to_string();
            // With no command, so the check of the command at the revision passes.
            let command = text
                .lines()
                .find(|line| line.starts_with("command"))
                .unwrap()
                .to_string();
            let text = text
                .replace(&command, "")
                .replace(&revision, "revision = 999");
            std::fs::write(state.join(pending::FILE), text).unwrap();
        }),
    ];
    for (name, damage) in damages {
        let (dir, manager) = running_with(&source(X), Some(OLD));
        let reconciler = Reconciler::new(Arc::clone(&manager));
        write(&dir, "blocking.toml", b"");
        write(&dir, X, LATIN);
        crashed_before(1, &reconciler);
        drop((reconciler, manager));
        let state = dir.path().join("state");
        damage(&state);
        let record = std::fs::symlink_metadata(state.join(pending::FILE)).unwrap();
        let bytes = std::fs::read(state.join(pending::FILE)).ok();
        write(&dir, "notes/waits.md", b"# waits\n");

        let (manager, reconciler) = reopened(&dir);
        let base = current(&manager);
        let ledger = rows(&manager).len();
        let said = logged(|| {
            let done = reconciler
                .reconcile_at_start(UnixSeconds::new(1000))
                .unwrap();
            assert!(done.applied.is_empty(), "{name}: {done:?}");
            assert!(
                matches!(done.unjudged, Some(Unjudged::PendingUnusable(_))),
                "{name}: {done:?}"
            );
        });
        assert!(
            said.contains("tadoru config recover-pending"),
            "{name}: {said}"
        );
        api_edit(&manager, "api", 1050);
        assert_eq!(current(&manager), base + 1, "{name}");
        assert_eq!(rows(&manager).len(), ledger + 1, "{name}");
        assert_eq!(root(&dir, X).as_deref(), Some(LATIN), "{name}");
        let now = std::fs::symlink_metadata(state.join(pending::FILE)).unwrap();
        assert_eq!(now.file_type(), record.file_type(), "{name}");
        assert_eq!(
            std::fs::read(state.join(pending::FILE)).ok(),
            bytes,
            "{name}"
        );
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(1100))
                .unwrap()
                .applied
                .is_empty(),
            "{name}"
        );

        let aside = pending::set_aside(&state, UnixSeconds::new(1_700_000_000))
            .unwrap()
            .unwrap();
        assert!(
            aside.ends_with(format!("{}.set-aside-20231114T221320Z", pending::FILE)),
            "{aside:?}"
        );
        let said = logged(|| {
            let done = reconciler.reconcile(UnixSeconds::new(1200)).unwrap();
            assert_eq!(done.applied.len(), 1, "{name}: {done:?}");
        });
        assert!(said.contains("no path source names it"), "{name}: {said}");
        assert_eq!(
            running_file(&manager, "notes/waits.md").as_deref(),
            Some(&b"# waits\n"[..])
        );
        // The list is a file that no source names now, so no command of the pass takes it, and the
        // pass leaves it. The next change of the API writes the running list over it, and keeps
        // the bytes as a copy, as for any such file.
        assert_eq!(root(&dir, X).as_deref(), Some(LATIN), "{name}");
        assert!(copies(&dir).is_empty(), "{name}");
        api_edit(&manager, "api-2", 1300);
        assert_eq!(copies(&dir), [LATIN.to_vec()], "{name}");
        assert_eq!(root(&dir, X).as_deref(), Some(OLD), "{name}");
    }
}

/// A set 10 bytes below the bound of 256 MiB. One save makes `blocking.toml` 100 bytes smaller with
/// no source, and the list 20 bytes larger as Latin-1. In the order of the paths the smaller
/// `blocking.toml` goes first, so the pass refuses nothing, and a stop between the two refuses
/// nothing either and ends the same. It writes two sets of 256 MiB, so the
/// scheduled checks run it on Sunday (`.github/workflows/scheduled.yml`, the suite `bounds`).
#[test]
#[ignore = "writes two sets of 256 MiB: the suite bounds of the scheduled checks runs it"]
fn a_list_near_the_bound_of_the_set_survives_a_stop() {
    let padding = "#".repeat(100);
    let running = format!("{}{padding}\n", source(X));
    let list = |extra: usize| {
        let mut list = LATIN.to_vec();
        list.extend(std::iter::repeat_n(b'#', extra));
        list.push(b'\n');
        list
    };
    let made = || {
        let (dir, manager) = running_with(&running, Some(&list(0)));
        let mut total = 0u64;
        crate::command::walk_set(&config(&dir), |_, contents, _| {
            total += contents.len() as u64;
            Ok(())
        })
        .unwrap();
        let fill = vec![b'#'; usize::try_from(settings::MAX_FILE_BYTES).unwrap()];
        let mut left = crate::command::MAX_TOTAL_BYTES - 10 - total;
        for at in 0.. {
            if left == 0 {
                break;
            }
            let size = left.min(settings::MAX_FILE_BYTES);
            write(
                &dir,
                &format!("notes/fill-{at}.md"),
                &fill[..usize::try_from(size).unwrap()],
            );
            left -= size;
        }
        Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(170))
            .unwrap();
        (dir, manager)
    };
    let smaller = format!("{}\n", "#".repeat(running.len() - 101));
    let bigger = list(20);
    each_stop(
        &made,
        &[
            ("blocking.toml", Some(smaller.as_bytes())),
            (X, Some(&bigger)),
        ],
        (X, &bigger),
        &[Stop::Before(1)],
    );
}

/// Which lists a pass owes: a list of bytes in a command after the first that changes
/// `blocking.toml`, in any case and in a batch too, and one that the record still owes; not one in
/// the command of `blocking.toml` itself, nor one before it, nor a list of text. Break: read no
/// batch, and the list of the rename is owed no more.
#[test]
fn a_pass_owes_the_lists_after_a_change_of_blocking_toml() {
    let fs = |payload: Payload| Command {
        id: CommandId::new("fs-test").unwrap(),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    let bytes = |path: &str| Payload::CreateBytes {
        path: PathBuf::from(path),
        content: LATIN.to_vec(),
    };
    let commands = [
        fs(bytes("a.bin")),
        fs(Payload::Batch(vec![
            Payload::DeleteFile {
                path: PathBuf::from("Blocking.toml"),
            },
            bytes("blocklists/with.txt"),
        ])),
        fs(Payload::ReplaceFile {
            path: PathBuf::from("blocklists/text.txt"),
            content: "text.example\n".into(),
        }),
        fs(Payload::Batch(vec![
            Payload::DeleteFile {
                path: PathBuf::from("blocklists/X.txt"),
            },
            bytes(X),
        ])),
    ];
    let owes = owed_by(&commands, &Pending::default());
    let owed: Vec<PathBuf> = owes.lists().map(|(path, _)| path).collect();
    assert_eq!(owed, [PathBuf::from(X)]);
    assert!(owes.owes(Path::new(X), &digest_of(LATIN)));

    let mut still = Pending::default();
    still.owe(Path::new("a.bin"), digest_of(LATIN));
    let owes = owed_by(&commands[..1], &still);
    assert!(owes.owes(Path::new("a.bin"), &digest_of(LATIN)));
    assert!(owed_by(&commands[..1], &Pending::default()).is_empty());
}

/// After a stop, the list is renamed in case alone while the server is stopped. The record names
/// the old spelling, so the new one inherits nothing: the start leaves it out with its warning, and
/// retires the record.
#[test]
fn a_rename_in_case_while_stopped_inherits_nothing() {
    let (dir, manager) = running_with(&source(X), None);
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "blocking.toml", b"");
    write(&dir, X, LATIN);
    crashed_before(1, &reconciler);
    drop((reconciler, manager));
    std::fs::rename(config(&dir).join(X), config(&dir).join("blocklists/X.txt")).unwrap();
    let (manager, reconciler) = reopened(&dir);
    let said = logged(|| {
        assert!(
            reconciler
                .reconcile_at_start(UnixSeconds::new(1000))
                .unwrap()
                .applied
                .is_empty()
        )
    });
    assert!(said.contains("no path source names it"), "{said}");
    assert!(owed(&dir).is_none());
    assert_eq!(running_file(&manager, X), None);
    assert_eq!(running_file(&manager, "blocklists/X.txt"), None);
}

/// After the source goes and before the list, a change of the API replaces the list, and a stop
/// comes after its flip and before its projection, or after its row says `activated`. Recovery
/// finishes the change, and the ledger then says that a change that is no part of a pass ran after
/// the record: the start owes the list no more, and the replacement stays what runs. Break: take
/// every activated row as one of a pass, and the start imports the saved bytes over the
/// replacement.
#[test]
fn a_change_of_the_api_that_recovery_finishes_spends_the_owed_list() {
    for point in [CrashBefore::UnmovedWarning, CrashBefore::Projection] {
        let (dir, manager) = running_with(&source(X), Some(OLD));
        let reconciler = Reconciler::new(Arc::clone(&manager));
        write(&dir, "blocking.toml", b"");
        write(&dir, X, LATIN);
        crashed_before(1, &reconciler);
        drop((reconciler, manager));

        let (manager, reconciler) = reopened(&dir);
        let command = Command {
            id: CommandId::new("api-replace").unwrap(),
            origin: ChangeOrigin::Api {
                user: "test".into(),
            },
            authority: tadoru_core::rights::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::ReplaceFile {
                path: PathBuf::from(X),
                content: "api.example\n".into(),
            },
        };
        CRASH_BEFORE.with(|crash| crash.set(Some(point)));
        let result = catch_unwind(AssertUnwindSafe(|| {
            manager.submit(command, UnixSeconds::new(950))
        }));
        CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(result.is_err(), "{point:?}: the change did not stop");
        assert!(owes(&dir, X, LATIN), "{point:?}");
        drop((reconciler, manager));

        let (manager, reconciler) = reopened(&dir);
        reconciler
            .reconcile_at_start(UnixSeconds::new(1000))
            .unwrap();
        assert_eq!(
            running_file(&manager, X).as_deref(),
            Some(&b"api.example\n"[..]),
            "{point:?}"
        );
        assert!(owed(&dir).is_none(), "{point:?}");
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(1100))
                .unwrap()
                .applied
                .is_empty(),
            "{point:?}"
        );
    }
}

/// Copy `from` into `to`, file by file.
fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copied(&entry.path(), &target);
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// After a stop between `blocking.toml` and the list, the whole data directory, the config root and
/// the state root, is copied to another place, which a reboot does to the device number of a volume
/// too. The record names the history and no device, so the start there takes the list. Break: bind
/// the record to the device and the inode of the state root, and the copy holds the watcher.
#[test]
fn a_copy_of_the_data_directory_keeps_the_owed_list() {
    let (dir, manager) = running_with(&source(X), Some(OLD));
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "blocking.toml", b"");
    write(&dir, X, LATIN);
    crashed_before(1, &reconciler);
    drop((reconciler, manager));
    let copy = tempfile::tempdir().unwrap();
    copied(dir.path(), copy.path());

    let (manager, reconciler) = reopened(&copy);
    let done = reconciler
        .reconcile_at_start(UnixSeconds::new(1000))
        .unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(running_file(&manager, X).as_deref(), Some(LATIN));
    assert!(owed(&copy).is_none());
}

/// After a stop, the read of the record fails once, as a state root fails to open with too many
/// files open. The start starts no command and gives no advice to set the record aside, and the
/// next pass takes the list. Break: take a read that fails as a record that does not read, and the
/// start holds the watcher.
#[test]
fn a_record_that_cannot_be_read_now_starts_no_command() {
    let (dir, manager) = running_with(&source(X), Some(OLD));
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "blocking.toml", b"");
    write(&dir, X, LATIN);
    crashed_before(1, &reconciler);
    drop((reconciler, manager));

    let (manager, reconciler) = reopened(&dir);
    let base = current(&manager);
    let said = logged(|| {
        pending::FAIL_NEXT_READ.with(|fail| fail.set(true));
        let error = reconciler
            .reconcile_at_start(UnixSeconds::new(1000))
            .expect_err("the pass went on");
        assert!(error.to_string().contains(pending::FILE), "{error}");
    });
    assert!(!said.contains("recover-pending"), "{said}");
    assert_eq!(current(&manager), base);
    assert!(owes(&dir, X, LATIN));
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(1100))
            .unwrap()
            .applied
            .len(),
        1
    );
    assert_eq!(running_file(&manager, X).as_deref(), Some(LATIN));
}

/// After a stop, the projection record says that this server wrote the bytes of the owed list, so
/// the walk takes the list as stale, and another file that is not text waits beside it. The start
/// does not say that the list enters. The control, with the record as it was, says it. Break: take
/// every owed list that no source names as one that enters, and the line is said for the stale one.
#[test]
fn a_stale_owed_list_is_not_said_to_enter() {
    for stale in [false, true] {
        let (dir, manager) = running_with(&source(X), Some(OLD));
        let reconciler = Reconciler::new(Arc::clone(&manager));
        write(&dir, "blocking.toml", b"");
        write(&dir, X, LATIN);
        crashed_before(1, &reconciler);
        drop((reconciler, manager));

        let (manager, reconciler) = reopened(&dir);
        if stale {
            record_as_ours(&manager, X, Some(LATIN));
        }
        write(&dir, "notes/other.bin", OTHER);
        let said = logged(|| {
            reconciler
                .reconcile_at_start(UnixSeconds::new(1000))
                .unwrap();
        });
        assert_eq!(
            said.contains("a list file that is not text enters"),
            !stale,
            "{stale}: {said}"
        );
    }
}
