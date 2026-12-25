//! The owner of a change of signed zones: its states, and what each kind of command and each repeat
//! gets while it is not at its end. The writers of the zones are in
//! `witness/tests/open_change.rs`, and a pass of the watcher in `watcher/tests/open_change.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use tadoru_core::{Again, CommandId, CommandState, Revision, UnixSeconds};

use super::State;
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::tests::{command, id, manager, replace};
use crate::command::{CommandError, ConfigManager};

/// Each state, and whether it bars every other writer.
pub(in crate::command) const STATES: [(State, bool); 6] = [
    (State::Deciding, true),
    (State::Walking, true),
    (State::OtherKind, true),
    (State::Publishing, true),
    (State::Result, false),
    (State::Dropping, false),
];

/// The command of the open change of these tests.
pub(in crate::command) fn open_command() -> CommandId {
    id("signs")
}

/// Hold the open change in `state`, or let it go.
pub(in crate::command) fn hold(manager: &ConfigManager, state: Option<State>) {
    manager.locked_for_tests(|locked| locked.owner().put(&open_command(), state));
}

/// The bytes of each file under `root`, without the shared memory of SQLite, which a reader writes
/// too.
pub(crate) fn disk(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            let path = entry.path();
            if kind.is_dir() {
                directories.push(path);
            } else if kind.is_file() && !path.to_string_lossy().ends_with("-shm") {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// Whether `error` names the open change of these tests as the one that it waits for.
pub(in crate::command) fn waits(error: &CommandError) -> bool {
    matches!(error, CommandError::NotSettled { command } if *command == open_command())
}

/// A generation waits for each state, and the one that bars writers comes first. The log names one
/// change once, and a later change again.
#[test]
fn the_owner_names_the_change_that_bars_first() {
    let (_dir, manager) = manager();
    let other = id("result");
    manager.locked_for_tests(|locked| {
        let owner = locked.owner();
        assert_eq!((owner.bar(), owner.open()), (None, None));
        for (state, bars) in STATES {
            owner.put(&open_command(), Some(state));
            assert_eq!(owner.bar().is_some(), bars, "{state:?}");
            assert_eq!(owner.open(), Some(open_command()), "{state:?}");
        }
        owner.put(&open_command(), None);
        owner.put(&other, Some(State::Result));
        owner.put(&open_command(), Some(State::Walking));
        assert_eq!(owner.open(), Some(open_command()));
        owner.put(&open_command(), None);
        assert_eq!(owner.open(), Some(other.clone()));
        assert!(owner.first_said(&other));
        assert!(!owner.first_said(&other));
        assert!(owner.first_said(&open_command()));
    });
}

/// Two changes that write cannot be: each would write under the other.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "at most one")]
fn a_second_change_that_writes_is_a_fault() {
    let (_dir, manager) = manager();
    manager.locked_for_tests(|locked| {
        locked.owner().put(&id("a"), Some(State::Deciding));
        locked.owner().put(&id("b"), Some(State::Walking));
    });
}

/// The ways of a command with an id to a generation or to a refusal that is recorded.
const WAYS: [&str; 6] = [
    "submit",
    "submit_on",
    "submit_on_if_changed",
    "submit_if_changed",
    "without_key",
    "refuse_on",
];

/// Send command `name` with a new text of `server.toml` by `way`, against the revision `base`.
fn send(
    manager: &ConfigManager,
    way: &str,
    name: &str,
    base: Revision,
) -> Result<(), CommandError> {
    let sent = command(name, replace("server.toml", &format!("# {name}\n")));
    let now = UnixSeconds::new(500);
    match way {
        "submit" => manager.submit(sent, now).map(drop),
        "submit_on" => manager.submit_on(sent, base, false, now).map(drop),
        "submit_on_if_changed" => manager.submit_on(sent, base, true, now).map(drop),
        "submit_if_changed" => manager.submit_if_changed(sent, now).map(drop),
        "without_key" => manager.submit_without_key(sent, Some(base), now).map(drop),
        "refuse_on" => manager.refuse_on(Some(&sent), None, None, "no such zone", base, now),
        other => unreachable!("{other}"),
    }
}

/// While a change of signed zones is not at its end, in each of its states and by each way of a
/// command: an id with an applied row gets its answer, one with a refused row gets its refusal, one
/// at `staged` is unfinished, and a new one is not settled, whatever its base says. No row, no
/// revision and no file changes. The control: once the change is gone, the same new id goes
/// through. Breaks: the gate before the look at the ledger; the gate after the test of the base;
/// `refuse_on` with no gate, which records the refusal.
#[test]
fn a_repeat_gets_its_answer_and_a_new_command_waits() {
    let (dir, manager) = manager();
    let now = UnixSeconds::new(100);
    manager
        .submit(command("applied", replace("server.toml", "# one\n")), now)
        .unwrap();
    manager
        .submit(
            command("refused", replace("server.toml", "nonsense =\n")),
            now,
        )
        .unwrap_err();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(command("staged", replace("server.toml", "# two\n")), now)
    }))
    .unwrap_err();
    let row = manager.control.get(&id("staged")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Staged);
    let base = manager.generations.current().unwrap().unwrap();
    let before = disk(dir.path());

    for (state, _) in STATES {
        hold(&manager, Some(state));
        for way in WAYS {
            let case = format!("{state:?} {way}");
            let applied = send(&manager, way, "applied", base).unwrap_err();
            assert!(
                matches!(applied, CommandError::AlreadyApplied(_)),
                "{case}: {applied:?}"
            );
            let staged = send(&manager, way, "staged", base).unwrap_err();
            assert!(
                matches!(staged, CommandError::Unfinished { .. }),
                "{case}: {staged:?}"
            );
            // A save with no key asks for a new attempt of a refused change, which waits.
            let refused = send(&manager, way, "refused", base).unwrap_err();
            match way {
                "without_key" => assert!(waits(&refused), "{case}: {refused:?}"),
                _ => assert!(
                    matches!(refused, CommandError::AlreadyFailed { .. }),
                    "{case}: {refused:?}"
                ),
            }
            for base in [base, Revision::new(base.value() + 7)] {
                let fresh = send(&manager, way, "fresh", base).unwrap_err();
                assert!(waits(&fresh), "{case} on {base}: {fresh:?}");
            }
        }
        let unkeyed = manager
            .refuse_on(None, None, None, "no such zone", base, now)
            .unwrap_err();
        assert!(waits(&unkeyed), "{state:?}: {unkeyed:?}");
        assert!(disk(dir.path()) == before, "{state:?}: a file changed");
    }
    assert!(manager.control.get(&id("fresh")).unwrap().is_none());

    hold(&manager, None);
    send(&manager, "submit_on", "fresh", base).unwrap();
}

/// A change that writes what runs already waits too: the pointer that says so can still go back.
/// The control: with no open change it is answered as applied. Break: the gate after
/// `already_running`.
#[test]
fn a_change_that_changes_nothing_waits() {
    let (_dir, manager) = manager();
    let now = UnixSeconds::new(100);
    let same = |name: &str| command(name, replace("server.toml", "# one\n"));
    manager.submit(same("one"), now).unwrap();
    let base = manager.generations.current().unwrap();
    let ways = || {
        [
            manager.submit_if_changed(same("two"), now).unwrap_err(),
            manager
                .submit_without_key(same("three"), base, now)
                .unwrap_err(),
        ]
    };
    for answer in ways() {
        assert!(
            matches!(answer, CommandError::AlreadyApplied(_)),
            "{answer:?}"
        );
    }
    for (state, _) in STATES {
        hold(&manager, Some(state));
        for answer in ways() {
            assert!(waits(&answer), "{state:?}: {answer:?}");
        }
    }
}

/// An adoption where a revision runs answers that there is nothing to do, whatever is open, so a
/// start goes on. Where none runs, an adoption has work and waits, with no row. The control: it runs
/// once the change is gone. Break: the gate before the look at the pointer.
#[test]
fn an_adoption_reads_the_pointer_before_the_gate() {
    let now = UnixSeconds::new(100);
    for (state, _) in STATES {
        let (dir, manager) = manager();
        hold(&manager, Some(state));
        let before = disk(dir.path());
        let waiting = manager.adopt(now).unwrap_err();
        assert!(waits(&waiting), "{state:?}: {waiting:?}");
        assert!(disk(dir.path()) == before, "{state:?}: a file changed");
        hold(&manager, None);
        assert!(manager.adopt(now).unwrap().is_some());
        hold(&manager, Some(state));
        assert_eq!(manager.adopt(now).unwrap(), None, "{state:?}");
    }
}

/// The gate of each generation under one hold of the lock: one that a change opened since the last
/// generation is refused, and its answer names the change. Break: `generation` with no gate.
#[test]
fn a_change_that_opens_under_the_lock_stops_the_next_generation() {
    let (_dir, manager) = manager();
    let mut tried = manager.hold_applying_tried().unwrap();
    assert!(tried.generation().is_ok());
    assert!(tried.clear(&id("next"), Again::Never, |_| Ok(())).is_ok());
    tried
        .locked()
        .owner()
        .put(&open_command(), Some(State::Dropping));
    let shut = tried.generation().map(drop).unwrap_err();
    assert!(waits(&shut.into()));
    let next = tried
        .clear(&id("next"), Again::Never, |_| Ok(()))
        .unwrap_err();
    assert!(waits(&next), "{next:?}");
}
