//! The settle of a transaction under the lock of the applier: the command that the preflight
//! learns, the facts of the end, and the delete of the old generations with the hold of the caller.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tadoru_core::{CommandId, Revision, UnixSeconds};

use super::{Facts, Pointer, Row, Transactions};
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::tests::{against, command, id, manager, replace, roots_of, running};
use crate::command::{CommandError, ConfigManager, MachineRefusal, Preflight};
use crate::generation::{FAIL_POINTER_SYNC, KEEP};

/// A preflight that notes the command of each call, and refuses `max_retries = 7`.
#[derive(Clone, Default)]
struct Noted(Arc<Mutex<Vec<Option<CommandId>>>>);

impl Preflight for Noted {
    fn preflight(&self, snapshot: &settings::Snapshot) -> Result<(), MachineRefusal> {
        self.0.lock().unwrap().push(None);
        refused(snapshot)
    }

    fn preflight_for(
        &self,
        snapshot: &settings::Snapshot,
        command: &CommandId,
    ) -> Result<(), MachineRefusal> {
        self.0.lock().unwrap().push(Some(command.clone()));
        refused(snapshot)
    }
}

fn refused(snapshot: &settings::Snapshot) -> Result<(), MachineRefusal> {
    match snapshot.server.max_retries() {
        7 => Err(MachineRefusal::Node(String::from("refused by the test"))),
        _ => Ok(()),
    }
}

/// `node.toml` of the running revision with `tls_pkcs12_file` set to `file` at its top.
fn naming(manager: &ConfigManager, file: &str) -> crate::command::Payload {
    let node = running(manager, settings::node::FILE);
    replace(
        settings::node::FILE,
        &format!("tls_pkcs12_file = \"{file}\"\n{node}"),
    )
}

/// What `settle` hands `act`, with no command, no tag and no hold.
fn plain_facts(manager: &ConfigManager) -> Facts {
    Transactions::of(manager)
        .settle(None, None, None, |facts| Facts {
            pointer: facts.pointer.clone(),
            pkcs12_file: facts.pkcs12_file.clone(),
            row: facts.row.clone(),
            serving_other: facts.serving_other,
            stale: None,
        })
        .unwrap()
}

fn row(manager: &ConfigManager, name: &str) -> Row {
    Transactions::of(manager)
        .settle(Some(&id(name)), None, None, |facts| facts.row.clone())
        .unwrap()
}

/// The save and the recovery each give the preflight the exact id of their command, and a dry run
/// none. Break: call `preflight` in the save or the recovery, so the command is `None`.
#[test]
fn the_preflight_learns_the_command_of_the_save_and_of_the_recovery() {
    let (dir, manager) = manager();
    let noted = Noted::default();
    let manager = manager.with_preflight(Box::new(noted.clone()));
    manager.adopt(UnixSeconds::new(100)).unwrap();
    noted.0.lock().unwrap().clear();
    manager
        .submit(
            command("saved", replace("server.toml", "max_retries = 3\n")),
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(*noted.0.lock().unwrap(), vec![Some(id("saved"))]);

    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            command("staged", replace("server.toml", "max_retries = 4\n")),
            UnixSeconds::new(300),
        )
    }));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came");
    drop(manager);
    let noted = Noted::default();
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_preflight(Box::new(noted.clone()));
    let recovered = manager.recover(UnixSeconds::new(400)).unwrap();
    assert_eq!(recovered.finished, vec![id("staged")], "{recovered:?}");
    assert_eq!(*noted.0.lock().unwrap(), vec![Some(id("staged"))]);
}

/// `act` runs with the lock of the applier held: a save that a thread starts inside it does not
/// land until `act` returns, and lands right after. Break: read the facts and call `act` after
/// the hold of the lock is dropped.
#[test]
fn act_runs_under_the_lock_of_the_applier() {
    let (_dir, manager) = manager();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let landed = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let saving = Transactions::of(&manager)
            .settle(None, None, None, |_| {
                let saving = scope.spawn(|| {
                    let saved = manager.submit(
                        command("beside", replace("server.toml", "max_retries = 5\n")),
                        UnixSeconds::new(200),
                    );
                    landed.store(true, std::sync::atomic::Ordering::SeqCst);
                    saved
                });
                std::thread::sleep(std::time::Duration::from_millis(300));
                assert!(
                    !landed.load(std::sync::atomic::Ordering::SeqCst),
                    "a save landed while act ran"
                );
                saving
            })
            .unwrap();
        saving.join().unwrap().unwrap();
    });
    assert!(landed.load(std::sync::atomic::Ordering::SeqCst));
}

/// A flush of the directory of the pointer that fails reaches `act` as a pointer that is not
/// synced, with its revision. Break: warn and give `Pointer::Synced`, as an activate does.
#[test]
fn a_pointer_whose_flush_failed_is_not_synced() {
    let (_dir, manager) = manager();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    assert_eq!(
        plain_facts(&manager).pointer,
        Pointer::Synced(Revision::new(1))
    );
    FAIL_POINTER_SYNC.with(|fail| fail.set(true));
    let pointer = plain_facts(&manager).pointer;
    FAIL_POINTER_SYNC.with(|fail| fail.set(false));
    let Pointer::Unsynced { revision, problem } = pointer else {
        panic!("not unsynced: {pointer:?}");
    };
    assert_eq!(revision, Revision::new(1));
    assert!(!problem.is_empty());
}

/// Each state of the exact row reaches `act`: none, received, staged, failed, and activated with
/// its revision. A newer attempt of the same name, which the ledger holds as `<id>#<revision>`,
/// does not answer for the row of the first. Break: read the newest attempt
/// (`control.newest_attempt`) in `row_of`.
#[test]
fn the_row_of_the_exact_command_reaches_act() {
    let (_dir, manager) = manager();
    let manager = manager.with_preflight(Box::new(Noted::default()));
    manager.adopt(UnixSeconds::new(100)).unwrap();
    assert_eq!(row(&manager, "never"), Row::None);
    assert_eq!(
        Transactions::of(&manager)
            .settle(None, None, None, |facts| facts.row.clone())
            .unwrap(),
        Row::NotAsked
    );

    let applied = manager
        .submit(
            command("landed", replace("server.toml", "max_retries = 3\n")),
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(row(&manager, "landed"), Row::Activated(applied.revision));

    let refused = command("refused", replace("server.toml", "max_retries = 7\n"));
    manager.submit(refused, UnixSeconds::new(300)).unwrap_err();
    assert_eq!(row(&manager, "refused"), Row::Failed);
    // A second attempt of the refused name lands as `refused#N`, and the first row stays failed.
    let again = manager
        .submit_without_key(
            command("refused", replace("server.toml", "max_retries = 4\n")),
            None,
            UnixSeconds::new(400),
        )
        .unwrap();
    assert_ne!(again.id, id("refused"));
    assert_eq!(row(&manager, "refused"), Row::Failed);

    for (at, name, state) in [
        (CrashBefore::Mark, "received", Row::Received),
        (CrashBefore::Flip, "staged", Row::Staged),
    ] {
        CRASH_BEFORE.with(|crash| crash.set(Some(at)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit(
                command(name, replace("server.toml", "max_retries = 2\n")),
                UnixSeconds::new(500),
            )
        }));
        CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err(), "the crash came");
        assert_eq!(row(&manager, name), state, "{name}");
    }
}

/// The file in force comes from the `node.toml` of the generation that the pointer names, with a
/// manager that has no `Live`, and with one whose `Live` still holds revision 0, as at a start.
/// A server that serves another revision than the pointer says so. Break: take the file from
/// `Live` (it then reads `None` at revision 0).
#[test]
fn the_file_in_force_comes_from_the_verified_generation() {
    let (dir, manager) = manager();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let payload = naming(&manager, "/srv/tls/b.p12");
    manager
        .submit(command("named", payload), UnixSeconds::new(200))
        .unwrap();
    let facts = plain_facts(&manager);
    assert_eq!(facts.pointer, Pointer::Synced(Revision::new(2)));
    assert_eq!(facts.pkcs12_file, Some(PathBuf::from("/srv/tls/b.p12")));
    assert_eq!(facts.serving_other, None);
    drop(manager);

    let live = Arc::new(settings::Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let facts = plain_facts(&manager);
    assert_eq!(facts.pkcs12_file, Some(PathBuf::from("/srv/tls/b.p12")));
    assert_eq!(facts.serving_other, None, "revision 0 serves nothing");

    let first = crate::command::tests::served_of(&manager, 1);
    live.publish(first);
    assert_eq!(plain_facts(&manager).serving_other, Some(Revision::new(1)));
}

/// A closed applier answers `Stopping`, and `act` never runs. Break: call `act` before the check
/// of the gate.
#[test]
fn a_closed_applier_calls_no_act() {
    let (_dir, manager) = manager();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    manager.close();
    let called = Cell::new(false);
    let answer = Transactions::of(&manager).settle(None, None, None, |_| called.set(true));
    assert!(matches!(answer, Err(CommandError::Stopping)), "{answer:?}");
    assert!(!called.get());
}

/// The tag is checked in full against the pointer: the tag of the running revision holds, and the
/// tag of an older one is stale. Break: hand `act` no check of the tag.
#[test]
fn the_tag_is_checked_against_the_pointer() {
    let (_dir, manager) = manager();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let old = against(&manager, 1);
    manager
        .submit(
            command("next", replace("server.toml", "max_retries = 3\n")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let fresh = against(&manager, 2);
    let check = |tag| {
        Transactions::of(&manager)
            .settle(None, Some(tag), None, |facts| {
                facts
                    .stale
                    .as_ref()
                    .map(|stale| stale.as_ref().map(Option::is_some).ok())
            })
            .unwrap()
    };
    assert_eq!(check(&fresh), Some(Some(false)));
    assert_eq!(check(&old), Some(Some(true)));
}

/// The directories of the revisions of the store.
fn stored(manager: &ConfigManager) -> Vec<u64> {
    let mut revisions: Vec<u64> = manager
        .generations
        .revisions()
        .into_iter()
        .map(Revision::value)
        .collect();
    revisions.sort_unstable();
    revisions
}

/// With the hold of the caller, the settle deletes the old generations of the pointer after `act`,
/// as a save does: the pointer and its chain of `KEEP` stay. With no hold, with a pointer whose
/// flush failed, and with no pointer, nothing is deleted. The saves before ran while the test held
/// `prune.lock`, so each found it busy and deleted nothing. Break: run no delete in the settle, or
/// delete with `held` set to `None`.
#[test]
fn the_settle_deletes_the_old_generations_with_the_hold_of_the_caller() {
    let (_dir, manager) = manager();
    let state_root = manager.roots.state.path.clone();
    assert!(
        Transactions::of(&manager)
            .settle(None, None, None, |facts| facts.pointer == Pointer::None)
            .unwrap()
    );
    manager.adopt(UnixSeconds::new(100)).unwrap();
    state::prune_lock::PruneLock::make(&state_root).unwrap();
    let held = match state::prune_lock::PruneLock::try_take_if_made(&state_root).unwrap() {
        state::prune_lock::Taken::Held(held) => held,
        other => panic!("not held: {other:?}"),
    };
    let count = u64::try_from(KEEP).unwrap() + 4;
    for at in 0..count {
        let payload = replace("server.toml", &format!("max_retries = {}\n", at % 5 + 1));
        manager
            .submit_without_key(
                command(&format!("save-{at}"), payload),
                None,
                UnixSeconds::new(200),
            )
            .unwrap();
    }
    let before = stored(&manager);
    assert_eq!(
        before.len(),
        usize::try_from(count).unwrap() + 1,
        "{before:?}"
    );

    Transactions::of(&manager)
        .settle(None, None, None, |_| ())
        .unwrap();
    assert_eq!(stored(&manager), before, "no hold, no delete");
    FAIL_POINTER_SYNC.with(|fail| fail.set(true));
    Transactions::of(&manager)
        .settle(None, None, Some(&held), |_| ())
        .unwrap();
    FAIL_POINTER_SYNC.with(|fail| fail.set(false));
    assert_eq!(
        stored(&manager),
        before,
        "a pointer that is not synced, no delete"
    );

    Transactions::of(&manager)
        .settle(None, None, Some(&held), |_| ())
        .unwrap();
    let after = stored(&manager);
    let top = *before.last().unwrap();
    let kept: Vec<u64> = (top - u64::try_from(KEEP).unwrap()..=top).collect();
    assert_eq!(after, kept);
    drop(held);
    // A share that the test takes after the return sees the store as the settle left it.
    let share = state::prune_lock::PruneLock::share(&state_root).unwrap();
    assert!(share.is_some());
    assert_eq!(stored(&manager), kept);
    assert!(
        Path::new(&state_root)
            .join(state::prune_lock::FILE)
            .exists()
    );
}
