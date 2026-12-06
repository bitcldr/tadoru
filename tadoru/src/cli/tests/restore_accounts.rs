//! Tests of a restore against the commands that can run beside it: a start, a run of the same
//! archive, and the account commands. Each runs the other command at a named point of
//! the first, on its thread or on another one that it waits for, so the interleaving is the same
//! at each run.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::accounts::{AccountCommand, with_store};
use crate::cli::archive::backup;
use crate::cli::restore::restore;

/// A state root with alice as a viewer, and an archive of it.
fn archived() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    with_store(add("alice", "viewer"), &roots, 100).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    (dir, roots, archive)
}

fn add(name: &str, role: &str) -> AccountCommand {
    AccountCommand::Add {
        name: name.to_string(),
        role: role.to_string(),
        password_file: None,
        display: None,
    }
}

fn promote() -> AccountCommand {
    AccountCommand::Role {
        name: "alice".to_string(),
        role: "admin".to_string(),
    }
}

/// The role of alice, read with no lock, once nothing else runs.
fn role_of_alice(roots: &Roots) -> tadoru_core::Role {
    state::AuthStore::open(&roots.state.path)
        .unwrap()
        .account_named("alice")
        .unwrap()
        .expect("alice has an account")
        .role
}

/// A restore that claims the state root between the first read of its mark by a start and the claim
/// of that start, and stops after its files, leaves the mark: the start reads it again under its
/// claim and refuses. The control has nothing in between, and the start takes the root. A hook
/// right after the claim holds that the second read comes under it: the claim is held there, and a
/// read moved before the claim refuses before the hook runs.
#[test]
fn a_start_reads_the_mark_again_under_its_claim() {
    for in_between in [false, true] {
        let (_dir, roots, archive) = archived();
        if in_between {
            let (roots, archive) = (roots.clone(), archive.clone());
            crate::BEFORE_THE_CLAIM.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    super::super::restore::RESTORE_STOPS_AT
                        .with(|at| at.set(Some("after the accounts")));
                    let stopped = restore(&roots, &archive, None, true, "0.1.0");
                    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
                    assert!(stopped.is_err(), "the restore stopped");
                }));
            });
        }
        let claimed = std::rc::Rc::new(std::cell::Cell::new(false));
        {
            let (roots, claimed) = (roots.clone(), std::rc::Rc::clone(&claimed));
            crate::UNDER_THE_CLAIM.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    assert!(
                        config::Owner::take(&roots.state.path).is_err(),
                        "the start does not hold the claim here"
                    );
                    claimed.set(true);
                }));
            });
        }
        let started = crate::owned_and_whole(&roots);
        crate::BEFORE_THE_CLAIM.with(|hook| *hook.borrow_mut() = None);
        crate::UNDER_THE_CLAIM.with(|hook| *hook.borrow_mut() = None);
        assert!(
            claimed.get(),
            "in between: {in_between}: the claim came after the refusal"
        );
        match in_between {
            false => {
                started.expect("the control takes the state root");
            }
            true => {
                let refused = started.expect_err("a start over the mark");
                assert!(refused.contains("did not finish"), "{refused}");
            }
        }
    }
}

/// A restore with the passphrase that stops before its credentials, and a run of the same archive
/// without it, which would leave the accounts of the node as they were and clear the mark over
/// that mixture: the second run is refused, and a run with the passphrase finishes. The plan pass
/// found it.
#[cfg(debug_assertions)]
#[test]
fn a_run_without_the_passphrase_does_not_finish_a_run_with_it() {
    let (dir, roots) = adopted();
    with_store(add("alice", "viewer"), &roots, 100).unwrap();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    with_store(promote(), &roots, 200).unwrap();

    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let stopped = restore(&roots, &archive, Some(&passphrase), true, "0.1.0");
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("a test stopped the restore"));

    let refused = restore(&roots, &archive, None, true, "0.1.0").expect_err("without it");
    assert!(
        refused.contains("passphrase file of the first run"),
        "{refused}"
    );
    assert!(state::backup::unfinished(&roots.state.path));
    assert_eq!(role_of_alice(&roots), tadoru_core::Role::Admin, "not yet");

    restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(
        role_of_alice(&roots),
        tadoru_core::Role::Viewer,
        "the archive"
    );
}

/// What `list` and a change of a role give back, run now on this thread.
fn both(roots: &Roots) -> [Result<(), String>; 2] {
    [
        with_store(AccountCommand::List, roots, 200),
        with_store(promote(), roots, 200),
    ]
}

/// Wait until a restore that returned has let the gate and the lock of the accounts go.
///
/// A `flock` stays held while any copy of its open file stays open. Another test of this binary
/// can fork a child while a restore holds the gate, and the child keeps its copy until it runs its
/// program. So the gate can stay held a moment after the restore returns, longer under load, and an
/// account command then refuses as if the restore still ran. That made this file fail at random.
///
/// So this checks first that no open file of this process is the gate or the lock: a restore that
/// keeps its hold fails here at once, with no wait. Only then does it wait, up to 10 seconds, for
/// the gate to be free, which only another process can still hold.
fn gate_freed(roots: &Roots) {
    let held = [state::auth_lock::GATE, state::auth_lock::FILE]
        .map(|name| std::fs::canonicalize(roots.state.path.join(name)).unwrap());
    for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
        let open = std::fs::read_link(entry.unwrap().path());
        if let Ok(open) = open {
            assert!(
                !held.contains(&open),
                "the restore still holds {}",
                open.display()
            );
        }
    }
    let waited = std::time::Instant::now();
    loop {
        match state::auth_lock::AuthLock::share_now(&roots.state.path).unwrap() {
            state::auth_lock::Shared::Held(_) => return,
            state::auth_lock::Shared::Busy => {
                assert!(
                    waited.elapsed() < std::time::Duration::from_secs(10),
                    "another process held the gate of the accounts for 10 seconds"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }
}

/// An account command refuses at each point of a restore with `--yes`, from its claim to its end:
/// after the claim, after the accounts of the archive went in place, before the files, right
/// before the rename of `control.sqlite` (after the leftovers of the database there are gone), and
/// after the adoption. `list` refuses as
/// a change does. After the restore, alice is the viewer of the archive, and nothing said that a
/// change took.
#[cfg(debug_assertions)]
#[test]
fn an_account_command_during_a_restore_is_refused() {
    let points = [
        "after the claim",
        "after the accounts",
        "before the files",
        "before the rename",
        "after the adoption",
    ];
    for point in points {
        let (_dir, roots, archive) = archived();
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let run: Box<dyn FnMut()> = {
            let (roots, seen) = (roots.clone(), std::rc::Rc::clone(&seen));
            Box::new(move || seen.borrow_mut().extend(both(&roots)))
        };
        if point == "before the rename" {
            state::backup::stops::run_before_rename(Some((
                PathBuf::from(state::control::FILE),
                run,
            )));
        } else {
            super::super::restore::RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = Some((point, run)));
        }
        let restored = restore(&roots, &archive, None, true, "0.1.0");
        state::backup::stops::run_before_rename(None);
        super::super::restore::RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
        restored.unwrap();
        let seen = seen.borrow();
        assert_eq!(seen.len(), 2, "{point}: the commands did not run");
        for answer in seen.iter() {
            let refused = answer.as_ref().expect_err(point);
            assert!(
                refused.contains(
                    "a restore, a rewrite or a start of the server that opens the state file holds"
                ) && refused.contains("neither read nor changed an account"),
                "{point}: {refused}"
            );
        }
        assert_eq!(role_of_alice(&roots), tadoru_core::Role::Viewer, "{point}");
        // The control: with the restore done, the same change takes.
        gate_freed(&roots);
        with_store(promote(), &roots, 300).unwrap();
        assert_eq!(role_of_alice(&roots), tadoru_core::Role::Admin, "{point}");
    }
}

/// A restore that stops after its files lets the lock go and leaves its mark, and an account
/// command refuses on the mark, `list` too. A run of the same archive finishes, and then the same
/// change takes.
#[test]
fn an_account_command_after_a_restore_that_stopped_is_refused() {
    let (_dir, roots, archive) = archived();
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the accounts")));
    let stopped = restore(&roots, &archive, None, true, "0.1.0");
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("a test stopped the restore"));
    assert!(state::backup::unfinished(&roots.state.path));
    gate_freed(&roots);
    for answer in both(&roots) {
        let refused = answer.expect_err("under the mark");
        assert!(
            refused.contains("started and did not finish")
                && refused.contains("neither read nor changed an account"),
            "{refused}"
        );
    }
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    gate_freed(&roots);
    with_store(promote(), &roots, 300).unwrap();
    assert_eq!(role_of_alice(&roots), tadoru_core::Role::Admin);
}

/// A real account command, paused at its end with the lock and the store still held: a restore
/// started beside it waits before its mark and before any file, and goes on once the command ends.
/// The change of the command is part of the installation that the restore then replaces. A second
/// command that starts while the restore waits is refused, and says so: without the gate it took
/// the lock beside the first, said that its change took, and the restore then replaced it.
#[test]
fn a_restore_waits_for_an_account_command_to_end() {
    let (_dir, roots, archive) = archived();
    let (paused, pause) = std::sync::mpsc::channel::<()>();
    let (resume, resumed) = std::sync::mpsc::channel::<()>();
    let command = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            crate::accounts::HELD.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    paused.send(()).unwrap();
                    resumed.recv().unwrap();
                }));
            });
            with_store(promote(), &roots, 200)
        })
    };
    pause
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the command reached its end");
    let auth_before = std::fs::read(roots.state.path.join(state::publish::FILE)).unwrap();
    let (waits, waited) = std::sync::mpsc::channel();
    let restoring = {
        let (roots, archive) = (roots.clone(), archive.clone());
        std::thread::spawn(move || {
            super::super::restore::RESTORE_WAITS.with(|told| *told.borrow_mut() = Some(waits));
            restore(&roots, &archive, None, true, "0.1.0")
        })
    };
    waited
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the restore waits for the command");
    assert!(
        !state::backup::unfinished(&roots.state.path),
        "the restore wrote its mark beside the command"
    );
    assert_eq!(
        std::fs::read(roots.state.path.join(state::publish::FILE)).unwrap(),
        auth_before,
        "the restore replaced the accounts beside the command"
    );
    let second = with_store(add("bob", "viewer"), &roots, 250);
    let refused = second.expect_err("a command that starts while the restore waits");
    assert!(
        refused.contains(
            "a restore, a rewrite or a start of the server that opens the state file holds"
        ) && refused.contains("neither read nor changed an account"),
        "{refused}"
    );
    resume.send(()).unwrap();
    command.join().unwrap().unwrap();
    restoring.join().unwrap().unwrap();
    assert_eq!(
        role_of_alice(&roots),
        tadoru_core::Role::Viewer,
        "the archive"
    );
    let store = state::AuthStore::open(&roots.state.path).unwrap();
    assert!(store.account_named("bob").unwrap().is_none());
}

/// Account commands beside the claim of the state root, as a running server holds it, and with no
/// restore: they run.
#[test]
fn an_account_command_runs_beside_the_claim_of_the_state_root() {
    let (_dir, roots, _archive) = archived();
    let _server = crate::cli::tests::owned(&roots.state.path);
    for answer in both(&roots) {
        answer.unwrap();
    }
    assert_eq!(role_of_alice(&roots), tadoru_core::Role::Admin);
}

/// A command reads its password file before it asks for the lock, so a restore never waits for a
/// read or a hash, and a file that does not read is the answer even beside a restore.
#[test]
fn an_account_command_reads_its_password_before_the_lock() {
    let (dir, roots, _archive) = archived();
    let restoring = state::auth_lock::AuthLock::take_waiting(&roots.state.path, || {}).unwrap();
    let missing = dir.path().join("no-such-password");
    let refused = with_store(
        AccountCommand::Password {
            name: "alice".to_string(),
            password_file: missing.clone(),
        },
        &roots,
        200,
    )
    .expect_err("no file");
    assert!(
        refused.contains(&missing.display().to_string()) && !refused.contains("a restore"),
        "{refused}"
    );
    drop(restoring);
}
