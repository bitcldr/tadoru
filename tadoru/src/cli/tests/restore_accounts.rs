//! Tests of a restore against the commands that can run beside it: a start, a run of the same
//! archive, and the account commands (ADR-176). Each runs the other command at a named point of
//! the first, on its thread or on another one that it waits for, so the interleaving is the same
//! at each run.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::accounts::{AccountCommand, with_store};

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

/// A restore that claims the state root between the first read of its mark by a start and the
/// claim of that start, and stops after its files, leaves the mark: the start reads it again under
/// its claim and refuses. The control has nothing in between, and the start takes the root. A hook
/// right after the claim holds that the second read comes under it: the claim is held there, and a
/// read moved before the claim refuses before the hook runs (RAL-002).
#[test]
fn a_start_reads_the_mark_again_under_its_claim() {
    for in_between in [false, true] {
        let (_dir, roots, archive) = archived();
        if in_between {
            let (roots, archive) = (roots.clone(), archive.clone());
            crate::BEFORE_THE_CLAIM.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    super::super::RESTORE_STOPS_AT.with(|at| at.set(Some("after the sessions")));
                    let stopped = restore(&roots, &archive, None, true, "0.1.0");
                    super::super::RESTORE_STOPS_AT.with(|at| at.set(None));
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
/// without it, which would leave `auth.sqlite` as it was and clear the mark over that mixture: the
/// second run is refused, and a run with the passphrase finishes. Older than ADR-176, found by its
/// plan pass (AL-003).
#[cfg(debug_assertions)]
#[test]
fn a_run_without_the_passphrase_does_not_finish_a_run_with_it() {
    use state::backup::stops::{Side, stop_at};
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

    stop_at(Some((PathBuf::from(state::auth::FILE), Side::Before)));
    let stopped = restore(&roots, &archive, Some(&passphrase), true, "0.1.0");
    stop_at(None);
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
