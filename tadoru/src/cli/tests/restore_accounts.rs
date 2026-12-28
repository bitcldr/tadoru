//! Tests of a restore against the commands that can run beside it: a start, a run of the same
//! archive, and the account commands. Each runs the other command at a named point of
//! the first, on its thread or on another one that it waits for, so the interleaving is the same
//! at each run.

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
pub(super) fn role_of_alice(roots: &Roots) -> tadoru_core::Role {
    state::AuthStore::open(&roots.state.path)
        .unwrap()
        .account_named("alice")
        .unwrap()
        .expect("alice has an account")
        .role
}

/// Whether the account `name` is off, read as [`role_of_alice`] reads.
#[cfg(debug_assertions)]
pub(super) fn is_off(roots: &Roots, name: &str) -> bool {
    state::AuthStore::open(&roots.state.path)
        .unwrap()
        .account_named(name)
        .unwrap()
        .expect("the account")
        .disabled_at
        .is_some()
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
        {
            let (roots, archive) = (roots.clone(), archive.clone());
            crate::BEFORE_THE_CLAIM.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    if in_between {
                        super::super::restore::RESTORE_STOPS_AT
                            .with(|at| at.set(Some("after the accounts")));
                        let stopped = restore(&roots, &archive, None, true, "0.1.0");
                        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
                        assert!(stopped.is_err(), "the restore stopped");
                    }
                    // The start takes the claim with no wait, right after this.
                    crate::free_locks::await_free_locks(&roots.state.path);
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
        refused.contains("passphrase file of the first run")
            && refused.contains("Where that passphrase is lost, replace this restore")
            && refused.contains("--replace-unfinished"),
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

/// The key of a transfer under the state root, a secret that an archive seals.
#[cfg(debug_assertions)]
const KEY: &str = "secrets/tsig/key";

/// The octets of the key in the archive of [`archived_with_a_key`], and on the node after it.
#[cfg(debug_assertions)]
const ARCHIVED_KEY: &[u8] = b"the key of the archive";
#[cfg(debug_assertions)]
const NODE_KEY: &[u8] = b"the key of the node";

/// The apex of no zone in wire form, whose row a `raise` writes.
#[cfg(debug_assertions)]
const OTHER: &[u8] = b"\x05other\x04test\x00";

/// The last serial of the row of `apex` in the witness of `roots`, or `None`.
#[cfg(debug_assertions)]
fn serial_of(roots: &Roots, apex: &[u8]) -> Option<dns_proto::Serial> {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let rows = store.read_all().unwrap().rows;
    rows.into_iter()
        .find(|row| row.apex == apex)
        .map(|row| row.serial)
}

/// A node that served a zone through one start, with alice as a viewer, a key of DNSSEC and a row
/// of `other.test` at 40 in its witness, and an archive of it with a passphrase, with the file of
/// the passphrase. After the backup, alice is an admin, the key holds other octets and a reset
/// forgets the row: only the archive holds the viewer, its key and the row.
#[cfg(debug_assertions)]
fn archived_with_a_key() -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    use crate::cli::zone_command::ZoneWitnessCommand;
    let (dir, roots) = adopted_with_zone(ZONE);
    super::witness_commands::a_start(&roots);
    let raise = ZoneWitnessCommand::Raise {
        apex: String::from("other.test"),
        serial: 40,
        max_expire: Some(3600),
        old_serials: None,
    };
    witness::run(&roots, raise).unwrap();
    with_store(add("alice", "viewer"), &roots, 100).unwrap();
    let key = roots.state.path.join(KEY);
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, ARCHIVED_KEY).unwrap();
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
    std::fs::write(&key, NODE_KEY).unwrap();
    let forget = ZoneWitnessCommand::Reset {
        apex: String::from("other.test"),
    };
    witness::run(&roots, forget).unwrap();
    assert_eq!(serial_of(&roots, OTHER), None);
    (dir, roots, archive, passphrase)
}

/// The key of the state root of `roots`.
#[cfg(debug_assertions)]
fn key_of(roots: &Roots) -> Vec<u8> {
    std::fs::read(roots.state.path.join(KEY)).unwrap()
}

/// A first restore with no passphrase, of an archive with one, that a stop cuts short at each act
/// of its publication, and a run of the same archive with the passphrase: the run finishes or
/// clears what the first one left, builds again with the accounts of the archive, puts its secrets
/// in place, and clears the mark. The first run keeps the key of the node, which it cannot open,
/// and the accounts of the node, where alice is an admin. The archive holds her as a viewer, and
/// its own key. The control: the first act, before anything of the publication is on the disk.
/// Breaks: a run that finishes a publication of another selection goes on as if that selection
/// were its own, and alice stays an admin. A run again where a mark stands skips the entries that
/// are sealed, and the key of the node stays.
#[cfg(debug_assertions)]
#[test]
fn a_run_with_the_passphrase_finishes_a_publication_of_a_run_without_it() {
    // Each run starts from the same node, which one make gives.
    let (dir, roots, archive, passphrase) = archived_with_a_key();
    let node = super::saved::Saved::of(dir.path());
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        node.put_back();
        state::publish::stop_after_act(act);
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        if let Err(error) = &stopped {
            assert!(
                error.contains("the test stops the publication here"),
                "{act}: {error}"
            );
        }
        assert_eq!(key_of(&roots), NODE_KEY, "{act}: the first run seals it");
        restore(&roots, &archive, Some(&passphrase), true, "0.1.0")
            .unwrap_or_else(|error| panic!("{act}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{act}");
        assert!(
            !roots.state.path.join(state::publish::MARKER).exists(),
            "{act}"
        );
        assert_eq!(
            key_of(&roots),
            ARCHIVED_KEY,
            "{act}: the secret of the archive"
        );
        assert_eq!(
            role_of_alice(&roots),
            tadoru_core::Role::Viewer,
            "{act}: the archive"
        );
        assert_eq!(
            serial_of(&roots, OTHER),
            Some(dns_proto::Serial::new(40)),
            "{act}"
        );
    }
}

/// A restore that a stop cuts short at each act of its publication, and a run of the same archive
/// again, both with the passphrase and both without it. With it, alice ends as the viewer of the
/// archive with its key. Without it, the accounts and the key of the node stay. Each ends with the
/// row of the witness that only the archive holds, with no mark and no marker. Where the stop left
/// a marker, the run finishes that publication and builds nothing: the state file is the file that
/// the marker named, by its inode. The control: the first act, before anything of the publication
/// is on the disk. Break: a run that finds a marker of the same selection builds a new file again.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_finishes_its_publication_and_builds_nothing() {
    use std::os::unix::fs::MetadataExt as _;
    // Each run starts from the same node, which one make gives.
    let (dir, roots, archive, passphrase) = archived_with_a_key();
    let node = super::saved::Saved::of(dir.path());
    for with_it in [true, false] {
        let mut marked = Vec::new();
        for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
            node.put_back();
            let given = with_it.then_some(passphrase.as_path());
            state::publish::stop_after_act(act);
            let stopped = restore(&roots, &archive, given, true, "0.1.0");
            if let Err(error) = &stopped {
                assert!(
                    error.contains("the test stops the publication here"),
                    "{with_it} {act}: {error}"
                );
            }
            let root = &roots.state.path;
            let named = root.join(state::publish::MARKER).exists().then(|| {
                let waiting = root.join(state::publish::RESTORE_FILE);
                let file = match waiting.exists() {
                    true => waiting,
                    false => root.join(state::STATE_FILE),
                };
                std::fs::metadata(file).unwrap().ino()
            });
            restore(&roots, &archive, given, true, "0.1.0")
                .unwrap_or_else(|error| panic!("{with_it} {act}: {error}"));
            assert!(!state::backup::unfinished(root), "{with_it} {act}");
            assert!(
                !root.join(state::publish::MARKER).exists(),
                "{with_it} {act}"
            );
            if let Some(named) = named {
                let now = std::fs::metadata(root.join(state::STATE_FILE))
                    .unwrap()
                    .ino();
                assert_eq!(
                    now, named,
                    "{with_it} {act}: the file that the marker named"
                );
                marked.push(act);
            }
            let (key, role) = match with_it {
                true => (ARCHIVED_KEY, tadoru_core::Role::Viewer),
                false => (NODE_KEY, tadoru_core::Role::Admin),
            };
            assert_eq!(key_of(&roots), key, "{with_it} {act}");
            assert_eq!(role_of_alice(&roots), role, "{with_it} {act}");
            assert_eq!(
                serial_of(&roots, OTHER),
                Some(dns_proto::Serial::new(40)),
                "{with_it} {act}"
            );
        }
        assert!(!marked.is_empty(), "{with_it}");
    }
}

/// The inode of the state file that a restore built: at its new name, or in place once the rename of
/// the publication ran.
#[cfg(debug_assertions)]
fn published_inode(root: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    let built = root.join(state::publish::RESTORE_FILE);
    let at = match built.exists() {
        true => built,
        false => root.join(state::STATE_FILE),
    };
    std::fs::metadata(at).unwrap().ino()
}

/// The run that finishes a publication of its archive cleans the zones before it clears the mark: a
/// build before this one, or a stop, can have left a `signed.next` past the files. At each act that
/// leaves a marker, the preview names the file, and a read of the marker, a delete or a sync that
/// fails keeps the mark and the marker. So the next run publishes the file that the marker names,
/// deletes the next version, and keeps `signed.zone`. Breaks: no clean-up on this path, one after
/// the finish, or a finish that reads the marker again.
#[cfg(debug_assertions)]
#[test]
fn a_run_that_finishes_a_publication_cleans_the_zones_first() {
    use crate::cli::restore::restore_reporting;
    use zone_store::secondary_copies::{RestoreFault, fail_next_restore_delete_at};
    let mut marked = 0;
    // Each run starts from the same node, which one make gives.
    let (dir, roots, archive, passphrase) = archived_with_a_key();
    let node = super::saved::Saved::of(dir.path());
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        node.put_back();
        let root = &roots.state.path;
        state::publish::stop_after_act(act);
        let stopped = restore(&roots, &archive, Some(&passphrase), true, "0.1.0");
        if stopped.is_ok() || !root.join(state::publish::MARKER).exists() {
            continue;
        }
        marked += 1;
        let zone = root.join("zones/home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        let (next, signed) = (zone.join("signed.next"), zone.join("signed.zone"));
        std::fs::write(&next, "a next version").unwrap();
        std::fs::write(&signed, "a signed version").unwrap();
        let mut said = Vec::new();
        restore_reporting(
            &roots,
            &archive,
            Some(&passphrase),
            false,
            "0.1.0",
            &mut said,
        )
        .unwrap();
        let said = String::from_utf8(said).unwrap();
        for path in [&next, &signed] {
            let path = path.display().to_string();
            assert!(said.contains(&path), "{act}: {said}");
        }
        let published = published_inode(root);
        let kept = || {
            assert!(state::backup::unfinished(root), "{act}");
            assert!(root.join(state::publish::MARKER).exists(), "{act}");
            assert_eq!(published_inode(root), published, "{act}");
        };
        // The read of the marker fails once: no clean-up ran, so nothing is finished.
        let hooks = &crate::cli::restore::hooks::BEFORE_THE_FINISH;
        crate::cli::restore::hooks::set(hooks, state::publish::fail_next_meeting);
        let said = restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap_err();
        assert!(said.contains("fails this read"), "{act}: {said}");
        kept();
        assert!(next.exists(), "{act}");
        for fault in [RestoreFault::Unlink, RestoreFault::Sync] {
            fail_next_restore_delete_at(fault);
            let said = restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap_err();
            assert!(
                said.contains("a next signed version was not"),
                "{act}: {said}"
            );
            kept();
        }
        restore(&roots, &archive, Some(&passphrase), true, "0.1.0")
            .unwrap_or_else(|error| panic!("{act}: {error}"));
        assert!(!state::backup::unfinished(root), "{act}");
        assert!(!next.exists(), "{act}");
        assert_eq!(published_inode(root), published, "{act}");
        assert_eq!(
            std::fs::read(&signed).unwrap(),
            b"a signed version",
            "{act}"
        );
    }
    assert!(marked > 0);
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
/// before the rename of `generations/current` among the files, and after the adoption. `list`
/// refuses as a change does. After the restore, alice is the viewer of the archive, and nothing
/// said that a change took.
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
                PathBuf::from("generations/current"),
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
    // The command let the gate go once it held the lock. A child of another test can keep a copy of
    // the gate until it runs its program, and the restore would then say that it waits for the gate,
    // before it holds it. So the restore starts once the gate is free.
    let gate = std::fs::File::open(roots.state.path.join(state::auth_lock::GATE)).unwrap();
    let (freed, is_free) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        gate.lock().unwrap();
        gate.unlock().unwrap();
        freed.send(()).unwrap();
    });
    is_free
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the command let the gate go");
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
    // The line that the restore and the rewrite say names the state file, which holds the accounts.
    for command in ["restore", "rewrite"] {
        let line = super::super::restore::accounts_wait_line(&roots, command);
        assert!(
            line.contains(&roots.state.path.join("state.sqlite").display().to_string()),
            "{line}"
        );
        assert!(line.contains("auth.lock"), "{line}");
    }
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
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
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
