//! The tests of the lock of the state root, `owner.lock`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::os::unix::fs::PermissionsExt as _;
// The takes that must succeed after a drop try again for a moment: a child that another test
// forks holds each `flock` of this process until it runs its program. The takes that must be
// refused at once do not.
use super::testing;
use std::time::{Duration, Instant};

/// The names under `dir`, each with its length, so a test sees a file that came or grew.
fn entries(dir: &Path) -> Vec<(std::ffi::OsString, u64)> {
    let mut out: Vec<(std::ffi::OsString, u64)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), entry.metadata().unwrap().len())
        })
        .collect();
    out.sort();
    out
}

/// The words of a refusal that says another process holds the lock.
const HELD: &str = "is locked by another process";

fn held(found: Result<Owner, StoreError>) -> String {
    match found {
        Err(error @ StoreError::Owned { .. }) => error.to_string(),
        other => panic!("not refused as held: {other:?}"),
    }
}

fn refused(found: Result<Owner, StoreError>) -> String {
    match found {
        Err(error @ StoreError::Unopenable { .. }) => error.to_string(),
        other => panic!("not refused as unopenable: {other:?}"),
    }
}

/// A second take in the same process opens another description of the file, so it is refused
/// as a second process is, and the next take after the drop holds it. Break: a lock of `fcntl` in
/// place of the `flock`, which a process never conflicts with itself on.
#[test]
fn one_take_at_a_time_and_the_next_one_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let owned = Owner::take(dir.path()).unwrap();
    assert_eq!(owned.path(), dir.path().join(FILE));

    assert!(held(Owner::take(dir.path())).contains(HELD));
    assert!(held(Owner::take_existing(dir.path())).contains(HELD));

    drop(owned);
    drop(testing::take(dir.path()).expect("it was given up"));
    drop(testing::take_existing(dir.path()).expect("it was given up"));
}

/// A claim that a test holds in place of a server refuses the takes of its thread with no wait, and only
/// for its own root and until its drop. Breaks: a mark that names no path, and a drop that leaves the mark.
#[test]
fn a_held_claim_ends_the_tries_for_its_own_root() {
    use testing::hooks::held_here;
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let claim = testing::hold(dir.path()).unwrap();
    assert!(held_here(dir.path()));
    assert!(!held_here(other.path()));
    assert!(held(testing::take(dir.path())).contains(HELD));
    assert!(held(testing::take_existing(dir.path())).contains(HELD));
    drop(testing::take(other.path()).unwrap());
    drop(claim);
    assert!(!held_here(dir.path()));
    drop(testing::take_existing(dir.path()).unwrap());
}

/// A take tries again for 2 seconds of real time where another thread holds the claim, whether that
/// thread holds it in place of a server or not. The control: a take of the holding thread is refused at
/// once. Breaks: a take with one try, and a mark that every thread of the process sees.
#[test]
fn a_take_beside_another_holder_tries_again_for_two_seconds() {
    let dir = tempfile::tempdir().unwrap();
    let _claim = testing::hold(dir.path()).unwrap();
    for take in [testing::take, testing::take_existing] {
        std::thread::scope(|scope| {
            let waited = scope.spawn(|| {
                let began = Instant::now();
                assert!(held(take(dir.path())).contains(HELD));
                began.elapsed()
            });
            let waited = waited.join().unwrap();
            assert!(waited >= Duration::from_secs(2), "{waited:?}");
        });
        let began = Instant::now();
        assert!(held(take(dir.path())).contains(HELD));
        assert!(began.elapsed() < Duration::from_secs(2));
    }
}

/// A close of another descriptor of the lock file in the holder does not let the lock go, as the
/// lock of SQLite of an older build did. Break: a lock of `fcntl`, which that close lets go.
#[test]
fn a_close_of_another_descriptor_keeps_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let _owned = Owner::take(dir.path()).unwrap();
    drop(std::fs::File::open(dir.path().join(FILE)).unwrap());
    let read = std::fs::read(dir.path().join(FILE)).unwrap();
    assert!(read.is_empty());
    assert!(held(Owner::take(dir.path())).contains(HELD));
}

/// The descriptor of the claim closes at an exec, so a program that a holder started holds no
/// lock. Break: an open with no `O_CLOEXEC`.
#[test]
fn the_claim_closes_at_an_exec() {
    let dir = tempfile::tempdir().unwrap();
    let owned = Owner::take(dir.path()).unwrap();
    let flags = rustix::io::fcntl_getfd(&owned._file).unwrap();
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "{flags:?}");
}

/// A take on a state root with no lock file makes it, empty, with mode 0644, and makes nothing
/// else. Break: a make with the mode of the umask.
#[test]
fn a_take_makes_the_lock_file_with_its_mode() {
    let dir = tempfile::tempdir().unwrap();
    drop(Owner::take(dir.path()).unwrap());
    assert_eq!(entries(dir.path()), [(FILE.into(), 0)]);
    let mode = std::fs::symlink_metadata(dir.path().join(FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
}

/// The make goes through a file of its own name, linked to the name: a maker stopped right after
/// it made its file leaves no file under the name, and the next take makes it. Break: a make with
/// a create under the name, which leaves a file there with the mode of the umask.
#[test]
fn the_make_goes_through_a_file_of_its_own_name() {
    let dir = tempfile::tempdir().unwrap();
    crate::flock::STOP_AFTER_CREATE.with(|stop| stop.set(true));
    let stopped = Owner::take(dir.path());
    crate::flock::STOP_AFTER_CREATE.with(|stop| stop.set(false));
    assert!(stopped.is_err(), "{stopped:?}");
    assert!(!dir.path().join(FILE).exists(), "the name holds the file");
    let left = entries(dir.path());
    assert_eq!(left.len(), 1, "{left:?}");
    let left = left[0].0.to_string_lossy().into_owned();
    assert!(
        left.starts_with("owner.lock.") && left.ends_with(".new"),
        "{left}"
    );
    drop(Owner::take(dir.path()).unwrap());
    let mode = std::fs::metadata(dir.path().join(FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
}

/// The take with no create makes no file: a missing lock file is refused and stays missing, and
/// one that exists is taken, with no file beside it. Break: `take_existing` with the make of
/// `take`.
#[test]
fn the_take_with_no_create_makes_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let text = refused(Owner::take_existing(dir.path()));
    assert!(
        text.contains("owner.lock") && text.contains("no server took"),
        "{text}"
    );
    assert!(entries(dir.path()).is_empty(), "{:?}", entries(dir.path()));

    drop(Owner::take(dir.path()).unwrap());
    let before = entries(dir.path());
    let held_now = testing::take_existing(dir.path()).expect("the lock file exists");
    assert_eq!(entries(dir.path()), before);
    drop(held_now);
    assert_eq!(entries(dir.path()), before);
}

/// A failure that is not busy says what it is: telling an operator to stop a server that is not
/// running sends them looking in the wrong place. A directory and a link under the name are
/// refused, and the file that the link names keeps its bytes. Break: the `flock` of a file that the
/// open followed a link to.
#[test]
fn what_is_not_a_lock_file_is_refused_and_not_reported_as_a_holder() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(FILE)).unwrap();
    for found in [Owner::take(dir.path()), Owner::take_existing(dir.path())] {
        let text = refused(found);
        assert!(text.contains("is not a regular file"), "{text}");
    }

    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, b"kept").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(FILE)).unwrap();
    for found in [Owner::take(dir.path()), Owner::take_existing(dir.path())] {
        let text = refused(found);
        assert!(text.contains("is a link"), "{text}");
    }
    assert_eq!(std::fs::read(&target).unwrap(), b"kept");
    // Nothing holds the file that the link names.
    let file = std::fs::File::open(&target).unwrap();
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
}

/// A state root that holds the lock of an older build, `owner.sqlite`, refuses every take: free,
/// held by a write transaction of SQLite as an older build holds it, and beside an `owner.lock`.
/// Nothing is made or changed. Break: the take that looks for `owner.lock` alone.
#[test]
fn the_lock_of_an_older_build_refuses_every_take() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(OLDER), b"").unwrap();
    let before = entries(dir.path());
    for found in [Owner::take(dir.path()), Owner::take_existing(dir.path())] {
        let text = refused(found);
        assert!(
            text.contains("owner.sqlite: is the lock of the state root of an older build")
                && text.contains("Stop every process of the older build, delete owner.sqlite"),
            "{text}"
        );
        assert!(!text.contains(HELD), "{text}");
    }
    assert_eq!(entries(dir.path()), before, "a take made a file");

    // Held by an older owner, through its write transaction.
    let dir = tempfile::tempdir().unwrap();
    let older = rusqlite::Connection::open(dir.path().join(OLDER)).unwrap();
    older.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let before = entries(dir.path());
    for found in [Owner::take(dir.path()), Owner::take_existing(dir.path())] {
        assert!(refused(found).contains("older build"));
    }
    assert_eq!(entries(dir.path()), before, "a take made a file");
    drop(older);

    // Beside a lock file of this build, which a start made before an older build ran here.
    let dir = tempfile::tempdir().unwrap();
    drop(Owner::take(dir.path()).unwrap());
    std::fs::write(dir.path().join(OLDER), b"").unwrap();
    let before = entries(dir.path());
    for found in [Owner::take(dir.path()), Owner::take_existing(dir.path())] {
        assert!(refused(found).contains("older build"));
    }
    assert_eq!(entries(dir.path()), before);
    assert!(!never_taken(dir.path()));
    std::fs::remove_file(dir.path().join(OLDER)).unwrap();
    drop(testing::take_existing(dir.path()).expect("the older lock went"));
}

/// An older build that made its lock while a take ran, after the first look, is seen by the look
/// after the take, which lets the lock go. Break: one look, before the take.
#[test]
fn an_older_lock_made_during_the_take_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    drop(Owner::take(dir.path()).unwrap());
    let older = dir.path().join(OLDER);
    let made = older.clone();
    crate::flock::AFTER_THE_LOCK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || std::fs::write(&made, b"").unwrap()));
    });
    let text = refused(Owner::take_existing(dir.path()));
    assert!(text.contains("older build"), "{text}");
    std::fs::remove_file(&older).unwrap();
    drop(testing::take_existing(dir.path()).expect("the refused take let the lock go"));
}

/// A lock file replaced or deleted under its name between the open of a take and its check: the
/// take refuses and names the file, and does not open the name again. Break: the check of the
/// name after the take left out, or the open of the name again of a hold that waited.
#[test]
fn a_lock_file_replaced_during_the_take_is_refused() {
    for replace in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        drop(Owner::take(dir.path()).unwrap());
        let root = dir.path().to_path_buf();
        crate::flock::AFTER_THE_LOCK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                if replace {
                    std::fs::write(root.join("other"), b"").unwrap();
                    std::fs::rename(root.join("other"), root.join(FILE)).unwrap();
                } else {
                    std::fs::remove_file(root.join(FILE)).unwrap();
                }
            }));
        });
        let text = refused(Owner::take_existing(dir.path()));
        assert!(
            text.contains(&dir.path().join(FILE).display().to_string())
                && text.contains("was replaced under its name while this took its lock"),
            "{text}"
        );
    }
}

/// A lock file replaced before a take is not seen: the new file is then the lock that the take
/// holds, and the next take is refused. So nobody replaces or deletes the file while a process
/// can run.
#[test]
fn a_lock_file_replaced_before_the_take_is_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    drop(Owner::take(dir.path()).unwrap());
    std::fs::write(dir.path().join("other"), b"").unwrap();
    std::fs::rename(dir.path().join("other"), dir.path().join(FILE)).unwrap();
    let _owned = testing::take_existing(dir.path()).unwrap();
    assert!(held(Owner::take_existing(dir.path())).contains(HELD));
}

/// A file system that cannot lock a file, as a network volume can be, is refused with that reason,
/// and not as a holder. Break: every failed `flock` as a holder, or as a bare error of the system.
#[test]
fn a_file_system_that_cannot_lock_is_refused_with_its_reason() {
    for errno in [rustix::io::Errno::NOTSUP, rustix::io::Errno::NOLCK] {
        let dir = tempfile::tempdir().unwrap();
        drop(Owner::take(dir.path()).unwrap());
        crate::flock::FLOCK_FAILS.with(|fails| fails.set(Some(errno)));
        let text = refused(Owner::take_existing(dir.path()));
        assert!(
            text.contains("cannot be locked, because its file system refuses a lock of a file")
                && text.contains("put the state root on local storage"),
            "{text}"
        );
        assert!(!text.contains(HELD), "{text}");
    }
}

/// Two state roots are two claims. A server on one must not stop a server on the other, which is
/// what a lock outside the state root would do.
#[test]
fn two_state_roots_are_owned_separately() {
    let one = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let _first = Owner::take(one.path()).unwrap();
    let _second = Owner::take(other.path()).expect("a different state root");
}

/// A state root that no build took yet holds neither lock file.
#[test]
fn never_taken_is_neither_lock_file() {
    let dir = tempfile::tempdir().unwrap();
    assert!(never_taken(dir.path()));
    std::fs::write(dir.path().join(OLDER), b"").unwrap();
    assert!(!never_taken(dir.path()));
    let dir = tempfile::tempdir().unwrap();
    drop(Owner::take(dir.path()).unwrap());
    assert!(!never_taken(dir.path()));
}

/// The state root of the child of [`a_child_that_holds_the_state_root`].
const CHILD_ROOT: &str = "TADORU_TEST_OWNER_ROOT";
/// The directory of the files of the steps of the child and of its test.
const CHILD_STEPS: &str = "TADORU_TEST_OWNER_STEPS";

/// Whether `file` came within a minute, and before `child` ended.
fn came(file: &Path, child: &mut std::process::Child) -> bool {
    let began = Instant::now();
    while !file.exists() && began.elapsed() < Duration::from_secs(60) {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    file.exists()
}

/// Not a test by itself: the child of [`a_second_process_is_refused_and_a_kill_frees_the_lock`].
/// It takes the state root and makes `held`. Once its test makes `close`, it opens and closes
/// another descriptor of the lock file, and makes `closed`. Then it waits to be killed. Each wait
/// ends within two minutes.
#[test]
#[ignore = "the child of a test that runs it"]
fn a_child_that_holds_the_state_root() {
    let (Some(root), Some(steps)) = (std::env::var_os(CHILD_ROOT), std::env::var_os(CHILD_STEPS))
    else {
        return;
    };
    let (root, steps) = (Path::new(&root), Path::new(&steps));
    let _owned = Owner::take_existing(root).unwrap();
    std::fs::write(steps.join("held"), b"").unwrap();
    let began = Instant::now();
    while !steps.join("close").exists() && began.elapsed() < Duration::from_secs(120) {
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(std::fs::File::open(root.join(FILE)).unwrap());
    std::fs::write(steps.join("closed"), b"").unwrap();
    std::thread::sleep(Duration::from_secs(120));
}

/// `f` on a thread of its own, with a deadline, so a take that waits fails the test rather than
/// hanging it.
fn at_once<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(f());
    });
    received
        .recv_timeout(Duration::from_secs(20))
        .expect("the take waited")
}

/// Kill `child`, and fail the test with `why`.
fn stopped(child: &mut std::process::Child, why: &str) -> ! {
    let _ = child.kill();
    let _ = child.wait();
    panic!("{why}");
}

/// Both takes of another process in the state root `root`: each refused at once as held.
fn refused_at_once(root: &Path) {
    let root = root.to_path_buf();
    let found = at_once(move || {
        [
            Owner::take(&root).map(drop),
            Owner::take_existing(&root).map(drop),
        ]
    });
    for found in found {
        match found {
            Err(error @ StoreError::Owned { .. }) => {
                assert!(error.to_string().contains(HELD), "{error}");
            }
            other => panic!("a second process was not refused: {other:?}"),
        }
    }
}

/// A second process that takes the state root while a first holds it is refused at once, and
/// writes nothing. A close of another descriptor of the lock file in the holder keeps the claim:
/// the second process is refused again. The holder killed with `SIGKILL` frees it: the next take
/// succeeds at once, and nothing was cleaned up. Break: a take that waits, a take that does not
/// lock, a lock of `fcntl` in place of the `flock`, which the close lets go, or a lock that a
/// cleanup must free.
#[test]
fn a_second_process_is_refused_and_a_kill_frees_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    drop(Owner::take(dir.path()).unwrap());
    let steps = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "owner::tests::a_child_that_holds_the_state_root",
            "--ignored",
            "--test-threads=1",
        ])
        .env(CHILD_ROOT, dir.path())
        .env(CHILD_STEPS, steps.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    if !came(&steps.path().join("held"), &mut child) {
        stopped(&mut child, "the child did not take the state root");
    }
    let before = entries(dir.path());
    refused_at_once(dir.path());
    assert_eq!(entries(dir.path()), before, "the refused take wrote");

    std::fs::write(steps.path().join("close"), b"").unwrap();
    if !came(&steps.path().join("closed"), &mut child) {
        stopped(&mut child, "the child did not close its other descriptor");
    }
    refused_at_once(dir.path());
    // `kill` is `SIGKILL` on Unix.
    child.kill().unwrap();
    child.wait().unwrap();
    let root = dir.path().to_path_buf();
    at_once(move || drop(testing::take_existing(&root).expect("the kill freed the lock")));
    assert_eq!(entries(dir.path()), before, "something was cleaned up");
}

/// The look by path passes a missing state root alone. A root with `owner.sqlite` is refused, and
/// so is one that does not open, such as one with mode 0300 that holds `owner.sqlite`, rather than
/// let a command make or narrow the roots first. The last case runs as a user other than root,
/// which root's reads ignore. Break: every failed open as a pass.
#[test]
fn the_look_by_path_passes_a_missing_root_alone() {
    let dir = tempfile::tempdir().unwrap();
    refuse_older(&dir.path().join("missing")).expect("no state root yet");
    refuse_older(dir.path()).expect("no older lock");
    std::fs::write(dir.path().join(OLDER), b"").unwrap();
    let text = refuse_older(dir.path()).unwrap_err().to_string();
    assert!(text.contains("older build"), "{text}");
    if rustix::process::geteuid().is_root() {
        return;
    }
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o300)).unwrap();
    let refused = refuse_older(dir.path());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let text = refused.expect_err("an unreadable root").to_string();
    assert!(text.contains("Permission denied"), "{text}");
}

/// A take of a lock file that stands with its mode changes nothing of it, not even the time of its
/// inode, which a command with the server stopped holds to every entry of the state root. Break: a
/// make that sets the mode of a file that has it.
#[test]
fn a_take_changes_nothing_of_a_lock_file_that_stands() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    drop(Owner::take(dir.path()).unwrap());
    let changed = |dir: &Path| {
        let meta = std::fs::metadata(dir.join(FILE)).unwrap();
        (
            meta.ctime(),
            meta.ctime_nsec(),
            meta.mtime(),
            meta.mtime_nsec(),
        )
    };
    let before = changed(dir.path());
    // Longer than a tick of the clock of the file system.
    std::thread::sleep(Duration::from_millis(50));
    drop(testing::take(dir.path()).unwrap());
    drop(testing::take_existing(dir.path()).unwrap());
    assert_eq!(changed(dir.path()), before);
}
