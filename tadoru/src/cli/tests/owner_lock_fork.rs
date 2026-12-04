//! The claim of the state root in a test, taken while a forked child of another test still
//! holds the lock of a root that its test has let go.
//!
//! A `flock` lives with the open file description, and a child that a test forks holds a copy of
//! every descriptor of the process, whatever thread or test made it, until it runs its program.
//! The test process forks a program now and then (`cp`, `mkfifo`, `gzip`), so a test that took
//! the claim of its own root and let it go can find the lock held for a moment by a child of
//! another test. Each test has its own root, so the roots never clash. The hold is a child's.

use std::path::Path;

use super::*;

/// How long the child holds the lock: far longer than a test takes to ask for the claim, so a take
/// with no wait is refused for certain.
const HOLD: &str = "0.4";

/// A child that holds the lock of the state root for [`HOLD`] seconds after the caller has let go
/// of its own claim, as a forked child of another test does until its exec. The lock is taken on a
/// new open of `owner.lock` and passed to the child as its input, so the child holds the open file
/// description, and the lock goes when the child ends.
fn child_that_holds(state_root: &Path) -> std::process::Child {
    let file = std::fs::File::open(state_root.join("owner.lock")).unwrap();
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .expect("the lock is free: the test let its claim go");
    std::process::Command::new("sleep")
        .arg(HOLD)
        .stdin(std::process::Stdio::from(file))
        .spawn()
        .unwrap()
}

/// A claim that the test lets go, and takes again while a forked child of another test still holds
/// the lock, is not refused: the command waits for the child to run its program. Break: take the
/// claim in a test build with no wait, as a build for a server does.
#[test]
fn a_claim_waits_for_a_forked_child_that_holds_the_lock() {
    let (_dir, roots) = adopted();
    let root = &roots.state.path;
    let mut child = child_that_holds(root);
    // The control: with no wait, the take is refused while the child holds the lock.
    let now = state::Owner::take_existing(root)
        .err()
        .map(|e| e.to_string());
    assert!(
        now.is_some_and(|text| text.contains("is locked by another process")),
        "the child holds the lock, so a take with no wait is refused"
    );
    drop(claim(&roots, "the test").expect("the claim waits for the child"));
    child.wait().unwrap();
    let mut child = child_that_holds(root);
    drop(claim_or_make(&roots, "the test").expect("the claim waits for the child"));
    child.wait().unwrap();
}
