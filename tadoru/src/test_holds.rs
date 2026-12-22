//! The holds and the marks of the start and of the stop for a test of the built binary, in a debug
//! build alone. A release build has none of them.

use std::sync::Arc;
#[cfg(debug_assertions)]
use std::time::Duration;

use super::Reload;

/// [`held_for_tests`] for a future, which waits without holding its thread, so a `select!` beside
/// it still runs. A release build has no such hold.
pub(super) async fn held_for_tests_async(variable: &str) {
    #[cfg(debug_assertions)]
    {
        let Some(path) = std::env::var_os(variable).map(std::path::PathBuf::from) else {
            return;
        };
        if std::fs::write(&path, b"held").is_err() {
            return;
        }
        let until = tokio::time::Instant::now() + Duration::from_secs(60);
        while path.exists() && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = variable;
}

/// A hold of the start or of the stop for a test of the built binary, in a debug build alone.
/// Where the variable `variable` names a path, this writes a file there and waits until the test
/// removes it, a minute at most. A release build has no such hold.
#[cfg(debug_assertions)]
pub(super) fn held_for_tests(variable: &str) {
    let Some(path) = std::env::var_os(variable).map(std::path::PathBuf::from) else {
        return;
    };
    if std::fs::write(&path, b"held").is_err() {
        return;
    }
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while path.exists() && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(not(debug_assertions))]
pub(super) fn held_for_tests(_variable: &str) {}

/// A mark for a test of the built binary, in a debug build alone: where the variable `variable`
/// names a path, this writes a file there and goes on. It tells a test that the start reached the
/// step after it, such as the lock of the walk, where a hold of another thread keeps it.
#[cfg(debug_assertions)]
pub(super) fn marked_for_tests(variable: &str) {
    if let Some(path) = std::env::var_os(variable) {
        let _ = std::fs::write(path, b"marked");
    }
}

#[cfg(not(debug_assertions))]
pub(super) fn marked_for_tests(_variable: &str) {}

/// A hold of the lock of the walk for a test of the built binary, in a debug build alone, as a
/// reconcile of the watcher holds it. Where `TADORU_TEST_HOLD_WALK` names a path, a thread takes
/// the lock, then holds it as [`held_for_tests`] holds, and this returns once the lock is taken.
#[cfg(debug_assertions)]
pub(super) fn walk_held_for_tests(reload: &Arc<Reload>) {
    const VARIABLE: &str = "TADORU_TEST_HOLD_WALK";
    if std::env::var_os(VARIABLE).is_none() {
        return;
    }
    let reload = Arc::clone(reload);
    let (taken, waiting) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _walking = reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = taken.send(());
        held_for_tests(VARIABLE);
    });
    let _ = waiting.recv();
}

#[cfg(not(debug_assertions))]
pub(super) fn walk_held_for_tests(_reload: &Arc<Reload>) {}
