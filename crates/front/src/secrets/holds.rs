//! The holds of a change of the PKCS #12 file and its password for a test of the built binary,
//! which kills the server at each one: a debug build with the feature `test-support` alone. A
//! release build has none of them.

/// Where the variable `variable` names a path, write a file there, and wait until the test
/// removes it, a minute at most.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub(super) fn held_for_tests(variable: &str) {
    let Some(path) = std::env::var_os(variable).map(std::path::PathBuf::from) else {
        return;
    };
    if std::fs::write(&path, b"held").is_err() {
        return;
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while path.exists() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A build with no hook holds nothing.
#[cfg(not(all(debug_assertions, feature = "test-support")))]
#[inline(always)]
pub(super) fn held_for_tests(_variable: &str) {}

/// Where `TADORU_TEST_CRASH_PAIR_BEFORE_FLIP` is set, the next save of this thread panics past the
/// stage of its generation and before its flip, as a crash there stops it.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub(super) fn crash_before_the_flip_for_tests() {
    if std::env::var_os("TADORU_TEST_CRASH_PAIR_BEFORE_FLIP").is_some() {
        config::crash_next_stage_for_tests(true);
    }
}

/// A build with no hook crashes nowhere.
#[cfg(not(all(debug_assertions, feature = "test-support")))]
#[inline(always)]
pub(super) fn crash_before_the_flip_for_tests() {}
