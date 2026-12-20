//! A release binary ignores each hook of a test that a variable of the environment names, and
//! holds no real body of a hook. CI runs it as `cargo test --release -p tadoru --test
//! release_hooks`. That build has the feature `test-support` on through the dev-dependencies, so it
//! is the release build where a hook that lost its gate would show.

#![cfg(not(debug_assertions))]
