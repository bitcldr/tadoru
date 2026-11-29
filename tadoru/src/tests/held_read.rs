//! The stop of the runtime of the binary with a read of the accounts that a held store keeps on its
//! thread, through the doors of the API that the listeners serve.

use super::*;
use crate::listeners::Listeners;
use crate::listeners::testing::{
    api_state, free_address, loaded, placed_pair, read_server, serving_doors,
};
use pipeline::DnsService;

/// The stop of the runtime does not wait for a read of the accounts that a held store keeps on
/// its thread. A child process serves a door, holds the store, sends a request with a
/// token whose proof waits in its read, and stops with `stop_runtime`. It ends before the
/// watchdog of 30 seconds. Break: `drop(runtime)` in `stop_runtime`, which waits for the
/// blocking thread, and the thread waits for the store that the stopping thread holds.
#[cfg(debug_assertions)]
#[test]
fn a_held_read_of_the_accounts_does_not_hold_the_stop() {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::held_read::a_child_that_stops_with_a_held_read",
            "--ignored",
            "--test-threads=1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let began = std::time::Instant::now();
    let ended = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if began.elapsed() > std::time::Duration::from_secs(30) {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let status = ended.expect("the stop waited for the held read");
    assert!(status.success(), "{status}");
}

/// The child of `a_held_read_of_the_accounts_does_not_hold_the_stop`.
#[cfg(debug_assertions)]
#[test]
#[ignore = "a_held_read_of_the_accounts_does_not_hold_the_stop runs it in a child process"]
fn a_child_that_stops_with_a_held_read() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let entered = runtime.enter();
    let (listeners, _stopping) = Listeners::new(
        1232,
        runtime.handle().clone(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let door = free_address();
    let serving = serving_doors(1, free_address(), &[door], &[], (&chain, &key));
    listeners.bind_for(&serving, loaded(&serving)).unwrap();
    listeners.commit(&serving, &service);
    let (_state_dir, state) = api_state();
    let store = Arc::clone(&state.auth);
    let reads = Arc::clone(&state.auth_reads);
    listeners.serve_doors(state);

    let held = state::auth::testing::hold(&store);
    let _request = runtime.spawn(read_server(door));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while reads.in_flight() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(reads.in_flight(), 1, "the read never waited for the store");
    drop(entered);
    crate::stop_runtime(runtime);
    drop(held);
}
