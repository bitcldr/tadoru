//! A test of this binary run again in a child process of its own. Every test of one binary writes
//! through the one write queue of its process, and each write waits there 5 seconds at most. So a
//! test that holds the queue for seconds runs in a child, where it has the queue to itself.

use std::time::Duration;

/// The longest that a test in a child process may run: only a hang meets it. A merge of 100,000
/// rows of the witness takes more than a minute in a debug build under load.
pub(crate) const HANG: Duration = Duration::from_secs(600);

/// Run the test `name` of this binary again in a child process of its own, with `variable` set, so
/// it holds the write queue of a process with no other test beside it. The test fails where the
/// child fails, runs no test, or runs past [`HANG`], which kills it.
pub(crate) fn in_a_child(name: &str, variable: &str) {
    let child = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(variable, "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the child test");
    let pid = child.id();
    let (ended, has_ended) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = ended.send(child.wait_with_output());
    });
    let output = match has_ended.recv_timeout(HANG) {
        Ok(output) => output.expect("the output of the child"),
        Err(_) => {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
            let _ = waiter.join();
            panic!("the child test {name} ran past {HANG:?}");
        }
    };
    waiter.join().expect("the waiter of the child");
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && out.contains("1 passed"),
        "the child test {name} failed:\n{out}\n{err}"
    );
}
