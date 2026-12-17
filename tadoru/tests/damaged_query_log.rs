//! A damaged query log of an older build through the built binary: the server never opens the
//! file, leaves it as it was, names it in one warning, and starts the log of segments, which the
//! health calls ready.

// The fixture of the damaged file is in a build with debug assertions only.
#![cfg(all(target_os = "linux", debug_assertions))]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// A server this test started, killed when the test ends if it still runs.
struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The roots of the test, removed when it ends.
struct Roots {
    dir: PathBuf,
}

impl Drop for Roots {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Roots {
    fn state(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn runtime(&self) -> PathBuf {
        self.dir.join("run")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// `tadoru health --json`, or `None` where the server does not answer yet.
    fn health(&self) -> Option<serde_json::Value> {
        let output = Command::new(BINARY)
            .args(["health", "--json", "--data-dir"])
            .arg(&self.dir)
            .arg("--runtime-dir")
            .arg(self.runtime())
            .output()
            .expect("the command runs");
        if !output.status.success() {
            return None;
        }
        serde_json::from_slice(&output.stdout).ok()
    }
}

/// A state root made by a command of the binary, with a damaged query log of the store of before
/// at version 19 in it, started once: the health says that the log is ready, the tree
/// `telemetry/` is made, the old file keeps each byte and its name, nothing is moved aside, and
/// one warning names the file. Break: leave the warning of the files of the store of before out of
/// the start, and the log names no file.
#[test]
fn the_server_leaves_a_damaged_query_log_of_before_as_it_was() {
    let dir = std::env::temp_dir().join(format!("tadoru-damaged-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let roots = Roots { dir };
    std::fs::create_dir_all(roots.dir.join("config")).expect("the config root can be made");
    std::fs::create_dir_all(roots.runtime()).expect("the runtime root can be made");
    state::testing::state_file(&roots.dir.join("state")).expect("a state file that a start made");
    let passphrase = roots.dir.join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase").expect("the passphrase");
    let added = Command::new(BINARY)
        .args([
            "accounts",
            "add",
            "alice",
            "--role",
            "viewer",
            "--password-file",
        ])
        .arg(&passphrase)
        .arg("--data-dir")
        .arg(&roots.dir)
        .arg("--runtime-dir")
        .arg(roots.runtime())
        .output()
        .expect("the command runs");
    assert!(added.status.success(), "{added:?}");
    // A damaged query log of an older build: plain bytes that no SQLite reads, since this build
    // never opens the file.
    let old = roots.state().join("telemetry.sqlite");
    std::fs::write(&old, b"SQLite format 3\0 and then a damaged page").expect("the old file");
    let bytes = std::fs::read(&old).expect("the old file reads");

    let listen = format!("127.0.0.1:{}", port());
    std::fs::write(
        roots.dir.join("config").join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    let log = std::fs::File::create(roots.dir.join("server.log")).expect("the log can be made");
    let mut server = Server {
        process: Command::new(BINARY)
            .arg("--data-dir")
            .arg(&roots.dir)
            .arg("--runtime-dir")
            .arg(roots.runtime())
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    };
    let began = Instant::now();
    let state = loop {
        if let Some(status) = server.process.try_wait().expect("a status") {
            panic!("the server ended with {status}:\n{}", roots.log());
        }
        let state = roots
            .health()
            .and_then(|health| health["query_log"].as_str().map(str::to_owned));
        if state.as_deref().is_some_and(|state| state != "opening") {
            break state;
        }
        assert!(
            began.elapsed() < LIMIT,
            "no answer in {LIMIT:?}:\n{}",
            roots.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(state.as_deref(), Some("ready"), "{}", roots.log());
    assert!(roots.state().join("telemetry").is_dir(), "{}", roots.log());
    let aside: Vec<String> = std::fs::read_dir(roots.state())
        .expect("the state root reads")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("telemetry.sqlite.damaged-"))
        .collect();
    assert!(aside.is_empty(), "{aside:?}");
    assert_eq!(std::fs::read(&old).expect("the old file reads"), bytes);
    let log = roots.log();
    let named: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("an older build") && line.contains(&old.display().to_string()))
        .collect();
    assert_eq!(named.len(), 1, "{log}");
    assert!(!log.contains("the query log was damaged"), "{log}");
}
