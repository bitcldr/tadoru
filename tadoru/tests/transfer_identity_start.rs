//! The client identity of transfers at a start of the binary, over a store that a backup holds:
//! a staged revision and an edit of the config root that keep `primary_client_certificate` of the
//! revision in force activate well before the bound of the store, the server warns beside them,
//! and it makes the identity once the lock goes. A staged revision that adds the key waits for the make, and the start drops it
//! and runs the revision before it.

#![allow(clippy::expect_used)]

mod common;

use std::io::BufRead as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The warning of a need that the revision in force keeps, over a store that a backup holds.
const NOT_MADE: &str = "the client identity of transfers is not made yet";

/// A running binary and the lines of its standard output.
struct Running {
    process: Child,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Running {
    /// Whether a line holds `text`.
    fn said(&self, text: &str) -> bool {
        self.lines
            .lock()
            .expect("the lines")
            .iter()
            .any(|line| line.contains(text))
    }

    /// Wait for `done`, at most `most`, while the server runs.
    fn until(&mut self, what: &str, most: Duration, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + most;
        while !done(self) {
            if let Some(status) = self.process.try_wait().expect("the status of the server") {
                panic!(
                    "the server stopped with {status} before {what}: {:?}",
                    self.lines
                );
            }
            assert!(
                Instant::now() < deadline,
                "waited for {what}: {:?}",
                self.lines
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn stop(self) {
        drop(self);
    }
}

/// A test that fails stops its server too, so no server outlives its test.
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Start the binary on the data directory `dir`.
fn start(dir: &Path) -> Running {
    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env("TADORU_LOG", "warn,tadoru::start=debug")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().expect("standard output is piped");
    let lines = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&lines);
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                return;
            };
            kept.lock().expect("the lines").push(line);
        }
    });
    Running { process, lines }
}

/// Whether the start published its revision.
fn published(running: &Running) -> bool {
    running.lines.lock().expect("the lines").iter().any(|line| {
        serde_json::from_str::<serde_json::Value>(line)
            .is_ok_and(|value| value["step"] == "published")
    })
}

/// The data directory of a server that listens on a leased port, with the secondary `corp` over
/// TLS, which names `primary_client_certificate = true` where `shows`.
fn data_dir(shows: bool) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = dir.path().join("config");
    std::fs::create_dir_all(config.join("zones/corp")).expect("the config root");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    std::fs::write(
        config.join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n",
            common::port()
        ),
    )
    .expect("node.toml");
    std::fs::write(config.join("zones/corp/zone.toml"), corp(shows, "")).expect("zone.toml");
    dir
}

/// The `zone.toml` of `corp`, with `lines` after it.
fn corp(shows: bool, lines: &str) -> String {
    let key = match shows {
        true => "primary_client_certificate = true\n",
        false => "",
    };
    // A port of loopback that the test leased and nothing listens on, so a try of the zone ends at
    // once with no connection.
    format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://127.0.0.1:{}\"]\n\
         primary_pins = [\"mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=\"]\n{key}{lines}",
        common::port()
    )
}

/// Run a first start to its publish and stop it, so revision 1 is in force.
fn first_start(dir: &Path) {
    let mut running = start(dir);
    running.until("the first publish", Duration::from_secs(60), published);
    running.stop();
}

/// The store of the client identity, empty but for its `lock`, in place of what a start made, and
/// the lock held, as a backup holds it.
fn held_empty_store(dir: &Path) -> std::fs::File {
    let pki = dir.join("state/pki");
    let store = pki.join("transfer-client");
    if store.exists() {
        std::fs::remove_dir_all(&store).expect("the store goes");
    }
    std::fs::create_dir_all(&store).expect("the store");
    for directory in [&pki, &store] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .expect("the mode");
    }
    let lock = store.join("lock");
    std::fs::write(&lock, b"").expect("the lock");
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).expect("the mode");
    let held = std::fs::File::open(&lock).expect("the lock opens");
    held.lock().expect("the lock is held");
    held
}

/// Stage the revision that writes `text` as the `zone.toml` of `corp`, with the server stopped, and
/// stop the save before its flip, so the next start recovers it. Its hook exists only with debug
/// assertions.
#[cfg(debug_assertions)]
fn staged(dir: &Path, text: &str) {
    let decided = |name: &str| config::Decided {
        path: dir.join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    let manager = config::ConfigManager::open(&roots).expect("the manager opens");
    config::crash_next_stage_for_tests(true);
    let command = config::Command {
        id: config::CommandId::new("staged").expect("an id"),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ReplaceFile {
            path: Path::new("zones/corp/zone.toml").to_path_buf(),
            content: text.to_owned(),
        },
    };
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a time")
            .as_secs(),
    )
    .expect("a time");
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(command, tadoru_core::UnixSeconds::new(now))
    }));
    assert!(stopped.is_err(), "the save did not stop");
}

fn pointer(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("state/generations/current"))
        .expect("the pointer")
        .trim()
        .to_owned()
}

/// Wait for the publish of `running`, started at `started`, and assert that it came well before
/// the bound of the store, 30 seconds, while the test still holds the lock of the store.
fn published_early(running: &mut Running, started: Instant) {
    running.until("the publish", Duration::from_secs(120), published);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "the start waited for the store: {:?}",
        started.elapsed()
    );
}

/// A staged revision that keeps the key of the revision in force activates over a held store well
/// before the bound of the store, while the lock is held. The server warns beside it, and makes the
/// identity once the lock goes. Breaks: the rule reads a flag of the last commit, which no commit
/// set before the recovery; the start opens the store before its first revision.
#[cfg(debug_assertions)]
#[test]
fn a_staged_revision_that_keeps_the_key_activates_over_a_held_store() {
    let dir = data_dir(true);
    first_start(dir.path());
    staged(dir.path(), &corp(true, "min_refresh = 600\n"));
    let held = held_empty_store(dir.path());
    let started = Instant::now();
    let mut running = start(dir.path());
    published_early(&mut running, started);
    assert_eq!(pointer(dir.path()), "2");
    running.until("the warning", Duration::from_secs(90), |running| {
        running.said(NOT_MADE)
    });
    held.unlock().expect("the lock goes");
    let current = dir.path().join("state/pki/transfer-client/current");
    running.until("the identity", Duration::from_secs(60), |_| {
        current.exists()
    });
    running.stop();
}

/// An edit of the config root while the server is stopped, which keeps the key, becomes a revision
/// over a held store at the start, well before the bound of the store, with the warning beside it.
#[test]
fn an_edit_that_keeps_the_key_becomes_a_revision_over_a_held_store() {
    let dir = data_dir(true);
    first_start(dir.path());
    std::fs::write(
        dir.path().join("config/zones/corp/zone.toml"),
        corp(true, "min_refresh = 600\n"),
    )
    .expect("the edit");
    let _held = held_empty_store(dir.path());
    let started = Instant::now();
    let mut running = start(dir.path());
    published_early(&mut running, started);
    assert_eq!(pointer(dir.path()), "2");
    running.until("the warning", Duration::from_secs(90), |running| {
        running.said(NOT_MADE)
    });
    running.stop();
}

/// A staged revision that adds the key waits for the make over a held store, which refuses it, so
/// the start drops it and runs the revision before it. It waits the bound of the store, 30 seconds,
/// once: the first need opens the store within the same bound as its make. Break: the first need
/// opens the store with a bound of its own, which waits 60 seconds in all.
#[cfg(debug_assertions)]
#[test]
fn a_staged_revision_that_adds_the_key_is_dropped_over_a_held_store() {
    let dir = data_dir(false);
    first_start(dir.path());
    staged(dir.path(), &corp(true, ""));
    let _held = held_empty_store(dir.path());
    let started = Instant::now();
    let mut running = start(dir.path());
    running.until("the publish", Duration::from_secs(180), published);
    assert_eq!(pointer(dir.path()), "1");
    assert!(
        started.elapsed() < Duration::from_secs(55),
        "the start waited for the store twice: {:?}",
        started.elapsed()
    );
    running.stop();
}
