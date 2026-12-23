//! The secondary side of the tests of zone transfers over TLS and QUIC through the built binary: a
//! second server, S, whose secondary zones take their copies from a primary of `common/xot.rs`
//! over `tls://` and `quic://` entries, with the trust store that the test names, the requests of
//! its socket, and the store of its client identity. A file under `common/`, which has a `mod.rs`,
//! so cargo builds no test target from it. A test file takes it with
//! `#[path = "common/xot_secondary.rs"] mod xot_secondary;`, beside `mod common;`, `mod witness;`
//! and the module `xot`.
#![allow(dead_code)]

use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use crate::common;
use crate::witness::BINARY;

/// The outer bound of each wait for S. It only stops a test that hangs.
pub const LIMIT: Duration = Duration::from_secs(60);

/// A secondary server of a test: its data directory, where it listens, and its process while it
/// runs. Each start logs to `run-<n>.log` of the directory.
pub struct Secondary {
    pub dir: tempfile::TempDir,
    pub listen: SocketAddr,
    process: Option<Child>,
    run: usize,
}

impl Drop for Secondary {
    fn drop(&mut self) {
        if let Some(mut process) = self.process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }
}

impl Secondary {
    /// A data directory with a `node.toml` that listens on a port of its own, and no zone.
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("config/zones")).expect("the config root");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
        let listen = SocketAddr::from(([127, 0, 0, 1], common::port()));
        std::fs::write(
            dir.path().join("config/node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml");
        Self {
            dir,
            listen,
            process: None,
            run: 0,
        }
    }

    /// Write `text` as the `zone.toml` of the zone `id`, with the server stopped.
    pub fn zone(&self, id: &str, text: &str) {
        let zone = self.dir.path().join("config/zones").join(id);
        std::fs::create_dir_all(&zone).expect("the zone directory");
        std::fs::write(zone.join("zone.toml"), text).expect("zone.toml");
    }

    pub fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// The store of the client identity of S.
    pub fn store(&self) -> PathBuf {
        self.state().join("pki/transfer-client")
    }

    /// Start S with the variables `env`, and wait until its socket answers.
    pub fn start(&mut self, env: &[(&str, &Path)]) {
        self.spawn(env);
        let socket = self.dir.path().join("run/api.sock");
        let began = Instant::now();
        loop {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                return;
            }
            let ended = self
                .process
                .as_mut()
                .and_then(|process| process.try_wait().expect("a status"));
            assert!(ended.is_none(), "S ended at its start:\n{}", self.log());
            assert!(began.elapsed() < LIMIT, "S did not start:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Start S with the variables `env`, and wait for nothing.
    pub fn spawn(&mut self, env: &[(&str, &Path)]) {
        assert!(self.process.is_none(), "S runs already");
        self.run += 1;
        let log = std::fs::File::create(self.log_path()).expect("a log file");
        let errors = log.try_clone().expect("the log file again");
        // Through bash, which closes each descriptor above 2 before it runs the server, so the
        // server holds no descriptor of the test, such as the lock of the test runs that the
        // runner gave it: a server that hangs then holds no lock of the machine.
        let mut command = Command::new("bash");
        command
            .arg("-c")
            .arg(
                "for fd in /proc/$$/fd/*; do fd=${fd##*/}; [ \"$fd\" -gt 2 ] && \
                 eval \"exec $fd>&-\"; done; exec \"$0\" \"$@\"",
            )
            .arg(BINARY)
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.dir.path().join("run"))
            .env("TADORU_LOG", "info")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(log)
            .stderr(errors);
        for (name, value) in env {
            command.env(name, value);
        }
        self.process = Some(command.spawn().expect("S starts"));
    }

    /// Send SIGTERM to S.
    pub fn signal(&self) {
        let process = self.process.as_ref().expect("S runs");
        let sent = Command::new("kill")
            .arg("-TERM")
            .arg(process.id().to_string())
            .status()
            .expect("kill runs");
        assert!(sent.success(), "SIGTERM was not sent");
    }

    /// Whether S still runs.
    pub fn runs(&mut self) -> bool {
        self.process
            .as_mut()
            .is_some_and(|process| process.try_wait().expect("a status").is_none())
    }

    /// Wait for S to end, within [`LIMIT`], and give how it ended.
    /// The process stays in `self` until it ended, so a wait that runs out, or a test that
    /// panics, leaves it to the drop, which kills it.
    pub fn ended(&mut self) -> ExitStatus {
        let began = Instant::now();
        loop {
            let process = self.process.as_mut().expect("S runs");
            if let Some(status) = process.try_wait().expect("a status") {
                self.process = None;
                return status;
            }
            if began.elapsed() >= LIMIT {
                let _ = process.kill();
                let _ = process.wait();
                self.process = None;
                panic!("S did not end, and the test killed it:\n{}", self.log());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Stop S as a supervisor does, and check that it ended well.
    pub fn stop(&mut self) {
        self.signal();
        let status = self.ended();
        assert!(status.success(), "S ended with {status}:\n{}", self.log());
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join(format!("run-{}.log", self.run))
    }

    /// What the run of S logged, with the colours of a terminal taken out.
    pub fn log(&self) -> String {
        let text = std::fs::read_to_string(self.log_path()).unwrap_or_default();
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(one) = chars.next() {
            match one {
                '\u{1b}' => drop(chars.by_ref().find(|&mark| mark == 'm')),
                _ => out.push(one),
            }
        }
        out
    }

    /// One request of `method` to `path` on the socket of S, with the word of the kernel and no
    /// credential, and its status and body.
    pub fn request(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut stream =
            std::os::unix::net::UnixStream::connect(self.dir.path().join("run/api.sock"))
                .expect("the socket answers");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        write!(
            stream,
            "{method} {path} HTTP/1.0\r\nHost: localhost\r\ncontent-type: application/json\r\n\
             content-length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("the request goes");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("the answer reads");
        let answer = String::from_utf8(answer).expect("an answer in UTF-8");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, body.to_owned())
    }

    /// The pin of the client identity of S, as `GET /api/node/transfer-identity` gives it.
    pub fn pin(&self) -> String {
        let (status, body) = self.request("GET", "/api/node/transfer-identity", "");
        assert_eq!(status, 200, "{body}");
        let read: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        read["public_key_sha256"]
            .as_str()
            .expect("a pin")
            .to_owned()
    }

    /// The read of the zone `id` of S.
    pub fn zone_read(&self, id: &str) -> serde_json::Value {
        let (status, body) = self.request("GET", &format!("/api/zones/{id}"), "");
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).expect("JSON")
    }

    /// The detail of the last try of the zone `id`, where one ended.
    pub fn last_try(&self, id: &str) -> Option<String> {
        self.zone_read(id)["secondary"]["last_try"]["detail"]
            .as_str()
            .map(str::to_owned)
    }

    /// The entry `transfer_identity` of the health of S.
    pub fn health_identity(&self) -> serde_json::Value {
        let (status, body) = self.request("GET", "/api/health", "");
        assert_eq!(status, 200, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        health["transfer_identity"].clone()
    }

    /// The serial that S answers for the zone of `apex`, in the form of the wire.
    pub fn serial(&self, apex: &[u8]) -> Option<u32> {
        crate::witness::soa_of(&self.listen.to_string(), apex).1
    }

    /// Wait until `check` holds, within `wait`, and fail with `what` and the log where it does not.
    pub fn eventually(&self, what: &str, wait: Duration, check: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + wait;
        while !check(self) {
            assert!(
                Instant::now() < deadline,
                "{what}, not within {wait:?}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Whether a lock of `owner.lock` with no wait would fail now: a server holds it.
    pub fn owner_held(&self) -> bool {
        let file = std::fs::File::open(self.state().join("owner.lock")).expect("owner.lock");
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                false
            }
            Err(_) => true,
        }
    }
}

/// The apex `name` in the form of the wire.
pub fn wire(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        wire.push(u8::try_from(label.len()).expect("a short label"));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// The `zone.toml` of the secondary `name` that asks `entries`, with `more` after them.
pub fn secondary(name: &str, entries: &[String], more: &str) -> String {
    let list: Vec<String> = entries.iter().map(|entry| format!("\"{entry}\"")).collect();
    format!(
        "name = \"{name}\"\nkind = \"secondary\"\nprimaries = [{}]\n{more}",
        list.join(", ")
    )
}

/// Wait until `path` exists, within [`LIMIT`].
pub fn appears(path: &Path, what: &str) {
    let began = Instant::now();
    while !path.exists() {
        assert!(began.elapsed() < LIMIT, "{what} did not come");
        std::thread::sleep(Duration::from_millis(20));
    }
}
