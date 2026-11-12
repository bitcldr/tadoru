//! `GET /api/logs` through the built binary (`11-console-parity/04-logs-and-stats.md`, task 8b):
//! the server hands the ring of its log to the API, an operator reads the lines that the server
//! wrote at its start, by level, and a viewer is refused.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs: no test asserts that a step was
/// quick.
const LIMIT: Duration = Duration::from_secs(120);

const PASSWORD: &str = "a long enough passphrase";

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

/// The roots of the test.
struct Roots {
    dir: PathBuf,
    runtime: PathBuf,
}

impl Drop for Roots {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Roots {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("tadoru-log-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runtime = dir.join("run");
        std::fs::create_dir_all(dir.join("config")).expect("the config root can be made");
        std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
        let roots = Self { dir, runtime };
        let passphrase = roots.dir.join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        for (user, role) in [("olga", "operator"), ("vera", "viewer")] {
            let mut command = Command::new(BINARY);
            command
                .args(["accounts", "add", user, "--role", role, "--password-file"])
                .arg(&passphrase)
                .arg("--data-dir")
                .arg(&roots.dir)
                .arg("--runtime-dir")
                .arg(&roots.runtime);
            let status = bounded(&mut command);
            assert!(status.success(), "accounts add {user}: {status}");
        }
        roots
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// Start the server and wait for its socket.
    fn start(&self) -> Server {
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            self.dir.join("config").join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
        let log = std::fs::File::create(self.dir.join("server.log")).expect("the log can be made");
        let mut server = Server {
            process: Command::new(BINARY)
                .arg("--data-dir")
                .arg(&self.dir)
                .arg("--runtime-dir")
                .arg(&self.runtime)
                .env_remove("TADORU_LOG")
                .env_remove("TADORU_LOG_FORMAT")
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        };
        let socket = self.runtime.join("api.sock");
        let began = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            if let Some(status) = server.process.try_wait().expect("a status") {
                panic!("the server ended with {status}:\n{}", self.log());
            }
            assert!(
                began.elapsed() < LIMIT,
                "no socket in {LIMIT:?}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        server
    }

    /// One request over the API socket, as HTTP/1.0 so the answer is not chunked: the status,
    /// the head and the body.
    fn request(&self, line: &str, cookie: &str, body: &str) -> (u16, String, String) {
        let mut stream = std::os::unix::net::UnixStream::connect(self.runtime.join("api.sock"))
            .expect("the socket answers");
        // A server that takes the request and never answers fails the test within the limit
        // (review LB2-002).
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        stream
            .set_write_timeout(Some(LIMIT))
            .expect("a write timeout");
        write!(
            stream,
            "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("the request goes");
        let mut answer = String::new();
        stream
            .read_to_string(&mut answer)
            .expect("the answer reads");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, head.to_owned(), body.to_owned())
    }

    /// Log `user` in, and give the cookie of its session.
    fn log_in(&self, user: &str) -> String {
        let (status, head, body) = self.request(
            "POST /api/session",
            "",
            &format!(r#"{{"user":"{user}","password":"{PASSWORD}"}}"#),
        );
        assert_eq!(status, 200, "{body}");
        head.lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("set-cookie").then(|| {
                    value
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                })
            })
            .expect("a session cookie")
    }
}

/// Run `command` with no input or output, and give its status, within [`LIMIT`]: a command that
/// does not end in time is killed, and the test fails (review LB2-002).
fn bounded(command: &mut Command) -> std::process::ExitStatus {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the command starts");
    let began = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("a status") {
            return status;
        }
        if began.elapsed() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the command did not end within {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The levels of the lines of a page.
fn levels(page: &serde_json::Value) -> Vec<String> {
    page["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .map(|line| line["level"].as_str().expect("a level").to_owned())
        .collect()
}

/// An operator reads the lines that the server wrote at its start through the real binary, by
/// level, and a viewer gets `403`. Break: `logs: None` in the state that the binary builds, which
/// answers `503`.
#[test]
fn an_operator_reads_the_recent_lines_of_the_server() {
    let roots = Roots::new();
    let _server = roots.start();
    let operator = roots.log_in("olga");

    let began = Instant::now();
    let page = loop {
        let (status, _, body) = roots.request("GET /api/logs?level=info", &operator, "");
        assert_eq!(status, 200, "{body}\n{}", roots.log());
        let page: serde_json::Value = serde_json::from_str(&body).expect("a page of JSON");
        if !levels(&page).is_empty() {
            break page;
        }
        assert!(
            began.elapsed() < LIMIT,
            "no line in the ring:\n{}",
            roots.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let lines = page["lines"].as_array().expect("lines");
    assert!(
        lines.iter().all(|line| {
            line["target"]
                .as_str()
                .is_some_and(|target| !target.starts_with("hyper") && !target.starts_with("h2"))
        }),
        "{page}"
    );
    assert!(
        lines.iter().any(|line| line["target"]
            .as_str()
            .is_some_and(|target| target.starts_with("tadoru") || target.starts_with("api"))),
        "{page}"
    );
    assert_eq!(page["stopped"], false, "{page}");
    assert!(page["newer"].is_string(), "{page}");

    let (status, _, body) = roots.request("GET /api/logs?level=error", &operator, "");
    assert_eq!(status, 200, "{body}");
    let errors: serde_json::Value = serde_json::from_str(&body).expect("a page of JSON");
    assert!(
        levels(&errors).iter().all(|level| level == "error"),
        "{errors}"
    );

    let viewer = roots.log_in("vera");
    let (status, _, body) = roots.request("GET /api/logs", &viewer, "");
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("this needs admin or operator"), "{body}");
}
