//! A stop of the built server writes the last use of a token and of a session that waits in memory.

#![allow(clippy::expect_used)]

mod common;

use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The passphrase of the operator `olga`.
const PASSWORD: &str = "a long enough passphrase";

/// A process of this test, killed when the test ends if it still runs.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The data directory of one server.
struct Roots {
    dir: tempfile::TempDir,
}

impl Roots {
    fn new() -> Self {
        let roots = Self {
            dir: tempfile::tempdir().expect("a temporary directory"),
        };
        let config = roots.dir.path().join("config");
        std::fs::create_dir_all(&config).expect("the config root");
        std::fs::create_dir_all(roots.runtime()).expect("the runtime root");
        std::fs::write(
            config.join("node.toml"),
            format!(
                "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\n",
                common::port()
            ),
        )
        .expect("node.toml");
        roots
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    /// The stored last use of the row `id` of `table`.
    fn stored(&self, table: &str, id: &str) -> Option<i64> {
        let file = self.dir.path().join("state/state.sqlite");
        rusqlite::Connection::open(file)
            .expect("the state file")
            .query_row(
                &format!("SELECT last_used_at FROM {table} WHERE id = ?1"),
                [id],
                |row| row.get(0),
            )
            .expect("the row")
    }

    /// Add the operator `olga`, while no server runs.
    fn add_operator(&self) {
        let passphrase = self.dir.path().join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let mut child = Command::new(BINARY)
            .args([
                "accounts",
                "add",
                "olga",
                "--role",
                "operator",
                "--password-file",
            ])
            .arg(&passphrase)
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.runtime())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("accounts add starts");
        let began = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("a status") {
                break status;
            }
            if began.elapsed() > LIMIT {
                let _ = child.kill();
                let _ = child.wait();
                panic!("accounts add did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "accounts add: {status}");
    }

    fn log_path(&self, run: usize) -> PathBuf {
        self.dir.path().join(format!("server-{run}.log"))
    }

    /// Start the server, with its output in the log of `run`, and wait for its socket.
    fn start(&self, run: usize) -> Running {
        let log = std::fs::File::create(self.log_path(run)).expect("the log");
        let mut server = Running(
            Command::new(BINARY)
                .arg("--data-dir")
                .arg(self.dir.path())
                .arg("--runtime-dir")
                .arg(self.runtime())
                .env_remove("TADORU_LOG")
                .env_remove("TADORU_LOG_FORMAT")
                .env_remove("RUST_LOG")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        );
        let socket = self.runtime().join("api.sock");
        let began = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            if let Some(status) = server.0.try_wait().expect("a status") {
                panic!("the server ended with {status}");
            }
            assert!(began.elapsed() < LIMIT, "no socket");
            std::thread::sleep(Duration::from_millis(50));
        }
        server
    }

    /// Stop the server and wait for its exit, so no write of it still runs.
    fn stop(&self, mut server: Running) {
        rustix::process::kill_process(
            rustix::process::Pid::from_child(&server.0),
            rustix::process::Signal::TERM,
        )
        .expect("the server is told to stop");
        let began = Instant::now();
        loop {
            if let Some(status) = server.0.try_wait().expect("a status") {
                assert!(status.success(), "the stop ended with {status}");
                return;
            }
            assert!(began.elapsed() < LIMIT, "the server did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One request over the socket, as HTTP/1.0, with `headers`, each ended by CRLF: the status, the
    /// head and the body.
    fn request(&self, line: &str, headers: &str, body: &str) -> (u16, String, String) {
        let mut stream = std::os::unix::net::UnixStream::connect(self.runtime().join("api.sock"))
            .expect("the socket answers");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        write!(
            stream,
            "{line} HTTP/1.0\r\nHost: localhost\r\n{headers}content-type: application/json\r\n\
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
        (status, head.to_owned(), body.to_owned())
    }
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).expect("JSON")
}

#[test]
fn a_stop_writes_the_last_use_that_waits() {
    let roots = Roots::new();
    // The first start makes the state file, which the command of the accounts asks for.
    roots.stop(roots.start(1));
    roots.add_operator();
    let server = roots.start(2);

    let (status, head, body) = roots.request(
        "POST /api/session",
        "",
        &format!(r#"{{"user":"olga","password":"{PASSWORD}"}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let cookie = head
        .lines()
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
        .expect("a session cookie");
    let session = cookie
        .split_once('=')
        .and_then(|(_, value)| value.split_once('.'))
        .expect("the id of the session")
        .0;
    let csrf = json(&body)["csrf"]
        .as_str()
        .expect("a forgery token")
        .to_owned();
    let (status, _, body) = roots.request(
        "POST /api/tokens",
        &format!("cookie: {cookie}\r\nx-csrf-token: {csrf}\r\n"),
        &format!(r#"{{"label":"a script","proof":{{"password":"{PASSWORD}"}}}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let created = json(&body);
    let token = created["token"].as_str().expect("the token");
    let id = created["id"].as_str().expect("the identifier");

    let (status, _, body) = roots.request(
        "GET /api/server",
        &format!("authorization: Bearer {token}\r\n"),
        "",
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(roots.stored("tokens", id), None, "a request wrote");
    assert_eq!(roots.stored("sessions", session), None, "a request wrote");

    roots.stop(server);
    assert!(
        roots.stored("tokens", id).is_some(),
        "no last use of the token"
    );
    assert!(
        roots.stored("sessions", session).is_some(),
        "no last use of the session"
    );
}
