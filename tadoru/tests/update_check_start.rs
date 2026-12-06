//! A start of the binary with `update_check` on in `node.toml`. The unit tests of
//! `tadoru/src/tests/update_check.rs` run the check of the start to a finished check against a fake
//! feed. This test holds the wiring of `start` itself: the server starts with the check on, and
//! `GET /api/info` shows the field, which it shows only where the start handed its check to the
//! commits and the API. With the check off, the field is absent.
//!
//! The feed of the binary is fixed, so the server runs in a user and network namespace of its own,
//! with the loopback alone: no request of it can reach GitHub, even where the test stalls past the
//! first wait of the check. It skips where the host has no `unshare` or `ip`, or allows no user
//! namespace, and fails instead where `TADORU_REQUIRE_DEVICE_TESTS=1` is set, as in CI, because the
//! test of a gone device needs the same namespaces.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// Set to `1` where the tests of the namespaces must run, as in CI: a skip then fails.
const REQUIRE: &str = "TADORU_REQUIRE_DEVICE_TESTS";

/// The longest wait of the test for a command, the socket, or an answer.
const LIMIT: Duration = Duration::from_secs(60);

const USER: &str = "alice";
const PASSWORD: &str = "a long enough passphrase";

/// What runs the server in a namespace with the loopback up.
const NAMESPACE: [&str; 5] = ["--user", "--map-root-user", "--net", "--", "sh"];
const LOOPBACK: &str = "ip link set lo up && exec \"$@\"";

/// The path for the child, with `/usr/sbin` and `/sbin`, where `ip` lives on a host whose path of
/// a user leaves them out.
fn path() -> String {
    format!(
        "{}:/usr/sbin:/sbin",
        std::env::var("PATH").unwrap_or_default()
    )
}

/// Skip with `why`, or fail where [`REQUIRE`] is set.
fn skip(why: &str) {
    assert!(
        std::env::var_os(REQUIRE).is_none(),
        "the update check test of the start cannot run: {why}, and {REQUIRE} is set"
    );
    let _ = writeln!(
        std::io::stderr(),
        "a_start_with_the_update_check_on_serves_its_field skipped: {why}"
    );
}

/// A child that is killed where it drops, so an assert that fails leaves no server behind.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run `command` to its end within [`LIMIT`], with no output, or kill it there.
fn ended(command: &mut Command) -> Result<bool, String> {
    let mut child = Server(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| error.to_string())?,
    );
    let began = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().map_err(|error| error.to_string())? {
            return Ok(status.success());
        }
        if began.elapsed() > LIMIT {
            return Err(format!("{command:?} did not end in {LIMIT:?}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The roots of one run, with an administrator.
struct Roots {
    dir: tempfile::TempDir,
    runtime: PathBuf,
}

impl Roots {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let runtime = dir.path().join("run");
        std::fs::create_dir_all(dir.path().join("config")).expect("the config root");
        std::fs::create_dir_all(&runtime).expect("the runtime root");
        state::testing::state_file(&dir.path().join("state"))
            .expect("a state file that a start made");
        let passphrase = dir.path().join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let added = ended(
            Command::new(BINARY)
                .args([
                    "accounts",
                    "add",
                    USER,
                    "--role",
                    "viewer",
                    "--password-file",
                ])
                .arg(&passphrase)
                .arg("--data-dir")
                .arg(dir.path())
                .arg("--runtime-dir")
                .arg(&runtime),
        );
        assert_eq!(added, Ok(true));
        Self { dir, runtime }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("server.log")).unwrap_or_default()
    }

    /// Start the server in its namespace with `node` in `node.toml`, and wait for its socket.
    fn start(&self, node: &str) -> Server {
        std::fs::write(
            self.dir.path().join("config").join("node.toml"),
            format!(
                "listen = [\"127.0.0.1:5301\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
                 {node}"
            ),
        )
        .expect("node.toml");
        let log = std::fs::File::create(self.dir.path().join("server.log")).expect("the log");
        let mut server = Server(
            Command::new("unshare")
                .args(NAMESPACE)
                .args(["-c", LOOPBACK, "sh", BINARY])
                .arg("--data-dir")
                .arg(self.dir.path())
                .arg("--runtime-dir")
                .arg(&self.runtime)
                .env("PATH", path())
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        );
        let socket = self.runtime.join("api.sock");
        let began = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            if let Some(status) = server.0.try_wait().expect("a status") {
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

    /// The answer of `request` over the socket, within [`LIMIT`].
    fn exchange(&self, request: String) -> String {
        let socket = self.runtime.join("api.sock");
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let exchanged = (|| {
                let mut stream = std::os::unix::net::UnixStream::connect(&socket)?;
                stream.write_all(request.as_bytes())?;
                let mut answer = String::new();
                stream.read_to_string(&mut answer)?;
                Ok::<_, std::io::Error>(answer)
            })();
            let _ = done.send(exchanged);
        });
        answer
            .recv_timeout(LIMIT)
            .expect("an answer in time")
            .expect("an answer")
    }

    /// The answer of `GET /api/info` for a viewer, as JSON.
    fn info(&self) -> serde_json::Value {
        let body = format!(r#"{{"user":"{USER}","password":"{PASSWORD}"}}"#);
        let answer = self.exchange(format!(
            "POST /api/session HTTP/1.0\r\nHost: localhost\r\ncontent-type: application/json\r\n\
             content-length: {}\r\n\r\n{body}",
            body.len()
        ));
        let cookie = answer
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
            .unwrap_or_else(|| panic!("no session: {answer}"));
        let answer = self.exchange(format!(
            "GET /api/info HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\r\n"
        ));
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        assert!(head.starts_with("HTTP/1.0 200"), "{answer}");
        serde_json::from_str(body).expect("JSON")
    }
}

/// Whether the host gives this test a namespace with the loopback up.
fn namespaces() -> Result<(), String> {
    match ended(
        Command::new("unshare")
            .args(NAMESPACE)
            .args(["-c", LOOPBACK, "sh", "true"])
            .env("PATH", path()),
    ) {
        Ok(true) => Ok(()),
        Ok(false) => Err(String::from(
            "no user and network namespace with a loopback",
        )),
        Err(error) => Err(format!("unshare: {error}")),
    }
}

/// The server starts with `update_check = true`, and `GET /api/info`, with a viewer, shows the
/// field `update`, `waiting` before the first check. With the check off, the field is absent. Break: a start that
/// builds `Reload` with no check, or a `process` with no slot, and the field is absent with the
/// check on.
#[test]
fn a_start_with_the_update_check_on_serves_its_field() {
    if let Err(why) = namespaces() {
        return skip(&why);
    }
    let roots = Roots::new();
    {
        let _server = roots.start("update_check = true\n");
        let info = roots.info();
        assert_eq!(
            info["update"],
            serde_json::json!({"state": "waiting"}),
            "{info}\n{}",
            roots.log()
        );
    }
    let _server = roots.start("");
    let info = roots.info();
    assert!(info.get("update").is_none(), "{info}");
}
