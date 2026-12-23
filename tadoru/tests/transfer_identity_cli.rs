//! `tadoru transfer identity` against the built server: a read of a node with no identity, a make,
//! a read of the pin, a make over an identity, a replace that gives a new pin, and the read with
//! the server stopped, which gives the pin of the files and changes none. The pin that the command
//! prints is the pin of `GET /api/node/transfer-identity`. No output holds a byte of the key.

#![allow(clippy::expect_used)]

mod common;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// A server of this test, killed when the test ends if it still runs.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Roots {
    dir: tempfile::TempDir,
}

impl Roots {
    fn new() -> Self {
        let roots = Self {
            dir: tempfile::tempdir().expect("a temporary directory"),
        };
        std::fs::create_dir_all(roots.dir.path().join("config")).expect("the config root");
        std::fs::create_dir_all(roots.runtime()).expect("the runtime root");
        std::fs::write(
            roots.dir.path().join("config/node.toml"),
            format!(
                "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n",
                common::port()
            ),
        )
        .expect("node.toml");
        roots
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn start(&self) -> Running {
        let log = std::fs::File::create(self.dir.path().join("server.log")).expect("the log");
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

    /// `tadoru transfer identity` with `flags`: its output.
    fn command(&self, flags: &[&str]) -> Output {
        self.run(&[&["transfer", "identity"], flags].concat())
    }

    /// `tadoru` with `words`: its output.
    fn run(&self, words: &[&str]) -> Output {
        let child = Command::new(BINARY)
            .args(words)
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.runtime())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the command starts");
        let mut child = child;
        let began = Instant::now();
        loop {
            if child.try_wait().expect("a status").is_some() {
                break;
            }
            if began.elapsed() > LIMIT {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the command did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().expect("the output")
    }

    /// The body of `GET path` over the socket, with no credential.
    fn get(&self, path: &str) -> serde_json::Value {
        let mut stream = std::os::unix::net::UnixStream::connect(self.runtime().join("api.sock"))
            .expect("the socket answers");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").expect("the request goes");
        let mut answer = String::new();
        stream
            .read_to_string(&mut answer)
            .expect("the answer reads");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        assert!(head.starts_with("HTTP/1.0 200"), "{answer}");
        serde_json::from_str(body).expect("JSON")
    }

    /// The pin that `GET /api/node/transfer-identity` shows, over the socket with no credential.
    fn pin_of_the_route(&self) -> String {
        let mut stream = std::os::unix::net::UnixStream::connect(self.runtime().join("api.sock"))
            .expect("the socket answers");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        write!(
            stream,
            "GET /api/node/transfer-identity HTTP/1.0\r\nHost: localhost\r\n\r\n"
        )
        .expect("the request goes");
        let mut answer = String::new();
        stream
            .read_to_string(&mut answer)
            .expect("the answer reads");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        assert!(head.starts_with("HTTP/1.0 200"), "{answer}");
        let body: serde_json::Value = serde_json::from_str(body).expect("JSON");
        body["public_key_sha256"]
            .as_str()
            .expect("a pin")
            .to_owned()
    }

    fn store(&self) -> PathBuf {
        self.dir.path().join("state/pki/transfer-client")
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("text")
}

/// The pin of a line `key SHA-256 PIN, certificate SHA-256 ...`.
fn pin_of(line: &str) -> String {
    line.strip_prefix("key SHA-256 ")
        .and_then(|rest| rest.split(", certificate SHA-256 ").next())
        .expect("a key line")
        .to_owned()
}

/// Every file under `root`, with its bytes, sorted.
fn picture(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, at: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(at).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push((
                    path.strip_prefix(root)
                        .expect("under root")
                        .display()
                        .to_string(),
                    std::fs::read(&path).expect("a file"),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// A node with no identity says so, `--make` makes one, a read gives its pin, `--make` again is
/// refused, `--replace` gives a new pin, and each pin is the pin of the route. `--replace --pin` with
/// a pin that is no longer in force, or `none`, changes nothing, and with the one in force it
/// replaces. With the server
/// stopped the read gives the pin of the files and writes nothing, and `--make` is refused. No
/// output holds a byte of the key. Break: `--replace` sends `{}`, which `exists` refuses.
#[test]
fn the_command_makes_reads_and_replaces_the_identity() {
    let roots = Roots::new();
    let server = roots.start();
    let absent = roots.command(&[]);
    assert_eq!(absent.status.code(), Some(1), "{}", text(&absent.stderr));
    assert!(text(&absent.stdout).is_empty());
    assert!(
        text(&absent.stderr).contains("has made no client identity of transfers yet"),
        "{}",
        text(&absent.stderr)
    );
    let made = roots.command(&["--make"]);
    assert_eq!(made.status.code(), Some(0), "{}", text(&made.stderr));
    let first = text(&made.stdout);
    let first_line = first.lines().next().expect("a line");
    let first_pin = pin_of(
        first_line
            .strip_prefix("made the client identity of transfers: ")
            .expect("made"),
    );
    assert_eq!(first_pin, roots.pin_of_the_route());
    let read = roots.command(&[]);
    assert_eq!(read.status.code(), Some(0));
    assert_eq!(
        pin_of(text(&read.stdout).lines().next().expect("a line")),
        first_pin
    );
    let again = roots.command(&["--make"]);
    assert_eq!(again.status.code(), Some(1));
    assert!(
        text(&again.stderr).contains("nothing changed: the node has a client identity"),
        "{}",
        text(&again.stderr)
    );
    let replaced = roots.command(&["--replace"]);
    assert_eq!(
        replaced.status.code(),
        Some(0),
        "{}",
        text(&replaced.stderr)
    );
    let second = text(&replaced.stdout);
    let second_line = second.lines().next().expect("a line");
    let second_pin = pin_of(
        second_line
            .strip_prefix("replaced the client identity of transfers: ")
            .expect("replaced"),
    );
    assert_ne!(second_pin, first_pin);
    assert_eq!(second_pin, roots.pin_of_the_route());
    for stale in [first_pin.as_str(), "none"] {
        let moved = roots.command(&["--replace", "--pin", stale]);
        assert_eq!(moved.status.code(), Some(1));
        assert!(
            text(&moved.stderr).contains(
                "nothing changed: the client identity of transfers in force is not the one"
            ),
            "{}",
            text(&moved.stderr)
        );
        assert_eq!(roots.pin_of_the_route(), second_pin);
    }
    let replaced = roots.command(&["--replace", "--pin", &second_pin]);
    assert_eq!(
        replaced.status.code(),
        Some(0),
        "{}",
        text(&replaced.stderr)
    );
    let second = text(&replaced.stdout);
    let second_pin = roots.pin_of_the_route();
    assert!(second.contains(&second_pin), "{second}");
    roots.stop(server);
    // The key of the files never reaches an output.
    let generation = std::fs::read_dir(roots.store())
        .expect("the store")
        .map(|entry| entry.expect("an entry").path())
        .find(|path| path.is_dir())
        .expect("a generation");
    let key = std::fs::read_to_string(generation.join("key.pem")).expect("the key");
    let body: String = key
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let before = picture(&roots.store());
    let stopped = roots.command(&[]);
    assert_eq!(stopped.status.code(), Some(0), "{}", text(&stopped.stderr));
    let shown = text(&stopped.stdout);
    assert_eq!(pin_of(shown.lines().next().expect("a line")), second_pin);
    assert!(
        shown.contains("no server runs on this state root"),
        "{shown}"
    );
    for output in [&first, &second, &shown] {
        assert!(!output.contains(&body) && !output.contains("PRIVATE"));
    }
    assert_eq!(picture(&roots.store()), before, "the read wrote nothing");
    let refused = roots.command(&["--make"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        text(&refused.stderr)
            .starts_with("tadoru transfer identity: nothing changed: the server makes"),
        "{}",
        text(&refused.stderr)
    );
    let both = roots.command(&["--make", "--replace"]);
    assert_eq!(both.status.code(), Some(2));
}

/// `zone create` with the two options makes a secondary zone over TLS whose read shows the pin and
/// the flag, and the revision makes the client identity, so `tadoru transfer identity` prints a
/// pin. Without the options the zone shows `null` and `false`, and no identity is made. Break: the
/// command drops `primary_client_certificate` from the body.
#[test]
fn a_zone_created_with_the_options_shows_the_pin_and_the_identity() {
    const PIN: &str = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=";
    let roots = Roots::new();
    let server = roots.start();
    let plain = roots.run(&[
        "zone",
        "create",
        "plain",
        "--name",
        "plain.example",
        "--kind",
        "secondary",
        "--primary",
        "tls://192.0.2.54",
    ]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let row = roots.get("/api/zones/plain");
    assert_eq!(row["secondary"]["primary_pins"], serde_json::Value::Null);
    assert_eq!(row["secondary"]["primary_client_certificate"], false);
    assert_eq!(roots.command(&[]).status.code(), Some(1), "no identity yet");
    let made = roots.run(&[
        "zone",
        "create",
        "corp",
        "--name",
        "corp.example",
        "--kind",
        "secondary",
        "--primary",
        "tls://192.0.2.53",
        "--primary-pin",
        PIN,
        "--primary-client-certificate",
    ]);
    assert_eq!(made.status.code(), Some(0), "{}", text(&made.stderr));
    assert!(text(&made.stdout).contains("tadoru transfer identity"));
    let row = roots.get("/api/zones/corp");
    assert_eq!(row["secondary"]["primary_pins"], serde_json::json!([PIN]));
    assert_eq!(row["secondary"]["primary_client_certificate"], true);
    let began = Instant::now();
    let shown = loop {
        let read = roots.command(&[]);
        if read.status.code() == Some(0) {
            break text(&read.stdout);
        }
        assert!(
            began.elapsed() < LIMIT,
            "no identity: {}",
            text(&read.stderr)
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        pin_of(shown.lines().next().expect("a line")),
        roots.pin_of_the_route()
    );
    let refused = roots.run(&[
        "zone",
        "create",
        "bad",
        "--name",
        "bad.example",
        "--kind",
        "secondary",
        "--primary",
        "10.0.0.1",
        "--primary-pin",
        PIN,
    ]);
    assert_eq!(refused.status.code(), Some(1));
    roots.stop(server);
}
