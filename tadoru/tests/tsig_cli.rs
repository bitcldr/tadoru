//! `tadoru tsig list`, `add` and `remove` through the built binary: over the socket of a running
//! server, then with the server stopped, then a start that serves the key that the stopped command
//! wrote. After the last stop, no line of the logs, no output of a command but the one clause, and
//! no file under the data directory but the key file holds a form of a secret. Every wait has a
//! deadline.

#![allow(clippy::expect_used)]

mod common;

use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The secret of a key given as base64 over the socket.
const OCTETS: &[u8] = b"MARKER-9b-base64\x00\x01\xff octets of the peer";

/// The secret of a key given as text with the server stopped.
const TEXT: &str = "MARKER-9a-text, a phrase that the peer holds";

/// A process of this test, killed when the test ends if it still runs.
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
        let listen = format!("127.0.0.1:{}", common::port());
        std::fs::write(
            roots.dir.path().join("config/node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
        roots
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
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

    /// Stop the server and wait for its exit.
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

    /// Run `tadoru tsig` with `words`, and `input` on standard input, within [`LIMIT`].
    fn tsig(&self, words: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(BINARY)
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.runtime())
            .arg("tsig")
            .args(words)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the command starts");
        child
            .stdin
            .take()
            .expect("its standard input")
            .write_all(input)
            .expect("the input goes");
        let began = Instant::now();
        while child.try_wait().expect("a status").is_none() {
            if began.elapsed() > LIMIT {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the command did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // The process ended, so its output is whole and this does not wait.
        child.wait_with_output().expect("the output")
    }
}

/// A command that ended with 0 and said nothing on standard error: its standard output.
fn passed(output: &Output) -> String {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    String::from_utf8(output.stdout.clone()).expect("UTF-8")
}

/// The forms that a secret can take in text: its octets, base64 and hex in both cases.
fn forms(octets: &[u8]) -> Vec<Vec<u8>> {
    let hex: String = octets.iter().map(|octet| format!("{octet:02x}")).collect();
    vec![
        octets.to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(octets)
            .into_bytes(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
    ]
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every regular file under `dir`, but `skip`.
fn files_under(dir: &Path, skip: &Path, found: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).expect("a directory reads") {
        let path = entry.expect("an entry reads").path();
        let kind = std::fs::symlink_metadata(&path)
            .expect("an entry has its kind")
            .file_type();
        if kind.is_dir() {
            files_under(&path, skip, found);
        } else if kind.is_file() {
            if path != skip {
                found.push((path.clone(), std::fs::read(&path).expect("a file reads")));
            }
        } else {
            assert!(kind.is_socket(), "{} is not a file", path.display());
        }
    }
}

/// The secret of a `key` clause on standard output.
fn clause_secret(out: &str, key: &str) -> Vec<u8> {
    let head = format!("key \"{key}\" {{\n    algorithm hmac-sha256;\n    secret \"");
    let secret = out
        .strip_prefix(&head)
        .and_then(|rest| rest.strip_suffix("\";\n};\n"))
        .unwrap_or_else(|| panic!("{out}"));
    base64::engine::general_purpose::STANDARD
        .decode(secret)
        .expect("base64")
}

/// Breaks: the stopped path writes another file or mode, the socket path writes the files, or a
/// line of a log or a store holds a secret; an answer with `\"` in a name refused.
#[test]
fn the_commands_work_over_the_socket_and_with_the_server_stopped() {
    let roots = Roots::new();
    let server = roots.start(0);

    // Over the socket: a made secret, the list, a remove, and a secret given as base64.
    let made = passed(&roots.tsig(&["add", "XFR.example.com"], b""));
    let made_octets = clause_secret(&made, "xfr.example.com");
    assert_eq!(made_octets.len(), 32);
    let listed = passed(&roots.tsig(&["list"], b""));
    assert!(
        listed.starts_with("xfr.example.com: hmac-sha256, 32 octets, made by the server, added "),
        "{listed}"
    );
    assert_eq!(
        passed(&roots.tsig(&["remove", "xfr.example.com"], b"")),
        "the key xfr.example.com is removed\n"
    );
    // A name with a quote, which the route writes `\\\"` in JSON: its made secret, its line of the
    // list, and its remove.
    let quoted = passed(&roots.tsig(&["add", "A\\\"B.example"], b""));
    let quoted_octets = clause_secret(&quoted, "a\\\"b.example");
    assert_eq!(quoted_octets.len(), 32);
    let listed = passed(&roots.tsig(&["list"], b""));
    assert!(
        listed.starts_with("a\\\"b.example: hmac-sha256, 32 octets, made by the server, added "),
        "{listed}"
    );
    assert_eq!(
        passed(&roots.tsig(&["remove", "a\\\"b.example"], b"")),
        "the key a\\\"b.example is removed\n"
    );
    let base64 = format!(
        "{}\n",
        base64::engine::general_purpose::STANDARD.encode(OCTETS)
    );
    assert_eq!(
        passed(&roots.tsig(
            &[
                "add",
                "old.example.com",
                "--algorithm",
                "hmac-sha1",
                "--secret-file",
                "-"
            ],
            base64.as_bytes()
        )),
        format!(
            "the key old.example.com is added: hmac-sha1, {} octets\n",
            OCTETS.len()
        )
    );
    // A second add of the same name, in another case, is refused with exit code 1.
    let again = roots.tsig(&["add", "OLD.example.com"], b"");
    assert_eq!(again.status.code(), Some(1), "{again:?}");
    assert!(again.stdout.is_empty());
    roots.stop(server);

    // With the server stopped: a secret given as text, then the list from the file.
    assert_eq!(
        passed(&roots.tsig(
            &["add", "stopped.example", "--secret-text-file", "-"],
            format!("{TEXT}\n").as_bytes()
        )),
        format!(
            "the key stopped.example is added: hmac-sha256, {} octets\n",
            TEXT.len()
        )
    );
    let file = roots.dir.path().join("state/secrets/tsig/keys.toml");
    let mode = |path: &Path| {
        std::fs::metadata(path)
            .expect("the path is there")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(file.parent().expect("its directory")), 0o700);
    let stopped = passed(&roots.tsig(&["list"], b""));
    assert_eq!(stopped.lines().count(), 2, "{stopped}");

    // A start serves the key that the stopped command wrote, and the list over the socket shows it.
    let server = roots.start(1);
    let running = passed(&roots.tsig(&["list"], b""));
    assert_eq!(running, stopped);
    assert!(
        running.contains("stopped.example: hmac-sha256"),
        "{running}"
    );
    roots.stop(server);

    // No file but the key file, and no line of a log, holds a form of a secret.
    let secrets = [
        made_octets,
        quoted_octets,
        OCTETS.to_vec(),
        TEXT.as_bytes().to_vec(),
    ];
    let mut found = Vec::new();
    files_under(roots.dir.path(), &file, &mut found);
    assert!(found.iter().any(|(path, _)| path == &roots.log_path(0)));
    for (path, bytes) in &found {
        for secret in &secrets {
            for form in forms(secret) {
                assert!(
                    !holds(bytes, &form),
                    "{} holds a form of a secret",
                    path.display()
                );
            }
        }
    }
    // The log names the changes, so the check above read lines that were there.
    let log = std::fs::read_to_string(roots.log_path(0)).expect("the log reads");
    assert!(log.contains("added a TSIG key"), "{log}");
}
