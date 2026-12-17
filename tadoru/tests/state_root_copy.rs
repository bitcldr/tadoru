//! A copy of a state root beside its original, through the built binary: the original keeps its
//! query log in memory, a copy of its data directory starts on the disk with the same runtime root,
//! and the copy never takes or reports the store of the original.
//!
//! The test needs a mount, so it is `#[ignore]`, and fails where its variable is missing:
//! `TADORU_TEST_TMPFS`, a writable directory on a tmpfs with 600 MiB free, such as `/dev/shm`.
//! Every wait has an outer limit, and each server is killed when its test ends.

#![cfg(target_os = "linux")]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The longest one request over the API socket takes.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

const USER: &str = "alice";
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

/// One data directory, and the runtime root that it shares with the other.
struct Data {
    dir: PathBuf,
    runtime: PathBuf,
}

impl Data {
    fn state(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// The id that `telemetry.place` holds.
    fn id(&self) -> String {
        let text = std::fs::read_to_string(self.state().join("telemetry.place"))
            .expect("telemetry.place is written");
        text.lines()
            .find_map(|line| line.strip_prefix("id = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .expect("an id")
            .to_owned()
    }

    /// Start the server with the line `node` in `node.toml`, and wait for its socket.
    fn start(&self, node: &str) -> (Server, String) {
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            self.dir.join("config").join("node.toml"),
            format!(
                "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n{node}"
            ),
        )
        .expect("node.toml can be written");
        let log = std::fs::File::create(self.dir.join("server.log")).expect("the log can be made");
        let mut server = Server {
            process: Command::new(BINARY)
                .arg("--data-dir")
                .arg(&self.dir)
                .arg("--runtime-dir")
                .arg(&self.runtime)
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        };
        let socket = self.runtime.join("api.sock");
        self.wait("its socket", || {
            if let Some(status) = server.process.try_wait().expect("a status") {
                panic!("the server ended with {status}:\n{}", self.log());
            }
            std::os::unix::net::UnixStream::connect(&socket).is_ok()
        });
        (server, listen)
    }

    /// Stop `server` with SIGTERM, as a service manager stops it, and wait up to [`LIMIT`] for it
    /// to end with success. A stop writes each row that waits into a frame of the log first, so
    /// the store keeps the rows that a read saw in memory.
    fn stop(&self, mut server: Server) {
        let sent = Command::new("kill")
            .arg("-TERM")
            .arg(server.process.id().to_string())
            .status()
            .expect("kill runs");
        assert!(sent.success(), "SIGTERM was not sent");
        let began = Instant::now();
        loop {
            if let Some(status) = server.process.try_wait().expect("a status") {
                assert!(
                    status.success(),
                    "the server ended with {status}:\n{}",
                    self.log()
                );
                return;
            }
            assert!(
                began.elapsed() < LIMIT,
                "the server did not stop in {LIMIT:?}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait until `done`, up to [`LIMIT`].
    fn wait(&self, what: &str, mut done: impl FnMut() -> bool) {
        let began = Instant::now();
        while !done() {
            assert!(
                began.elapsed() < LIMIT,
                "no {what} in {LIMIT:?}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// One request over the API socket, as HTTP/1.0, under one deadline: the status, the head and
    /// the body.
    fn request(&self, line: &str, cookie: &str, body: &str) -> (u16, String, String) {
        let request = format!(
            "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let answer = exchange(&self.runtime.join("api.sock"), request)
            .unwrap_or_else(|error| panic!("{line}: {error}:\n{}", self.log()));
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, head.to_owned(), body.to_owned())
    }

    /// A session of the viewer: its cookie.
    fn log_in(&self) -> String {
        let (status, head, body) = self.request(
            "POST /api/session",
            "",
            &format!(r#"{{"user":"{USER}","password":"{PASSWORD}"}}"#),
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

    /// Wait until `GET /api/queries` gives the row of `test.`, which the store then holds.
    fn wait_for_the_row(&self) {
        let cookie = self.log_in();
        self.wait("row of test. in the query log", || {
            let (status, _, body) = self.request("GET /api/queries", &cookie, "");
            status == 200 && body.contains("\"test.\"")
        });
    }

    /// Wait until `query_log` of the health on the socket is `ready`, and give the field
    /// `telemetry`.
    fn wait_until_ready(&self) -> serde_json::Value {
        let mut telemetry = serde_json::Value::Null;
        self.wait("query log ready", || {
            let request = "GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n".to_owned();
            let Ok(answer) = exchange(&self.runtime.join("api.sock"), request) else {
                return false;
            };
            let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
            let health: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            telemetry = health["telemetry"].clone();
            health["query_log"] == "ready"
        });
        telemetry
    }
}

/// Send `request` over the socket, and read the answer to its end, before one deadline.
fn exchange(socket: &Path, request: String) -> std::io::Result<String> {
    let socket = socket.to_path_buf();
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let exchanged = (|| {
            let mut stream = std::os::unix::net::UnixStream::connect(&socket)?;
            stream.write_all(request.as_bytes())?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer)?;
            Ok(answer)
        })();
        let _ = done.send(exchanged);
    });
    answer.recv_timeout(REQUEST_LIMIT).unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("no whole answer within {REQUEST_LIMIT:?}"),
        ))
    })
}

/// Ask for `test.`, which the server answers NXDOMAIN itself (RFC 6761), until an answer with the
/// ID of the query comes, up to [`LIMIT`]. Gives the code of the answer.
fn ask(listen: &str) -> u8 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let mut query = 0x4a21_u16.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4]);
    query.extend_from_slice(b"test");
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let began = Instant::now();
    while began.elapsed() < LIMIT {
        socket.send_to(&query, listen).expect("the query goes out");
        let mut reply = [0u8; 512];
        if let Ok((read, _)) = socket.recv_from(&mut reply)
            && read >= 12
            && reply[..2] == query[..2]
        {
            return reply[3] & 0x0f;
        }
    }
    panic!("no answer from {listen} in {LIMIT:?}");
}

/// Every byte of each file at any depth under `directory`, by its path below it, such as
/// `log/2026/12/17/001.seg` and `rollups/2026-12.rollup`. No link is followed.
fn bytes_under(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all = Vec::new();
    let mut folders = vec![directory.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("the directory reads") {
            let entry = entry.expect("an entry reads");
            let kind = entry.file_type().expect("its kind reads");
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() {
                let name = entry
                    .path()
                    .strip_prefix(directory)
                    .expect("below the directory")
                    .to_string_lossy()
                    .into_owned();
                all.push((name, std::fs::read(entry.path()).expect("the file reads")));
            }
        }
    }
    all.sort();
    all
}

/// Removes the directories of the test when it ends.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// The original starts once, so that its state file holds the account of the test, then runs its
/// query log in memory, saves the row of `test.`, and stops on SIGTERM,
/// which writes the row into a segment of the log. A copy of its
/// whole data directory, as `cp -a` makes it, starts on the disk with the same runtime root: its
/// health names no old copy, also after the minute of its look, its line names the directory that
/// it leaves, its `telemetry.place` has an id of its own, and the store of the original stays byte
/// for byte. The original then starts again in memory, takes its own store, and gives its row. Break: skip the binding, and the copy reports the store of the original as its
/// own old copy.
#[test]
#[ignore = "needs TADORU_TEST_TMPFS, a writable directory on a tmpfs with 600 MiB free"]
fn a_copy_of_a_state_root_never_reports_the_store_in_memory_of_its_original() {
    let tmpfs =
        PathBuf::from(std::env::var_os("TADORU_TEST_TMPFS").unwrap_or_else(|| {
            panic!("this test needs TADORU_TEST_TMPFS: see the head of this file")
        }));
    let test = format!("tadoru-state-root-copy-{}", std::process::id());
    let runtime = tmpfs.join(&test);
    let a_dir = std::env::temp_dir().join(format!("{test}-a"));
    let b_dir = std::env::temp_dir().join(format!("{test}-b"));
    let _cleanup = Cleanup(vec![runtime.clone(), a_dir.clone(), b_dir.clone()]);
    for path in [&runtime, &a_dir, &b_dir] {
        let _ = std::fs::remove_dir_all(path);
    }
    std::fs::create_dir_all(a_dir.join("config")).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    let original = Data {
        dir: a_dir.clone(),
        runtime: runtime.clone(),
    };
    // A room above the least that a tree in memory takes.
    let memory = "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 256\n";
    // A first start makes the state file, which the command of the accounts needs.
    let (server, _) = original.start(memory);
    original.wait_until_ready();
    original.stop(server);
    let passphrase = a_dir.join("passphrase");
    std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
    let added = Command::new(BINARY)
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
        .arg(&a_dir)
        .arg("--runtime-dir")
        .arg(&runtime)
        .output()
        .expect("the command runs");
    assert!(added.status.success(), "{added:?}");

    let (server, listen) = original.start(memory);
    let telemetry = original.wait_until_ready();
    assert_eq!(telemetry["effective"]["storage"], "memory", "{telemetry}");
    assert_eq!(ask(&listen), 3);
    original.wait_for_the_row();
    let id = original.id();
    let store = runtime.join(format!("telemetry-{id}"));
    assert!(
        store.join("log").is_dir(),
        "the tree of the log is in memory"
    );
    original.stop(server);
    let kept = bytes_under(&store);
    assert!(
        kept.iter().any(|(name, bytes)| name.starts_with("log/")
            && name.ends_with(".seg")
            && !bytes.is_empty()),
        "a segment of the log holds the row: {:?}",
        kept.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );

    let copied = Command::new("cp")
        .arg("-a")
        .arg(&a_dir)
        .arg(&b_dir)
        .output()
        .expect("cp runs");
    assert!(copied.status.success(), "{copied:?}");
    let copy = Data {
        dir: b_dir.clone(),
        runtime: runtime.clone(),
    };
    let (server, listen) = copy.start("");
    let telemetry = copy.wait_until_ready();
    assert!(telemetry.get("old_copy").is_none(), "{telemetry}");
    assert_eq!(ask(&listen), 3);
    assert_ne!(copy.id(), id);
    let line = copy.log();
    assert!(
        line.contains("telemetry.place was written for another state root")
            && line.contains(&store.display().to_string()),
        "{line}"
    );
    // The writer looks at an old copy once a minute. For a little more than that, the health of
    // the copy never names one.
    let began = Instant::now();
    while began.elapsed() < query_log::OLD_COPY_EVERY + Duration::from_secs(10) {
        let telemetry = copy.wait_until_ready();
        assert!(telemetry.get("old_copy").is_none(), "{telemetry}");
        std::thread::sleep(Duration::from_secs(1));
    }
    copy.stop(server);
    assert_eq!(bytes_under(&store), kept);

    let (server, _) = original.start(memory);
    let telemetry = original.wait_until_ready();
    assert_eq!(telemetry["effective"]["storage"], "memory", "{telemetry}");
    assert!(telemetry.get("old_copy").is_none(), "{telemetry}");
    assert_eq!(original.id(), id);
    // The row of the original is still in its store.
    original.wait_for_the_row();
    drop(server);
}
