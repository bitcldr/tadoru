//! The query log starts beside the start of the server, through the built binary.
//!
//! A gate of `query_log::gate` holds the thread of the start of the query log at one of its
//! steps, for as long as the test keeps a file. A server that started the log before it served
//! would not answer at all while the gate holds.

// The gate across processes reads its variables in a build with `debug_assertions` only, and is
// a no-op in a release build (`query_log::gate`). There these tests could not hold the open.
#![cfg(debug_assertions)]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use query_log::gate;

mod common;
#[path = "common/free_locks.rs"]
mod free_locks;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs: no test asserts that a step was
/// quick.
const LIMIT: Duration = Duration::from_secs(120);

/// The longest one request over the API socket takes, from its connect to the end of its answer.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

/// Send `request` over the socket at `socket`, and read the answer to its end, all before one
/// deadline `limit` away. The exchange runs on a thread of its own, so a connect, a write or a read
/// that blocks counts against the deadline too. A thread that is still blocked then is left behind,
/// with its stream, and the answer is an error.
fn exchange(socket: &std::path::Path, request: String, limit: Duration) -> std::io::Result<String> {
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
    answer.recv_timeout(limit).unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("no whole answer within {limit:?}"),
        ))
    })
}

/// The account that reads the query log.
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

/// The roots of one test, and the file that holds the gate.
struct Roots {
    dir: PathBuf,
    runtime: PathBuf,
    gate: PathBuf,
}

impl Roots {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tadoru-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runtime = dir.join("run");
        std::fs::create_dir_all(dir.join("config")).expect("the config root can be made");
        std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
        let roots = Self {
            gate: dir.join("gate"),
            dir,
            runtime,
        };
        state::testing::state_file(&roots.dir.join("state"))
            .expect("a state file that a start made");
        free_locks::await_free_locks(&roots.dir.join("state"));
        let passphrase = roots.dir.join("passphrase");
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
            .arg(&roots.dir)
            .arg("--runtime-dir")
            .arg(&roots.runtime)
            .output()
            .expect("the command runs");
        assert!(added.status.success(), "{added:?}");
        roots
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// Start the server, with the gate at the point of the label `gated` where there is one, and
    /// wait for its socket. Gives the server and the address it answers DNS on.
    fn start(&self, gated: Option<&str>) -> (Server, String) {
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            self.dir.join("config").join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
        let log = std::fs::File::create(self.dir.join("server.log")).expect("the log can be made");
        let mut command = Command::new(BINARY);
        command
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--runtime-dir")
            .arg(&self.runtime)
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log);
        if let Some(point) = gated {
            std::fs::write(&self.gate, b"").expect("the gate can be made");
            let mut asked = std::ffi::OsString::from(format!("{point}:"));
            asked.push(&self.gate);
            command
                .env(gate::VARIABLE, asked)
                .env(gate::ROOT, self.dir.join("state"));
        }
        let mut server = Server {
            process: command.spawn().expect("the server starts"),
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

    fn reached(&self) {
        let marker = gate::reached_marker(&self.gate);
        self.wait("writer at the gate", || marker.exists());
    }

    /// One request over the API socket, as HTTP/1.0 so the answer is not chunked: the status,
    /// the head and the body. The connect, the write and the read share one deadline of
    /// [`REQUEST_LIMIT`], so a server that takes the request and never answers fails the test
    /// rather than hanging it past the limit of [`Roots::wait`].
    fn request(&self, line: &str, cookie: &str, body: &str) -> (u16, String, String) {
        let request = format!(
            "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let answer = exchange(&self.runtime.join("api.sock"), request, REQUEST_LIMIT)
            .unwrap_or_else(|error| panic!("{line}: {error}:\n{}", self.log()));
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, head.to_owned(), body.to_owned())
    }

    /// Log the viewer in, and give the cookie of its session.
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

    /// `GET /api/queries` with the cookie of a session: the status and the body.
    fn queries(&self, cookie: &str) -> (u16, String) {
        let (status, _, body) = self.request("GET /api/queries", cookie, "");
        (status, body)
    }
}

impl Drop for Roots {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Ask for `test.`, which the server answers NXDOMAIN itself (RFC 6761), until an answer with the
/// ID of the query comes, up to [`LIMIT`]. Gives the code of the answer.
///
/// UDP can lose a datagram, so one lost query or answer only means another try.
fn ask(listen: &str) -> u8 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let query = [
        0x4a, 0x21, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1,
    ];
    let began = Instant::now();
    while began.elapsed() < LIMIT {
        socket.send_to(&query, listen).expect("the query goes out");
        let mut reply = [0u8; 512];
        // Each read waits a second at most, and the deadline is checked after each one, so a
        // stream of other packets cannot hold the test past its limit.
        while began.elapsed() < LIMIT {
            let Ok((read, _)) = socket.recv_from(&mut reply) else {
                break;
            };
            if read >= 12 && reply[..2] == query[..2] {
                return reply[3] & 0x0f;
            }
        }
    }
    panic!("no answer to test. from {listen} in {LIMIT:?}");
}

/// The server answers DNS and its API while the gate holds the start of the query log with its
/// tree made and before its flow runs, and the routes of the log answer `query-log-starting`
/// until the gate lets go. The query asked meanwhile reaches the log.
///
/// Breaks with the start on the start path of the server: the gate then holds the start itself,
/// and the socket never answers.
#[test]
fn the_server_answers_while_the_query_log_opens() {
    let roots = Roots::new("log-open-answers");
    let (server, listen) = roots.start(Some("before-ready"));
    roots.reached();

    assert_eq!(ask(&listen), 3, "the server answers while the log opens");
    assert!(
        gate::reached_marker(&roots.gate).exists() && roots.gate.exists(),
        "the gate still holds the open"
    );
    let cookie = roots.log_in();
    let (status, body) = roots.queries(&cookie);
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("/problems/query-log-starting"), "{body}");

    std::fs::remove_file(&roots.gate).expect("the gate lets go");
    roots.wait("open query log", || roots.queries(&cookie).0 == 200);
    roots.wait("row of the query asked while the log opened", || {
        roots.queries(&cookie).1.contains("\"test.\"")
    });
    drop(server);
}

/// A change of the privacy settings while the gate holds the start of the query log, through the
/// API: the question that waited in the queue before the change, and one after the open, are
/// both written with the switches of the change, so neither row keeps its name. Break: leave the
/// call to `set_privacy` out of the commit of a revision, and both rows keep `test.`.
#[test]
fn a_change_of_privacy_while_the_log_opens_holds_for_the_rows_that_wait() {
    let roots = Roots::new("log-open-privacy");
    let (server, listen) = roots.start(Some("before-ready"));
    roots.reached();
    assert_eq!(ask(&listen), 3, "the server answers while the log opens");

    // The kernel's word over the socket of the API is that of its owner, so the change needs no
    // session.
    let (status, _, body) = roots.request("PATCH /api/server", "", r#"{"store_names": false}"#);
    assert_eq!(status, 200, "{body}");
    std::fs::remove_file(&roots.gate).expect("the gate lets go");
    let cookie = roots.log_in();
    roots.wait("open query log", || roots.queries(&cookie).0 == 200);
    assert_eq!(ask(&listen), 3);
    let mut page = serde_json::Value::Null;
    roots.wait("the two rows", || {
        let (status, body) = roots.queries(&cookie);
        page = serde_json::from_str(&body).unwrap_or_default();
        status == 200 && page["rows"].as_array().is_some_and(|rows| rows.len() >= 2)
    });
    let rows = page["rows"].as_array().cloned().unwrap_or_default();
    assert!(
        rows.iter().all(|row| row.get("name").is_none()),
        "a row kept its name: {page}"
    );
    drop(server);
}

/// A stop while the gate holds the start of the query log before its flow runs ends the process
/// after the wait of the stop, and the log takes no row. The next start opens the log on the same
/// tree.
///
/// Break: a stop that joins the thread of the start always, which does not end while the gate
/// holds.
#[test]
fn a_stop_while_the_query_log_opens_leaves_it_at_a_whole_step() {
    let roots = Roots::new("log-open-stop");
    let (mut server, _) = roots.start(Some("before-ready"));
    roots.reached();

    // The clock starts before the signal, so the measured stop holds the whole wait.
    let stopped = Instant::now();
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(server.process.id().to_string())
        .status()
        .expect("kill runs");
    assert!(sent.success(), "SIGTERM was not sent");
    let mut ended = None;
    roots.wait("exit after the stop", || {
        ended = server.process.try_wait().expect("a status");
        ended.is_some()
    });
    let took = stopped.elapsed();
    assert!(ended.is_some_and(|status| status.success()), "{ended:?}");
    // The stop waits 5 seconds for the open, and then the process exits. An exit sooner did not
    // wait. The upper bound only says the stop did not wait for the gate itself.
    assert!(
        took >= Duration::from_secs(5) && took < Duration::from_secs(60),
        "the stop took {took:?}"
    );
    assert!(
        roots.gate.exists(),
        "the gate held the open through the stop"
    );
    let log = roots.log();
    assert!(
        log.contains("the start of the query log did not end within the stop"),
        "{log}"
    );
    let tree = roots.dir.join("state").join("telemetry");
    assert!(tree.is_dir(), "the start made its tree before the gate");
    assert!(
        !log.contains("the query log is ready"),
        "the log started through the gate: {log}"
    );

    std::fs::remove_file(&roots.gate).expect("the gate goes");
    let (server, _) = roots.start(None);
    let cookie = roots.log_in();
    roots.wait("open query log", || roots.queries(&cookie).0 == 200);
    assert!(
        roots.log().contains("the query log is ready"),
        "{}",
        roots.log()
    );
    drop(server);
}

/// The server answers DNS and its API while the gate holds the start of the query log before its
/// place settles, and the log opens once the gate lets go.
///
/// Breaks with the place settled on the start path: the gate then holds the start itself, and the
/// socket never answers.
#[test]
fn the_server_answers_while_the_place_of_the_query_log_settles() {
    let roots = Roots::new("log-open-place");
    let (server, listen) = roots.start(Some("settle"));
    roots.reached();

    assert_eq!(
        ask(&listen),
        3,
        "the server answers while the place settles"
    );
    let cookie = roots.log_in();
    let (status, body) = roots.queries(&cookie);
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("/problems/query-log-starting"), "{body}");

    std::fs::remove_file(&roots.gate).expect("the gate lets go");
    roots.wait("open query log", || roots.queries(&cookie).0 == 200);
    roots.wait("row of the query asked while the place settled", || {
        roots.queries(&cookie).1.contains("\"test.\"")
    });
    drop(server);
}

/// A peer that takes the request and never answers makes the exchange fail at its deadline, and
/// does not hold it. The test waits for the answer 30 seconds at most, so a
/// broken exchange fails it rather than hanging it. Break: read on the thread of the caller, with
/// no deadline, and the test fails at its outer wait.
#[test]
fn a_peer_that_takes_the_request_and_never_answers_does_not_hold_the_test() {
    let dir = tempfile::tempdir().expect("a directory");
    let socket = dir.path().join("api.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
    let (taken, held) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut first = [0_u8; 16];
            let _ = stream.read(&mut first);
            let _ = taken.send(stream);
        }
        // The stream is held open by the test, and nothing is written to it.
        std::thread::sleep(LIMIT);
    });
    let (done, answer) = std::sync::mpsc::channel();
    let asked = socket.clone();
    std::thread::spawn(move || {
        let _ = done.send(exchange(
            &asked,
            String::from("GET /api/queries HTTP/1.0\r\n\r\n"),
            Duration::from_millis(200),
        ));
    });
    let answered = answer
        .recv_timeout(Duration::from_secs(30))
        .expect("the exchange ended at its deadline");
    let _open = held
        .recv_timeout(Duration::from_secs(30))
        .expect("the peer took the request");
    let error = answered.expect_err("no answer came");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
}
