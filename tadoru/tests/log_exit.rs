//! The log from end to end, through the built binary: a server writes lines at each level,
//! `GET /api/logs` gives them by level and by time, and a poll by `after` reads the new lines
//! alone.
//!
//! The server writes its lines for real causes, with `log_level = "trace"`: an error where
//! `metrics_listen` names a port that the test holds, a warning where a `PATCH /api/node` asks for
//! a longer `clock_grace_minutes` than the start, the lines of its start at `info` and `debug`, and
//! the line `routing` at `trace` for each query. Every wait has an outer limit, and each server is
//! killed when its test ends.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod common;
#[path = "common/free_locks.rs"]
mod free_locks;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs: no test asserts that a step was
/// quick.
const LIMIT: Duration = Duration::from_secs(120);

/// The longest one request over the API socket takes.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

const USER: &str = "olga";
const PASSWORD: &str = "a long enough passphrase";

/// The levels from the loudest to the quietest, as the route names them.
const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// The line that the start writes where it cannot bind `metrics_listen`.
const METRICS_ERROR: &str = "could not serve /metrics";

/// The line that a longer `clock_grace_minutes` than the start writes.
const LONGER_GRACE: &str = "the grace window of the clock only shortens";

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

/// The roots of one test, with an operator account.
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
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tadoru-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runtime = dir.join("run");
        std::fs::create_dir_all(dir.join("config")).expect("the config root can be made");
        std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
        let roots = Self { dir, runtime };
        state::testing::state_file(&roots.dir.join("state"))
            .expect("a state file that a start made");
        free_locks::await_free_locks(&roots.dir.join("state"));
        let passphrase = roots.dir.join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let status = bounded(
            Command::new(BINARY)
                .args([
                    "accounts",
                    "add",
                    USER,
                    "--role",
                    "operator",
                    "--password-file",
                ])
                .arg(&passphrase)
                .arg("--data-dir")
                .arg(&roots.dir)
                .arg("--runtime-dir")
                .arg(&roots.runtime),
        );
        assert!(status.success(), "accounts add: {status}");
        roots
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// Start the server with the `node` lines at the log level `trace`, and wait for its socket.
    /// Gives the server and the address of its DNS listener.
    fn start(&self, node: &str) -> (Server, String) {
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            self.dir.join("config").join("node.toml"),
            format!(
                "listen = [\"{listen}\"]\nclock_grace_minutes = 0\nlog_level = \"trace\"\n{node}"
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
                .env_remove("TADORU_LOG")
                .env_remove("TADORU_LOG_FORMAT")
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

    /// One request over the API socket, with a session and its forgery token: the status, the
    /// head and the body.
    fn request(&self, line: &str, session: &Session, body: &str) -> (u16, String, String) {
        let request = format!(
            "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {}\r\nx-csrf-token: {}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            session.cookie,
            session.csrf,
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

    /// Log the operator in.
    fn log_in(&self) -> Session {
        let none = Session {
            cookie: String::new(),
            csrf: String::new(),
        };
        let (status, head, body) = self.request(
            "POST /api/session",
            &none,
            &format!(r#"{{"user":"{USER}","password":"{PASSWORD}"}}"#),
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
        let session: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        let csrf = session["csrf"]
            .as_str()
            .expect("a forgery token")
            .to_owned();
        Session { cookie, csrf }
    }

    /// A page of `GET /api/logs` with `query`, which must answer `200`.
    fn page(&self, session: &Session, query: &str) -> Page {
        let (status, _, body) = self.request(&format!("GET /api/logs?{query}"), session, "");
        assert_eq!(status, 200, "{query}: {body}\n{}", self.log());
        let page: serde_json::Value = serde_json::from_str(&body).expect("a page of JSON");
        let lines = page["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .map(|line| Line {
                seq: line["seq"].as_u64().expect("a seq"),
                at_ms: line["at_ms"].as_u64().expect("a time"),
                level: line["level"].as_str().expect("a level").to_owned(),
                line: line["line"].as_str().expect("a line").to_owned(),
            })
            .collect();
        Page { lines, json: page }
    }

    /// Wait until a page of `query` holds a line that holds `text`, and give that page.
    fn page_with(&self, session: &Session, query: &str, text: &str) -> Page {
        let mut found = None;
        self.wait(&format!("line \"{text}\" for {query}"), || {
            let page = self.page(session, query);
            let holds = page.holds(text);
            found = Some(page);
            holds
        });
        found.expect("a page")
    }

    /// Ask the operator's `PATCH /api/node` for `clock_grace_minutes`, which waits for a restart
    /// where it is longer than the start's, and warns.
    fn ask_for_grace(&self, session: &Session, minutes: u32) {
        let (status, _, body) = self.request(
            "PATCH /api/node",
            session,
            &format!(r#"{{"clock_grace_minutes": {minutes}}}"#),
        );
        assert_eq!(status, 200, "{body}");
    }
}

/// The cookie and the forgery token of a session.
struct Session {
    cookie: String,
    csrf: String,
}

/// One line of a page.
struct Line {
    seq: u64,
    at_ms: u64,
    level: String,
    line: String,
}

/// A page of `GET /api/logs`: its lines, and the whole JSON.
struct Page {
    lines: Vec<Line>,
    json: serde_json::Value,
}

impl Page {
    fn holds(&self, text: &str) -> bool {
        self.lines.iter().any(|line| line.line.contains(text))
    }

    /// Whether the page holds the line of `seq`.
    fn has(&self, seq: u64) -> bool {
        self.lines.iter().any(|line| line.seq == seq)
    }

    /// The seq of the oldest line of the page that holds `text`.
    fn seq_of(&self, text: &str) -> u64 {
        self.lines
            .iter()
            .filter(|line| line.line.contains(text))
            .map(|line| line.seq)
            .min()
            .unwrap_or_else(|| panic!("no line \"{text}\":\n{}", self.shown()))
    }

    /// The seq that the cursor `newer` names.
    fn newer(&self) -> (String, u64) {
        let cursor = self.json["newer"]
            .as_str()
            .unwrap_or_else(|| panic!("a cursor newer: {}", self.json))
            .to_owned();
        let seq = cursor
            .split_once('-')
            .and_then(|(_, seq)| seq.parse().ok())
            .unwrap_or_else(|| panic!("a cursor of an epoch and a seq: {cursor}"));
        (cursor, seq)
    }

    /// What the test says where an assert fails: the levels, the seqs and the lines.
    fn shown(&self) -> String {
        self.lines
            .iter()
            .map(|line| format!("{} {} {} {}", line.seq, line.at_ms, line.level, line.line))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The place of `level` from the loudest, so a quieter level has a larger number.
fn rank(level: &str) -> usize {
    LEVELS
        .iter()
        .position(|known| *known == level)
        .unwrap_or_else(|| panic!("a level the route does not name: {level}"))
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

/// Run `command` with no input or output, and give its status, within [`LIMIT`]: a command that
/// does not end in time is killed, and the test fails.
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

/// Ask for `name`, type A, until an answer with the ID of the query comes, up to [`LIMIT`]. A name
/// under `test.` is answered NXDOMAIN by the server itself (RFC 6761), with no upstream.
fn ask(listen: &str, id: u16, name: &str) {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        query.push(u8::try_from(label.len()).expect("a label"));
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let began = Instant::now();
    while began.elapsed() < LIMIT {
        socket.send_to(&query, listen).expect("the query goes out");
        let mut reply = [0u8; 512];
        if let Ok((read, _)) = socket.recv_from(&mut reply)
            && read >= 12
            && reply[..2] == query[..2]
        {
            return;
        }
    }
    panic!("no answer to {name} from {listen} in {LIMIT:?}");
}

/// The time now, in milliseconds since 1970.
fn now_ms() -> u64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970");
    u64::try_from(since.as_millis()).expect("a time in u64")
}

/// A server writes lines at each level, and the route gives them by level: each page holds no line
/// quieter than its level, and at least one line at exactly its level, the error of the metrics
/// port and the warning of the grace window among them. With no level, the route gives `info` and
/// louder, and lines at `info` among them. And by time: `since` gives the lines from its second on,
/// with the warning and the query that came after it and not the error and the query that came
/// before, and `until` the lines before it, the other way round. Each commit tries `/metrics`
/// again, so the error comes again after the split, and the test tells the lines apart by their
/// seqs. Break: a reader that ignores the level, or `since`, fails its assert.
#[test]
fn the_route_gives_the_lines_of_each_level_by_level_and_by_time() {
    let roots = Roots::new("log-exit-levels");
    // A port that the test holds, so the start cannot serve `/metrics` on it and writes an error.
    let held = TcpListener::bind(("127.0.0.1", port())).expect("a port to hold");
    let metrics = held.local_addr().expect("its address");
    let (_server, listen) = roots.start(&format!("metrics_listen = \"{metrics}\"\n"));
    let session = roots.log_in();

    // The lines before the second that splits the time: the error of the start, and a query.
    ask(&listen, 0x2001, "before-the-split.test.");
    let error = roots
        .page_with(&session, "level=error", METRICS_ERROR)
        .seq_of(METRICS_ERROR);
    let query_before = roots
        .page_with(
            &session,
            "level=trace&limit=1000",
            "name=before-the-split.test.",
        )
        .seq_of("name=before-the-split.test.");
    // The split is the next whole second, and the test waits past it, so each line before it was
    // written before the split, and each line after it after the split.
    let split = now_ms() / 1000 + 1;
    while now_ms() < split * 1000 + 100 {
        std::thread::sleep(Duration::from_millis(20));
    }
    // The lines after it: the warning of a longer grace window, and a query.
    roots.ask_for_grace(&session, 5);
    ask(&listen, 0x2002, "after-the-split.test.");
    let warning = roots
        .page_with(&session, "level=warn", LONGER_GRACE)
        .seq_of(LONGER_GRACE);
    let query_after = roots
        .page_with(
            &session,
            "level=trace&limit=1000",
            "name=after-the-split.test.",
        )
        .seq_of("name=after-the-split.test.");

    // By level.
    for level in LEVELS {
        let page = roots.page(&session, &format!("level={level}&limit=1000"));
        assert!(
            page.lines
                .iter()
                .all(|line| rank(&line.level) <= rank(level)),
            "a line quieter than {level}:\n{}",
            page.shown()
        );
        assert!(
            page.lines.iter().any(|line| line.level == level),
            "no line at {level}:\n{}",
            page.shown()
        );
    }
    let warnings = roots.page(&session, "level=warn&limit=1000");
    assert!(
        warnings.has(error),
        "a read at warn gives the errors too:\n{}",
        warnings.shown()
    );
    let default = roots.page(&session, "limit=1000");
    assert!(
        default
            .lines
            .iter()
            .all(|line| rank(&line.level) <= rank("info")),
        "the default is info:\n{}",
        default.shown()
    );
    assert!(
        default.lines.iter().any(|line| line.level == "info"),
        "the default gives the lines at info:\n{}",
        default.shown()
    );

    // By time.
    for level in ["warn", "trace"] {
        let since = roots.page(&session, &format!("level={level}&since={split}&limit=1000"));
        assert!(
            since.lines.iter().all(|line| line.at_ms >= split * 1000),
            "a line before {split}:\n{}",
            since.shown()
        );
        let until = roots.page(&session, &format!("level={level}&until={split}&limit=1000"));
        assert!(
            until.lines.iter().all(|line| line.at_ms < split * 1000),
            "a line at or after {split}:\n{}",
            until.shown()
        );
        let (before, after) = match level {
            "warn" => (error, warning),
            _ => (query_before, query_after),
        };
        assert!(
            since.has(after) && !since.has(before),
            "since {split} at {level}:\n{}",
            since.shown()
        );
        assert!(
            until.has(before) && !until.has(after),
            "until {split} at {level}:\n{}",
            until.shown()
        );
    }
    drop(held);
}

/// A poll by `after` reads the new lines alone: from the cursor of a first read, the polls give
/// each line after it once, oldest first, with no hole in the seqs and no line of the first read,
/// until the line of a new query comes. A poll at `warn` from a cursor moves its cursor past the
/// line of a query that it does not give, and then gives the warning that came after it, and no
/// quieter line. Break: a poll that gives the newest page in place of the lines
/// after its cursor fails the seqs.
#[test]
fn a_poll_by_after_reads_the_new_lines_alone() {
    let roots = Roots::new("log-exit-poll");
    let (_server, listen) = roots.start("metrics_listen = \"\"\n");
    let session = roots.log_in();

    ask(&listen, 0x3001, "first-read.test.");
    let first = roots.page_with(&session, "level=trace&limit=1000", "name=first-read.test.");
    let (mut cursor, first_seq) = first.newer();
    let newest = first.lines.first().expect("a line").seq;
    assert_eq!(
        first_seq, newest,
        "with no cursor, newer is the newest line"
    );

    ask(&listen, 0x3002, "after-the-cursor.test.");
    let mut seen = first_seq;
    let mut polled = Vec::new();
    roots.wait("the line of the query after the cursor", || {
        let page = roots.page(&session, &format!("level=trace&limit=1000&after={cursor}"));
        assert_eq!(page.json["reset"], false, "{}", page.json);
        assert_eq!(page.json["gap"], 0, "{}", page.json);
        for line in &page.lines {
            assert_eq!(
                line.seq,
                seen + 1,
                "each line after the cursor, once and in order:\n{}",
                page.shown()
            );
            seen = line.seq;
        }
        let (next, at) = page.newer();
        assert_eq!(at, seen, "newer names the newest line given: {}", page.json);
        cursor = next;
        polled.extend(page.lines);
        polled
            .iter()
            .any(|line| line.line.contains("name=after-the-cursor.test."))
    });

    // A poll at `warn` moves past the quieter lines: the line of a query after its cursor is not
    // given, and `newer` passes it, with no reset.
    let (mut cursor, _) = roots.page(&session, "level=warn").newer();
    ask(&listen, 0x3003, "quieter-than-warn.test.");
    let quieter = roots
        .page_with(
            &session,
            "level=trace&limit=1000",
            "name=quieter-than-warn.test.",
        )
        .seq_of("name=quieter-than-warn.test.");
    let page = roots.page(&session, &format!("level=warn&after={cursor}"));
    assert_eq!(page.json["reset"], false, "{}", page.json);
    assert!(!page.has(quieter), "{}", page.shown());
    let (moved, at) = page.newer();
    assert!(
        at >= quieter,
        "newer {at} passes the quieter line {quieter}: {}",
        page.json
    );
    cursor = moved;
    // And it gives the warning after its cursor.
    roots.ask_for_grace(&session, 5);
    let mut warned = Vec::new();
    roots.wait("the warning after the cursor", || {
        let page = roots.page(&session, &format!("level=warn&after={cursor}"));
        assert_eq!(page.json["reset"], false, "{}", page.json);
        assert_eq!(page.json["gap"], 0, "{}", page.json);
        assert!(
            page.lines
                .iter()
                .all(|line| rank(&line.level) <= rank("warn")),
            "a line quieter than warn:\n{}",
            page.shown()
        );
        cursor = page.newer().0;
        warned.extend(page.lines);
        warned.iter().any(|line| line.line.contains(LONGER_GRACE))
    });
}
