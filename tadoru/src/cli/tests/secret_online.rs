//! Tests of `tadoru secret` over the socket: the body of a write, the path that the lock and the
//! owner choose, the check of the process that answers, the one connection from the list to the
//! change, the words of each answer, and no value in any of them.
//!
//! A fake server on a real socket answers from a script. It runs in a thread of its own and takes
//! one connection, so a test reads what reached it and how many connections came. Each state comes
//! from the order of the script, and every step of the fake has a deadline. The fake runs in the
//! process of the test, which also holds the lock, and the kernel does not name the holder of a
//! lock to the process that holds it, so a hook names this process as the holder.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::cli::secret::{EUID, OWNER, clear, list, set};
use config::{Decided, Source};
use tadoru_core::NodeSecret;

const NAME: NodeSecret = NodeSecret::TlsPkcs12Password;
const CLIENT: tadoru_core::SharedSecret = tadoru_core::SharedSecret::OidcClientSecret;
const MARKER: &str = "MARKER-0n1i";
/// The list of a server that knows both secrets.
const LISTED: &str = r#"{"secrets":[{"name":"tls_pkcs12_password","set":false,"readable":true},{"name":"outbound_proxy_password","set":false,"readable":true}]}"#;
/// The bound of each step of the fake server.
const STEP: Duration = Duration::from_secs(10);

/// The roots of a test in `dir`, with a state root that a start took once.
fn roots_in(dir: &Path) -> Roots {
    let decided = |path: PathBuf| Decided {
        path,
        source: Source::Flag,
    };
    std::fs::create_dir_all(dir.join("run")).unwrap();
    std::fs::create_dir_all(dir.join("state")).unwrap();
    drop(crate::cli::tests::owned(&dir.join("state")));
    Roots {
        config: decided(dir.join("config")),
        state: decided(dir.join("state")),
        runtime: decided(dir.join("run")),
    }
}

fn socket_of(roots: &Roots) -> PathBuf {
    roots.runtime.path.join(crate::socket::SOCKET)
}

fn me() -> i32 {
    rustix::process::getpid().as_raw_nonzero().get()
}

/// The lock of the state root, as a test makes it seem: free, or held by `pid`.
fn lock_held_by(pid: Option<i32>) {
    LOCK_PID.with(|held| held.set(Some(pid)));
}

/// One step of the fake server.
enum Step {
    /// Read a request, and answer it with this status and body.
    Answer(u16, String),
    /// Read a request, answer it, and close the connection.
    AnswerAndClose(u16, String),
    /// Read a request, answer it with no word of a close, close the connection, and only then put
    /// the value into the pipe of standard input, so the command asks for it after the close.
    AnswerThenDrop(u16, String, OwnedFd),
    /// Read a request whole, and close the connection with no answer.
    TakeAndClose,
    /// Put another listener at the name of the socket, and go on with the next step.
    Replace,
}

fn answer(status: u16, body: &str) -> Step {
    Step::Answer(status, body.to_owned())
}

fn problem(status: u16, kind: &str, detail: &str) -> Step {
    answer(
        status,
        &serde_json::json!({"type": format!("/problems/{kind}"), "title": "t", "status": status, "detail": detail})
            .to_string(),
    )
}

/// What reached the fake: a request with its method, path, headers in lower case, and body.
#[derive(Debug, Clone)]
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// A fake server on the socket of `roots`, which runs `steps` on the first connection.
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    thread: std::thread::JoinHandle<(UnixListener, Vec<UnixListener>)>,
}

impl Fake {
    /// The fake, with [`STEP`] for each of its steps. Unless the test said otherwise, the lock of
    /// the state root seems held by this process, which the fake runs in.
    fn on(roots: &Roots, steps: Vec<Step>) -> Self {
        if LOCK_PID.with(std::cell::Cell::get).is_none() {
            lock_held_by(Some(me()));
        }
        Self::within(roots, steps, STEP)
    }

    /// The fake, with `bound` for its accept, each read and each write, and the rest of the
    /// connection after its steps.
    fn within(roots: &Roots, steps: Vec<Step>, bound: Duration) -> Self {
        let path = socket_of(roots);
        let listener = UnixListener::bind(&path).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let saw = Arc::clone(&seen);
        let thread = std::thread::spawn(move || {
            let Some(stream) = accepted(&listener, bound) else {
                return (listener, Vec::new());
            };
            let mut stream = Some(stream);
            let mut replaced = Vec::new();
            for step in steps {
                let Some(open) = stream.as_mut() else {
                    break;
                };
                if let Step::Replace = step {
                    let new = path.with_extension("new");
                    replaced.push(UnixListener::bind(&new).unwrap());
                    std::fs::rename(&new, &path).unwrap();
                    continue;
                }
                // Each step has a deadline of its own, and each read and write the time left.
                let deadline = Instant::now() + bound;
                let Some(request) = read_request(open, deadline) else {
                    break;
                };
                saw.lock().unwrap().push(request);
                match step {
                    Step::Answer(status, body) => {
                        write_answer(open, status, &body, false, deadline);
                    }
                    Step::AnswerAndClose(status, body) => {
                        write_answer(open, status, &body, true, deadline);
                        break;
                    }
                    Step::AnswerThenDrop(status, body, input) => {
                        write_answer(open, status, &body, false, deadline);
                        drop(stream.take());
                        rustix::io::write(&input, b"v").unwrap();
                        drop(input);
                    }
                    Step::TakeAndClose => break,
                    Step::Replace => {}
                }
            }
            // The rest, until the command ends its connection, or the bound ends it.
            if let Some(mut open) = stream {
                let _ = open.shutdown(std::net::Shutdown::Write);
                let deadline = Instant::now() + bound;
                let mut rest = [0u8; 256];
                while matches!(read_within(&mut open, &mut rest, deadline), Some(1..)) {}
            }
            (listener, replaced)
        });
        Self { seen, thread }
    }

    /// The requests that reached the fake, and the connections that came after the first, to it
    /// and to each listener that replaced it.
    fn finish(self) -> (Vec<Request>, usize) {
        let (listener, replaced) = self.thread.join().unwrap();
        let mut more = 0;
        for listener in std::iter::once(&listener).chain(&replaced) {
            listener.set_nonblocking(true).unwrap();
            while listener.accept().is_ok() {
                more += 1;
            }
        }
        let seen = self.seen.lock().unwrap().clone();
        (seen, more)
    }
}

/// The first connection of `listener`, or `None` where none comes within `bound`.
fn accepted(listener: &UnixListener, bound: Duration) -> Option<UnixStream> {
    listener.set_nonblocking(true).unwrap();
    let began = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return Some(stream);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if began.elapsed() > bound {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("the fake could not accept: {error}"),
        }
    }
}

/// The time left before `deadline`, where some is left.
fn left(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

/// One read of `stream` into `buffer`, within the time left before `deadline`: what it read, or
/// `None` where the time is gone or the read failed.
fn read_within(stream: &mut UnixStream, buffer: &mut [u8], deadline: Instant) -> Option<usize> {
    stream.set_read_timeout(Some(left(deadline)?)).ok()?;
    stream.read(buffer).ok()
}

/// One request, read before `deadline`, or `None`.
fn read_request(stream: &mut UnixStream, deadline: Instant) -> Option<Request> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match read_within(stream, &mut byte, deadline) {
            Some(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    let head = String::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    let length: usize = headers
        .iter()
        .find(|(key, _)| key == "content-length")
        .map_or(Some(0), |(_, value)| value.parse().ok())?;
    let mut body = vec![0u8; length];
    let mut filled = 0;
    while filled < length {
        match read_within(stream, &mut body[filled..], deadline) {
            Some(read @ 1..) => filled += read,
            _ => return None,
        }
    }
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

fn write_answer(stream: &mut UnixStream, status: u16, body: &str, close: bool, deadline: Instant) {
    let connection = if close { "connection: close\r\n" } else { "" };
    let text = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{connection}\r\n{body}",
        body.len()
    );
    if let Some(left) = left(deadline) {
        let _ = stream.set_write_timeout(Some(left));
        let _ = stream.write_all(text.as_bytes());
    }
}

/// A pipe that holds `value` and its end, as standard input, and the end that a test reads back.
fn input(value: &str) -> (OwnedFd, OwnedFd) {
    let (read, write) = rustix::pipe::pipe().unwrap();
    rustix::io::write(&write, value.as_bytes()).unwrap();
    let probe = rustix::io::fcntl_dupfd_cloexec(&read, 0).unwrap();
    drop(write);
    (read, probe)
}

/// `set` of [`NAME`] with `value` on standard input.
fn set_with(roots: &Roots, value: &str) -> Said {
    let (read, _probe) = input(value);
    set(roots, NAME, read.as_fd(), std::io::stderr().as_fd())
}

/// Everything that a command printed.
fn printed(said: &Said) -> String {
    let result = match &said.result {
        Ok(line) => line.clone(),
        Err(stop) => stop.text.clone(),
    };
    format!("{result} {}", said.after.unwrap_or_default())
}

fn refused(said: &Said) -> (&str, u8) {
    match &said.result {
        Err(stop) => (&stop.text, stop.code),
        Ok(line) => panic!("it went on: {line}"),
    }
}

/// The fake ends at its bound where the command keeps its connection open and sends nothing, where
/// nobody connects, and where a client trickles bytes past the bound, so a test that goes wrong
/// fails rather than hangs. Break: give each read the whole bound
/// in place of the time left, and the trickle keeps the fake past it.
#[test]
fn the_fake_server_ends_at_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let bound = Duration::from_millis(200);
    let began = Instant::now();
    let fake = Fake::within(&roots, vec![answer(200, LISTED)], bound);
    let kept = UnixStream::connect(socket_of(&roots)).unwrap();
    assert!(fake.finish().0.is_empty());
    assert!(began.elapsed() < STEP, "{:?}", began.elapsed());
    drop(kept);
    std::fs::remove_file(socket_of(&roots)).unwrap();
    let began = Instant::now();
    let fake = Fake::within(&roots, vec![answer(200, LISTED)], bound);
    let (seen, more) = fake.finish();
    assert!(seen.is_empty());
    assert_eq!(more, 0);
    assert!(began.elapsed() < STEP, "{:?}", began.elapsed());
    // A client that trickles a byte of a head that never ends, well past the bound.
    std::fs::remove_file(socket_of(&roots)).unwrap();
    let began = Instant::now();
    let fake = Fake::within(&roots, vec![answer(200, LISTED)], bound);
    let mut trickle = UnixStream::connect(socket_of(&roots)).unwrap();
    let client = std::thread::spawn(move || {
        let began = Instant::now();
        while began.elapsed() < 2 * STEP && trickle.write_all(b"G").is_ok() {
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    assert!(fake.finish().0.is_empty());
    assert!(began.elapsed() < STEP, "{:?}", began.elapsed());
    client.join().unwrap();
}

/// Each value that the rule of a secret takes goes out in a body that the reader of the route
/// reads back as the same value, in a buffer that never grew. The values are each byte that a
/// value can hold alone and between two letters, the quote and the backslash, characters of two
/// to four bytes, a value of the longest length, and values of a generator. Break: send a control
/// byte as it is, or leave out the escape of the quote.
#[test]
fn the_body_of_a_write_reads_back_as_its_value() {
    let mut values: Vec<String> = Vec::new();
    for byte in 1u8..0x80 {
        if byte == b'\n' || byte == b'\r' {
            continue;
        }
        let one = char::from(byte).to_string();
        values.push(format!("a{one}b"));
        values.push(one);
    }
    for text in [
        "é",
        "日本",
        "😀",
        "\"\\\"",
        "\\u0041",
        "\t\u{1b}[0m",
        "a\u{7f}b",
    ] {
        values.push(text.to_owned());
    }
    values.push("\"".repeat(NodeSecret::LARGEST));
    values.push("é".repeat(NodeSecret::LARGEST / 2));
    let pool: Vec<char> = "ab\"\\\t\u{1}\u{1f} é日😀/{}:,".chars().collect();
    let mut state: u64 = 0x5eed;
    for _ in 0..2000 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let length = 1 + (state >> 33) as usize % 40;
        let mut text = String::new();
        for _ in 0..length {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            text.push(pool[(state >> 33) as usize % pool.len()]);
        }
        values.push(text);
    }
    for text in values {
        let value = Secret::new(text.clone());
        if NAME.check(&value).is_err() {
            continue;
        }
        let body = body_of(&value);
        assert!(body.len() <= 12 + 6 * text.len(), "{text:?}");
        assert_eq!(body.capacity(), 12 + 6 * text.len(), "{text:?}");
        let read = api::node_secrets::body::read(&body).expect("the route reads the body");
        assert_eq!(read.expose(), text);
    }
}

/// With the lock held, the server that holds it gets the list and then the write, on one
/// connection: `PUT` of the route of the secret, as JSON, with no credential, and the body of the
/// value. The line says what the reload did, and holds no value. Break: send a credential, or
/// connect anew for the write.
#[test]
fn a_held_lock_with_the_server_on_the_socket_writes_over_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(
        &roots,
        vec![answer(200, LISTED), answer(200, r#"{"reload":"served"}"#)],
    );
    let said = set_with(&roots, &format!("{MARKER}\"\\\t"));
    assert_eq!(
        said.result.as_deref().map_err(|stop| &stop.text),
        Ok(
            "tls_pkcs12_password is written. The certificate opened with it, and serves the next \
            handshake"
        )
    );
    let (seen, more) = fake.finish();
    assert_eq!(more, 0, "one connection");
    assert_eq!(seen.len(), 2);
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("GET", "/api/node/secrets")
    );
    let write = &seen[1];
    assert_eq!(
        (write.method.as_str(), write.path.as_str()),
        ("PUT", "/api/node/secrets/tls_pkcs12_password")
    );
    assert_eq!(write.header("content-type"), Some("application/json"));
    assert_eq!(write.header("authorization"), None);
    assert_eq!(write.header("cookie"), None);
    let value = api::node_secrets::body::read(&write.body).unwrap();
    assert_eq!(value.expose(), format!("{MARKER}\"\\\t"));
    assert!(!printed(&said).contains(MARKER));
    assert!(
        !roots.state.path.join("secrets").exists(),
        "the files are not touched"
    );
}

/// A clear over the socket sends `DELETE` with no body.
#[test]
fn a_clear_over_the_socket_sends_delete() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(
        &roots,
        vec![answer(200, LISTED), answer(200, r#"{"reload":"none"}"#)],
    );
    let said = clear(&roots, NAME);
    assert_eq!(
        said.result.as_deref().map_err(|stop| &stop.text),
        Ok("tls_pkcs12_password is not set now. No source of the running configuration reads it")
    );
    let (seen, _) = fake.finish();
    assert_eq!(seen[1].method, "DELETE");
    assert!(seen[1].body.is_empty());
}

/// Each answer of a write, in its words and with its exit code. No word holds the marker: not where
/// the answer holds it as plain text, as JSON that does not read, or as JSON with no `detail`, and
/// not where a valid problem holds it in its `detail`, for 422, 503 and 500. A result that is not
/// known says what a list can and cannot show. Break: print the `detail` of a problem, or say
/// "nothing changed" for `secret-uncertain`.
#[test]
fn each_answer_of_a_write_has_its_words_and_no_value() {
    let unknown = "it is not known whether tls_pkcs12_password changed";
    let list =
        "It cannot show which value is in place, and a change that still runs can end after it";
    let cases: Vec<(Step, Result<&str, &str>)> = vec![
        (
            answer(200, r#"{"reload":"next_request"}"#),
            Ok("The next request through the outbound proxy"),
        ),
        (
            answer(200, r#"{"reload":"none"}"#),
            Ok("No source of the running configuration reads it"),
        ),
        (
            answer(200, r#"{"reload":"failed","reason":"does_not_open"}"#),
            Err(
                "is written, and that stays, but the reload after it failed: the file of the certificate does not open with it",
            ),
        ),
        (
            answer(200, &format!("{MARKER} plain")),
            Err("the server answered 200 with an answer that does not read"),
        ),
        (
            answer(200, r#"{"reload":"MARKER-0n1i"}"#),
            Err("the server answered 200 with an answer that does not read"),
        ),
        (
            answer(200, r#"{"reload":"MARKER-0n1\u0069"}"#),
            Err("the server answered 200 with an answer that does not read"),
        ),
        (
            answer(
                422,
                r#"{"type":"/problems/secret-refuse\u0064","detail":"MARKER-0n1i"}"#,
            ),
            Err("the server answered 422 with an answer that does not read"),
        ),
        (
            problem(401, "unauthorized", MARKER),
            Err("nothing changed: the server proved nobody for this"),
        ),
        (
            problem(404, "not-found", MARKER),
            Err("the running server knows no secret tls_pkcs12_password"),
        ),
        (
            problem(422, "secret-refused", MARKER),
            Err("nothing changed: the server refused the value: a running certificate source"),
        ),
        (
            problem(422, "invalid-secret", MARKER),
            Err("nothing changed: the server refused the value: a secret is 1 to 1024 bytes"),
        ),
        (
            problem(403, "forbidden", MARKER),
            Err("nothing changed: the server refused this with status 403"),
        ),
        (
            problem(429, "busy", MARKER),
            Err(
                "nothing changed: another change of a secret is running on the server, or a backup",
            ),
        ),
        (
            problem(409, "pkcs12-pending", MARKER),
            Err("nothing changed: a staged password of a change of the PKCS #12 file waits"),
        ),
        (
            problem(503, "secret-unwritten", MARKER),
            Err("nothing changed: the server did not make the change"),
        ),
        (
            problem(503, "unavailable", MARKER),
            Err("nothing changed: nothing on the server answers the secrets"),
        ),
        (problem(503, "secret-uncertain", MARKER), Err(list)),
        (
            problem(500, "internal", MARKER),
            Err("it is not known whether tls_pkcs12_password changed: the server answered 500."),
        ),
        (
            answer(503, &format!("{MARKER} as text")),
            Err("the server answered 503 with an answer that does not read"),
        ),
        (
            answer(503, &format!("{{\"type\": \"{MARKER}")),
            Err("an answer that does not read"),
        ),
        (
            answer(422, &format!("{{\"title\": \"{MARKER}\"}}")),
            Err("the server answered 422 with an answer that does not read"),
        ),
    ];
    for (step, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        let _server = crate::cli::tests::held_as_server(&roots.state.path);
        let fake = Fake::on(&roots, vec![answer(200, LISTED), step]);
        let said = set_with(&roots, MARKER);
        let text = printed(&said);
        match expected {
            Ok(words) => assert!(
                said.result.as_ref().is_ok_and(|line| line.contains(words)),
                "{text}"
            ),
            Err(words) => {
                let (refusal, code) = refused(&said);
                assert!(refusal.contains(words), "{refusal}");
                assert_eq!(code, 1);
            }
        }
        assert!(!text.contains(MARKER), "{text}");
        if text.starts_with(unknown) {
            assert!(text.contains(list), "{text}");
            assert!(
                text.contains("writes the value that you give again"),
                "{text}"
            );
            assert!(!text.contains("nothing changed"), "{text}");
        }
        drop(fake.finish());
    }
}

/// A list that the server refuses stops `set` before the value is read: the value is still in the
/// pipe, no second request came, and the words say that nothing changed. An older
/// server refuses root and its own user with 401, and the words say what the server takes, with the
/// command that was run, and claim no other user. Break: read the value before
/// the list, or leave "nothing changed" out of a refused list of a change.
#[test]
fn a_refused_list_stops_before_the_value_and_names_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(&roots, vec![problem(401, "unauthorized", "no")]);
    let (read, probe) = input("kept");
    let said = set(&roots, NAME, read.as_fd(), std::io::stderr().as_fd());
    let (text, _) = refused(&said);
    assert!(
        text.starts_with("nothing changed: the server proved nobody for this"),
        "{text}"
    );
    assert!(
        text.contains("from the release that brought `tadoru secret` over the socket"),
        "{text}"
    );
    assert!(
        text.contains("`sudo -u tadoru tadoru secret set tls_pkcs12_password`"),
        "{text}"
    );
    assert!(text.ends_with("or update the server"), "{text}");
    let mut left = [0u8; 8];
    assert_eq!(
        rustix::io::read(&probe, &mut left).unwrap(),
        4,
        "the value was not read"
    );
    let (seen, _) = fake.finish();
    assert_eq!(seen.len(), 1);

    for (command, said, nothing) in [
        (
            "tadoru secret clear tls_pkcs12_password",
            (|roots: &Roots| clear(roots, NAME)) as fn(&Roots) -> Said,
            true,
        ),
        ("tadoru secret list", list, false),
    ] {
        std::fs::remove_file(socket_of(&roots)).unwrap();
        let fake = Fake::on(&roots, vec![problem(401, "unauthorized", "no")]);
        let said = said(&roots);
        let (text, _) = refused(&said);
        assert!(
            text.contains(&format!("`sudo -u tadoru {command}`")),
            "{text}"
        );
        assert_eq!(text.starts_with("nothing changed: "), nothing, "{text}");
        assert!(!text.contains("this is user"), "{text}");
        assert_eq!(fake.finish().0.len(), 1);
    }
    // A list of a change that does not read, or that does not come, changed nothing either.
    for step in [answer(200, MARKER), Step::TakeAndClose] {
        std::fs::remove_file(socket_of(&roots)).unwrap();
        let fake = Fake::on(&roots, vec![step]);
        let said = clear(&roots, NAME);
        let (text, _) = refused(&said);
        assert!(text.starts_with("nothing changed: "), "{text}");
        assert!(!text.contains(MARKER), "{text}");
        drop(fake.finish());
    }
}

/// A server whose list does not name the secret is older than the command: refused, and nothing
/// is sent after the list. A word of a newer server elsewhere in the list stops nothing. Break: send
/// the write whatever the list holds.
#[test]
fn a_server_that_knows_no_such_secret_gets_no_change() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let only = r#"{"secrets":[{"name":"tls_pkcs12_password","set":true,"readable":false,"reason":"a_newer_word"}]}"#;
    let fake = Fake::on(&roots, vec![answer(200, only)]);
    let (read, _probe) = input("v");
    let said = set(
        &roots,
        NodeSecret::OutboundProxyPassword,
        read.as_fd(),
        std::io::stderr().as_fd(),
    );
    assert_eq!(
        refused(&said).0,
        "the running server knows no secret outbound_proxy_password: it is older than this \
         command. Nothing changed"
    );
    assert_eq!(fake.finish().0.len(), 1);
}

/// A process of another user on the socket gets no request, with the lock held and with a user
/// who does not own the state root, and the files are not touched. The kernel
/// names the user of the test's own listener, so a hook names another. Break: compare the uid of
/// the peer with nothing.
#[test]
fn a_process_of_another_user_on_the_socket_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let uid = rustix::process::geteuid().as_raw();
    // The lock held, and a peer that the kernel names as user 12345.
    let server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    crate::socket::held::PEER_UID.with(|peer| peer.set(Some(12345)));
    let said = set_with(&roots, MARKER);
    crate::socket::held::PEER_UID.with(|peer| peer.set(None));
    assert!(
        refused(&said)
            .0
            .starts_with("a process of user 12345 answers on "),
        "{said:?}"
    );
    assert!(refused(&said).0.ends_with(&format!(
        "and the state root belongs to user {uid}, so it is not the server of this state root. \
         Nothing was sent to it"
    )));
    assert!(fake.finish().0.is_empty());
    drop(server);
    // A user who does not own the state root takes no lock, and asks the socket: here a state
    // root of user 12345, and a peer of this user.
    std::fs::remove_file(socket_of(&roots)).unwrap();
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    OWNER.with(|owner| owner.set(Some(12345)));
    let said = clear(&roots, NAME);
    OWNER.with(|owner| owner.set(None));
    assert!(
        refused(&said)
            .0
            .starts_with(&format!("a process of user {uid} answers on ")),
        "{said:?}"
    );
    assert!(fake.finish().0.is_empty());
    assert!(!roots.state.path.join("secrets").exists());
}

/// A process of the owner on the socket that does not hold the lock of this state root, such as a
/// server of another state root on the same runtime directory, gets no request: as the owner with
/// the lock held, as root, and for the list. The hooks name another holder, and another pid for
/// the peer. Break: compare no pid.
#[test]
fn a_server_that_does_not_hold_this_state_root_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let server = crate::cli::tests::held_as_server(&roots.state.path);
    let words = |peer: &str| {
        format!(
            "the server on {} does not hold the state root {}, so nothing was sent to it: the \
             socket answers from {peer}, which holds no lock of its owner.lock",
            socket_of(&roots).display(),
            roots.state.path.display()
        )
    };
    lock_held_by(Some(1));
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    let said = set_with(&roots, MARKER);
    assert_eq!(refused(&said).0, words(&format!("process {}", me())));
    assert!(fake.finish().0.is_empty());
    drop(server);

    std::fs::remove_file(socket_of(&roots)).unwrap();
    lock_held_by(Some(-1));
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    EUID.with(|uid| uid.set(Some(0)));
    let said = clear(&roots, NAME);
    EUID.with(|uid| uid.set(None));
    assert_eq!(refused(&said).0, words(&format!("process {}", me())));
    assert!(fake.finish().0.is_empty());

    std::fs::remove_file(socket_of(&roots)).unwrap();
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    lock_held_by(Some(me()));
    crate::socket::held::PEER_PID.with(|pid| pid.set(Some(1)));
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    let said = list(&roots);
    crate::socket::held::PEER_PID.with(|pid| pid.set(None));
    assert_eq!(refused(&said).0, words("process 1"));
    assert!(fake.finish().0.is_empty());
    assert!(!roots.state.path.join("secrets").exists());
}

/// A user who does not own the state root, such as root, takes no lock and goes to the server that
/// holds it, which writes. With nobody on the socket the refusal of the owner stands, so root never
/// sends a value beside a stopped server, and a process on the socket that holds no lock gets
/// nothing. The state root here has no lock file, so the path of the files would refuse at once.
/// Break: judge the owner before the socket, take the lock first, or go on with no holder.
#[test]
fn a_user_who_does_not_own_the_state_root_goes_to_its_server() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    std::fs::remove_file(roots.state.path.join(state::owner::FILE)).unwrap();
    EUID.with(|uid| uid.set(Some(12345)));
    let said = set_with(&roots, "v");
    assert!(
        refused(&said)
            .0
            .contains("and the server of that user reads only its own files"),
        "{said:?}"
    );
    lock_held_by(None);
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    let said = set_with(&roots, MARKER);
    assert!(
        refused(&said).0.contains("does not hold the state root"),
        "{said:?}"
    );
    assert!(
        fake.finish().0.is_empty(),
        "a peer with no lock gets no request"
    );
    std::fs::remove_file(socket_of(&roots)).unwrap();
    lock_held_by(Some(me()));
    let fake = Fake::on(
        &roots,
        vec![answer(200, LISTED), answer(200, r#"{"reload":"none"}"#)],
    );
    let said = set_with(&roots, "v");
    EUID.with(|uid| uid.set(None));
    assert!(said.result.is_ok(), "{said:?}");
    assert_eq!(fake.finish().0.len(), 2);
    assert_eq!(names_in(&roots.state.path), Vec::<String>::new());
}

fn names_in(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// With the lock held and nobody on the socket, as while a server starts before it binds, the
/// words say what was seen, and nothing is written. With a process on the socket that holds no
/// lock, nothing is sent. Break: the old words, which claimed another command, or a request to a
/// server that holds no lock.
#[test]
fn a_held_lock_with_nobody_on_the_socket_says_what_was_seen() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let said = clear(&roots, NAME);
    assert_eq!(
        refused(&said).0,
        format!(
            "the state root is locked, and no server answers on {}. Another command may hold the \
             lock, or a server is starting or stopping, or runs with another runtime directory. \
             Nothing was written. Run this again once it ends",
            socket_of(&roots).display()
        )
    );
    lock_held_by(None);
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).0.contains("does not hold the state root"),
        "{said:?}"
    );
    assert!(fake.finish().0.is_empty());
}

/// A listener that takes the name of the socket after the list gets nothing: the write goes over
/// the connection that was checked. Break: connect anew for the write.
#[test]
fn a_listener_that_takes_the_name_after_the_list_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(
        &roots,
        vec![
            answer(200, LISTED),
            Step::Replace,
            answer(200, r#"{"reload":"none"}"#),
        ],
    );
    let said = set_with(&roots, MARKER);
    assert!(said.result.is_ok(), "{said:?}");
    let (seen, more) = fake.finish();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].method, "PUT");
    assert_eq!(more, 0, "the listener that took the name got no connection");
}

/// A server that ends the connection after the list, with a word of a close or with none while the
/// value is asked: the write never left, so nothing changed, and the command does not go to the
/// files. A server that takes the write and ends the connection with no answer:
/// the result is not known. Break: read a failed send, or a request that `hyper` gave back, as not
/// known, or go to the files after the socket.
#[test]
fn a_connection_that_ends_says_whether_the_write_left() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(&roots, vec![Step::AnswerAndClose(200, LISTED.to_owned())]);
    let said = set_with(&roots, MARKER);
    let (text, code) = refused(&said);
    assert!(
        text.starts_with("nothing changed: the request did not reach the server: "),
        "{text}"
    );
    assert_eq!(code, 1);
    assert_eq!(fake.finish().0.len(), 1);

    std::fs::remove_file(socket_of(&roots)).unwrap();
    let (read, write) = rustix::pipe::pipe().unwrap();
    let fake = Fake::on(
        &roots,
        vec![Step::AnswerThenDrop(200, LISTED.to_owned(), write)],
    );
    let said = set(&roots, NAME, read.as_fd(), std::io::stderr().as_fd());
    let (text, _) = refused(&said);
    assert!(
        text.starts_with("nothing changed: the request did not reach the server: "),
        "{text}"
    );
    assert_eq!(fake.finish().0.len(), 1);
    assert!(!roots.state.path.join("secrets").exists());

    std::fs::remove_file(socket_of(&roots)).unwrap();
    let fake = Fake::on(&roots, vec![answer(200, LISTED), Step::TakeAndClose]);
    let said = set_with(&roots, MARKER);
    let (text, _) = refused(&said);
    assert!(
        text.starts_with("it is not known whether tls_pkcs12_password changed: "),
        "{text}"
    );
    assert!(!text.contains(MARKER), "{text}");
    assert_eq!(fake.finish().0.len(), 2);
    assert!(!roots.state.path.join("secrets").exists());
}

/// The list over the socket: one line for each kind, with the scope that this command knows, the
/// time, the word of a fault, and a look that did not finish as not known. A held lock with nobody
/// on the socket, as while a server starts or stops, refuses, and the files are not read. Break:
/// print the body of the list, or read the files where nobody answers.
#[test]
fn the_list_over_the_socket_and_with_nobody_there() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let said = list(&roots);
    let (text, _) = refused(&said);
    let start = "the state root is locked, and no server answers on ";
    assert!(text.starts_with(start), "{text}");
    let listed = r#"{"secrets":[{"name":"tls_pkcs12_password","scope":"node","set":true,"readable":true,"changed_at":1763100000,"command":"x"},{"name":"oidc_client_secret","set":true,"readable":false,"reason":"hard_link"},{"name":"tsig_keys","set":false,"readable":true},{"name":"zone_signing_keys","set":true,"readable":false,"reason":"unfinished"},{"name":"setup_token","set":true,"readable":false,"reason":"missing"}]}"#;
    let fake = Fake::on(&roots, vec![answer(200, listed)]);
    let said = list(&roots);
    assert_eq!(
        said.result.as_deref().map_err(|stop| &stop.text),
        Ok(
            "tls_pkcs12_password (node): set, changed 2025-11-14 06:00:00 UTC\n\
            oidc_client_secret (cluster): set, unreadable (hard_link)\n\
            tsig_keys (cluster): not set\n\
            zone_signing_keys (cluster): not known (unfinished)\n\
            setup_token (node): set, unreadable (missing)"
        )
    );
    let (seen, _) = fake.finish();
    assert_eq!(seen[0].path, "/api/secrets");
    for body in [
        format!("{{\"secrets\": \"{MARKER}\"}}"),
        format!(
            r#"{{"secrets":[{{"name":"tls_pkcs12_password","set":true,"readable":false,"reason":"{MARKER}"}}]}}"#
        ),
    ] {
        std::fs::remove_file(socket_of(&roots)).unwrap();
        let fake = Fake::on(&roots, vec![answer(200, &body)]);
        let said = list(&roots);
        let (text, _) = refused(&said);
        assert!(
            text.starts_with("the server answered the list with an answer that does not read"),
            "{text}"
        );
        assert!(!text.contains(MARKER), "{text}");
        drop(fake.finish());
    }
}

/// A shared secret goes to its own list and route, over one connection. The line of a write says
/// that the server did not try the value. Break: send it to the route of the node, or say that no
/// source of the configuration reads it.
#[test]
fn a_shared_secret_goes_to_its_own_route() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let shared = r#"{"secrets":[{"name":"oidc_client_secret","set":false,"readable":true}]}"#;
    let steps = || vec![answer(200, shared), answer(200, r#"{"reload":"none"}"#)];
    let fake = Fake::on(&roots, steps());
    let (read, _probe) = input(&format!("{MARKER}\n"));
    let said = set(&roots, CLIENT, read.as_fd(), std::io::stderr().as_fd());
    assert_eq!(
        said.result.as_deref().map_err(|stop| &stop.text),
        Ok("oidc_client_secret is written. The server stored it and did not try it")
    );
    let (seen, more) = fake.finish();
    assert_eq!(more, 0, "one connection");
    let asked = |seen: &[Request]| -> Vec<String> {
        let asked = seen.iter();
        asked
            .map(|request| format!("{} {}", request.method, request.path))
            .collect()
    };
    let route = "/api/secrets/oidc_client_secret";
    assert_eq!(asked(&seen), ["GET /api/secrets", &format!("PUT {route}")]);
    let value = api::node_secrets::body::read(&seen[1].body).unwrap();
    assert_eq!(value.expose(), MARKER);

    std::fs::remove_file(socket_of(&roots)).unwrap();
    let fake = Fake::on(&roots, steps());
    let said = clear(&roots, CLIENT);
    assert_eq!(
        said.result.as_deref().map_err(|stop| &stop.text),
        Ok("oidc_client_secret is not set now")
    );
    let (seen, _) = fake.finish();
    assert_eq!(
        asked(&seen),
        ["GET /api/secrets", &format!("DELETE {route}")]
    );
    assert!(!roots.state.path.join("secrets").exists());
}

/// A server of before the shared secrets has no such list, or a list with no such name: it gets no
/// value and no other request, and the value is not read. A value that a shared secret cannot hold
/// goes to no server. Break: send the write whatever the list says.
#[test]
fn an_older_server_gets_no_value_of_a_shared_secret() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let (missing, named) = (problem(404, "not-found", "no"), answer(200, LISTED));
    for (step, words) in [
        (
            missing,
            "nothing changed: the running server has no list of the secrets",
        ),
        (
            named,
            "the running server knows no secret oidc_client_secret",
        ),
    ] {
        let fake = Fake::on(&roots, vec![step]);
        let (read, probe) = input("kept");
        let said = set(&roots, CLIENT, read.as_fd(), std::io::stderr().as_fd());
        let (text, _) = refused(&said);
        assert!(text.starts_with(words), "{text}");
        assert!(text.contains("it is older than this command"), "{text}");
        assert_eq!(rustix::io::read(&probe, &mut [0u8; 8]).unwrap(), 4);
        assert_eq!(fake.finish().0.len(), 1);
        std::fs::remove_file(socket_of(&roots)).unwrap();
    }
    let shared = r#"{"secrets":[{"name":"oidc_client_secret","set":false,"readable":true}]}"#;
    let fake = Fake::on(&roots, vec![answer(200, shared)]);
    let (read, _probe) = input("\u{e9}");
    let said = set(&roots, CLIENT, read.as_fd(), std::io::stderr().as_fd());
    assert!(
        refused(&said).0.starts_with("nothing changed: "),
        "{said:?}"
    );
    assert_eq!(fake.finish().0.len(), 1);

    // A server that refuses the value itself: the words are of this secret.
    std::fs::remove_file(socket_of(&roots)).unwrap();
    let bad = problem(422, "invalid-secret", MARKER);
    let fake = Fake::on(&roots, vec![answer(200, shared), bad]);
    let (read, _probe) = input("v");
    let said = set(&roots, CLIENT, read.as_fd(), std::io::stderr().as_fd());
    let words = "oidc_client_secret is 1 to 1024 bytes of printable ASCII";
    assert!(refused(&said).0.contains(words), "{said:?}");
    drop(fake.finish());
}

/// A server that stops after it took the connection of the list ends the command with a refusal:
/// the lock is free by then and the files read, and no line of them comes.
/// Break: read the files where the answer does not come.
#[test]
fn a_list_does_not_go_from_the_socket_to_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(&roots, vec![Step::TakeAndClose]);
    let said = list(&roots);
    drop(server);
    let (text, _) = refused(&said);
    assert!(
        text.starts_with("the list of the secrets did not come"),
        "{text}"
    );
    assert_eq!(fake.finish().0.len(), 1);
    // The control: the files read now.
    std::fs::remove_file(socket_of(&roots)).unwrap();
    assert!(list(&roots).result.is_ok());
}

/// The state root of the child of [`a_child_server`].
#[cfg(any(target_os = "linux", target_os = "android"))]
const CHILD_ROOT: &str = "TADORU_TEST_SECRET_CHILD_ROOT";
/// The socket that the child listens on.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CHILD_SOCKET: &str = "TADORU_TEST_SECRET_CHILD_SOCKET";
/// The directory of the files of the steps of the child and of its test.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CHILD_STEPS: &str = "TADORU_TEST_SECRET_CHILD_STEPS";
/// What the child holds of the lock file: `flock`, `flock-close`, `open` or `fcntl`, and `flock`
/// or `open` with `-hidden`, which makes the child not dumpable after.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CHILD_HOLDS: &str = "TADORU_TEST_SECRET_CHILD_HOLDS";

/// Not a test by itself: the server of the tests below, in a process of its own. It holds the lock
/// file of the state root as [`CHILD_HOLDS`] says: the claim of a server (`flock`), the claim and
/// then a close of another descriptor of the file (`flock-close`), the file open with no lock
/// (`open`), or a write lock of `fcntl` and no `flock` (`fcntl`). With `-hidden`, it then makes
/// itself not dumpable, as a binary with file capabilities is, so this user cannot read its
/// descriptors in `/proc`. Then it listens on the socket,
/// makes `ready`, and answers one request with the list, after it made `asked`. Each wait ends
/// within a minute.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
#[ignore = "the child of a test that runs it"]
fn a_child_server() {
    let (Some(root), Some(socket), Some(steps), Some(holds)) = (
        std::env::var_os(CHILD_ROOT),
        std::env::var_os(CHILD_SOCKET),
        std::env::var_os(CHILD_STEPS),
        std::env::var(CHILD_HOLDS).ok(),
    ) else {
        return;
    };
    let (root, steps) = (Path::new(&root), Path::new(&steps));
    let lock = root.join(state::owner::FILE);
    let mut kept: Vec<Box<dyn std::any::Any>> = Vec::new();
    let (holds, hidden) = match holds.strip_suffix("-hidden") {
        Some(holds) => (holds.to_owned(), true),
        None => (holds, false),
    };
    match holds.as_str() {
        "flock" | "flock-close" => {
            kept.push(Box::new(
                state::owner::testing::take_existing(root).unwrap(),
            ));
            if holds == "flock-close" {
                drop(std::fs::File::open(&lock).unwrap());
            }
        }
        "open" => kept.push(Box::new(std::fs::File::open(&lock).unwrap())),
        "fcntl" => {
            let file = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
            rustix::fs::fcntl_lock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .unwrap();
            kept.push(Box::new(file));
        }
        other => panic!("no such hold: {other}"),
    }
    // The whole child is Linux and Android alone, as `prctl` is.
    if hidden {
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .unwrap();
    }
    let listener = UnixListener::bind(Path::new(&socket)).unwrap();
    std::fs::write(steps.join("ready"), b"").unwrap();
    let bound = Duration::from_secs(60);
    if let Some(mut stream) = accepted(&listener, bound) {
        let deadline = Instant::now() + bound;
        if read_request(&mut stream, deadline).is_some() {
            std::fs::write(steps.join("asked"), b"").unwrap();
            write_answer(&mut stream, 200, LISTED, true, deadline);
        }
    }
    drop(kept);
}

/// Start [`a_child_server`] on `roots`, holding as `holds`, and wait until it listens: the child
/// and the directory of its steps.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn child_server(roots: &Roots, holds: &str) -> (std::process::Child, tempfile::TempDir) {
    let steps = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::secret::online::tests::a_child_server",
            "--ignored",
            "--test-threads=1",
        ])
        .env(CHILD_ROOT, &roots.state.path)
        .env(CHILD_SOCKET, socket_of(roots))
        .env(CHILD_STEPS, steps.path())
        .env(CHILD_HOLDS, holds)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let ready = steps.path().join("ready");
    let began = Instant::now();
    while !ready.exists() && began.elapsed() < Duration::from_secs(60) {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !ready.exists() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("the child server did not start, holding {holds}");
    }
    (child, steps)
}

/// End `child`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn ended(mut child: std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// A server in a process of its own that holds the claim of the state root, an exclusive `flock`
/// of its lock file, is reached and answers the list: as it is, beside a reader that held a lock of
/// `fcntl` of the file before the server started, and after the server closed another descriptor
/// of the file. Break: a proof that a lock of `fcntl` names, or one that reads no `FLOCK` line.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_server_that_holds_the_flock_is_reached() {
    for holds in ["flock", "reader first", "flock-close"] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        let reader = std::fs::File::open(roots.state.path.join(state::owner::FILE)).unwrap();
        if holds == "reader first" {
            rustix::fs::fcntl_lock(&reader, rustix::fs::FlockOperation::NonBlockingLockShared)
                .unwrap();
        }
        let (child, steps) = child_server(&roots, holds.replace("reader first", "flock").as_str());
        let said = list(&roots);
        let asked = steps.path().join("asked").exists();
        ended(child);
        assert!(said.result.is_ok(), "{holds}: {said:?}");
        assert!(asked, "{holds}: the server was not asked");
        drop(reader);
    }
}

/// A process on the socket that holds the lock file open with no lock, or holds a write lock of
/// `fcntl` of it and no `flock`, gets nothing, while this process holds the claim. So does a
/// server that holds the `flock` of a file that another file replaced under the name since. The
/// words name the process on the socket. Break: count any descriptor of the file, count a lock of
/// `fcntl`, or count a `flock` of any file.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_process_on_the_socket_that_holds_no_claim_gets_nothing() {
    for holds in ["open", "fcntl", "replaced"] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        let lock = roots.state.path.join(state::owner::FILE);
        let (child, steps) =
            child_server(&roots, if holds == "replaced" { "flock" } else { holds });
        if holds == "replaced" {
            std::fs::write(roots.state.path.join("other"), b"").unwrap();
            std::fs::rename(roots.state.path.join("other"), &lock).unwrap();
        }
        let claim = state::owner::testing::take_existing(&roots.state.path).unwrap();
        let said = list(&roots);
        let asked = steps.path().join("asked").exists();
        let pid = child.id();
        ended(child);
        drop(claim);
        assert_eq!(
            refused(&said).0,
            format!(
                "the server on {} does not hold the state root {}, so nothing was sent to it: the \
                 socket answers from process {pid}, which holds no lock of its owner.lock",
                socket_of(&roots).display(),
                roots.state.path.display()
            ),
            "{holds}"
        );
        assert!(!asked, "{holds}: a process with no claim was asked");
    }
}

/// A lock line counts only as an exclusive `flock`, and names its file by the device and the inode
/// that the kernel prints. Break: count any lock line, or a lock of `fcntl`, or read no file.
#[test]
fn only_an_exclusive_flock_line_counts_and_names_its_file() {
    use super::super::holder::{Identity, LockLine, Match};
    let line = |text: &str| LockLine::read(text);
    assert!(line("1: FLOCK  ADVISORY  WRITE 4242 08:01:5678 0 EOF").is_some());
    for refused in [
        "1: FLOCK  ADVISORY  READ 4242 08:01:5678 0 EOF",
        "1: POSIX  ADVISORY  WRITE 4242 08:01:5678 0 EOF",
        "1: OFDLCK ADVISORY  WRITE -1 08:01:5678 0 EOF",
        "1: -> FLOCK  ADVISORY  WRITE 4242 08:01:5678 0 EOF",
        "1: FLOCK  ADVISORY  WRITE 4242 08:01 0 EOF",
        "flags:\t0100000",
    ] {
        assert_eq!(line(refused), None, "{refused}");
    }
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("lock")).unwrap();
    let stat = rustix::fs::fstat(&file).unwrap();
    let lock = Identity::of(&stat);
    #[allow(
        clippy::unnecessary_cast,
        reason = "the type differs between platforms"
    )]
    let inode = stat.st_ino as u64;
    // The device as the platform's own type, which differs between platforms.
    let (major, minor) = (
        rustix::fs::major(stat.st_dev),
        rustix::fs::minor(stat.st_dev),
    );
    let names = |major: u32, minor: u32, inode: u64| {
        line(&format!(
            "1: FLOCK  ADVISORY  WRITE 1 {major:02x}:{minor:02x}:{inode} 0 EOF"
        ))
        .unwrap()
        .names(lock)
    };
    assert_eq!(names(major, minor, inode), Match::Same);
    assert_eq!(names(major, minor, inode + 1), Match::Other);
    assert_eq!(names(major + 1, minor, inode), Match::OtherDevice);
}

/// The proof reads the lock line of a descriptor after it looked at what the descriptor names. A
/// descriptor of the lock file swapped between the two reads for one of another file that holds a
/// `flock` proves nothing: the line names the other file. With no swap, a `flock` of the lock file
/// itself proves the claim. This process is the peer here. Break: a lock line that need not name
/// the file.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_descriptor_swapped_between_the_reads_proves_nothing() {
    use super::super::holder::{AFTER_THE_LOOK, Identity, holds_flock};
    use std::os::fd::AsRawFd as _;
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("owner.lock");
    std::fs::write(&path, b"").unwrap();
    std::fs::write(dir.path().join("other"), b"").unwrap();
    let lock = Identity::of(&rustix::fs::stat(&path).unwrap());
    let other = std::fs::File::open(dir.path().join("other")).unwrap();
    rustix::fs::flock(&other, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let mut open =
        rustix::fs::open(&path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
    let number = open.as_raw_fd().to_string();
    AFTER_THE_LOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |looked: &str| {
            if looked == number {
                rustix::io::dup2(&other, &mut open).unwrap();
            }
        }));
    });
    let swapped = holds_flock(me, lock);
    AFTER_THE_LOOK.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(swapped, Ok(false));

    let held = std::fs::File::open(&path).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    assert_eq!(holds_flock(me, lock), Ok(true));
}

/// A `/proc` of another pid namespace, whose `self` names another pid than this process, is
/// refused, since the pid of the socket can name another process there. Break: no look at
/// `/proc/self`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_proc_of_another_pid_namespace_is_refused() {
    use super::super::holder::{Identity, PROC_SELF, holds_flock};
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("owner.lock");
    std::fs::write(&path, b"").unwrap();
    let held = std::fs::File::open(&path).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let lock = Identity::of(&rustix::fs::stat(&path).unwrap());
    PROC_SELF.with(|named| *named.borrow_mut() = Some(String::from("1")));
    let refused = holds_flock(me, lock);
    PROC_SELF.with(|named| *named.borrow_mut() = None);
    let words = refused.expect_err("another namespace");
    assert!(
        words.starts_with(&format!(
            "/proc/self names process 1, and this command is process {me}, so the /proc of this \
             command is of another pid namespace"
        )),
        "{words}"
    );
    assert_eq!(holds_flock(me, lock), Ok(true));
}

/// A server that is not dumpable, as a binary with file capabilities is, keeps its descriptors in
/// `/proc` from this user. The proof then reads `/proc/locks` for a line of its pid: a server that
/// holds the claim is reached, and one that holds the file open while this process holds the claim
/// gets nothing. Break: no reading of `/proc/locks`, or a line of any pid.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_server_that_is_not_dumpable_is_proven_by_the_lock_table() {
    if rustix::process::geteuid().is_root() {
        // Root reads the descriptors of any process, so the fall back is never taken.
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let (child, steps) = child_server(&roots, "flock-hidden");
    let hidden = std::fs::read_dir(format!("/proc/{}/fd", child.id())).is_err();
    let said = list(&roots);
    let asked = steps.path().join("asked").exists();
    ended(child);
    assert!(hidden, "the descriptors of the child read");
    assert!(said.result.is_ok(), "{said:?}");
    assert!(asked, "the server was not asked");

    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let (child, steps) = child_server(&roots, "open-hidden");
    let claim = crate::cli::tests::held_as_server(&roots.state.path);
    let said = list(&roots);
    let asked = steps.path().join("asked").exists();
    let pid = child.id();
    ended(child);
    drop(claim);
    assert!(
        refused(&said).0.contains(&format!(
            "the socket answers from process {pid}, which holds no lock of its owner.lock"
        )),
        "{said:?}"
    );
    assert!(!asked, "a process with no claim was asked");
}

/// The text of a `fdinfo` with `change` made to the device and the inode of each lock line, such
/// as `08:01:5678`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn lock_lines(text: &str, change: impl Fn(&str) -> String) -> String {
    text.lines()
        .map(|line| match line.starts_with("lock:") {
            true => line
                .split_whitespace()
                .enumerate()
                .map(|(at, word)| match at {
                    6 => change(word),
                    _ => word.to_owned(),
                })
                .collect::<Vec<_>>()
                .join(" "),
            false => line.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A lock file of a temporary directory, its identity, and the descriptor that holds its `flock` in
/// this process, which is the peer of these tests.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn locked_here() -> (
    tempfile::TempDir,
    super::super::holder::Identity,
    std::os::fd::OwnedFd,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("owner.lock");
    std::fs::write(&path, b"").unwrap();
    let held = rustix::fs::open(&path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let lock = super::super::holder::Identity::of(&rustix::fs::fstat(&held).unwrap());
    (dir, lock, held)
}

/// The proof by the descriptors with each `fdinfo` rewritten by `rewrite`, for the peer that this
/// process is.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn proven_with(
    lock: super::super::holder::Identity,
    rewrite: impl FnMut(String) -> String + 'static,
) -> Result<bool, String> {
    use super::super::holder::{FDINFO_TEXT, holds_flock};
    FDINFO_TEXT.with(|slot| *slot.borrow_mut() = Some(Box::new(rewrite)));
    let found = holds_flock(rustix::process::getpid().as_raw_nonzero().get(), lock);
    FDINFO_TEXT.with(|slot| *slot.borrow_mut() = None);
    found
}

/// The descriptor proof does not compare the device of the lock line, which the kernel prints for
/// the file system and `stat` on btrfs gives for the subvolume: a line with another device and the
/// inode of the file proves the claim while the descriptor names the file. A line with another
/// inode, and an `ino:` line of another inode, prove nothing. With no `ino:` line the proof stands,
/// and an `ino:` line that does not read, or two that differ, refuse. Break: compare the device of
/// the line, compare no inode of the line, read no `ino:` line, or skip one that does not read.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_descriptor_proof_holds_the_inode_and_not_the_device_of_the_line() {
    let (_dir, lock, _held) = locked_here();
    let other_device = |word: &str| {
        let inode = word.rsplit(':').next().unwrap_or_default().to_owned();
        format!("ff:ff:{inode}")
    };
    assert_eq!(
        proven_with(lock, move |text| lock_lines(&text, other_device)),
        Ok(true)
    );
    let other_inode = |word: &str| {
        let (device, inode) = word.rsplit_once(':').unwrap();
        format!("{device}:{}", inode.parse::<u64>().unwrap() + 1)
    };
    assert_eq!(
        proven_with(lock, move |text| lock_lines(&text, other_inode)),
        Ok(false)
    );
    let with_other_ino = |text: String| {
        let kept: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with("ino:"))
            .collect();
        format!("{}\nino:\t1", kept.join("\n"))
    };
    assert_eq!(proven_with(lock, with_other_ino), Ok(false));
    assert_eq!(proven_with(lock, |text| text), Ok(true));

    // A kernel that prints no `ino:` line: the rest of the proof stands.
    let without_ino = |text: String| {
        let kept: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with("ino:"))
            .collect();
        kept.join("\n")
    };
    assert_eq!(proven_with(lock, without_ino), Ok(true));
    // An `ino:` line that does not read, and two that name two inodes, refuse.
    for added in ["ino:\tnot a number", "ino:\t1\nino:\t2"] {
        let refused = proven_with(lock, move |text| {
            let kept: Vec<&str> = text
                .lines()
                .filter(|line| !line.starts_with("ino:"))
                .collect();
            format!("{}\n{added}", kept.join("\n"))
        });
        let words = refused.expect_err(added);
        assert!(
            words.contains("holds an `ino:` line that does not read, or two that differ"),
            "{words}"
        );
    }
}

/// The `ino:` lines of a `fdinfo`: none, one or more that agree, or one that does not read or two
/// that differ. Break: skip a line that does not read.
#[test]
fn the_ino_lines_of_a_fdinfo_agree_or_refuse() {
    use super::super::holder::{InodeLine, inode_line};
    assert_eq!(inode_line("pos:\t0\nflags:\t0100000"), InodeLine::Absent);
    assert_eq!(inode_line("ino:\t5678"), InodeLine::Of(5678));
    assert_eq!(inode_line("ino:\t5678\nino:\t5678"), InodeLine::Of(5678));
    assert_eq!(inode_line("ino:\tx"), InodeLine::Unread);
    assert_eq!(inode_line("ino:\t5678\nino:\t1"), InodeLine::Unread);
    assert_eq!(inode_line("ino:\t5678\nino:\tx"), InodeLine::Unread);
}

/// A descriptor that names the file at the first look and at the read of its `fdinfo`, and that
/// the peer swaps for one of another file before the second look, proves nothing. Break: no
/// second look.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_descriptor_swapped_between_the_two_looks_proves_nothing() {
    use super::super::holder::{AFTER_THE_READ, holds_flock};
    use std::os::fd::AsRawFd as _;
    let (dir, lock, mut held) = locked_here();
    std::fs::write(dir.path().join("other"), b"").unwrap();
    let other = std::fs::File::open(dir.path().join("other")).unwrap();
    let number = held.as_raw_fd().to_string();
    AFTER_THE_READ.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |looked: &str| {
            if looked == number {
                rustix::io::dup2(&other, &mut held).unwrap();
            }
        }));
    });
    let swapped = holds_flock(rustix::process::getpid().as_raw_nonzero().get(), lock);
    AFTER_THE_READ.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(swapped, Ok(false));
}

/// Where the server answers that the client secret is set for no provider, the command says so and
/// what to do next. An answer with no such field, of an older server, says nothing of it.
/// Break: drop the field of the answer.
#[test]
fn a_write_that_the_server_set_for_no_provider_is_said() {
    let shared = r#"{"secrets":[{"name":"oidc_client_secret","set":false,"readable":true}]}"#;
    let written = "oidc_client_secret is written. The server stored it and did not try it";
    for (body, note) in [
        (r#"{"reload":"none","bound":false,"note":"words"}"#, true),
        (r#"{"reload":"none","bound":true}"#, false),
        (r#"{"reload":"none"}"#, false),
        (
            r#"{"reload":"none","bound":true,"issuer":"https://id.example","client_id":"tadoru"}"#,
            false,
        ),
    ] {
        // Each fake binds a socket of its own.
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        let _server = crate::cli::tests::owned(&roots.state.path);
        let fake = Fake::on(&roots, vec![answer(200, shared), answer(200, body)]);
        let (read, _probe) = input(&format!("{MARKER}\n"));
        let said = set(&roots, CLIENT, read.as_fd(), std::io::stderr().as_fd());
        let line = said.result.unwrap();
        assert!(line.starts_with(written), "{body}: {line}");
        assert_eq!(
            line.contains("It is not set for a provider"),
            note,
            "{body}: {line}"
        );
        assert_eq!(
            line.contains(
                "It is set for the provider https://id.example with the client id tadoru"
            ),
            body.contains("issuer"),
            "{body}: {line}"
        );
        let (_, more) = fake.finish();
        assert_eq!(more, 0, "one connection");
    }
}
