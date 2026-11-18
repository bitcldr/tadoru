//! Tests of `tadoru secret list` over the socket (11.07 task 9b): the check of the process that
//! answers, the words of the list, and no answer of the server in any of them (reviews SK-A-001,
//! SK-P-007, SK-X-001 and SK-X-006).
//!
//! A fake server on a real socket answers from a script. It runs in a thread of its own and takes
//! one connection, so a test reads what reached it and how many connections came. Every step of
//! the fake has a deadline. The fake runs in the process of the test, which also holds the lock,
//! and the kernel does not name the holder of a lock to the process that holds it, so a hook names
//! this process as the holder.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::cli::secret::{OWNER, list};
use config::{Decided, Source};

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
    drop(state::Owner::take(&dir.join("state")).unwrap());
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

/// One step of the fake server: read a request, and answer it with this status and body.
struct Step(u16, String);

fn answer(status: u16, body: &str) -> Step {
    Step(status, body.to_owned())
}

fn problem(status: u16, kind: &str, detail: &str) -> Step {
    answer(
        status,
        &serde_json::json!({"type": format!("/problems/{kind}"), "title": "t", "status": status, "detail": detail})
            .to_string(),
    )
}

/// What reached the fake: a request with its method and path.
#[derive(Debug, Clone)]
struct Request {
    method: String,
    path: String,
}

/// A fake server on the socket of `roots`, which runs `steps` on the first connection.
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    thread: std::thread::JoinHandle<UnixListener>,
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
        let listener = UnixListener::bind(socket_of(roots)).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let saw = Arc::clone(&seen);
        let thread = std::thread::spawn(move || {
            let Some(mut stream) = accepted(&listener, bound) else {
                return listener;
            };
            for Step(status, body) in steps {
                // Each step has a deadline of its own, and each read and write the time left.
                let deadline = Instant::now() + bound;
                let Some(request) = read_request(&mut stream, deadline) else {
                    break;
                };
                saw.lock().unwrap().push(request);
                write_answer(&mut stream, status, &body, deadline);
            }
            // The rest, until the command ends its connection, or the bound ends it.
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let deadline = Instant::now() + bound;
            let mut rest = [0u8; 256];
            while matches!(read_within(&mut stream, &mut rest, deadline), Some(1..)) {}
            listener
        });
        Self { seen, thread }
    }

    /// The requests that reached the fake, and the connections that came after the first.
    fn finish(self) -> (Vec<Request>, usize) {
        let listener = self.thread.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut more = 0;
        while listener.accept().is_ok() {
            more += 1;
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
    let mut first = head.split("\r\n").next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    Some(Request { method, path })
}

fn write_answer(stream: &mut UnixStream, status: u16, body: &str, deadline: Instant) {
    let text = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    if let Some(left) = left(deadline) {
        let _ = stream.set_write_timeout(Some(left));
        let _ = stream.write_all(text.as_bytes());
    }
}

fn refused(said: &Said) -> &str {
    match &said.result {
        Err(stop) => &stop.text,
        Ok(line) => panic!("it went on: {line}"),
    }
}

/// The fake ends at its bound where the command keeps its connection open and sends nothing, where
/// nobody connects, and where a client trickles bytes past the bound, so a test that goes wrong
/// fails rather than hangs (reviews SK-X-006 and SK-Y-002). Break: give each read the whole bound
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

/// The list goes as `GET` over one connection. A server that refuses it with 401 gets words that
/// say what the server takes, with the command that was run, and claim no other user (review
/// SK-P-007). No `detail` of a problem is printed (review SK-X-001). Break: print the `detail`.
#[test]
fn a_refused_list_names_the_command_and_prints_no_detail() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    assert!(list(&roots).result.is_ok());
    let (seen, more) = fake.finish();
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("GET", "/api/node/secrets")
    );
    assert_eq!(more, 0);
    for (step, words) in [
        (
            problem(401, "unauthorized", MARKER),
            "the server proved nobody for this",
        ),
        (
            problem(503, "unavailable", MARKER),
            "nothing on the server answers",
        ),
        (problem(500, "internal", MARKER), "the server answered 500"),
        (
            answer(503, MARKER),
            "the server answered 503 with an answer that does not read",
        ),
    ] {
        std::fs::remove_file(socket_of(&roots)).unwrap();
        let fake = Fake::on(&roots, vec![step]);
        let said = list(&roots);
        let text = refused(&said);
        assert!(text.starts_with(words), "{text}");
        assert!(!text.contains(MARKER), "{text}");
        assert!(!text.contains("this is user"), "{text}");
        drop(fake.finish());
    }
    std::fs::remove_file(socket_of(&roots)).unwrap();
    let fake = Fake::on(&roots, vec![problem(401, "unauthorized", "no")]);
    let said = list(&roots);
    assert!(
        refused(&said).contains("`sudo -u tadoru tadoru secret list`"),
        "{said:?}"
    );
    drop(fake.finish());
}

/// A process of another user on the socket gets no request: here a state root of user 12345, and
/// a peer of this user (review SK-P-002). Break: compare the uid of the peer with nothing.
#[test]
fn a_process_of_another_user_on_the_socket_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let uid = rustix::process::geteuid().as_raw();
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    OWNER.with(|owner| owner.set(Some(12345)));
    let said = list(&roots);
    OWNER.with(|owner| owner.set(None));
    assert_eq!(
        refused(&said),
        format!(
            "a process of user {uid} answers on {}, and the state root belongs to user 12345, so \
             it is not the server of this state root. Nothing was sent to it",
            socket_of(&roots).display()
        )
    );
    assert!(fake.finish().0.is_empty());
}

/// A process of the owner on the socket that does not hold the lock of this state root, such as a
/// server of another state root on the same runtime directory, gets no request, and a free lock is
/// no server. The hooks name another holder, and another peer (review SK-A-001). Break: compare no
/// pid, or go on with the lock free.
#[test]
fn a_server_that_does_not_hold_this_state_root_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let words = |holder: &str, peer: &str| {
        format!(
            "the server on {} does not hold the state root {}, so nothing was sent to it: the lock \
             is held by {holder}, and the socket answers from {peer}",
            socket_of(&roots).display(),
            roots.state.path.display()
        )
    };
    lock_held_by(Some(1));
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    let said = list(&roots);
    assert_eq!(
        refused(&said),
        words("process 1", &format!("process {}", me()))
    );
    assert!(fake.finish().0.is_empty());

    std::fs::remove_file(socket_of(&roots)).unwrap();
    lock_held_by(Some(me()));
    crate::socket::held::PEER_PID.with(|pid| pid.set(Some(1)));
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    let said = list(&roots);
    crate::socket::held::PEER_PID.with(|pid| pid.set(None));
    assert_eq!(
        refused(&said),
        words(&format!("process {}", me()), "process 1")
    );
    assert!(fake.finish().0.is_empty());

    std::fs::remove_file(socket_of(&roots)).unwrap();
    lock_held_by(None);
    let fake = Fake::on(&roots, vec![answer(200, LISTED)]);
    let said = list(&roots);
    assert!(
        refused(&said).starts_with("no server of this state root answers on "),
        "{said:?}"
    );
    assert!(fake.finish().0.is_empty());
}

/// The list over the socket, one line for each secret, and its refusal with nobody on the socket.
/// Break: print the body of the list.
#[test]
fn the_list_over_the_socket_and_with_nobody_there() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let said = list(&roots);
    assert_eq!(
        refused(&said),
        format!(
            "no server of this state root answers on {}. The list comes from a running server. \
             With the server stopped, its next start reads each secret and says which does not \
             read",
            socket_of(&roots).display()
        )
    );
    let listed = r#"{"secrets":[{"name":"tls_pkcs12_password","set":true,"readable":true,"changed_at":1763100000},{"name":"outbound_proxy_password","set":true,"readable":false,"reason":"wrong_mode"}]}"#;
    let fake = Fake::on(&roots, vec![answer(200, listed)]);
    let said = list(&roots);
    assert_eq!(
        said.result.as_deref().map_err(|stop| &stop.text),
        Ok(
            "tls_pkcs12_password: set, changed 2025-11-14 06:00:00 UTC\n\
            outbound_proxy_password: set, unreadable (wrong_mode)"
        )
    );
    drop(fake.finish());
    for body in [
        format!("{{\"secrets\": \"{MARKER}\"}}"),
        format!(
            r#"{{"secrets":[{{"name":"tls_pkcs12_password","set":true,"readable":false,"reason":"{MARKER}"}}]}}"#
        ),
    ] {
        std::fs::remove_file(socket_of(&roots)).unwrap();
        let fake = Fake::on(&roots, vec![answer(200, &body)]);
        let said = list(&roots);
        let text = refused(&said);
        assert!(
            text.starts_with("the server answered the list with an answer that does not read"),
            "{text}"
        );
        assert!(!text.contains(MARKER), "{text}");
        drop(fake.finish());
    }
}
