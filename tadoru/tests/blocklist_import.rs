//! `tadoru blocklist import` against a server that is running, and with none (11.02 task 27).
//!
//! The built binary runs as the server and as the command. One test puts a relay of its own in
//! front of the socket of the server, which drops the answer of the first import after the server
//! wrote it, so the command sends the import again with its key. With a restart of the server over
//! the same roots between the two tries, the ledger of the server still gives the first answer
//! (decision 674, review IC-P-002).

// A test panics where a program would answer, and the message says which step failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// Three names to block.
const NAMES: &str =
    "# from the old server\nads.example.com\n0.0.0.0 tracker.example.net\nclicks.example.org\n";

/// A server this test started, stopped when the test ends.
struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// A config root with a node file that keeps the server off anybody's ports.
fn config_root(dir: &Path) -> PathBuf {
    let config = dir.join("config");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    let node = format!(
        "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\n",
        port()
    );
    std::fs::write(config.join("node.toml"), node).expect("node.toml can be written");
    config
}

/// Start the server on `dir` with its socket in `runtime`, and wait up to 20 seconds for it.
fn start(dir: &Path, runtime: &Path) -> Server {
    std::fs::create_dir_all(runtime).expect("the runtime root can be made");
    let process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let server = Server { process };
    let socket = runtime.join("api.sock");
    for _ in 0..400 {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return server;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the server did not answer on {}", socket.display());
}

/// The command with these arguments against these roots, with `input` on standard input.
fn command(dir: &Path, runtime: &Path, arguments: &[&str], input: &[u8]) -> Child {
    let mut child = Command::new(BINARY)
        .args(arguments)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the command runs");
    let mut stdin = child.stdin.take().expect("standard input");
    stdin.write_all(input).expect("the input goes");
    drop(stdin);
    child
}

/// The output of `child`, within `limit`.
fn finished(child: Child, limit: Duration) -> Output {
    let (sender, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(child.wait_with_output());
    });
    outcome
        .recv_timeout(limit)
        .expect("the command ends in time")
        .expect("the command's output")
}

/// Run the command and give its exit code, its standard output and its standard error.
fn run(dir: &Path, runtime: &Path, arguments: &[&str], input: &[u8]) -> (i32, String, String) {
    let output = finished(
        command(dir, runtime, arguments, input),
        Duration::from_secs(200),
    );
    (
        output.status.code().expect("an exit code"),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// `GET /api/blocking` over the socket in `runtime`: the revision of its tag and the text.
fn blocking(runtime: &Path) -> (u64, String) {
    let mut stream = std::os::unix::net::UnixStream::connect(runtime.join("api.sock"))
        .expect("the socket answers");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a deadline");
    write!(
        stream,
        "GET /api/blocking HTTP/1.0\r\nHost: localhost\r\nAccept: text/plain\r\n\r\n"
    )
    .expect("the request goes");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    assert!(
        head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200"),
        "{head}"
    );
    let tag = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("etag")
                .then(|| value.trim().trim_matches('"').to_owned())
        })
        .expect("a tag");
    let revision = tag
        .split('.')
        .next()
        .and_then(|revision| revision.parse().ok())
        .expect("a revision in the tag");
    (revision, body.to_owned())
}

/// An import of names, a keyed import that adds nothing, an import of standard input, a pattern
/// rule, and a bad line, against a running server. Each lands as its revision, or is refused with
/// the words of the path with no server and no revision.
#[test]
fn an_import_lands_while_the_server_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    config_root(dir.path());
    let runtime = dir.path().join("run");
    let _server = start(dir.path(), &runtime);
    let file = dir.path().join("names.txt");
    std::fs::write(&file, NAMES).expect("the file of names");
    let file = file.to_str().expect("a path of text");
    let (before, _) = blocking(&runtime);

    let (code, out, err) = run(
        dir.path(),
        &runtime,
        &["blocklist", "import", "block", file],
        b"",
    );
    assert_eq!(code, 0, "{out}{err}");
    let first = before + 1;
    assert_eq!(
        out,
        format!("revision {first}: 3 names added to the block list\n"),
        "{err}"
    );
    let (revision, text) = blocking(&runtime);
    assert_eq!(revision, first);
    for name in [
        "ads.example.com",
        "tracker.example.net",
        "clicks.example.org",
    ] {
        assert!(text.contains(name), "{text}");
    }

    let (code, out, err) = run(
        dir.path(),
        &runtime,
        &["blocklist", "import", "block", file],
        b"",
    );
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        out,
        format!(
            "revision {} records this import: every one of the 3 names were already in the block \
             list, so the entries did not change\n",
            first + 1
        )
    );

    let (code, out, err) = run(
        dir.path(),
        &runtime,
        &["blocklist", "import", "allow", "-"],
        b"shop.example.com\n",
    );
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        out,
        format!("revision {}: 1 name added to the allow list\n", first + 2)
    );

    let rules = dir.path().join("rules.list");
    std::fs::write(&rules, "^ads[0-9]+\\.example\\.net$;reply=NXDOMAIN\n").expect("the rules");
    let (code, out, err) = run(
        dir.path(),
        &runtime,
        &[
            "blocklist",
            "import",
            "regex",
            rules.to_str().expect("a path of text"),
        ],
        b"",
    );
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        out,
        format!(
            "revision {}: 1 rule added to the pattern rules\n",
            first + 3
        )
    );

    let bad = dir.path().join("bad.txt");
    std::fs::write(&bad, "ok.example.com\nthis is not a name\n").expect("the bad file");
    let bad = bad.to_str().expect("a path of text");
    let (code, out, err) = run(
        dir.path(),
        &runtime,
        &["blocklist", "import", "block", bad],
        b"",
    );
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.is_empty(), "{out}");
    assert!(
        err.starts_with(&format!("tadoru blocklist: {bad} line 2 ")),
        "{err}"
    );
    assert_eq!(
        blocking(&runtime).0,
        first + 3,
        "the bad file made no revision"
    );
}

/// Which answers of an import the relay drops.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Drops {
    /// The answer of the first `POST`, after which the relay waits for `go`.
    FirstPost,
    /// The answer of every `POST`.
    EveryPost,
}

/// A relay of the test, which ends when it is dropped.
struct Relay {
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// How long each read, write and connect of the relay may take.
const RELAY_WAIT: Duration = Duration::from_secs(10);

/// A connect of the relay to the socket of the server.
type Connect = fn(PathBuf) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<UnixStream>>>>;

/// The connect of the relay: a connect that does not block, as a blocking stream once it is made.
fn connected(
    path: PathBuf,
) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<UnixStream>>>> {
    Box::pin(async move { tokio::net::UnixStream::connect(path).await?.into_std() })
}

/// The socket at `path` by `connect`, within [`RELAY_WAIT`], or none. The connect is dropped, and
/// so cancelled, at the deadline or at `stopped` (review IC-K-002).
fn connect_within(
    runtime: &tokio::runtime::Runtime,
    connect: Connect,
    path: PathBuf,
    stopped: &AtomicBool,
) -> Option<UnixStream> {
    runtime.block_on(async {
        let mut connecting = connect(path);
        let deadline = tokio::time::Instant::now() + RELAY_WAIT;
        while tokio::time::Instant::now() < deadline && !stopped.load(Ordering::SeqCst) {
            if let Ok(made) = tokio::time::timeout(Duration::from_millis(50), &mut connecting).await
            {
                let stream = made.ok()?;
                stream.set_nonblocking(false).ok()?;
                return Some(stream);
            }
        }
        None
    })
}

/// A relay on `front` that passes each request to the socket in `back`, and drops the answers that
/// `drops` names after reading them whole, so the server has written them. It says so on `dropped`
/// each time. With [`Drops::FirstPost`] it then waits for `go`, or for its stop, before the next
/// request. Each read, write and connect has a deadline, and the worker ends within a few
/// milliseconds of its stop where it waits for a connection (review IC-X-003).
fn relay(
    front: &Path,
    back: PathBuf,
    drops: Drops,
    dropped: std::sync::mpsc::Sender<()>,
    go: std::sync::mpsc::Receiver<()>,
) -> Relay {
    relay_by(front, back, drops, dropped, go, connected)
}

/// [`relay`], with `connect` as its connect to the server.
fn relay_by(
    front: &Path,
    back: PathBuf,
    drops: Drops,
    dropped: std::sync::mpsc::Sender<()>,
    go: std::sync::mpsc::Receiver<()>,
    connect: Connect,
) -> Relay {
    std::fs::create_dir_all(front).expect("the runtime root of the relay");
    let listener =
        std::os::unix::net::UnixListener::bind(front.join("api.sock")).expect("the relay listens");
    listener
        .set_nonblocking(true)
        .expect("a listener that polls");
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let worker = std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let mut posts = 0;
        while !stopped.load(Ordering::SeqCst) {
            let mut client = match listener.accept() {
                Ok((client, _)) => client,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => return,
            };
            let _ = client.set_nonblocking(false);
            let _ = client.set_read_timeout(Some(RELAY_WAIT));
            let _ = client.set_write_timeout(Some(RELAY_WAIT));
            let Some(request) = request_of(&mut client) else {
                continue;
            };
            // The server closes the connection after its answer, so the answer is read to its end.
            let request = match request.windows(2).position(|two| two == b"\r\n") {
                Some(end) => [
                    &request[..end + 2],
                    b"Connection: close\r\n".as_slice(),
                    &request[end + 2..],
                ]
                .concat(),
                None => continue,
            };
            let Some(mut server) =
                connect_within(&runtime, connect, back.join("api.sock"), &stopped)
            else {
                continue;
            };
            let _ = server.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = server.set_write_timeout(Some(RELAY_WAIT));
            if server.write_all(&request).is_err() {
                continue;
            }
            let mut answer = Vec::new();
            let _ = server.read_to_end(&mut answer);
            if request.starts_with(b"POST ") {
                posts += 1;
                if drops == Drops::EveryPost {
                    let _ = dropped.send(());
                    continue;
                }
                if posts == 1 {
                    let _ = dropped.send(());
                    let waited = std::time::Instant::now();
                    while !stopped.load(Ordering::SeqCst)
                        && waited.elapsed() < Duration::from_secs(120)
                        && go.recv_timeout(Duration::from_millis(50)).is_err()
                    {}
                    continue;
                }
            }
            let _ = client.write_all(&answer);
        }
    });
    Relay {
        stop,
        worker: Some(worker),
    }
}

/// A request of the test through the relay on `front`, written whole. The answer is not read.
fn post_through(front: &Path) -> UnixStream {
    let mut client = UnixStream::connect(front.join("api.sock")).expect("the relay listens");
    client
        .write_all(b"POST /api/blocking/import?into=block HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nok")
        .expect("the request goes");
    client
}

/// `guard`, dropped on a thread of its own, ends within 5 seconds.
fn ends_in_time(guard: Relay) {
    let (ended, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(guard);
        let _ = ended.send(());
    });
    outcome
        .recv_timeout(Duration::from_secs(5))
        .expect("the relay ends");
}

/// A relay that dropped the answer of a `POST` and waits for `go` ends when it is dropped, with no
/// `go` (review IC-K-003). Break: wait for `go` alone, and the drop waits 120 seconds.
#[test]
fn a_relay_that_waits_for_go_ends_when_it_is_dropped() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let back = dir.path().join("back");
    std::fs::create_dir_all(&back).expect("the directory of the server");
    let server = std::os::unix::net::UnixListener::bind(back.join("api.sock")).expect("a server");
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = server.accept() {
            let _ = stream.set_read_timeout(Some(RELAY_WAIT));
            let _ = request_of(&mut stream);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let front = dir.path().join("relay");
    let (dropped, seen) = std::sync::mpsc::channel();
    let (_go, waits) = std::sync::mpsc::channel();
    let guard = relay(&front, back, Drops::FirstPost, dropped, waits);
    let _client = post_through(&front);
    seen.recv_timeout(Duration::from_secs(30))
        .expect("the relay dropped the answer");
    ends_in_time(guard);
}

/// A relay whose connect to the server never ends stops it and ends when it is dropped (review
/// IC-K-002). Break: wait for the connect alone, and the drop waits 10 seconds.
#[test]
fn a_relay_whose_connect_waits_ends_when_it_is_dropped() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let front = dir.path().join("relay");
    let (dropped, _) = std::sync::mpsc::channel();
    let (_go, waits) = std::sync::mpsc::channel();
    let guard = relay_by(
        &front,
        dir.path().join("nowhere"),
        Drops::FirstPost,
        dropped,
        waits,
        never,
    );
    let _client = post_through(&front);
    let asked = std::time::Instant::now();
    while !CONNECTING.load(Ordering::SeqCst) {
        assert!(
            asked.elapsed() < Duration::from_secs(30),
            "the relay never connected"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    ends_in_time(guard);
}

/// Whether the relay of the test above began its connect.
static CONNECTING: AtomicBool = AtomicBool::new(false);

/// A connect that never ends, and says that it began.
fn never(_: PathBuf) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<UnixStream>>>> {
    CONNECTING.store(true, Ordering::SeqCst);
    Box::pin(std::future::pending())
}

/// The bytes of one request on `stream`, to the end of its head and its declared length.
fn request_of(stream: &mut std::os::unix::net::UnixStream) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
        let Some(end) = bytes.windows(4).position(|four| four == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|length| length.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if bytes.len() >= end + 4 + length {
            return Some(bytes);
        }
    }
}

/// An import whose answer is lost is sent again with its key, and gets the first answer: one
/// revision, and the words of a repeat. With `restart`, the server stops hard and starts again over
/// the same roots between the two tries, and its ledger still holds the key.
fn a_lost_answer_gets_the_first_answer(restart: bool) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    config_root(dir.path());
    let back = dir.path().join("run");
    let front = dir.path().join("relay");
    let mut server = start(dir.path(), &back);
    let (before, _) = blocking(&back);
    let (dropped_sender, dropped) = std::sync::mpsc::channel();
    let (go, go_receiver) = std::sync::mpsc::channel();
    let relayed = relay(
        &front,
        back.clone(),
        Drops::FirstPost,
        dropped_sender,
        go_receiver,
    );
    let file = dir.path().join("names.txt");
    std::fs::write(&file, NAMES).expect("the file of names");
    let child = command(
        dir.path(),
        &front,
        &[
            "blocklist",
            "import",
            "block",
            file.to_str().expect("a path of text"),
        ],
        b"",
    );
    dropped
        .recv_timeout(Duration::from_secs(60))
        .expect("the first import reaches the server");
    if restart {
        drop(server);
        server = start(dir.path(), &back);
    }
    go.send(()).expect("the relay waits");
    let output = finished(child, Duration::from_secs(200));
    let (out, err) = (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    );
    assert_eq!(output.status.code(), Some(0), "{out}{err}");
    assert_eq!(
        out,
        format!(
            "revision {}: a try of this run whose answer was lost made it, and the server keeps \
             no count of what it added. The file holds 3 names\n",
            before + 1
        ),
        "{err}"
    );
    assert!(
        err.contains(
            "Sending it again with the same key, which answers what a try that landed got"
        ),
        "{err}"
    );
    let (revision, text) = blocking(&back);
    assert_eq!(revision, before + 1, "one revision");
    assert!(text.contains("tracker.example.net"), "{text}");
    drop(relayed);
    drop(server);
}

/// A run whose answers are all lost ends with the command to run again, which names each root of
/// the run as an absolute path. The run gives its roots relative to its directory. The printed
/// command, run with the server stopped from another directory that holds an installation of the
/// same relative name, takes the path with no server over the first roots, finds the names that
/// the first try landed, and changes nothing in the other directory (reviews IC-X-001, IC-A-001 and
/// IC-K-001).
#[test]
fn the_command_to_run_again_reaches_the_same_installation() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let here = dir.path().canonicalize().expect("the directory of the run");
    let data = here.join("one");
    let config = config_root(&data);
    let back = here.join("run");
    let front = here.join("relay");
    let server = start(&data, &back);
    let (before, _) = blocking(&back);
    let (dropped, _seen) = std::sync::mpsc::channel();
    let (_go, waits) = std::sync::mpsc::channel();
    let relayed = relay(&front, back.clone(), Drops::EveryPost, dropped, waits);
    std::fs::write(here.join("names.txt"), NAMES).expect("the file of names");
    let output = finished(
        Command::new(BINARY)
            .args(["blocklist", "import", "block", "names.txt"])
            .args(["--data-dir", "one", "--runtime-dir", "relay"])
            .current_dir(&here)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the command runs"),
        Duration::from_secs(200),
    );
    let err = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(err.contains("A try of this run can have landed"), "{err}");
    let again = err
        .split_once("Running `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(again, _)| again.to_owned())
        .expect("the command to run again");
    assert_eq!(
        again,
        format!(
            "tadoru --config-dir {} --state-dir {} --runtime-dir {} blocklist import block {}",
            config.display(),
            data.join("state").display(),
            front.display(),
            here.join("names.txt").display()
        )
    );
    assert_eq!(blocking(&back).0, before + 1, "the first try landed once");
    drop(relayed);
    drop(server);

    // Another directory with an installation of the same relative name, which the run again must
    // not touch.
    let elsewhere = tempfile::tempdir().expect("another directory");
    let decoy = config_root(&elsewhere.path().join("one"));
    let words: Vec<&str> = again.split_whitespace().skip(1).collect();
    let output = finished(
        Command::new(BINARY)
            .args(&words)
            .current_dir(elsewhere.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the command runs"),
        Duration::from_secs(200),
    );
    let (out, err) = (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    );
    assert_eq!(output.status.code(), Some(0), "{out}{err}");
    assert_eq!(
        out,
        "every one of the 3 were already in the block list, so nothing changed\n"
    );
    let written = std::fs::read_to_string(config.join("blocking.toml")).expect("blocking.toml");
    assert!(written.contains("clicks.example.org"), "{written}");
    assert!(
        !decoy.join("blocking.toml").exists(),
        "the other config root is as it was"
    );
    assert!(
        !elsewhere.path().join("one").join("state").exists(),
        "the other state root was never made"
    );
}

#[test]
fn a_lost_answer_gets_the_first_answer_from_the_same_server() {
    a_lost_answer_gets_the_first_answer(false);
}

#[test]
fn a_lost_answer_gets_the_first_answer_after_a_restart_over_the_same_roots() {
    a_lost_answer_gets_the_first_answer(true);
}

/// With no server, the import takes the state root and writes the revision itself, into the
/// config root of the flags. The server ran once and stopped hard, so its socket is still there
/// with nobody on it.
#[test]
fn an_import_with_no_server_lands_offline() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = config_root(dir.path());
    let runtime = dir.path().join("run");
    drop(start(dir.path(), &runtime));
    assert!(runtime.join("api.sock").exists(), "the socket stays");
    let file = dir.path().join("names.txt");
    std::fs::write(&file, NAMES).expect("the file of names");
    let file = file.to_str().expect("a path of text");
    let (code, out, err) = run(
        dir.path(),
        &runtime,
        &["blocklist", "import", "block", file],
        b"",
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.starts_with("revision ") && out.ends_with(": 3 names added to the block list\n"),
        "{out}"
    );
    let written = std::fs::read_to_string(config.join("blocking.toml")).expect("blocking.toml");
    assert!(written.contains("clicks.example.org"), "{written}");
    let (code, out, _) = run(
        dir.path(),
        &runtime,
        &["blocklist", "import", "block", file],
        b"",
    );
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "every one of the 3 were already in the block list, so nothing changed\n"
    );
}
