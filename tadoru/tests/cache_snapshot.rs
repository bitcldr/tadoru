//! The cache snapshot through the built binary: a stop writes it, and the next start answers from
//! it (`06-advanced-cache/03-persistent-cache.md`).
//!
//! The upstream is a socket this test owns, so the test counts every question that reaches it. A
//! second start that answers with no new question there answered from the file.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{BufRead as _, BufReader};
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// How long a start may take to answer on its socket, and to log the load of the snapshot.
///
/// A debug build answers in about a second, even beside the other test binaries of a full
/// `cargo test`. The wait is longer than that by far, and a start that answers sooner ends it
/// sooner. A server that ends before it answers fails the test at once, with what it logged.
const START_WAIT: Duration = Duration::from_secs(30);

/// The name this test asks for, as it goes on the wire.
const NAME: &[u8] = b"\x04warm\x07example\x03com\x00";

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

/// An upstream that answers every A question with one address and a TTL of an hour, and counts
/// the questions for `NAME`.
struct Upstream {
    address: String,
    asked: Arc<AtomicUsize>,
    done: Arc<AtomicBool>,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
    }
}

fn upstream() -> Upstream {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("the upstream binds");
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("a read timeout");
    let address = socket.local_addr().expect("an address").to_string();
    let asked = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let (counted, finished) = (Arc::clone(&asked), Arc::clone(&done));
    std::thread::spawn(move || {
        let mut query = [0u8; 1500];
        while !finished.load(Ordering::SeqCst) {
            let Ok((read, from)) = socket.recv_from(&mut query) else {
                continue;
            };
            if let Some(reply) = answer(&query[..read]) {
                if query[12..].len() >= NAME.len()
                    && query[12..12 + NAME.len()].eq_ignore_ascii_case(NAME)
                {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                let _ = socket.send_to(&reply, from);
            }
        }
    });
    Upstream {
        address,
        asked,
        done,
    }
}

/// A reply to `query`: its question copied as it came, and one A record behind a pointer to it.
fn answer(query: &[u8]) -> Option<Vec<u8>> {
    let mut end = 12;
    loop {
        let length = usize::from(*query.get(end)?);
        end += 1 + length;
        if length == 0 {
            break;
        }
    }
    let question = query.get(12..end + 4)?;
    let mut reply = Vec::new();
    reply.extend_from_slice(query.get(..2)?);
    reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    reply.extend_from_slice(question);
    // A pointer to the name, type A, class IN, an hour, and a public address.
    reply.extend_from_slice(&[
        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 93, 184, 216, 34,
    ]);
    Some(reply)
}

/// Start the server on these roots, and wait for its socket to answer. The receiver gets each line
/// the server logs.
fn start(dir: &Path, runtime: &Path) -> (Server, mpsc::Receiver<String>) {
    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the server starts");
    let (lines, logged) = mpsc::channel();
    for output in [
        process
            .stdout
            .take()
            .map(|out| Box::new(out) as Box<dyn std::io::Read + Send>),
        process
            .stderr
            .take()
            .map(|err| Box::new(err) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let lines = lines.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                let _ = lines.send(line);
            }
        });
    }
    let mut server = Server { process };
    let socket = runtime.join("api.sock");
    let began = Instant::now();
    while began.elapsed() < START_WAIT {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return (server, logged);
        }
        if let Some(status) = server.process.try_wait().expect("a status") {
            // The readers of its output end with it, so what it logged is all there soon.
            std::thread::sleep(Duration::from_millis(100));
            let said: Vec<String> = logged.try_iter().collect();
            panic!(
                "the server ended with {status} before it answered:\n{}",
                said.join("\n")
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let said: Vec<String> = logged.try_iter().collect();
    panic!(
        "the server did not answer on {} in {START_WAIT:?}:\n{}",
        socket.display(),
        said.join("\n")
    );
}

/// Stop the server the way a supervisor does, and wait for it to end.
fn stop(mut server: Server) -> Duration {
    let began = Instant::now();
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(server.process.id().to_string())
        .status()
        .expect("kill runs");
    assert!(sent.success(), "SIGTERM was not sent");
    while began.elapsed() < Duration::from_secs(15) {
        if server.process.try_wait().expect("a status").is_some() {
            return began.elapsed();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the server did not stop after SIGTERM");
}

/// Ask for `NAME`, and say whether an answer record came back.
fn ask(listen: &str, id: u16) -> bool {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("a read timeout");
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(NAME);
    query.extend_from_slice(&[0, 1, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let Ok((read, _)) = socket.recv_from(&mut reply) else {
        return false;
    };
    read >= 12
        && u16::from_be_bytes([reply[0], reply[1]]) == id
        && reply[3] & 0x0f == 0
        && u16::from_be_bytes([reply[6], reply[7]]) > 0
}

/// A stop writes the snapshot at mode 0600, and the next start answers from it with no question
/// to the upstream. A flush then deletes the file before it answers.
#[test]
fn a_stop_writes_the_snapshot_and_the_next_start_answers_from_it() {
    let dir = std::env::temp_dir().join(format!("tadoru-cache-snapshot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let config = dir.join("config");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    let listen = format!("127.0.0.1:{}", port());
    // No grace window, so the clock gate trusts the clock at once and the snapshot task loads and
    // writes from the start (`07-dnssec-validation/05-clock-sanity-gate.md`).
    std::fs::write(
        config.join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    let upstream = upstream();
    std::fs::write(
        config.join("server.toml"),
        // Validation off: the upstream of this test answers with no signature, and this test is
        // about the snapshot (`07-dnssec-validation/01-chain-of-trust.md`).
        format!(
            "forwarders = [\"{}\"]\ndnssec_validation = false\n",
            upstream.address
        ),
    )
    .expect("server.toml can be written");

    let (server, _) = start(&dir, &runtime);
    assert!(ask(&listen, 1), "the first start answers");
    assert_eq!(upstream.asked.load(Ordering::SeqCst), 1);
    let took = stop(server);
    assert!(took < Duration::from_secs(8), "the stop took {took:?}");

    let file = dir.join("state").join("cache").join("snapshot.bin");
    let metadata = std::fs::metadata(&file).expect("the stop wrote the snapshot");
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    let (server, logged) = start(&dir, &runtime);
    // The load runs beside the first queries, so a question asked before it ends goes upstream.
    let began = Instant::now();
    loop {
        let left = START_WAIT.saturating_sub(began.elapsed());
        let line = logged
            .recv_timeout(left)
            .expect("the second start logs its load");
        if line.contains("the cache started from its snapshot") {
            break;
        }
        assert!(!line.contains("cache starts cold"), "{line}");
    }
    assert!(ask(&listen, 2), "the second start answers");
    assert_eq!(
        upstream.asked.load(Ordering::SeqCst),
        1,
        "the second start asked the upstream again"
    );

    // A flush over the socket, as its own uid: the file is gone before the answer, and the next
    // question goes upstream again.
    let answer = flush_all(&runtime.join("api.sock"));
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(
        !file.exists(),
        "the flush answered with the snapshot still on disk"
    );
    assert!(ask(&listen, 3), "the flushed name answers again");
    assert_eq!(
        upstream.asked.load(Ordering::SeqCst),
        2,
        "the flushed name was asked upstream"
    );
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `POST /api/cache/flush` with `{"all": true}` over the API socket, and the answer's text.
fn flush_all(socket: &Path) -> String {
    use std::io::{Read as _, Write as _};
    let body = r#"{"all": true}"#;
    let mut stream = std::os::unix::net::UnixStream::connect(socket).expect("the API socket");
    write!(
        stream,
        "POST /api/cache/flush HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("the request goes out");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("an answer");
    answer
}

/// Run one `tadoru` command against these roots, and say whether it succeeded and what it said.
fn command(dir: &Path, runtime: &Path, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(BINARY)
        .args(arguments)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .output()
        .expect("the command runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), said)
}

/// `tadoru cache show` and `tadoru cache flush` against a running server, as the user it runs
/// as, and what each does with the server stopped: `show` is refused, and `flush --all` deletes the
/// snapshot on disk.
#[test]
fn the_cache_commands_reach_a_running_server_and_the_disk() {
    let dir = std::env::temp_dir().join(format!("tadoru-cache-commands-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let config = dir.join("config");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    let listen = format!("127.0.0.1:{}", port());
    // No grace window, so the clock gate trusts the clock at once and the snapshot task loads and
    // writes from the start (`07-dnssec-validation/05-clock-sanity-gate.md`).
    std::fs::write(
        config.join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    let upstream = upstream();
    std::fs::write(
        config.join("server.toml"),
        // Validation off: the upstream of this test answers with no signature, and this test is
        // about the snapshot (`07-dnssec-validation/01-chain-of-trust.md`).
        format!(
            "forwarders = [\"{}\"]\ndnssec_validation = false\n",
            upstream.address
        ),
    )
    .expect("server.toml can be written");

    let (server, _) = start(&dir, &runtime);
    assert!(ask(&listen, 1));
    let (ok, said) = command(&dir, &runtime, &["cache", "show", "warm.example.com"]);
    assert!(ok, "{said}");
    assert!(said.contains("warm.example.com. "), "{said}");
    assert!(said.contains("IN A 93.184.216.34"), "{said}");
    let (ok, said) = command(&dir, &runtime, &["cache", "show", "example.com"]);
    assert!(
        ok && said.contains("warm"),
        "the label below is listed: {said}"
    );
    let (ok, said) = command(
        &dir,
        &runtime,
        &["cache", "show", "warm.example.com", "--json"],
    );
    assert!(ok, "{said}");
    let answered: serde_json::Value = serde_json::from_str(said.trim()).expect("JSON");
    assert_eq!(answered["entries"][0]["kind"], "records");

    let (ok, said) = command(&dir, &runtime, &["cache", "flush", "warm.example.com"]);
    assert!(ok, "{said}");
    assert!(said.contains("flushed 1 names"), "{said}");
    assert!(ask(&listen, 2));
    assert_eq!(
        upstream.asked.load(Ordering::SeqCst),
        2,
        "the flushed name was asked again"
    );
    stop(server);

    let file = dir.join("state").join("cache").join("snapshot.bin");
    assert!(file.exists(), "the stop wrote the snapshot");
    let (ok, said) = command(&dir, &runtime, &["cache", "show"]);
    assert!(!ok, "a show with no server is refused: {said}");
    let (ok, said) = command(&dir, &runtime, &["cache", "flush", "warm.example.com"]);
    assert!(!ok, "a flush of a name with no server is refused: {said}");
    assert!(file.exists());
    let (ok, said) = command(&dir, &runtime, &["cache", "flush", "--all"]);
    assert!(ok, "{said}");
    assert!(
        !file.exists(),
        "flush --all with no server deletes the snapshot"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
