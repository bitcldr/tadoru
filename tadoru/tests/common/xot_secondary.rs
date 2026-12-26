//! The secondary side of the tests of zone transfers over TLS and QUIC through the built binary: a
//! second server, S, whose secondary zones take their copies from a primary of `common/xot.rs`
//! over `tls://` and `quic://` entries, with the trust store that the test names, the requests of
//! its socket, and the store of its client identity. A file under `common/`, which has a `mod.rs`,
//! so cargo builds no test target from it. A test file takes it with
//! `#[path = "common/xot_secondary.rs"] mod xot_secondary;`, beside `mod common;`, `mod witness;`
//! and the module `xot`.
#![allow(dead_code)]

use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use crate::common;
use crate::witness::BINARY;

/// The outer bound of each wait for S. It only stops a test that hangs.
pub const LIMIT: Duration = Duration::from_secs(60);

/// A secondary server of a test: its data directory, where it listens, and its process while it
/// runs. Each start logs to `run-<n>.log` of the directory.
pub struct Secondary {
    pub dir: tempfile::TempDir,
    pub listen: SocketAddr,
    process: Option<Child>,
    run: usize,
}

impl Drop for Secondary {
    fn drop(&mut self) {
        if let Some(mut process) = self.process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }
}

impl Secondary {
    /// A data directory with a `node.toml` that listens on a port of its own, and no zone.
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("config/zones")).expect("the config root");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
        let listen = SocketAddr::from(([127, 0, 0, 1], common::port()));
        std::fs::write(
            dir.path().join("config/node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml");
        Self {
            dir,
            listen,
            process: None,
            run: 0,
        }
    }

    /// Write `text` as the `zone.toml` of the zone `id`, with the server stopped.
    pub fn zone(&self, id: &str, text: &str) {
        let zone = self.dir.path().join("config/zones").join(id);
        std::fs::create_dir_all(&zone).expect("the zone directory");
        std::fs::write(zone.join("zone.toml"), text).expect("zone.toml");
    }

    pub fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// The store of the client identity of S.
    pub fn store(&self) -> PathBuf {
        self.state().join("pki/transfer-client")
    }

    /// Start S with the variables `env`, and wait until its socket answers.
    pub fn start(&mut self, env: &[(&str, &Path)]) {
        self.spawn(env);
        let socket = self.dir.path().join("run/api.sock");
        let began = Instant::now();
        loop {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                return;
            }
            let ended = self
                .process
                .as_mut()
                .and_then(|process| process.try_wait().expect("a status"));
            assert!(ended.is_none(), "S ended at its start:\n{}", self.log());
            assert!(began.elapsed() < LIMIT, "S did not start:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Start S with the variables `env`, and wait for nothing.
    pub fn spawn(&mut self, env: &[(&str, &Path)]) {
        assert!(self.process.is_none(), "S runs already");
        self.run += 1;
        let log = std::fs::File::create(self.log_path()).expect("a log file");
        let errors = log.try_clone().expect("the log file again");
        // Through bash, which closes each descriptor above 2 before it runs the server, so the
        // server holds no descriptor of the test, such as the lock of the test runs that the
        // runner gave it: a server that hangs then holds no lock of the machine.
        let mut command = Command::new("bash");
        command
            .arg("-c")
            .arg(
                "for fd in /proc/$$/fd/*; do fd=${fd##*/}; [ \"$fd\" -gt 2 ] && \
                 eval \"exec $fd>&-\"; done; exec \"$0\" \"$@\"",
            )
            .arg(BINARY)
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.dir.path().join("run"))
            .env("TADORU_LOG", "info")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(log)
            .stderr(errors);
        for (name, value) in env {
            command.env(name, value);
        }
        self.process = Some(command.spawn().expect("S starts"));
    }

    /// Send SIGTERM to S.
    pub fn signal(&self) {
        let process = self.process.as_ref().expect("S runs");
        let sent = Command::new("kill")
            .arg("-TERM")
            .arg(process.id().to_string())
            .status()
            .expect("kill runs");
        assert!(sent.success(), "SIGTERM was not sent");
    }

    /// Whether S still runs.
    pub fn runs(&mut self) -> bool {
        self.process
            .as_mut()
            .is_some_and(|process| process.try_wait().expect("a status").is_none())
    }

    /// Wait for S to end, within [`LIMIT`], and give how it ended.
    /// The process stays in `self` until it ended, so a wait that runs out, or a test that
    /// panics, leaves it to the drop, which kills it.
    pub fn ended(&mut self) -> ExitStatus {
        let began = Instant::now();
        loop {
            let process = self.process.as_mut().expect("S runs");
            if let Some(status) = process.try_wait().expect("a status") {
                self.process = None;
                return status;
            }
            if began.elapsed() >= LIMIT {
                let _ = process.kill();
                let _ = process.wait();
                self.process = None;
                panic!("S did not end, and the test killed it:\n{}", self.log());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Stop S as a supervisor does, and check that it ended well.
    pub fn stop(&mut self) {
        self.signal();
        let status = self.ended();
        assert!(status.success(), "S ended with {status}:\n{}", self.log());
    }

    fn log_path(&self) -> PathBuf {
        self.dir.path().join(format!("run-{}.log", self.run))
    }

    /// What the run of S logged, with the colours of a terminal taken out.
    pub fn log(&self) -> String {
        let text = std::fs::read_to_string(self.log_path()).unwrap_or_default();
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(one) = chars.next() {
            match one {
                '\u{1b}' => drop(chars.by_ref().find(|&mark| mark == 'm')),
                _ => out.push(one),
            }
        }
        out
    }

    /// One request of `method` to `path` on the socket of S, with the word of the kernel and no
    /// credential, and its status and body.
    pub fn request(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        request_at(self.dir.path(), method, path, body)
    }

    /// The pin of the client identity of S, as `GET /api/node/transfer-identity` gives it.
    pub fn pin(&self) -> String {
        let (status, body) = self.request("GET", "/api/node/transfer-identity", "");
        assert_eq!(status, 200, "{body}");
        let read: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        read["public_key_sha256"]
            .as_str()
            .expect("a pin")
            .to_owned()
    }

    /// The read of the zone `id` of S.
    pub fn zone_read(&self, id: &str) -> serde_json::Value {
        let (status, body) = self.request("GET", &format!("/api/zones/{id}"), "");
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).expect("JSON")
    }

    /// The detail of the last try of the zone `id`, where one ended.
    pub fn last_try(&self, id: &str) -> Option<String> {
        self.zone_read(id)["secondary"]["last_try"]["detail"]
            .as_str()
            .map(str::to_owned)
    }

    /// The entry `transfer_identity` of the health of S.
    pub fn health_identity(&self) -> serde_json::Value {
        let (status, body) = self.request("GET", "/api/health", "");
        assert_eq!(status, 200, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        health["transfer_identity"].clone()
    }

    /// The serial that S answers for the zone of `apex`, in the form of the wire.
    pub fn serial(&self, apex: &[u8]) -> Option<u32> {
        crate::witness::soa_of(&self.listen.to_string(), apex).1
    }

    /// Wait until `check` holds, within `wait`, and fail with `what` and the log where it does not.
    pub fn eventually(&self, what: &str, wait: Duration, check: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + wait;
        while !check(self) {
            assert!(
                Instant::now() < deadline,
                "{what}, not within {wait:?}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Whether a lock of `owner.lock` with no wait would fail now: a server holds it.
    pub fn owner_held(&self) -> bool {
        let file = std::fs::File::open(self.state().join("owner.lock")).expect("owner.lock");
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                false
            }
            Err(_) => true,
        }
    }
}

/// The apex `name` in the form of the wire.
pub fn wire(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        wire.push(u8::try_from(label.len()).expect("a short label"));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// The `zone.toml` of the secondary `name` that asks `entries`, with `more` after them.
pub fn secondary(name: &str, entries: &[String], more: &str) -> String {
    let list: Vec<String> = entries.iter().map(|entry| format!("\"{entry}\"")).collect();
    format!(
        "name = \"{name}\"\nkind = \"secondary\"\nprimaries = [{}]\n{more}",
        list.join(", ")
    )
}

/// Wait until `path` exists, within [`LIMIT`].
pub fn appears(path: &Path, what: &str) {
    let began = Instant::now();
    while !path.exists() {
        assert!(began.elapsed() < LIMIT, "{what} did not come");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A relay of TCP on loopback in front of a primary: it passes each connection on, and on the
/// first one it holds what the primary sends once `hold_after` octets went to S, until the test
/// lets it go.
pub struct TcpRelay {
    pub port: u16,
    state: std::sync::Arc<Relayed>,
}

/// What a relay shares with its threads.
#[derive(Default)]
struct Relayed {
    /// Each octet that S sent, in the order of the connections.
    sent: std::sync::Mutex<Vec<u8>>,
    /// When S sent its last octet.
    last_sent: std::sync::Mutex<Option<Instant>>,
    connections: std::sync::atomic::AtomicUsize,
    held: std::sync::atomic::AtomicBool,
    released: std::sync::atomic::AtomicBool,
    stopped: std::sync::atomic::AtomicBool,
}

impl TcpRelay {
    /// A relay to `target` that holds its first connection after `hold_after` octets toward S.
    pub fn start(target: SocketAddr, hold_after: Option<usize>) -> Self {
        use std::sync::atomic::Ordering;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port of the relay");
        let port = listener.local_addr().expect("its address").port();
        let state = std::sync::Arc::new(Relayed::default());
        let shared = std::sync::Arc::clone(&state);
        std::thread::spawn(move || {
            for client in listener.incoming() {
                if shared.stopped.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(client) = client else { continue };
                let Ok(primary) = std::net::TcpStream::connect(target) else {
                    continue;
                };
                let first = shared.connections.fetch_add(1, Ordering::SeqCst) == 0;
                let hold = hold_after.filter(|_| first);
                let (up_from, up_to) = (
                    client.try_clone().expect("the client again"),
                    primary.try_clone().expect("the primary again"),
                );
                let kept = std::sync::Arc::clone(&shared);
                std::thread::spawn(move || pass_kept(up_from, up_to, &kept));
                let state = std::sync::Arc::clone(&shared);
                std::thread::spawn(move || pass(primary, client, hold, Some(state)));
            }
        });
        Self { port, state }
    }

    /// Wait until the relay holds what the primary sends, within [`LIMIT`].
    pub fn held(&self) {
        let began = Instant::now();
        while !self.state.held.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(began.elapsed() < LIMIT, "the relay holds nothing");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Let the held connection go on.
    pub fn release(&self) {
        self.state
            .released
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Wait until S sent nothing for `quiet`, within [`LIMIT`].
    pub fn quiet(&self, quiet: Duration) {
        let began = Instant::now();
        loop {
            let last = *self.state.last_sent.lock().expect("the time");
            if last.is_none_or(|last| last.elapsed() >= quiet) {
                return;
            }
            assert!(began.elapsed() < LIMIT, "S never went quiet");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Each octet that S sent through the relay.
    pub fn sent(&self) -> Vec<u8> {
        self.state.sent.lock().expect("the octets").clone()
    }

    /// The connections that the relay took.
    pub fn connections(&self) -> usize {
        self.state
            .connections
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for TcpRelay {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        self.state.released.store(true, Ordering::SeqCst);
        self.state.stopped.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// Copy `from` to `to` until either end closes, and keep each octet in `state`.
fn pass_kept(mut from: std::net::TcpStream, mut to: std::net::TcpStream, state: &Relayed) {
    let mut buffer = [0u8; 4096];
    while let Ok(read) = from.read(&mut buffer) {
        if read == 0 {
            break;
        }
        state
            .sent
            .lock()
            .expect("the octets")
            .extend_from_slice(&buffer[..read]);
        *state.last_sent.lock().expect("the time") = Some(Instant::now());
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
}

/// Copy `from` to `to` until either end closes. With `hold`, stop once that many octets went, mark
/// the relay held, and go on once it is released or [`LIMIT`] passed.
fn pass(
    mut from: std::net::TcpStream,
    mut to: std::net::TcpStream,
    hold: Option<usize>,
    state: Option<std::sync::Arc<Relayed>>,
) {
    use std::sync::atomic::Ordering;
    let mut buffer = [0u8; 4096];
    let mut sent = 0usize;
    let mut hold = hold;
    while let Ok(read) = from.read(&mut buffer) {
        if read == 0 {
            break;
        }
        let mut chunk = &buffer[..read];
        if let (Some(limit), Some(state)) = (hold, state.as_ref())
            && sent + chunk.len() >= limit
        {
            let (now, later) = chunk.split_at(limit.saturating_sub(sent));
            if to.write_all(now).is_err() {
                break;
            }
            sent += now.len();
            state.held.store(true, Ordering::SeqCst);
            let began = Instant::now();
            while !state.released.load(Ordering::SeqCst) && began.elapsed() < LIMIT {
                std::thread::sleep(Duration::from_millis(10));
            }
            hold = None;
            chunk = later;
        }
        if to.write_all(chunk).is_err() {
            break;
        }
        sent += chunk.len();
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
}

/// A relay of UDP on loopback in front of the QUIC port of a primary, for one client: it passes
/// each datagram on, and from datagram `hold_after` of the primary on it keeps them back. It counts
/// the datagrams of S, and can send S the last datagram of the primary that it kept.
pub struct UdpRelay {
    pub port: u16,
    front: std::net::UdpSocket,
    state: std::sync::Arc<UdpRelayed>,
}

#[derive(Default)]
struct UdpRelayed {
    /// Each datagram that S sent.
    datagrams: std::sync::Mutex<Vec<Vec<u8>>>,
    client: std::sync::Mutex<Option<SocketAddr>>,
    from_client: std::sync::atomic::AtomicUsize,
    last_from_client: std::sync::Mutex<Option<Instant>>,
    passed: std::sync::atomic::AtomicUsize,
    kept: std::sync::Mutex<Vec<Vec<u8>>>,
    stopped: std::sync::atomic::AtomicBool,
}

impl UdpRelay {
    /// A relay to `target` that keeps back the datagrams of the primary from `hold_after` on.
    pub fn start(target: SocketAddr, hold_after: usize) -> Self {
        use std::sync::atomic::Ordering;
        let front = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port of the relay");
        let port = front.local_addr().expect("its address").port();
        let back = std::net::UdpSocket::bind("127.0.0.1:0").expect("a back port of the relay");
        back.connect(target).expect("the primary");
        for socket in [&front, &back] {
            socket
                .set_read_timeout(Some(Duration::from_millis(100)))
                .expect("a read timeout");
        }
        let state = std::sync::Arc::new(UdpRelayed::default());
        let (up, up_back, up_state) = (
            front.try_clone().expect("the front again"),
            back.try_clone().expect("the back again"),
            std::sync::Arc::clone(&state),
        );
        std::thread::spawn(move || {
            let mut buffer = [0u8; 65536];
            while !up_state.stopped.load(Ordering::SeqCst) {
                let Ok((read, source)) = up.recv_from(&mut buffer) else {
                    continue;
                };
                *up_state.client.lock().expect("the client") = Some(source);
                up_state
                    .datagrams
                    .lock()
                    .expect("the datagrams")
                    .push(buffer[..read].to_vec());
                up_state.from_client.fetch_add(1, Ordering::SeqCst);
                *up_state.last_from_client.lock().expect("the time") = Some(Instant::now());
                let _ = up_back.send(&buffer[..read]);
            }
        });
        let (down, down_state) = (
            front.try_clone().expect("the front again"),
            std::sync::Arc::clone(&state),
        );
        std::thread::spawn(move || {
            let mut buffer = [0u8; 65536];
            while !down_state.stopped.load(Ordering::SeqCst) {
                let Ok(read) = back.recv(&mut buffer) else {
                    continue;
                };
                let client = *down_state.client.lock().expect("the client");
                match (
                    down_state.passed.load(Ordering::SeqCst) < hold_after,
                    client,
                ) {
                    (true, Some(client)) => {
                        down_state.passed.fetch_add(1, Ordering::SeqCst);
                        let _ = down.send_to(&buffer[..read], client);
                    }
                    _ => down_state
                        .kept
                        .lock()
                        .expect("the kept datagrams")
                        .push(buffer[..read].to_vec()),
                }
            }
        });
        Self { port, front, state }
    }

    /// Wait until the relay keeps a datagram of the primary back, within [`LIMIT`].
    pub fn held(&self) {
        let began = Instant::now();
        while self
            .state
            .kept
            .lock()
            .expect("the kept datagrams")
            .is_empty()
        {
            assert!(began.elapsed() < LIMIT, "the relay keeps nothing back");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Wait until S sent nothing for `quiet`, within [`LIMIT`].
    pub fn quiet(&self, quiet: Duration) {
        let began = Instant::now();
        loop {
            let last = *self.state.last_from_client.lock().expect("the time");
            if last.is_none_or(|last| last.elapsed() >= quiet) {
                return;
            }
            assert!(began.elapsed() < LIMIT, "S never went quiet");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Each datagram that S sent.
    pub fn datagrams(&self) -> Vec<Vec<u8>> {
        self.state.datagrams.lock().expect("the datagrams").clone()
    }

    /// The datagrams that S sent so far.
    pub fn client_datagrams(&self) -> usize {
        self.state
            .from_client
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Send S the last datagram of the primary that the relay kept back, from the port of the
    /// relay, as the primary would.
    pub fn send_kept(&self) {
        let datagram = self
            .state
            .kept
            .lock()
            .expect("the kept datagrams")
            .last()
            .cloned()
            .expect("a datagram kept back");
        let client = self
            .state
            .client
            .lock()
            .expect("the client")
            .expect("a client");
        self.front
            .send_to(&datagram, client)
            .expect("the datagram goes");
    }
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        self.state
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The body of a request, sent to the socket of the server under `dir`, as the server's own user
/// with no credential: its status and body.
pub fn request_at(dir: &Path, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = std::os::unix::net::UnixStream::connect(dir.join("run/api.sock"))
        .expect("the socket answers");
    stream
        .set_read_timeout(Some(LIMIT))
        .expect("a read timeout");
    write!(
        stream,
        "{method} {path} HTTP/1.0\r\nHost: localhost\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("the request goes");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).expect("the answer reads");
    let answer = String::from_utf8(answer).expect("an answer in UTF-8");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    (status, body.to_owned())
}

/// Run `tadoru <words>` on the roots of `dir`, and give whether it worked and what it said.
pub fn command_at(dir: &Path, words: &[&str]) -> (bool, String) {
    let output = Command::new(BINARY)
        .args(words)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .output()
        .expect("the command runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), said)
}

/// Whether `octets` hold `name` in the form of the wire, in any case.
pub fn shows(octets: &[u8], name: &str) -> bool {
    let wire = wire(name);
    octets
        .windows(wire.len())
        .any(|window| window.eq_ignore_ascii_case(&wire))
}

/// A trap of the other protocol on a port of loopback: a socket of UDP on the port of a relay of
/// TCP, or a listener of TCP on the port of a relay of UDP. It counts what reached it.
pub enum Trap {
    Udp(std::net::UdpSocket),
    Tcp(std::net::TcpListener),
}

impl Trap {
    /// A relay of TCP that `start` gives, with a socket of UDP on its port.
    pub fn udp(start: impl Fn() -> TcpRelay) -> (TcpRelay, Self) {
        Self::beside(start, |relay| {
            let socket = std::net::UdpSocket::bind(("127.0.0.1", relay.port))?;
            socket.set_nonblocking(true)?;
            Ok(Self::Udp(socket))
        })
    }

    /// A relay of UDP that `start` gives, with a listener of TCP on its port.
    pub fn tcp(start: impl Fn() -> UdpRelay) -> (UdpRelay, Self) {
        Self::beside(start, |relay| {
            let listener = std::net::TcpListener::bind(("127.0.0.1", relay.port))?;
            listener.set_nonblocking(true)?;
            Ok(Self::Tcp(listener))
        })
    }

    /// The system gives a relay a port that is free for its own protocol alone. Another test can hold
    /// it for the other one, and then a new relay gets a new port.
    fn beside<R>(start: impl Fn() -> R, trap: impl Fn(&R) -> std::io::Result<Self>) -> (R, Self) {
        for _ in 0..50 {
            let relay = start();
            match trap(&relay) {
                Ok(trap) => return (relay, trap),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("a trap: {error}"),
            }
        }
        panic!("no port of loopback is free for both protocols");
    }

    /// Whether anything reached the trap.
    pub fn sprung(&self) -> bool {
        match self {
            Self::Udp(socket) => socket.recv_from(&mut [0u8; 64]).is_ok(),
            Self::Tcp(listener) => listener.accept().is_ok(),
        }
    }
}
