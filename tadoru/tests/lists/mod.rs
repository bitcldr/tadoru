//! What the exit tests of allow and block lists share: a node on the roots of a data directory, a
//! server of a binary on it, an upstream on loopback, a query for a name, and a request over the
//! socket of the API with a session. A directory with a `mod.rs`, so cargo builds no test target of
//! its own from it.
//!
//! Each test file uses a part of it, and the compiler checks each file on its own, so a helper that
//! one file leaves out is no dead code of the others.
#![allow(dead_code)]

#[path = "../common/free_locks.rs"]
mod free_locks;

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// This build.
pub const NEW: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
pub const LIMIT: Duration = Duration::from_secs(60);

/// The address that the upstream of the test answers for every name.
pub const UPSTREAM: [u8; 4] = [192, 0, 2, 7];

/// The blocked answer of the mode `zero`.
pub const ZERO: [u8; 4] = [0, 0, 0, 0];

pub const USER: &str = "alice";
pub const PASSWORD: &str = "a long enough passphrase";

/// An upstream on loopback that answers each query with one A record of [`UPSTREAM`], with a TTL
/// of one second, and its address. It runs until the test process ends.
pub fn upstream() -> String {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("an upstream socket");
    let address = socket.local_addr().expect("its address").to_string();
    std::thread::spawn(move || {
        let mut query = [0u8; 512];
        while let Ok((read, from)) = socket.recv_from(&mut query) {
            if read < 12 {
                continue;
            }
            // The header and the question alone: the name, then its type and class.
            let mut end = 12;
            while end < read && query[end] != 0 {
                end += usize::from(query[end]) + 1;
            }
            end += 5;
            if end > read {
                continue;
            }
            let mut answer = query[..end].to_vec();
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[6..8].copy_from_slice(&[0, 1]);
            answer[8..12].copy_from_slice(&[0, 0, 0, 0]);
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
            answer.extend_from_slice(&UPSTREAM);
            let _ = socket.send_to(&answer, from);
        }
    });
    address
}

/// `name` as it goes on the wire.
pub fn wire(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).expect("a label of the test"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// The one A record that `name` gets from `listen`, asked from the address `from`, where the
/// answer is NOERROR and holds exactly one, or `None` where no such answer came within a second.
pub fn address_from(from: &str, listen: &str, name: &str) -> Option<[u8; 4]> {
    let socket = UdpSocket::bind((from, 0)).expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let mut query = vec![0x5d, 0x11, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(&wire(name));
    query.extend_from_slice(&[0, 1, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let (read, _) = socket.recv_from(&mut reply).ok()?;
    (read >= 16
        && reply[..2] == [0x5d, 0x11]
        && reply[3] & 0x0f == 0
        && u16::from_be_bytes([reply[6], reply[7]]) == 1)
        .then(|| {
            [
                reply[read - 4],
                reply[read - 3],
                reply[read - 2],
                reply[read - 1],
            ]
        })
}

/// [`address_from`] 127.0.0.1.
pub fn address_of(listen: &str, name: &str) -> Option<[u8; 4]> {
    address_from("127.0.0.1", listen, name)
}

/// Whether `name` gets the blocked answer of the mode `zero` from `listen`.
pub fn blocked(listen: &str, name: &str) -> bool {
    address_of(listen, name) == Some(ZERO)
}

/// Whether `name` gets the answer of the upstream from `listen`.
pub fn normal(listen: &str, name: &str) -> bool {
    address_of(listen, name) == Some(UPSTREAM)
}

/// The roots of one node under `dir`: `config`, `state` and `run`, and the address it listens on.
pub struct Node {
    pub dir: PathBuf,
    pub listen: String,
}

impl Node {
    /// A node under `dir` with `node.toml` on a port of its own, and `server.toml` that forwards to
    /// `forwarder`.
    pub fn new(dir: &Path, forwarder: &str) -> Self {
        let config = dir.join("config");
        std::fs::create_dir_all(config.join("blocklists")).expect("the config root can be made");
        std::fs::create_dir_all(dir.join("run")).expect("the runtime root can be made");
        let listen = format!("127.0.0.1:{}", crate::common::port());
        std::fs::write(
            config.join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\n"),
        )
        .expect("node.toml can be written");
        std::fs::write(
            config.join("server.toml"),
            format!("forwarders = [\"{forwarder}\"]\ndnssec_validation = false\n"),
        )
        .expect("server.toml can be written");
        Self {
            dir: dir.to_path_buf(),
            listen,
        }
    }

    /// The node of the roots under `dir` that a copy or a restore wrote, which listens on `listen`.
    pub fn at(dir: &Path, listen: &str) -> Self {
        std::fs::create_dir_all(dir.join("run")).expect("the runtime root can be made");
        Self {
            dir: dir.to_path_buf(),
            listen: listen.to_owned(),
        }
    }

    /// Write `text` into the file `name` of the config root, as a hand edit before a start.
    pub fn write(&self, name: &str, text: &str) {
        let path = self.config().join(name);
        let directory = path.parent().expect("a name below the config root");
        std::fs::create_dir_all(directory).expect("the directory of the file can be made");
        std::fs::write(path, text).expect("a file of the config root");
    }

    pub fn config(&self) -> PathBuf {
        self.dir.join("config")
    }

    pub fn state(&self) -> PathBuf {
        self.dir.join("state")
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.join("run").join("api.sock")
    }

    /// A run of `binary` with the roots of this node, and `args`.
    pub fn run(&self, binary: &Path, args: &[&str]) -> Output {
        Command::new(binary)
            .args(args)
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--runtime-dir")
            .arg(self.dir.join("run"))
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .output()
            .expect("the binary runs")
    }

    /// The account `alice` with the role `admin`, added with the server stopped.
    pub fn add_account(&self) {
        state::testing::state_file(&self.dir.join("state"))
            .expect("a state file that a start made");
        free_locks::await_free_locks(&self.dir.join("state"));
        let passphrase = self.dir.join("passphrase");
        std::fs::write(&passphrase, format!("{PASSWORD}\n")).expect("the passphrase");
        let added = self.run(
            Path::new(NEW),
            &[
                "accounts",
                "add",
                USER,
                "--role",
                "admin",
                "--password-file",
                passphrase.to_str().expect("a path"),
            ],
        );
        assert!(added.status.success(), "{}", said(&added));
    }

    /// A server of `binary` on this node, once `tadoru health` of that binary answers, by
    /// [`LIMIT`]. What it logs goes to `run-<run>.log` of the data directory.
    pub fn start(&self, binary: &Path, run: usize) -> Server {
        let log = std::fs::File::create(self.log_path(run)).expect("a log file");
        let errors = log.try_clone().expect("the log file again");
        let process = Command::new(binary)
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--runtime-dir")
            .arg(self.dir.join("run"))
            .env("TADORU_LOG", "info")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(log)
            .stderr(errors)
            .spawn()
            .expect("the server starts");
        let mut server = Server {
            process,
            log: self.log_path(run),
        };
        let deadline = Instant::now() + LIMIT;
        loop {
            server.alive("its first answer to health");
            if self.run(binary, &["health"]).status.success() {
                return server;
            }
            assert!(
                Instant::now() < deadline,
                "health did not answer in {LIMIT:?}:\n{}",
                server.logged()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// A start of `binary` on this node that must end with a failure, by [`LIMIT`]: what it wrote.
    pub fn refused_by(&self, binary: &Path, run: usize) -> String {
        let log = std::fs::File::create(self.log_path(run)).expect("a log file");
        let errors = log.try_clone().expect("the log file again");
        let mut process = Command::new(binary)
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--runtime-dir")
            .arg(self.dir.join("run"))
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(errors)
            .spawn()
            .expect("the server starts");
        let deadline = Instant::now() + LIMIT;
        let status = loop {
            if let Some(status) = process.try_wait().expect("a status") {
                break status;
            }
            if Instant::now() > deadline {
                let _ = process.kill();
                let _ = process.wait();
                panic!(
                    "{} ran on the root:\n{}",
                    binary.display(),
                    std::fs::read_to_string(self.log_path(run)).unwrap_or_default()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let written = std::fs::read_to_string(self.log_path(run)).unwrap_or_default();
        assert!(!status.success(), "{written}");
        written
    }

    fn log_path(&self, run: usize) -> PathBuf {
        self.dir.join(format!("run-{run}.log"))
    }

    /// The cookie of a session of `alice` and its forgery token, as headers of a change.
    pub fn session(&self) -> Session {
        let (status, head, body) = request(
            &self.socket(),
            "POST",
            "/api/session",
            &[("Content-Type", "application/json")],
            format!("{{\"user\": \"{USER}\", \"password\": \"{PASSWORD}\"}}").as_bytes(),
        );
        assert_eq!(status, 200, "{head}\n{body}");
        let cookie = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("set-cookie").then(|| {
                    value
                        .trim()
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .to_owned()
                })
            })
            .expect("a cookie");
        let csrf = body
            .split("\"csrf\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("a forgery token")
            .to_owned();
        Session {
            socket: self.socket(),
            cookie,
            csrf,
        }
    }
}

/// A session of `alice` on the socket of a node.
pub struct Session {
    socket: PathBuf,
    cookie: String,
    csrf: String,
}

impl Session {
    /// A request with the cookie, the forgery token and `content_type` where it is given: the
    /// status, the head and the body of the answer.
    pub fn send(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> (u16, String, String) {
        let mut headers = vec![
            ("Cookie", self.cookie.as_str()),
            ("X-CSRF-Token", self.csrf.as_str()),
        ];
        if let Some(content_type) = content_type {
            headers.push(("Content-Type", content_type));
        }
        request(&self.socket, method, path, &headers, body)
    }

    /// `PUT /api/blocking/sources/{id}/list` of `text`, with `query` after the path: the body of
    /// its `200`.
    pub fn upload(&self, id: &str, query: &str, text: &[u8]) -> String {
        let (status, head, body) = self.send(
            "PUT",
            &format!("/api/blocking/sources/{id}/list{query}"),
            Some("text/plain"),
            text,
        );
        assert_eq!(status, 200, "{head}\n{body}");
        body
    }

    /// `DELETE /api/blocking/sources/{id}/list`: the body of its `200`.
    pub fn delete_list(&self, id: &str) -> String {
        let (status, head, body) = self.send(
            "DELETE",
            &format!("/api/blocking/sources/{id}/list"),
            None,
            b"",
        );
        assert_eq!(status, 200, "{head}\n{body}");
        body
    }

    /// The row of the source `id` of `GET /api/blocking/sources`, or `None` where the answer names
    /// no such source.
    pub fn source(&self, id: &str) -> Option<serde_json::Value> {
        let (status, head, body) = self.send("GET", "/api/blocking/sources", None, b"");
        assert_eq!(status, 200, "{head}\n{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).expect("an array of rows");
        rows.into_iter().find(|row| row["id"] == id)
    }
}

/// The JSON of the answer `body`.
pub fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|error| panic!("{error}: {body}"))
}

/// The revision of the answer `body` of a change.
pub fn revision_of(body: &str) -> u64 {
    json(body)["revision"]
        .as_u64()
        .unwrap_or_else(|| panic!("no revision in {body}"))
}

/// The revision that the pointer of the state root `state` names.
pub fn running(state: &Path) -> u64 {
    std::fs::read_to_string(state.join("generations/current"))
        .expect("a pointer")
        .trim()
        .parse()
        .expect("a revision")
}

/// One request of HTTP/1.1 over the socket of the API, with `headers`: its status, its head and
/// its body.
pub fn request(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = UnixStream::connect(socket).expect("the socket of the API");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .expect("the request goes out");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (top, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = top
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    (status, top.to_owned(), body.to_owned())
}

/// A server this test started, killed when it drops if it still runs.
pub struct Server {
    process: Child,
    log: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Server {
    /// What the server logged so far.
    pub fn logged(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// End the test where the server stopped before `what`.
    fn alive(&mut self, what: &str) {
        if let Some(status) = self.process.try_wait().expect("the status of the server") {
            panic!(
                "the server stopped with {status} before {what}:\n{}",
                self.logged()
            );
        }
    }

    /// Wait until `ready`, by [`LIMIT`], or end the test with what the server logged.
    pub fn until(&mut self, what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + LIMIT;
        while !ready() {
            self.alive(what);
            assert!(
                Instant::now() < deadline,
                "{what} did not happen in {LIMIT:?}:\n{}",
                self.logged()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Stop the server cleanly, with SIGINT, and wait for it, by [`LIMIT`].
    pub fn stop(mut self) {
        let pid = self.process.id().to_string();
        let sent = Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .expect("kill runs");
        assert!(sent.success(), "SIGINT was not sent");
        let deadline = Instant::now() + LIMIT;
        while self.process.try_wait().expect("a status").is_none() {
            assert!(
                Instant::now() < deadline,
                "the server did not stop in {LIMIT:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// What a command wrote, on both its outputs.
pub fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
