//! `GET` and `POST /api/node/transfer-identity` through the built server, over its socket with the
//! word of the kernel and as an operator. A node that made no identity answers 404. A revision that
//! shows the identity makes it, and the route shows it. A fresh process over a store whose chain
//! does not read answers 503 `transfer-identity-unreadable`, and one over a store of a wrong mode
//! answers 503 `transfer-identity-unopened`. A `current` that names no generation, or a directory
//! at `current`, is unreadable too. The health names an identity that does not read, and a store
//! that did not open while a zone in force shows the identity, with its reason for the socket's
//! word and its state alone for the operator. No answer and no line of the log holds a byte of the chain or the absolute state
//! root, and an operator reads the reason neither in the answer nor in the recent lines of the
//! log. A make and a replace through the route keep one generation across
//! a restart, and no answer and no line of the log holds a key.

#![allow(clippy::expect_used)]

mod common;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The text that the test plants in the chain, and looks for in every answer and line of the log.
const SENTINEL: &str = "tadoru-sentinel-pem";

/// The words of the refusal of a revision that names the client identity anew, over a store that
/// did not open.
const REFUSED: &str = "primary_client_certificate is true, and the store of the client identity of transfers did not open";

/// The passphrase of the operator `olga`.
const PASSWORD: &str = "a long enough passphrase";

/// A process of this test, killed when the test ends if it still runs.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The data directory of one server.
struct Roots {
    dir: tempfile::TempDir,
}

impl Roots {
    /// A data directory, with the secondary `corp` over TLS that shows the client identity where
    /// `shows`.
    fn new(shows: bool) -> Self {
        let roots = Self {
            dir: tempfile::tempdir().expect("a temporary directory"),
        };
        let config = roots.dir.path().join("config");
        std::fs::create_dir_all(&config).expect("the config root");
        std::fs::create_dir_all(roots.runtime()).expect("the runtime root");
        std::fs::write(
            config.join("node.toml"),
            format!(
                "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n",
                common::port()
            ),
        )
        .expect("node.toml");
        if shows {
            roots.show();
        }
        roots
    }

    /// Write the secondary `corp` over TLS that shows the client identity.
    fn show(&self) {
        let zone = self.dir.path().join("config/zones/corp");
        std::fs::create_dir_all(&zone).expect("the zone directory");
        // A port of loopback that the test leased and nothing listens on, so a try of the zone
        // ends at once with no connection.
        std::fs::write(
            zone.join("zone.toml"),
            format!(
                "name = \"corp.example\"\nkind = \"secondary\"\n\
                 primaries = [\"tls://127.0.0.1:{}\"]\n\
                 primary_pins = [\"mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=\"]\n\
                 primary_client_certificate = true\n",
                common::port()
            ),
        )
        .expect("zone.toml");
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn store(&self) -> PathBuf {
        self.state().join("pki/transfer-client")
    }

    /// Add the operator `olga`, while no server runs.
    fn add_operator(&self) {
        let passphrase = self.dir.path().join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let mut child = Command::new(BINARY)
            .args([
                "accounts",
                "add",
                "olga",
                "--role",
                "operator",
                "--password-file",
            ])
            .arg(&passphrase)
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.runtime())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("accounts add starts");
        let began = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("a status") {
                break status;
            }
            if began.elapsed() > LIMIT {
                let _ = child.kill();
                let _ = child.wait();
                panic!("accounts add did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "accounts add: {status}");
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

    /// Stop the server and wait for its exit, so no write of it still runs.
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

    /// `GET /api/node/transfer-identity` over the socket, with no credential: the status and the
    /// body.
    fn read(&self) -> (u16, String) {
        let (status, _, body) = self.request("GET /api/node/transfer-identity", None, "");
        (status, body)
    }

    /// `POST /api/node/transfer-identity` of `body` over the socket, with no credential: the
    /// status and the body.
    fn make(&self, body: &str) -> (u16, String) {
        let (status, _, body) = self.request("POST /api/node/transfer-identity", None, body);
        (status, body)
    }

    /// One request over the socket, as HTTP/1.0, in `session` where given: the status, the head
    /// and the body.
    fn request(&self, line: &str, session: Option<&Session>, body: &str) -> (u16, String, String) {
        let mut stream = std::os::unix::net::UnixStream::connect(self.runtime().join("api.sock"))
            .expect("the socket answers");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        let session = session.map_or_else(String::new, |session| {
            format!(
                "cookie: {}\r\nx-csrf-token: {}\r\n",
                session.cookie, session.csrf
            )
        });
        write!(
            stream,
            "{line} HTTP/1.0\r\nHost: localhost\r\n{session}content-type: application/json\r\n\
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
        (status, head.to_owned(), body.to_owned())
    }

    /// Log `olga` in over the socket, and give its session.
    fn log_in(&self) -> Session {
        let (status, head, body) = self.request(
            "POST /api/session",
            None,
            &format!(r#"{{"user":"olga","password":"{PASSWORD}"}}"#),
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
        let csrf = json(&body)["csrf"]
            .as_str()
            .expect("a forgery token")
            .to_owned();
        Session { cookie, csrf }
    }

    /// The recent lines of the log that the operator of `session` reads, once a line holds each
    /// of `wanted`.
    fn ring_holds(&self, session: &Session, wanted: &[&str]) -> Vec<String> {
        let began = Instant::now();
        loop {
            let (status, _, body) =
                self.request("GET /api/logs?level=info&limit=1000", Some(session), "");
            assert_eq!(status, 200, "{body}");
            let lines: Vec<String> = json(&body)["lines"]
                .as_array()
                .expect("lines")
                .iter()
                .map(|line| line["line"].as_str().expect("a line").to_owned())
                .collect();
            if wanted
                .iter()
                .all(|text| lines.iter().any(|line| line.contains(text)))
            {
                return lines;
            }
            assert!(
                began.elapsed() < LIMIT,
                "the ring holds no line of {wanted:?}: {lines:#?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The problem of the last failure of the health that the operator of `session` reads, once
    /// it is the refusal of a revision that names the client identity over a store that did not
    /// open. The rest of the health names paths under the state root, such as the directory of the
    /// query log.
    fn refusal(&self, session: &Session) -> String {
        let began = Instant::now();
        loop {
            let (status, _, body) = self.request("GET /api/health", Some(session), "");
            assert_eq!(status, 200, "{body}");
            let problem = json(&body)["last_failure"]["problem"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if problem.contains(REFUSED) {
                return problem;
            }
            assert!(began.elapsed() < LIMIT, "no refusal: {body}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// One run over a store that does not serve, of the problem `kind` whose `detail` for a full
    /// view starts with `full`: the reason that the socket's word reads, what the operator reads
    /// in the answers and in the recent lines of the log once those hold each of `wanted`, and
    /// the answers of the socket. After the read, the health names an identity that does not
    /// read, or a store that did not open where the zone in force shows the identity, with the
    /// same reason on the socket and with no reason for the operator. With `revise`, the zone that
    /// shows the identity is written by hand once the server runs, no zone in force needs the
    /// identity, so the health names no store that did not open, and the operator reads the
    /// health once the store refused the revision of that edit.
    fn refused(
        &self,
        run: usize,
        kind: &str,
        full: &str,
        wanted: &[&str],
        revise: bool,
    ) -> Refused {
        let server = self.start(run);
        // A start over an identity that does not read opens the store itself, so the health names
        // it before any read of the route could open the store.
        let started = match kind {
            "unreadable" => Some(self.started_unreadable()),
            _ => None,
        };
        let (status, body) = self.read();
        assert_eq!(status, 503, "{body}");
        let problem = json(&body);
        assert_eq!(
            problem["type"],
            format!("/problems/transfer-identity-{kind}")
        );
        let detail = problem["detail"].as_str().expect("a detail");
        // The advice of a replace after the reason of an identity that does not read is no part
        // of the reason.
        let reason = detail
            .strip_prefix(full)
            .unwrap_or_else(|| panic!("{detail}"));
        let reason = reason
            .split_once(". `POST /api/node/transfer-identity` with")
            .map_or(reason, |(reason, _)| reason)
            .to_owned();
        let operator = self.log_in();
        let (status, _, answer) =
            self.request("GET /api/node/transfer-identity", Some(&operator), "");
        assert_eq!(status, 503, "{answer}");
        assert_eq!(json(&answer)["type"], problem["type"], "{answer}");
        // The rest of the health names paths under the state root, so the entry alone is kept.
        let socket_health = self.identity_health(None);
        let operator_health = self.identity_health(Some(&operator));
        match kind {
            "unreadable" => {
                let entry = serde_json::json!({"state": "unreadable", "reason": reason});
                assert_eq!(started.as_ref(), Some(&entry));
                assert_eq!(socket_health, entry);
                assert_eq!(operator_health, serde_json::json!({"state": "unreadable"}));
            }
            // A store that did not open is named only while a zone that is on in the revision in
            // force shows the identity, which holds where no edit names it anew.
            _ if !revise => {
                let entry = serde_json::json!({"state": "unopened", "reason": reason});
                assert_eq!(socket_health, entry);
                assert_eq!(operator_health, serde_json::json!({"state": "unopened"}));
            }
            _ => {
                assert_eq!(socket_health, serde_json::Value::Null);
                assert_eq!(operator_health, serde_json::Value::Null);
            }
        }
        let mut answers = vec![answer, operator_health.to_string()];
        if revise {
            self.show();
            answers.push(self.refusal(&operator));
        }
        let ring = self.ring_holds(&operator, wanted);
        self.stop(server);
        Refused {
            reason,
            operator: answers,
            ring,
            socket: vec![body, socket_health.to_string()],
        }
    }

    /// The entry of the health for the socket's word, once it names an identity that does not
    /// read, polled within [`LIMIT`] before any read of the route.
    fn started_unreadable(&self) -> serde_json::Value {
        let began = Instant::now();
        loop {
            let entry = self.identity_health(None);
            if entry["state"] == "unreadable" && entry["reason"].is_string() {
                return entry;
            }
            assert!(
                began.elapsed() < LIMIT,
                "the start named no identity that does not read: {entry}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The entry `transfer_identity` of `GET /api/health`, in `session` where given, else for the
    /// socket's word: `null` where the health names none.
    fn identity_health(&self, session: Option<&Session>) -> serde_json::Value {
        let (status, _, body) = self.request("GET /api/health", session, "");
        assert_eq!(status, 200, "{body}");
        json(&body)["transfer_identity"].clone()
    }
}

/// What one run of [`Roots::refused`] read.
struct Refused {
    reason: String,
    /// Each answer that the operator read.
    operator: Vec<String>,
    ring: Vec<String>,
    /// Each answer that the socket's word read.
    socket: Vec<String>,
}

/// A session of the operator `olga`.
struct Session {
    cookie: String,
    csrf: String,
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).expect("a JSON body")
}

/// The forms of `text` that a value could print: the text, and its octets as `Debug` prints a
/// vector of bytes.
fn forms_of(text: &str) -> [String; 2] {
    let octets = text
        .bytes()
        .map(|octet| octet.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    [text.to_owned(), octets]
}

/// The serial that `current` of the store names.
fn current(store: &Path) -> String {
    std::fs::read_to_string(store.join("current"))
        .expect("current")
        .trim()
        .to_owned()
}

/// A node with no zone that shows the identity made none: the route opens the store and answers
/// 404 `transfer-identity-absent`, and nothing is made. Break: a door that always answers 503.
#[test]
fn a_node_with_no_identity_answers_absent() {
    let roots = Roots::new(false);
    let server = roots.start(0);
    let (status, body) = roots.read();
    assert_eq!(status, 404, "{body}");
    assert_eq!(json(&body)["type"], "/problems/transfer-identity-absent");
    roots.stop(server);
    assert!(
        !roots.store().join("current").exists(),
        "a read made an identity"
    );
}

/// A revision that shows the identity makes it, and the route shows its pin and its leaf. A fresh
/// process over a chain with a line of four dashes that holds the sentinel answers 503
/// `transfer-identity-unreadable` with the reason in `detail` for the socket. A third process
/// over the same store with the mode 0755 answers 503 `transfer-identity-unopened`, its reason
/// for the socket too. An operator reads neither reason, in the answer or in the recent lines of
/// the log, which hold the warnings of the open and of the revision. No answer and no line of any
/// log holds the sentinel, as text or as the `Debug` of its octets, or the absolute state root.
/// Breaks: the words of the parser of PEM in the reason; the reason in a warning of the open or of
/// the revision; a reason with the absolute path.
#[test]
fn a_chain_that_does_not_read_is_unreadable_and_repeats_nothing() {
    let roots = Roots::new(true);
    let server = roots.start(0);
    let made = made(&roots);
    let pin = made["public_key_sha256"].as_str().expect("a pin");
    assert_eq!(pin.len(), 44, "{made}");
    let certificate = made["certificate"].as_str().expect("a certificate");
    assert!(
        certificate.starts_with("-----BEGIN CERTIFICATE-----\n"),
        "{made}"
    );
    assert_eq!(certificate.matches("-----BEGIN").count(), 1, "{made}");
    assert!(made["not_before"].as_i64().expect("not_before") > 0);
    roots.stop(server);

    roots.add_operator();
    let chain = roots
        .store()
        .join(current(&roots.store()))
        .join("chain.pem");
    let mut bytes = std::fs::read(&chain).expect("the chain");
    bytes.extend_from_slice(format!("-----BEGIN {SENTINEL}----\n").as_bytes());
    std::fs::write(&chain, bytes).expect("the chain is written");
    let unreadable = roots.refused(
        1,
        "unreadable",
        "the client identity of transfers does not read: ",
        &[
            "the client identity of transfers does not read, so the start keeps every directory of its store",
            "zone corp shows the client identity of transfers, which does not read",
        ],
        false,
    );
    std::fs::set_permissions(
        roots.store(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("the mode of the store");
    let unopened = roots.refused(
        2,
        "unopened",
        "the store of the client identity of transfers did not open: ",
        &[
            "the client identity of transfers is not made yet",
            "the client identity of transfers is not settled, and the server tries again",
        ],
        false,
    );
    std::fs::set_permissions(
        roots.store(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("the mode of the store back");
    // A failed call of the system at the open: `current` that the server cannot read.
    let pointer = roots.store().join("current");
    set_mode(&pointer, 0o000);
    let failed = roots.refused(
        3,
        "unopened",
        "the store of the client identity of transfers did not open: ",
        &["the client identity of transfers is not settled, and the server tries again"],
        false,
    );
    set_mode(&pointer, 0o600);

    holds_back(&roots, &[&unreadable, &unopened, &failed], 4);
}

/// The identity that the first revision of a node that shows it made, as the route shows it. The
/// start makes it in the bind half of that revision, which can end after the socket serves: until
/// then the read is 404.
fn made(roots: &Roots) -> serde_json::Value {
    let began = Instant::now();
    loop {
        let (status, body) = roots.read();
        match status {
            200 => return json(&body),
            404 => {}
            _ => panic!("{status}: {body}"),
        }
        assert!(began.elapsed() < LIMIT, "the revision made no identity");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A `current` that names a generation that is not there, and a directory at `current`, each in a
/// fresh process: the read is 503 `transfer-identity-unreadable`, the health on the socket names
/// the identity with the reason of the read, and the operator reads the state alone. The
/// directory at `current` stays, and so does the generation. No answer and no line of the log
/// holds the reason for the operator or the absolute state root. Breaks: give the reason to the
/// operator; map a directory at `current` to a store that did not open.
#[test]
fn a_pointer_to_no_generation_is_unreadable_in_the_health() {
    let roots = Roots::new(true);
    let server = roots.start(0);
    made(&roots);
    roots.stop(server);
    roots.add_operator();
    let store = roots.store();
    let serial = current(&store);
    let wanted = [
        "the client identity of transfers does not read, so the start keeps every directory of its store",
        "zone corp shows the client identity of transfers, which does not read",
    ];
    let full = "the client identity of transfers does not read: ";
    std::fs::write(store.join("current"), "9999999999\n").expect("current");
    let missing = roots.refused(1, "unreadable", full, &wanted, false);
    assert!(store.join(&serial).is_dir(), "the generation stays");
    std::fs::remove_file(store.join("current")).expect("current goes");
    std::fs::create_dir(store.join("current")).expect("a directory at current");
    let directory = roots.refused(2, "unreadable", full, &wanted, false);
    assert!(store.join("current").is_dir(), "the directory stays");
    assert!(store.join(&serial).is_dir(), "the generation stays");
    holds_back(&roots, &[&missing, &directory], 3);
}

/// Set the mode of `path`.
fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
        .expect("a mode");
}

/// A node whose revision in force shows no identity, over a store that does not open: a hand edit
/// that shows the identity, while the server runs, makes a revision that names it anew, which the
/// store refuses. The store is of the mode 0755 in one node, and in another its `current` is of the
/// mode 000, which fails a call of the system at the open. The last failure of the health that the
/// operator reads says that the store did not open, and neither it nor the recent lines of the log
/// hold the reason, which the socket's word reads. A change of the API builds on the revision in
/// force, which removes such an edit, so the edit is how a revision names the identity anew here.
/// Breaks: the reason in the refusal of a revision; a failed call at the open taken for a write.
#[test]
fn a_revision_over_a_store_that_does_not_open_names_no_reason() {
    for current in [false, true] {
        let roots = Roots::new(false);
        std::fs::create_dir_all(roots.dir.path().join("config/zones")).expect("the zones");
        let server = roots.start(0);
        roots.stop(server);
        roots.add_operator();
        let pki = roots.state().join("pki");
        let store = roots.store();
        for directory in [&pki, &store] {
            std::fs::create_dir_all(directory).expect("a directory of the store");
            set_mode(directory, 0o700);
        }
        match current {
            true => {
                std::fs::write(store.join("current"), "0000000001\n").expect("current");
                set_mode(&store.join("current"), 0o000);
            }
            false => set_mode(&store, 0o755),
        }
        let refused = roots.refused(
            1,
            "unopened",
            "the store of the client identity of transfers did not open: ",
            &["an edit was refused"],
            true,
        );
        if current {
            set_mode(&store.join("current"), 0o600);
        }
        holds_back(&roots, &[&refused], 2);
    }
}

/// No answer that an operator read, no line of the ring and no log of the `runs` first runs holds
/// the reason of a run, and no answer and no line of the identity holds the absolute state root
/// or the sentinel, as text or as the `Debug` of its octets.
fn holds_back(roots: &Roots, refused: &[&Refused], runs: usize) {
    let root = roots.state().display().to_string();
    let logs: Vec<String> = (0..runs)
        .map(|run| std::fs::read_to_string(roots.log_path(run)).expect("the log"))
        .collect();
    for refused in refused {
        let reason = &refused.reason;
        assert!(reason.contains("pki/transfer-client"), "{reason}");
        for answer in &refused.operator {
            assert!(
                !answer.contains(reason.as_str()),
                "the operator reads the reason: {answer}"
            );
        }
        for line in &refused.ring {
            assert!(
                !line.contains(reason.as_str()),
                "the operator reads the reason {reason} in the log: {line}"
            );
        }
        for (run, log) in logs.iter().enumerate() {
            assert!(
                !log.contains(reason.as_str()),
                "the reason {reason} in the log of run {run}: {log}"
            );
        }
    }
    // The start names other files under the state root, such as the setup token, so the lines of
    // the identity alone are held to it: each names the transfers.
    let answers = refused.iter().flat_map(|refused| {
        refused
            .socket
            .iter()
            .chain(&refused.operator)
            .map(String::as_str)
    });
    let lines = refused
        .iter()
        .flat_map(|refused| refused.ring.iter().map(String::as_str))
        .chain(logs.iter().flat_map(|log| log.lines()))
        .filter(|line| line.contains("transfer"));
    for text in answers.clone().chain(lines) {
        assert!(!text.contains(&root), "the state root in: {text}");
    }
    let whole = answers
        .chain(
            refused
                .iter()
                .flat_map(|refused| refused.ring.iter().map(String::as_str)),
        )
        .chain(logs.iter().map(String::as_str));
    for text in whole {
        for form in forms_of("sentinel") {
            assert!(!text.contains(&form), "{form} in: {text}");
        }
    }
}

/// The lines of base64 of the PEM of a key: the DER of the key, in parts of 64 characters.
fn key_lines(store: &Path) -> Vec<String> {
    let pem = std::fs::read_to_string(store.join(current(store)).join("key.pem")).expect("the key");
    assert!(pem.contains("PRIVATE KEY"), "a key in PEM");
    let lines: Vec<String> = pem
        .lines()
        .filter(|line| !line.starts_with("-----") && !line.is_empty())
        .map(str::to_owned)
        .collect();
    assert!(lines.len() >= 2, "{} lines of a key", lines.len());
    lines
}

/// Admin A reads the pin, admin B replaces the identity, and then A confirms its replace with the
/// pin that it read: 409 `transfer-identity-moved`, which names the pin of B, and the files of B
/// stay byte for byte. A reads again, and its replace with that pin is 201. Then `current` is
/// broken by hand and the server starts again: a replace with the last pin is 409 and changes
/// nothing, one with `null` is 201, and a second one with `null`, of another admin who saw the
/// same, is 409. A body with no `pin` still replaces whatever is in force. No answer and no line of
/// a log holds a line of a key. Break: the route drops the `pin` of the body.
#[test]
fn a_replace_with_a_pin_that_is_no_longer_in_force_changes_nothing() {
    let roots = Roots::new(false);
    let mut keys = Vec::new();
    let mut answers = Vec::new();
    let with = |pin: Option<&str>| serde_json::json!({"replace": true, "pin": pin}).to_string();
    let pin_of = |body: &str| {
        json(body)["public_key_sha256"]
            .as_str()
            .expect("a pin")
            .to_owned()
    };
    let files = || {
        let store = roots.store();
        let serial = current(&store);
        let key = std::fs::read(store.join(&serial).join("key.pem")).expect("the key");
        let chain = std::fs::read(store.join(&serial).join("chain.pem")).expect("the chain");
        (serial, key, chain)
    };
    let server = roots.start(0);
    assert_eq!(roots.make("{}").0, 201);
    keys.extend(key_lines(&roots.store()));
    let seen_by_a = pin_of(&roots.read().1);
    let (status, body) = roots.make(&with(Some(&seen_by_a)));
    assert_eq!(status, 201, "{body}");
    let of_b = pin_of(&body);
    keys.extend(key_lines(&roots.store()));
    let before = files();
    for stale in [Some(seen_by_a.as_str()), None] {
        let (status, body) = roots.make(&with(stale));
        assert_eq!(status, 409, "{body}");
        let refused = json(&body);
        assert_eq!(refused["type"], "/problems/transfer-identity-moved");
        let detail = refused["detail"].as_str().expect("a detail");
        assert!(detail.contains(&of_b), "{detail}");
        assert!(detail.contains("Read `GET`"), "{detail}");
        assert!(files() == before, "the refused replace changed the files");
        assert_eq!(pin_of(&roots.read().1), of_b);
        answers.push(body);
    }
    let (status, body) = roots.make(&with(Some(&of_b)));
    assert_eq!(status, 201, "{body}");
    let last = pin_of(&body);
    keys.extend(key_lines(&roots.store()));
    answers.push(body);
    roots.stop(server);

    std::fs::write(roots.store().join("current"), "zz\n").expect("current is broken");
    let server = roots.start(1);
    let (status, body) = roots.make(&with(Some(&last)));
    assert_eq!(status, 409, "{body}");
    assert_eq!(json(&body)["type"], "/problems/transfer-identity-moved");
    assert!(!body.contains(&last), "{body}");
    answers.push(body);
    assert_eq!(current(&roots.store()), "zz");
    let (status, body) = roots.make(&with(None));
    assert_eq!(status, 201, "{body}");
    assert_eq!(json(&body)["replaced"], true, "{body}");
    let repaired = pin_of(&body);
    keys.extend(key_lines(&roots.store()));
    let (status, body) = roots.make(&with(None));
    assert_eq!(status, 409, "{body}");
    assert!(body.contains(&repaired), "{body}");
    answers.push(body);
    let (status, body) = roots.make("{\"replace\": true}");
    assert_eq!(status, 201, "{body}");
    assert_ne!(pin_of(&body), repaired);
    keys.extend(key_lines(&roots.store()));
    roots.stop(server);

    let logs = [0, 1].map(|run| std::fs::read_to_string(roots.log_path(run)).expect("the log"));
    for text in answers.iter().chain(&logs) {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        for line in &keys {
            assert!(!text.contains(line.as_str()), "a line of a key in {text}");
        }
    }
    let moved = |log: &str| log.matches("\"outcome\":\"moved\"").count();
    assert_eq!((moved(&logs[0]), moved(&logs[1])), (2, 2));
}

/// A make through the route over a node with none is 201 with `replaced: false`, and the read shows
/// its pin. A second make without a replace is 409 `transfer-identity-exists`. A replace is 201
/// with `replaced: true` and a new pin. A restart keeps the last pin, the store holds its one
/// generation, and its files have mode 0600. The test reads both keys from the disk, and no answer
/// and no line of either log holds `PRIVATE KEY` or a line of either key. The audit lines name the
/// actor `uid:N` of this process and each pin. Breaks: log the key in the audit line, or answer
/// with the whole identity.
#[test]
fn a_make_and_a_replace_keep_one_generation_and_show_no_key() {
    use std::os::unix::fs::PermissionsExt as _;
    let roots = Roots::new(false);
    let server = roots.start(0);
    let mut answers = Vec::new();
    let (status, body) = roots.make("{}");
    assert_eq!(status, 201, "{body}");
    let made = json(&body);
    assert_eq!(made["replaced"], false, "{body}");
    let first = made["public_key_sha256"]
        .as_str()
        .expect("a pin")
        .to_owned();
    answers.push(body);
    let mut keys = key_lines(&roots.store());
    let (status, body) = roots.read();
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["public_key_sha256"], first.as_str(), "{body}");
    answers.push(body);
    let (status, body) = roots.make("{}");
    assert_eq!(status, 409, "{body}");
    assert_eq!(json(&body)["type"], "/problems/transfer-identity-exists");
    answers.push(body);
    let (status, body) = roots.make("{\"replace\": true}");
    assert_eq!(status, 201, "{body}");
    let replaced = json(&body);
    assert_eq!(replaced["replaced"], true, "{body}");
    let second = replaced["public_key_sha256"]
        .as_str()
        .expect("a pin")
        .to_owned();
    assert_ne!(first, second);
    answers.push(body);
    keys.extend(key_lines(&roots.store()));
    roots.stop(server);

    let server = roots.start(1);
    let (status, body) = roots.read();
    roots.stop(server);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["public_key_sha256"], second.as_str(), "{body}");
    answers.push(body);
    let store = roots.store();
    let generations: Vec<_> = std::fs::read_dir(&store)
        .expect("the store")
        .map(|entry| entry.expect("an entry"))
        .filter(|entry| entry.file_type().expect("a type").is_dir())
        .collect();
    assert_eq!(generations.len(), 1, "{generations:?}");
    assert_eq!(
        generations[0].file_name().to_string_lossy(),
        current(&store)
    );
    for file in std::fs::read_dir(generations[0].path()).expect("the generation") {
        let file = file.expect("a file");
        let mode = file.metadata().expect("its metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{:?}", file.file_name());
    }

    let logs: Vec<String> = [0, 1]
        .map(|run| std::fs::read_to_string(roots.log_path(run)).expect("the log"))
        .into();
    for text in answers.iter().chain(&logs) {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        for line in &keys {
            assert!(!text.contains(line.as_str()), "a line of a key in {text}");
        }
    }
    let actor = format!("\"actor\":\"uid:{}\"", rustix::process::getuid().as_raw());
    let audits: Vec<&str> = logs[0]
        .lines()
        .filter(|line| line.contains("a make of the client identity of transfers"))
        .collect();
    assert_eq!(audits.len(), 3, "{audits:#?}");
    for (line, outcome, pin) in [
        (audits[0], "made", Some(&first)),
        (audits[1], "exists", None),
        (audits[2], "made", Some(&second)),
    ] {
        assert!(line.contains(&actor), "{line}");
        assert!(
            line.contains(&format!("\"outcome\":\"{outcome}\"")),
            "{line}"
        );
        if let Some(pin) = pin {
            assert!(line.contains(pin.as_str()), "{line}");
        }
    }
}
