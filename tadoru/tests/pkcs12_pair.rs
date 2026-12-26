//! A change of the PKCS #12 file and its password that a crash cut, and the next start of the built
//! binary, which settles its staged password right after the recovery and before the adoption.
//!
//! The test builds the files that a crash leaves at each point, with the server stopped: the two
//! files of a stage, in the form that the secret task writes them, and the ledger and the
//! generations through `config`. A save that stops before its flip is a panic of the hook of
//! `config`, as a test of a start after a crash makes one. Then it starts the binary, and checks
//! the files on the disk and that DNS over TLS serves. Every wait has a deadline.
//!
//! - A crash after the record: the record is there, and no row of its command. The start removes
//!   the stage, and serves the file of before with its password.
//! - A crash before the flip: the row says `staged`, and the pointer names the revision of before.
//!   `tadoru secret set` with the server stopped refuses and changes nothing. The start recovers
//!   the revision with the staged password, and puts that password in place.
//! - A crash before the end: the revision is in force, and the end did not run. The start puts the
//!   staged password in place before its adoption, as a hold there shows.
//! - A crash inside a promote: a promote renamed the value over the password, and its record
//!   stays. The start finishes the promote.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg(debug_assertions)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The id of the transaction of every stage of this test: 32 hex digits.
const TRANSACTION: &str = "00112233445566778899aabbccddeeff";

/// A process of this test, killed when the test ends if it still runs.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    /// Its status, within [`LIMIT`].
    fn ended(&mut self) -> std::process::ExitStatus {
        let began = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().expect("a status") {
                return status;
            }
            assert!(began.elapsed() < LIMIT, "the process did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Kill it with SIGKILL, as a crash or a power cut ends it, and wait for its end.
    fn kill(mut self) {
        let _ = self.0.kill();
        self.ended();
    }

    /// Stop it with SIGTERM, and wait for its end.
    fn stop(mut self) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.0.id()).expect("a pid"))
            .expect("a pid");
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("SIGTERM goes");
        self.ended();
    }
}

/// A node: the fixtures of `make.sh`, a data directory whose revision names file A with password
/// `secret`, and file B beside it, which opens with password `other`. The server ran on it, so its
/// state root holds `prune.lock`, the ledger and the generation of file A.
struct Node {
    made: tempfile::TempDir,
    data: tempfile::TempDir,
    tls: std::net::SocketAddr,
    a: PathBuf,
    b: PathBuf,
}

impl Node {
    fn new() -> Self {
        let made = tempfile::tempdir().expect("a directory for the fixtures");
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls/make.sh");
        let output = Command::new("sh")
            .arg(script)
            .current_dir(made.path())
            .output()
            .expect("make.sh runs");
        assert!(
            output.status.success(),
            "make.sh needs OpenSSL 3 and python3: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let data = tempfile::tempdir().expect("a data directory");
        std::fs::create_dir_all(data.path().join("config")).expect("the config root");
        std::fs::create_dir_all(data.path().join("run")).expect("the runtime root");
        let place = |name: &str, fixture: &str| {
            let file = data.path().join(name);
            std::fs::copy(made.path().join(fixture), &file).expect("the file is placed");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .expect("its mode");
            file
        };
        let a = place("a.p12", "p256.p12");
        let b = place("b.p12", "p256-other.p12");
        let node = Self {
            made,
            data,
            tls: std::net::SocketAddr::from(([127, 0, 0, 1], port())),
            a,
            b,
        };
        std::fs::write(
            node.data.path().join("config/node.toml"),
            node.text(&node.a),
        )
        .expect("node.toml can be written");
        // The first start makes the state root, and stops for want of the password.
        let status = node.spawn(&[]).ended();
        assert!(!status.success(), "a start with no password started");
        node.set("secret").expect("the first password is written");
        let server = node.spawn(&[]);
        node.served();
        server.stop();
        node
    }

    /// The text of `node.toml` that names `file`.
    fn text(&self, file: &Path) -> String {
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
             tls_listen = [\"{}\"]\ntls_pkcs12_file = {:?}\n",
            port(),
            self.tls,
            file.display().to_string()
        )
    }

    fn data(&self) -> &Path {
        self.data.path()
    }

    fn state(&self) -> PathBuf {
        self.data().join("state")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .arg("--data-dir")
            .arg(self.data())
            .arg("--runtime-dir")
            .arg(self.data().join("run"))
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG");
        command
    }

    /// Start the server, with its output in `server.log` and the variables `env`.
    fn spawn(&self, env: &[(&str, &Path)]) -> Running {
        let log = std::fs::File::create(self.data().join("server.log")).expect("the log");
        let mut command = self.command();
        for (name, value) in env {
            command.env(name, value);
        }
        Running(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        )
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.data().join("server.log")).unwrap_or_default()
    }

    /// `tadoru secret set tls_pkcs12_password` with the server stopped, with `value` on its input:
    /// `Ok` where it succeeds, else what it wrote.
    fn set(&self, value: &str) -> Result<(), String> {
        let out = |name: &str| {
            std::fs::File::create(self.data().join(name)).expect("an output file of the command")
        };
        let mut set = self
            .command()
            .args(["secret", "set", "tls_pkcs12_password"])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(out("set.out")))
            .stderr(Stdio::from(out("set.err")))
            .spawn()
            .expect("the command starts");
        set.stdin
            .take()
            .expect("its input")
            .write_all(format!("{value}\n").as_bytes())
            .expect("the value is written");
        let status = Running(set).ended();
        let said = |name: &str| std::fs::read_to_string(self.data().join(name)).unwrap_or_default();
        match status.success() {
            true => Ok(()),
            false => Err(format!("{}{}", said("set.out"), said("set.err"))),
        }
    }

    /// `PUT /api/node/pkcs12` with `file` and `password` over the socket of the server, with no
    /// credential, as root or the user of the server may send it: its status and its body. `None`
    /// where no answer came, as where the server was killed under it.
    fn put(&self, file: &Path, password: &str) -> Option<(u16, String)> {
        use std::io::Read as _;
        let body = format!(
            "{{\"file\": {:?}, \"password\": {:?}}}",
            file.display().to_string(),
            password
        );
        let mut stream =
            std::os::unix::net::UnixStream::connect(self.data().join("run/api.sock")).ok()?;
        stream.set_read_timeout(Some(LIMIT)).ok()?;
        let head = format!(
            "PUT /api/node/pkcs12 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).ok()?;
        stream.write_all(body.as_bytes()).ok()?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).ok()?;
        let (top, body) = answer.split_once("\r\n\r\n")?;
        let status = top.split(' ').nth(1)?.parse().ok()?;
        Some((status, body.to_owned()))
    }

    /// Wait until the socket of the server answers, within [`LIMIT`].
    fn answers(&self) {
        let began = Instant::now();
        while std::os::unix::net::UnixStream::connect(self.data().join("run/api.sock")).is_err() {
            assert!(began.elapsed() < LIMIT, "no socket: {}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait until a DNS over TLS handshake with a client that trusts the CA of the fixtures ends
    /// with a leaf, within [`LIMIT`].
    fn served(&self) {
        use rustls::pki_types::pem::PemObject as _;
        let ca = std::fs::read(self.made.path().join("ca.crt")).expect("the CA");
        let mut roots = rustls::RootCertStore::empty();
        for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(&ca) {
            roots
                .add(certificate.expect("the CA is PEM"))
                .expect("the CA");
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("dns.example.test").expect("a name");
        let began = Instant::now();
        loop {
            if let Ok(mut socket) = std::net::TcpStream::connect(self.tls) {
                socket.set_read_timeout(Some(LIMIT)).expect("a timeout");
                let mut client =
                    rustls::ClientConnection::new(Arc::new(config.clone()), name.clone())
                        .expect("a client");
                if client.complete_io(&mut socket).is_ok() && client.peer_certificates().is_some() {
                    return;
                }
            }
            assert!(
                began.elapsed() < LIMIT,
                "no handshake at {}: {}",
                self.tls,
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The manager of the configuration, with the server stopped.
    fn manager(&self) -> config::ConfigManager {
        let decided = |name: &str| config::Decided {
            path: self.data().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::ConfigManager::open(&roots).expect("the manager opens")
    }

    /// The command `id` that names file B.
    fn names_b(&self, id: &str) -> config::Command {
        config::Command {
            id: config::CommandId::new(id).expect("an id"),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: PathBuf::from("node.toml"),
                content: self.text(&self.b),
            },
        }
    }

    /// The files of a stage for the command `id`: the value `other`, where `value` is true, and
    /// the record, each a secret file of mode 0600.
    fn stage(&self, id: &str, value: bool) {
        let node = self.state().join("secrets/node");
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
        let record = format!(
            "2 {TRANSACTION} {} {}\n",
            hex(id.as_bytes()),
            hex(self.b.as_os_str().as_encoded_bytes())
        );
        let write = |name: &str, bytes: &[u8]| {
            let path = node.join(name);
            std::fs::write(&path, bytes).expect("a file of the stage");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("its mode");
        };
        if value {
            write(
                &format!(".tls_pkcs12_password.staged.{TRANSACTION}"),
                b"other",
            );
        }
        write(".tls_pkcs12_password.pair", record.as_bytes());
    }

    /// The names of the files of a stage in `secrets/node/`.
    fn stage_names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.state().join("secrets/node"))
            .expect("secrets/node lists")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .into_string()
                    .expect("a name")
            })
            .filter(|name| name.starts_with(".tls_pkcs12_password."))
            .collect();
        names.sort();
        names
    }

    fn password(&self) -> String {
        std::fs::read_to_string(self.state().join("secrets/node/tls_pkcs12_password"))
            .expect("the password")
    }

    /// The PKCS #12 file of the revision that the pointer names.
    fn in_force(&self) -> String {
        let current =
            std::fs::read_to_string(self.state().join("generations/current")).expect("the pointer");
        let node = self
            .state()
            .join("generations")
            .join(current.trim())
            .join("node.toml");
        let text = std::fs::read_to_string(node).expect("node.toml of the generation");
        text.lines()
            .find_map(|line| line.strip_prefix("tls_pkcs12_file = "))
            .expect("a PKCS #12 file")
            .trim_matches('"')
            .to_owned()
    }

    /// Start, wait until it serves, check that it serves `file` with `password` and left no stage,
    /// and stop.
    fn starts_with(&self, file: &Path, password: &str) -> String {
        let server = self.spawn(&[]);
        self.served();
        assert_eq!(
            self.in_force(),
            file.display().to_string(),
            "{}",
            self.log()
        );
        assert_eq!(self.password(), password, "{}", self.log());
        assert_eq!(self.stage_names(), Vec::<String>::new(), "{}", self.log());
        server.stop();
        self.log()
    }
}

/// A crash after the record of the stage, before the submit. No row of its command is there,
/// so the start removes the stage, and serves file A with its password. Break: promote a stage
/// whose command has no row.
#[test]
fn a_crash_after_the_record_serves_the_file_of_before() {
    let node = Node::new();
    node.stage("pair-k2", true);
    let log = node.starts_with(&node.a, "secret");
    assert!(log.contains("removed the staged password"), "{log}");
}

/// A crash after the row says `staged`, before the flip. `tadoru secret set` with the server
/// stopped refuses, names the way out, and changes nothing. The start recovers the revision with
/// the staged password alone, and puts that password in place: file B serves with it. Then the
/// command works. Breaks: settle before the recovery, which keeps the stage of a row that is still
/// `staged`, so the start does not open file B; write before the settle in `set`.
#[test]
fn a_crash_before_the_flip_is_finished_by_the_start() {
    let node = Node::new();
    node.stage("pair-k4", true);
    let manager = node.manager();
    config::crash_next_stage_for_tests(true);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            node.names_b("pair-k4"),
            tadoru_core::UnixSeconds::new(1_800_000_000),
        )
    }));
    assert!(stopped.is_err(), "the save did not stop");
    drop(manager);
    assert_eq!(node.in_force(), node.a.display().to_string());

    let refused = node.set("next").expect_err("the command went on");
    assert!(refused.contains("its change can still land"), "{refused}");
    assert!(refused.contains("Start the server once"), "{refused}");
    assert!(refused.contains("Nothing changed"), "{refused}");
    assert_eq!(node.password(), "secret");
    assert_eq!(node.stage_names().len(), 2);

    let log = node.starts_with(&node.b, "other");
    assert!(
        log.contains("the staged password of tls_pkcs12_file is in place"),
        "{log}"
    );
    node.set("other")
        .expect("the command works after the start");
}

/// A crash after the revision is in force and synced, before the end. The start puts the
/// staged password in place before its adoption: at a hold right before the adoption, the disk
/// holds password B and no stage. Break: settle after the adoption.
#[test]
fn a_crash_before_the_end_is_settled_before_the_adoption() {
    let node = Node::new();
    node.stage("pair-k8", true);
    node.manager()
        .submit(
            node.names_b("pair-k8"),
            tadoru_core::UnixSeconds::new(1_800_000_000),
        )
        .expect("the save lands");
    assert_eq!(node.in_force(), node.b.display().to_string());
    assert_eq!(node.password(), "secret");

    let hold = node.data().join("hold-before-adopt");
    let server = node.spawn(&[("TADORU_TEST_HOLD_BEFORE_ADOPT", hold.as_path())]);
    let began = Instant::now();
    while !hold.exists() {
        assert!(began.elapsed() < LIMIT, "no hold: {}", node.log());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(node.password(), "other", "{}", node.log());
    assert_eq!(node.stage_names(), Vec::<String>::new(), "{}", node.log());
    std::fs::remove_file(&hold).expect("the hold goes");
    node.served();
    server.stop();
}

/// A crash inside the promote of a start, after its rename: password B is in place, and the
/// record stays with no value. The next start finishes the promote: it removes the record, and file
/// B serves with password B. Break: read a record with no value as a stage to remove.
#[test]
fn a_crash_inside_a_promote_is_finished_by_the_next_start() {
    let node = Node::new();
    node.manager()
        .submit(
            node.names_b("pair-k12"),
            tadoru_core::UnixSeconds::new(1_800_000_000),
        )
        .expect("the save lands");
    node.stage("pair-k12", false);
    let password = node.state().join("secrets/node/tls_pkcs12_password");
    std::fs::write(&password, b"other").expect("the renamed password");
    node.starts_with(&node.b, "other");
}

/// Wait until the hold file at `hold` is there, within [`LIMIT`].
fn reached(node: &Node, hold: &Path) {
    let began = Instant::now();
    while !hold.exists() {
        assert!(
            began.elapsed() < LIMIT,
            "no hold at {}: {}",
            hold.display(),
            node.log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Start the server with the hold `variable`, send a pair of file B over the socket, wait for the
/// hold, and kill the server there. The request ends with the server.
fn killed_at(node: &Node, variable: &str) {
    let hold = node.data().join("hold");
    let server = node.spawn(&[(variable, hold.as_path())]);
    node.served();
    node.answers();
    let sent = std::thread::scope(|scope| {
        let sending = scope.spawn(|| node.put(&node.b, "other"));
        reached(node, &hold);
        server.kill();
        sending.join().expect("the request thread")
    });
    assert!(sent.is_none(), "an answer came: {sent:?}");
    std::fs::remove_file(&hold).expect("the hold goes");
}

/// The route over the socket of the built binary: the pair answers 200, and file B is in force
/// with password B, with no stage left. Break: never promote.
#[test]
fn a_pair_over_the_socket_puts_the_file_and_its_password_in_force() {
    let node = Node::new();
    let server = node.spawn(&[]);
    node.served();
    node.answers();
    let (status, body) = node.put(&node.b, "other").expect("an answer");
    assert_eq!(status, 200, "{body}");
    assert!(
        !body.contains("other"),
        "the answer holds no password: {body}"
    );
    assert_eq!(node.in_force(), node.b.display().to_string());
    assert_eq!(node.password(), "other");
    assert_eq!(node.stage_names(), Vec::<String>::new());
    server.stop();
}

/// A live pair killed after its stage and before its submit: the stage is on the disk, and no row
/// of its command. The next start removes it, and serves file A with password A. Break: promote a
/// stage whose command has no row.
#[test]
fn a_live_pair_killed_after_its_stage_serves_the_file_of_before() {
    let node = Node::new();
    killed_at(&node, "TADORU_TEST_HOLD_PAIR_STAGED");
    assert_eq!(node.stage_names().len(), 2);
    assert_eq!(node.password(), "secret");
    let log = node.starts_with(&node.a, "secret");
    assert!(log.contains("removed the staged password"), "{log}");
}

/// A live pair whose save stops before its flip, as a crash there stops it, and a kill after the
/// answer: the row says `staged`, and the pointer names file A. `tadoru secret set` with the
/// server stopped refuses. The next start recovers the revision with the staged password, and
/// puts that password in place. Break: remove the stage at a start where its row is `staged`.
#[test]
fn a_live_pair_stopped_before_its_flip_is_finished_by_the_start() {
    let node = Node::new();
    let crash = node.data().join("crash");
    let server = node.spawn(&[("TADORU_TEST_CRASH_PAIR_BEFORE_FLIP", crash.as_path())]);
    node.served();
    node.answers();
    let (status, body) = node.put(&node.b, "other").expect("an answer");
    assert_eq!(status, 503, "{body}");
    server.kill();
    assert_eq!(node.in_force(), node.a.display().to_string());
    assert_eq!(node.stage_names().len(), 2);
    let refused = node.set("next").expect_err("the command went on");
    assert!(refused.contains("its change can still land"), "{refused}");
    node.starts_with(&node.b, "other");
}

/// A live pair killed after its save and before its end: file B is in force, and the password of
/// before is in place beside the stage. The next start promotes the stage, and file B serves with
/// password B. Break: remove the stage at a start where its command is in force.
#[test]
fn a_live_pair_killed_before_its_end_is_promoted_by_the_start() {
    let node = Node::new();
    killed_at(&node, "TADORU_TEST_HOLD_PAIR_SUBMITTED");
    assert_eq!(node.in_force(), node.b.display().to_string());
    assert_eq!(node.password(), "secret");
    assert_eq!(node.stage_names().len(), 2);
    node.starts_with(&node.b, "other");
}

/// The start that promotes the stage of a killed pair is killed in turn, after the rename of its
/// promote: password B is in place, and the record stays with no value. The next start finishes
/// the promote. Break: unlink the record before the rename.
#[test]
fn a_start_killed_inside_its_promote_is_finished_by_the_next_start() {
    let node = Node::new();
    killed_at(&node, "TADORU_TEST_HOLD_PAIR_SUBMITTED");
    let hold = node.data().join("hold-promote");
    let server = node.spawn(&[("TADORU_TEST_HOLD_PROMOTE_RENAMED", hold.as_path())]);
    reached(&node, &hold);
    server.kill();
    std::fs::remove_file(&hold).expect("the hold goes");
    assert_eq!(node.password(), "other");
    assert_eq!(
        node.stage_names(),
        vec![String::from(".tls_pkcs12_password.pair")]
    );
    node.starts_with(&node.b, "other");
}
