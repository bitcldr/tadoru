//! A start of the built binary over a key file of TSIG that does not read: the server serves DNS,
//! holds no key, and names the word of the fault in the health and in a warn line. Every wait has a
//! deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The apex of the zone of this test, as it goes on the wire.
const APEX: &[u8] = b"\x03lab\x04test\x00";

/// The base64 of the secret of the key file, which no line of the log may hold.
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// A server this test started, killed when the test ends if it still runs.
struct Running {
    process: Child,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The roots of the test, with one primary zone, `lab.test`.
struct Roots {
    dir: tempfile::TempDir,
    listen: String,
}

impl Roots {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let zone = dir.path().join("config/zones/lab-test");
        std::fs::create_dir_all(&zone).expect("the zone directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
        std::fs::write(
            zone.join("zone.toml"),
            "name = \"lab.test\"\nkind = \"primary\"\n",
        )
        .expect("zone.toml");
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .expect("records.zone");
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            dir.path().join("config/node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml");
        Self { dir, listen }
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn key_file(&self) -> PathBuf {
        self.dir.path().join("state/secrets/tsig/keys.toml")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("server.log")).unwrap_or_default()
    }

    /// Start the server, with its output in `server.log`, and wait for its socket.
    fn start(&self) -> Running {
        let log = std::fs::File::create(self.dir.path().join("server.log")).expect("the log");
        let mut server = Running {
            process: Command::new(BINARY)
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
        };
        let socket = self.runtime().join("api.sock");
        let began = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            if let Some(status) = server.process.try_wait().expect("a status") {
                panic!("the server ended with {status}:\n{}", self.log());
            }
            assert!(began.elapsed() < LIMIT, "no socket:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
        server
    }

    /// Stop the server, and wait for its end.
    fn stop(&self, mut server: Running) {
        rustix::process::kill_process(
            rustix::process::Pid::from_child(&server.process),
            rustix::process::Signal::TERM,
        )
        .expect("the server is told to stop");
        let began = Instant::now();
        while server.process.try_wait().expect("a status").is_none() {
            assert!(began.elapsed() < LIMIT, "the server did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The health report over the socket, which proves its caller.
    fn health(&self) -> serde_json::Value {
        let mut stream = std::os::unix::net::UnixStream::connect(self.runtime().join("api.sock"))
            .expect("the socket answers");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        stream
            .write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .expect("the request goes");
        let mut answer = String::new();
        stream
            .read_to_string(&mut answer)
            .expect("the answer reads");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        assert!(head.starts_with("HTTP/1.0 200"), "{head}");
        serde_json::from_str(body).expect("a report of JSON")
    }

    /// Whether the server answers the SOA of `lab.test` over UDP from its zone: NOERROR, with one
    /// answer. Each try has a deadline, and a few tries cover the load of the zone after the
    /// socket opens.
    fn answers(&self) -> bool {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("a read timeout");
        let mut query = vec![0x7b, 0x01, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(APEX);
        query.extend_from_slice(&[0, 6, 0, 1]);
        for _ in 0..10 {
            socket
                .send_to(&query, &self.listen)
                .expect("the query goes out");
            let mut reply = [0u8; 512];
            if let Ok((read, _)) = socket.recv_from(&mut reply) {
                let answered = read > 12
                    && reply[..2] == [0x7b, 0x01]
                    && reply[2] & 0x80 != 0
                    && reply[3] & 0x0f == 0
                    && u16::from_be_bytes([reply[6], reply[7]]) == 1;
                if answered {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        false
    }

    /// A key file of one key, whose text reads, at `mode`, in directories of mode 0700.
    fn put_key_file(&self, mode: u32) {
        let tsig = self.key_file().parent().expect("a directory").to_owned();
        std::fs::create_dir_all(&tsig).expect("secrets/tsig");
        for directory in [tsig.parent().expect("secrets"), &tsig] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                .expect("the mode of a directory");
        }
        std::fs::write(
            self.key_file(),
            format!(
                "version = 1\n\n[[key]]\nname = \"xfr.lab.test\"\nalgorithm = \"hmac-sha256\"\n\
                 secret = \"{SECRET}\"\ncreated_at = 1796032800\nmade = false\n"
            ),
        )
        .expect("the key file");
        std::fs::set_permissions(self.key_file(), std::fs::Permissions::from_mode(mode))
            .expect("the mode of the key file");
    }
}

/// A key file of mode 0644 leaves the start going: DNS answers from the zone, and the health names
/// `wrong_mode` under `tsig_keys`, with a warn line that holds the word and no octet of the secret.
/// The controls: a start with no key file, and with the file at mode 0600, name no fault.
/// Break: a start that stops on the key file, a binary that does not hand the fault to the API, or
/// a fault named for a file that reads.
#[test]
fn a_start_with_a_damaged_key_file_serves_and_the_health_names_its_word() {
    let roots = Roots::new();

    // No key file: no member.
    let server = roots.start();
    assert!(roots.answers(), "{}", roots.log());
    let health = roots.health();
    assert!(health.get("tsig_keys").is_none(), "{health}");
    roots.stop(server);

    roots.put_key_file(0o644);
    let server = roots.start();
    assert!(roots.answers(), "{}", roots.log());
    let health = roots.health();
    assert_eq!(
        health["tsig_keys"],
        serde_json::json!({"reason": "wrong_mode"}),
        "{health}"
    );
    roots.stop(server);
    let log = roots.log();
    assert!(log.contains("the TSIG key file does not read"), "{log}");
    assert!(log.contains("wrong_mode"), "{log}");
    assert!(!log.contains(SECRET), "{log}");

    // The file fixed by hand reads at the next start.
    std::fs::set_permissions(roots.key_file(), std::fs::Permissions::from_mode(0o600))
        .expect("the mode changes");
    let server = roots.start();
    let health = roots.health();
    assert!(health.get("tsig_keys").is_none(), "{health}");
    roots.stop(server);
    assert!(!roots.log().contains("the TSIG key file does not read"));
}
