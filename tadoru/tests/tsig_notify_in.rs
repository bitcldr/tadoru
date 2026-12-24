//! The built binary takes a NOTIFY for a secondary that names `primary_key` only where that key
//! signed it, from its primary. Over UDP an unsigned NOTIFY, and one of another key that the server
//! holds, get no answer. Over TCP they get REFUSED, signed by the key of the request where it has
//! one. The NOTIFY signed by the key gets NOERROR, signed. The denials come first, and every wait
//! has a deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dns_proto::{Message, Name, Rcode};
use tadoru_core::tsig::TsigAsked;
use tadoru_core::{TsigAlgorithm, TsigKey};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait for something that must come. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// How long a datagram that must get no answer waits for one.
const SILENCE: Duration = Duration::from_secs(2);

/// The base64 of the secret of both keys of the key file.
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// The key that the secondary names for its primaries.
const KEY: &str = "xfr.lab.test";

/// A key that the server holds, which the secondary does not name.
const OTHER: &str = "other.lab.test";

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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
}

/// The key `name` with the secret of the key file.
fn key(name: &str) -> Arc<TsigKey> {
    let secret = base64::engine::general_purpose::STANDARD
        .decode(SECRET)
        .expect("the secret reads");
    let name = Name::from_text(name).expect("the key name");
    Arc::new(TsigKey::new(&name, TsigAlgorithm::HmacSha256, &secret).expect("the key"))
}

/// A NOTIFY of `corp.test` with the ID `id`: AA, one question of SOA and IN, no hint.
fn notify(id: u16) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend_from_slice(&[0x24, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    wire.extend_from_slice(b"\x04corp\x04test\x00\x00\x06\x00\x01");
    wire
}

/// [`notify`] signed by `key` now, and the check of its answer.
fn signed(id: u16, key: &Arc<TsigKey>) -> (Vec<u8>, TsigAsked) {
    let mut wire = notify(id);
    let asked = TsigAsked::sign(&mut wire, Arc::clone(key), now()).expect("a signature");
    (wire, asked)
}

/// The roots of the test: the secondary `corp.test`, whose primary is `primary` and whose
/// `primary_key` is [`KEY`], and a key file of [`KEY`] and [`OTHER`]. The address that the server
/// listens on.
fn roots(primary: SocketAddr) -> (tempfile::TempDir, String, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let zone = dir.path().join("config/zones/corp-test");
    std::fs::create_dir_all(&zone).expect("the zone directory");
    std::fs::write(
        zone.join("zone.toml"),
        format!(
            "name = \"corp.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n\
             primary_key = \"{KEY}\"\n"
        ),
    )
    .expect("zone.toml");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    let listen = format!("127.0.0.1:{}", port());
    let metrics = format!("127.0.0.1:{}", port());
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n"
        ),
    )
    .expect("node.toml");
    let tsig = dir.path().join("state/secrets/tsig");
    std::fs::create_dir_all(&tsig).expect("secrets/tsig");
    for directory in [tsig.parent().expect("secrets"), &tsig] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .expect("the mode of a directory");
    }
    let mut file = String::from("version = 1\n");
    for name in [KEY, OTHER] {
        file.push_str(&format!(
            "\n[[key]]\nname = \"{name}\"\nalgorithm = \"hmac-sha256\"\nsecret = \"{SECRET}\"\n\
             created_at = 1796032800\nmade = false\n"
        ));
    }
    let path = tsig.join("keys.toml");
    std::fs::write(&path, file).expect("the key file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("the mode of the key file");
    (dir, listen, metrics)
}

fn log_of(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("server.log")).unwrap_or_default()
}

/// Start the server of `dir`, with its output in `server.log`.
fn start(dir: &tempfile::TempDir) -> Running {
    let log = std::fs::File::create(dir.path().join("server.log")).expect("the log");
    let runtime: PathBuf = dir.path().join("run");
    Running {
        process: Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--runtime-dir")
            .arg(runtime)
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    }
}

/// Wait until the page of `/metrics` at `address` answers, so the listeners run.
fn ready(address: &str, dir: &tempfile::TempDir) {
    let began = Instant::now();
    loop {
        if let Ok(mut stream) = TcpStream::connect(address) {
            stream
                .set_read_timeout(Some(LIMIT))
                .expect("a read timeout");
            stream
                .write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .expect("the request goes");
            let mut page = String::new();
            if stream.read_to_string(&mut page).is_ok() && page.contains("200") {
                return;
            }
        }
        assert!(began.elapsed() < LIMIT, "no metrics:\n{}", log_of(dir));
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The answer to `query` sent over UDP from `socket` to `server`, waiting `wait` at most.
fn over_udp(socket: &UdpSocket, server: &str, query: &[u8], wait: Duration) -> Option<Vec<u8>> {
    socket.set_read_timeout(Some(wait)).expect("a read timeout");
    socket.send_to(query, server).expect("the query goes");
    let mut buffer = [0u8; 4096];
    let (read, _) = socket.recv_from(&mut buffer).ok()?;
    Some(buffer[..read].to_vec())
}

/// The answer to `query` over a new TCP connection to `server`.
fn over_tcp(server: &str, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(server).expect("a connection");
    stream
        .set_read_timeout(Some(LIMIT))
        .expect("a read timeout");
    let len = u16::try_from(query.len()).expect("a short query");
    stream
        .write_all(&len.to_be_bytes())
        .expect("the length goes");
    stream.write_all(query).expect("the query goes");
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).expect("an answer");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(head))];
    stream.read_exact(&mut answer).expect("the whole answer");
    answer
}

/// The code of `answer`, checked by `asked` where the request was signed.
fn code(answer: &[u8], asked: Option<&TsigAsked>) -> Rcode {
    match asked {
        Some(asked) => {
            let without = asked
                .check_reply(answer, now())
                .unwrap_or_else(|fault| panic!("an answer that does not check: {fault:?}"));
            Message::parse(&without).expect("an answer").rcode()
        }
        None => {
            assert!(
                dns_proto::tsig::find(answer).expect("records").is_none(),
                "an unsigned request gets no TSIG record"
            );
            Message::parse(answer).expect("an answer").rcode()
        }
    }
}

/// The denial first: over UDP, an unsigned NOTIFY and one of another held key get no answer, and
/// over TCP they get REFUSED, the second signed by its key. The control: the NOTIFY signed by the
/// key of the primaries gets NOERROR over UDP and TCP, signed. Break: the binary builds the zone
/// without the key of its primaries.
#[test]
fn a_secondary_takes_only_the_notify_of_its_key() {
    // The primary of the zone: the NOTIFY comes from its address, and its checks of the serial get
    // no answer.
    let primary = UdpSocket::bind("127.0.0.1:0").expect("a primary");
    let (dir, listen, metrics) = roots(primary.local_addr().expect("its address"));
    let _server = start(&dir);
    ready(&metrics, &dir);
    let sender = UdpSocket::bind("127.0.0.1:0").expect("a socket of the primary");
    let ours = key(KEY);
    let theirs = key(OTHER);

    assert_eq!(
        over_udp(&sender, &listen, &notify(1), SILENCE),
        None,
        "an unsigned NOTIFY over UDP\n{}",
        log_of(&dir)
    );
    let (query, _) = signed(2, &theirs);
    assert_eq!(
        over_udp(&sender, &listen, &query, SILENCE),
        None,
        "a NOTIFY of another key over UDP"
    );
    assert_eq!(code(&over_tcp(&listen, &notify(3)), None), Rcode::REFUSED);
    let (query, asked) = signed(4, &theirs);
    assert_eq!(
        code(&over_tcp(&listen, &query), Some(&asked)),
        Rcode::REFUSED
    );

    let (query, asked) = signed(5, &ours);
    let answer = over_udp(&sender, &listen, &query, LIMIT)
        .unwrap_or_else(|| panic!("no answer to the NOTIFY of the key\n{}", log_of(&dir)));
    assert_eq!(code(&answer, Some(&asked)), Rcode::NOERROR);
    let (query, asked) = signed(6, &ours);
    assert_eq!(
        code(&over_tcp(&listen, &query), Some(&asked)),
        Rcode::NOERROR
    );
}
