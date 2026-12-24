//! The forward of a signed update through the built binary: a tadoru secondary forwards to a tadoru
//! primary, over UDP and over TCP. An update of a key that the secondary holds goes signed by its
//! `primary_key`, and its answer comes back signed by the key of the client. An update of a key
//! that only the primary holds goes as it came, and the client checks the answer of the primary.
//! The denial first: an unsigned update reaches no primary. Every wait has a deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dns_proto::{Class, Message, Name, Opcode, Question, Rcode, RecordType};
use tadoru_core::tsig::TsigAsked;
use tadoru_core::{TsigAlgorithm, TsigKey};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The base64 of the secret of every key.
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// The key of the clients that the secondary holds, the key of its primaries, and the key of a
/// client that only the primary holds.
const HELD: &str = "held.lab.test";
const PRIMARY_KEY: &str = "xfr.lab.test";
const FOREIGN: &str = "client.lab.test";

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

/// The roots of one server in a new directory, with the zone `lab-test` of `meta` and `records`,
/// the key file of `keys`, and a listener on loopback, which it gives.
fn roots(meta: &str, records: Option<&str>, keys: &[&str]) -> (tempfile::TempDir, SocketAddr) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let zone = dir.path().join("config/zones/lab-test");
    std::fs::create_dir_all(&zone).expect("the zone directory");
    std::fs::write(zone.join("zone.toml"), meta).expect("zone.toml");
    if let Some(records) = records {
        std::fs::write(zone.join("records.zone"), records).expect("records.zone");
    }
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    let listen: SocketAddr = format!("127.0.0.1:{}", port()).parse().expect("an address");
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml");
    let tsig = dir.path().join("state/secrets/tsig");
    std::fs::create_dir_all(&tsig).expect("secrets/tsig");
    for directory in [tsig.parent().expect("secrets"), &tsig] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .expect("the mode of a directory");
    }
    let mut file = String::from("version = 1\n");
    for name in keys {
        file.push_str(&format!(
            "\n[[key]]\nname = \"{name}\"\nalgorithm = \"hmac-sha256\"\nsecret = \"{SECRET}\"\n\
             created_at = 1796032800\nmade = false\n"
        ));
    }
    let path = tsig.join("keys.toml");
    std::fs::write(&path, file).expect("the key file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("the mode of the key file");
    (dir, listen)
}

fn log_of(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("server.log")).unwrap_or_default()
}

/// Start the server of `dir`, with its output in `server.log`, and wait for its socket.
fn start(dir: &Path) -> Running {
    let log = std::fs::File::create(dir.join("server.log")).expect("the log");
    let mut server = Running {
        process: Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir)
            .arg("--runtime-dir")
            .arg(dir.join("run"))
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    };
    let began = Instant::now();
    while std::os::unix::net::UnixStream::connect(dir.join("run/api.sock")).is_err() {
        if let Some(status) = server.process.try_wait().expect("a status") {
            panic!("the server ended with {status}:\n{}", log_of(dir));
        }
        assert!(began.elapsed() < LIMIT, "no socket:\n{}", log_of(dir));
        std::thread::sleep(Duration::from_millis(50));
    }
    server
}

/// Whether `GET path` on the socket of the API of `dir` answers 200.
fn served(dir: &Path, path: &str) -> bool {
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(dir.join("run/api.sock")) else {
        return false;
    };
    if stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .is_err()
    {
        return false;
    }
    let asked = write!(
        stream,
        "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    );
    let mut answer = String::new();
    asked.is_ok() && stream.read_to_string(&mut answer).is_ok() && answer.contains(" 200 ")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

fn key(name: &str) -> Arc<TsigKey> {
    let secret = base64::engine::general_purpose::STANDARD
        .decode(SECRET)
        .expect("base64");
    Arc::new(
        TsigKey::new(
            &Name::from_text(name).expect("a name"),
            TsigAlgorithm::HmacSha256,
            &secret,
        )
        .expect("a key"),
    )
}

/// An update of `lab.test` that adds `owner` A 192.0.2.77 with the ID `id`, signed by `signer`
/// where given, and the check of its answer.
fn adding(id: u16, owner: &str, signer: Option<&str>) -> (Vec<u8>, Option<TsigAsked>) {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]);
    Name::from_text("lab.test.")
        .expect("a name")
        .write(&mut query);
    query.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    Name::from_text(owner).expect("a name").write(&mut query);
    query.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 77]);
    let asked =
        signer.map(|name| TsigAsked::sign(&mut query, key(name), now()).expect("a signature"));
    (query, asked)
}

/// The reply to `query` at `to` over UDP or TCP, within `wait`.
fn exchange(query: &[u8], to: SocketAddr, tcp: bool, wait: Duration) -> Option<Vec<u8>> {
    if tcp {
        let mut stream = TcpStream::connect_timeout(&to, wait).ok()?;
        stream.set_read_timeout(Some(wait)).ok()?;
        let mut framed = u16::try_from(query.len()).ok()?.to_be_bytes().to_vec();
        framed.extend_from_slice(query);
        stream.write_all(&framed).ok()?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).ok()?;
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut reply).ok()?;
        return Some(reply);
    }
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket.set_read_timeout(Some(wait)).expect("a read timeout");
    socket.send_to(query, to).expect("the query goes");
    let mut reply = [0u8; 4096];
    let (read, _) = socket.recv_from(&mut reply).ok()?;
    Some(reply[..read].to_vec())
}

/// Whether the server at `to` answers `name` A with a record.
fn holds(to: SocketAddr, name: &str) -> bool {
    let question = Question {
        name: Name::from_text(name).expect("a name"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x6c01, Opcode::QUERY, question)
        .write(&mut query)
        .expect("a query");
    exchange(&query, to, false, Duration::from_secs(3)).is_some_and(|reply| {
        Message::parse(&reply).is_ok_and(|message| !message.answers.is_empty())
    })
}

/// The denial first: an unsigned update gets REFUSED and adds nothing at the primary. Then over UDP
/// and over TCP, an update of the held key and one of the foreign key each apply at the primary,
/// and the client checks each answer. Break: answer every update of a secondary REFUSED as before,
/// or relay a foreign answer with the ID of the exchange.
#[test]
fn a_secondary_forwards_a_signed_update_to_its_primary() {
    let (primary_dir, primary) = roots(
        "name = \"lab.test\"\nkind = \"primary\"\nquery_from = [\"127.0.0.0/8\"]\n\n\
         [[update.allow]]\nkey = [\"xfr.lab.test\", \"client.lab.test\"]\nnames = [\"*.lab.test\"]\n\
         types = [\"A\"]\n\n[[transfer.allow]]\nkey = [\"xfr.lab.test\"]\n",
        Some(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        ),
        &[PRIMARY_KEY, FOREIGN],
    );
    let _primary = start(primary_dir.path());
    let (secondary_dir, secondary) = roots(
        &format!(
            "name = \"lab.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n\
             primary_key = \"xfr.lab.test\"\nquery_from = [\"127.0.0.0/8\"]\n\n\
             [[update.forward]]\nkey = [\"held.lab.test\"]\n\n\
             [[update.forward]]\nfrom = [\"127.0.0.0/8\"]\n"
        ),
        None,
        &[PRIMARY_KEY, HELD],
    );
    let _secondary = start(secondary_dir.path());
    let logs = || {
        format!(
            "primary:\n{}\nsecondary:\n{}",
            log_of(primary_dir.path()),
            log_of(secondary_dir.path())
        )
    };

    let began = Instant::now();
    for dir in [primary_dir.path(), secondary_dir.path()] {
        while !served(dir, "/api/zones/lab-test") {
            assert!(began.elapsed() < LIMIT, "no zone:\n{}", logs());
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    while !holds(primary, "ns.lab.test.") {
        assert!(
            began.elapsed() < LIMIT,
            "the primary does not answer:\n{}",
            logs()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let (unsigned, _) = adding(0x7101, "plain.lab.test.", None);
    let refused = loop {
        if let Some(reply) = exchange(&unsigned, secondary, true, Duration::from_secs(3)) {
            break reply;
        }
        assert!(began.elapsed() < LIMIT, "no answer:\n{}", logs());
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(
        Message::parse(&refused).expect("an answer").rcode(),
        Rcode::REFUSED
    );
    assert!(!holds(primary, "plain.lab.test."));

    let cases = [
        (0x7102, "held-udp.lab.test.", HELD, false),
        (0x7103, "held-tcp.lab.test.", HELD, true),
        (0x7104, "foreign-udp.lab.test.", FOREIGN, false),
        (0x7105, "foreign-tcp.lab.test.", FOREIGN, true),
    ];
    for (id, owner, signer, tcp) in cases {
        let (update, asked) = adding(id, owner, Some(signer));
        let reply = exchange(&update, secondary, tcp, Duration::from_secs(10))
            .unwrap_or_else(|| panic!("{owner}: no answer\n{}", logs()));
        let checked = asked
            .expect("a signed update")
            .check_reply(&reply, now())
            .unwrap_or_else(|fault| panic!("{owner}: {fault}\n{}", logs()));
        assert_eq!(
            Message::parse(&checked).expect("an answer").rcode(),
            Rcode::NOERROR,
            "{owner}\n{}",
            logs()
        );
        assert!(holds(primary, owner), "{owner} at the primary\n{}", logs());
    }
}

/// A TCP connection to `to` that a load balancer opens for the client `source`, with a PROXY
/// header of version 1, and the update `query` in one frame.
fn proxied(to: SocketAddr, source: &str, query: &[u8]) -> TcpStream {
    let named: SocketAddr = source.parse().expect("a client");
    let mut stream = TcpStream::connect_timeout(&to, Duration::from_secs(3)).expect("a connection");
    let header = format!(
        "PROXY TCP4 {} {} {} {}\r\n",
        named.ip(),
        to.ip(),
        named.port(),
        to.port()
    );
    let mut sent = header.into_bytes();
    sent.extend_from_slice(&u16::try_from(query.len()).expect("a length").to_be_bytes());
    sent.extend_from_slice(query);
    stream.write_all(&sent).expect("the update goes");
    stream
}

/// The answer on `stream` within `wait`, or `None`.
fn answer_of(stream: &mut TcpStream, wait: Duration) -> Option<Vec<u8>> {
    stream.set_read_timeout(Some(wait)).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut reply).ok()?;
    Some(reply)
}

/// Two clients behind one address of a load balancer are two clients by the ports that its PROXY
/// headers name. A held update goes to a primary that never answers. The same signed message from
/// another named port is a copy, which gets a signed SERVFAIL. From the first named port, through
/// another connection of the load balancer, it is a resend, which gets no answer. The primary gets
/// the update once. Break: drop the named port at the TCP ingress.
#[test]
fn two_clients_behind_one_proxy_address_are_two_clients_by_their_ports() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a primary");
    let primary = silent.local_addr().expect("an address");
    let updates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let updates = Arc::clone(&updates);
        std::thread::spawn(move || {
            for mut stream in silent.incoming().flatten() {
                let updates = Arc::clone(&updates);
                std::thread::spawn(move || {
                    let mut head = [0u8; 5];
                    if stream.read_exact(&mut head).is_ok() && (head[4] >> 3) & 0x0f == 5 {
                        updates.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    let mut rest = [0u8; 512];
                    while stream.read(&mut rest).is_ok_and(|read| read > 0) {}
                });
            }
        });
    }
    let (dir, secondary) = roots(
        &format!(
            "name = \"lab.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n\
             primary_key = \"xfr.lab.test\"\n\
             query_from = [\"127.0.0.0/8\", \"198.51.100.0/24\"]\n\n\
             [[update.forward]]\nkey = [\"held.lab.test\"]\n"
        ),
        None,
        &[PRIMARY_KEY, HELD],
    );
    let node = dir.path().join("config/node.toml");
    let mut text = std::fs::read_to_string(&node).expect("node.toml");
    text.push_str("proxy_protocol_from = [\"127.0.0.0/8\"]\n");
    std::fs::write(&node, text).expect("node.toml");
    std::fs::write(
        dir.path().join("config/server.toml"),
        "resolution_deadline_ms = 10000\n",
    )
    .expect("server.toml");
    let _secondary = start(dir.path());
    let began = Instant::now();
    while !served(dir.path(), "/api/zones/lab-test") {
        assert!(began.elapsed() < LIMIT, "no zone:\n{}", log_of(dir.path()));
        std::thread::sleep(Duration::from_millis(100));
    }
    let (update, _) = adding(0x7201, "proxied.lab.test.", Some(HELD));
    let first = proxied(secondary, "198.51.100.7:5000", &update);
    while updates.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        assert!(
            began.elapsed() < LIMIT,
            "no forward:\n{}",
            log_of(dir.path())
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut copy = proxied(secondary, "198.51.100.7:5001", &update);
    let reply = answer_of(&mut copy, Duration::from_secs(5))
        .unwrap_or_else(|| panic!("no answer to the copy:\n{}", log_of(dir.path())));
    let message = Message::parse(&reply).expect("an answer");
    assert_eq!(message.rcode(), Rcode::SERVFAIL, "the copy");
    assert!(
        dns_proto::tsig::find(&reply).ok().flatten().is_some(),
        "a signed answer"
    );
    let mut resend = proxied(secondary, "198.51.100.7:5000", &update);
    assert!(
        answer_of(&mut resend, Duration::from_secs(2)).is_none(),
        "the resend gets no answer"
    );
    assert_eq!(updates.load(std::sync::atomic::Ordering::SeqCst), 1);
    drop(first.shutdown(std::net::Shutdown::Both));
}
