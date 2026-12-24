//! The built binary over a key file of one TSIG key: before any change of a key, `/metrics` shows
//! the gauge of the keys at 1, a query signed by the key is answered signed over UDP and over TCP,
//! and a key that the server does not hold gets BADKEY. Every wait has a deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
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

/// The base64 of the secret of the key file.
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// The name of the key of the key file.
const KEY: &str = "xfr.lab.test.";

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

/// The roots of the test: one primary zone, `lab.test`, a key file of one key, and metrics on.
struct Roots {
    dir: tempfile::TempDir,
    listen: String,
    metrics: String,
}

impl Roots {
    fn new() -> Self {
        Self::with_zone("name = \"lab.test\"\nkind = \"primary\"\n")
    }

    /// The roots with `meta` as the `zone.toml` of `lab.test`.
    fn with_zone(meta: &str) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let zone = dir.path().join("config/zones/lab-test");
        std::fs::create_dir_all(&zone).expect("the zone directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
        std::fs::write(zone.join("zone.toml"), meta).expect("zone.toml");
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .expect("records.zone");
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
        let file = tsig.join("keys.toml");
        std::fs::write(
            &file,
            format!(
                "version = 1\n\n[[key]]\nname = \"xfr.lab.test\"\nalgorithm = \"hmac-sha256\"\n\
                 secret = \"{SECRET}\"\ncreated_at = 1796032800\nmade = false\n"
            ),
        )
        .expect("the key file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .expect("the mode of the key file");
        Self {
            dir,
            listen,
            metrics,
        }
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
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

    /// The page of `/metrics`, once it answers.
    fn metrics(&self) -> String {
        let began = Instant::now();
        loop {
            if let Ok(mut stream) = TcpStream::connect(&self.metrics) {
                stream
                    .set_read_timeout(Some(LIMIT))
                    .expect("a read timeout");
                stream
                    .write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
                    .expect("the request goes");
                let mut page = String::new();
                if stream.read_to_string(&mut page).is_ok() && page.contains("200") {
                    return page;
                }
            }
            assert!(began.elapsed() < LIMIT, "no metrics:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The answer over UDP to `query`, with a few tries for the load of the zone.
    fn over_udp(&self, query: &[u8]) -> Vec<u8> {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("a read timeout");
        for _ in 0..10 {
            socket.send_to(query, &self.listen).expect("the query goes");
            let mut reply = [0u8; 1232];
            if let Ok((read, _)) = socket.recv_from(&mut reply) {
                let answer = reply[..read].to_vec();
                // An answer of the zone, not the SERVFAIL of a start that still loads it.
                if Message::parse(&answer).is_ok_and(|message| message.rcode() != Rcode::SERVFAIL) {
                    return answer;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("no answer over UDP:\n{}", self.log());
    }

    /// The answer over TCP to `query`.
    fn over_tcp(&self, query: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(&self.listen).expect("a connection");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        let length = u16::try_from(query.len()).expect("a length");
        stream.write_all(&length.to_be_bytes()).expect("the length");
        stream.write_all(query).expect("the query");
        let mut length = [0u8; 2];
        stream
            .read_exact(&mut length)
            .expect("the length of the answer");
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut answer).expect("the answer");
        answer
    }
}

/// The seconds of the wall clock.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// The key `name` of `hmac-sha256` with the secret of the key file.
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

/// The SOA query of `lab.test`, signed by `key`, and the check of its answer.
fn signed(key: &Arc<TsigKey>) -> (Vec<u8>, TsigAsked) {
    let question = Question {
        name: Name::from_text("lab.test.").expect("a name"),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x7c03, Opcode::QUERY, question)
        .write(&mut query)
        .expect("a query");
    let asked = TsigAsked::sign(&mut query, Arc::clone(key), now()).expect("a signature");
    (query, asked)
}

/// A query signed by the key of the file is answered signed over UDP and over TCP, and an unknown
/// key gets BADKEY. Then, with no change of a key, the gauge shows the key of the file, and the
/// counter of requests counts two `valid` and one `badkey`. Break: `build_query_path` hands no set
/// to the service, and the signed query over UDP gets BADKEY. Break: no republish of the gauge
/// after the recorder, and the gauge shows 0.
#[test]
fn a_signed_query_is_answered_signed_by_the_key_of_the_file() {
    let roots = Roots::new();
    let server = roots.start();
    let ours = key(KEY);
    let (query, asked) = signed(&ours);
    let answer = roots.over_udp(&query);
    let without = asked
        .check_reply(&answer, now())
        .unwrap_or_else(|fault| panic!("over UDP: {fault:?}\n{}", roots.log()));
    assert_eq!(
        Message::parse(&without).expect("an answer").rcode(),
        Rcode::NOERROR
    );
    let (query, asked) = signed(&ours);
    let answer = roots.over_tcp(&query);
    asked
        .check_reply(&answer, now())
        .unwrap_or_else(|fault| panic!("over TCP: {fault:?}"));
    let (query, _) = signed(&key("other.lab.test."));
    let answer = roots.over_tcp(&query);
    let found = dns_proto::tsig::find(&answer)
        .expect("a refusal that reads")
        .expect("a TSIG record");
    assert_eq!(found.record().error(), dns_proto::tsig::TsigError::BADKEY);
    // No query changes a key, so the gauge still holds the value of the start.
    let page = roots.metrics();
    assert!(
        page.lines().any(|line| line == "dns_tsig_keys 1"),
        "the gauge with no change of a key:\n{page}"
    );
    assert!(
        page.contains("dns_tsig_requests_total{outcome=\"valid\"} 2"),
        "{page}"
    );
    assert!(
        page.contains("dns_tsig_requests_total{outcome=\"badkey\"} 1"),
        "{page}"
    );
    drop(server);
}

/// The built binary over a zone whose rule of transfers names the key of the file and a key that
/// the file does not hold: the start warns of the missing key alone, by its place and with no part
/// of its name, the key holder transfers, an
/// unsigned client does not, and a remove of the key in use over the socket is refused with its
/// place. Break: the binary hands the key set to no revision, so no warning comes.
#[test]
fn a_rule_of_a_key_reads_the_keys_of_the_server() {
    let roots = Roots::with_zone(
        "name = \"lab.test\"\nkind = \"primary\"\n\n[[transfer.allow]]\n\
         key = [\"xfr.lab.test\", \"gone.lab.test\"]\n",
    );
    let server = roots.start();
    let warned = "zone lab-test names a TSIG key at transfer.allow[0].key[1] that this server does \
                  not hold";
    let began = Instant::now();
    while !roots.log().contains(warned) {
        assert!(began.elapsed() < LIMIT, "no warning:\n{}", roots.log());
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !roots.log().contains("transfer.allow[0].key[0]") && !roots.log().contains("gone.lab"),
        "{}",
        roots.log()
    );
    // An IXFR at the serial of the zone: the one SOA to the key holder, REFUSED unsigned.
    let ixfr = || {
        let question = Question {
            name: Name::from_text("lab.test.").expect("a name"),
            qtype: RecordType::IXFR,
            qclass: Class::IN,
        };
        let mut message = Message::query(0x5a5a, Opcode::QUERY, question);
        message.authorities.push(dns_proto::Record::new(
            Name::from_text("lab.test.").expect("a name"),
            Class::IN,
            dns_proto::Ttl::new(300).expect("a ttl"),
            dns_proto::RData::Soa(dns_proto::Soa {
                mname: Name::from_text("ns.lab.test.").expect("a name"),
                rname: Name::from_text("admin.lab.test.").expect("a name"),
                serial: dns_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 300,
            }),
        ));
        let mut bytes = Vec::new();
        message.write(&mut bytes).expect("a query");
        bytes
    };
    let unsigned = roots.over_tcp(&ixfr());
    assert_eq!(
        Message::parse(&unsigned).expect("an answer").rcode(),
        Rcode::REFUSED
    );
    let mut query = ixfr();
    let asked = TsigAsked::sign(&mut query, key(KEY), now()).expect("a signature");
    let answer = roots.over_tcp(&query);
    let without = asked
        .check_reply(&answer, now())
        .unwrap_or_else(|fault| panic!("{fault:?}\n{}", roots.log()));
    assert_eq!(
        Message::parse(&without).expect("an answer").rcode(),
        Rcode::NOERROR
    );
    let removed = Command::new(BINARY)
        .arg("--data-dir")
        .arg(roots.dir.path())
        .arg("--runtime-dir")
        .arg(roots.runtime())
        .args(["tsig", "remove", "xfr.lab.test"])
        .stdin(Stdio::null())
        .output()
        .expect("the command runs");
    let said = String::from_utf8_lossy(&removed.stderr);
    assert_eq!(removed.status.code(), Some(1), "{said}");
    assert!(
        said.contains("names the key xfr.lab.test, at zone lab-test at transfer.allow[0].key"),
        "{said}"
    );
    drop(server);
}
