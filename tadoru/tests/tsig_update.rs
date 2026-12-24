//! An update signed by a TSIG key through the built binary, the denials first. A rule of a key
//! takes the update of its key over UDP with the default of `udp`, and refuses an unsigned update
//! and an update of another key. Behind a PROXY header, an unsigned update is refused before every
//! rule, an update of another key is refused under a rule by address that holds the claim, and the
//! update of the key applies. A restart serves what applied, and nothing else. Every wait has a
//! deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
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

/// The base64 of the secret of both keys of the key file.
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// The key that the rule of the zone names, and a key that the server holds and no rule names.
const KEY: &str = "up.lab.test.";
const OTHER: &str = "other.lab.test.";

/// The load balancer of `proxy_protocol_from`, and the client that its header names, which the rule
/// by address holds.
const BALANCER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const CLAIMED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

/// The `zone.toml` of `lab.test`: a rule of the key for the A records below the apex, with the
/// default of `udp`, and a rule of the claimed client for `addr.lab.test` over UDP.
const ZONE: &str = "name = \"lab.test\"\nkind = \"primary\"\nquery_from = [\"127.0.0.0/8\"]\n\n\
    [[update.allow]]\nkey = [\"up.lab.test\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n\n\
    [[update.allow]]\nfrom = [\"127.0.0.3\"]\nnames = [\"addr.lab.test\"]\ntypes = [\"A\"]\nudp = true\n";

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

/// The roots of the test: the zone `lab.test`, a key file of two keys, the load balancer, and
/// metrics on.
struct Roots {
    dir: tempfile::TempDir,
    listen: SocketAddr,
    metrics: String,
}

impl Roots {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let zone = dir.path().join("config/zones/lab-test");
        std::fs::create_dir_all(&zone).expect("the zone directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
        std::fs::write(zone.join("zone.toml"), ZONE).expect("zone.toml");
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        )
        .expect("records.zone");
        let listen: SocketAddr = format!("127.0.0.1:{}", port()).parse().expect("an address");
        let metrics = format!("127.0.0.1:{}", port());
        std::fs::write(
            dir.path().join("config/node.toml"),
            format!(
                "listen = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n\
                 proxy_protocol_from = [\"{BALANCER}\"]\n"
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
        let entry = |name: &str| {
            format!(
                "[[key]]\nname = \"{name}\"\nalgorithm = \"hmac-sha256\"\nsecret = \"{SECRET}\"\n\
                 created_at = 1796032800\nmade = false\n"
            )
        };
        let keys = format!(
            "version = 1\n\n{}\n{}",
            entry("up.lab.test"),
            entry("other.lab.test")
        );
        std::fs::write(&file, keys).expect("the key file");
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

    /// Start the server, with its output in `server.log`, and wait for its socket and for the zone
    /// to answer.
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
        // The zone answers once it is loaded: the SOA query gets NOERROR, not SERVFAIL.
        while !matches!(self.held("lab.test.", RecordType::SOA), Some(true)) {
            assert!(
                began.elapsed() < LIMIT,
                "the zone does not load:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        server
    }

    /// Whether the zone answers `name` of `rtype` with a record, or `None` while it answers
    /// SERVFAIL.
    fn held(&self, name: &str, rtype: RecordType) -> Option<bool> {
        let question = Question {
            name: Name::from_text(name).expect("a name"),
            qtype: rtype,
            qclass: Class::IN,
        };
        let mut query = Vec::new();
        Message::query(0x6c01, Opcode::QUERY, question)
            .write(&mut query)
            .expect("a query");
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
        let reply = exchange(&socket, &query, self.listen, Duration::from_secs(3))?;
        let message = Message::parse(&reply).expect("an answer");
        match message.rcode() {
            Rcode::SERVFAIL => None,
            _ => Some(!message.answers.is_empty()),
        }
    }

    /// The count of `dns_refused_total{reason="proxy_datagram"}` on `/metrics`.
    fn refused_behind_a_header(&self) -> u64 {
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
                    return page
                        .lines()
                        .find(|line| {
                            line.starts_with("dns_refused_total{reason=\"proxy_datagram\"}")
                        })
                        .and_then(|line| line.rsplit(' ').next())
                        .and_then(|count| count.parse().ok())
                        .unwrap_or(0);
                }
            }
            assert!(began.elapsed() < LIMIT, "no metrics:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The reply to `query` sent from `socket` to `to`, or `None` where none comes within `wait`.
fn exchange(socket: &UdpSocket, query: &[u8], to: SocketAddr, wait: Duration) -> Option<Vec<u8>> {
    socket.set_read_timeout(Some(wait)).expect("a read timeout");
    socket.send_to(query, to).expect("the query goes");
    let mut reply = [0u8; 1232];
    let (read, _) = socket.recv_from(&mut reply).ok()?;
    Some(reply[..read].to_vec())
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

/// An update of `lab.test` that adds `owner` A 192.0.2.77, with the ID `id`, signed by `signer`
/// where given, and the check of its answer.
fn adding(id: u16, owner: &str, signer: Option<&str>) -> (Vec<u8>, Option<TsigAsked>) {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]);
    Name::from_text("lab.test.")
        .expect("a name")
        .write(&mut query);
    query.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    Name::from_text(owner).expect("a name").write(&mut query);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04]);
    query.extend_from_slice(&[192, 0, 2, 77]);
    let asked =
        signer.map(|name| TsigAsked::sign(&mut query, key(name), now()).expect("a signature"));
    (query, asked)
}

/// The code of `reply`, which must check with `asked` where the update was signed, and carry no
/// TSIG record where it was not.
fn code(reply: &[u8], asked: Option<&TsigAsked>, step: &str) -> Rcode {
    match asked {
        Some(asked) => {
            let checked = asked
                .check_reply(reply, now())
                .unwrap_or_else(|fault| panic!("{step}: the reply does not check: {fault:?}"));
            Message::parse(&checked).expect("an answer").rcode()
        }
        None => {
            assert!(
                dns_proto::tsig::find(reply)
                    .expect("a reply that reads")
                    .is_none(),
                "{step}: an unsigned update got a signed reply"
            );
            Message::parse(reply).expect("an answer").rcode()
        }
    }
}

/// A PROXY version 2 header of the command PROXY, of IPv4, that names `CLAIMED` as the source of
/// a datagram to `to`.
fn header(to: SocketAddr) -> Vec<u8> {
    let mut out = vec![
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ];
    out.push(0x21);
    out.push(0x12);
    out.extend_from_slice(&12u16.to_be_bytes());
    out.extend_from_slice(&CLAIMED.octets());
    let SocketAddr::V4(to) = to else {
        panic!("an IPv4 listener")
    };
    out.extend_from_slice(&to.ip().octets());
    out.extend_from_slice(&40000u16.to_be_bytes());
    out.extend_from_slice(&to.port().to_be_bytes());
    out
}

/// The denial first, over UDP: an unsigned update and an update of another key are refused, the
/// second signed by its key. The update of the key applies with the default of `udp`. Then, from
/// the load balancer: with no header, nothing answers. Behind a header that names the client of the
/// rule by address, an unsigned update is refused before every rule and counts as
/// `proxy_datagram`. An update of the other key is refused under that rule, whose address the
/// header claims. The update of the key applies. From the client itself, with no relay, an
/// unsigned update applies under the rule by address, so that rule is live. A restart serves what
/// applied and nothing else.
///
/// The steps from the load balancer bind `127.0.0.2`, which Linux always has. On another system
/// where that bind fails, they are left out, and the test prints which.
#[test]
fn an_update_of_a_key_applies_and_the_others_are_refused() {
    let roots = Roots::new();
    let server = roots.start();
    let plain = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    let ask = |query: &[u8]| {
        exchange(&plain, query, roots.listen, LIMIT)
            .unwrap_or_else(|| panic!("no reply:\n{}", roots.log()))
    };

    let (query, _) = adding(0x6d01, "a.lab.test.", None);
    assert_eq!(code(&ask(&query), None, "unsigned"), Rcode::REFUSED);
    let (query, asked) = adding(0x6d02, "a.lab.test.", Some(OTHER));
    assert_eq!(
        code(&ask(&query), asked.as_ref(), "another key"),
        Rcode::REFUSED
    );
    assert_eq!(
        roots.held("a.lab.test.", RecordType::A),
        Some(false),
        "refused, nothing changed"
    );
    let (query, asked) = adding(0x6d03, "a.lab.test.", Some(KEY));
    assert_eq!(
        code(&ask(&query), asked.as_ref(), "the key"),
        Rcode::NOERROR
    );
    assert_eq!(
        roots.held("a.lab.test.", RecordType::A),
        Some(true),
        "the key applied"
    );

    let relay = UdpSocket::bind(SocketAddr::from((BALANCER, 0)));
    let relayed = match relay {
        Ok(relay) => {
            let wait = Duration::from_secs(2);
            let (query, _) = adding(0x6d04, "b.lab.test.", Some(KEY));
            assert_eq!(
                exchange(&relay, &query, roots.listen, wait),
                None,
                "a datagram of the load balancer without its header"
            );
            let before = roots.refused_behind_a_header();
            let (update, _) = adding(0x6d05, "addr.lab.test.", None);
            let mut query = header(roots.listen);
            query.extend_from_slice(&update);
            let reply = exchange(&relay, &query, roots.listen, LIMIT).expect("a reply");
            assert_eq!(
                code(&reply, None, "unsigned, behind a header"),
                Rcode::REFUSED
            );
            assert_eq!(
                roots.refused_behind_a_header(),
                before + 1,
                "refused before every rule"
            );
            let (update, asked) = adding(0x6d06, "addr.lab.test.", Some(OTHER));
            let mut query = header(roots.listen);
            query.extend_from_slice(&update);
            let reply = exchange(&relay, &query, roots.listen, LIMIT).expect("a reply");
            let other = code(&reply, asked.as_ref(), "another key, behind a header");
            assert_eq!(other, Rcode::REFUSED);
            assert_eq!(roots.held("addr.lab.test.", RecordType::A), Some(false));
            let (update, asked) = adding(0x6d07, "c.lab.test.", Some(KEY));
            let mut query = header(roots.listen);
            query.extend_from_slice(&update);
            let reply = exchange(&relay, &query, roots.listen, LIMIT).expect("a reply");
            assert_eq!(
                code(&reply, asked.as_ref(), "the key, behind a header"),
                Rcode::NOERROR
            );
            assert_eq!(roots.held("c.lab.test.", RecordType::A), Some(true));
            // The control: the rule by address is live, for the client itself, with no relay.
            let client = UdpSocket::bind(SocketAddr::from((CLAIMED, 0))).expect("the client");
            let (update, _) = adding(0x6d08, "addr.lab.test.", None);
            let reply = exchange(&client, &update, roots.listen, LIMIT).expect("a reply");
            assert_eq!(
                code(&reply, None, "the client of the rule by address"),
                Rcode::NOERROR
            );
            assert_eq!(roots.held("addr.lab.test.", RecordType::A), Some(true));
            true
        }
        Err(error) => {
            println!(
                "left out, because {BALANCER} does not bind here ({error}): the drop of a datagram \
                 of the load balancer without its header, the refusal of an unsigned update and of \
                 an update of another key behind a header, the update of the key behind a header, \
                 and the restart of what it applied"
            );
            false
        }
    };

    drop(server);
    let _server = roots.start();
    assert_eq!(
        roots.held("a.lab.test.", RecordType::A),
        Some(true),
        "after the restart"
    );
    if relayed {
        assert_eq!(roots.held("c.lab.test.", RecordType::A), Some(true));
        assert_eq!(roots.held("addr.lab.test.", RecordType::A), Some(true));
        assert_eq!(roots.held("b.lab.test.", RecordType::A), Some(false));
    }
    if cfg!(target_os = "linux") {
        assert!(relayed, "Linux binds every address of 127.0.0.0/8");
    }
}
