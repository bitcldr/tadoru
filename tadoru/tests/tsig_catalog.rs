//! A secondary catalog zone that names `primary_key`, through the built binary, against the built
//! binary as the producer of the catalog. The producer lets the catalog and its member be
//! transferred by a rule of the key alone. The consumer copies its catalog signed, makes the member,
//! and the member copies its zone with the key of `[member]`. The member takes the rule of a key
//! alone of `[member]` too, so the consumer transfers it only to a request signed by the key, and
//! the catalog takes only a NOTIFY signed by its key. The denials come first, and every wait has a
//! deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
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

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The keys of the test: the key of the catalog's own copy, the key of `[member]` for the primaries
/// of each member, and the key of the rule of `[member]` that lets a member be transferred from the
/// consumer. Each has the same secret, in base64. Three names, so a member that takes another key
/// than its own fails.
const CATALOG_KEY: &str = "catalog.key.test";
const MEMBER_KEY: &str = "member.key.test";
const RULE_KEY: &str = "rule.key.test";
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// The member that the producer lists.
const MEMBER: &str = "shop.partner.test";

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

/// The key `name` of the test.
fn key(name: &str) -> Arc<TsigKey> {
    let secret = base64::engine::general_purpose::STANDARD
        .decode(SECRET)
        .expect("the secret reads");
    let name = Name::from_text(name).expect("the key name");
    Arc::new(TsigKey::new(&name, TsigAlgorithm::HmacSha256, &secret).expect("the key"))
}

/// The roots of one server in a new directory, with each zone of `zones`, its id, its `zone.toml`
/// and its `records.zone` where it has one, a key file of the keys `keys`, and a listener on
/// loopback, which it gives.
fn roots(zones: &[(&str, String, Option<&str>)], keys: &[&str]) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    for (id, meta, records) in zones {
        let zone = dir.path().join("config/zones").join(id);
        std::fs::create_dir_all(&zone).expect("the zone directory");
        std::fs::write(zone.join("zone.toml"), meta).expect("zone.toml");
        if let Some(records) = records {
            std::fs::write(zone.join("records.zone"), records).expect("records.zone");
        }
    }
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    let listen = format!("127.0.0.1:{}", port());
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml");
    if !keys.is_empty() {
        let tsig = dir.path().join("state/secrets/tsig");
        std::fs::create_dir_all(&tsig).expect("secrets/tsig");
        for directory in [tsig.parent().expect("secrets"), &tsig] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                .expect("the mode of a directory");
        }
        let mut file = String::from("version = 1\n");
        for name in keys {
            file.push_str(&format!(
                "\n[[key]]\nname = \"{name}\"\nalgorithm = \"hmac-sha256\"\n\
                 secret = \"{SECRET}\"\ncreated_at = 1796032800\nmade = false\n"
            ));
        }
        let path = tsig.join("keys.toml");
        std::fs::write(&path, file).expect("the key file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("the mode of the key file");
    }
    (dir, listen)
}

fn log_of(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("server.log")).unwrap_or_default()
}

/// Start the server of `dir`, with its output in `server.log`.
fn start(dir: &Path) -> Running {
    let log = std::fs::File::create(dir.join("server.log")).expect("the log");
    Running {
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
    }
}

/// The body of `GET path` on the socket of the API of `dir`, once the socket answers 200.
fn get(dir: &Path, path: &str) -> Option<serde_json::Value> {
    let mut stream = UnixStream::connect(dir.join("run/api.sock")).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    )
    .ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    head.contains(" 200 ")
        .then(|| serde_json::from_str(body).ok())?
}

/// Wait until `done` gives a value from the server of `dir`.
fn wait_for<T>(dir: &Path, what: &str, done: impl Fn() -> Option<T>) -> T {
    let began = Instant::now();
    loop {
        if let Some(found) = done() {
            return found;
        }
        assert!(began.elapsed() < LIMIT, "no {what}:\n{}", log_of(dir));
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The `last_try` of the zone `id` at the server of `dir`, once one ended.
fn last_try(dir: &Path, id: &str) -> serde_json::Value {
    wait_for(dir, "try", || {
        get(dir, &format!("/api/zones/{id}"))
            .map(|read| read["secondary"]["last_try"].clone())
            .filter(|last| !last.is_null())
    })
}

/// A query of `apex` of `rtype` with the ID `id`, opcode `opcode`, and `flags` in the second octet
/// of the header.
fn query(apex: &str, rtype: u16, id: u16, opcode_flags: u8) -> Vec<u8> {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend_from_slice(&[opcode_flags, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in apex.split('.') {
        wire.push(u8::try_from(label.len()).expect("a short label"));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire.extend_from_slice(&rtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1]);
    wire
}

/// The first message of the answer to `query` over a new TCP connection to `server`.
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

/// The code of the first message `answer`, checked by `asked` where the request was signed, and
/// whether it holds records of the zone.
fn code(answer: &[u8], asked: Option<&TsigAsked>) -> (Rcode, bool) {
    let message = match asked {
        Some(asked) => {
            let mut stream = asked.stream();
            let without = stream
                .next(answer, now())
                .unwrap_or_else(|fault| panic!("an answer that does not check: {fault:?}"))
                .into_owned();
            Message::parse(&without).expect("an answer").into_owned()
        }
        None => Message::parse(answer).expect("an answer").into_owned(),
    };
    (message.rcode(), !message.answers.is_empty())
}

/// The answer to `query` sent over UDP to `server`, or `None` where none comes within two seconds.
fn over_udp(server: &str, query: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("a read timeout");
    socket.send_to(query, server).expect("the query goes");
    let mut buffer = [0u8; 4096];
    let (read, _) = socket.recv_from(&mut buffer).ok()?;
    Some(buffer[..read].to_vec())
}

/// `query` signed by the key `name` now, and the check of its answer.
fn signed(mut query: Vec<u8>, name: &str) -> (Vec<u8>, TsigAsked) {
    let asked = TsigAsked::sign(&mut query, key(name), now()).expect("a signature");
    (query, asked)
}

/// The code of a single answer `answer`, checked by `asked`, signed or not.
fn checked(answer: &[u8], asked: &TsigAsked) -> Rcode {
    let without = asked.check_reply(answer, now()).expect("a signed answer");
    Message::parse(&without).expect("an answer").rcode()
}

/// The `zone.toml` files of the producer: the catalog `catalog.test`, transferred by a rule of
/// [`CATALOG_KEY`] alone, and the primary [`MEMBER`] that it lists, by a rule of [`MEMBER_KEY`]
/// alone.
fn producer() -> Vec<(&'static str, String, Option<&'static str>)> {
    let rule = |key: &str| format!("\n[[transfer.allow]]\nkey = [\"{key}\"]\n");
    vec![
        (
            "catalog",
            format!(
                "name = \"catalog.test\"\nkind = \"catalog\"\n{}",
                rule(CATALOG_KEY)
            ),
            None,
        ),
        (
            "shop",
            format!(
                "name = \"{MEMBER}\"\ncatalog = \"catalog\"\n{}",
                rule(MEMBER_KEY)
            ),
            Some(
                "$TTL 300\n@ IN SOA ns admin ( 10 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\nwww IN A 192.0.2.2\n",
            ),
        ),
    ]
}

/// The secondary catalog zone of the consumer, from `primary`, with `lines`.
fn consumer(primary: &str, lines: &str) -> Vec<(&'static str, String, Option<&'static str>)> {
    vec![(
        "catalog-test",
        format!(
            "name = \"catalog.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{primary}\"]\n\
             member_names = [\"partner.test\"]\n{lines}"
        ),
        None,
    )]
}

/// The denial first: a consumer that names no key gets no catalog, and makes no member. Then the
/// consumer names [`CATALOG_KEY`] for its own copy, [`MEMBER_KEY`] in `[member]` for the primaries
/// of each member, and a rule of [`RULE_KEY`] alone in `[member]`. It copies its catalog, makes the
/// member, and the member loads, which it can only under [`MEMBER_KEY`]. Against that live member:
/// an AXFR unsigned, or signed by either other key, is refused, and one signed by [`RULE_KEY`] is
/// answered. A NOTIFY of the member signed by [`MEMBER_KEY`] is taken, over TCP and UDP. One signed
/// by [`CATALOG_KEY`] is refused over TCP and dropped over UDP, and an unsigned one is dropped over
/// UDP. The catalog takes only a NOTIFY signed by [`CATALOG_KEY`]. Breaks: the catalog without its
/// own key in its copy, a member that takes the catalog's key or no key of `[member]`, and a member
/// that takes the rule of `[member]` without its key.
#[test]
fn a_catalog_and_its_members_go_signed() {
    let (producer_dir, primary) = roots(&producer(), &[CATALOG_KEY, MEMBER_KEY]);
    let _producer = start(producer_dir.path());
    wait_for(producer_dir.path(), "producer", || {
        get(producer_dir.path(), "/api/zones/catalog")
    });

    let (plain, _) = roots(&consumer(&primary, ""), &[]);
    let _plain = start(plain.path());
    let last = last_try(plain.path(), "catalog-test");
    assert_eq!(
        last["outcome"],
        "failed",
        "{last}\n{}",
        log_of(plain.path())
    );
    let zones = get(plain.path(), "/api/zones").expect("the list");
    assert!(
        !zones
            .as_array()
            .expect("a list")
            .iter()
            .any(|row| row["made_by"] == "catalog-test"),
        "{zones}"
    );

    let lines = format!(
        "primary_key = \"{CATALOG_KEY}\"\n\n[member]\nprimary_key = \"{MEMBER_KEY}\"\n\n\
         [[member.transfer.allow]]\nkey = [\"{RULE_KEY}\"]\n"
    );
    let (dir, listen) = roots(
        &consumer(&primary, &lines),
        &[CATALOG_KEY, MEMBER_KEY, RULE_KEY],
    );
    let _consumer = start(dir.path());
    let member = wait_for(dir.path(), "member", || {
        get(dir.path(), "/api/zones")?
            .as_array()?
            .iter()
            .find(|row| row["made_by"] == "catalog-test")
            .and_then(|row| row["id"].as_str().map(str::to_owned))
    });
    let last = wait_for(dir.path(), "loaded member", || {
        let last =
            get(dir.path(), &format!("/api/zones/{member}"))?["secondary"]["last_try"].clone();
        (last["outcome"] == "loaded").then_some(last)
    });
    assert_eq!(last["outcome"], "loaded", "{last}");

    const AXFR: u16 = 252;
    const SOA: u16 = 6;
    // A query, and a NOTIFY: opcode 4 and AA.
    let (ask, notify) = (0x00, 0x24);
    let (rcode, _) = code(&over_tcp(&listen, &query(MEMBER, AXFR, 1, ask)), None);
    assert_eq!(rcode, Rcode::REFUSED, "an unsigned AXFR of the member");
    for (id, other) in [(2, CATALOG_KEY), (3, MEMBER_KEY)] {
        let (wire, asked) = signed(query(MEMBER, AXFR, id, ask), other);
        let (rcode, _) = code(&over_tcp(&listen, &wire), Some(&asked));
        assert_eq!(
            rcode,
            Rcode::REFUSED,
            "an AXFR of the member signed by {other}"
        );
    }
    let (wire, asked) = signed(query(MEMBER, AXFR, 4, ask), RULE_KEY);
    let (rcode, records) = code(&over_tcp(&listen, &wire), Some(&asked));
    assert_eq!(
        (rcode, records),
        (Rcode::NOERROR, true),
        "a signed AXFR of the member\n{}",
        log_of(dir.path())
    );

    // The NOTIFY gate of the member, which it takes with the key of `[member]`.
    assert_eq!(
        over_udp(&listen, &query(MEMBER, SOA, 5, notify)),
        None,
        "an unsigned NOTIFY of the member over UDP"
    );
    let (wire, _) = signed(query(MEMBER, SOA, 6, notify), CATALOG_KEY);
    assert_eq!(
        over_udp(&listen, &wire),
        None,
        "a NOTIFY of the member signed by the catalog's key over UDP"
    );
    let (wire, asked) = signed(query(MEMBER, SOA, 7, notify), CATALOG_KEY);
    assert_eq!(checked(&over_tcp(&listen, &wire), &asked), Rcode::REFUSED);
    let (wire, asked) = signed(query(MEMBER, SOA, 8, notify), MEMBER_KEY);
    assert_eq!(checked(&over_tcp(&listen, &wire), &asked), Rcode::NOERROR);
    let (wire, asked) = signed(query(MEMBER, SOA, 9, notify), MEMBER_KEY);
    let answer = over_udp(&listen, &wire).expect("an answer to the NOTIFY of the key");
    assert_eq!(checked(&answer, &asked), Rcode::NOERROR);

    // The NOTIFY gate of the catalog, which takes its own key alone.
    let (rcode, _) = code(
        &over_tcp(&listen, &query("catalog.test", SOA, 10, notify)),
        None,
    );
    assert_eq!(rcode, Rcode::REFUSED, "an unsigned NOTIFY of the catalog");
    let (wire, asked) = signed(query("catalog.test", SOA, 11, notify), MEMBER_KEY);
    assert_eq!(checked(&over_tcp(&listen, &wire), &asked), Rcode::REFUSED);
    let (wire, asked) = signed(query("catalog.test", SOA, 12, notify), CATALOG_KEY);
    assert_eq!(
        checked(&over_tcp(&listen, &wire), &asked),
        Rcode::NOERROR,
        "a signed NOTIFY of the catalog"
    );
}
