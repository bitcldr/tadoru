//! A secondary catalog zone through the built binary. `tadoru zone create --kind
//! secondary-catalog` makes one of a fake primary on loopback, which serves a catalog of one member
//! and the member zone. The refresh task of the binary copies the catalog, its sync makes the
//! member, the member copies its zone and answers for it, and the read of the catalog shows the
//! report of the task. `tadoru zone list` names the catalog of the member, and `tadoru zone catalog
//! release` reaches the task and prints its answer.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use dns_proto::{
    Class, Message, Name, Opcode, Question, RData, Record, RecordType, Serial, Soa, Ttl, TxtData,
};

mod common;
mod witness;

use witness::{command, logged, said, started_on, stop};

/// The apex of the catalog that the fake primary serves, and the one member that it lists.
const CATALOG: &str = "catalog.example.";
const MEMBER: &str = "example.com.";

/// The answer of `method path` with `body` on the socket of the API in `runtime`, as the user that
/// runs the server: the status line and the body.
fn on_socket(runtime: &Path, method: &str, path: &str, body: &str) -> (String, String) {
    let mut stream = UnixStream::connect(runtime.join("api.sock")).expect("the socket answers");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let kind = match body.is_empty() {
        true => String::new(),
        false => String::from("content-type: application/json\r\n"),
    };
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n{kind}\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("the request goes out");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    (
        head.lines().next().unwrap_or_default().to_owned(),
        body.to_owned(),
    )
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).expect("a JSON body")
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        rdata,
    )
}

fn soa(apex: &str) -> Record<'static> {
    record(
        apex,
        RData::Soa(Soa {
            mname: name("ns.example.com."),
            rname: name("admin.example.com."),
            serial: Serial::new(7),
            refresh: 3600,
            retry: 600,
            expire: 2_419_200,
            minimum: 0,
        }),
    )
}

/// The records of the zone at `apex` that the fake primary serves, between its two SOA records of
/// a transfer.
fn body_of(apex: &str) -> Vec<Record<'static>> {
    match apex {
        CATALOG => vec![
            record(CATALOG, RData::Ns(name("invalid."))),
            record(
                "version.catalog.example.",
                RData::Txt(TxtData::new(b"\x012").expect("a version").into_owned()),
            ),
            record("xcagvnti.zones.catalog.example.", RData::Ptr(name(MEMBER))),
        ],
        _ => vec![
            record(MEMBER, RData::Ns(name("ns.example.com."))),
            record("ns.example.com.", RData::A(Ipv4Addr::new(192, 0, 2, 250))),
        ],
    }
}

/// The answer of the fake primary to `query`: the SOA of the zone that it names, and over TCP the
/// whole zone in one message.
fn answer(query: &[u8], stream: bool) -> Option<Vec<u8>> {
    let query = Message::parse(query).ok()?.into_owned();
    let asked = query
        .questions
        .first()?
        .name
        .to_string()
        .to_ascii_lowercase();
    let apex = match asked.as_str() {
        CATALOG | MEMBER => asked,
        _ => return None,
    };
    let mut reply = Message::response_to(&query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers.push(soa(&apex));
    if stream {
        reply.answers.extend(body_of(&apex));
        reply.answers.push(soa(&apex));
    }
    let mut out = Vec::new();
    reply.write(&mut out).ok()?;
    Some(out)
}

/// A fake primary on a port of `127.0.0.1`, over UDP and TCP, for the whole test.
fn primary() -> SocketAddr {
    let (udp, tcp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("a TCP socket on loopback");
        let address = tcp.local_addr().expect("its address");
        if let Ok(udp) = UdpSocket::bind(address) {
            break (udp, tcp);
        }
    };
    let address = tcp.local_addr().expect("its address");
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 4096];
        while let Ok((length, sender)) = udp.recv_from(&mut buffer) {
            if let Some(reply) = answer(&buffer[..length], false) {
                let _ = udp.send_to(&reply, sender);
            }
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    return;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut query).is_err() {
                    return;
                }
                let Some(reply) = answer(&query, true) else {
                    return;
                };
                let mut framed = u16::try_from(reply.len())
                    .expect("a short zone")
                    .to_be_bytes()
                    .to_vec();
                framed.extend(reply);
                let _ = stream.write_all(&framed);
                let _ = stream.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    address
}

/// Whether the server at `listen` answers the SOA of [`MEMBER`] with authority.
fn member_answers(listen: &str) -> bool {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("a read timeout");
    let question = Question {
        name: name(MEMBER),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x5a36, Opcode::QUERY, question)
        .write(&mut query)
        .expect("the query writes");
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 1232];
    let Ok((read, _)) = socket.recv_from(&mut reply) else {
        return false;
    };
    Message::parse(&reply[..read]).is_ok_and(|reply| {
        reply.flags.authoritative()
            && reply
                .answers
                .iter()
                .any(|answer| answer.record_type() == RecordType::SOA)
    })
}

/// The binary syncs a secondary catalog zone and answers a release. Within 60 seconds of its
/// make, the list shows the member that the catalog lists, made by the catalog, the read of the
/// catalog shows `state` `valid` and the member, and the member answers its SOA with authority.
/// A release of a digest of zeros reaches the task and answers `409 catalog-not-held`. Breaks: no
/// `with_catalog_reports` in the binary, so the state stays `pending` and no member comes; no
/// `with_catalog_releases`, so the release answers `503 refresh-not-running`.
#[test]
fn the_binary_syncs_a_secondary_catalog_and_answers_a_release() {
    let primary = primary();
    let dir = tempfile::tempdir().expect("a temporary directory");
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).expect("the roots are prepared");
    std::fs::create_dir_all(&roots.runtime.path).expect("the runtime root can be made");
    let (server, listen) = started_on(dir.path(), 0, None);
    let runtime = &roots.runtime.path;
    let primary = primary.to_string();
    let made = command(
        dir.path(),
        &[
            "zone",
            "create",
            "catalog-example",
            "--name",
            "catalog.example",
            "--kind",
            "secondary-catalog",
            "--primary",
            &primary,
            "--member-name",
            "example.com",
        ],
    );
    assert!(made.status.success(), "{}", said(&made));
    assert!(
        said(&made).starts_with(&format!(
            "made secondary catalog zone catalog-example for catalog.example from {primary} as \
             revision "
        )),
        "{}",
        said(&made)
    );

    let end = Instant::now() + Duration::from_secs(60);
    let member = loop {
        let (status, list) = on_socket(runtime, "GET", "/api/zones", "");
        assert!(status.contains(" 200 "), "{status} {list}");
        let list = json(&list);
        let made = list
            .as_array()
            .expect("a list")
            .iter()
            .find(|row| row["made_by"] == "catalog-example")
            .cloned();
        if let Some(made) = made {
            break made;
        }
        let (_, read) = on_socket(runtime, "GET", "/api/zones/catalog-example", "");
        assert!(
            Instant::now() < end,
            "no member: {read}\n{}",
            logged(dir.path(), 0)
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(member["kind"], "secondary", "{member}");
    assert_eq!(member["name"], MEMBER, "{member}");
    let (_, read) = on_socket(runtime, "GET", "/api/zones/catalog-example", "");
    let read = json(&read);
    assert_eq!(read["kind"], "secondary_catalog", "{read}");
    assert_eq!(read["catalog"]["state"], "valid", "{read}");
    assert_eq!(read["catalog"]["members"][0]["label"], "xcagvnti", "{read}");
    while !member_answers(&listen) {
        assert!(
            Instant::now() < end,
            "the member never answered\n{}",
            logged(dir.path(), 0)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let listed = command(dir.path(), &["zone", "list"]);
    assert!(listed.status.success(), "{}", said(&listed));
    let lines = String::from_utf8_lossy(&listed.stdout).into_owned();
    let line_of = |id: &str| {
        lines
            .lines()
            .find(|line| line.starts_with(&format!("{id} ")))
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert!(
        line_of("catalog-example")
            .starts_with("catalog-example catalog.example. secondary_catalog "),
        "{lines}"
    );
    let member_id = member["id"].as_str().expect("an id");
    assert!(
        line_of(member_id).ends_with(" made by catalog-example"),
        "{lines}"
    );

    let none = command(
        dir.path(),
        &["zone", "catalog", "release", "catalog-example"],
    );
    assert!(none.status.success(), "{}", said(&none));
    assert_eq!(
        said(&none),
        "no plan of catalog zone catalog-example waits, so nothing was released. Its state is \
         valid\n"
    );
    let zeros = "0".repeat(64);
    let refused = command(
        dir.path(),
        &[
            "zone",
            "catalog",
            "release",
            "catalog-example",
            "--digest",
            &zeros,
        ],
    );
    assert!(!refused.status.success(), "{}", said(&refused));
    assert!(
        said(&refused).starts_with(
            "tadoru zone catalog release: no plan of catalog zone catalog-example waits for a \
             release. Nothing changed"
        ),
        "{}",
        said(&refused)
    );
    stop(server);
}
