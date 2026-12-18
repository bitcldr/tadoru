//! A catalog zone through the built binary: the first start adopts a configuration root that holds
//! one, the listener of plain TCP transfers the records that the server builds from its member,
//! and the socket of the API reads the same member in the object `catalog`. `tadoru zone list`
//! names the catalog of each member, and `tadoru zone create --kind catalog` makes another.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use dns_proto::transfer::{Limits, Mode, Reader, Step, Transferred};
use dns_proto::{Class, Message, Name, Opcode, Question, RecordType};

mod common;
mod witness;

use witness::{a_zone_in, command, logged, said, started};

/// The rule of `zone.toml` that opens a zone to 127.0.0.1 alone.
const LOOPBACK: &str = "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n";

/// The AXFR of `apex` from the listener `listen`, read as a secondary reads it: each record as a
/// line of a master file, the SOA first.
fn transferred(listen: &str, apex: &str) -> Vec<String> {
    let to: SocketAddr = listen.parse().expect("an address this test wrote");
    let mut stream = TcpStream::connect_timeout(&to, Duration::from_secs(5)).expect("a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let name = Name::from_text(apex).expect("a name this test writes");
    let question = Question {
        name: name.clone(),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x6c01, Opcode::QUERY, question)
        .write(&mut query)
        .expect("the query writes");
    let length = u16::try_from(query.len()).expect("a short query");
    stream
        .write_all(&length.to_be_bytes())
        .expect("the length goes out");
    stream.write_all(&query).expect("the query goes out");
    let limits = Limits {
        records: 1_000,
        messages: 100,
        octets: 1 << 20,
    };
    let mut reader = Reader::new(0x6c01, name.into_owned(), Mode::Axfr, limits);
    loop {
        let mut prefix = [0u8; 2];
        stream
            .read_exact(&mut prefix)
            .expect("an answer comes back");
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut answer).expect("the whole answer");
        match reader.read(&answer).expect("the transfer reads") {
            Step::More(next) => reader = next,
            Step::Done(Transferred::Whole { soa, records }) => {
                return std::iter::once(soa)
                    .chain(records)
                    .map(|record| record.to_string())
                    .collect();
            }
            Step::Done(other) => panic!("not a whole zone: {other:?}"),
        }
    }
}

/// The body of `GET path` on the socket of the API in the runtime root `runtime`, as the user that
/// runs the server, so with no credential. Gives the status line and the body.
fn read_on_socket(runtime: &Path, path: &str) -> (String, String) {
    let mut stream = UnixStream::connect(runtime.join("api.sock")).expect("the socket answers");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
    )
    .expect("the request goes out");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head.lines().next().unwrap_or_default().to_owned();
    let body = match head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        true => unchunked(body),
        false => body.to_owned(),
    };
    (status, body)
}

/// The body of a chunked answer, its chunks joined.
fn unchunked(mut rest: &str) -> String {
    let mut body = String::new();
    while let Some((size, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).expect("a chunk size");
        if size == 0 {
            break;
        }
        body.push_str(after.get(..size).expect("the whole chunk"));
        rest = after.get(size + 2..).unwrap_or_default();
    }
    body
}

/// The binary serves a catalog zone of `zone.toml` alone. Its first start adopts the configuration
/// root, an AXFR of `catalog.invalid` from 127.0.0.1 carries the TXT `"2"` of `version` and the PTR
/// of each member at the label that the API gives, and `GET /api/zones/catalog` on the socket
/// gives the kind `catalog`. The members `m1335177.example` and `m161296.example` meet at the salt
/// 0, so the second takes the salt 1, and the label that the API gives it is the one that the
/// transfer serves. Break: a refusal of the kind kept in the judge of a revision, so the first
/// start stops, or a label of the API at the salt 0.
#[test]
fn the_binary_serves_a_catalog_zone() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    a_zone_in(
        dir.path(),
        "lab-test",
        "lab.test",
        &format!("catalog = \"catalog\"\n{LOOPBACK}"),
        1,
    );
    for (id, apex) in [
        ("m1335177", "m1335177.example"),
        ("m161296", "m161296.example"),
    ] {
        a_zone_in(dir.path(), id, apex, "catalog = \"catalog\"\n", 1);
    }
    let catalog = dir.path().join("config/zones/catalog");
    std::fs::create_dir_all(&catalog).expect("the catalog directory can be made");
    std::fs::write(
        catalog.join("zone.toml"),
        format!("name = \"catalog.invalid\"\nkind = \"catalog\"\n{LOOPBACK}"),
    )
    .expect("zone.toml can be written");
    let (_server, listen) = started(dir.path(), 1);

    let (status, body) = read_on_socket(&runtime, "/api/zones/catalog");
    assert!(
        status.contains(" 200 "),
        "{status}: {body}\n{}",
        logged(dir.path(), 1)
    );
    let row: serde_json::Value = serde_json::from_str(&body).expect("a zone of JSON");
    assert_eq!(row["kind"], "catalog", "{row}");
    let members = row["catalog"]["members"].as_array().expect("members");
    assert_eq!(members.len(), 3, "{row}");
    let label_of = |zone: &str| {
        let member = members
            .iter()
            .find(|member| member["zone"] == zone)
            .expect("the member is listed");
        (
            member["label"].as_str().expect("a label").to_owned(),
            member["name"].as_str().expect("a name").to_owned(),
            member["salt"].as_u64().expect("a salt"),
        )
    };
    let salted = label_of("m161296");
    assert_eq!(salted.2, 1, "{row}");
    assert_eq!(label_of("m1335177").2, 0, "{row}");

    let lines = transferred(&listen, "catalog.invalid");
    assert!(
        lines
            .first()
            .is_some_and(|soa| soa.starts_with("catalog.invalid. 0 IN SOA invalid. invalid. ")),
        "{lines:#?}"
    );
    assert!(
        lines.contains(&String::from("version.catalog.invalid. 0 IN TXT \"2\"")),
        "{lines:#?}"
    );
    for zone in ["lab-test", "m1335177", "m161296"] {
        let (label, name, _) = label_of(zone);
        assert!(
            lines.contains(&format!("{label}.zones.catalog.invalid. 0 IN PTR {name}")),
            "{zone}: {lines:#?}"
        );
    }
    assert!(
        lines.contains(&String::from("catalog.invalid. 0 IN NS invalid.")),
        "{lines:#?}"
    );
    assert_eq!(
        lines.len(),
        6,
        "the SOA, the NS, the version and three members: {lines:#?}"
    );

    let listed = command(dir.path(), &["zone", "list"]);
    assert!(listed.status.success(), "{}", said(&listed));
    let rows = String::from_utf8_lossy(&listed.stdout).into_owned();
    let row_of = |id: &str| {
        rows.lines()
            .find(|line| line.starts_with(&format!("{id} ")))
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert!(
        row_of("catalog").starts_with("catalog catalog.invalid. catalog "),
        "{rows}"
    );
    assert!(!row_of("catalog").contains(" in catalog "), "{rows}");
    for zone in ["lab-test", "m1335177", "m161296"] {
        assert!(
            row_of(zone).ends_with(" in catalog catalog"),
            "{zone}: {rows}"
        );
    }
    let made = command(
        dir.path(),
        &[
            "zone",
            "create",
            "cat2",
            "--name",
            "cat2.invalid",
            "--kind",
            "catalog",
        ],
    );
    assert!(made.status.success(), "{}", said(&made));
    assert!(
        said(&made).starts_with("made catalog zone cat2 for cat2.invalid as revision "),
        "{}",
        said(&made)
    );
}
