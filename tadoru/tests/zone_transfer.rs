//! A zone transfer through the built binary. The binary does not open the serial witness yet, so
//! its listeners refuse every transfer, whatever rule a file names (ADR-191,
//! `12-zone-replication/02-axfr.md`). The manual says a transfer is refused, and this holds it.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use dns_proto::{Class, Edns, Message, Name, Opcode, Question, Rcode, RecordType};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// A server this test started, killed when the test ends.
struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Write `node.toml` with a free port and start the server on the roots under `dir`, with a fresh
/// port where a start ended because its port was taken. Gives the server and its address. What
/// it wrote to stderr is in `stderr.log` in `dir`.
fn started(dir: &Path) -> (Server, String) {
    let runtime = dir.join("run");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    for _ in 0..3 {
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            dir.join("config").join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
        let log = std::fs::File::create(dir.join("stderr.log")).expect("the log can be made");
        let process = Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir)
            .arg("--runtime-dir")
            .arg(&runtime)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("the server starts");
        let mut server = Server { process };
        for _ in 0..200 {
            if std::os::unix::net::UnixStream::connect(runtime.join("api.sock")).is_ok() {
                return (server, listen);
            }
            if server.process.try_wait().expect("a status").is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let logged = std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default();
    panic!("the server did not answer at three starts:\n{logged}");
}

/// Write the primary zone `id` at `apex`, at serial 1, with `rules` after its `kind` in
/// `zone.toml`.
fn zone(dir: &Path, id: &str, apex: &str, rules: &str) {
    let zone = dir.join("config").join("zones").join(id);
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::write(
        zone.join("zone.toml"),
        format!("name = \"{apex}\"\nkind = \"primary\"\n{rules}"),
    )
    .expect("zone.toml can be written");
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .expect("records.zone can be written");
}

/// A query for `apex` of `qtype`, with an OPT record as `dig` sends one, so a refusal can carry
/// its Extended DNS Error.
fn query(id: u16, apex: &str, qtype: RecordType) -> Vec<u8> {
    let question = Question {
        name: Name::from_text(apex).expect("a name this test writes"),
        qtype,
        qclass: Class::IN,
    };
    let mut query = Message::query(id, Opcode::QUERY, question);
    query.edns = Some(Edns::new(1232));
    let mut bytes = Vec::new();
    query.write(&mut bytes).expect("the query writes");
    bytes
}

/// Send `message` on `stream` with its two-octet length, and read the next answer.
fn exchange(stream: &mut TcpStream, message: &[u8]) -> Vec<u8> {
    let length = u16::try_from(message.len()).expect("a short message");
    stream
        .write_all(&length.to_be_bytes())
        .expect("the length goes out");
    stream.write_all(message).expect("the query goes out");
    let mut prefix = [0u8; 2];
    stream
        .read_exact(&mut prefix)
        .expect("an answer comes back");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut answer).expect("the whole answer");
    answer
}

/// The codes of the Extended DNS Errors of `answer`.
fn codes(answer: &Message<'_>) -> Vec<u16> {
    answer
        .edns
        .as_ref()
        .map(|edns| {
            edns.extended_errors()
                .filter_map(Result::ok)
                .map(|error| error.code().value())
                .collect()
        })
        .unwrap_or_default()
}

/// A rule in `zone.toml` that names the client, and one in `[zones]` of `server.toml` for a zone
/// with no rule of its own, both read and checked, open no transfer: an AXFR over TCP from
/// 127.0.0.1 gets REFUSED with Extended DNS Error 18 and no record, and the connection goes on.
/// The control is an SOA query on the same connection, which the zone answers.
#[test]
fn a_transfer_rule_opens_no_transfer_in_the_binary() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("config")).expect("the config root can be made");
    std::fs::write(
        dir.path().join("config").join("server.toml"),
        "[[zones.transfer.allow]]\nfrom = [\"127.0.0.0/8\"]\n",
    )
    .expect("server.toml can be written");
    zone(
        dir.path(),
        "lab-test",
        "lab.test",
        "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n",
    );
    zone(dir.path(), "open-test", "open.test", "");
    let (_server, listen) = started(dir.path());
    let mut stream = TcpStream::connect(&listen).expect("the server takes a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");

    for (id, apex) in [(0x7101, "lab.test"), (0x7102, "open.test")] {
        let answer = exchange(&mut stream, &query(id, apex, RecordType::AXFR));
        let answer = Message::parse(&answer).expect("the answer reads");
        assert_eq!((answer.id, answer.rcode()), (id, Rcode::REFUSED), "{apex}");
        assert!(answer.answers.is_empty(), "a record of {apex}");
        assert_eq!(codes(&answer), [18], "{apex}");
    }

    let answer = exchange(&mut stream, &query(0x7103, "lab.test", RecordType::SOA));
    let answer = Message::parse(&answer).expect("the answer reads");
    assert_eq!((answer.id, answer.rcode()), (0x7103, Rcode::NOERROR));
    assert_eq!(answer.answers.len(), 1, "the SOA of the zone");
}
