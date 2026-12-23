//! Zone transfers through the built binary. The binary opens
//! the serial witness before it serves, so its listener of plain TCP streams a transfer that the
//! rules allow, and refuses every other. Each transfer here is read back through
//! `dns_proto::transfer::Reader`, the check of a secondary. One test asks `dig` too: it skips where
//! `dig` is not on the path, and fails there where `TADORU_REQUIRE_DIG` is set, as CI sets it.
//!
//! The other tests are the transfer half of the witness test: a restored zone transfers with its
//! moved serial, and a zone that the witness stops, at the bound or fenced after a restore onto an
//! empty state root, answers a transfer with SERVFAIL.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{Class, Edns, Message, Name, Opcode, Question, RData, Rcode, RecordType};

mod common;
mod witness;

use witness::{a_zone_in, logged, records_of, started, started_on, stop};
// For the tests of a restore, which run on Linux alone.
#[cfg(target_os = "linux")]
use witness::{command, said};

/// The rule of `zone.toml` that opens a zone to 127.0.0.1 alone.
const LOOPBACK: &str = "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n";

/// A data directory with the zone `lab.test` at `serial`, open to a transfer from 127.0.0.1.
fn a_zone_at(serial: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    a_zone_in(dir.path(), "lab-test", "lab.test", LOOPBACK, serial);
    dir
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

/// A connection to `listen` from the address `source` of the loopback network. The standard library
/// cannot bind a client socket before it connects, so a runtime of one thread makes the connection.
fn connection(listen: &str, source: Ipv4Addr) -> TcpStream {
    let to: SocketAddr = listen.parse().expect("an address this test wrote");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("a runtime");
    let stream = runtime.block_on(async {
        let socket = tokio::net::TcpSocket::new_v4().expect("a client socket");
        socket
            .bind(SocketAddr::from((source, 0)))
            .expect("the source address binds");
        let stream = socket
            .connect(to)
            .await
            .expect("the server takes a connection");
        stream.into_std().expect("a standard stream")
    });
    stream.set_nonblocking(false).expect("a blocking stream");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    stream
}

/// Send `message` on `stream` with its two-octet length.
fn send(stream: &mut TcpStream, message: &[u8]) {
    let length = u16::try_from(message.len()).expect("a short message");
    stream
        .write_all(&length.to_be_bytes())
        .expect("the length goes out");
    stream.write_all(message).expect("the query goes out");
}

/// Read the next message on `stream`.
fn receive(stream: &mut TcpStream) -> Vec<u8> {
    let mut prefix = [0u8; 2];
    stream
        .read_exact(&mut prefix)
        .expect("an answer comes back");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut answer).expect("the whole answer");
    answer
}

/// Send `message` on `stream`, and read the next answer.
fn exchange(stream: &mut TcpStream, message: &[u8]) -> Vec<u8> {
    send(stream, message);
    receive(stream)
}

/// The AXFR of `apex` on `stream`, read as a secondary reads it.
fn transfer(stream: &mut TcpStream, id: u16, apex: &str) -> Result<Transferred, TransferError> {
    send(stream, &query(id, apex, RecordType::AXFR));
    let mut reader = Reader::new(
        id,
        Name::from_text(apex)
            .expect("a name this test writes")
            .into_owned(),
        Mode::Axfr,
        Limits {
            records: 1_000,
            messages: 100,
            octets: 1 << 20,
        },
    );
    loop {
        match reader.read(&receive(stream))? {
            Step::More(next) => reader = next,
            Step::Done(done) => return Ok(done),
        }
    }
}

/// The AXFR of `lab.test` from 127.0.0.1: the serial of its SOA and the count of its other
/// records, or the error that ended it.
fn transferred(listen: &str) -> Result<(u32, usize), TransferError> {
    let mut stream = connection(listen, Ipv4Addr::LOCALHOST);
    match transfer(&mut stream, 0x5a01, "lab.test")? {
        Transferred::Whole { soa, records } => Ok((serial_of(&soa.rdata), records.len())),
        other => panic!("not a whole zone: {other:?}"),
    }
}

/// The serial of an SOA record.
fn serial_of(rdata: &RData<'_>) -> u32 {
    match rdata {
        RData::Soa(soa) => soa.serial.value(),
        other => panic!("not an SOA record: {other:?}"),
    }
}

/// The code of the answer to the SOA query of `lab.test`, and its serial where it holds one.
fn soa(listen: &str) -> (Rcode, Option<u32>) {
    let mut stream = connection(listen, Ipv4Addr::LOCALHOST);
    let answer = exchange(&mut stream, &query(0x5a02, "lab.test", RecordType::SOA));
    let answer = Message::parse(&answer).expect("the answer reads");
    let serial = answer
        .answers
        .first()
        .map(|record| serial_of(&record.rdata));
    (answer.rcode(), serial)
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

/// The variable that makes a missing `dig` fail the test of `dig` rather than skip it. CI sets it,
/// and installs `dig` first.
const REQUIRE_DIG: &str = "TADORU_REQUIRE_DIG";

/// What `dig axfr` from `source` prints for `apex`, or `None` where `dig` is not on the path.
fn dig(listen: &str, source: &str, apex: &str) -> Option<String> {
    let to: SocketAddr = listen.parse().expect("an address this test wrote");
    let output = match Command::new("dig")
        .arg("-b")
        .arg(source)
        .arg("-p")
        .arg(to.port().to_string())
        .arg(format!("@{}", to.ip()))
        .arg(apex)
        .arg("AXFR")
        .arg("+time=5")
        .arg("+tries=1")
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => panic!("dig does not run: {error}"),
    };
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The record lines of what `dig` printed: every line that is no comment and not empty.
fn dug(printed: &str) -> Vec<&str> {
    printed
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with(';'))
        .collect()
}

/// The rules of the files open transfers in the binary. `lab.test` names a rule for 127.0.0.1 in
/// `zone.toml`, `open.test` takes the rule of `[zones]` for 127.0.0.0/8, and `shut.test` closes
/// itself with a `[transfer]` table and no rule. From 127.0.0.1, `lab.test` and `open.test`
/// transfer whole and `shut.test` gets REFUSED with Extended DNS Error 18 and no record. From
/// 127.0.0.2, `open.test` transfers and `lab.test` is refused. Each connection answers an SOA query
/// after its refusals. Break: the listener of plain TCP calls `handle` in place of `handle_stream`,
/// and each transfer gets REFUSED.
#[test]
fn the_rules_of_the_files_open_transfers_in_the_binary() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("config")).expect("the config root can be made");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    std::fs::write(
        dir.path().join("config").join("server.toml"),
        "[[zones.transfer.allow]]\nfrom = [\"127.0.0.0/8\"]\n",
    )
    .expect("server.toml can be written");
    a_zone_in(dir.path(), "lab-test", "lab.test", LOOPBACK, 1);
    a_zone_in(dir.path(), "open-test", "open.test", "", 1);
    a_zone_in(dir.path(), "shut-test", "shut.test", "\n[transfer]\n", 1);
    let (_server, listen) = started(dir.path(), 1);

    let table = [
        (Ipv4Addr::LOCALHOST, [true, true, false]),
        (Ipv4Addr::new(127, 0, 0, 2), [false, true, false]),
    ];
    for (source, allowed) in table {
        let mut stream = connection(&listen, source);
        let apexes = ["lab.test", "open.test", "shut.test"];
        for ((apex, allowed), id) in apexes.iter().zip(allowed).zip(0x7101u16..) {
            let read = transfer(&mut stream, id, apex);
            match allowed {
                // The NS and the A record, past the SOA.
                true => assert!(
                    matches!(&read, Ok(Transferred::Whole { records, .. }) if records.len() == 2),
                    "{apex} from {source}: {read:?}\n{}",
                    logged(dir.path(), 1)
                ),
                false => assert_eq!(
                    read,
                    Err(TransferError::Rcode(Rcode::REFUSED)),
                    "{apex} from {source}"
                ),
            }
        }
        // A refusal carries code 18 and no record, and the connection goes on.
        let refused = exchange(&mut stream, &query(0x7110, "shut.test", RecordType::AXFR));
        let refused = Message::parse(&refused).expect("the answer reads");
        assert_eq!(refused.rcode(), Rcode::REFUSED);
        assert!(refused.answers.is_empty(), "a record of shut.test");
        assert_eq!(codes(&refused), [18]);
        let answer = exchange(&mut stream, &query(0x7111, "lab.test", RecordType::SOA));
        let answer = Message::parse(&answer).expect("the answer reads");
        assert_eq!((answer.id, answer.rcode()), (0x7111, Rcode::NOERROR));
        assert_eq!(answer.answers.len(), 1, "the SOA of the zone");
    }
}

/// `dig axfr`, the client of another implementation, takes the whole zone from an address that a
/// rule names, 127.0.0.1: the SOA record first and last, the NS and the A record. From 127.0.0.2,
/// which no rule names, it prints `Transfer failed` and no record. Where `dig` is not on the path,
/// the test prints that it skipped, and fails instead where `TADORU_REQUIRE_DIG` is set, as in CI.
/// Break: the listener of plain TCP calls `handle` in place of `handle_stream`, and the transfer
/// from 127.0.0.1 fails too.
#[test]
fn dig_transfers_a_zone_to_an_allowed_address_and_not_to_another() {
    let dir = a_zone_at(1);
    let (_server, listen) = started(dir.path(), 1);
    let Some(printed) = dig(&listen, "127.0.0.1", "lab.test") else {
        assert!(
            std::env::var_os(REQUIRE_DIG).is_none(),
            "{REQUIRE_DIG} is set, and dig is not on the path"
        );
        println!("skipped: dig is not on the path");
        return;
    };
    let records = dug(&printed);
    assert_eq!(
        records.len(),
        4,
        "the SOA, the NS, the A and the SOA:\n{printed}\n{}",
        logged(dir.path(), 1)
    );
    assert!(records[0].contains("SOA"), "{printed}");
    assert!(records[3].contains("SOA"), "{printed}");
    assert!(printed.contains("XFR size: 4 records"), "{printed}");
    let printed = dig(&listen, "127.0.0.2", "lab.test").expect("dig ran once");
    assert!(dug(&printed).is_empty(), "a record of lab.test:\n{printed}");
    assert!(printed.contains("Transfer failed"), "{printed}");
}

/// The transfer half of the test of a restore. A zone backed up at 100
/// serves 105 after a hand edit, and transfers at 105, the control. A restore of the archive puts
/// back the records of 100, and the zone transfers at the serial that its SOA answers, 106, past
/// the one that it served, so a secondary at 105 takes it. Break: no witness at the start, and the
/// zone transfers at 100, behind its secondary.
#[cfg(target_os = "linux")]
#[test]
fn a_restored_zone_transfers_with_its_moved_serial() {
    let dir = a_zone_at(100);
    let archive = dir.path().join("backup.tar.gz");
    let (server, listen) = started(dir.path(), 1);
    assert_eq!(
        transferred(&listen),
        Ok((100, 2)),
        "{}",
        logged(dir.path(), 1)
    );
    stop(server);
    let backed = command(
        dir.path(),
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));

    records_of(dir.path(), "lab-test", 105);
    let (server, listen) = started(dir.path(), 2);
    assert_eq!(transferred(&listen), Ok((105, 2)), "the control");
    stop(server);

    let restored = command(
        dir.path(),
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(restored.status.success(), "{}", said(&restored));
    let (server, listen) = started(dir.path(), 3);
    let read = transferred(&listen);
    let answered = soa(&listen);
    stop(server);
    assert_eq!(read, Ok((106, 2)), "{}", said(&restored));
    assert_eq!(answered, (Rcode::NOERROR, Some(106)));
}

/// The rule of `zone.toml` that takes an update of an A record below `lab.test` from 127.0.0.1.
const UPDATES: &str =
    "\n[[update.allow]]\nfrom = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n";

/// Send an update over TCP that adds `a.lab.test A 192.0.2.7`, and give the code of the answer.
fn update(listen: &str) -> Rcode {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    message.extend_from_slice(b"\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 6, 0, 1]);
    message.extend_from_slice(b"\x01a\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    let mut stream = connection(listen, Ipv4Addr::LOCALHOST);
    let answer = exchange(&mut stream, &message);
    assert_eq!(answer[..2], [0x51, 0x52], "the answer of the update");
    Rcode::new(u16::from(answer[3] & 0x0f)).expect("a code of four bits")
}

/// A zone that the witness stops at the bound answers a transfer with SERVFAIL. Its first serial is
/// 1, and a hand edit takes it to 2^31, the last serial inside 2^31 from the first. Once the zone
/// takes updates, it serves and transfers there, the control. An update then needs the next
/// serial, which lies at the bound, so the update gets SERVFAIL and the zone stops: its SOA and its
/// transfer answer SERVFAIL, and so does its transfer after a restart, which keeps the mark of a
/// spent history. Break: a transfer that skips the state of its zone sends the records.
#[test]
fn a_zone_at_the_bound_answers_a_transfer_with_servfail() {
    let dir = a_zone_at(1);
    let (server, _) = started(dir.path(), 1);
    stop(server);
    let last = 1u32 << 31;
    records_of(dir.path(), "lab-test", last);
    let (server, listen) = started(dir.path(), 2);
    stop(server);

    a_zone_in(
        dir.path(),
        "lab-test",
        "lab.test",
        &format!("{LOOPBACK}{UPDATES}"),
        last,
    );
    let (server, listen) = started_on(dir.path(), 3, Some(&listen));
    let control = transferred(&listen);
    let updated = update(&listen);
    let read = transferred(&listen);
    let answered = soa(&listen);
    stop(server);
    let log = logged(dir.path(), 3);
    assert_eq!(control, Ok((last, 2)), "the control: {log}");
    assert_eq!(updated, Rcode::SERVFAIL, "{log}");
    assert_eq!(read, Err(TransferError::Rcode(Rcode::SERVFAIL)), "{log}");
    assert_eq!(answered, (Rcode::SERVFAIL, None), "{log}");
    assert!(
        log.contains("its serial reaches half the serial space past its first serial"),
        "{log}"
    );

    let (server, listen) = started_on(dir.path(), 4, Some(&listen));
    let read = transferred(&listen);
    stop(server);
    let log = logged(dir.path(), 4);
    assert_eq!(read, Err(TransferError::Rcode(Rcode::SERVFAIL)), "{log}");
}

/// A zone fenced after a restore onto an empty state root answers a transfer with SERVFAIL: the
/// new machine cannot tell which serials the secondaries of the old one hold. After `tadoru zone
/// witness accept`, the control, it transfers at the serial of the archive. Break: a transfer that
/// skips the state of its zone sends the records at once.
#[cfg(target_os = "linux")]
#[test]
fn a_zone_fenced_after_a_restore_onto_an_empty_state_root_answers_servfail() {
    let old = a_zone_at(100);
    let archive = old.path().join("backup.tar.gz");
    let (server, _) = started(old.path(), 1);
    stop(server);
    let backed = command(
        old.path(),
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));

    let new = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(new.path().join("run")).expect("the runtime root can be made");
    let restored = command(
        new.path(),
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(restored.status.success(), "{}", said(&restored));
    let (server, listen) = started(new.path(), 1);
    let read = transferred(&listen);
    let answered = soa(&listen);
    stop(server);
    let log = logged(new.path(), 1);
    assert_eq!(read, Err(TransferError::Rcode(Rcode::SERVFAIL)), "{log}");
    assert_eq!(answered, (Rcode::SERVFAIL, None), "{log}");

    let accepted = command(new.path(), &["zone", "witness", "accept"]);
    assert!(accepted.status.success(), "{}", said(&accepted));
    let (server, listen) = started_on(new.path(), 2, Some(&listen));
    let read = transferred(&listen);
    stop(server);
    assert_eq!(read, Ok((100, 2)), "{}", logged(new.path(), 2));
}

/// No page of the manual, no line of `README.md` and no comment of the default `server.toml` still
/// says that this build refuses every zone transfer, that a transfer goes over plain TCP alone, or
/// that a secondary takes no copy over TLS or QUIC.
/// The words are read with the line breaks and the comment marks folded, so a break inside an old
/// sentence does not hide it. Break: put one sentence back, such as the old sentence of the
/// default `server.toml`, of `zones.md`, of `configuration.md`, or of a doc comment that
/// `api.md` takes.
#[test]
fn no_page_says_that_every_transfer_is_refused() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up");
    let mut texts = vec![
        (
            String::from("the default server.toml"),
            settings::ConfigFile::Server.default_text().to_owned(),
        ),
        (
            String::from("README.md"),
            std::fs::read_to_string(root.join("README.md")).expect("README.md reads"),
        ),
    ];
    for dir in ["manual", "manual/server", "manual/console"] {
        for entry in std::fs::read_dir(root.join(dir)).expect("the manual directory is there") {
            let path = entry.expect("a directory entry").path();
            if path.extension().is_some_and(|kind| kind == "md") {
                let text = std::fs::read_to_string(&path).expect("a page reads");
                texts.push((path.display().to_string(), text));
            }
        }
    }
    assert!(texts.len() > 5, "manual/ has almost nothing in it");
    for (name, text) in texts {
        let folded = text
            .split_whitespace()
            .filter(|word| *word != "#:")
            .collect::<Vec<_>>()
            .join(" ");
        for words in [
            "answers no transfer yet",
            "Nothing transfers a zone",
            "No zone transfers, in or out",
            "transfers no zone yet",
            "is REFUSED before the blocking test runs",
            "Not built yet: zone transfers",
            "once transfers open",
            "Two of them act",
            "This build has no transfer over TLS",
            "no transfer runs over TLS or QUIC yet",
            "no zone transfer runs over TLS or QUIC yet",
            "carries no transfer over TLS or QUIC yet",
            "only plain TCP carries a transfer",
            "sends a transfer over plain TCP alone",
            "A transfer goes over plain TCP alone",
            "no listener asks for a",
            "in this build it allows nobody",
            "`client_certificate` allows nobody",
            "to another server, a secondary, over plain TCP",
            "AXFR, which sends the whole zone over plain TCP",
            "The server sends its zones over plain TCP to",
            "to a secondary server (RFC 5936), over plain TCP, to",
            "takes no copy over TLS or QUIC yet",
            "checks and transfers nothing yet",
            "show once the refresh task asks encrypted primaries",
        ] {
            assert!(!folded.contains(words), "{name} still says {words:?}");
        }
    }
}

/// The page of the metrics endpoint at `metrics`. Tries for five seconds while the endpoint does
/// not answer.
fn metrics_page(metrics: &str) -> String {
    let began = std::time::Instant::now();
    let mut stream = loop {
        match TcpStream::connect(metrics) {
            Ok(stream) => break stream,
            Err(error) if began.elapsed() > Duration::from_secs(5) => {
                panic!("the metrics endpoint takes no connection: {error}")
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: tadoru\r\nConnection: close\r\n\r\n")
        .expect("the request goes out");
    let mut page = String::new();
    stream
        .read_to_string(&mut page)
        .expect("the metrics come back");
    page
}

/// The value of the metric `name`, which has no label, on `page`, or `None` where it holds none.
fn metric(page: &str, name: &str) -> Option<f64> {
    page.lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .find_map(|value| value.trim().parse().ok())
}

/// The gauges of the lists of differences show from the start, before any other publish: the start
/// publishes the zones before it installs the recorder of the metrics, so the binary sets them
/// again once it is installed. A server with no zone publishes its zones once, before the install;
/// one with a zone publishes them again after it, which hides the fault. The control: the page
/// holds the counter of the queries, which the SOA query moved. Break: no gauges set after the
/// install, and both are absent until the next publish.
#[test]
fn the_gauges_of_the_differences_show_from_the_start() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    for root in ["run", "config"] {
        std::fs::create_dir_all(dir.path().join(root)).expect("the roots can be made");
    }
    let listen = format!("127.0.0.1:{}", common::port());
    let metrics = format!("127.0.0.1:{}", common::port());
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n"
        ),
    )
    .expect("node.toml can be written");
    let (server, listen) = started_on(dir.path(), 1, Some(&listen));
    // A query that the server answers, so the page holds its counter: no zone holds the name.
    let (answered, _) = soa(&listen);
    let page = metrics_page(&metrics);
    stop(server);
    let log = logged(dir.path(), 1);
    assert_ne!(answered, Rcode::NOERROR, "{log}");
    assert!(page.contains("dns_queries_total{"), "{page}");
    assert_eq!(metric(&page, "dns_zone_differences"), Some(0.0), "{page}");
    assert!(
        metric(&page, "dns_zone_differences_bytes").is_some(),
        "{page}"
    );
}
