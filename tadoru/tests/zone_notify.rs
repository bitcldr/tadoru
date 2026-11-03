//! NOTIFY through the built binary (`12-zone-replication/04-notify.md`). The binary starts the task
//! of NOTIFY once its start can no longer fail and zone transfers are open (ADR-313 point 8). Each
//! test here runs the binary against a fake secondary on `127.0.0.1`, which reads each request
//! through `dns_proto::notify::Received`, the reader of a secondary, and answers NOERROR where the
//! test asks it to.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use dns_proto::notify::Received;
use dns_proto::transfer::{Limits, Mode, Reader, Step, Transferred};
use dns_proto::{Class, Message, Name, Opcode, Question, RData, RecordType};

mod common;
mod witness;

use witness::{a_zone_in, command, logged, records_of, said, started_on, stop};

/// The rule of `zone.toml` that opens a zone to a transfer from 127.0.0.1. It is a table, so a key
/// of the zone goes before it.
const TRANSFER: &str = "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n";

/// [`TRANSFER`], and the rule that takes an update of an A record below `lab.test` from 127.0.0.1,
/// over UDP too. A zone that takes updates refuses a hand edit of its records.
const OPEN: &str = "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n\n[[update.allow]]\n\
                    from = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\nudp = true\n";

/// Longer than the jitter of a round, 1 second, and its first wait, 2 seconds: a round that sends
/// a second copy, or a second round, comes inside it.
const QUIET: Duration = Duration::from_secs(4);

/// How long a NOTIFY may take to come: the start of the server, and the jitter.
const COMES: Duration = Duration::from_secs(10);

/// One NOTIFY that the fake secondary got.
#[derive(Debug)]
struct Got {
    apex: String,
    serial: Option<u32>,
    from: SocketAddr,
}

/// A fake secondary on `127.0.0.1`, on a port that the system picks, which it holds for the whole
/// test. It answers each NOTIFY with NOERROR, or with nothing.
struct Secondary {
    address: SocketAddr,
    got: mpsc::Receiver<Got>,
}

impl Secondary {
    fn new(answers: bool) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("the fake secondary binds");
        let address = socket.local_addr().expect("its address");
        let (seen, got) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer) {
                let wire = &buffer[..len];
                let request = Received::read(wire).expect("a NOTIFY request that reads");
                let one = Got {
                    apex: request.apex().to_string(),
                    serial: request.serial(),
                    from,
                };
                if seen.send(one).is_err() {
                    return;
                }
                if answers {
                    let _ = socket.send_to(&reply(wire), from);
                }
            }
        });
        Self { address, got }
    }

    /// The next NOTIFY, within `wait`.
    fn next(&self, wait: Duration) -> Option<Got> {
        self.got.recv_timeout(wait).ok()
    }

    /// Every NOTIFY that comes within `wait`.
    fn during(&self, wait: Duration) -> Vec<Got> {
        let until = Instant::now() + wait;
        let mut got = Vec::new();
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            match self.got.recv_timeout(left) {
                Ok(one) => got.push(one),
                Err(_) => break,
            }
        }
        got
    }

    /// The line of `notify` that names this secondary.
    fn listed(&self) -> String {
        format!("notify = [\"{}\"]\n", self.address)
    }
}

/// The reply of NOERROR to `request`: its ID and its question, QR and AA, and no other section.
fn reply(request: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while let Some(&len) = request.get(end)
        && len != 0
    {
        end += 1 + usize::from(len);
    }
    let mut wire = request[..end + 5].to_vec();
    wire[2..4].copy_from_slice(&[0xa4, 0x00]);
    wire[6..12].fill(0);
    wire
}

/// Write `node.toml` of `dir` with a free port to listen on, and the metrics endpoint on another,
/// with `more` after them. Gives the address that the server listens on and that of its metrics.
fn node_of(dir: &Path, more: &str) -> (String, String) {
    let listen = format!("127.0.0.1:{}", common::port());
    let metrics = format!("127.0.0.1:{}", common::port());
    std::fs::write(
        dir.join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n\
             {more}"
        ),
    )
    .expect("node.toml can be written");
    (listen, metrics)
}

/// A data directory with the config root and the runtime root made.
fn data_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    std::fs::create_dir_all(dir.path().join("config/zones")).expect("the config root can be made");
    dir
}

/// The value of `series` on the metrics endpoint at `metrics`, where it has one. A name alone sums
/// every series of that name, whatever its labels. A name with its labels, such as
/// `dns_notify_rounds_total{outcome="answered"}`, reads that series alone.
fn metric(metrics: &str, series: &str) -> Option<f64> {
    let mut stream = TcpStream::connect(metrics).expect("the metrics endpoint takes a connection");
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
    let labelled = series.contains('{');
    let mut sum = None;
    for rest in page.lines().filter_map(|line| line.strip_prefix(series)) {
        let value = match rest.strip_prefix(' ') {
            Some(value) => value,
            None if !labelled && rest.starts_with('{') => match rest.split_once("} ") {
                Some((_, value)) => value,
                None => continue,
            },
            None => continue,
        };
        if let Ok(value) = value.trim().parse::<f64>() {
            *sum.get_or_insert(0.0) += value;
        }
    }
    sum
}

/// Send an update over UDP that adds `a.lab.test A 192.0.2.7`, and give the code of the answer.
fn update(listen: &str) -> u8 {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    message.extend_from_slice(b"\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 6, 0, 1]);
    message.extend_from_slice(b"\x01a\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    socket
        .send_to(&message, listen)
        .expect("the update goes out");
    let mut answer = [0u8; 512];
    let (len, _) = socket
        .recv_from(&mut answer)
        .expect("the update is answered");
    assert!(
        len >= 12 && answer[..2] == [0x51, 0x52],
        "the answer of the update"
    );
    answer[3] & 0x0f
}

/// The serial of the AXFR of `lab.test` from `listen`, read as a secondary reads it.
fn transferred(listen: &str) -> u32 {
    let mut stream = TcpStream::connect(listen).expect("the server takes a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let question = Question {
        name: Name::from_text("lab.test").expect("a name"),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x5a01, Opcode::QUERY, question)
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
    let apex = Name::from_text("lab.test").expect("a name").into_owned();
    let mut reader = Reader::new(0x5a01, apex, Mode::Axfr, limits);
    loop {
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).expect("a message comes");
        let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut message).expect("the whole message");
        match reader.read(&message).expect("the transfer reads") {
            Step::More(next) => reader = next,
            Step::Done(Transferred::Whole { soa, .. }) => match soa.rdata {
                RData::Soa(soa) => return soa.serial,
                other => panic!("not an SOA record: {other:?}"),
            },
            Step::Done(other) => panic!("not a whole zone: {other:?}"),
        }
    }
}

/// The NOTIFY of a start names the serial that the start serves, after the moves of the serial
/// witness, and a secondary that transfers at once on it gets that serial (NTBIN-P-002). A zone at
/// 100, with a notify list, gets one NOTIFY of 100 at its first start, and no other in the time of
/// a second copy. It is backed up, edited by hand to 105, and started again: one NOTIFY of 105, so
/// a restart notifies again. The restore puts back the records of 100, and the start moves the
/// zone past the 105 that it served, to 106: the first NOTIFY of that start names 106, and the
/// transfer that follows it reads 106. Each NOTIFY comes from 127.0.0.1, the address that the
/// system picks with no `outbound_addresses`. Breaks: no start of the task (no NOTIFY); two tasks
/// (two NOTIFY at a start). The place of the start after the moves of the witness is not what
/// holds 106: a zone whose serial must move waits stopped until its move lands, and the task
/// leaves a stopped zone out, which the task test `a_stopped_zone_an_aname_zone_and_a_stub_send_none`
/// holds. So the task started above the moves passes this test.
#[test]
fn a_start_notifies_the_serial_that_it_serves_once() {
    let secondary = Secondary::new(true);
    let dir = data_dir();
    let rules = format!("{}{TRANSFER}", secondary.listed());
    a_zone_in(dir.path(), "lab-test", "lab.test", &rules, 100);
    let start = |run: usize| {
        let (listen, _) = node_of(dir.path(), "");
        let (server, listen) = started_on(dir.path(), run, Some(&listen));
        let first = secondary.next(COMES);
        let first = first.unwrap_or_else(|| panic!("no NOTIFY:\n{}", logged(dir.path(), run)));
        (server, listen, first)
    };
    let local: SocketAddr = "127.0.0.1:0".parse().expect("an address");

    let (server, _, first) = start(1);
    assert_eq!(first.apex, "lab.test.");
    assert_eq!(first.serial, Some(100));
    assert_eq!(first.from.ip(), local.ip());
    let more = secondary.during(QUIET);
    assert!(more.is_empty(), "a second NOTIFY: {more:?}");
    stop(server);
    let archive = dir.path().join("backup.tar.gz");
    let backed = command(
        dir.path(),
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));

    records_of(dir.path(), "lab-test", 105);
    let (server, _, first) = start(2);
    assert_eq!(first.serial, Some(105), "{}", logged(dir.path(), 2));
    assert!(secondary.during(QUIET).is_empty());
    stop(server);

    let restored = command(
        dir.path(),
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(restored.status.success(), "{}", said(&restored));
    let (server, listen, first) = start(3);
    let serial = transferred(&listen);
    let more = secondary.during(QUIET);
    assert_eq!(first.serial, Some(106), "{}", logged(dir.path(), 3));
    assert_eq!(serial, 106, "the transfer at once on the NOTIFY");
    assert!(more.is_empty(), "a second NOTIFY: {more:?}");
    stop(server);
}

/// A server with no notify list sends no NOTIFY to any address, at its start or after an update:
/// the counters of every NOTIFY datagram and of every round of the server have no series, so
/// nothing went to an address that the fake secondary does not see either (NTBIN-P-004). The
/// control is a server whose `[zones]` names the fake: its zone with no list of its own notifies it
/// once at the start, and once more at the serial of an update, so the datagrams read 2 and the
/// rounds that were answered read 2 (A-NTB-002). Beside it, a zone that writes `notify = []`
/// notifies nobody, though `[zones]` names a list. Break: a zone that writes `notify = []` takes
/// the list of `[zones]`, and the fake gets a NOTIFY of `two.test`.
#[test]
fn no_list_sends_nothing() {
    let secondary = Secondary::new(true);
    let dir = data_dir();
    a_zone_in(dir.path(), "lab-test", "lab.test", OPEN, 1);
    let (listen, metrics) = node_of(dir.path(), "");
    let (server, listen) = started_on(dir.path(), 1, Some(&listen));
    assert_eq!(update(&listen), 0, "the update applies");
    let got = secondary.during(QUIET);
    let sent = metric(&metrics, "dns_notify_messages_total");
    let rounds = metric(&metrics, "dns_notify_rounds_total");
    stop(server);
    assert!(got.is_empty(), "a NOTIFY with no list: {got:?}");
    assert_eq!(sent.unwrap_or(0.0), 0.0, "{}", logged(dir.path(), 1));
    assert_eq!(rounds, None);

    let dir = data_dir();
    std::fs::write(
        dir.path().join("config/server.toml"),
        format!("[zones]\n{}", secondary.listed()),
    )
    .expect("server.toml can be written");
    a_zone_in(dir.path(), "lab-test", "lab.test", OPEN, 1);
    a_zone_in(dir.path(), "two-test", "two.test", "notify = []\n", 1);
    let (listen, metrics) = node_of(dir.path(), "");
    let (server, listen) = started_on(dir.path(), 1, Some(&listen));
    let first = secondary.next(COMES);
    let more = secondary.during(QUIET);
    assert_eq!(update(&listen), 0, "the update applies");
    let changed = secondary.next(COMES);
    let after = secondary.during(QUIET);
    let sent = metric(&metrics, "dns_notify_messages_total");
    let rounds = metric(&metrics, "dns_notify_rounds_total");
    let answered = metric(&metrics, "dns_notify_rounds_total{outcome=\"answered\"}");
    stop(server);
    let first = first.unwrap_or_else(|| panic!("no NOTIFY:\n{}", logged(dir.path(), 1)));
    assert_eq!((first.apex.as_str(), first.serial), ("lab.test.", Some(1)));
    assert!(more.is_empty(), "another NOTIFY: {more:?}");
    let changed = changed.expect("a NOTIFY of the update");
    assert_eq!(
        (changed.apex.as_str(), changed.serial),
        ("lab.test.", Some(2))
    );
    assert!(after.is_empty(), "another NOTIFY: {after:?}");
    assert_eq!(
        (sent, rounds, answered),
        (Some(2.0), Some(2.0), Some(2.0)),
        "the control"
    );
}
