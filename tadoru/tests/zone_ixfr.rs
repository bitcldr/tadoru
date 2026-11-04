//! Incremental zone transfers through the built binary (`12-zone-replication/03-ixfr.md`, task
//! 15b). A server of one node answers an IXFR with the differences that it published since its
//! start, and the whole zone where it holds none from the serial of the client. Each answer over
//! TCP is read back through `dns_proto::transfer::Reader`, the check of a secondary. The tests that
//! ask `dig` skip where it is not on the path, and fail there where `TADORU_REQUIRE_DIG` is set.
//!
//! The zone holds 24 hosts beside its SOA and NS: a difference fits only where the zone outweighs
//! two SOA records and twice what it deletes, and a zone of three records holds none
//! (`03-ixfr.md`, "The bounds").

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{
    Class, Edns, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Soa, Ttl,
};

mod common;
mod witness;

use witness::{command, listed, said, soa, started, started_on, stop};

/// The rule of `zone.toml` that opens transfers to 127.0.0.1. A zone with it alone takes edits by
/// hand.
const TRANSFERS: &str = "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n";

/// [`TRANSFERS`], and updates of A records below the apex from 127.0.0.1. A zone that takes
/// updates refuses an edit by hand that is not inside a freeze.
const UPDATES: &str = "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n\
    [[update.allow]]\nfrom = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n";

/// The variable that makes a missing `dig` fail a test of `dig` rather than skip it.
const REQUIRE_DIG: &str = "TADORU_REQUIRE_DIG";

/// A data directory with an empty config root.
fn data_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    for sub in ["run", "config"] {
        std::fs::create_dir_all(dir.path().join(sub)).expect("the roots can be made");
    }
    dir
}

/// The zone `lab.test` in the config root of `dir` at `serial`, with the rules `rules`: its SOA
/// with an EXPIRE of 604,800, its NS, `ns`, and the hosts `h00` to `h23` at `192.0.2.100` to
/// `192.0.2.123`, with `h03` at `192.0.2.203` where `moved`.
fn lab_at(dir: &Path, serial: u32, moved: bool, rules: &str) {
    let zone = dir.join("config").join("zones").join("lab-test");
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::write(
        zone.join("zone.toml"),
        format!("name = \"lab.test\"\nkind = \"primary\"\n{rules}"),
    )
    .expect("zone.toml can be written");
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin ( {serial} 3600 600 604800 300 )\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n"
    );
    for host in 0..24u8 {
        let last = match (host, moved) {
            (3, true) => 203,
            _ => 100 + host,
        };
        text.push_str(&format!("h{host:02} IN A 192.0.2.{last}\n"));
    }
    std::fs::write(zone.join("records.zone"), text).expect("records.zone can be written");
}

/// The SOA record of `lab.test` at `serial`, as a client sends it in its IXFR.
fn soa_record(serial: u32) -> Record<'static> {
    let name = |text: &str| Name::from_text(text).expect("a name this test writes");
    Record::new(
        name("lab.test."),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Soa(Soa {
            mname: name("ns.lab.test."),
            rname: name("admin.lab.test."),
            serial,
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// The IXFR of `lab.test` from a client at `serial`, with an OPT record as `dig` sends one.
fn ixfr(id: u16, serial: u32) -> Vec<u8> {
    let question = Question {
        name: Name::from_text("lab.test.").expect("a name"),
        qtype: RecordType::IXFR,
        qclass: Class::IN,
    };
    let mut query = Message::query(id, Opcode::QUERY, question);
    query.edns = Some(Edns::new(1232));
    query.authorities.push(soa_record(serial));
    let mut bytes = Vec::new();
    query.write(&mut bytes).expect("the query writes");
    bytes
}

/// A connection to `listen` from the address `source` of the loopback network.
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

/// The IXFR of `lab.test` from `serial` over TCP from 127.0.0.1, read as a secondary reads it.
fn over_tcp(listen: &str, serial: u32) -> Result<Transferred, TransferError> {
    let mut stream = connection(listen, Ipv4Addr::LOCALHOST);
    send(&mut stream, &ixfr(0x1f01, serial));
    let mut reader = Reader::new(
        0x1f01,
        Name::from_text("lab.test.").expect("a name").into_owned(),
        Mode::Ixfr {
            serial,
            datagram: false,
        },
        Limits {
            records: 1_000,
            messages: 100,
            octets: 1 << 20,
        },
    );
    loop {
        match reader.read(&receive(&mut stream))? {
            Step::More(next) => reader = next,
            Step::Done(done) => return Ok(done),
        }
    }
}

/// The answer to the IXFR of `lab.test` from `serial` over UDP from `source`.
fn over_udp(listen: &str, source: Ipv4Addr, serial: u32) -> Message<'static> {
    let socket = UdpSocket::bind((source, 0)).expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("a read timeout");
    socket
        .send_to(&ixfr(0x1f02, serial), listen)
        .expect("the query goes out");
    let mut reply = [0u8; 4096];
    let (read, _) = socket.recv_from(&mut reply).expect("an answer");
    Message::parse(&reply[..read])
        .expect("the answer reads")
        .into_owned()
}

/// The serial of an SOA record.
fn serial_of(record: &Record<'_>) -> u32 {
    match &record.rdata {
        RData::Soa(soa) => soa.serial,
        other => panic!("not an SOA record: {other:?}"),
    }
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

/// Send an update over TCP that adds `<owner>.lab.test A 192.0.2.<last>`, and give its code.
fn update(listen: &str, owner: &str, last: u8) -> Rcode {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    message.extend_from_slice(b"\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 6, 0, 1]);
    message.push(u8::try_from(owner.len()).expect("a short label"));
    message.extend_from_slice(owner.as_bytes());
    message.extend_from_slice(b"\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
    let mut stream = connection(listen, Ipv4Addr::LOCALHOST);
    send(&mut stream, &message);
    let answer = receive(&mut stream);
    assert_eq!(answer[..2], [0x51, 0x52], "the answer of the update");
    Rcode::new(u16::from(answer[3] & 0x0f)).expect("a code of four bits")
}

/// The one difference of `transferred`, which must be an incremental answer of one.
fn one_difference(transferred: Transferred) -> dns_proto::transfer::Difference {
    match transferred {
        Transferred::Incremental {
            mut differences, ..
        } if differences.len() == 1 => differences.remove(0),
        other => panic!("not one difference: {other:?}"),
    }
}

/// What run `run` logged, with the colours of the terminal taken out.
fn logged(dir: &Path, run: usize) -> String {
    let text = witness::logged(dir, run);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(one) = chars.next() {
        match one {
            '\u{1b}' => drop(chars.by_ref().find(|&mark| mark == 'm')),
            _ => out.push(one),
        }
    }
    out
}

/// The lines of `logs` that hold every one of `words`.
fn lines_with<'l>(logs: &'l str, words: &[&str]) -> Vec<&'l str> {
    logs.lines()
        .filter(|line| words.iter().all(|word| line.contains(word)))
        .collect()
}

/// What `dig` prints for the IXFR of `lab.test` from `serial` with `flags`, or `None` where `dig`
/// is not on the path and `TADORU_REQUIRE_DIG` is not set.
fn dig(listen: &str, serial: u32, flags: &[&str]) -> Option<String> {
    let to: SocketAddr = listen.parse().expect("an address this test wrote");
    let output = match Command::new("dig")
        .args(["-b", "127.0.0.1", "-p"])
        .arg(to.port().to_string())
        .arg(format!("@{}", to.ip()))
        .arg("lab.test")
        .arg(format!("IXFR={serial}"))
        .args(["+time=5", "+tries=1"])
        .args(flags)
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                std::env::var_os(REQUIRE_DIG).is_none(),
                "dig is not on the path, and {REQUIRE_DIG} is set"
            );
            return None;
        }
        Err(error) => panic!("dig does not run: {error}"),
    };
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The record lines of what `dig` printed.
fn dug(printed: &str) -> Vec<&str> {
    printed
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with(';'))
        .collect()
}

/// Wait until the SOA of `lab.test` answers `serial`, for at most 20 seconds.
fn serves(listen: &str, serial: u32) -> bool {
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(20) {
        if soa(listen) == (0, Some(serial)) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// A stranger is refused over TCP and over UDP, with code 18 and no record. An update moves the
/// zone from 100 to 101, and an IXFR from 100 over TCP gets one difference that adds the record of
/// the update; `dig ixfr=100 +tcp` prints the SOA of 101, that of 100, that of 101, the record and
/// that of 101. An IXFR from 101 gets one SOA. Over UDP, the client at 100 gets the SOA alone,
/// which sends it to TCP, and the one at 101 its SOA. After a restart the same IXFR from 100 gets
/// the whole zone with the reason `empty`, and the next update gives one difference again.
/// Breaks: the gate `Whole`, and the answer from 100 is the whole zone; the lists `Off` with the
/// gate open, and it is the whole zone with `empty`; lists kept across a restart, and the answer
/// after it is a difference.
#[test]
fn an_update_gives_one_difference_and_a_restart_the_whole_zone() {
    let dir = data_dir();
    lab_at(dir.path(), 100, false, UPDATES);
    let (server, listen) = started(dir.path(), 1);
    let mut stranger = connection(&listen, Ipv4Addr::new(127, 0, 0, 2));
    send(&mut stranger, &ixfr(0x1f03, 100));
    let refused = Message::parse(&receive(&mut stranger))
        .expect("the refusal reads")
        .into_owned();
    let refused_udp = over_udp(&listen, Ipv4Addr::new(127, 0, 0, 2), 100);
    assert_eq!(update(&listen, "a", 7), Rcode::NOERROR);
    let incremental = over_tcp(&listen, 100);
    let current = over_tcp(&listen, 101);
    let behind_udp = over_udp(&listen, Ipv4Addr::LOCALHOST, 100);
    let at_udp = over_udp(&listen, Ipv4Addr::LOCALHOST, 101);
    let printed = dig(&listen, 100, &["+tcp"]);
    stop(server);
    let log = logged(dir.path(), 1);

    for answer in [&refused, &refused_udp] {
        assert_eq!(answer.rcode(), Rcode::REFUSED, "{log}");
        assert!(answer.answers.is_empty());
        assert_eq!(codes(answer), [18]);
    }
    let difference = one_difference(incremental.expect("the IXFR reads"));
    assert_eq!(
        (difference.older_serial(), difference.newer_serial()),
        (100, 101)
    );
    assert!(difference.deleted().is_empty());
    let added: Vec<String> = difference.added().iter().map(ToString::to_string).collect();
    assert_eq!(added.len(), 1, "{added:?}");
    assert!(added[0].starts_with("a.lab.test."), "{added:?}");
    assert!(added[0].ends_with("192.0.2.7"), "{added:?}");
    assert!(
        matches!(current, Ok(Transferred::Current { .. })),
        "{current:?}"
    );
    for (answer, serial) in [(&behind_udp, 101), (&at_udp, 101)] {
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(serial_of(&answer.answers[0]), serial);
    }
    // One line for the reader, and one for `dig` where it ran.
    let sent = lines_with(&log, &["sent a zone transfer", "ixfr-incremental"]);
    assert_eq!(sent.len(), 1 + usize::from(printed.is_some()), "{log}");
    for line in &sent {
        assert!(
            line.contains("from=100") && line.contains("differences=1"),
            "{log}"
        );
    }
    if let Some(printed) = printed {
        let lines = dug(&printed);
        let soas: Vec<bool> = lines.iter().map(|line| line.contains("\tSOA\t")).collect();
        assert_eq!(soas, [true, true, true, false, true], "{printed}");
        assert!(lines[1].contains(" 100 "), "{printed}");
        assert!(lines[3].contains("192.0.2.7"), "{printed}");
    }

    let (server, listen) = started_on(dir.path(), 2, Some(&listen));
    let whole = over_tcp(&listen, 100);
    let current = over_tcp(&listen, 101);
    assert_eq!(update(&listen, "b", 8), Rcode::NOERROR);
    let next = over_tcp(&listen, 101);
    stop(server);
    let log = logged(dir.path(), 2);
    match whole {
        Ok(Transferred::Whole { soa, records }) => {
            assert_eq!(serial_of(&soa), 101);
            assert_eq!(records.len(), 27, "{log}");
        }
        other => panic!("not the whole zone: {other:?}\n{log}"),
    }
    assert!(
        matches!(current, Ok(Transferred::Current { .. })),
        "{current:?}"
    );
    let difference = one_difference(next.expect("the IXFR reads"));
    assert_eq!(
        (difference.older_serial(), difference.newer_serial()),
        (101, 102)
    );
    assert_eq!(
        lines_with(
            &log,
            &["sent a zone transfer", "ixfr-whole", "from=100", "empty"]
        )
        .len(),
        1,
        "{log}"
    );
}

/// A hand edit while the server runs changes `h03` and the serial, and an IXFR from the serial
/// before it gets one difference that deletes the old record of `h03` and adds the new one: a
/// generation of a running process keeps the version before it (IX15-P-006). Break: the lists
/// `Off`, or the generation named `Start`, and the answer is the whole zone.
#[test]
fn a_hand_edit_while_the_server_runs_gives_one_difference() {
    let dir = data_dir();
    lab_at(dir.path(), 100, false, TRANSFERS);
    let (server, listen) = started(dir.path(), 1);
    lab_at(dir.path(), 101, true, TRANSFERS);
    let moved = serves(&listen, 101);
    let read = over_tcp(&listen, 100);
    stop(server);
    let log = logged(dir.path(), 1);
    assert!(moved, "the edit never served: {log}");
    let difference = one_difference(read.expect("the IXFR reads"));
    assert_eq!(
        (difference.older_serial(), difference.newer_serial()),
        (100, 101)
    );
    let shown = |records: &[Record<'static>]| -> Vec<String> {
        records.iter().map(ToString::to_string).collect()
    };
    let (deleted, added) = (shown(difference.deleted()), shown(difference.added()));
    assert_eq!(deleted.len(), 1, "{deleted:?}");
    assert_eq!(added.len(), 1, "{added:?}");
    assert!(deleted[0].starts_with("h03.lab.test.") && deleted[0].ends_with("192.0.2.103"));
    assert!(added[0].starts_with("h03.lab.test.") && added[0].ends_with("192.0.2.203"));
}

/// The history of `lab.test` in a data directory at serials 100 and 101, one start each, with the
/// server stopped after it. Where `covered`, the first start runs with no zone, so the witness
/// exists before the zone first serves, and its row is covered (IX15-P-001); else the zone is in
/// the config root at the first start, which seeds its row and marks it uncovered (decision 122).
fn served_twice(covered: bool) -> (tempfile::TempDir, String) {
    let dir = data_dir();
    let mut run = 1;
    if covered {
        let (server, _) = started(dir.path(), run);
        stop(server);
        run += 1;
    }
    lab_at(dir.path(), 100, false, TRANSFERS);
    let (server, listen) = started(dir.path(), run);
    assert_eq!(soa(&listen), (0, Some(100)), "{}", logged(dir.path(), run));
    stop(server);
    lab_at(dir.path(), 101, true, TRANSFERS);
    let (server, listen) = started_on(dir.path(), run + 1, Some(&listen));
    assert_eq!(
        soa(&listen),
        (0, Some(101)),
        "{}",
        logged(dir.path(), run + 1)
    );
    stop(server);
    (dir, listen)
}

/// `tadoru zone witness reset lab.test`, with the server stopped.
fn reset(dir: &Path) {
    let output = command(dir, &["zone", "witness", "reset", "lab.test"]);
    assert!(output.status.success(), "{}", said(&output));
}

/// After `tadoru zone witness reset` of a covered row, whose arc is 100..101, the start says that
/// the apex sends whole zones after a new history, and an IXFR at the serial of the zone, 101, gets
/// the whole zone over TCP with the reason `whole-zone-time`, and TC with no record over UDP
/// (R-IX15A-001). The dig of this machine prints no header for an IXFR over UDP, so the TC bit is
/// read from the answer alone (A-IX15-005). The control, the same history with no reset, gets
/// the SOA alone over TCP and over UDP, and says nothing of a history. Break: drop the precedence
/// of the whole-zone time, and the IXFR at 101 gets the SOA.
#[test]
fn after_a_reset_an_ixfr_at_the_serial_gets_the_whole_zone() {
    for reset_it in [true, false] {
        let (dir, listen) = served_twice(true);
        if reset_it {
            reset(dir.path());
            let rows = listed(dir.path());
            assert!(rows.contains("every serial from 100 to 101"), "{rows}");
        }
        let (server, listen) = started_on(dir.path(), 9, Some(&listen));
        let tcp = over_tcp(&listen, 101);
        let udp = over_udp(&listen, Ipv4Addr::LOCALHOST, 101);
        stop(server);
        let log = logged(dir.path(), 9);
        let history = lines_with(&log, &["an apex sends whole zones after a new history"]);
        match reset_it {
            true => {
                assert!(
                    matches!(tcp, Ok(Transferred::Whole { .. })),
                    "{tcp:?}\n{log}"
                );
                let sent = ["sent a zone transfer", "from=101", "whole-zone-time"];
                assert_eq!(lines_with(&log, &sent).len(), 1, "{log}");
                assert!(udp.flags.truncated() && udp.answers.is_empty(), "{udp:?}");
                assert_eq!(history.len(), 1, "{log}");
                assert!(history[0].contains("old_first=100 old_last=101"), "{log}");
                assert!(!history[0].contains("way_out"), "{log}");
            }
            false => {
                assert!(
                    matches!(tcp, Ok(Transferred::Current { .. })),
                    "{tcp:?}\n{log}"
                );
                assert_eq!(udp.answers.len(), 1);
                assert!(!udp.flags.truncated());
                assert_eq!(history, Vec::<&str>::new(), "{log}");
            }
        }
    }
}

/// A reset of a row that the first start seeded, which is not covered, counts every serial: the
/// apex sends whole zones, and its line names `tadoru zone witness raise` with `--old-serials`
/// (IX15-P-001, IX15-P-003). The control is the covered row of the test above.
#[test]
fn a_reset_of_a_row_that_is_not_covered_counts_every_serial() {
    let (dir, listen) = served_twice(false);
    reset(dir.path());
    let rows = listed(dir.path());
    assert!(rows.contains("--old-serials"), "{rows}");
    let (server, listen) = started_on(dir.path(), 9, Some(&listen));
    let tcp = over_tcp(&listen, 101);
    stop(server);
    let log = logged(dir.path(), 9);
    assert!(
        matches!(tcp, Ok(Transferred::Whole { .. })),
        "{tcp:?}\n{log}"
    );
    let history = lines_with(&log, &["an apex sends whole zones after a new history"]);
    assert_eq!(history.len(), 1, "{log}");
    assert!(history[0].contains("old_first=1 old_last=0"), "{log}");
    assert!(history[0].contains("way_out"), "{log}");
}

/// Inside a whole-zone time, a `SerialMove` lands at N (IX5P-001, IX15-P-002): the history of
/// [`served_twice`], `reset` where `reset_it`, and the row of `lab.test` moved to 102 by hand with
/// the server stopped, as a restore of an older copy of the zone leaves it. The zone serves 101
/// behind its row, and has no edit to adopt, so the start moves its serial in its journal, to 103.
/// A restore of a static zone moves its serial in the revision of the restore instead, a
/// generation, so it proves no `SerialMove`.
#[cfg(debug_assertions)]
fn behind_its_row(reset_it: bool) -> (tempfile::TempDir, String) {
    let (dir, listen) = served_twice(true);
    if reset_it {
        reset(dir.path());
    }
    let (store, _) = state::SerialWitness::open(&dir.path().join("state")).expect("the witness");
    let mut row = store
        .read_all()
        .expect("the rows")
        .rows
        .into_iter()
        .find(|row| row.apex == b"\x03lab\x04test\x00")
        .expect("the row of lab.test");
    assert_eq!(row.serial, 101);
    row.serial = 102;
    store.write_row_as_is(&row).expect("the row is written");
    (dir, listen)
}

/// An IXFR at N, and one ahead of N, gets the whole zone over TCP with the reason
/// `whole-zone-time`, and TC with no record over UDP, after a move inside a whole-zone time. The
/// control, the same history with no reset, gets the SOA at N and ahead of it over TCP and UDP.
/// Each run proves that a `SerialMove` of the start served: the line of the moves names one that
/// served, and the line of the move goes from 101 to 103. Break: `Fresh(Move)` before
/// `Fresh(WholeZoneTime)`, and the IXFR at N gets the SOA.
#[cfg(debug_assertions)]
#[test]
fn a_move_inside_the_whole_zone_time_sends_the_whole_zone_at_its_serial() {
    for reset_it in [true, false] {
        let (dir, listen) = behind_its_row(reset_it);
        let (server, listen) = started_on(dir.path(), 11, Some(&listen));
        let serial = serves(&listen, 103);
        let tcp = [103, 104].map(|serial| over_tcp(&listen, serial));
        let udp = [103, 104].map(|serial| over_udp(&listen, Ipv4Addr::LOCALHOST, serial));
        stop(server);
        let log = logged(dir.path(), 11);
        assert!(serial, "the move never served: {log}");
        let moves = lines_with(&log, &["ran the moves of the serial witness of the start"]);
        assert_eq!(moves.len(), 1, "{log}");
        assert!(moves[0].contains("served=1"), "{log}");
        let moved = [
            "moved the serial of a zone past the serial it served",
            "from=101",
            "to=103",
        ];
        assert_eq!(lines_with(&log, &moved).len(), 1, "{log}");
        for (tcp, udp) in tcp.iter().zip(&udp) {
            match reset_it {
                true => {
                    assert!(
                        matches!(tcp, Ok(Transferred::Whole { .. })),
                        "{tcp:?}\n{log}"
                    );
                    assert!(udp.flags.truncated() && udp.answers.is_empty(), "{udp:?}");
                }
                false => {
                    assert!(
                        matches!(tcp, Ok(Transferred::Current { .. })),
                        "{tcp:?}\n{log}"
                    );
                    assert_eq!(udp.answers.len(), 1, "{udp:?}");
                }
            }
        }
        if reset_it {
            let sent = ["sent a zone transfer", "ixfr-whole", "whole-zone-time"];
            assert_eq!(lines_with(&log, &sent).len(), 2, "{log}");
        }
    }
}
