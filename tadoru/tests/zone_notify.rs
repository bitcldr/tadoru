//! NOTIFY through the built binary. The binary starts the task
//! of NOTIFY once its start can no longer fail and zone transfers are open. Each
//! test here runs the binary against a fake secondary on `127.0.0.1`, which reads each request
//! through `dns_proto::notify::Received`, the reader of a secondary, and answers NOERROR where the
//! test asks it to.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use dns_proto::Serial;
use dns_proto::notify::Received;
use dns_proto::transfer::{Limits, Mode, Reader, Step, Transferred};
use dns_proto::{Class, Message, Name, Opcode, Question, RData, RecordType};

mod common;
mod witness;

use witness::{BINARY, a_zone_in, logged, started_on, stop};
// For the test of a restore, which runs on Linux alone.
#[cfg(target_os = "linux")]
use witness::{command, records_of, said};
// For the tests of the debug holds alone.
#[cfg(all(debug_assertions, target_os = "linux"))]
use witness::soa;
#[cfg(debug_assertions)]
use witness::{Server, revision};

/// The rule of `zone.toml` that opens a zone to a transfer from 127.0.0.1. It is a table, so a key
/// of the zone goes before it.
#[cfg(target_os = "linux")]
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
    /// Read by the tests that run on Linux alone.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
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
                    serial: request.serial().map(Serial::value),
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
    answer_of(&update_sent(listen), Duration::from_secs(5)).expect("the update is answered")
}

/// Send the update of [`update`], and give the socket that its answer comes to.
fn update_sent(listen: &str) -> UdpSocket {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    message.extend_from_slice(b"\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 6, 0, 1]);
    message.extend_from_slice(b"\x01a\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .send_to(&message, listen)
        .expect("the update goes out");
    socket
}

/// The code of the answer of the update sent on `socket`, where it comes within `bound`.
fn answer_of(socket: &UdpSocket, bound: Duration) -> Option<u8> {
    socket
        .set_read_timeout(Some(bound))
        .expect("a read timeout");
    let mut answer = [0u8; 512];
    let (len, _) = socket.recv_from(&mut answer).ok()?;
    assert!(
        len >= 12 && answer[..2] == [0x51, 0x52],
        "the answer of the update"
    );
    Some(answer[3] & 0x0f)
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
                RData::Soa(soa) => return soa.serial.value(),
                other => panic!("not an SOA record: {other:?}"),
            },
            Step::Done(other) => panic!("not a whole zone: {other:?}"),
        }
    }
}

/// The NOTIFY of a start names the serial that the start serves, after the moves of the serial
/// witness, and a secondary that transfers at once on it gets that serial. A zone at 100, with a
/// notify list, gets one NOTIFY of 100 at its first start, and no other in the time of a second
/// copy. It is backed up, edited by hand to 105, and started again: one NOTIFY of 105, so a restart
/// notifies again. The restore puts back the records of 100, and the start moves the zone past the
/// 105 that it served, to 106: the first NOTIFY of that start names 106, and the transfer that
/// follows it reads 106. Each NOTIFY comes from 127.0.0.1, the address that the system picks with
/// no `outbound_addresses`. Breaks: no start of the task (no NOTIFY); two tasks (two NOTIFY at a
/// start). The place of the start after the moves of the witness is not what holds 106: a zone
/// whose serial must move waits stopped until its move lands, and the task leaves a stopped zone
/// out, which the task test `a_stopped_zone_an_aname_zone_and_a_stub_send_none` holds. So the task
/// started above the moves passes this test.
#[cfg(target_os = "linux")]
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
/// nothing went to an address that the fake secondary does not see either. The control is a server
/// whose `[zones]` names the fake: its zone with no list of its own notifies it once at the start,
/// and once more at the serial of an update, so the datagrams read 2 and the rounds that were
/// answered read 2. Beside it, a zone that writes `notify = []` notifies nobody, though `[zones]`
/// names a list. Break: a zone that writes `notify = []` takes the list of `[zones]`, and the fake
/// gets a NOTIFY of `two.test`.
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

/// What run `run` of `dir` logged, with the marks of color taken out, so a test can read a field
/// and its value together.
fn plain(dir: &Path, run: usize) -> String {
    let text = logged(dir, run);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(one) = chars.next() {
        if one == '\u{1b}' {
            chars.by_ref().find(|&mark| mark == 'm');
        } else {
            out.push(one);
        }
    }
    out
}

/// The lines of `text` that hold each of `words`.
fn lines_with(text: &str, words: &[&str]) -> usize {
    text.lines()
        .filter(|line| words.iter().all(|word| line.contains(word)))
        .count()
}

/// A start that fails at its last step sends no NOTIFY. A directory where the setup token goes
/// fails the start at the token, after the listeners serve and before the updates: the server ends
/// with an error, and the fake gets nothing. Control: the same data directory with the directory
/// gone starts and notifies. The zone has a REFRESH of 0, so its round sends at once, with no
/// jitter: a task that starts too early sends before the start fails. Break: start the task above
/// the setup token, at the place of the refresh of the learned stubs, and the fake gets a NOTIFY.
#[test]
fn a_start_that_fails_sends_no_notify() {
    let secondary = Secondary::new(true);
    let dir = data_dir();
    notifying_at_once(dir.path(), &secondary);
    let (listen, _) = node_of(dir.path(), "");
    let token = dir.path().join("state/setup-token");
    std::fs::create_dir_all(&token).expect("a directory where the token goes");
    let status = ran(dir.path(), 1);
    assert!(!status.success(), "{}", logged(dir.path(), 1));
    assert!(
        plain(dir.path(), 1).contains("listening address="),
        "the start failed before its listeners: {}",
        logged(dir.path(), 1)
    );
    let got = secondary.during(QUIET);
    assert!(got.is_empty(), "a NOTIFY of a start that failed: {got:?}");

    std::fs::remove_dir(&token).expect("the directory goes");
    let (server, _) = started_on(dir.path(), 2, Some(&listen));
    let first = secondary.next(COMES);
    stop(server);
    assert!(first.is_some(), "the control: {}", logged(dir.path(), 2));
}

/// A start whose socket of the API another program holds sends no NOTIFY. The start binds the
/// socket before it starts the task of NOTIFY, so the held socket fails the start with the error of
/// the API, and the fake gets nothing. The zone has a REFRESH of 0, so a task that starts first
/// sends at once. The debug hold of the stop keeps the process alive for the time of a NOTIFY
/// before it ends, so a task that started is seen every time, not only where it wins the race with
/// the exit. Control: with the socket let go, the start takes it over and notifies. Break: bind the
/// socket in `run`, after the task starts, and the fake gets a NOTIFY.
#[cfg(debug_assertions)]
#[test]
fn a_start_whose_api_socket_is_held_sends_no_notify() {
    let secondary = Secondary::new(true);
    let dir = data_dir();
    notifying_at_once(dir.path(), &secondary);
    let (listen, _) = node_of(dir.path(), "");
    let held = std::os::unix::net::UnixListener::bind(dir.path().join("run/api.sock"))
        .expect("the test holds the socket of the API");
    let hold = dir.path().join("hold-stop");
    let mut process = spawned(dir.path(), 1, &[("TADORU_TEST_HOLD_IN_STOP", &hold)]);
    assert!(
        appears(&hold),
        "the stop was not reached: {}",
        logged(dir.path(), 1)
    );
    let got = secondary.during(QUIET);
    std::fs::remove_file(&hold).expect("the hold goes");
    let status = ended(&mut process, Duration::from_secs(15)).expect("the start ends");
    let text = plain(dir.path(), 1);
    assert!(!status.success(), "{text}");
    assert!(text.contains("the management API failed"), "{text}");
    assert!(got.is_empty(), "a NOTIFY of a start that failed: {got:?}");

    drop(held);
    let (server, _) = started_on(dir.path(), 2, Some(&listen));
    let first = secondary.next(COMES);
    stop(server);
    assert!(first.is_some(), "the control: {}", logged(dir.path(), 2));
}

/// A signal that comes just after the bind of `api.sock` stops the start before NOTIFY and before
/// the API serves anybody. See [`a_signal_in_a_hold_of_the_start`].
#[cfg(debug_assertions)]
#[test]
fn a_signal_during_the_start_sends_no_notify_and_runs_no_change() {
    a_signal_in_a_hold_of_the_start("TADORU_TEST_HOLD_AFTER_BIND");
}

/// A signal that comes in `run`, after the rest of the start and before the doors serve, stops the
/// start the same way (the third round of review): the one look for a stop comes after it. Break:
/// look for the stop in `start`, before `run`, as before, and the NOTIFY and the change both go.
/// See [`a_signal_in_a_hold_of_the_start`].
#[cfg(debug_assertions)]
#[test]
fn a_signal_in_run_before_the_doors_serve_sends_no_notify_and_runs_no_change() {
    a_signal_in_a_hold_of_the_start("TADORU_TEST_HOLD_IN_RUN");
}

/// A signal that comes while a reconcile of the watcher holds the lock of the walk stops the start
/// the same way: the start takes that lock for the client of NOTIFY before its last look for a
/// stop. Break: take the lock in `begin`, after the look, and the NOTIFY, the change and the update
/// all go. See [`a_signal_in_a_hold_of_the_start`].
#[cfg(debug_assertions)]
#[test]
fn a_signal_while_the_walk_is_held_sends_no_notify_and_applies_nothing() {
    a_signal_in_a_hold_of_the_start("TADORU_TEST_HOLD_WALK");
}

/// The debug hold `variable` keeps the start at its place, after the bind of `api.sock` and after
/// the listeners serve. A client connects to the socket and sends a change, `PATCH /api/server`,
/// another sends an update over UDP, and the test sends SIGTERM and lets the start go. The server
/// stops with success: the fake gets no NOTIFY of its zone of REFRESH 0, the client gets no
/// answer, the revision does not move, the update does not apply and the journal of the zone does
/// not grow, and the start names neither the step of the updates nor that of the timer of the
/// checkpoints. The debug hold of the stop keeps the process alive for the time of a NOTIFY and of
/// an answer before the stop goes on, so a task of NOTIFY or a socket that serves is seen every
/// time, not only where it wins the race with the stop. Control: with no signal, the NOTIFY comes,
/// the change answers 200, the revision moves, the update applies into the journal, and the start
/// names both steps. Break: no look at a signal that waits before the task of NOTIFY and the
/// serve, and the NOTIFY and the change both go.
#[cfg(debug_assertions)]
fn a_signal_in_a_hold_of_the_start(variable: &str) {
    for signal in [true, false] {
        let secondary = Secondary::new(true);
        let dir = data_dir();
        a_zone_in(
            dir.path(),
            "lab-test",
            "lab.test",
            &format!("{}{OPEN}", secondary.listed()),
            1,
        );
        notifying_at_once_records(dir.path());
        let (listen, _) = node_of(dir.path(), "");
        let first = started_on(dir.path(), 1, Some(&listen)).0;
        let _ = secondary.during(QUIET);
        stop(first);
        let before = revision(dir.path());
        let journal = dir.path().join("state/zones/lab-test/updates.jnl");
        let journaled = || std::fs::metadata(&journal).map_or(0, |file| file.len());
        let unjournaled = journaled();
        let hold = dir.path().join("hold-start");
        let held_stop = dir.path().join("hold-stop");
        // Where a thread holds the lock of the walk, the start marks the moment that it tries to
        // take that lock itself, so the signal comes while it waits there.
        let mark = dir.path().join("mark-walk");
        // The steps of the start, at debug, beside the holds.
        let steps = Path::new("info,tadoru::start=debug");
        let mut holds: Vec<(&str, &Path)> = vec![(variable, &hold), ("TADORU_LOG", steps)];
        if signal {
            holds.push(("TADORU_TEST_HOLD_IN_STOP", &held_stop));
            if variable == "TADORU_TEST_HOLD_WALK" {
                holds.push(("TADORU_TEST_MARK_WALK", &mark));
            }
        }
        let mut process = spawned(dir.path(), 2, &holds);
        assert!(
            appears(&hold),
            "{variable}: the hold was not reached: {}",
            logged(dir.path(), 2)
        );
        let mut client = std::os::unix::net::UnixStream::connect(dir.path().join("run/api.sock"))
            .expect("the socket takes a connection");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("a read timeout");
        let body = "{\"failure_ttl\": 61}";
        write!(
            client,
            "PATCH /api/server HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("the change goes");
        let updating = update_sent(&listen);
        if signal {
            if variable == "TADORU_TEST_HOLD_WALK" {
                assert!(
                    appears(&mark),
                    "the start did not try the lock of the walk: {}",
                    logged(dir.path(), 2)
                );
            }
            terminated(&process);
            // The handler of the server took the signal before the start goes on.
            assert!(
                delivered(&process),
                "SIGTERM still waits: {}",
                logged(dir.path(), 2)
            );
        }
        std::fs::remove_file(&hold).expect("the hold goes");
        if signal {
            assert!(
                appears(&held_stop),
                "the stop was not reached: {}",
                logged(dir.path(), 2)
            );
        }
        let mut answer = String::new();
        let _ = client.read_to_string(&mut answer);
        let updated = answer_of(&updating, Duration::from_secs(5));
        let got = secondary.during(QUIET);
        let status = match signal {
            true => {
                std::fs::remove_file(&held_stop).expect("the hold of the stop goes");
                ended(&mut process, Duration::from_secs(15))
            }
            false => {
                stop(Server { process });
                None
            }
        };
        let text = plain(dir.path(), 2);
        let stepped = |step: &str| lines_with(&text, &["the start reached a step", step]);
        if signal {
            assert!(
                got.is_empty(),
                "{variable}: a NOTIFY after the signal: {got:?}"
            );
            assert!(
                answer.is_empty(),
                "{variable}: the change was answered: {answer}"
            );
            assert_eq!(revision(dir.path()), before, "{variable}: the change ran");
            assert_ne!(updated, Some(0), "{variable}: the update applied");
            assert_eq!(journaled(), unjournaled, "{variable}: the journal grew");
            assert_eq!(
                (stepped("updates"), stepped("timer")),
                (0, 0),
                "{variable}: the updates or the timer started: {text}"
            );
            assert!(status.is_some_and(|status| status.success()), "{text}");
            assert!(text.contains("stopping before the start ends"), "{text}");
        } else {
            assert!(!got.is_empty(), "{variable}: the control: {text}");
            assert!(
                answer.starts_with("HTTP/1.0 200") || answer.starts_with("HTTP/1.1 200"),
                "{variable}: {answer}"
            );
            assert_ne!(revision(dir.path()), before, "{variable}: the control");
            assert_eq!(
                updated,
                Some(0),
                "{variable}: the update of the control: {text}"
            );
            assert!(
                journaled() > unjournaled,
                "{variable}: the journal of the control"
            );
            assert_eq!(
                (stepped("updates"), stepped("timer")),
                (1, 1),
                "{variable}: the steps of the control: {text}"
            );
        }
    }
}

/// A signal that comes during an early step of the start lets that step finish, and the start then
/// stops through its own stop. See [`an_early_stop`].
#[cfg(debug_assertions)]
#[test]
fn a_signal_in_an_early_step_lets_it_finish_and_stops() {
    an_early_stop(Early::Step);
}

/// The same where the collector of the signals is held before its first read: the look after the
/// step reads the streams of the collector itself, so the start stops all the same. Break: a look
/// that reads the record of the collector alone, and the start goes on to the moves.
#[cfg(debug_assertions)]
#[test]
fn a_signal_that_the_collector_reads_late_still_stops_the_start() {
    an_early_stop(Early::Late);
}

/// A signal during the load of the blocklists cuts the load, which writes nothing: the start stops
/// while the load is still held, and replays nothing. Control: the load ends, and the start goes
/// on. Break: the load of the blocklists with no look at a signal, and the start waits for the
/// hold.
#[cfg(debug_assertions)]
#[test]
fn a_signal_in_the_load_of_the_blocklists_cuts_it() {
    an_early_stop(Early::Load);
}

/// A second signal after the runtime stopped, while the stop drains the query log, ends the process
/// at once with the warning and status 1. Control: with the hold let go, the stop ends with
/// status 0. Break: the thread of the signals on the runtime of the server, and the second signal
/// is not heard.
#[cfg(debug_assertions)]
#[test]
fn a_second_signal_after_the_runtime_ends_the_early_stop() {
    an_early_stop(Early::Again);
}

/// One signal, which the look of the start read while the collector of the signals was held, and on
/// which the stop began: once the collector goes on, the stop waits in its hold after the runtime,
/// with no warning, and only a second signal ends it with status 1. Control: with the hold let go,
/// the stop ends with status 0. Break: a look that counts a stream of its own, so the collector
/// reads the one signal again as a second one, and the process ends with status 1 while it is held.
#[cfg(debug_assertions)]
#[test]
fn one_signal_that_the_collector_reads_late_is_not_a_second_one() {
    an_early_stop(Early::LateAgain);
}

/// The case of [`an_early_stop`].
#[cfg(debug_assertions)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Early {
    /// The hold before the replay, released once the server logged the signal.
    Step,
    /// The same hold, with the collector of the signals held before its first read, released
    /// once the kernel handed the signal over.
    Late,
    /// The hold inside the load of the blocklists, never released in the signal case.
    Load,
    /// The hold before the replay, then the hold after the runtime stopped, and a second signal.
    Again,
    /// `Late` and `Again` together: the collector goes on only after the stop began.
    LateAgain,
}

/// A first run takes an update into the journal of `lab.test`. The second run is held at the
/// place of `case`, as a long step would hold it, and the test sends SIGTERM there.
/// - `Step` and `Late`: once the signal is in, the hold goes. The replay runs to its end, the start
///   stops with success and the line of a stop of the start, and serves nothing.
/// - `Load`: the start stops with the hold still in place, and replays nothing.
/// - `Again`: the stop reaches the hold after the runtime, and a second SIGTERM ends it with the
///   warning and status 1.
///
/// A third run recovers nothing and transfers the zone at the serial of the update, so nothing was
/// left half done. Control: with no signal, the second run starts, or with `Again` it ends with
/// status 0 once its hold after the runtime goes.
#[cfg(debug_assertions)]
fn an_early_stop(case: Early) {
    for signal in [true, false] {
        let dir = data_dir();
        a_zone_in(dir.path(), "lab-test", "lab.test", OPEN, 1);
        let (listen, _) = node_of(dir.path(), "");
        let (server, listen) = started_on(dir.path(), 1, Some(&listen));
        assert_eq!(update(&listen), 0, "the update applies");
        stop(server);

        let hold = dir.path().join("hold-early");
        let after = dir.path().join("hold-after-runtime");
        let late = dir.path().join("late");
        let receipts = dir.path().join("receipts");
        let polled = dir.path().join("polled");
        let observed = dir.path().join("observed");
        // The steps of the start, at debug, beside the hold.
        let steps = Path::new("info,tadoru::start=debug");
        let mut holds: Vec<(&str, &Path)> = vec![("TADORU_LOG", steps)];
        match case {
            Early::Load => holds.push(("TADORU_TEST_HOLD_IN_LOAD", &hold)),
            _ => holds.push(("TADORU_TEST_HOLD_EARLY", &hold)),
        }
        match case {
            Early::Late => {
                holds.push(("TADORU_TEST_HOLD_COLLECTOR", &late));
                holds.push(("TADORU_TEST_OBSERVE_SIGNALS", &observed));
            }
            Early::Again => holds.push(("TADORU_TEST_HOLD_AFTER_RUNTIME", &after)),
            Early::LateAgain => {
                holds.push(("TADORU_TEST_HOLD_COLLECTOR", &late));
                holds.push(("TADORU_TEST_HOLD_AFTER_RUNTIME", &after));
                holds.push(("TADORU_TEST_MARK_RECEIPTS", &receipts));
                holds.push(("TADORU_TEST_MARK_POLLED", &polled));
                holds.push(("TADORU_TEST_OBSERVE_SIGNALS", &observed));
            }
            Early::Step | Early::Load => {}
        }
        let mut process = spawned(dir.path(), 2, &holds);
        assert!(
            appears(&hold),
            "{case:?}: the early step was not reached: {}",
            logged(dir.path(), 2)
        );
        if matches!(case, Early::Late | Early::LateAgain) {
            assert!(
                appears(&late),
                "{case:?}: the collector was not held: {}",
                logged(dir.path(), 2)
            );
        }
        let asked = "asked to stop, so the server stops after the step that runs";
        let again = matches!(case, Early::Again | Early::LateAgain);
        if signal || again {
            terminated(&process);
            assert!(
                delivered(&process),
                "{case:?}: SIGTERM still waits: {}",
                logged(dir.path(), 2)
            );
            if matches!(case, Early::Late | Early::LateAgain) {
                // The collector is held, so nothing records the signal before the look. The
                // observer says that tokio broadcast it, so the look of the start finds it marked.
                assert!(
                    holds_within(&observed, "SIGTERM 1 SIGINT 0"),
                    "{case:?}: tokio did not broadcast SIGTERM: {:?}",
                    std::fs::read_to_string(&observed)
                );
            } else {
                assert!(
                    logs_within(dir.path(), 2, asked, Duration::from_secs(10)),
                    "{case:?}: the signal was not recorded: {}",
                    logged(dir.path(), 2)
                );
            }
        }
        if case != Early::Load || !signal {
            std::fs::remove_file(&hold).expect("the hold goes");
        }
        if case == Early::LateAgain {
            assert!(
                appears(&after),
                "the hold after the runtime was not reached: {}",
                logged(dir.path(), 2)
            );
            let received = || std::fs::read_to_string(&receipts).unwrap_or_default();
            assert_eq!(received(), "SIGTERM first look\n");
            // The collector goes on once the stop began on the signal that the look read, and
            // its first read, which the mark says, finds nothing.
            std::fs::remove_file(&late).expect("the hold of the collector goes");
            assert!(
                appears(&polled),
                "the collector did not read: {}",
                logged(dir.path(), 2)
            );
            assert_eq!(
                received(),
                "SIGTERM first look\n",
                "the one signal was read again"
            );
            assert!(
                process.try_wait().expect("a status").is_none(),
                "the one signal ended the stop: {}",
                plain(dir.path(), 2)
            );
            assert!(
                !plain(dir.path(), 2).contains("asked again to stop"),
                "{}",
                plain(dir.path(), 2)
            );
        }
        let text = match (case, signal) {
            (Early::Again | Early::LateAgain, true) => {
                assert!(
                    appears(&after),
                    "the hold after the runtime was not reached: {}",
                    logged(dir.path(), 2)
                );
                terminated(&process);
                let status = ended(&mut process, Duration::from_secs(5));
                let text = plain(dir.path(), 2);
                assert!(
                    status.is_some_and(|status| status.code() == Some(1)),
                    "{status:?}: {text}"
                );
                assert!(
                    text.contains("asked again to stop, so the stop ends here"),
                    "{text}"
                );
                text
            }
            (Early::Again | Early::LateAgain, false) => {
                assert!(
                    appears(&after),
                    "the hold after the runtime was not reached: {}",
                    logged(dir.path(), 2)
                );
                std::fs::remove_file(&after).expect("the hold after the runtime goes");
                let status = ended(&mut process, Duration::from_secs(15));
                let text = plain(dir.path(), 2);
                assert!(status.is_some_and(|status| status.success()), "{text}");
                text
            }
            (_, true) => {
                let status = ended(&mut process, Duration::from_secs(15));
                let text = plain(dir.path(), 2);
                assert!(
                    status.is_some_and(|status| status.success()),
                    "{case:?}: {status:?}: {text}"
                );
                text
            }
            (_, false) => {
                assert!(
                    logs_within(dir.path(), 2, "tadoru started", Duration::from_secs(30)),
                    "{case:?}: the control: {}",
                    plain(dir.path(), 2)
                );
                let text = plain(dir.path(), 2);
                // A running server waits for the record of the collector, so it goes on first.
                if case == Early::Late {
                    std::fs::remove_file(&late).expect("the hold of the collector goes");
                }
                stop(Server { process });
                assert!(!text.contains("stopping before the start ends"), "{text}");
                text
            }
        };
        let stepped = |step: &str| lines_with(&text, &["the start reached a step", step]);
        if signal || again {
            assert!(
                text.contains("stopping before the start ends"),
                "{case:?}: {text}"
            );
            assert!(!text.contains("tadoru started"), "{case:?}: {text}");
            assert_eq!(
                (stepped("published"), stepped("moved")),
                (0, 0),
                "{case:?}: the steps: {text}"
            );
            match case {
                // The replay ran to its end, and the start stopped right after it.
                Early::Load => {
                    assert!(hold.exists(), "the load was let go: {text}");
                    assert!(!text.contains("replayed the journal"), "{text}");
                }
                _ => assert!(text.contains("replayed the journal of the zone"), "{text}"),
            }
        }

        let (server, listen) = started_on(dir.path(), 3, Some(&listen));
        let serial = transferred(&listen);
        stop(server);
        let text = plain(dir.path(), 3);
        assert!(
            !text.contains("recovered commands the last run did not finish"),
            "{case:?}: {text}"
        );
        assert_eq!(serial, 2, "{case:?}: the update of the journal: {text}");
    }
}

/// The stop of NOTIFY is the return of `Notifier::stop`, and not the signal. The zone of REFRESH 0
/// notifies the fake at once. SIGTERM, then the debug hold right after that return keeps the stop
/// there, while an update commits: NOERROR, and serial 2 in a query answer. The fake gets no NOTIFY
/// of serial 2 while the hold lasts, and the server ends with status 0. Control: the same update
/// before the signal gets a NOTIFY of serial 2. A third case runs with standard output a pipe that
/// the test filled before the start, and the stop ends within its bound all the same. Break: a stop
/// of NOTIFY that leaves the task running, and the fake gets a NOTIFY of serial 2 in the hold.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn no_notify_goes_out_after_the_stop_of_notify() {
    for (signal, full) in [(true, false), (false, false), (true, true)] {
        let case = format!("signal {signal}, full {full}");
        let secondary = Secondary::new(true);
        let dir = data_dir();
        a_zone_in(
            dir.path(),
            "lab-test",
            "lab.test",
            &format!("{}{OPEN}", secondary.listed()),
            1,
        );
        notifying_at_once_records(dir.path());
        let (listen, _) = node_of(dir.path(), "");
        let hold = dir.path().join("hold-notify");
        let (_read, stdout) = match full {
            true => {
                let (read, write) =
                    rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe");
                let size = rustix::pipe::fcntl_getpipe_size(&write).expect("its size");
                let filler = vec![b'.'; size];
                let mut written = 0;
                while written < size {
                    written += rustix::io::write(&write, &filler[written..]).expect("it fills");
                }
                (Some(read), Some(Stdio::from(write)))
            }
            false => (None, None),
        };
        let holds: &[(&str, &Path)] = match signal {
            true => &[("TADORU_TEST_HOLD_AFTER_NOTIFY", &hold)],
            false => &[],
        };
        let process = spawned_to(dir.path(), 1, holds, stdout);
        let mut server = Server { process };
        let first = secondary.next(COMES).and_then(|got| got.serial);
        assert_eq!(first, Some(1), "{case}: {}", logged(dir.path(), 1));
        if !signal {
            assert_eq!(update(&listen), 0, "{case}");
            let got = secondary.next(COMES).and_then(|got| got.serial);
            assert_eq!(got, Some(2), "{case}: {}", logged(dir.path(), 1));
            stop(server);
            continue;
        }
        terminated(&server.process);
        assert!(appears(&hold), "{case}: the hold was not reached");
        assert_eq!(
            update(&listen),
            0,
            "{case}: the update after the stop of NOTIFY"
        );
        assert_eq!(soa(&listen), (0, Some(2)), "{case}");
        let held = secondary.during(QUIET);
        std::fs::remove_file(&hold).expect("the hold goes");
        let status = ended(&mut server.process, Duration::from_secs(12));
        assert!(
            held.iter().all(|got| got.serial != Some(2)),
            "{case}: a NOTIFY after the stop of NOTIFY: {held:?}"
        );
        assert!(
            status.is_some_and(|status| status.success()),
            "{case}: {status:?} {}",
            logged(dir.path(), 1)
        );
    }
}

/// Whether the log of run `run` of `dir` holds `words` within `bound`.
#[cfg(debug_assertions)]
fn logs_within(dir: &Path, run: usize, words: &str, bound: Duration) -> bool {
    let until = Instant::now() + bound;
    while Instant::now() < until {
        if plain(dir, run).contains(words) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// A start that cannot bind `api.sock` takes the stop of a running server, and a signal still ends
/// that stop. See [`a_failed_start_stops`].
#[cfg(debug_assertions)]
#[test]
fn a_start_that_cannot_bind_the_api_stops_and_a_signal_ends_it() {
    a_failed_start_stops(Failing::ApiSocket);
}

/// A start whose setup token cannot be written takes the stop of a running server too, and a
/// signal still ends that stop. Before, the error of `api::setup::ensure` returned past the stop.
/// See [`a_failed_start_stops`].
#[cfg(debug_assertions)]
#[test]
fn a_start_whose_setup_token_fails_stops_and_a_signal_ends_it() {
    a_failed_start_stops(Failing::SetupToken);
}

/// The step of a start that fails, after the snapshots and the watcher run.
#[cfg(debug_assertions)]
#[derive(Clone, Copy, Debug)]
enum Failing {
    /// Another program holds `api.sock`.
    ApiSocket,
    /// A directory stands where the setup token goes, as in `a_start_that_fails_sends_no_notify`.
    SetupToken,
}

/// A start that fails at `failing` takes the stop of a running server. The debug hold keeps the
/// stop at its start, as a writer with no bound would. With the hold in place, SIGTERM ends the
/// process within 5 seconds, with the warning of a second request to stop. Control: with no
/// signal, the process waits on the hold for 2 seconds, and once the hold goes it ends within 15
/// seconds with the error of the step. The stop wrote the snapshot of the cache, so it ran to its
/// end. Breaks: return the error of the step past the stop, and the hold is never reached; drop
/// the listener of the signals before the stop, and SIGTERM leaves the process held.
#[cfg(debug_assertions)]
fn a_failed_start_stops(failing: Failing) {
    for signal in [true, false] {
        let dir = data_dir();
        a_zone_in(dir.path(), "lab-test", "lab.test", "", 1);
        node_of(dir.path(), "");
        let (_held, refusal) = match failing {
            Failing::ApiSocket => (
                Some(
                    std::os::unix::net::UnixListener::bind(dir.path().join("run/api.sock"))
                        .expect("the test holds the socket of the API"),
                ),
                "the management API failed",
            ),
            Failing::SetupToken => {
                std::fs::create_dir_all(dir.path().join("state/setup-token"))
                    .expect("a directory where the token goes");
                (None, "the setup token file could not be written")
            }
        };
        let snapshot = dir.path().join("state/cache/snapshot.bin");
        let hold = dir.path().join("hold-stop");
        let mut process = spawned(dir.path(), 1, &[("TADORU_TEST_HOLD_IN_STOP", &hold)]);
        assert!(
            appears(&hold),
            "{failing:?}: the stop was not reached: {}",
            logged(dir.path(), 1)
        );
        if signal {
            terminated(&process);
            let status = ended(&mut process, Duration::from_secs(5));
            let text = plain(dir.path(), 1);
            assert!(
                status.is_some_and(|status| !status.success()),
                "{failing:?}: {text}"
            );
            assert!(
                text.contains("asked again to stop, so the stop ends here"),
                "{failing:?}: {text}"
            );
        } else {
            std::thread::sleep(Duration::from_secs(2));
            assert!(
                process.try_wait().expect("a status").is_none(),
                "{failing:?}: it ended while held"
            );
            std::fs::remove_file(&hold).expect("the hold goes");
            let status = ended(&mut process, Duration::from_secs(15));
            let text = plain(dir.path(), 1);
            assert!(
                status.is_some_and(|status| !status.success()),
                "{failing:?}: {text}"
            );
            assert!(text.contains(refusal), "{failing:?}: {text}");
            assert!(
                snapshot.exists(),
                "{failing:?}: the stop wrote no snapshot of the cache: {text}"
            );
        }
        let _ = process.kill();
        let _ = process.wait();
    }
}

/// Start the server on the roots of `dir` with the variables `holds`, which name the files of the
/// debug holds, and its log in `run-<run>.log`.
#[cfg(debug_assertions)]
fn spawned(dir: &Path, run: usize, holds: &[(&str, &Path)]) -> std::process::Child {
    spawned_to(dir, run, holds, None)
}

/// [`spawned`], with `stdout` as its standard output where it is given. Its standard error stays
/// in `run-<run>.log`.
#[cfg(debug_assertions)]
fn spawned_to(
    dir: &Path,
    run: usize,
    holds: &[(&str, &Path)],
    stdout: Option<Stdio>,
) -> std::process::Child {
    let log = std::fs::File::create(dir.join(format!("run-{run}.log"))).expect("a log file");
    let stdout = stdout.unwrap_or_else(|| log.try_clone().expect("the log file again").into());
    let mut command = Command::new(BINARY);
    command
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env("TADORU_LOG", "info")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(stdout)
        .stderr(log)
        .stdin(Stdio::null());
    for (variable, path) in holds {
        command.env(variable, path);
    }
    command.spawn().expect("the server starts")
}

/// Whether the file of a hold at `path` appears within 30 seconds.
#[cfg(debug_assertions)]
fn appears(path: &Path) -> bool {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Send SIGTERM to `process`.
#[cfg(debug_assertions)]
fn terminated(process: &std::process::Child) {
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(process.id().to_string())
        .status()
        .expect("kill runs");
    assert!(sent.success(), "SIGTERM was not sent");
}

/// Whether the file `path` holds exactly `text` within 10 seconds, as the counts that the debug
/// observer of the signals (`TADORU_TEST_OBSERVE_SIGNALS`) writes.
#[cfg(debug_assertions)]
fn holds_within(path: &Path, text: &str) -> bool {
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        if std::fs::read_to_string(path).is_ok_and(|held| held == text) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Whether the SIGTERM sent to `process` left the signals that wait for it within 10 seconds,
/// which says that a handler took it. Linux shows those in `/proc/<pid>/status`, as the masks
/// `SigPnd` of the main thread alone and `ShdPnd` of the process. `kill` sends to the process, so
/// the signal waits in `ShdPnd` until a thread takes it. It says nothing of what tokio did next.
#[cfg(debug_assertions)]
fn delivered(process: &std::process::Child) -> bool {
    const SIGTERM: u64 = 1 << (15 - 1);
    let status = format!("/proc/{}/status", process.id());
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        let Ok(text) = std::fs::read_to_string(&status) else {
            return false;
        };
        let waiting = text
            .lines()
            .filter_map(|line| {
                let mask = line
                    .strip_prefix("SigPnd:")
                    .or_else(|| line.strip_prefix("ShdPnd:"))?;
                u64::from_str_radix(mask.trim(), 16).ok()
            })
            .any(|mask| mask & SIGTERM != 0);
        if !waiting {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// The status of `process` where it ends within `bound`.
#[cfg(debug_assertions)]
fn ended(process: &mut std::process::Child, bound: Duration) -> Option<std::process::ExitStatus> {
    let until = Instant::now() + bound;
    while Instant::now() < until {
        if let Some(status) = process.try_wait().expect("a status") {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// The zone `lab.test` of `dir`, which notifies `secondary`, with a REFRESH of 0: its rounds send
/// at once, with no jitter.
fn notifying_at_once(dir: &Path, secondary: &Secondary) {
    a_zone_in(dir, "lab-test", "lab.test", &secondary.listed(), 1);
    notifying_at_once_records(dir);
}

/// The records of [`notifying_at_once`]: a REFRESH of 0.
fn notifying_at_once_records(dir: &Path) {
    std::fs::write(
        dir.join("config/zones/lab-test/records.zone"),
        "$TTL 300\n@ IN SOA ns admin ( 1 0 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .expect("records.zone can be written");
}

/// Run the server on the roots of `dir` until it ends by itself, with its log in `run-<run>.log`.
fn ran(dir: &Path, run: usize) -> std::process::ExitStatus {
    let log = std::fs::File::create(dir.join(format!("run-{run}.log"))).expect("a log file");
    Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env("TADORU_LOG", "info")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(log.try_clone().expect("the log file again"))
        .stderr(log)
        .stdin(Stdio::null())
        .status()
        .expect("the server runs")
}

/// A NOTIFY leaves from the first address of `outbound_addresses` in the family of its target, so
/// a secondary that knows that address takes it. With `::1` and `127.0.0.2`, the NOTIFY to
/// 127.0.0.1 leaves from 127.0.0.2. Linux alone, where every address of 127.0.0.0/8 binds. Break:
/// a client of the task with no source addresses, and it leaves from 127.0.0.1.
#[cfg(target_os = "linux")]
#[test]
fn a_notify_leaves_from_the_first_outbound_address_of_its_family() {
    let secondary = Secondary::new(true);
    let dir = data_dir();
    a_zone_in(dir.path(), "lab-test", "lab.test", &secondary.listed(), 1);
    let more = "outbound_addresses = [\"::1\", \"127.0.0.2\"]\n";
    let (listen, _) = node_of(dir.path(), more);
    let (server, _) = started_on(dir.path(), 1, Some(&listen));
    let first = secondary.next(COMES);
    stop(server);
    let first = first.unwrap_or_else(|| panic!("no NOTIFY:\n{}", logged(dir.path(), 1)));
    assert_eq!(first.from.ip().to_string(), "127.0.0.2");
}

/// A target of a family that `outbound_addresses` does not name gets no NOTIFY, and the log says
/// so twice: the warning of the revision, and the warning of the round with `outcome="failed"`
/// and its error. Break: let the system pick the source for a family that the list lacks, and the
/// fake gets the NOTIFY.
#[test]
fn a_family_that_outbound_addresses_lacks_gets_no_notify() {
    let secondary = Secondary::new(true);
    let dir = data_dir();
    a_zone_in(dir.path(), "lab-test", "lab.test", &secondary.listed(), 1);
    let (listen, _) = node_of(dir.path(), "outbound_addresses = [\"::1\"]\n");
    let (server, _) = started_on(dir.path(), 1, Some(&listen));
    let got = secondary.during(QUIET);
    stop(server);
    let text = plain(dir.path(), 1);
    assert!(got.is_empty(), "a NOTIFY with no source: {got:?}");
    assert_eq!(
        lines_with(&text, &["outbound_addresses names no IPv4 address"]),
        1,
        "{text}"
    );
    let failed = [
        "a secondary did not answer a NOTIFY",
        "outcome=\"failed\"",
        "error=",
    ];
    assert_eq!(lines_with(&text, &failed), 1, "{text}");
}

/// A notify list that names this server itself gets one bounded round. The server takes NOTIFY
/// for its secondary zones, and `lab.test` is a primary, so its own NOTIFY over UDP gets no answer,
/// with or without a forwarder: the round sends its copies at 0, 2 and 6 seconds and holds 3 near
/// 10 seconds, before the fourth at 14, with no line of NOTIMP. The RA bit of an answer of the
/// server follows the forwarder, and the server answers a query of its zone all the while. Break:
/// a service of the queries with no slots of NOTIFY answers NOTIMP, and the round ends after one
/// copy with the line of NOTIMP.
#[test]
fn a_list_that_names_this_server_gets_one_bounded_round() {
    for recursive in [false, true] {
        let dir = data_dir();
        if recursive {
            std::fs::write(
                dir.path().join("config/server.toml"),
                "forwarders = [\"192.0.2.53\"]\n",
            )
            .expect("server.toml can be written");
        }
        let (listen, metrics) = node_of(dir.path(), "");
        let own = format!("notify = [\"{listen}\"]\n");
        a_zone_in(dir.path(), "lab-test", "lab.test", &own, 1);
        let (server, listen) = started_on(dir.path(), 1, Some(&listen));
        let until = Instant::now() + COMES;
        while metric(&metrics, "dns_notify_messages_total").is_none() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        let first = Instant::now();
        let flags = soa_flags(&listen);
        std::thread::sleep(Duration::from_secs(10).saturating_sub(first.elapsed()));
        let sent = metric(&metrics, "dns_notify_messages_total");
        let alive = soa_flags(&listen);
        stop(server);
        let text = plain(dir.path(), 1);
        assert_eq!(flags & 0x0080 != 0, recursive, "RA: {flags:#06x}");
        assert_eq!(alive & 0x000f, 0, "the answer of the zone during the round");
        let notimp = lines_with(&text, &["a secondary does not take NOTIFY"]);
        assert_eq!((sent, notimp), (Some(3.0), 0), "{text}");
    }
}

/// A NOTIFY over TCP for a zone that is no secondary of the server gets REFUSED with Extended DNS
/// Error 18, the answer of a stranger, never NOTIMP: the server takes NOTIFY, and `lab.test` is a
/// primary. Break: a service of the queries with no slots of NOTIFY answers NOTIMP.
#[test]
fn a_notify_over_tcp_of_a_primary_is_refused_with_code_18() {
    let dir = data_dir();
    a_zone_in(dir.path(), "lab-test", "lab.test", "", 1);
    let (listen, _) = node_of(dir.path(), "");
    let (server, listen) = started_on(dir.path(), 1, Some(&listen));
    let apex = Name::from_text("lab.test").expect("a name");
    let mut request = dns_proto::notify::Notify::new(0x5a03, &apex, None, 0)
        .wire()
        .to_vec();
    // An OPT record, which the code 18 rides in.
    request[11] = 1;
    request.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    let mut stream = TcpStream::connect(&listen).expect("the server takes a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let length = u16::try_from(request.len()).expect("a short request");
    stream
        .write_all(&length.to_be_bytes())
        .expect("the length goes out");
    stream.write_all(&request).expect("the request goes out");
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).expect("an answer comes");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut answer).expect("the whole answer");
    stop(server);
    let answer = Message::parse(&answer).expect("the answer reads");
    let codes: Vec<u16> = answer.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .filter_map(Result::ok)
            .map(|error| error.code().value())
            .collect()
    });
    assert_eq!(
        (answer.rcode(), codes),
        (dns_proto::Rcode::REFUSED, vec![18])
    );
}

/// The flags word of the answer of `listen` over UDP to the SOA query of `lab.test`.
fn soa_flags(listen: &str) -> u16 {
    let question = Question {
        name: Name::from_text("lab.test").expect("a name"),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x5a02, Opcode::QUERY, question)
        .write(&mut query)
        .expect("the query writes");
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    socket.send_to(&query, listen).expect("the query goes out");
    let mut answer = [0u8; 1232];
    let (len, _) = socket
        .recv_from(&mut answer)
        .expect("the query is answered");
    assert!(len >= 12, "an answer with a header");
    u16::from_be_bytes([answer[2], answer[3]])
}
