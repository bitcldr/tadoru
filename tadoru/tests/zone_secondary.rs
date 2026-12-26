//! A secondary zone through the built binary. The route of the refresh on demand hands its ask to
//! the refresh task of the binary, and the read of the zone shows the report of that task. A zone
//! that `POST /api/zones` makes copies its records from a fake primary on loopback and answers
//! with them, and a start that fails asks no primary.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(debug_assertions)]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use dns_proto::{
    Class, Message, Name, Opcode, Question, RData, Record, RecordType, Serial, Soa, Ttl,
};

mod common;
mod witness;

#[cfg(debug_assertions)]
use witness::BINARY;
use witness::{logged, started_on, stop};

/// The answer of `method path` with `body` on the socket of the API in the runtime root
/// `runtime`, as the user that runs the server, so with no credential. Gives the status line and
/// the body. The answer of each route here is short and never chunked.
fn on_socket(runtime: &Path, method: &str, path: &str, body: &str) -> (String, String) {
    let mut stream = UnixStream::connect(runtime.join("api.sock")).expect("the socket answers");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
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
    assert!(
        !head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "a chunked answer: {head}"
    );
    let status = head.lines().next().unwrap_or_default().to_owned();
    (status, body.to_owned())
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).expect("a JSON body")
}

/// The read of `copy-test` once the refresh task reports on it, within 20 seconds.
fn reported(runtime: &Path) -> serde_json::Value {
    let end = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (status, read) = on_socket(runtime, "GET", "/api/zones/copy-test", "");
        assert!(status.contains(" 200 "), "{status} {read}");
        let read = json(&read);
        assert_eq!(read["kind"], "secondary", "{read}");
        if read["secondary"]["state"] != "pending" {
            return read;
        }
        assert!(
            std::time::Instant::now() < end,
            "no report of the task: {read}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The binary gives the API its end of the refresh of the secondaries. A generation that holds the
/// secondary `copy-test`, whose primary is a silent socket on loopback, starts, and the read of the
/// zone leaves `pending` once the task reports. `POST /api/zones/copy-test/refresh`, with or
/// without `full`, is `202`, and its body is the answer of the task to an ask during its first
/// try: the try runs, or it ended inside the floor, so the ask starts none. On a slow host whose
/// floor passed, the ask starts a try, with a floor ahead. The read then names
/// the try that runs, or a last try against the silent primary. Break: keep `secondary_refresh:
/// None`, and the answer is `503 refresh-not-running`. Break: give the API the end of another
/// channel, and it is `503 refresh-not-running` too. Break: give the task a report of its own,
/// and the read stays `pending`.
#[test]
fn a_refresh_of_a_secondary_reaches_the_task_of_the_binary() {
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
    // A primary that takes the questions of the binary and answers none.
    let udp = UdpSocket::bind("127.0.0.1:0").expect("a UDP socket on loopback");
    let primary = udp.local_addr().expect("its address");
    let _tcp = TcpListener::bind(primary).expect("a TCP socket on the same port");
    let listen = format!("127.0.0.1:{}", common::port());
    let zone = roots.config.path.join("zones").join("copy-test");
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::create_dir_all(&roots.runtime.path).expect("the runtime root can be made");
    std::fs::write(
        roots.config.path.join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    std::fs::write(
        zone.join("zone.toml"),
        format!("name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n"),
    )
    .expect("zone.toml can be written");
    config::prepare(&roots).expect("the roots are prepared");
    state::testing::state_file(&roots.state.path).expect("the state file is made");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    {
        let manager = config::ConfigManager::open(&roots).expect("the manager opens");
        let adopted = manager
            .adopt(UnixSeconds::new(
                i64::try_from(now).expect("a clock before 2262"),
            ))
            .expect("the adoption");
        assert_eq!(
            adopted,
            Some(Revision::new(1)),
            "the first revision holds the secondary"
        );
    }

    let (server, _) = started_on(dir.path(), 0, Some(&listen));
    let runtime = &roots.runtime.path;
    let first = reported(runtime);
    assert_ne!(first["secondary"]["state"], "fresh", "{first}");
    for body in ["", r#"{"full": true}"#] {
        let (status, answer) = on_socket(runtime, "POST", "/api/zones/copy-test/refresh", body);
        assert!(
            status.contains(" 202 "),
            "{body}: {status} {answer}\n{}",
            logged(dir.path(), 0)
        );
        let answer = json(&answer);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("a clock after 1970")
            .as_secs();
        assert_eq!(answer["zone"], "copy-test", "{answer}");
        assert_eq!(answer["queued"], false, "{answer}");
        let next = answer["next_refresh_at"].as_u64().expect("a next refresh");
        // `Running`, or `InsideFloor` after a first try that ended within the minute, or on a
        // slow host whose floor passed, `Started`: a try that runs, a minute of floor ahead.
        match answer["started"] == true {
            true => assert!(
                answer["running"] == true && next > now,
                "{body}: a start with no try or no floor: {answer}"
            ),
            false => assert!(
                answer["running"] == true || next > now,
                "{body}: neither running nor inside the floor: {answer}"
            ),
        }
    }
    let read = reported(runtime);
    let secondary = &read["secondary"];
    let named = secondary["last_try"]["detail"]
        .as_str()
        .is_some_and(|detail| detail.contains(&primary.ip().to_string()));
    assert!(
        secondary["running"] == true || named,
        "neither a try that runs nor one against the silent primary: {read}"
    );
    stop(server);
}

/// The apex of the secondary of tests 35 and 36.
const APEX: &str = "copy.test.";

/// The serial of the zone that the fake primary serves.
const SERIAL: u32 = 10;

/// Longer than the start of a try after the start of the task: a try that starts too early comes
/// inside it.
#[cfg(debug_assertions)]
const QUIET: Duration = Duration::from_secs(4);

/// How long the first try of a start can take to come.
const COMES: Duration = Duration::from_secs(10);

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn soa() -> Record<'static> {
    Record::new(
        name(APEX),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Soa(Soa {
            mname: name("ns.copy.test."),
            rname: name("admin.copy.test."),
            serial: Serial::new(SERIAL),
            refresh: 3600,
            retry: 3600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// The records of [`APEX`] at [`SERIAL`], its SOA first.
fn copy_test() -> Vec<Record<'static>> {
    let ttl = Ttl::new(300).expect("a lifetime");
    let at = |owner: &str, rdata| Record::new(name(owner), Class::IN, ttl, rdata);
    vec![
        soa(),
        at(APEX, RData::Ns(name("ns.copy.test."))),
        at("ns.copy.test.", RData::A(Ipv4Addr::new(192, 0, 2, 250))),
    ]
}

/// The answer of the fake primary to `query`: the SOA of `zone`, its first record, and over TCP the
/// whole zone in one message, from its SOA to its SOA again.
fn answer(query: &[u8], stream: bool, zone: &[Record<'static>]) -> Option<Vec<u8>> {
    let query = Message::parse(query).ok()?.into_owned();
    let mut reply = Message::response_to(&query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    let soa = zone.first()?;
    reply.answers.push(soa.clone());
    if stream {
        reply.answers.extend(zone[1..].iter().cloned());
        reply.answers.push(soa.clone());
    }
    let mut out = Vec::new();
    reply.write(&mut out).ok()?;
    Some(out)
}

/// The type of the question of `query`.
fn qtype_of(query: &[u8]) -> Option<RecordType> {
    let query = Message::parse(query).ok()?;
    query.questions.first().map(|question| question.qtype)
}

/// What the fake primary got, in order: the transport and the type of each query.
type Asked = Arc<Mutex<Vec<(&'static str, RecordType)>>>;

/// A fake primary on a port of `127.0.0.1`, over UDP and TCP, that serves [`APEX`] at [`SERIAL`]
/// for the whole test, or another zone until it is `gone`.
struct Primary {
    address: SocketAddr,
    asked: Asked,
    gone: Arc<AtomicBool>,
}

impl Primary {
    fn new() -> Self {
        Self::of(copy_test())
    }

    /// A primary of the zone of `records`, whose first record is its SOA.
    fn of(records: Vec<Record<'static>>) -> Self {
        let gone = Arc::new(AtomicBool::new(false));
        let left = Arc::clone(&gone);
        let answer = Arc::new(
            move |query: &[u8], stream| match left.load(Ordering::SeqCst) {
                true => None,
                false => answer(query, stream, &records),
            },
        );
        let over_tcp = Arc::clone(&answer);
        let (udp, tcp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").expect("a TCP socket on loopback");
            let address = tcp.local_addr().expect("its address");
            if let Ok(udp) = UdpSocket::bind(address) {
                break (udp, tcp);
            }
        };
        let address = tcp.local_addr().expect("its address");
        let asked = Asked::default();
        let noted = Arc::clone(&asked);
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; 4096];
            while let Ok((length, sender)) = udp.recv_from(&mut buffer) {
                let query = &buffer[..length];
                if let Some(qtype) = qtype_of(query) {
                    noted.lock().expect("the list").push(("udp", qtype));
                }
                if let Some(reply) = answer(query, false) {
                    let _ = udp.send_to(&reply, sender);
                }
            }
        });
        let noted = Arc::clone(&asked);
        std::thread::spawn(move || {
            for stream in tcp.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (noted, answer) = (Arc::clone(&noted), Arc::clone(&over_tcp));
                std::thread::spawn(move || {
                    let mut length = [0u8; 2];
                    if stream.read_exact(&mut length).is_err() {
                        return;
                    }
                    let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut query).is_err() {
                        return;
                    }
                    if let Some(qtype) = qtype_of(&query) {
                        noted.lock().expect("the list").push(("tcp", qtype));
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
        Self {
            address,
            asked,
            gone,
        }
    }

    /// Every query that the fake got.
    fn asked(&self) -> Vec<(&'static str, RecordType)> {
        self.asked.lock().expect("the list").clone()
    }

    /// Whether the fake gets a query within `wait`.
    #[cfg(debug_assertions)]
    fn asked_within(&self, wait: Duration) -> bool {
        let end = Instant::now() + wait;
        while Instant::now() < end {
            if !self.asked().is_empty() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        !self.asked().is_empty()
    }
}

/// A data directory with its config root prepared and its runtime root made.
fn data_dir() -> (tempfile::TempDir, config::Roots) {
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
    (dir, roots)
}

/// The seconds of the wall clock now.
fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
}

/// The octets of the answer of the server at `listen` to `query` over UDP.
fn octets_from(listen: &str, query: &Message<'_>) -> Vec<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("a read timeout");
    let mut sent = Vec::new();
    query.write(&mut sent).expect("the query writes");
    socket.send_to(&sent, listen).expect("the query goes out");
    let mut reply = [0u8; 1232];
    let (read, _) = socket.recv_from(&mut reply).expect("an answer");
    reply[..read].to_vec()
}

/// The query of the type `qtype` at `owner`.
fn asks(owner: &str, qtype: RecordType) -> Message<'static> {
    let question = Question {
        name: name(owner),
        qtype,
        qclass: Class::IN,
    };
    Message::query(0x5a35, Opcode::QUERY, question)
}

/// The answer of the server at `listen` to the query of the SOA of [`APEX`] over UDP.
fn soa_from(listen: &str) -> Message<'static> {
    let reply = octets_from(listen, &asks(APEX, RecordType::SOA));
    Message::parse(&reply)
        .expect("an answer that reads")
        .into_owned()
}

/// The read of `copy-test` once its copy loads, within 20 seconds. A read takes the zones first and the
/// report of the task after them, so one that meets the load can say `fresh` with no copy yet.
fn loaded(runtime: &Path) -> serde_json::Value {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let read = reported(runtime);
        if read["secondary"]["state"] == "fresh" && !read["secondary"]["copy"].is_null() {
            return read;
        }
        assert!(Instant::now() < end, "no copy loaded: {read}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Test 35. The binary serves a secondary. `POST /api/zones` over the socket makes the secondary
/// `copy-test` of the fake primary, and its copy loads: a query of its SOA over UDP gets the
/// answer of an authority with serial 10, and the read of the zone gives `fresh`, a last try that
/// loaded the copy by AXFR, and the end of the floor. Past the floor, a refresh with `full` starts
/// a try, and the fake gets a second AXFR with no query of the serial before it. Break: keep the
/// switch of the kind in the judge, and the create is `422` with the setting `kind`.
#[test]
fn the_binary_serves_a_secondary_that_the_api_makes() {
    let primary = Primary::new();
    let (dir, roots) = data_dir();
    let (server, listen) = started_on(dir.path(), 0, None);
    let runtime = &roots.runtime.path;
    let body = format!(
        r#"{{"id": "copy-test", "name": "copy.test", "kind": "secondary", "primaries": ["{}"]}}"#,
        primary.address
    );
    let (status, answer) = on_socket(runtime, "POST", "/api/zones", &body);
    assert!(status.contains(" 200 "), "{status} {answer}");

    let read = loaded(runtime);
    let secondary = &read["secondary"];
    assert_eq!(secondary["last_try"]["outcome"], "loaded", "{read}");
    assert_eq!(secondary["last_try"]["transfer"], "axfr", "{read}");
    assert_eq!(secondary["copy"]["serial"], SERIAL, "{read}");
    let floor = secondary["next_refresh_at"]
        .as_u64()
        .expect("the end of the floor");
    let reply = soa_from(&listen);
    assert!(reply.flags.authoritative(), "{reply:?}");
    let serial = reply.answers.iter().find_map(|record| match &record.rdata {
        RData::Soa(soa) => Some(soa.serial.value()),
        _ => None,
    });
    assert_eq!(serial, Some(SERIAL), "{reply:?}");
    let first = primary.asked();
    assert!(
        first.contains(&("tcp", RecordType::AXFR)),
        "the copy loaded with no AXFR: {first:?}"
    );

    // Past the floor, a second ask starts a try. The floor is on the monotonic clock of the task,
    // so an ask in the second of its end can still be inside it, and the next one is not.
    // The floor is 60 seconds from the first try, so its end comes within 75 seconds of now.
    let floor_by = Instant::now() + Duration::from_secs(75);
    while wall() <= floor {
        assert!(
            Instant::now() < floor_by,
            "the floor at {floor} did not pass, at {}",
            wall()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let end = Instant::now() + Duration::from_secs(5);
    let started = loop {
        let (status, answer) = on_socket(
            runtime,
            "POST",
            "/api/zones/copy-test/refresh",
            r#"{"full": true}"#,
        );
        assert!(status.contains(" 202 "), "{status} {answer}");
        let answer = json(&answer);
        if answer["started"] == true || Instant::now() > end {
            break answer;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(started["started"], true, "{started}");
    let end = Instant::now() + COMES;
    let after = loop {
        let after = primary.asked().split_off(first.len());
        if after.contains(&("tcp", RecordType::AXFR)) || Instant::now() > end {
            break after;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        after.first(),
        Some(&("tcp", RecordType::AXFR)),
        "a full refresh starts with its AXFR: {after:?}"
    );
    stop(server);
}

/// The zone `example.test` as BIND signed it, with a chain of NSEC and signatures until 2037.
const SIGNED: &str = include_str!("../../crates/zone/tests/data/signed/nsec.zone");

/// The binary loads a zone that another server signs, and answers a name that does not exist with
/// the records that prove it. It stops, the primary goes, and a new start answers with the same
/// octets from the copy on the disk. `zonemd` is `off`, because `example.test` is below the built-in
/// zone `test`, where no parent can prove its DS set. Breaks: a start, or a try, of the binary that
/// takes no signed copy.
#[test]
fn a_signed_copy_answers_with_its_proof_after_a_restart() {
    let mut records = zone::fixtures::generic_records(SIGNED);
    // The answer to AXFR names the SOA at its end again.
    let first = records.first().expect("a SOA record").clone();
    let mut later = records.split_off(1);
    later.retain(|record| *record != first);
    records.extend(later);
    let primary = Primary::of(records);
    let (dir, roots) = data_dir();
    let (server, listen) = started_on(dir.path(), 0, None);
    let runtime = &roots.runtime.path;
    let body = format!(
        r#"{{"id": "copy-test", "name": "example.test", "kind": "secondary", "primaries": ["{}"], "zonemd": "off"}}"#,
        primary.address
    );
    let (status, answer) = on_socket(runtime, "POST", "/api/zones", &body);
    assert!(status.contains(" 200 "), "{status} {answer}");
    let read = loaded(runtime);
    assert_eq!(read["secondary"]["copy"]["denial"], "nsec", "{read}");

    let mut query = asks("missing.example.test.", RecordType::A);
    let mut edns = dns_proto::Edns::new(1232);
    edns.dnssec_ok = true;
    query.edns = Some(edns);
    let before = octets_from(&listen, &query);
    let reply = Message::parse(&before).expect("an answer that reads");
    let has = |rtype| {
        let mut records = reply.authorities.iter();
        records.any(|record| record.record_type() == rtype)
    };
    assert_eq!(reply.rcode(), dns_proto::Rcode::NXDOMAIN, "{reply:?}");
    assert!(
        has(RecordType::NSEC) && has(RecordType::RRSIG) && has(RecordType::SOA),
        "{reply:?}"
    );
    stop(server);

    primary.gone.store(true, Ordering::SeqCst);
    let (server, _) = started_on(dir.path(), 1, Some(&listen));
    assert_eq!(octets_from(&listen, &query), before);
    stop(server);
}

/// What the binary logged in run `run`, with no colors.
#[cfg(debug_assertions)]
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

/// A process of the binary that is killed and reaped when the test drops it, so a test that fails
/// before the process ends leaves no process behind.
#[cfg(debug_assertions)]
struct Reaped(std::process::Child);

#[cfg(debug_assertions)]
impl Drop for Reaped {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

/// Start the binary on the roots of `dir`, with its log in `run-<n>.log` and the debug hold of its
/// stop at the file `hold`.
#[cfg(debug_assertions)]
fn spawned(dir: &Path, run: usize, hold: &Path) -> Reaped {
    let log = std::fs::File::create(dir.join(format!("run-{run}.log"))).expect("a log file");
    let process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env("TADORU_LOG", "info")
        .env("TADORU_TEST_HOLD_IN_STOP", hold)
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(log.try_clone().expect("the log file again"))
        .stderr(log)
        .stdin(Stdio::null())
        .spawn()
        .expect("the server starts");
    Reaped(process)
}

/// Whether the file `path` appears within [`BOUND`].
#[cfg(debug_assertions)]
fn appears(path: &Path) -> bool {
    let until = Instant::now() + BOUND;
    while Instant::now() < until {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// The status of `process` once it ends, within [`BOUND`]. Past it, the test kills the process
/// and fails with what run `run` of `dir` logged.
#[cfg(debug_assertions)]
fn ended(process: &mut Reaped, dir: &Path, run: usize) -> std::process::ExitStatus {
    let until = Instant::now() + BOUND;
    while Instant::now() < until {
        if let Some(status) = process.0.try_wait().expect("a status") {
            return status;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = process.0.kill();
    let _ = process.0.wait();
    panic!(
        "run {run} did not end within {BOUND:?}:\n{}",
        logged(dir, run)
    );
}

/// The most time that a step of a process of test 36 takes: its stop to come, and its end.
#[cfg(debug_assertions)]
const BOUND: Duration = Duration::from_secs(30);

/// Test 36. A start that fails after its listeners asks no primary. The secondary `copy-test` is
/// in a generation from before the start. A directory where the setup token goes fails the start
/// after the listeners serve. The debug hold of the stop keeps the process alive for the time of a
/// first try before the stop goes on, so a refresh task that started before the failure is seen
/// every time, not only where it wins the race with the exit: the fake gets no query in that time,
/// and the server ends with an error. Control: with the directory gone, the start asks the fake
/// within the time of a first try. Break: start the refresh task above the setup token, and the
/// fake gets a query during the hold.
#[cfg(debug_assertions)]
#[test]
fn a_start_that_fails_asks_no_primary() {
    let primary = Primary::new();
    let (dir, roots) = data_dir();
    let listen = format!("127.0.0.1:{}", common::port());
    std::fs::write(
        roots.config.path.join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    let zone = roots.config.path.join("zones").join("copy-test");
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::write(
        zone.join("zone.toml"),
        format!(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
            primary.address
        ),
    )
    .expect("zone.toml can be written");
    state::testing::state_file(&roots.state.path).expect("the state file");
    {
        let manager = config::ConfigManager::open(&roots).expect("the manager opens");
        let adopted = manager
            .adopt(UnixSeconds::new(
                i64::try_from(wall()).expect("a clock before 2262"),
            ))
            .expect("the adoption");
        assert_eq!(
            adopted,
            Some(Revision::new(1)),
            "the first revision holds the secondary"
        );
    }
    let token = roots.state.path.join("setup-token");
    std::fs::create_dir_all(&token).expect("a directory where the token goes");
    let hold = dir.path().join("hold-stop");
    let mut process = spawned(dir.path(), 1, &hold);
    assert!(
        appears(&hold),
        "the stop was not reached: {}",
        logged(dir.path(), 1)
    );
    let asked = primary.asked_within(QUIET);
    std::fs::remove_file(&hold).expect("the hold goes");
    let status = ended(&mut process, dir.path(), 1);
    assert!(!status.success(), "{}", logged(dir.path(), 1));
    assert!(
        plain(dir.path(), 1).contains("listening address="),
        "the start failed before its listeners: {}",
        logged(dir.path(), 1)
    );
    assert!(
        !asked,
        "a query of a start that failed: {:?}",
        primary.asked()
    );

    std::fs::remove_dir(&token).expect("the directory goes");
    let (server, _) = started_on(dir.path(), 2, Some(&listen));
    let asked = primary.asked_within(COMES);
    stop(server);
    assert!(asked, "the control: {}", logged(dir.path(), 2));
}
