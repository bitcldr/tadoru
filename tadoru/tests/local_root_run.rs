//! The local root through the built binary. The binary adopts a `zones/root/zone.toml` of kind
//! `local_root` at its first start, loads the copy from a source on loopback, and its walk answers
//! from the copy. After the walk withdraws the copy, a stop on SIGTERM and a restart restore no
//! answer that the withdrawn copy proved.
//!
//! The source serves the scratch root of the tests of the binary, signed by a key that the trust
//! anchor file of the state root names. The one root hint is an address of TEST-NET-1, so no
//! question of this test reaches a root server of the internet. The answer that each case carries
//! across the stop is `. SOA` with its signature: a restore keeps an answer at the root, and drops
//! every denial of a whole name. The watcher and the pass of a start take a local root that an
//! editor writes into the config root.
#![cfg(debug_assertions)]
// A test panics where a program would answer, and that is the point of `unwrap` and `expect` here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dns_proto::{Class, Edns, Message, Opcode, Question, RData, Rcode, RecordType};

mod common;
// The scratch root of the tests of the binary in process: the source here, the rest unused.
#[allow(dead_code)]
#[path = "../src/tests/local_root/scratch.rs"]
mod scratch;

use scratch::{Fault, Scratch, Source};

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The serial of the copy of every case.
const SERIAL: u32 = 2_026_121_801;

/// The most time that a step waits for the process: a start, a load, a stop, a log line.
const BOUND: Duration = Duration::from_secs(30);

/// The RNAME of the SOA of the scratch root, as it goes on the wire, which a snapshot that holds
/// the SOA holds.
const RNAME: &[u8] = b"\x05nstld\x0cverisign-grs\x03com\x00";

/// A server that this test started, killed and reaped when the test ends if it still runs.
struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The data directory of a case, its roots, the address of its listener, and its source.
struct Case {
    dir: tempfile::TempDir,
    listen: String,
    _source: Source,
    _runtime: tokio::runtime::Runtime,
}

impl Case {
    /// A data directory whose local root takes the scratch root with `fault` from a source on
    /// loopback, and whose trust anchor file names the key of the scratch root.
    fn new(fault: Fault) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let scratch = Scratch::new();
        let zone = scratch.zone(SERIAL, fault);
        let source = runtime.block_on(Source::new());
        source.serve(zone.clone());
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir_all(config.join("zones").join("root")).unwrap();
        std::fs::create_dir_all(dir.path().join("state")).unwrap();
        std::fs::create_dir_all(dir.path().join("run")).unwrap();
        let listen = format!("127.0.0.1:{}", common::port());
        // No grace window, so the clock gate trusts the clock at once: the copy goes in force and
        // the snapshot loads and writes from the start.
        std::fs::write(
            config.join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .unwrap();
        std::fs::write(
            config.join("server.toml"),
            "resolution = \"recurse\"\nroot_hints = [\"192.0.2.1\"]\nqname_minimization = \"off\"\n",
        )
        .unwrap();
        std::fs::write(
            config.join("zones").join("root").join("zone.toml"),
            format!(
                "name = \".\"\nkind = \"local_root\"\nprimaries = [\"{}\"]\n",
                source.address()
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("state").join("trust-anchors.toml"),
            anchor_file(&zone),
        )
        .unwrap();
        Self {
            dir,
            listen,
            _source: source,
            _runtime: runtime,
        }
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn snapshot(&self) -> PathBuf {
        self.dir
            .path()
            .join("state")
            .join("cache")
            .join("snapshot.bin")
    }

    fn log(&self, run: usize) -> String {
        std::fs::read_to_string(self.dir.path().join(format!("run-{run}.log"))).unwrap_or_default()
    }

    /// Start run `run`, with each variable of `holds`, and wait for its socket.
    fn start(&self, run: usize, holds: &[(&str, &Path)]) -> Server {
        let mut server = self.spawn(run, holds);
        self.answers(&mut server, run);
        server
    }

    /// Start run `run`, with each variable of `holds`, and do not wait.
    fn spawn(&self, run: usize, holds: &[(&str, &Path)]) -> Server {
        let log = std::fs::File::create(self.dir.path().join(format!("run-{run}.log"))).unwrap();
        let errors = log.try_clone().unwrap();
        let mut command = Command::new(BINARY);
        command
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.runtime())
            // The debug line of the action of a withdraw, which says whether the delete went
            // through, beside the lines at info.
            .env("TADORU_LOG", "info,tadoru::local_root=debug")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(log)
            .stderr(errors);
        for (variable, path) in holds {
            command.env(variable, path);
        }
        Server {
            process: command.spawn().expect("the server starts"),
        }
    }

    /// Wait until the socket of the API of `server` answers, within the bound.
    fn answers(&self, server: &mut Server, run: usize) {
        let socket = self.runtime().join("api.sock");
        let end = Instant::now() + BOUND;
        while Instant::now() < end {
            if UnixStream::connect(&socket).is_ok() {
                return;
            }
            if server.process.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("run {run} did not start:\n{}", self.log(run));
    }

    /// Start run `run` under the debug hold of the start that comes after the pass over the config
    /// root and before the watcher starts. Whether the revision in force then holds the
    /// `zone.toml` of the local root, read from the state root. The server goes on once the hold
    /// ends, and this waits for its socket.
    fn held_start(&self, run: usize) -> (Server, bool) {
        let hold = self.dir.path().join(format!("hold-early-{run}"));
        let mut server = self.spawn(run, &[("TADORU_TEST_HOLD_EARLY", hold.as_path())]);
        let end = Instant::now() + BOUND;
        while !hold.exists() {
            assert!(
                server.process.try_wait().unwrap().is_none() && Instant::now() < end,
                "run {run} did not reach its hold:\n{}",
                self.log(run)
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let generations = self.dir.path().join("state").join("generations");
        let current = std::fs::read_to_string(generations.join("current")).unwrap();
        let held = generations
            .join(current.trim())
            .join("zones/root/zone.toml")
            .exists();
        std::fs::remove_file(&hold).unwrap();
        self.answers(&mut server, run);
        (server, held)
    }

    /// Send SIGTERM to `server`, and wait for its end within the bound, which must be a success.
    fn stop(&self, mut server: Server, run: usize) {
        let sent = Command::new("kill")
            .arg("-TERM")
            .arg(server.process.id().to_string())
            .status()
            .unwrap();
        assert!(sent.success(), "SIGTERM was not sent");
        self.ended(&mut server, run);
    }

    /// Wait for the end of `server` within the bound, and require that it ended with success.
    fn ended(&self, server: &mut Server, run: usize) {
        let end = Instant::now() + BOUND;
        while Instant::now() < end {
            if let Some(status) = server.process.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "run {run} ended with {status}:\n{}",
                    self.log(run)
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("run {run} did not stop:\n{}", self.log(run));
    }

    /// The status line and the JSON of `GET path` over the socket of the API.
    fn get(&self, path: &str) -> (String, serde_json::Value) {
        let mut stream = UnixStream::connect(self.runtime().join("api.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head.lines().next().unwrap_or_default().to_owned();
        (status, serde_json::from_str(body).unwrap_or_default())
    }

    /// The kind of the zone `root` of the revision in force, or `None` where it holds none.
    fn root_kind(&self) -> Option<String> {
        let (status, read) = self.get("/api/zones/root");
        if status.contains(" 404 ") {
            return None;
        }
        assert!(status.contains(" 200 "), "{status} {read}");
        read["kind"].as_str().map(str::to_owned)
    }

    /// The JSON of `GET path` over the socket of the API, which must answer 200.
    fn read(&self, path: &str) -> serde_json::Value {
        let (status, read) = self.get(path);
        assert!(status.contains(" 200 "), "{status} {read}");
        read
    }

    /// Read `GET path` until `done` holds of it, within the bound, and give the last read.
    fn read_until(
        &self,
        path: &str,
        run: usize,
        done: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let end = Instant::now() + BOUND;
        loop {
            let read = self.read(path);
            if done(&read) {
                return read;
            }
            assert!(
                Instant::now() < end,
                "{path} did not change: {read}\n{}",
                self.log(run)
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The SOA records that the cache holds at the root, as master file lines.
    fn cached_soa(&self) -> Vec<String> {
        let view = self.read("/api/cache?name=.");
        view["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| entry["type"] == "SOA")
            .flat_map(|entry| entry["records"].as_array().cloned().unwrap_or_default())
            .filter_map(|line| line.as_str().map(str::to_owned))
            .collect()
    }

    /// Wait for a line of the log of run `run` that holds each of `words`, within the bound.
    fn logs_all(&self, run: usize, words: &[&str]) {
        let end = Instant::now() + BOUND;
        let found = || {
            self.log(run)
                .lines()
                .any(|line| words.iter().all(|word| line.contains(word)))
        };
        while !found() {
            assert!(
                Instant::now() < end,
                "no line with {words:?}:\n{}",
                self.log(run)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait for `line` in the log of run `run`, within the bound.
    fn logs(&self, run: usize, line: &str) {
        let end = Instant::now() + BOUND;
        while !self.log(run).contains(line) {
            assert!(Instant::now() < end, "no line {line:?}:\n{}", self.log(run));
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A question to the listener with RD and AD set, and DO where `dnssec`. The reply, or `None`
    /// where none came within 3 seconds.
    fn ask(&self, name: &str, qtype: RecordType, dnssec: bool) -> Option<Message<'static>> {
        let question = Question {
            name: scratch::name(name),
            qtype,
            qclass: Class::IN,
        };
        let mut query = Message::query(0x4c52, Opcode::QUERY, question);
        query.flags = query
            .flags
            .with_recursion_desired(true)
            .with_authentic_data(true);
        let mut edns = Edns::new(1232);
        edns.dnssec_ok = dnssec;
        query.edns = Some(edns);
        let mut wire = Vec::new();
        query.write(&mut wire).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let to: SocketAddr = self.listen.parse().unwrap();
        socket.send_to(&wire, to).unwrap();
        let mut reply = vec![0u8; 65_535];
        let (read, _) = socket.recv_from(&mut reply).ok()?;
        Message::parse(&reply[..read]).ok().map(Message::into_owned)
    }

    /// The first run up to the copy in force and the answer at the root in the cache: the start
    /// adopts the local root of `zone.toml`, the read says that the walk reads the copy, a TLD that
    /// does not exist gets NXDOMAIN with AD set, which only the copy gives, and `. SOA` with DO
    /// answers with AD set and stays in the cache.
    fn in_force(&self, holds: &[(&str, &Path)]) -> Server {
        let server = self.start(1, holds);
        self.read_until("/api/zones/root", 1, |read| {
            read["local_root"]["in_use"] == true
        });
        let absent = self
            .ask("no-such-tld-xyz.", RecordType::A, false)
            .expect("an answer from the copy");
        assert_eq!(absent.rcode(), Rcode::NXDOMAIN, "{absent:?}");
        assert!(absent.flags.authentic_data(), "{absent:?}");
        let soa = self.ask(".", RecordType::SOA, true).expect("the SOA");
        assert_eq!(soa.rcode(), Rcode::NOERROR, "{soa:?}");
        assert!(soa.flags.authentic_data(), "{soa:?}");
        let cached = self.cached_soa();
        assert!(
            cached.iter().any(|line| line.contains(&SERIAL.to_string())),
            "{cached:?}"
        );
        server
    }

    /// Ask `com. DS` with DO: the copy answers the DS set of `com` with its broken signature, and
    /// the walk withdraws the copy. The question then goes to the one hint, which answers nothing.
    fn withdraw(&self) {
        let _ = self.ask("com.", RecordType::DS, true);
    }

    /// The restart, run 2: whether its cache holds the SOA of the root before any question, once
    /// the snapshot task loaded the file where one is there.
    fn restart_restores(&self) -> bool {
        let file = self.snapshot().exists();
        let server = self.start(2, &[]);
        if file {
            self.logs(2, "the cache started from its snapshot");
        }
        let restored = !self.cached_soa().is_empty();
        self.stop(server, 2);
        restored
    }
}

/// The text of a trust anchor file that names the key of the root of `zone`, the scratch root, as
/// valid, with the next try of the anchor task a day ahead. So the anchors that a snapshot names
/// stay as they are across the restart. A start adds the keys of the build.
fn anchor_file(zone: &[dns_proto::Record<'static>]) -> String {
    let key = zone
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Dnskey(key) if record.name.is_root() => Some(key.clone()),
            _ => None,
        })
        .expect("the key of the scratch root");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    format!(
        "original_ttl = 172800\nlast_attempt = {}\nnext_attempt = {}\n\n[[key]]\ntag = {}\n\
         dnskey = \"{key}\"\nstate = \"valid\"\n",
        stamp(now),
        stamp(now + 86_400),
        key.key_tag(),
    )
}

/// The moment `seconds` after 1970 as a TOML date and time in UTC.
fn stamp(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap();
    let rest = seconds % 86_400;
    // The civil date of a count of days, by the method of Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The control: with no withdraw, the stop on SIGTERM writes the snapshot, and the restart restores
/// the SOA of the root from it, with the serial of the copy. So the cases below can prove
/// something. Break: the switch of the kind put back, so the start refuses the adoption and the
/// local root never goes in force.
#[test]
fn a_local_root_of_zone_toml_runs_and_its_answers_outlive_a_stop() {
    let case = Case::new(Fault::None);
    let server = case.in_force(&[]);
    case.stop(server, 1);
    assert!(case.snapshot().exists(), "the stop wrote no snapshot");
    let server = case.start(2, &[]);
    case.logs(2, "the cache started from its snapshot");
    let cached = case.cached_soa();
    assert!(
        cached.iter().any(|line| line.contains(&SERIAL.to_string())),
        "the restart restored no SOA of the root: {cached:?}"
    );
    case.stop(server, 2);
}

/// The withdraw before the stop: the walk withdraws the copy, the read says so, and the action of
/// the binary ends with the flush and the delete done, so the cache at the root is empty. The stop
/// on SIGTERM ends with success and writes a last snapshot of the flushed cache. The restart loads
/// it and restores no answer of the copy. Breaks: no loop of the withdraws in the binary; the
/// flush taken out of the action of a withdraw; the delete of the action that reports a failure.
#[test]
fn a_restart_after_a_withdraw_restores_no_answer_of_the_copy() {
    let case = Case::new(Fault::BrokenDs);
    let server = case.in_force(&[]);
    case.withdraw();
    case.read_until("/api/zones/root", 1, |read| {
        read["local_root"]["reason"] == "withdrawn"
    });
    // The action of the withdraw ended, with the flush and the delete both done, before the stop.
    case.logs_all(1, &["so the cache was flushed", "gone=true"]);
    let end = Instant::now() + BOUND;
    while !case.cached_soa().is_empty() {
        assert!(Instant::now() < end, "the withdraw flushed nothing");
        std::thread::sleep(Duration::from_millis(100));
    }
    case.stop(server, 1);
    assert!(
        case.snapshot().exists(),
        "the stop wrote no last snapshot of the flushed cache"
    );
    assert!(
        !case.restart_restores(),
        "the restart restored an answer of the withdrawn copy"
    );
}

/// The withdraw after the last write of the snapshot: the stop holds after that write, while the
/// listeners still answer. The file holds the SOA of the root. The walk then withdraws the copy,
/// whose delete finds no snapshot task. Once the hold ends, the settle of the stop deletes the
/// file, and the restart restores nothing. Break: no settle of the withdraws at the end of the
/// stop.
#[test]
fn a_withdraw_after_the_last_snapshot_leaves_no_file() {
    let case = Case::new(Fault::BrokenDs);
    let hold = case.dir.path().join("hold-after-snapshot");
    let mut server = case.in_force(&[("TADORU_TEST_HOLD_AFTER_SNAPSHOT", hold.as_path())]);
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(server.process.id().to_string())
        .status()
        .unwrap();
    assert!(sent.success(), "SIGTERM was not sent");
    let end = Instant::now() + BOUND;
    while !hold.exists() {
        assert!(
            Instant::now() < end,
            "the stop did not reach its hold:\n{}",
            case.log(1)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let written = std::fs::read(case.snapshot()).expect("the last snapshot");
    assert!(
        written.windows(RNAME.len()).any(|window| window == RNAME),
        "the last snapshot holds no SOA of the root"
    );
    case.withdraw();
    case.logs(1, "a reply of the local root failed validation");
    std::fs::remove_file(&hold).unwrap();
    case.ended(&mut server, 1);
    assert!(!case.snapshot().exists(), "the stop left the snapshot");
    assert!(
        !case.restart_restores(),
        "the restart restored an answer of the withdrawn copy"
    );
}

/// The watcher of a running server takes a `zone.toml` of a local root that an editor writes into
/// the config root, and the walk then reads the copy. Break: no watcher in the binary.
#[test]
fn the_watcher_takes_a_local_root_written_by_hand() {
    let case = Case::new(Fault::None);
    let meta = case.dir.path().join("config/zones/root/zone.toml");
    let text = std::fs::read_to_string(&meta).unwrap();
    std::fs::remove_file(&meta).unwrap();
    let server = case.start(1, &[]);
    assert_eq!(case.root_kind(), None);
    std::fs::write(&meta, &text).unwrap();
    let end = Instant::now() + BOUND;
    while case.root_kind().is_none() {
        assert!(
            Instant::now() < end,
            "the watcher took no local root:\n{}",
            case.log(1)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(case.root_kind().as_deref(), Some("local_root"));
    case.read_until("/api/zones/root", 1, |read| {
        read["local_root"]["in_use"] == true
    });
    case.stop(server, 1);
}

/// The pass of a start takes out a local root whose `zone.toml` an editor deleted while the server
/// was stopped: the revision in force at the hold before the watcher starts holds no local root.
/// Break: no pass over the config root at a start.
#[test]
fn a_start_takes_out_a_local_root_deleted_while_stopped() {
    let case = Case::new(Fault::None);
    let meta = case.dir.path().join("config/zones/root/zone.toml");
    let server = case.start(1, &[]);
    assert_eq!(case.root_kind().as_deref(), Some("local_root"));
    case.stop(server, 1);
    std::fs::remove_file(&meta).unwrap();
    let (server, held) = case.held_start(2);
    assert!(
        !held,
        "the start kept the local root before the watcher:\n{}",
        case.log(2)
    );
    assert_eq!(case.root_kind(), None, "{}", case.log(2));
    case.stop(server, 2);
}

/// The pass of a start takes in a local root whose `zone.toml` an editor wrote while the server was
/// stopped: the revision in force at the hold before the watcher starts holds it. Break: no pass
/// over the config root at a start.
#[test]
fn a_start_takes_in_a_local_root_written_while_stopped() {
    let case = Case::new(Fault::None);
    let meta = case.dir.path().join("config/zones/root/zone.toml");
    let text = std::fs::read_to_string(&meta).unwrap();
    std::fs::remove_file(&meta).unwrap();
    let server = case.start(1, &[]);
    assert_eq!(case.root_kind(), None);
    case.stop(server, 1);
    std::fs::write(&meta, &text).unwrap();
    let (server, held) = case.held_start(2);
    assert!(
        held,
        "the start took no local root before the watcher:\n{}",
        case.log(2)
    );
    assert_eq!(
        case.root_kind().as_deref(),
        Some("local_root"),
        "{}",
        case.log(2)
    );
    case.stop(server, 2);
}
