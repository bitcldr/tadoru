//! The cost of one dynamic update (RFC 2136) of a zone that is not signed and of a signed one: the
//! time until the client hears NOERROR, and the octets that the server writes for it.
//!
//! ```text
//! CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p tadoru --bench update_cost
//! ```
//!
//! The bench starts the built server once for each case, with one primary zone of 100, 1,000 and
//! 10,000 names, and sends updates over TCP, one after the other, as one client does. Each update
//! replaces the address of one name, so the zone keeps its size. A signed zone has one key of
//! ECDSA P-256. Where no answer comes, the bench sends the same update again, as a client does, and
//! the time counts from the first send. A case whose update is refused says the code and ends.
//!
//! No server opens signing yet. The switch that the bench sets works in a build with debug
//! assertions alone, so without the variable above the bench measures the zones that are not signed.
//!
//! The octets are those of `write_bytes` in `/proc/<pid>/io` of the server, over all updates of the
//! case, so they hold every write of the server in that time: the journal, the files of the zone,
//! the databases and the query log. Linux alone gives them. A file system in memory gives 0.
//!
//! The settings, by environment variable:
//!
//! - `TADORU_BENCH_DIR`: the directory of the temporary server directories, which should be on the
//!   disk of a state root. The temporary directory of the system by default.
//! - `TADORU_BENCH_UPDATES`: the updates of each case, [`UPDATES`] by default.
//! - `TADORU_BENCH_NAMES`: the sizes of the zones, `100,1000,10000` by default.
//! - `TADORU_BENCH_QUICK=1`: a few updates of the smallest zone, a check of the bench itself.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "a bench fails on a wrong fixture and prints its record"
)]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The binary that this bench built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The updates of each case.
const UPDATES: usize = 100;

/// The apex of the zone, as it goes on the wire.
const APEX: &[u8] = b"\x07example\x04test\x00";

/// The most time of a start, with the signatures of the largest zone.
const START: Duration = Duration::from_secs(600);

/// The most time that the client waits for one answer before it sends the update again.
const ANSWER: Duration = Duration::from_secs(5);

/// The most times that one update is sent.
const SENDS: usize = 20;

struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .port()
}

/// The roots of one case below `dir`: the node, the zone with `names` names, and for a signed zone
/// its key file.
fn write_roots(dir: &Path, listen: &str, names: usize, signed: bool) {
    let zone = dir.join("config/zones/example-test");
    std::fs::create_dir_all(&zone).expect("the config root");
    let synchronized = dir.join("synchronized");
    std::fs::write(&synchronized, "").expect("the file of the clock");
    std::fs::write(
        dir.join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
             clock_synchronized_file = {synchronized:?}\n"
        ),
    )
    .expect("node.toml");
    let signing = if signed {
        "\n[signing]\nenabled = true\n"
    } else {
        ""
    };
    std::fs::write(
        zone.join("zone.toml"),
        format!(
            "name = \"example.test\"\nkind = \"primary\"\n{signing}\n[[update.allow]]\n\
             from = [\"127.0.0.1/32\"]\nnames = [\"*.example.test\"]\ntypes = [\"A\"]\n"
        ),
    )
    .expect("zone.toml");
    let mut records =
        String::from("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n");
    records.push_str("ns IN A 192.0.2.1\n");
    for name in 0..names {
        writeln!(records, "h{name} IN A 192.0.2.7").expect("a string takes each write");
    }
    std::fs::write(zone.join("records.zone"), records).expect("records.zone");
    #[cfg(debug_assertions)]
    if signed {
        put_key(&dir.join("state"));
    }
}

/// Write the key file of the zone. A build without debug assertions has no key for tests, and it
/// measures no signed zone.
#[cfg(debug_assertions)]
fn put_key(state: &Path) {
    use dns_proto::Name;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    let apex = Name::from_text("example.test").expect("a name");
    let (octets, _) = config::key_file_for_tests(&apex);
    let zone = state.join("secrets/dnssec/example-test");
    let mut directories = std::fs::DirBuilder::new();
    directories.recursive(true).mode(0o700);
    directories
        .create(&zone)
        .expect("the directory of the key file");
    let path = zone.join("keys.toml");
    std::fs::write(&path, octets).expect("the key file");
    let mode = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, mode).expect("the mode of the key file");
}

fn start(dir: &Path) -> Server {
    let log = std::fs::File::create(dir.join("stderr.log")).expect("the log");
    let process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env("TADORU_TEST_SIGNING", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .expect("the server starts");
    Server { process }
}

/// Whether the server answers the question for `name` with the type `rtype`: NOERROR and an answer
/// that ends with `data`.
fn answers(listen: &str, name: &[u8], rtype: u16, data: &[u8]) -> bool {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("a read timeout");
    // EDNS with a payload of 1232 octets, so the answer of a key is not cut.
    let mut query = vec![0x51, 0x52, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    query.extend_from_slice(name);
    query.extend_from_slice(&rtype.to_be_bytes());
    query.extend_from_slice(&[0, 1, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    let mut answer = [0u8; 1500];
    let read = socket
        .send_to(&query, listen)
        .and_then(|_| socket.recv(&mut answer));
    let Ok(read) = read else { return false };
    let answer = &answer[..read];
    let ok = answer.len() > 12 && answer[3] & 0x0f == 0 && answer[6..8] != [0, 0];
    ok && (data.is_empty() || answer.windows(data.len()).any(|part| part == data))
}

/// Wait until the server serves the zone, signed where `signed`.
fn wait_served(server: &mut Server, dir: &Path, listen: &str, signed: bool) {
    // SOA, or DNSKEY, which a signed zone alone has.
    let rtype = if signed { 48 } else { 6 };
    let end = Instant::now() + START;
    while !answers(listen, APEX, rtype, &[]) {
        let ended = server.process.try_wait().expect("a status").is_some();
        assert!(
            !ended && Instant::now() < end,
            "the server does not serve the zone:\n{}",
            std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The name `h0.example.test` on the wire.
fn host() -> Vec<u8> {
    [&b"\x02h0"[..], APEX].concat()
}

/// An update that replaces the addresses of `h0` with `address`.
fn update(id: u16, address: [u8; 4]) -> Vec<u8> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend_from_slice(&[0x28, 0, 0, 1, 0, 0, 0, 2, 0, 0]);
    message.extend_from_slice(APEX);
    message.extend_from_slice(&[0, 6, 0, 1]);
    // The deletion of the set: class ANY, no data.
    message.extend_from_slice(&host());
    message.extend_from_slice(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0]);
    message.extend_from_slice(&host());
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
    message.extend_from_slice(&address);
    message
}

/// One send of `message` over a connection of its own: the response code, or `None` where no answer
/// came.
fn send(listen: &str, message: &[u8]) -> Option<u8> {
    let mut stream = TcpStream::connect(listen).ok()?;
    stream.set_read_timeout(Some(ANSWER)).ok()?;
    let length = u16::try_from(message.len()).expect("a short message");
    stream
        .write_all(&[&length.to_be_bytes()[..], message].concat())
        .ok()?;
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).ok()?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut answer).ok()?;
    answer.get(3).map(|flags| flags & 0x0f)
}

/// `write_bytes` of the process `pid`.
fn written(pid: u32) -> Option<u64> {
    let io = std::fs::read_to_string(format!("/proc/{pid}/io")).ok()?;
    let line = io
        .lines()
        .find_map(|line| line.strip_prefix("write_bytes: "))?;
    line.parse().ok()
}

fn load() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|text| text.split(' ').take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| String::from("not known"))
}

/// The size of the largest file below `dir`.
fn largest(dir: &Path) -> (u64, String) {
    let mut most = (0, String::new());
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let found = if metadata.is_dir() {
            largest(&entry.path())
        } else {
            (metadata.len(), entry.path().display().to_string())
        };
        most = most.max(found);
    }
    most
}

#[allow(clippy::cast_precision_loss)]
fn case(base: &Path, names: usize, signed: bool, updates: usize) {
    let kind = if signed { "signed" } else { "not signed" };
    let title = format!("{kind}, {names} names");
    let temporary = tempfile::tempdir_in(base).expect("a temporary directory");
    let dir = temporary.path();
    let listen = format!("127.0.0.1:{}", port());
    write_roots(dir, &listen, names, signed);
    let began = Instant::now();
    let mut server = start(dir);
    wait_served(&mut server, dir, &listen, signed);
    let started = began.elapsed();
    let before = written(server.process.id());
    let mut times = Vec::with_capacity(updates);
    let mut again = 0;
    for index in 0..updates {
        let number = u32::try_from(index).expect("a count of updates");
        let [_, high, middle, low] = number.to_be_bytes();
        let address = [10, high, middle, low];
        let id = u16::from_be_bytes([middle, low]);
        let message = update(id, address);
        let sent = Instant::now();
        let mut code = None;
        for attempt in 0..SENDS {
            if attempt > 0 {
                again += 1;
                std::thread::sleep(Duration::from_millis(200));
            }
            code = send(&listen, &message);
            // SERVFAIL can be a zone that another writer holds, so it goes out a few times too.
            match code {
                Some(2) if attempt < 4 => {}
                Some(_) => break,
                None => {}
            }
        }
        if code != Some(0) {
            println!(
                "{title}: update {index} got {}, so the case ends here; load {}",
                code.map_or_else(|| String::from("no answer"), |code| format!("RCODE {code}")),
                load()
            );
            return;
        }
        times.push(sent.elapsed());
        // The check of the case: the server serves what the update wrote.
        if index + 1 == updates {
            assert!(
                answers(&listen, &host(), 1, &address),
                "{title}: the last update is not served"
            );
        }
    }
    let octets = before.zip(written(server.process.id())).map_or_else(
        || String::from("not measured"),
        |(before, after)| format!("{} KiB", (after - before) / 1024 / updates.max(1) as u64),
    );
    times.sort_unstable();
    let at = |share: usize| times[(times.len() * share / 100).min(times.len() - 1)];
    let ms = |time: Duration| time.as_secs_f64() * 1000.0;
    let (size, file) = largest(&dir.join("state/zones"));
    let file = file.rsplit('/').next().unwrap_or_default().to_owned();
    println!(
        "{title}: {updates} updates: p50 {:.2} ms, p99 {:.2} ms, slowest {:.2} ms; written an update \
         {octets}; sent again {again}; start {:.1} s; largest file of the zone {} KiB ({file}); load {}",
        ms(at(50)),
        ms(at(99)),
        ms(times[times.len() - 1]),
        started.as_secs_f64(),
        size / 1024,
        load()
    );
}

fn main() {
    // `cargo bench` alone passes `--bench`. A test run of all targets builds and starts this too, and
    // there is nothing to measure then.
    if !std::env::args().any(|argument| argument == "--bench") {
        return;
    }
    let quick = std::env::var_os("TADORU_BENCH_QUICK").is_some();
    let number = |name: &str| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let updates: usize = number("TADORU_BENCH_UPDATES").unwrap_or(if quick { 5 } else { UPDATES });
    let sizes = std::env::var("TADORU_BENCH_NAMES")
        .unwrap_or_else(|_| String::from(if quick { "100" } else { "100,1000,10000" }));
    let base = std::env::var_os("TADORU_BENCH_DIR")
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    println!(
        "update_cost in {}, {updates} updates a case, load {}",
        base.display(),
        load()
    );
    for names in sizes.split(',') {
        let names: usize = names.trim().parse().expect("a count of names");
        case(&base, names, false, updates);
        if cfg!(debug_assertions) {
            case(&base, names, true, updates);
        } else {
            println!("signed, {names} names: not measured, the build has no debug assertions");
        }
    }
}
