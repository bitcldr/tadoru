//! `tadoru config rollback` with the server stopped, through the built binary, over a zone whose
//! first dynamic update came after the running revision. No revision marks the journal of such a
//! zone, so the start cannot move its serial. The next start serves the zone at a serial past the
//! last one that it served, and a real query gets the answer.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use dns_proto::{Message, RData, Rcode};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The apex of the zone of this test, as it goes on the wire.
const APEX: &[u8] = b"\x03lab\x04test\x00";

const META: &str = "name = \"lab.test\"\nkind = \"primary\"\n[[update.allow]]\n\
                    from = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n";

/// A server this test started, killed when the test ends if it still runs.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The roots of the test.
struct Node(tempfile::TempDir);

impl Node {
    /// The zone `lab.test` at serial 1, which takes an update of an A record from 127.0.0.1.
    fn new() -> Self {
        let node = Self(tempfile::tempdir().expect("a directory"));
        let zone = node.path().join("config/zones/lab-test");
        std::fs::create_dir_all(&zone).expect("the zone directory can be made");
        std::fs::create_dir_all(node.path().join("run")).expect("the runtime root can be made");
        std::fs::write(zone.join("zone.toml"), META).expect("zone.toml can be written");
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n",
        )
        .expect("records.zone can be written");
        node
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn command(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .arg("--data-dir")
            .arg(self.path())
            .arg("--runtime-dir")
            .arg(self.path().join("run"));
        command
    }

    /// Run `tadoru` with `args`, which must succeed. Gives its output.
    fn run(&self, args: &[&str]) -> String {
        let Output {
            status,
            stdout,
            stderr,
        } = self.command().args(args).output().expect("it runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
        assert!(status.success(), "{args:?}: {said}");
        said
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path().join("stderr.log")).unwrap_or_default()
    }

    /// Start the server with the port of `node.toml`. A change of that file would make a revision
    /// at the start, which marks the journal, so only the first start writes it. `None` where the
    /// server ended first.
    fn start(&self) -> Option<Server> {
        let log = std::fs::File::create(self.path().join("stderr.log")).expect("a log");
        let process = self
            .command()
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("the server starts");
        let mut server = Server(process);
        let began = Instant::now();
        while server.0.try_wait().expect("a status").is_none() {
            if std::os::unix::net::UnixStream::connect(self.path().join("run/api.sock")).is_ok() {
                return Some(server);
            }
            assert!(
                began.elapsed() < Duration::from_secs(30),
                "no answer on the socket:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    /// [`Node::start`], which must give a server.
    fn again(&self) -> Server {
        self.start()
            .unwrap_or_else(|| panic!("the server ended at its start:\n{}", self.log()))
    }

    /// The first start, on a free port, and on a fresh one where another program took it first.
    /// Gives the address too.
    fn first_start(&self) -> (Server, String) {
        for _ in 0..3 {
            let listen = format!("127.0.0.1:{}", port());
            std::fs::write(
                self.path().join("config/node.toml"),
                format!(
                    "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"
                ),
            )
            .expect("node.toml can be written");
            if let Some(server) = self.start() {
                return (server, listen);
            }
        }
        panic!("the server ended at each of three starts:\n{}", self.log());
    }
}

/// Stop the server the way a supervisor does, and wait for it to end.
fn stop(mut server: Server) {
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(server.0.id().to_string())
        .status()
        .expect("kill runs");
    assert!(sent.success(), "SIGTERM was not sent");
    let began = Instant::now();
    while server.0.try_wait().expect("a status").is_none() {
        assert!(
            began.elapsed() < Duration::from_secs(15),
            "the server did not stop after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Send an update that adds `a.lab.test A 192.0.2.<last>` over TCP. It must answer NOERROR.
fn update(listen: &str, last: u8) {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    message.extend_from_slice(APEX);
    message.extend_from_slice(&[0, 6, 0, 1]);
    message.extend_from_slice(b"\x01a");
    message.extend_from_slice(APEX);
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
    let mut stream = TcpStream::connect(listen).expect("the server takes a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let length = u16::try_from(message.len()).expect("a short message");
    stream
        .write_all(&length.to_be_bytes())
        .expect("the length goes out");
    stream.write_all(&message).expect("the update goes out");
    let mut answer = [0u8; 14];
    stream.read_exact(&mut answer).expect("an answer");
    assert_eq!(answer[5] & 0x0f, 0, "the update answers NOERROR");
}

/// What the server answers over UDP for the SOA of `lab.test`: the code, whether the authority
/// bit is set, and the serial where there is an answer.
fn soa(listen: &str) -> (Rcode, bool, Option<u32>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let mut query = vec![0x53, 0x4f, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(APEX);
    query.extend_from_slice(&[0, 6, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let (read, _) = socket.recv_from(&mut reply).expect("an answer comes back");
    let reply = Message::parse(&reply[..read]).expect("the answer reads");
    let serial = reply.answers.iter().find_map(|record| match &record.rdata {
        RData::Soa(soa) => Some(soa.serial.value()),
        _ => None,
    });
    (reply.rcode(), reply.flags.authoritative(), serial)
}

/// One revision holds the zone and the next one changes its `zone.toml`. An update comes after it, so
/// the zone serves serial 2 and no revision marks its journal. The rollback to the first of the two
/// runs with the server stopped. The next start answers the SOA with authority, at a serial past 2,
/// and so does the start after it. Break: the rollback counts
/// from the files alone, which stops the zone, and the query gets SERVFAIL.
#[test]
fn a_zone_serves_after_an_offline_rollback_over_its_first_update() {
    let node = Node::new();
    let (server, listen) = node.first_start();
    assert_eq!(soa(&listen), (Rcode::NOERROR, true, Some(1)));
    stop(server);
    let meta = node.path().join("zone.toml");
    std::fs::write(&meta, format!("{META}# a note\n")).expect("the new zone.toml");
    let from = meta.to_str().expect("a path of text");
    let file = "zones/lab-test/zone.toml";
    let made = node.run(&["config", "apply", from, "--as-file", file]);
    let second: u64 = made
        .lines()
        .find_map(|line| line.strip_prefix("revision ")?.parse().ok())
        .unwrap_or_else(|| panic!("no revision in {made}"));
    let server = node.again();
    update(&listen, 9);
    assert_eq!(soa(&listen), (Rcode::NOERROR, true, Some(2)));
    stop(server);

    let said = node.run(&["config", "rollback", &(second - 1).to_string()]);
    for start in ["the first start", "the second start"] {
        let server = node.again();
        assert_eq!(
            soa(&listen),
            (Rcode::NOERROR, true, Some(3)),
            "{start} after the rollback\n{said}\n{}",
            node.log()
        );
        stop(server);
    }
}
