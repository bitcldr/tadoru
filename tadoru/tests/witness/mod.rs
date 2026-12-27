//! What the tests of the serial witness of the built binary share: a server on the roots of a data
//! directory, its stop, a command line with the server stopped, the SOA answer of a zone, and the
//! zones of a config root. A directory with a `mod.rs`, so cargo builds no test target of its own
//! from it.
//!
//! Each test file uses a part of it, and the compiler checks each file on its own, so a helper that
//! one file leaves out is no dead code of the others.
#![allow(dead_code)]

use std::net::UdpSocket;
use std::path::Path;
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

/// The binary this test built.
pub const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The apex of the zone `lab.test`, as it goes on the wire.
pub const APEX: &[u8] = b"\x03lab\x04test\x00";

/// A server this test started, killed when the test ends if it still runs.
pub struct Server {
    pub process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Start the server on the roots of `dir` with a free port, and wait for its socket to answer.
/// Gives the server and the address that it listens on. What it logs is in `run-<n>.log`.
pub fn started(dir: &Path, run: usize) -> (Server, String) {
    started_on(dir, run, None)
}

/// [`started`], on the address `again` of an earlier run where it is given, so `node.toml` stays as
/// it was and the start adopts no new revision.
pub fn started_on(dir: &Path, run: usize, again: Option<&str>) -> (Server, String) {
    started_logging(dir, run, again, "info")
}

/// [`started_on`], with the filter `log` of what the server logs.
pub fn started_logging(
    dir: &Path,
    run: usize,
    again: Option<&str>,
    log_filter: &str,
) -> (Server, String) {
    let runtime = dir.join("run");
    for _ in 0..3 {
        let listen = match again {
            Some(listen) => listen.to_owned(),
            None => {
                let listen = format!("127.0.0.1:{}", crate::common::port());
                std::fs::write(
                    dir.join("config").join("node.toml"),
                    format!(
                        "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"
                    ),
                )
                .expect("node.toml can be written");
                listen
            }
        };
        let log = std::fs::File::create(dir.join(format!("run-{run}.log"))).expect("a log file");
        let errors = log.try_clone().expect("the log file again");
        let process = Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir)
            .arg("--runtime-dir")
            .arg(&runtime)
            .env("TADORU_LOG", log_filter)
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(log)
            .stderr(errors)
            .spawn()
            .expect("the server starts");
        let mut server = Server { process };
        let socket = runtime.join("api.sock");
        for _ in 0..200 {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                return (server, listen);
            }
            if server.process.try_wait().expect("a status").is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    panic!("the server did not start:\n{}", logged(dir, run));
}

/// What run `run` logged.
pub fn logged(dir: &Path, run: usize) -> String {
    std::fs::read_to_string(dir.join(format!("run-{run}.log"))).unwrap_or_default()
}

/// Stop the server the way a supervisor does, and wait for it to end.
pub fn stop(mut server: Server) {
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(server.process.id().to_string())
        .status()
        .expect("kill runs");
    assert!(sent.success(), "SIGTERM was not sent");
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(15) {
        if server.process.try_wait().expect("a status").is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the server did not stop after SIGTERM");
}

/// Run a command line of the binary on the roots of `dir`, with the server stopped.
pub fn command(dir: &Path, words: &[&str]) -> Output {
    Command::new(BINARY)
        .args(words)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .output()
        .expect("the command runs")
}

/// What `output` printed, both streams, for a message of an assertion.
pub fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// The answer to the SOA query of `lab.test`: the response code, and the serial where it answers
/// one.
pub fn soa(listen: &str) -> (u8, Option<u32>) {
    soa_of(listen, APEX)
}

/// The answer to the SOA query of the apex `apex`, as it goes on the wire: the response code, and
/// the serial where it answers one.
pub fn soa_of(listen: &str, apex: &[u8]) -> (u8, Option<u32>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("a read timeout");
    let mut query = vec![0x57, 0x53, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(apex);
    query.extend_from_slice(&[0, 6, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let (read, _) = socket.recv_from(&mut reply).expect("an answer");
    let reply = &reply[..read];
    assert!(read >= 12 && reply[..2] == [0x57, 0x53], "the answer");
    let answers = u16::from_be_bytes([reply[6], reply[7]]);
    let serial = (answers > 0).then(|| {
        // The question, then the first answer: the owner is a pointer of two octets to the
        // question, and after its type, class, lifetime and length come the two names of the SOA,
        // each a pointer or labels, then the serial.
        let mut at = 12 + apex.len() + 4 + 2 + 10;
        for _ in 0..2 {
            loop {
                let length = reply[at];
                if length & 0xc0 == 0xc0 {
                    at += 2;
                    break;
                }
                at += 1 + usize::from(length);
                if length == 0 {
                    break;
                }
            }
        }
        u32::from_be_bytes([reply[at], reply[at + 1], reply[at + 2], reply[at + 3]])
    });
    (reply[3] & 0x0f, serial)
}

/// A data directory with the zone `lab.test` at `serial` in its config root.
pub fn a_zone_at(serial: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    a_zone_in(dir.path(), "lab-test", "lab.test", "", serial);
    dir
}

/// The zone `name` in the directory `id` of the config root of `dir`, at `serial`, with `rules`
/// after the kind in its `zone.toml`.
pub fn a_zone_in(dir: &Path, id: &str, name: &str, rules: &str, serial: u32) {
    let zone = dir.join("config").join("zones").join(id);
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::write(
        zone.join("zone.toml"),
        format!("name = \"{name}\"\nkind = \"primary\"\n{rules}"),
    )
    .expect("zone.toml can be written");
    records_of(dir, id, serial);
}

/// Write the records of `lab.test` at `serial` into the config root of `dir`, as a hand edit.
pub fn records_at(dir: &Path, serial: u32) {
    records_of(dir, "lab-test", serial);
}

/// Write the records of the zone in the directory `id` at `serial` into the config root of `dir`,
/// as a hand edit.
pub fn records_of(dir: &Path, id: &str, serial: u32) {
    std::fs::write(
        dir.join(format!("config/zones/{id}/records.zone")),
        format!(
            "$TTL 300\n@ IN SOA ns admin ( {serial} 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n"
        ),
    )
    .expect("records.zone can be written");
}

/// The rows that `tadoru zone witness list` prints, with the server stopped.
pub fn listed(dir: &Path) -> String {
    let output = command(dir, &["zone", "witness", "list"]);
    assert!(output.status.success(), "{}", said(&output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The revision that the pointer of the state root of `dir` names.
pub fn revision(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("state/generations/current")).expect("a pointer")
}
