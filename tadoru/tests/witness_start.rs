//! The serial witness of the built binary (`12-zone-replication/01-serial-witness.md`, task 7,
//! decision 91 BP-001). A first start makes `serials.sqlite`, and the zone serves. A start after
//! the file is deleted stops every zone of the operator: its SOA answers SERVFAIL, and the log says
//! that the witness is lost. Two tests hold the call of the start itself, and fail where it goes:
//! a command of the witness that a fresh state root refuses until one start, and a restore that
//! moves a zone past the serial that it served after the backup.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::net::UdpSocket;
use std::path::Path;
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

mod common;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The apex of the zone of this test, as it goes on the wire.
const APEX: &[u8] = b"\x03lab\x04test\x00";

/// A server this test started, killed when the test ends if it still runs.
struct Server {
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Start the server on the roots of `dir` with a free port, and wait for its socket to answer.
/// Gives the server and the address that it listens on. What it logs is in `run-<n>.log`.
fn started(dir: &Path, run: usize) -> (Server, String) {
    started_on(dir, run, None)
}

/// [`started`], on the address `again` of an earlier run where it is given, so `node.toml` stays as
/// it was and the start adopts no new revision.
fn started_on(dir: &Path, run: usize, again: Option<&str>) -> (Server, String) {
    let runtime = dir.join("run");
    for _ in 0..3 {
        let listen = match again {
            Some(listen) => listen.to_owned(),
            None => {
                let listen = format!("127.0.0.1:{}", common::port());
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
            .env("TADORU_LOG", "info")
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
fn logged(dir: &Path, run: usize) -> String {
    std::fs::read_to_string(dir.join(format!("run-{run}.log"))).unwrap_or_default()
}

/// Stop the server the way a supervisor does, and wait for it to end.
fn stop(mut server: Server) {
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
fn command(dir: &Path, words: &[&str]) -> Output {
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
fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// The answer to the SOA query of `lab.test`: the response code, and the serial where it answers
/// one.
fn soa(listen: &str) -> (u8, Option<u32>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("a read timeout");
    let mut query = vec![0x57, 0x53, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(APEX);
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
        let mut at = 12 + APEX.len() + 4 + 2 + 10;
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
fn a_zone_at(serial: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    let zone = dir.path().join("config").join("zones").join("lab-test");
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::write(
        zone.join("zone.toml"),
        "name = \"lab.test\"\nkind = \"primary\"\n",
    )
    .expect("zone.toml can be written");
    records_at(dir.path(), serial);
    dir
}

/// Write the records of `lab.test` at `serial` into the config root of `dir`, as a hand edit.
fn records_at(dir: &Path, serial: u32) {
    std::fs::write(
        dir.join("config/zones/lab-test/records.zone"),
        format!(
            "$TTL 300\n@ IN SOA ns admin ( {serial} 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n"
        ),
    )
    .expect("records.zone can be written");
}

/// The rows that `tadoru zone witness list` prints, with the server stopped.
fn listed(dir: &Path) -> String {
    let output = command(dir, &["zone", "witness", "list"]);
    assert!(output.status.success(), "{}", said(&output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The revision that the pointer of the state root of `dir` names.
fn revision(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("state/generations/current")).expect("a pointer")
}

#[test]
fn a_deleted_witness_stops_every_zone_and_a_kept_one_serves() {
    let dir = a_zone_at(7);
    let witness = dir.path().join("state").join("serials.sqlite");

    let (server, first) = started(dir.path(), 1);
    assert_eq!(soa(&first), (0, Some(7)), "{}", logged(dir.path(), 1));
    stop(server);
    assert!(witness.exists(), "the first start made the witness");
    assert!(
        logged(dir.path(), 1)
            .contains("made the serial witness, and the zones start their history"),
        "{}",
        logged(dir.path(), 1)
    );

    // The control: two restarts with nothing changed keep the serial, the rows and the revision.
    let (rows, pointer) = (listed(dir.path()), revision(dir.path()));
    assert!(rows.contains("lab.test"), "{rows}");
    for run in [2, 3] {
        let (server, listen) = started_on(dir.path(), run, Some(&first));
        assert_eq!(soa(&listen), (0, Some(7)), "{}", logged(dir.path(), run));
        stop(server);
        assert!(!logged(dir.path(), run).contains("the serial witness is lost"));
        assert_eq!(listed(dir.path()), rows, "the rows after run {run}");
        assert_eq!(
            revision(dir.path()),
            pointer,
            "the revision after run {run}"
        );
    }

    std::fs::remove_file(&witness).expect("the witness can be deleted");
    let (server, listen) = started(dir.path(), 4);
    assert_eq!(soa(&listen).0, 2, "SERVFAIL: {}", logged(dir.path(), 4));
    stop(server);
    let log = logged(dir.path(), 4);
    assert!(
        log.contains("the serial witness is lost, and every zone with no row stops"),
        "{log}"
    );
    assert!(witness.exists(), "the start made the witness again");
}

/// BP-001, test 1. On a fresh state root, `raise` refuses: no start made the witness. One start
/// and stop of the server makes it, and the same `raise` lands. Break: no call of the witness at
/// the start, and the second `raise` still refuses.
#[test]
fn a_fresh_state_root_takes_a_raise_after_one_start() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("config")).expect("the config root can be made");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    let raise = [
        "zone",
        "witness",
        "raise",
        "other.test",
        "40",
        "--max-expire",
        "3600",
    ];

    let refused = command(dir.path(), &raise);
    assert!(!refused.status.success(), "{}", said(&refused));
    assert!(
        said(&refused).contains("the serial witness does not exist yet: no start of the server"),
        "{}",
        said(&refused)
    );
    assert!(!dir.path().join("state/serials.sqlite").exists());

    let (server, _) = started(dir.path(), 1);
    stop(server);

    let landed = command(dir.path(), &raise);
    assert!(landed.status.success(), "{}", said(&landed));
    let rows = listed(dir.path());
    assert!(rows.contains("other.test"), "{rows}");
}

/// BP-001, test 2, and the first test of task 17f. A zone backed up at 100 serves 105 after a hand
/// edit that a start adopts. A restore of the archive puts back the records of 100, and the zone
/// then answers a serial past 105. The control: with no change after the backup, the restore
/// moves nothing, and the zone answers 100. Break: no call of the witness at the start, so no
/// witness exists to back up or to merge, and the zone answers 100.
#[test]
fn a_restore_answers_past_the_serial_that_the_zone_served_after_the_backup() {
    for changed in [true, false] {
        let dir = a_zone_at(100);
        let archive = dir.path().join("backup.tar.gz");
        let (server, listen) = started(dir.path(), 1);
        assert_eq!(soa(&listen), (0, Some(100)), "{}", logged(dir.path(), 1));
        stop(server);
        let backed = command(
            dir.path(),
            &["backup", "--output", archive.to_str().expect("a path")],
        );
        assert!(backed.status.success(), "{}", said(&backed));

        if changed {
            records_at(dir.path(), 105);
            let (server, listen) = started(dir.path(), 2);
            assert_eq!(soa(&listen), (0, Some(105)), "{}", logged(dir.path(), 2));
            stop(server);
        }

        let restored = command(
            dir.path(),
            &["restore", archive.to_str().expect("a path"), "--yes"],
        );
        assert!(restored.status.success(), "{}", said(&restored));
        let (server, listen) = started(dir.path(), 3);
        let (code, serial) = soa(&listen);
        stop(server);
        let serial = serial.expect("a serial");
        assert_eq!(code, 0, "{}", logged(dir.path(), 3));
        match changed {
            // Ahead of 105 in serial arithmetic, so a secondary that holds 105 takes it.
            true => assert!(
                serial.wrapping_sub(105) > 0 && serial.wrapping_sub(105) < 1 << 31,
                "serial {serial}: {}",
                said(&restored)
            ),
            false => assert_eq!(serial, 100, "{}", said(&restored)),
        }
    }
}
