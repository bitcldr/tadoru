#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The zone clock of a running server, with the binary: its start, `dns_zone_clock_held`,
//! `tadoru zone clock resume` over the socket and with the server stopped, and the clean stop.

mod common;

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::port;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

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

/// A zone with `record_expiry`, and the roots of the test.
fn expiry_zone(dir: &Path) -> std::path::PathBuf {
    let zone = dir.join("config").join("zones").join("lab-test");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::write(
        zone.join("zone.toml"),
        "name = \"lab.test\"\nkind = \"primary\"\nrecord_expiry = true\n",
    )
    .unwrap();
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    runtime
}

/// Start the server with a metrics endpoint, and wait for its socket. Gives the server and the
/// address of its metrics, or `None` where it ended first, such as for a taken port.
fn start(dir: &Path, runtime: &Path) -> Option<(Server, String)> {
    let (listen, metrics) = (
        format!("127.0.0.1:{}", port()),
        format!("127.0.0.1:{}", port()),
    );
    std::fs::write(
        dir.join("config").join("node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n"
        ),
    )
    .unwrap();
    let log = std::fs::File::create(dir.join("stderr.log")).unwrap();
    let process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let mut server = Server { process };
    for _ in 0..400 {
        if std::os::unix::net::UnixStream::connect(runtime.join("api.sock")).is_ok() {
            return Some((server, metrics));
        }
        if server.process.try_wait().unwrap().is_some() {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let logged = std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default();
    panic!("the server did not answer on its socket:\n{logged}");
}

/// Stop the server the way a supervisor does, and wait for it to end.
fn stop(mut server: Server) {
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(server.process.id().to_string())
        .status()
        .unwrap();
    assert!(sent.success());
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(30) {
        if server.process.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the server did not stop");
}

/// The text of `/metrics`, or an empty text where the endpoint does not answer yet.
fn scrape(metrics: &str) -> String {
    let Ok(mut stream) = std::net::TcpStream::connect(metrics) else {
        return String::new();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.write_all(b"GET /metrics HTTP/1.0\r\nHost: test\r\n\r\n");
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    text
}

/// Wait, at most 30 seconds, until `/metrics` holds `line`.
fn metric_reaches(metrics: &str, line: &str) {
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(30) {
        if scrape(metrics).lines().any(|got| got == line) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("/metrics never held {line}:\n{}", scrape(metrics));
}

/// `tadoru zone clock resume`, and whether it succeeded, with what it said.
fn resume(dir: &Path, runtime: &Path) -> (bool, String) {
    let output = Command::new(BINARY)
        .args(["zone", "clock", "resume", "--data-dir"])
        .arg(dir)
        .arg("--runtime-dir")
        .arg(runtime)
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), said)
}

/// The text of `aging.clock`.
fn clock_file(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("state").join("aging.clock")).unwrap_or_default()
}

/// A server with a zone of `record_expiry` and no `aging.clock` starts its clock held until the
/// resume, and the gauge says 1. `tadoru zone clock resume` over the socket ends the hold, and the
/// gauge says 0. The clean stop clears the running mark. With the server stopped, the command
/// writes the file itself.
#[test]
fn the_zone_clock_runs_with_the_server_and_resumes() {
    let dir = std::env::temp_dir().join(format!("tadoru-zone-clock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let runtime = expiry_zone(&dir);
    let (server, metrics) = (0..3)
        .find_map(|_| start(&dir, &runtime))
        .expect("the server starts at one of three tries");

    // The socket binds before the clock starts, so wait for the file, at most 30 seconds.
    let began = Instant::now();
    while clock_file(&dir).is_empty() && began.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let held = clock_file(&dir);
    assert!(held.contains("ends = \"resume\""), "{held}");
    assert!(held.contains("running = true"), "{held}");
    metric_reaches(&metrics, "dns_zone_clock_held 1");

    let (ok, said) = resume(&dir, &runtime);
    assert!(ok, "the resume over the socket: {said}");
    assert!(said.contains("resumed the zone clock"), "{said}");
    assert!(
        clock_file(&dir).contains("held = false"),
        "{}",
        clock_file(&dir)
    );
    metric_reaches(&metrics, "dns_zone_clock_held 0");

    stop(server);
    let stopped = clock_file(&dir);
    assert!(stopped.contains("running = false"), "{stopped}");

    let (ok, said) = resume(&dir, &runtime);
    assert!(ok, "the resume with the server stopped: {said}");
    assert!(said.contains("was not held"), "{said}");
    assert!(
        said.contains("on a host with no time client, run it again once the server runs"),
        "{said}"
    );
    let after = clock_file(&dir);
    assert!(
        after.contains("running = false") && after.contains("held = false"),
        "{after}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
