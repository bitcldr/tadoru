//! A reader of standard output that stops reading holds no thread of the server (ADR-326). Each
//! test here gives the built binary a pipe that the test filled before the start, so each write
//! of the server to it waits, and the server still starts, answers, takes an update and stops.
//! Linux alone: the size of a pipe comes from `F_GETPIPE_SZ`.
//!
//! Each wait of a test has a deadline, and a server that a test started is killed and reaped when
//! the test ends, however it ends.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use witness::{BINARY, a_zone_in, soa};

/// The rule of `zone.toml` that takes an update of an A record below `lab.test` from 127.0.0.1.
const OPEN: &str = "\n[[update.allow]]\nfrom = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\n\
                    types = [\"A\"]\nudp = true\n";

/// The bound of a stop at a full pipe: the bounded stop of the runtime, 5 seconds, the drain of
/// the log, 2 seconds, and 5 seconds for the rest.
const STOP: Duration = Duration::from_secs(12);

/// A server that this test started, killed and reaped when the test ends if it still runs.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A pipe for standard output: its read end, and its write end for the server. Where `full`, the
/// test wrote as many bytes as the pipe holds, so the first write of the server waits.
fn piped(full: bool) -> (OwnedFd, OwnedFd, usize) {
    let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe");
    let size = rustix::pipe::fcntl_getpipe_size(&write).expect("the size of the pipe");
    if full {
        let filler = vec![b'.'; size];
        let mut written = 0;
        while written < size {
            written += rustix::io::write(&write, &filler[written..]).expect("the pipe takes it");
        }
    }
    (read, write, size)
}

/// Read `read` to its end on a thread of its own, and give what came.
fn read_all(read: OwnedFd) -> mpsc::Receiver<Vec<u8>> {
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = std::fs::File::from(read).read_to_end(&mut all);
        let _ = sent.send(all);
    });
    received
}

/// A data directory with the zone `lab.test` at serial 1, which takes updates, and a `node.toml`
/// that listens on a free port. Gives the address.
fn data_dir() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    a_zone_in(dir.path(), "lab-test", "lab.test", OPEN, 1);
    let listen = format!("127.0.0.1:{}", common::port());
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    (dir, listen)
}

/// Start the server on the roots of `dir`, with `stdout`, its standard error in `errors.log`, and
/// the variables `env`.
fn spawned(dir: &Path, stdout: Stdio, env: &[(&str, &str)]) -> Running {
    spawned_on(dir, stdout, Stdio::null(), env)
}

/// [`spawned`], with `stdin`.
fn spawned_on(dir: &Path, stdout: Stdio, stdin: Stdio, env: &[(&str, &str)]) -> Running {
    let errors = std::fs::File::create(dir.join("errors.log")).expect("a file for errors");
    let mut command = Command::new(BINARY);
    command
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdin(stdin)
        .stdout(stdout)
        .stderr(errors);
    for (variable, value) in env {
        command.env(variable, value);
    }
    // The command holds the copy of the write end of this process, which it drops here.
    Running(command.spawn().expect("the server starts"))
}

/// Whether `GET /api/health` on `api.sock` of `dir` answers within 30 seconds. The socket is bound
/// before the last look for a stop, and serves only after it, so an answer says that the start
/// reached its end.
fn served(dir: &Path, server: &mut Running) -> bool {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if server.0.try_wait().expect("a status").is_some() {
            return false;
        }
        if let Ok(mut client) = std::os::unix::net::UnixStream::connect(dir.join("run/api.sock")) {
            let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = client.write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n");
            let mut answer = [0u8; 5];
            if client.read_exact(&mut answer).is_ok() && &answer == b"HTTP/" {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Send SIGTERM to `server`.
fn terminated(server: &Running) {
    let pid = rustix::process::Pid::from_child(&server.0);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("SIGTERM goes");
}

/// The status of `server` where it ends within `bound`.
fn ended(server: &mut Running, bound: Duration) -> Option<ExitStatus> {
    let until = Instant::now() + bound;
    while Instant::now() < until {
        if let Some(status) = server.0.try_wait().expect("a status") {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// Send an update over UDP that adds `a.lab.test A 192.0.2.7`, and give the code of its answer,
/// where it comes within 5 seconds.
fn update(listen: &str) -> Option<u8> {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    message.extend_from_slice(b"\x03lab\x04test\x00\x00\x06\x00\x01");
    message.extend_from_slice(b"\x01a\x03lab\x04test\x00");
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    socket
        .send_to(&message, listen)
        .expect("the update goes out");
    let mut answer = [0u8; 512];
    let (len, _) = socket.recv_from(&mut answer).ok()?;
    (len >= 12 && answer[..2] == [0x51, 0x52]).then_some(answer[3] & 0x0f)
}

fn errors(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("errors.log")).unwrap_or_default()
}

/// A server whose standard output is a full pipe, at `debug`, starts and serves, takes an update
/// that a query and the journal then show, and stops with status 0 within the bound of a stop.
/// Its lines are lost, and the pipe holds the bytes of the test alone. Control: a pipe that the
/// test reads all along gets the lines of the start and of the stop. Break: the log written on the
/// thread of each line, as before, and the start never serves.
#[test]
fn a_full_standard_output_holds_neither_the_start_nor_the_stop() {
    for full in [true, false] {
        let (dir, listen) = data_dir();
        let (read, write, size) = piped(full);
        let reading = (!full).then(|| read_all(read.try_clone().expect("the read end again")));
        let mut server = spawned(dir.path(), write.into(), &[("TADORU_LOG", "debug")]);
        assert!(
            served(dir.path(), &mut server),
            "full {full}: the start did not serve: {}",
            errors(dir.path())
        );
        assert_eq!(update(&listen), Some(0), "full {full}: the update");
        assert_eq!(
            soa(&listen),
            (0, Some(2)),
            "full {full}: the serial after it"
        );
        let journal = dir.path().join("state/zones/lab-test/updates.jnl");
        assert!(
            std::fs::metadata(&journal).is_ok_and(|file| file.len() > 0),
            "full {full}: the journal"
        );
        terminated(&server);
        let status = ended(&mut server, STOP);
        assert!(
            status.is_some_and(|status| status.success()),
            "full {full}: the stop: {status:?} {}",
            errors(dir.path())
        );
        let text = match reading {
            Some(reading) => reading.recv_timeout(Duration::from_secs(10)),
            None => read_all(read).recv_timeout(Duration::from_secs(10)),
        }
        .expect("the pipe reads to its end");
        if full {
            assert!(text.len() >= size, "{}", text.len());
            assert!(text[..size].iter().all(|&byte| byte == b'.'));
        } else {
            let text = String::from_utf8_lossy(&text);
            assert!(text.contains("tadoru started"), "{text}");
            assert!(text.contains("stopping"), "{text}");
        }
    }
}

/// The setup token of a first start on a terminal whose output is paused, as a terminal that
/// somebody stopped with Ctrl-S or scrolled back. The start serves all the same, and once the
/// output goes on, during the stop, the terminal shows the token on lines of their own, with no
/// level or time, beside the token in its file. Break: the token printed on the thread of the
/// start, as before, which waits in its write to the paused terminal, and the start never serves.
#[test]
fn a_paused_terminal_holds_neither_the_start_nor_its_token() {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::OpenptFlags;
    use rustix::termios::Action;

    let (dir, _) = data_dir();
    let main = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .expect("a pseudoterminal");
    rustix::pty::grantpt(&main).expect("grantpt");
    rustix::pty::unlockpt(&main).expect("unlockpt");
    let name = rustix::pty::ptsname(&main, Vec::new()).expect("the name of its other end");
    let terminal = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("the other end opens");
    rustix::termios::tcflow(&terminal, Action::OOff).expect("the output pauses");
    let mut server = spawned_on(
        dir.path(),
        terminal.try_clone().expect("the terminal again").into(),
        terminal.try_clone().expect("the terminal again").into(),
        &[("TADORU_LOG", "info")],
    );
    assert!(served(dir.path(), &mut server), "{}", errors(dir.path()));
    let shown = read_all(main);
    terminated(&server);
    rustix::termios::tcflow(&terminal, Action::OOn).expect("the output goes on");
    let status = ended(&mut server, STOP);
    assert!(status.is_some_and(|status| status.success()), "{status:?}");
    drop(terminal);
    let shown = shown
        .recv_timeout(Duration::from_secs(10))
        .expect("the terminal reads to its end");
    let shown = String::from_utf8_lossy(&shown);
    let token = std::fs::read_to_string(dir.path().join("state/setup-token"))
        .expect("the file of the token");
    let printed: Vec<_> = shown
        .lines()
        .filter(|line| line.contains("setup token: "))
        .collect();
    assert_eq!(printed.len(), 1, "{shown}");
    assert!(printed[0].contains(token.trim()), "{shown}");
    assert!(
        !["ERROR", "WARN", "INFO", "DEBUG"]
            .iter()
            .any(|level| printed[0].contains(level)),
        "{shown}"
    );
}

/// A second SIGTERM in a held stop ends a server whose standard output is full, with status 1,
/// within 3 seconds. In the first case the pipe stays full until the exit, so the drain of the
/// second signal meets a reader that never reads. In the second case the test starts to read 200
/// milliseconds after that signal, inside the half second of the drain, and finds the warning of
/// the second signal. Breaks: the log written on the thread of each line, and the start never
/// serves; a drain with no bound, and the first case never ends; no drain before the exit, and the
/// second case lacks the warning.
#[cfg(debug_assertions)]
#[test]
fn a_second_signal_ends_a_stop_at_a_full_standard_output() {
    for read_after in [None, Some(Duration::from_millis(200))] {
        let (dir, _) = data_dir();
        let hold = dir.path().join("hold-stop");
        let (read, write, _) = piped(true);
        let mut server = spawned(
            dir.path(),
            write.into(),
            &[
                ("TADORU_LOG", "info"),
                ("TADORU_TEST_HOLD_IN_STOP", hold.to_str().expect("a path")),
            ],
        );
        assert!(served(dir.path(), &mut server), "{}", errors(dir.path()));
        terminated(&server);
        let until = Instant::now() + Duration::from_secs(30);
        while !hold.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            hold.exists(),
            "the stop was not reached: {}",
            errors(dir.path())
        );
        terminated(&server);
        let sent = Instant::now();
        let text = read_after.map(|wait| {
            let (sent, received) = mpsc::channel();
            let read = read.try_clone().expect("the read end again");
            std::thread::spawn(move || {
                std::thread::sleep(wait);
                let _ = sent.send(read_all(read).recv_timeout(Duration::from_secs(10)));
            });
            received
        });
        let status = ended(&mut server, Duration::from_secs(3));
        assert_eq!(
            status.and_then(|status| status.code()),
            Some(1),
            "{read_after:?}: after {:?}: {}",
            sent.elapsed(),
            errors(dir.path())
        );
        let Some(text) = text else {
            continue;
        };
        let text = text
            .recv_timeout(Duration::from_secs(15))
            .expect("the reader ends")
            .expect("the pipe reads to its end");
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains("asked again to stop, so the stop ends here"),
            "{}",
            text.trim_start_matches('.')
        );
    }
}

/// A start whose thread of the log cannot start fails before anything else: status 1, the reason
/// on standard error, no socket of the API, and no state root. Control: the same directory with no
/// hold starts and serves. Break: a start that goes on without the thread, and it serves.
#[cfg(debug_assertions)]
#[test]
fn a_start_without_its_writer_of_the_log_fails() {
    let (dir, _) = data_dir();
    let mut server = spawned(
        dir.path(),
        Stdio::null(),
        &[("TADORU_TEST_FAIL_LOG_WRITER", "1")],
    );
    let status = ended(&mut server, Duration::from_secs(30));
    assert_eq!(status.and_then(|status| status.code()), Some(1));
    assert!(
        errors(dir.path()).contains("the log cannot start its writer"),
        "{}",
        errors(dir.path())
    );
    assert!(!dir.path().join("run/api.sock").exists());
    assert!(!dir.path().join("state").exists());

    let mut server = spawned(dir.path(), Stdio::null(), &[]);
    assert!(served(dir.path(), &mut server), "{}", errors(dir.path()));
}
