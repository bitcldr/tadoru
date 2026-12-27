//! `tadoru secret set`, `clear` and `list` through the built binary, beside a real server:
//! the commands over the socket while the
//! server runs, the command that holds the state root while it asks, a start that then reads the
//! value, and the signals at the prompt of a terminal. Every wait has a deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::termios::LocalModes;

mod common;
#[path = "common/free_locks.rs"]
mod free_locks;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

const PASSWORD: &str = "a long enough passphrase";

/// A marker that no fixed text of the binary holds.
const MARKER: &str = "mark-5e1b77c2-value";

const PROMPT: &[u8] = b"the value of tls_pkcs12_password, which is not shown: ";

/// A process of this test, killed when the test ends if it still runs.
struct Running {
    process: Child,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Running {
    /// Its status, within [`LIMIT`].
    fn ended(&mut self) -> std::process::ExitStatus {
        let began = Instant::now();
        loop {
            if let Some(status) = self.process.try_wait().expect("a status") {
                return status;
            }
            assert!(began.elapsed() < LIMIT, "the process did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn pid(&self) -> rustix::process::Pid {
        rustix::process::Pid::from_child(&self.process)
    }
}

/// The roots of the test.
struct Roots {
    dir: tempfile::TempDir,
}

impl Roots {
    /// A data directory with an operator account, which the start of the server reads.
    fn new() -> Self {
        let roots = Self {
            dir: tempfile::tempdir().expect("a temporary directory"),
        };
        std::fs::create_dir_all(roots.dir.path().join("config")).expect("the config root");
        std::fs::create_dir_all(roots.runtime()).expect("the runtime root");
        state::testing::state_file(&roots.dir.path().join("state"))
            .expect("a state file that a start made");
        free_locks::await_free_locks(&roots.dir.path().join("state"));
        let passphrase = roots.dir.path().join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let mut add = roots.command();
        add.args([
            "accounts",
            "add",
            "olga",
            "--role",
            "operator",
            "--password-file",
        ])
        .arg(&passphrase);
        let (status, _, errors) = run(&mut add, b"");
        assert!(status.success(), "accounts add: {errors}");
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            roots.dir.path().join("config/node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
        roots
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn secret_file(&self) -> PathBuf {
        self.dir
            .path()
            .join("state/secrets/node/tls_pkcs12_password")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("server.log")).unwrap_or_default()
    }

    /// The binary on these roots.
    fn command(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .arg("--data-dir")
            .arg(self.dir.path())
            .arg("--runtime-dir")
            .arg(self.runtime())
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG");
        command
    }

    /// Start the server, with its output in `server.log`.
    fn spawn_server(&self) -> Running {
        let log = std::fs::File::create(self.dir.path().join("server.log")).expect("the log");
        Running {
            process: self
                .command()
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        }
    }

    /// Start the server and wait for its socket.
    fn start(&self) -> Running {
        let mut server = self.spawn_server();
        let socket = self.runtime().join("api.sock");
        let began = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            if let Some(status) = server.process.try_wait().expect("a status") {
                panic!("the server ended with {status}:\n{}", self.log());
            }
            assert!(began.elapsed() < LIMIT, "no socket:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
        server
    }

    /// Stop the server, and wait until its lock is free.
    fn stop(&self, mut server: Running) {
        rustix::process::kill_process(server.pid(), rustix::process::Signal::TERM)
            .expect("the server is told to stop");
        server.ended();
    }

    /// One request over the API socket, as HTTP/1.0: the status, the head and the body.
    fn request(&self, line: &str, cookie: &str, body: &str) -> (u16, String, String) {
        let mut stream = std::os::unix::net::UnixStream::connect(self.runtime().join("api.sock"))
            .expect("the socket answers");
        stream
            .set_read_timeout(Some(LIMIT))
            .expect("a read timeout");
        stream
            .set_write_timeout(Some(LIMIT))
            .expect("a write timeout");
        write!(
            stream,
            "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("the request goes");
        let mut answer = String::new();
        stream
            .read_to_string(&mut answer)
            .expect("the answer reads");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, head.to_owned(), body.to_owned())
    }

    /// The entry of the secret in `GET /api/node/secrets`, read by an operator.
    fn listed(&self) -> serde_json::Value {
        let (status, head, body) = self.request(
            "POST /api/session",
            "",
            &format!(r#"{{"user":"olga","password":"{PASSWORD}"}}"#),
        );
        assert_eq!(status, 200, "{body}");
        let cookie = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("set-cookie").then(|| {
                    value
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                })
            })
            .expect("a session cookie");
        let (status, _, body) = self.request("GET /api/node/secrets", &cookie, "");
        assert_eq!(status, 200, "{body}");
        let list: serde_json::Value = serde_json::from_str(&body).expect("a list of JSON");
        list["secrets"]
            .as_array()
            .expect("secrets")
            .iter()
            .find(|entry| entry["name"] == "tls_pkcs12_password")
            .cloned()
            .expect("the entry of the secret")
    }
}

/// Run `command` with `input` on its standard input, within [`LIMIT`]: its status, its standard
/// output and its standard error.
fn run(command: &mut Command, input: &[u8]) -> (std::process::ExitStatus, String, String) {
    match run_within(command, input, LIMIT) {
        Ok(ran) => ran,
        Err(pid) => panic!("the command {pid} did not end within {LIMIT:?}, and it was killed"),
    }
}

/// [`run`] with the deadline `limit`. Both streams are read on threads of their own while the
/// deadline runs, so a child that holds them open cannot hold the wait. A child that does not end
/// in time is killed and reaped before the threads are joined, and its pid is the error.
fn run_within(
    command: &mut Command,
    input: &[u8],
    limit: Duration,
) -> Result<(std::process::ExitStatus, String, String), u32> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the command starts");
    let mut stdin = child.stdin.take().expect("standard input");
    let input = input.to_vec();
    let writing = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    // Each stream sends its text when it ends. A stream that a process left behind holds open is
    // given up after a bound, and its text is empty.
    let drain = |mut stream: Box<dyn std::io::Read + Send>| {
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stream.read_to_string(&mut text);
            let _ = sent.send(text);
        });
        received
    };
    let out = drain(Box::new(child.stdout.take().expect("standard output")));
    let err = drain(Box::new(child.stderr.take().expect("standard error")));
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("a status") {
            break Some(status);
        }
        if began.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let ended = |received: std::sync::mpsc::Receiver<String>| {
        received
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_default()
    };
    let (out, err) = (ended(out), ended(err));
    // The writer ends with the pipe, which the end of the child closed.
    drop(writing);
    status.map(|status| (status, out, err)).ok_or(child.id())
}

/// A pseudoterminal: its main end, non-blocking, and its other end.
fn terminal() -> (OwnedFd, OwnedFd) {
    use rustix::pty::OpenptFlags;
    let main = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .expect("a pseudoterminal");
    rustix::pty::grantpt(&main).expect("grantpt");
    rustix::pty::unlockpt(&main).expect("unlockpt");
    let name = rustix::pty::ptsname(&main, Vec::new()).expect("the name of its other end");
    let other = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("the other end opens");
    let flags = rustix::fs::fcntl_getfl(&main).expect("the flags");
    rustix::fs::fcntl_setfl(&main, flags | OFlags::NONBLOCK).expect("no blocking");
    (main, other)
}

/// Read the main end until it shows `until` the `count`th time, within [`LIMIT`], into `shown`.
fn wait_for(main: &OwnedFd, shown: &mut Vec<u8>, until: &[u8], count: usize) {
    let began = Instant::now();
    let mut chunk = [0u8; 256];
    while shown
        .windows(until.len())
        .filter(|seen| *seen == until)
        .count()
        < count
    {
        assert!(
            began.elapsed() < LIMIT,
            "the terminal did not show {:?}: {:?}",
            String::from_utf8_lossy(until),
            String::from_utf8_lossy(shown)
        );
        match rustix::io::read(main, &mut chunk) {
            Ok(0) => std::thread::sleep(Duration::from_millis(10)),
            Ok(read) => shown.extend_from_slice(&chunk[..read]),
            Err(Errno::AGAIN | Errno::INTR) => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("the terminal reads: {error}"),
        }
    }
}

/// `tadoru secret set` with the other end of a terminal as its input and its error, waiting at its
/// prompt.
fn asking(roots: &Roots, main: &OwnedFd, other: &OwnedFd, shown: &mut Vec<u8>) -> Running {
    let twice = || Stdio::from(other.try_clone().expect("the terminal again"));
    // Standard output into a file of its own, which [`printed`] reads.
    let out = std::fs::File::create(roots.dir.path().join("secret.out")).expect("a file for it");
    let mut command = roots.command();
    command
        .args(["secret", "set", "tls_pkcs12_password"])
        .stdin(twice())
        .stdout(Stdio::from(out))
        .stderr(twice());
    let asking = Running {
        process: command.spawn().expect("the command starts"),
    };
    wait_for(main, shown, PROMPT, 1);
    asking
}

/// What the last command of [`asking`] wrote to its standard output.
fn printed(roots: &Roots) -> String {
    std::fs::read_to_string(roots.dir.path().join("secret.out")).unwrap_or_default()
}

/// The helper of the commands kills and reaps a child that does not end, and is not held by its
/// open streams. Break: the streams read before the deadline runs.
#[test]
fn a_command_that_does_not_end_is_killed_and_reaped() {
    // A child that holds its streams open, and a grandchild of it that keeps them past its kill.
    let mut sleeping = Command::new("sh");
    sleeping.args(["-c", "sleep 60 & exec sleep 60"]);
    let began = Instant::now();
    let pid = run_within(&mut sleeping, b"", Duration::from_secs(1))
        .expect_err("it does not end within its second");
    assert!(
        began.elapsed() < Duration::from_secs(30),
        "{:?}",
        began.elapsed()
    );
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "the child is reaped"
    );
}

fn echo(other: &OwnedFd) -> bool {
    rustix::termios::tcgetattr(other)
        .expect("the mode of the terminal")
        .local_modes
        .contains(LocalModes::ECHO)
}

/// Whether the process is stopped, by its state in `/proc`.
fn stopped(process: &Running) -> bool {
    std::fs::read_to_string(format!("/proc/{}/stat", process.pid().as_raw_nonzero()))
        .ok()
        .and_then(|stat| {
            stat.rsplit_once(") ")
                .map(|(_, rest)| rest.starts_with('T'))
        })
        .unwrap_or(false)
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < LIMIT, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The order server first: with the server running, `set`, `list` and `clear` go to it over the
/// socket, with the word of the kernel alone. The server writes the file and clears it, the list
/// says so, and the line of each change names the uid of the command. No output and no line of the
/// log holds the value. Break: take the socket from the rows of the secrets.
#[test]
fn a_running_server_takes_the_commands_over_the_socket() {
    let roots = Roots::new();
    let server = roots.start();
    let mut set = roots.command();
    set.args(["secret", "set", "tls_pkcs12_password"]);
    let (status, out, errors) = run(&mut set, format!("{MARKER}\n").as_bytes());
    assert_eq!(status.code(), Some(0), "{out}{errors}");
    assert_eq!(
        out,
        "tls_pkcs12_password is written. No source of the running configuration reads it\n"
    );
    let written = std::fs::read(roots.secret_file()).expect("the server wrote the file");
    assert_eq!(written, MARKER.as_bytes());
    assert_eq!(roots.listed()["set"], true);
    let mut list = roots.command();
    list.args(["secret", "list"]);
    let (status, listed, list_errors) = run(&mut list, b"");
    assert_eq!(status.code(), Some(0), "{list_errors}");
    assert!(
        listed.starts_with("tls_pkcs12_password (node): set, changed "),
        "{listed}"
    );
    assert!(
        listed.contains("outbound_proxy_password (node): not set"),
        "{listed}"
    );
    let mut clear = roots.command();
    clear.args(["secret", "clear", "tls_pkcs12_password"]);
    let (status, cleared, clear_errors) = run(&mut clear, b"");
    assert_eq!(status.code(), Some(0), "{clear_errors}");
    assert_eq!(
        cleared,
        "tls_pkcs12_password is not set now. No source of the running configuration reads it\n"
    );
    assert!(!roots.secret_file().exists());
    roots.stop(server);
    let log = roots.log();
    let uid = rustix::process::geteuid().as_raw();
    let changes: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("a change of a secret of the node is in place"))
        .collect();
    assert_eq!(changes.len(), 2, "{log}");
    assert!(
        changes
            .iter()
            .all(|line| line.contains(&format!("caller=uid:{uid}"))),
        "{log}"
    );
    assert!(
        !format!("{out}{errors}{listed}{list_errors}{cleared}{clear_errors}{log}").contains(MARKER)
    );
}

/// The order command first: the command holds the state root while it waits at its prompt, so a
/// start of the server and a second command are refused and write nothing. Then the value goes in,
/// and a start lists the secret as set and readable; the control, a file of mode 0644, as set and
/// not readable. Break: the lock taken after the prompt, or a start that skips the secrets.
#[test]
fn the_command_holds_the_state_root_while_it_asks_and_a_start_reads_its_value() {
    let roots = Roots::new();
    // A start makes the lock file, and stops.
    let server = roots.start();
    roots.stop(server);

    let (main, other) = terminal();
    let mut shown = Vec::new();
    let mut asking = asking(&roots, &main, &other, &mut shown);

    let mut refused = roots.spawn_server();
    let status = refused.ended();
    assert!(!status.success());
    assert!(
        roots.log().contains("is locked by another process"),
        "{}",
        roots.log()
    );
    let mut second = roots.command();
    second.args(["secret", "set", "tls_pkcs12_password"]);
    let (status, _, errors) = run(&mut second, b"other\n");
    assert_eq!(status.code(), Some(1));
    assert!(
        errors.contains("the state root is locked, and no server answers on "),
        "{errors}"
    );
    assert!(
        !roots.dir.path().join("state/secrets").exists(),
        "nothing is written while the first command asks"
    );

    rustix::io::write(&main, format!("{MARKER}\n").as_bytes()).expect("the value goes");
    let status = asking.ended();
    assert!(status.success(), "{:?}", String::from_utf8_lossy(&shown));
    assert_eq!(
        printed(&roots),
        "tls_pkcs12_password is written. The server reads it at its next start\n"
    );
    assert_eq!(
        std::fs::read(roots.secret_file()).expect("the file"),
        MARKER.as_bytes()
    );
    let mut after = Vec::new();
    let mut chunk = [0u8; 256];
    while let Ok(read @ 1..) = rustix::io::read(&main, &mut chunk) {
        after.extend_from_slice(&chunk[..read]);
    }
    shown.extend_from_slice(&after);
    assert!(
        !shown
            .windows(MARKER.len())
            .any(|seen| seen == MARKER.as_bytes())
    );

    let server = roots.start();
    let entry = roots.listed();
    assert_eq!(entry["set"], true, "{entry}");
    assert_eq!(entry["readable"], true, "{entry}");
    roots.stop(server);

    // The control: the same file at mode 0644 is set and not readable.
    std::fs::set_permissions(
        roots.secret_file(),
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .expect("the mode changes");
    let server = roots.start();
    let entry = roots.listed();
    assert_eq!(entry["set"], true, "{entry}");
    assert_eq!(entry["readable"], false, "{entry}");
    assert_eq!(entry["reason"], "wrong_mode", "{entry}");
    roots.stop(server);
    assert!(!roots.log().contains(MARKER));
}

/// The signals at the prompt: SIGINT, SIGTERM and SIGHUP cancel with exit 130, put the echo back,
/// write nothing and free the state root. SIGTSTP puts the echo back and stops the command; SIGCONT
/// turns it off again and asks again. Break: no handler, or no restore before the stop.
#[test]
fn a_signal_at_the_prompt_puts_the_terminal_back() {
    let roots = Roots::new();
    let server = roots.start();
    roots.stop(server);

    for signal in [
        rustix::process::Signal::INT,
        rustix::process::Signal::TERM,
        rustix::process::Signal::HUP,
    ] {
        let (main, other) = terminal();
        let mut shown = Vec::new();
        let mut asking = asking(&roots, &main, &other, &mut shown);
        assert!(!echo(&other), "the echo is off at the prompt");
        rustix::process::kill_process(asking.pid(), signal).expect("the signal goes");
        let status = asking.ended();
        assert_eq!(status.code(), Some(130), "{signal:?}");
        assert_eq!(printed(&roots), "", "{signal:?}");
        assert!(echo(&other), "{signal:?}");
        wait_for(&main, &mut shown, b"cancelled, and nothing was written", 1);
        assert!(!roots.dir.path().join("state/secrets").exists());
        // The state root is free: a second command takes it.
        let mut clear = roots.command();
        clear.args(["secret", "clear", "tls_pkcs12_password"]);
        let (status, _, errors) = run(&mut clear, b"");
        assert!(status.success(), "{errors}");
    }

    let (main, other) = terminal();
    let mut shown = Vec::new();
    let mut asking = asking(&roots, &main, &other, &mut shown);
    rustix::process::kill_process(asking.pid(), rustix::process::Signal::TSTP)
        .expect("the signal goes");
    wait_until("the command stops", || stopped(&asking));
    assert!(echo(&other), "the echo is back while it is stopped");
    rustix::process::kill_process(asking.pid(), rustix::process::Signal::CONT)
        .expect("the signal goes");
    wait_for(&main, &mut shown, PROMPT, 2);
    assert!(!echo(&other), "the echo is off again at the second prompt");
    rustix::io::write(&main, format!("{MARKER}\n").as_bytes()).expect("the value goes");
    assert!(asking.ended().success());
    // What the terminal shows after the end holds no marker either.
    let mut chunk = [0u8; 256];
    while let Ok(read @ 1..) = rustix::io::read(&main, &mut chunk) {
        shown.extend_from_slice(&chunk[..read]);
    }
    assert!(
        !shown
            .windows(MARKER.len())
            .any(|seen| seen == MARKER.as_bytes()),
        "{:?}",
        String::from_utf8_lossy(&shown)
    );
    let out = printed(&roots);
    assert!(!out.contains(MARKER), "{out}");
    assert!(out.starts_with("tls_pkcs12_password is written"), "{out}");
    assert!(echo(&other));
    assert_eq!(
        std::fs::read(roots.secret_file()).expect("the file"),
        MARKER.as_bytes()
    );
}
