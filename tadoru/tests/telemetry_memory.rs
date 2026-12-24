//! A query log in memory through the built binary: DNS answers at each start in memory that turns
//! telemetry off, while the store is full, and while the largest read of the API runs, and the
//! health says why. The guard of the memory of a read is tested in `state`, where a test sets its
//! limit: no read of the API passes a quarter of the room on demand, and the binary has no hook for
//! it.
//!
//! The tests that need no mount run in every suite: a runtime root on the disk of `/var/tmp`,
//! counts that do not fit, and a `telemetry.place` that does not read. Each test that needs a
//! mount is `#[ignore]` and fails where its variable is missing:
//!
//! - `TADORU_TEST_TMPFS`: a writable directory on a tmpfs with 256 MiB free, such as `/dev/shm`.
//!   Each test there takes a room of 64 MiB, so run them one at a time (`--test-threads=1`);
//! - `TADORU_TEST_SMALL_TMPFS`: a writable directory on a tmpfs of its own of 128 to 192 MiB, which
//!   a test fills (never `/dev/shm`), and less than 571 MiB free;
//! - `TADORU_TEST_RAMFS`: a writable directory on ramfs.
//!
//! Root makes the last two, as `mount -t tmpfs -o size=160m none DIR` and
//! `mount -t ramfs none DIR`, with the directory owned by the user of the test. A check of a
//! release runs them. Every wait has an outer limit: each command of the test runs within
//! [`LIMIT`], and is killed and reaped past it, and each server is killed when its test ends.

#![cfg(target_os = "linux")]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
#[path = "common/free_locks.rs"]
mod free_locks;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The longest one request over the API socket takes.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

const USER: &str = "alice";
const PASSWORD: &str = "a long enough passphrase";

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

/// The roots of one test: the data directory, and a runtime root that the test picks.
struct Roots {
    dir: PathBuf,
    runtime: PathBuf,
}

impl Roots {
    /// Roots whose runtime root is a new directory under `runtime_parent`.
    fn under(test: &str, runtime_parent: &Path) -> Self {
        let dir = std::env::temp_dir().join(format!("tadoru-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runtime = runtime_parent.join(format!("tadoru-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&runtime);
        std::fs::create_dir_all(dir.join("config")).expect("the config root can be made");
        std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
        let roots = Self { dir, runtime };
        state::testing::state_file(&roots.dir.join("state"))
            .expect("a state file that a start made");
        free_locks::await_free_locks(&roots.dir.join("state"));
        let passphrase = roots.dir.join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let added = run_within(
            Command::new(BINARY)
                .args([
                    "accounts",
                    "add",
                    USER,
                    "--role",
                    "admin",
                    "--password-file",
                ])
                .arg(&passphrase)
                .arg("--data-dir")
                .arg(&roots.dir)
                .arg("--runtime-dir")
                .arg(&roots.runtime),
        );
        assert!(added.status.success(), "{added:?}");
        roots
    }

    fn state(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// Start the server with `node` and `server` lines, and wait for its socket.
    fn start(&self, node: &str, server: &str) -> (Server, String) {
        let listen = format!("127.0.0.1:{}", port());
        let config = self.dir.join("config");
        std::fs::write(
            config.join("node.toml"),
            format!(
                "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n{node}"
            ),
        )
        .expect("node.toml can be written");
        if !server.is_empty() {
            std::fs::write(config.join("server.toml"), server).expect("server.toml");
        }
        let log = std::fs::File::create(self.dir.join("server.log")).expect("the log can be made");
        let mut server = Server {
            process: Command::new(BINARY)
                .arg("--data-dir")
                .arg(&self.dir)
                .arg("--runtime-dir")
                .arg(&self.runtime)
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        };
        let socket = self.runtime.join("api.sock");
        self.wait("its socket", || {
            if let Some(status) = server.process.try_wait().expect("a status") {
                panic!("the server ended with {status}:\n{}", self.log());
            }
            std::os::unix::net::UnixStream::connect(&socket).is_ok()
        });
        (server, listen)
    }

    /// Wait until `done`, up to [`LIMIT`].
    fn wait(&self, what: &str, mut done: impl FnMut() -> bool) {
        let began = Instant::now();
        while !done() {
            assert!(
                began.elapsed() < LIMIT,
                "no {what} in {LIMIT:?}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// One request over the API socket: the status and the body.
    fn request(&self, line: &str, cookie: &str, body: &str) -> (u16, String) {
        self.request_with(line, cookie, "", body)
    }

    /// [`Roots::request`] with the forgery token of a session, for a change.
    fn request_with(&self, line: &str, cookie: &str, csrf: &str, body: &str) -> (u16, String) {
        let request = format!(
            "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\nx-csrf-token: {csrf}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let answer = exchange(&self.runtime.join("api.sock"), request)
            .unwrap_or_else(|error| panic!("{line}: {error}:\n{}", self.log()));
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, body.to_owned())
    }

    /// The field `telemetry` of the health on the socket.
    fn telemetry(&self) -> serde_json::Value {
        let (status, body) = self.request("GET /api/health", "", "");
        assert_eq!(status, 200, "{body}");
        let health: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        health["telemetry"].clone()
    }

    /// Wait until `query_log` of the health is `state`, and give the field `telemetry`.
    fn wait_for_log(&self, state: &str) -> serde_json::Value {
        let mut telemetry = serde_json::Value::Null;
        self.wait(&format!("query log {state}"), || {
            let (_, body) = self.request("GET /api/health", "", "");
            let health: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            telemetry = health["telemetry"].clone();
            health["query_log"] == state
        });
        telemetry
    }

    /// A session: its cookie and its forgery token.
    fn log_in(&self) -> (String, String) {
        let body = format!(r#"{{"user":"{USER}","password":"{PASSWORD}"}}"#);
        let answer = exchange(
            &self.runtime.join("api.sock"),
            format!(
                "POST /api/session HTTP/1.0\r\nHost: localhost\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .expect("a session");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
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
        let session: serde_json::Value = serde_json::from_str(body).expect("JSON");
        let csrf = session["csrf"]
            .as_str()
            .expect("a forgery token")
            .to_owned();
        (cookie, csrf)
    }
}

impl Drop for Roots {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_dir_all(&self.runtime);
    }
}

/// Send `request` over the socket, and read the answer to its end, before one deadline.
fn exchange(socket: &Path, request: String) -> std::io::Result<String> {
    let socket = socket.to_path_buf();
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let exchanged = (|| {
            let mut stream = std::os::unix::net::UnixStream::connect(&socket)?;
            stream.write_all(request.as_bytes())?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer)?;
            Ok(answer)
        })();
        let _ = done.send(exchanged);
    });
    answer.recv_timeout(REQUEST_LIMIT).unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("no whole answer within {REQUEST_LIMIT:?}"),
        ))
    })
}

/// A query for `name`, type A, with the ID `id`.
fn query(id: u16, name: &str) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        query.push(u8::try_from(label.len()).expect("a label"));
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

/// Ask for `test.`, which the server answers NXDOMAIN itself (RFC 6761), until an answer with the
/// ID of the query comes, up to [`LIMIT`]. Gives the code of the answer.
fn ask(listen: &str) -> u8 {
    ask_for(listen, 0x4a21, "test.")
}

fn ask_for(listen: &str, id: u16, name: &str) -> u8 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let query = query(id, name);
    let began = Instant::now();
    while began.elapsed() < LIMIT {
        socket.send_to(&query, listen).expect("the query goes out");
        let mut reply = [0u8; 512];
        while began.elapsed() < LIMIT {
            let Ok((read, _)) = socket.recv_from(&mut reply) else {
                break;
            };
            if read >= 12 && reply[..2] == query[..2] {
                return reply[3] & 0x0f;
            }
        }
    }
    panic!("no answer to {name} from {listen} in {LIMIT:?}");
}

/// Run `command` to its end within [`LIMIT`], with its output, or fail the test.
fn run_within(command: &mut Command) -> std::process::Output {
    run_within_limit(command, LIMIT).unwrap_or_else(|problem| panic!("{problem}"))
}

/// Run `command` in a process group of its own, and wait for its end and for the end of its
/// output, both within `limit`. Past the limit, the whole group is
/// killed and the child reaped: a child that ended while a process that it started still holds its
/// output is caught too.
fn run_within_limit(
    command: &mut Command,
    limit: Duration,
) -> Result<std::process::Output, String> {
    use std::os::unix::process::CommandExt as _;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|error| format!("{command:?} did not start: {error}"))?;
    let group = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| format!("{command:?} has no process id"))?;
    // Kill the whole group directly, and say where that fails.
    let kill_group = || {
        rustix::process::kill_process_group(group, rustix::process::Signal::KILL)
            .map_err(|error| format!("killing the group of {command:?}: {error}"))
    };
    let pipe = |reader: Option<Box<dyn std::io::Read + Send>>| {
        let (done, read) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut reader) = reader {
                let _ = reader.read_to_end(&mut bytes);
            }
            let _ = done.send(bytes);
        });
        read
    };
    let stdout = pipe(
        child
            .stdout
            .take()
            .map(|out| Box::new(out) as Box<dyn std::io::Read + Send>),
    );
    let stderr = pipe(
        child
            .stderr
            .take()
            .map(|err| Box::new(err) as Box<dyn std::io::Read + Send>),
    );
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            break status;
        }
        if began.elapsed() >= limit {
            kill_group()?;
            reap(&mut child, REAP)?;
            return Err(format!(
                "{command:?} did not end within {limit:?}, and was killed"
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = |read: std::sync::mpsc::Receiver<Vec<u8>>| {
        read.recv_timeout(limit.saturating_sub(began.elapsed()))
            .map_err(|_| match kill_group() {
                Ok(()) => format!(
                    "{command:?} ended, and a process that it started held its output past \
                     {limit:?}, so the group was killed"
                ),
                Err(problem) => problem,
            })
    };
    let stdout = output(stdout)?;
    let stderr = output(stderr)?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// How long the reap of a killed child may take.
const REAP: Duration = Duration::from_secs(10);

/// Reap `child`, which was killed, within `limit`.
fn reap(child: &mut Child, limit: Duration) -> Result<(), String> {
    let began = Instant::now();
    while began.elapsed() < limit {
        if child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("a killed child was not reaped within {limit:?}"))
}

/// Whether the process `pid` has ended: it is gone, or a zombie that waits for its parent.
fn ended(pid: &str) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
    }
}

/// A child that ends while a process that it started holds its output does not hold the test: the
/// wait for the output ends at the limit, with the cause, and the group is killed, the descendant
/// among it. The control: a child that ends with its output closed answers. Break: join the readers
/// of the pipes with no deadline.
#[test]
fn a_command_whose_output_outlives_it_ends_at_the_limit() {
    let dir = tempfile::tempdir().expect("a directory");
    let pid_file = dir.path().join("pid");
    let began = Instant::now();
    let held = run_within_limit(
        Command::new("sh")
            .args(["-c", "sleep 30 & echo $! > \"$1\"; echo started", "sh"])
            .arg(&pid_file),
        Duration::from_secs(1),
    );
    let problem = held.expect_err("the output stayed open");
    assert!(problem.contains("held its output"), "{problem}");
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "{:?}",
        began.elapsed()
    );
    // The process that held the output is killed with its group.
    let pid = std::fs::read_to_string(&pid_file).expect("the pid of the descendant");
    let pid = pid.trim();
    let killed = Instant::now();
    while !ended(pid) {
        assert!(killed.elapsed() < REAP, "the descendant {pid} still runs");
        std::thread::sleep(Duration::from_millis(20));
    }
    let done = run_within_limit(
        Command::new("sh").args(["-c", "echo done"]),
        Duration::from_secs(10),
    )
    .expect("a command that ends");
    assert_eq!(String::from_utf8_lossy(&done.stdout).trim(), "done");
}

/// The file system of `path`, as `stat -f` names it.
fn file_system(path: &Path) -> String {
    let named = run_within(Command::new("stat").args(["-f", "-c", "%T"]).arg(path));
    String::from_utf8_lossy(&named.stdout).trim().to_owned()
}

/// The directory that `variable` names, or the panic of a test that needs it.
fn mount_of(variable: &str) -> PathBuf {
    PathBuf::from(
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("this test needs {variable}: see the head of this file")),
    )
}

/// 1826 days of counts need 571 MiB, so this room fits the default, and no check of the counts
/// comes before the check of the mount.
const FITTING: &str = "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 571\n";

/// A runtime root on the disk: DNS answers, and the health names memory as asked, no effective
/// place, and `off` with `not_memory`. Break: let a refused place stop the start.
#[test]
fn a_runtime_root_on_a_disk_turns_telemetry_off_and_dns_answers() {
    // `/var/tmp` survives a reboot, so it is on a disk, and its path is short enough for the
    // socket.
    let disk = PathBuf::from("/var/tmp");
    assert_ne!(
        file_system(&disk),
        "tmpfs",
        "/var/tmp must be on a disk for this test"
    );
    let roots = Roots::under("memory-on-disk", &disk);
    let (server, listen) = roots.start(FITTING, "");
    assert_eq!(ask(&listen), 3);
    let telemetry = roots.wait_for_log("off");
    assert_eq!(
        telemetry["requested"],
        serde_json::json!({"storage": "memory", "memory_mib": 571})
    );
    assert_eq!(telemetry["off"]["reason"], "not_memory", "{telemetry}");
    assert!(telemetry.get("effective").is_none(), "{telemetry}");
    // The line goes through the thread of the log, so it can come after the health.
    roots.wait("the line of a start that turns telemetry off", || {
        roots.log().contains("telemetry is off at this start")
    });
    assert_eq!(ask(&listen), 3, "DNS still answers");
    drop(server);
}

/// The lines of the warning of a `node.toml` that holds a room under the least, in `log`.
fn small_room_warnings(log: &str) -> usize {
    log.lines()
        .filter(|line| line.contains("under the least of 128 MiB that a change takes"))
        .count()
}

/// A stored `node.toml` that holds 64 MiB, under the least of 128 MiB that a change takes, on the
/// disk: the server starts, warns of the room once in its log, the query log is ready and DNS
/// answers. The room does nothing on the disk. Break: refuse the room at the load of `node.toml`.
#[test]
fn a_small_room_on_the_disk_loads_with_a_warning_and_dns_answers() {
    let roots = Roots::under("disk-small-room", &std::env::temp_dir());
    let (server, listen) = roots.start("telemetry_memory_mib = 64\n", "");
    assert_eq!(ask(&listen), 3);
    let telemetry = roots.wait_for_log("ready");
    assert_eq!(telemetry["requested"]["storage"], "disk", "{telemetry}");
    assert_eq!(telemetry["requested"]["memory_mib"], 64, "{telemetry}");
    assert!(telemetry.get("off").is_none(), "{telemetry}");
    let log = roots.log();
    assert_eq!(small_room_warnings(&log), 1, "{log}");
    assert!(
        log.lines().any(
            |line| line.contains("telemetry_memory_mib is 64 MiB, under the least")
                && line.contains("setting=\"telemetry_memory_mib\"")
        ),
        "{log}"
    );
    assert_eq!(ask(&listen), 3, "DNS still answers");
    drop(server);
}

/// The same stored room of 64 MiB in memory: the start turns telemetry off with `below_least`
/// and the figures of its text, before any check of the mount, warns of the room in its log, and
/// DNS answers. The counts of the statistics no longer judge the room of the tree. The default
/// room of 256 MiB passes that check. Break: map the room to `unopenable`.
#[test]
fn a_small_room_in_memory_turns_telemetry_off_and_dns_answers() {
    let roots = Roots::under("memory-small-room", &std::env::temp_dir());
    let (server, listen) = roots.start(
        "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 64\n",
        "",
    );
    assert_eq!(ask(&listen), 3);
    let telemetry = roots.wait_for_log("off");
    assert_eq!(telemetry["off"]["reason"], "below_least", "{telemetry}");
    let problem = telemetry["off"]["problem"].as_str().unwrap_or_default();
    assert!(
        problem.contains("128 MiB or more, and it has 64 MiB"),
        "{telemetry}"
    );
    assert!(telemetry["off"].get("unfit").is_none(), "{telemetry}");
    let log = roots.log();
    assert_eq!(small_room_warnings(&log), 1, "{log}");
    assert_eq!(ask(&listen), 3, "DNS still answers");
    drop(server);
}

/// The names that wait for a restart in a JSON answer, empty where the field is absent.
fn waiting(body: &str) -> Vec<String> {
    let read: serde_json::Value = serde_json::from_str(body).expect("JSON");
    read.get("waits_for_restart")
        .and_then(serde_json::Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Through the binary: a server whose log started with 7 days takes a save of 8 days, and the
/// answer of the save and `GET /api/info` name `retention_days` as waiting for a restart. After a
/// restart from the same roots, the start hands the store the 8 days of the saved revision, and
/// nothing waits: a dry run of the 8 days names nothing either. Break: leave out the call that
/// serves the retention of the start in `read_running`.
#[test]
fn a_change_of_the_retention_waits_for_a_restart_and_the_restart_runs_it() {
    let roots = Roots::under("retention-restart", &std::env::temp_dir());
    let (server, listen) = roots.start("", "retention_days = 7\n");
    roots.wait_for_log("ready");
    let (cookie, csrf) = roots.log_in();
    let (status, body) = roots.request_with(
        "PATCH /api/server",
        &cookie,
        &csrf,
        r#"{"retention_days": 8}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(waiting(&body), ["retention_days"], "the save: {body}");
    let (status, body) = roots.request("GET /api/info", &cookie, "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(waiting(&body), ["retention_days"], "the info: {body}");
    assert_eq!(ask(&listen), 3);
    drop(server);

    let (server, listen) = roots.start("", "");
    roots.wait_for_log("ready");
    let (cookie, csrf) = roots.log_in();
    let (status, body) = roots.request("GET /api/info", &cookie, "");
    assert_eq!(status, 200, "{body}");
    assert!(
        waiting(&body).is_empty(),
        "the info after the restart: {body}"
    );
    let (status, body) = roots.request_with(
        "POST /api/server/check",
        &cookie,
        &csrf,
        r#"{"retention_days": 8}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        waiting(&body).is_empty(),
        "a dry run after the restart: {body}"
    );
    let (status, body) = roots.request_with(
        "POST /api/server/check",
        &cookie,
        &csrf,
        r#"{"retention_days": 7}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        waiting(&body),
        ["retention_days"],
        "7 days now wait: {body}"
    );
    assert_eq!(ask(&listen), 3);
    drop(server);
}

/// A `telemetry.place` that does not read, in memory: DNS answers, telemetry is off with
/// `place_unread`, the old copy is not known, and the file stays byte for byte.
/// Break: report the old copy on the disk alone.
#[test]
fn a_place_file_that_does_not_read_turns_telemetry_off_and_dns_answers() {
    let roots = Roots::under("memory-place-unread", &std::env::temp_dir());
    std::fs::create_dir_all(roots.state()).expect("the state root");
    let place = roots.state().join("telemetry.place");
    std::fs::write(&place, b"version = 1\nroot = \"run").expect("a damaged place");
    let (server, listen) = roots.start(FITTING, "");
    assert_eq!(ask(&listen), 3);
    let telemetry = roots.wait_for_log("off");
    assert_eq!(telemetry["off"]["reason"], "place_unread", "{telemetry}");
    assert_eq!(telemetry["old_copy"]["state"], "unknown", "{telemetry}");
    assert_eq!(
        std::fs::read(&place).expect("the file"),
        b"version = 1\nroot = \"run"
    );
    assert_eq!(ask(&listen), 3, "DNS still answers");
    drop(server);
}

/// On ramfs, which has no size: telemetry is off with `ramfs`, and DNS answers.
#[test]
#[ignore = "needs TADORU_TEST_RAMFS, a writable directory on ramfs"]
fn a_runtime_root_on_ramfs_turns_telemetry_off_and_dns_answers() {
    let ramfs = mount_of("TADORU_TEST_RAMFS");
    assert_eq!(file_system(&ramfs), "ramfs", "{}", ramfs.display());
    let roots = Roots::under("memory-ramfs", &ramfs);
    let (server, listen) = roots.start(FITTING, "");
    assert_eq!(ask(&listen), 3);
    let telemetry = roots.wait_for_log("off");
    assert_eq!(telemetry["off"]["reason"], "ramfs", "{telemetry}");
    assert_eq!(ask(&listen), 3);
    drop(server);
}

/// A tmpfs with less room than 571 MiB: telemetry is off with `no_room`, and DNS answers.
#[test]
#[ignore = "needs TADORU_TEST_SMALL_TMPFS, a writable directory on a tmpfs of 128 to 192 MiB"]
fn a_tmpfs_with_too_little_room_turns_telemetry_off_and_dns_answers() {
    let small = mount_of("TADORU_TEST_SMALL_TMPFS");
    assert_eq!(file_system(&small), "tmpfs", "{}", small.display());
    let roots = Roots::under("memory-no-room", &small);
    let (server, listen) = roots.start(FITTING, "");
    assert_eq!(ask(&listen), 3);
    let telemetry = roots.wait_for_log("off");
    assert_eq!(telemetry["off"]["reason"], "no_room", "{telemetry}");
    assert_eq!(ask(&listen), 3);
    drop(server);
}

/// A log in memory at `ready`, with the least room of 128 MiB, on a small tmpfs of its own, which a
/// file of the test then fills: the log is `full` with the reason `log_room`, and DNS answers. Once
/// the file goes, the log writes again. The open segment holds the room that its open gave it, so
/// the client asks for names of about 250 octets that compress little, with no rate limit, until
/// the rows pass that room and a write meets the full mount. That segment then takes its head in
/// its own file, so no segment file stands empty. Breaks: the head that found no room is
/// `Broken`, and the writes stop; a new file at each try, and the first stands empty.
#[test]
#[ignore = "needs TADORU_TEST_SMALL_TMPFS, a writable directory on a tmpfs of 128 to 192 MiB"]
fn dns_answers_while_the_store_in_memory_is_full() {
    let small = mount_of("TADORU_TEST_SMALL_TMPFS");
    assert_eq!(file_system(&small), "tmpfs", "{}", small.display());
    let roots = Roots::under("memory-full", &small);
    // No rate limit for the client of the test, which asks many names quickly.
    let (server, listen) = roots.start(
        "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n\
         rate_bypass = [\"127.0.0.1/32\"]\n",
        "stats_retention_days = 30\n",
    );
    assert_eq!(ask(&listen), 3);
    let telemetry = roots.wait_for_log("ready");
    assert_eq!(telemetry["effective"]["storage"], "memory", "{telemetry}");
    assert_eq!(telemetry["effective"]["memory_mib"], 128, "{telemetry}");

    // Fill the tmpfs to its end, beside the store, in blocks of 1 MiB.
    let filler = roots.runtime.join("filler");
    {
        let mut file = std::fs::File::create(&filler).expect("the filler");
        let block = vec![0u8; 1 << 20];
        while file.write_all(&block).is_ok() {}
    }
    let mut full = serde_json::Value::Null;
    let mut n = 0_u32;
    roots.wait("the store full", || {
        for _ in 0..500 {
            let id = u16::try_from(n % 60_000).expect("an id");
            let _ = ask_within(&listen, id, &scattered(n), Duration::from_secs(1));
            n += 1;
        }
        full = roots.telemetry()["full"].clone();
        !full.is_null()
    });
    // A write of the log that finds no room on the mount refuses its input for room.
    assert_eq!(full["reason"], "log_room", "{full}");
    assert_eq!(ask(&listen), 3, "DNS answers while the store is full");

    std::fs::remove_file(&filler).expect("the filler goes");
    roots.wait("the store writes again", || {
        let _ = ask(&listen);
        roots.telemetry().get("full").is_none()
    });
    // The segment whose head waited for room took its head in its own file: no segment file of
    // the tree stands empty, as one would that a later file took the place of.
    let mut folders = vec![roots.runtime.clone()];
    let mut segments = 0;
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder of the runtime root") {
            let entry = entry.expect("an entry");
            let path = entry.path();
            let kind = entry.file_type().expect("a type");
            if kind.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "seg") {
                segments += 1;
                let length = entry.metadata().expect("its metadata").len();
                assert!(length > 0, "{} stands empty", path.display());
            }
        }
    }
    assert!(segments >= 2, "the log rolled to no new segment");
    drop(server);
}

/// A name of about 250 octets under `test.`, which the server answers itself (RFC 6761), whose
/// labels of letters and digits come from a generator seeded by `n`, so that the rows of many of
/// them compress little.
fn scattered(n: u32) -> String {
    const SIGNS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut state = u64::from(n).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut label = || {
        (0..60)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                char::from(SIGNS[usize::try_from(state % 36).expect("an index")])
            })
            .collect::<String>()
    };
    format!("{}.{}.{}.{}.test.", label(), label(), label(), label())
}

/// Ask for `name` once, and wait for its answer until `deadline`: the code, or `None`.
fn ask_within(listen: &str, id: u16, name: &str, deadline: Duration) -> Option<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("a read timeout");
    let query = query(id, name);
    socket.send_to(&query, listen).expect("the query goes out");
    let began = Instant::now();
    let mut reply = [0u8; 512];
    while began.elapsed() < deadline {
        if let Ok((read, _)) = socket.recv_from(&mut reply)
            && read >= 12
            && reply[..2] == query[..2]
        {
            return Some(reply[3] & 0x0f);
        }
    }
    None
}

/// The largest read of the API: a page of 1000 rows that a part of a name filters and the duration
/// sorts, which reads every row.
const LARGEST: &str = "GET /api/queries?limit=1000&sort=duration&order=asc&name_contains=xxxx";

/// DNS answers, each query within 2 s, while the largest read of the API runs on a store in memory,
/// again and again: a page of 1000 rows that a part of a name filters and the duration sorts, which
/// reads every row. At least one answer comes while a read runs. Break: a read that holds the path
/// of DNS, and an answer misses its deadline.
#[test]
#[ignore = "needs TADORU_TEST_TMPFS, a writable directory on a tmpfs with 256 MiB free"]
fn dns_answers_while_the_largest_read_runs_on_a_store_in_memory() {
    let tmpfs = mount_of("TADORU_TEST_TMPFS");
    assert_eq!(file_system(&tmpfs), "tmpfs", "{}", tmpfs.display());
    let roots = Roots::under("memory-read", &tmpfs);
    // No rate limit for the client of the test, which asks many names quickly.
    let (server, listen) = roots.start(
        "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\nrate_bypass = [\"127.0.0.1/32\"]\n",
        "stats_retention_days = 30\n",
    );
    roots.wait_for_log("ready");
    // Names of about 200 octets under `test.`, which the server answers itself (RFC 6761).
    let long = |n: u32| {
        let label = format!("{n:08}{}", "x".repeat(42));
        format!("{label}.{label}.{label}.{label}.test.")
    };
    for n in 0..5_000 {
        let id = u16::try_from(n % 60_000).expect("an id");
        let _ = ask_within(&listen, id, &long(n), Duration::from_secs(2));
    }
    let (cookie, _) = roots.log_in();
    roots.wait("the rows", || {
        let (_, body) = roots.request("GET /api/queries?limit=1", &cookie, "");
        body.contains(&long(4_999))
    });

    let reading = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (read_done, reads) = std::sync::mpsc::channel();
    let reader = {
        let reading = std::sync::Arc::clone(&reading);
        let socket = roots.runtime.join("api.sock");
        let cookie = cookie.clone();
        std::thread::spawn(move || {
            let mut spans = Vec::new();
            while reading.load(std::sync::atomic::Ordering::Relaxed) {
                let began = Instant::now();
                let answer = exchange(
                    &socket,
                    format!("{LARGEST} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\r\n"),
                );
                let said = match answer {
                    Ok(answer) => answer.chars().take(400).collect::<String>(),
                    Err(error) => error.to_string(),
                };
                spans.push((began, Instant::now(), said));
            }
            let _ = read_done.send(spans);
        })
    };
    let mut answered = Vec::new();
    let began = Instant::now();
    let mut id = 0x5000u16;
    while began.elapsed() < Duration::from_secs(5) {
        id = id.wrapping_add(1);
        let code = ask_within(&listen, id, "test.", Duration::from_secs(2));
        assert_eq!(code, Some(3), "an answer within 2 s while the reads run");
        answered.push(Instant::now());
        std::thread::sleep(Duration::from_millis(50));
    }
    reading.store(false, std::sync::atomic::Ordering::Relaxed);
    let spans = reads.recv_timeout(LIMIT).expect("the reads end");
    let _ = reader.join();
    for (_, _, said) in &spans {
        assert!(
            said.starts_with("HTTP/1.0 200"),
            "a read that did not answer 200: {said}"
        );
    }
    let overlapped = answered
        .iter()
        .filter(|at| spans.iter().any(|(from, to, _)| from <= *at && *at <= to))
        .count();
    assert!(
        overlapped > 0,
        "no answer came while a read ran: {} reads",
        spans.len()
    );
    drop(server);
}

/// Through the binary: a log in memory at `ready`, and a `PATCH /api/server` of
/// `stats_retention_days` to 1,826 days. The change is taken, and the log stays `ready` with DNS
/// answering: the days of the counts no longer judge the room of a log in memory, and a change of
/// them applies at the next start, as the line of each start names the days that run. A restart
/// then runs the log in memory with the new days. Breaks: judge the counts against the room
/// again, and the log turns off with `unfit`; start with the days of before, and the restart
/// names 30 days.
#[test]
#[ignore = "needs TADORU_TEST_TMPFS, a writable directory on a tmpfs with 256 MiB free"]
fn a_change_of_the_days_in_memory_applies_at_the_next_start() {
    let tmpfs = mount_of("TADORU_TEST_TMPFS");
    assert_eq!(file_system(&tmpfs), "tmpfs", "{}", tmpfs.display());
    let roots = Roots::under("memory-days", &tmpfs);
    let memory = "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n";
    let (server, listen) = roots.start(memory, "stats_retention_days = 30\n");
    roots.wait_for_log("ready");
    // The line of the start names the policy that runs.
    roots.wait("the policy of the start", || {
        roots.log().contains("stats_days=30")
    });
    let (cookie, csrf) = roots.log_in();
    let (status, body) = roots.request_with(
        "PATCH /api/server",
        &cookie,
        &csrf,
        r#"{"stats_retention_days": 1826}"#,
    );
    assert_eq!(status, 200, "{body}");
    // A few passes of the writer, which judged the room of a store in memory at each one.
    std::thread::sleep(Duration::from_secs(5));
    let telemetry = roots.telemetry();
    assert!(telemetry.get("off").is_none(), "{telemetry}");
    assert_eq!(telemetry["effective"]["storage"], "memory", "{telemetry}");
    assert_eq!(ask(&listen), 3);
    drop(server);

    assert!(
        !roots.log().contains("stats_days=1826"),
        "the change applied before a restart:\n{}",
        roots.log()
    );
    // The `server.toml` that the change wrote.
    let (server, listen) = roots.start(memory, "");
    let telemetry = roots.wait_for_log("ready");
    roots.wait("the policy of the restart", || {
        roots.log().contains("stats_days=1826")
    });
    assert_eq!(telemetry["effective"]["storage"], "memory", "{telemetry}");
    assert_eq!(ask(&listen), 3);
    drop(server);
}

/// A real server in memory records rows, and `tadoru backup --include-telemetry` beside it leaves
/// the query log out and says why.
#[test]
#[ignore = "needs TADORU_TEST_TMPFS, a writable directory on a tmpfs with 256 MiB free"]
fn a_backup_beside_a_server_in_memory_leaves_the_query_log_out() {
    let tmpfs = mount_of("TADORU_TEST_TMPFS");
    assert_eq!(file_system(&tmpfs), "tmpfs", "{}", tmpfs.display());
    let roots = Roots::under("memory-backup", &tmpfs);
    // The least room of a log in memory.
    let (server, listen) = roots.start(
        "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n",
        "stats_retention_days = 30\n",
    );
    assert_eq!(ask(&listen), 3);
    roots.wait_for_log("ready");
    let (cookie, _) = roots.log_in();
    roots.wait("the row of test.", || {
        let (status, body) = roots.request("GET /api/queries", &cookie, "");
        status == 200 && body.contains("\"test.\"")
    });
    let archive = roots.dir.join("backup.tadoru");
    let backed = run_within(
        Command::new(BINARY)
            .args(["backup", "--include-telemetry", "--output"])
            .arg(&archive)
            .arg("--passphrase-file")
            .arg(roots.dir.join("passphrase"))
            .arg("--data-dir")
            .arg(&roots.dir)
            .arg("--runtime-dir")
            .arg(&roots.runtime),
    );
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&backed.stdout),
        String::from_utf8_lossy(&backed.stderr)
    );
    assert!(backed.status.success(), "{said}");
    assert!(
        said.contains(
            "the query log is in memory, and a backup carries only a query log in the state root"
        ),
        "{said}"
    );
    assert!(archive.exists());
    assert_eq!(ask(&listen), 3, "DNS answers after the backup");
    drop(server);
}
