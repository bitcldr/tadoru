//! The packaged service keeps a query log in memory across a restart, and across a stop and a
//! start, through systemd (a check of a release). The unit keeps `/run/tadoru` from a stop to the
//! next start (`RuntimeDirectoryPreserve=yes`), and a reboot empties it.
//!
//! The test is `#[ignore]`, and it changes the service, so it runs only on a host that is there for
//! tests, such as a virtual machine. It refuses to
//! run, and changes nothing, unless all of these hold:
//!
//! - it runs as root, and `TADORU_TEST_SYSTEMD` names the DNS listener of the service;
//! - the file [`MARKER`], `/etc/tadoru-disposable-test-host`, is there. The operator makes it by
//!   hand on a host whose service can lose its data. It is outside the config root, so the server
//!   never reads it;
//! - `packaging/install.sh` installed the unit, the service runs, and no `bootstrap.toml` moves
//!   its roots;
//! - the query log runs on the disk, no store in memory is in `/run/tadoru`, and the store on the
//!   disk holds no counts.
//!
//! ```text
//! sudo packaging/install.sh --binary target/release/tadoru
//! sudo systemctl start tadoru
//! sudo touch /etc/tadoru-disposable-test-host
//! cargo test -p tadoru --test service_memory --no-run
//! sudo TADORU_TEST_SYSTEMD=127.0.0.1:5300 <the test binary that --no-run names> --ignored
//! ```
//!
//! What it changes: it stops the service, and applies two files with `tadoru config apply` as the
//! user of the service. `node.toml` asks for `telemetry_storage = "memory"`, and `server.toml` for
//! 30 days of counts, which fit the default room of 64 MiB. A stopped server leaves the write to
//! the command, and the command runs as the user of the service, so the files, the lock and the
//! generation stay that user's. No running server sees 30 days of counts on the
//! store on the disk, and that store holds no counts in any case. It makes a
//! viewer account with a name of its own, as that user.
//!
//! What it puts back, in this order: the account that it made, if it made one. Then it stops the
//! service, and goes on only once systemd says that the service is stopped. It applies the two
//! files that it found, the same way, and goes on only once both are back. It removes the store in
//! memory that the service made for the test, by the id of `telemetry.place`, and starts the
//! service. A step that fails stops the steps after it, and leaves the service
//! stopped. Where the test passes, each step must succeed, and the health must ask for the storage
//! of before the test. Where the test fails, the same steps run, and a failure
//! goes to standard error. Each command runs in a process group of its own, within [`LIMIT`]. Past
//! it, the whole group is killed, and no step of the put-back runs until the group is gone.

#![cfg(target_os = "linux")]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read, Write as _};
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use query_log::Root;
use query_log::place_file::{self, PlaceFile};

/// The binary that the unit runs.
const BINARY: &str = "/usr/bin/tadoru";

/// The roots that the binary compiles in for Linux, and that the unit allows.
const CONFIG_ROOT: &str = "/etc/tadoru";
const STATE_ROOT: &str = "/var/lib/tadoru";
const RUNTIME_ROOT: &str = "/run/tadoru";

/// The file that marks a host whose service can lose its data.
const MARKER: &str = "/etc/tadoru-disposable-test-host";

/// The name of the unit, and of the user of the service.
const UNIT: &str = "tadoru";

/// The outer limit of each wait and each command. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// How long the end of a killed process group may take.
const REAP: Duration = Duration::from_secs(10);

/// The longest one request over the API socket takes.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

const PASSWORD: &str = "a long enough passphrase";

/// Set where a command was killed and its process group was not seen to end: a command can still
/// hold the lock of the state root, so the put-back does not start.
static STRAY: AtomicBool = AtomicBool::new(false);

/// Whether the process group `group` has no process left.
fn group_gone(group: rustix::process::Pid) -> bool {
    matches!(
        rustix::process::test_kill_process_group(group),
        Err(rustix::io::Errno::SRCH)
    )
}

/// Kill the process group `group`, and wait for it to end, within [`REAP`].
fn end_group(group: rustix::process::Pid) -> Result<(), String> {
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    let began = Instant::now();
    while began.elapsed() < REAP {
        if group_gone(group) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    STRAY.store(true, Ordering::SeqCst);
    Err(format!(
        "the process group {} did not end within {REAP:?}",
        group.as_raw_nonzero()
    ))
}

/// Run `command` in a process group of its own, and wait for its end, for the end of its output and
/// for the end of its group, all within [`LIMIT`]. Past the limit, the whole group is killed, and
/// the answer is an error once the group is gone, or [`STRAY`] where it does not go.
fn run_within(command: &mut Command) -> Result<std::process::Output, String> {
    let shown = format!("{command:?}");
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|error| format!("{shown} did not start: {error}"))?;
    let group = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| format!("{shown} has no process id"))?;
    let pipe = |reader: Option<Box<dyn Read + Send>>| {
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
            .map(|out| Box::new(out) as Box<dyn Read + Send>),
    );
    let stderr = pipe(
        child
            .stderr
            .take()
            .map(|err| Box::new(err) as Box<dyn Read + Send>),
    );
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("{shown}: {error}"))?
        {
            break status;
        }
        if began.elapsed() >= LIMIT {
            end_group(group)?;
            let _ = child.wait();
            return Err(format!(
                "{shown} did not end within {LIMIT:?}, and was killed"
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = |read: std::sync::mpsc::Receiver<Vec<u8>>| {
        read.recv_timeout(LIMIT.saturating_sub(began.elapsed()))
            .map_err(|_| format!("{shown} ended, and its group held its output past {LIMIT:?}"))
    };
    let (stdout, stderr) = match (output(stdout), output(stderr)) {
        (Ok(stdout), Ok(stderr)) => (stdout, stderr),
        (Err(problem), _) | (_, Err(problem)) => {
            end_group(group)?;
            return Err(problem);
        }
    };
    // A process that the command started and left behind is part of the command.
    if !group_gone(group) {
        end_group(group)?;
        return Err(format!("{shown} ended, and left its group running"));
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Run `command`, and give its output where it fails.
fn succeeded(command: &mut Command) -> Result<String, String> {
    let output = run_within(command)?;
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    match output.status.success() {
        true => Ok(said),
        false => Err(format!("{command:?}: {said}")),
    }
}

/// Run `command`, and fail the test with its output where it fails.
fn run_ok(command: &mut Command) -> String {
    succeeded(command).unwrap_or_else(|problem| panic!("{problem}"))
}

/// A command of the binary as the user of the service. `setpriv` runs the binary in its own place,
/// with no child and no session of its own, so the process group of the command holds it.
fn as_service() -> Command {
    let mut command = Command::new("setpriv");
    command.args([
        "--reuid",
        UNIT,
        "--regid",
        UNIT,
        "--init-groups",
        "--",
        BINARY,
    ]);
    command
}

fn systemctl(verb: &str) -> Result<String, String> {
    succeeded(Command::new("systemctl").args([verb, UNIT]))
}

/// One property of the unit, as `systemctl show` gives it.
fn property(name: &str) -> Result<String, String> {
    succeeded(Command::new("systemctl").args(["show", "-p", name, "--value", UNIT]))
        .map(|value| value.trim().to_owned())
}

/// Stop the service, and confirm that systemd holds it stopped, with no process.
fn stop() -> Result<(), String> {
    systemctl("stop")?;
    let state = property("ActiveState")?;
    let pid = property("MainPID")?;
    match (state.as_str(), pid.as_str()) {
        ("inactive" | "failed", "0") => Ok(()),
        _ => Err(format!(
            "the service is {state} with the process {pid} after a stop"
        )),
    }
}

/// The last lines of the journal of the unit, for a failure.
fn journal() -> String {
    run_within(Command::new("journalctl").args(["-u", UNIT, "--no-pager", "-n", "50"]))
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_else(|problem| problem)
}

/// Wait until `done`, up to [`LIMIT`].
fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(
            began.elapsed() < LIMIT,
            "no {what} in {LIMIT:?}:\n{}",
            journal()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Send `request` over the socket of the service, and read the answer to its end, before one
/// deadline.
fn exchange(request: String) -> std::io::Result<String> {
    let socket = Path::new(RUNTIME_ROOT).join("api.sock");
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

/// One request: the status, the head and the body, or `None` where the socket does not answer.
fn request(line: &str, cookie: &str, body: &str) -> Option<(u16, String, String)> {
    let answer = exchange(format!(
        "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    ))
    .ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, head.to_owned(), body.to_owned()))
}

/// Wait until the health on the socket says that the query log is ready, and give the health.
fn wait_ready() -> serde_json::Value {
    let mut health = serde_json::Value::Null;
    wait("query log ready", || {
        let Some((200, _, body)) = request("GET /api/health", "", "") else {
            return false;
        };
        health = serde_json::from_str(&body).unwrap_or_default();
        health["query_log"] == "ready" && health["telemetry"]["effective"].is_object()
    });
    health
}

/// Wait until the health says that the query log is ready in memory, and give the field
/// `telemetry`.
fn wait_ready_in_memory() -> serde_json::Value {
    let mut telemetry = serde_json::Value::Null;
    wait("query log ready in memory", || {
        let Some((200, _, body)) = request("GET /api/health", "", "") else {
            return false;
        };
        let health: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        telemetry = health["telemetry"].clone();
        health["query_log"] == "ready" && telemetry["effective"]["storage"] == "memory"
    });
    telemetry
}

/// Log `user` in, and give the cookie of its session.
fn log_in(user: &str) -> String {
    let (status, head, body) = request(
        "POST /api/session",
        "",
        &format!(r#"{{"user":"{user}","password":"{PASSWORD}"}}"#),
    )
    .expect("the socket answers a login");
    assert_eq!(status, 200, "{body}");
    head.lines()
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
        .expect("a session cookie")
}

/// Whether the query log holds a row of `name`.
fn logged(cookie: &str, name: &str) -> bool {
    matches!(
        request(&format!("GET /api/queries?name={name}"), cookie, ""),
        Some((200, _, body)) if body.contains(&format!("\"{name}\""))
    )
}

/// Ask for `name`, type A, until an answer with the ID of the query comes, up to [`LIMIT`]. A name
/// under `test.` is answered NXDOMAIN by the server itself (RFC 6761), with no upstream.
fn ask(listen: &str, name: &str) {
    let mut query = 0x5a20u16.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        query.push(u8::try_from(label.len()).expect("a label"));
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let began = Instant::now();
    while began.elapsed() < LIMIT {
        socket.send_to(&query, listen).expect("the query goes out");
        let mut reply = [0u8; 512];
        if let Ok((read, _)) = socket.recv_from(&mut reply)
            && read >= 12
            && reply[..2] == query[..2]
        {
            return;
        }
    }
    panic!("no answer to {name} from {listen} in {LIMIT:?}");
}

/// The directories of a store in memory in the runtime root, or why they cannot be listed.
fn stores_in_memory() -> Result<Vec<PathBuf>, String> {
    let entries =
        std::fs::read_dir(RUNTIME_ROOT).map_err(|error| format!("{RUNTIME_ROOT}: {error}"))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{RUNTIME_ROOT}: {error}"))?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("telemetry-")
        {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// The directory of the store that `telemetry.place` names, with its root.
///
/// `old` is the root where the record may keep the cleanup of an old place. The server never
/// deletes the store that it leaves, so a change from the disk to memory keeps the store of the
/// state root as a cleanup. Any other cleanup fails.
fn recorded_store(old: Option<Root>) -> Result<(Root, PathBuf), String> {
    match place_file::read(Path::new(STATE_ROOT)) {
        PlaceFile::Missing => Ok((Root::State, PathBuf::from(STATE_ROOT))),
        PlaceFile::Read(recorded)
            if recorded
                .cleanup
                .as_ref()
                .is_some_and(|cleanup| Some(cleanup.place.root()) != old) =>
        {
            Err(format!(
                "telemetry.place holds the cleanup of an old place: {recorded:?}"
            ))
        }
        PlaceFile::Read(recorded) => Ok((
            recorded.place.root(),
            recorded
                .place
                .directory(Path::new(STATE_ROOT), Path::new(RUNTIME_ROOT)),
        )),
        PlaceFile::Unread(why) => Err(why.to_string()),
    }
}

/// The tables of counts of the store on the disk that hold a row. The service is stopped: the test
/// copies the store and its write-ahead log, and reads the copy, so it writes nothing beside the
/// store of the service.
fn counts_on_the_disk(scratch: &Scratch) -> Result<Vec<String>, String> {
    counts_in_state_root(Path::new(STATE_ROOT), &scratch.0)
}

/// The tables of counts that hold a row in the store of `state_root`, read from a copy in `scratch`.
///
/// A table of counts is a `stats_` table that is not bookkeeping. A store that was just made holds
/// the row of `stats_lists_pages` and the one of `stats_watermark`, with no count in them. The
/// exclusion list names the bookkeeping, and not the tables of counts, so that a migration that
/// adds a table of either kind fails safe: a new table of counts is seen, and a new bookkeeping
/// table makes the test refuse a fresh store until it is named here (the test of this function
/// says so).
fn counts_in_state_root(state_root: &Path, scratch: &Path) -> Result<Vec<String>, String> {
    let store = state_root.join("telemetry.sqlite");
    if !store.exists() {
        return Ok(Vec::new());
    }
    let copy = scratch.join("telemetry.sqlite");
    std::fs::copy(&store, &copy).map_err(|error| format!("{}: {error}", store.display()))?;
    let wal = state_root.join("telemetry.sqlite-wal");
    if wal.exists() {
        std::fs::copy(&wal, scratch.join("telemetry.sqlite-wal"))
            .map_err(|error| format!("{}: {error}", wal.display()))?;
    }
    let read = || -> rusqlite::Result<Vec<String>> {
        let connection = rusqlite::Connection::open(&copy)?;
        let tables: Vec<String> = connection
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'stats\\_%' \
                 ESCAPE '\\' \
                 AND name NOT IN ('stats_watermark', 'stats_lists_pages')",
            )?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut held = Vec::new();
        for table in tables {
            let rows: bool = connection.query_row(
                &format!("SELECT EXISTS (SELECT 1 FROM \"{table}\")"),
                [],
                |row| row.get(0),
            )?;
            if rows {
                held.push(table);
            }
        }
        Ok(held)
    };
    read().map_err(|error| format!("the copy of {}: {error}", store.display()))
}

/// `text` with the lines that set `keys` taken out, and `lines` put first, before any table.
fn with_lines(text: &str, keys: &[&str], lines: &str) -> String {
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            !keys.iter().any(|key| {
                line.strip_prefix(key)
                    .is_some_and(|rest| rest.trim_start().starts_with('='))
            })
        })
        .collect();
    format!("{lines}{}\n", kept.join("\n"))
}

/// A directory of the test that the user of the service can read, with the files to apply and
/// the password.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("tadoru-service-memory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .expect("the mode of the scratch directory");
        Self(dir)
    }

    /// Write `text` as `name`, readable by the user of the service.
    fn file(&self, name: &str, text: &str) -> Result<PathBuf, String> {
        let path = self.0.join(name);
        std::fs::write(&path, text)
            .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)))
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(path)
    }

    /// `tadoru config apply` of `text` as the file `name`, as the user of the service, with the
    /// service stopped: the command writes the change itself, as that user.
    fn apply(&self, name: &str, text: &str) -> Result<(), String> {
        let path = self.file(name, text)?;
        succeeded(as_service().args(["config", "apply"]).arg(&path)).map(drop)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the test changed, put back when it ends, however it ends.
struct PutBack {
    scratch: Scratch,
    node: String,
    server: String,
    /// The account, once the test made it.
    account: Option<String>,
    /// The directory of the store in memory that the service made for the test, by the id of
    /// `telemetry.place`, once the test read it.
    store: Option<PathBuf>,
    /// Set by [`PutBack::finish`], which puts back on the path of a test that passes.
    done: bool,
}

impl PutBack {
    /// Put back each change, in order. A step that fails stops the steps after it, so a file is
    /// never applied to a service that runs, and the service never starts with one file back and
    /// the other not.
    fn restore(&self) -> Result<(), String> {
        if STRAY.load(Ordering::SeqCst) {
            return Err(
                "a command of the test may still run, so nothing was put back: the service is \
                 left as it is"
                    .to_owned(),
            );
        }
        if let Some(account) = &self.account {
            succeeded(as_service().args(["accounts", "remove", account]))?;
        }
        stop()?;
        // The node first: a revision of memory with the days that the test found can be one that
        // does not fit, and one on the disk always fits.
        self.scratch.apply("node.toml", &self.node)?;
        self.scratch.apply("server.toml", &self.server)?;
        if let Some(store) = &self.store {
            std::fs::remove_dir_all(store)
                .map_err(|error| format!("{}: {error}", store.display()))?;
        }
        systemctl("start").map(drop)
    }

    /// Put back on the path of a test that passes, where each step must succeed.
    fn finish(mut self) -> Result<(), String> {
        self.done = true;
        self.restore()
    }
}

impl Drop for PutBack {
    fn drop(&mut self) {
        // The path of a panic: put back what can be put back, and say where it failed.
        if !self.done
            && let Err(problem) = self.restore()
        {
            eprintln!("the test did not put the service back: {problem}");
        }
    }
}

/// Check, before any change, that this host is there for tests and that the test can lose
/// nothing. Gives the storage that the health asks for. The service is still running.
fn refuse_a_host_that_is_not_for_tests() -> serde_json::Value {
    assert!(
        Path::new(MARKER).is_file(),
        "this test runs only on a host marked as there for tests: {MARKER}, made by hand"
    );
    assert!(
        !Path::new(CONFIG_ROOT).join("bootstrap.toml").exists(),
        "this test reads the roots that the binary compiles in, and bootstrap.toml can move them"
    );
    let active = property("ActiveState").unwrap_or_else(|problem| panic!("{problem}"));
    assert_eq!(
        active, "active",
        "the packaged service runs before this test"
    );
    let health = wait_ready();
    let telemetry = &health["telemetry"];
    assert_eq!(
        (
            &telemetry["requested"]["storage"],
            &telemetry["effective"]["storage"]
        ),
        (&serde_json::json!("disk"), &serde_json::json!("disk")),
        "this test needs a query log on the disk: {telemetry}"
    );
    let stores = stores_in_memory().unwrap_or_else(|problem| panic!("{problem}"));
    assert!(
        stores.is_empty(),
        "this test needs no store in memory in {RUNTIME_ROOT}: {stores:?}"
    );
    let (root, _) = recorded_store(None).unwrap_or_else(|problem| panic!("{problem}"));
    assert_eq!(root, Root::State, "telemetry.place names the state root");
    telemetry["requested"]["storage"].clone()
}

/// The packaged service in memory mode keeps the query log across `systemctl restart`, and across
/// `systemctl stop` and `systemctl start`: a row of a query before each stays, the health does not
/// say that the store started empty, and a query after each is logged too. Break: take
/// `RuntimeDirectoryPreserve=yes` out of the unit, and the stop and start loses the row.
#[test]
#[ignore = "needs root, a host for tests and TADORU_TEST_SYSTEMD: see the head of this file"]
fn the_service_keeps_the_query_log_in_memory_across_a_restart_and_a_stop() {
    let listen = std::env::var("TADORU_TEST_SYSTEMD")
        .expect("this test needs TADORU_TEST_SYSTEMD, the DNS listener of the service");
    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this test runs as root"
    );
    let original = refuse_a_host_that_is_not_for_tests();
    let config = Path::new(CONFIG_ROOT);
    let scratch = Scratch::new();
    let node = std::fs::read_to_string(config.join("node.toml")).expect("node.toml");
    let server = std::fs::read_to_string(config.join("server.toml")).expect("server.toml");

    // The counts on the disk, read with the service stopped. Where it holds any, the test starts
    // the service again and refuses, with nothing else changed.
    stop().unwrap_or_else(|problem| panic!("{problem}"));
    let counts = counts_on_the_disk(&scratch);
    if !matches!(&counts, Ok(held) if held.is_empty()) {
        let started = systemctl("start");
        panic!(
            "this test needs a store on the disk with no counts, and it found {counts:?}. The \
             service started again: {started:?}"
        );
    }

    let mut put_back = PutBack {
        scratch,
        node,
        server,
        account: None,
        store: None,
        done: false,
    };
    // Memory mode, with counts that fit the default room, applied with the service stopped.
    // The counts first, so no revision asks for memory with counts that do not
    // fit it.
    put_back
        .scratch
        .apply(
            "server.toml",
            &with_lines(
                &put_back.server,
                &["stats_retention_days"],
                "stats_retention_days = 30\n",
            ),
        )
        .unwrap_or_else(|problem| panic!("{problem}"));
    put_back
        .scratch
        .apply(
            "node.toml",
            &with_lines(
                &put_back.node,
                &["telemetry_storage", "telemetry_memory_mib"],
                "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n",
            ),
        )
        .unwrap_or_else(|problem| panic!("{problem}"));
    // A name of this run alone. An account of that name that is there already makes the add fail,
    // so the test never takes an account that it did not make.
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    let tag = format!("{}-{seconds}", std::process::id());
    let user = format!("t20-{tag}");
    let password = put_back
        .scratch
        .file("password", PASSWORD)
        .unwrap_or_else(|problem| panic!("{problem}"));
    run_ok(
        as_service()
            .args([
                "accounts",
                "add",
                &user,
                "--role",
                "viewer",
                "--password-file",
            ])
            .arg(&password),
    );
    put_back.account = Some(user.clone());
    systemctl("start").unwrap_or_else(|problem| panic!("{problem}"));
    let telemetry = wait_ready_in_memory();
    assert_eq!(telemetry["requested"]["storage"], "memory", "{telemetry}");
    let (root, store) =
        recorded_store(Some(Root::State)).unwrap_or_else(|problem| panic!("{problem}"));
    assert_eq!(
        root,
        Root::Runtime,
        "telemetry.place names the runtime root"
    );
    put_back.store = Some(store.clone());

    // A row before the restart.
    let first = format!("t20-{tag}-before-restart.test.");
    ask(&listen, &first);
    let cookie = log_in(&user);
    wait("the row before the restart", || logged(&cookie, &first));

    let before = property("MainPID").unwrap_or_else(|problem| panic!("{problem}"));
    systemctl("restart").unwrap_or_else(|problem| panic!("{problem}"));
    let telemetry = wait_ready_in_memory();
    assert_ne!(
        property("MainPID").unwrap_or_else(|problem| panic!("{problem}")),
        before,
        "the restart made a new process"
    );
    assert!(telemetry.get("emptied").is_none(), "{telemetry}");
    let cookie = log_in(&user);
    assert!(
        logged(&cookie, &first),
        "the restart lost the row:\n{}",
        journal()
    );
    let second = format!("t20-{tag}-before-stop.test.");
    ask(&listen, &second);
    wait("the row before the stop", || logged(&cookie, &second));

    stop().unwrap_or_else(|problem| panic!("{problem}"));
    // The tree of the log in memory: its segments are in `log/`.
    assert!(
        store.join("log").is_dir(),
        "a stop kept the tree {} in {RUNTIME_ROOT}",
        store.display()
    );
    systemctl("start").unwrap_or_else(|problem| panic!("{problem}"));
    let telemetry = wait_ready_in_memory();
    assert!(telemetry.get("emptied").is_none(), "{telemetry}");
    let cookie = log_in(&user);
    assert!(
        logged(&cookie, &first) && logged(&cookie, &second),
        "the stop and the start lost a row:\n{}",
        journal()
    );
    let third = format!("t20-{tag}-after-start.test.");
    ask(&listen, &third);
    wait("the row after the start", || logged(&cookie, &third));
    put_back
        .finish()
        .unwrap_or_else(|problem| panic!("the test did not put the service back:\n{problem}"));
    let health = wait_ready();
    assert_eq!(
        health["telemetry"]["requested"]["storage"], original,
        "the health asks for the storage of before the test"
    );
    assert!(!store.exists(), "the store of the test went");
}

/// The precondition reads the counts, not the bookkeeping rows that a store is born with: a store
/// that `TelemetryStore::open` just made passes, and a store with one count row does not.
#[test]
fn a_fresh_store_holds_no_counts_and_a_store_with_a_count_does() {
    use query_log::{Retention, TelemetryStore};

    let root = tempfile::tempdir().expect("a state root");
    let scratch = tempfile::tempdir().expect("a scratch directory");
    drop(TelemetryStore::open(root.path(), Retention::default()).expect("a fresh store"));
    assert_eq!(
        counts_in_state_root(root.path(), scratch.path()),
        Ok(Vec::new()),
        "a fresh store holds only bookkeeping rows"
    );

    let store = rusqlite::Connection::open(root.path().join("telemetry.sqlite")).expect("store");
    store
        .execute(
            "INSERT INTO stats_clients (hour, client, queries, blocked) VALUES (1, 'a', 1, 0)",
            [],
        )
        .expect("one count row");
    drop(store);
    assert_eq!(
        counts_in_state_root(root.path(), scratch.path()),
        Ok(vec!["stats_clients".to_owned()])
    );
}
