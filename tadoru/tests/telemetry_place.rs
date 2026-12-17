//! `STATE_ROOT/telemetry.place` through the built binary, on the disk. No `node.toml` asks for
//! memory here, so the binary runs the store in the state root, and these tests read what it
//! records of that place.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The longest one request over the API socket takes, from its connect to the end of its answer.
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

impl Server {
    /// Stop the server as at SIGTERM, so the query log syncs what waits, and wait for its end up
    /// to [`LIMIT`].
    fn stop(mut self) {
        let sent = Command::new("kill")
            .arg("-TERM")
            .arg(self.process.id().to_string())
            .status()
            .expect("kill runs");
        assert!(sent.success(), "SIGTERM was not sent");
        let began = Instant::now();
        while self.process.try_wait().expect("a status").is_none() {
            assert!(
                began.elapsed() < LIMIT,
                "the server did not stop in {LIMIT:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The roots of one test.
struct Roots {
    dir: PathBuf,
    runtime: PathBuf,
}

impl Roots {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tadoru-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runtime = dir.join("run");
        std::fs::create_dir_all(dir.join("config")).expect("the config root can be made");
        std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
        let roots = Self { dir, runtime };
        state::testing::state_file(&roots.dir.join("state"))
            .expect("a state file that a start made");
        let passphrase = roots.dir.join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let added = Command::new(BINARY)
            .args([
                "accounts",
                "add",
                USER,
                "--role",
                "viewer",
                "--password-file",
            ])
            .arg(&passphrase)
            .arg("--data-dir")
            .arg(&roots.dir)
            .arg("--runtime-dir")
            .arg(&roots.runtime)
            .output()
            .expect("the command runs");
        assert!(added.status.success(), "{added:?}");
        roots
    }

    fn state(&self) -> PathBuf {
        self.dir.join("state")
    }

    fn place(&self) -> PathBuf {
        self.state().join("telemetry.place")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// Start the server and wait for its socket. Gives the server and the address of DNS.
    fn start(&self) -> (Server, String) {
        self.start_with(&[])
    }

    /// [`Roots::start`] with variables for the server, such as those of a gate.
    fn start_with(&self, variables: &[(&str, std::ffi::OsString)]) -> (Server, String) {
        self.start_in(None, variables)
    }

    /// [`Roots::start`] from the parent of the roots, with the two roots given as relative paths.
    fn start_relative(&self) -> (Server, String) {
        self.start_in(self.dir.parent(), &[])
    }

    /// Start the server, from `relative` with relative roots where it is given.
    fn start_in(
        &self,
        relative: Option<&Path>,
        variables: &[(&str, std::ffi::OsString)],
    ) -> (Server, String) {
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            self.dir.join("config").join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
        let log = std::fs::File::create(self.dir.join("server.log")).expect("the log can be made");
        let mut command = Command::new(BINARY);
        match relative {
            Some(from) => {
                let name = self.dir.file_name().expect("a name");
                command
                    .current_dir(from)
                    .arg("--data-dir")
                    .arg(name)
                    .arg("--runtime-dir")
                    .arg(Path::new(name).join("run"))
            }
            None => command
                .arg("--data-dir")
                .arg(&self.dir)
                .arg("--runtime-dir")
                .arg(&self.runtime),
        };
        command
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log);
        for (name, value) in variables {
            command.env(name, value);
        }
        let mut server = Server {
            process: command.spawn().expect("the server starts"),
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

    /// One request over the API socket, as HTTP/1.0, under one deadline: the status and the body.
    fn request(&self, line: &str, cookie: &str, body: &str) -> (u16, String, String) {
        let request = format!(
            "{line} HTTP/1.0\r\nHost: localhost\r\ncookie: {cookie}\r\n\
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
        (status, head.to_owned(), body.to_owned())
    }

    fn log_in(&self) -> String {
        let (status, head, body) = self.request(
            "POST /api/session",
            "",
            &format!(r#"{{"user":"{USER}","password":"{PASSWORD}"}}"#),
        );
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

    /// Wait for the row of `test.` in `GET /api/queries`.
    fn wait_for_the_row(&self) {
        let cookie = self.log_in();
        self.wait("row of test. in the query log", || {
            let (status, _, body) = self.request("GET /api/queries", &cookie, "");
            status == 200 && body.contains("\"test.\"")
        });
    }
}

impl Drop for Roots {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Send `request` over the socket, and read the answer to its end, before one deadline. The
/// exchange runs on a thread of its own, so a step that blocks counts against the deadline too.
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

/// Ask for `test.`, which the server answers NXDOMAIN itself (RFC 6761), until an answer with the
/// ID of the query comes, up to [`LIMIT`]. Gives the code of the answer.
fn ask(listen: &str) -> u8 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let query = [
        0x4a, 0x21, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1,
    ];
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
    panic!("no answer to test. from {listen} in {LIMIT:?}");
}

/// The id of a text of `telemetry.place`.
fn id_of(text: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix("id = \""))
        .and_then(|id| id.strip_suffix('"'))
        .expect("an id")
        .to_owned()
}

/// A first start writes the file for the state root, owner-only, and records a query. A restart
/// leaves the file as it is: the same inode and the same id. Break: write the file at each start.
#[test]
fn a_first_start_records_the_state_root_and_a_restart_keeps_it() {
    let roots = Roots::new("place-first");
    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait_for_the_row();
    let text = std::fs::read_to_string(roots.place()).expect("telemetry.place is written");
    assert!(text.contains("root = \"state\"\n"), "{text}");
    let state = std::fs::metadata(roots.state()).expect("the state root");
    assert!(text.contains(&format!(
        "device = {}\ninode = {}\n",
        state.dev(),
        state.ino()
    )));
    let file = std::fs::metadata(roots.place()).expect("the file");
    assert_eq!(file.permissions().mode() & 0o777, 0o600);
    drop(server);

    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait_for_the_row();
    let again = std::fs::metadata(roots.place()).expect("the file");
    assert_eq!(again.ino(), file.ino(), "the restart wrote the file again");
    assert_eq!(
        id_of(&std::fs::read_to_string(roots.place()).expect("the text")),
        id_of(&text)
    );
    drop(server);
}

/// An upgrade: a state root with a query log and no place file. The rows stay, and the file is
/// written for the state root. A `.new` that a crash left goes. The first server stops as at
/// SIGTERM, so its row is on the disk. Break: read a missing file as a place that is not known.
#[test]
fn an_upgrade_keeps_the_rows_and_writes_the_place() {
    let roots = Roots::new("place-upgrade");
    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait_for_the_row();
    server.stop();
    std::fs::remove_file(roots.place()).expect("the file goes, as before this build");
    std::fs::write(roots.state().join("telemetry.place.new"), b"half a wri")
        .expect("a .new that a crash left");

    let (server, _) = roots.start();
    roots.wait_for_the_row();
    let text = std::fs::read_to_string(roots.place()).expect("telemetry.place is written");
    assert!(text.contains("root = \"state\"\n"), "{text}");
    assert!(!roots.state().join("telemetry.place.new").exists());
    drop(server);
}

/// A damaged file: DNS answers, the query log records in the state root, the file stays byte for
/// byte, nothing is deleted, and the log has the warning. Break: write over a damaged file.
#[test]
fn a_damaged_place_deletes_nothing_and_the_log_runs_on_the_disk() {
    let roots = Roots::new("place-damaged");
    let damaged = b"version = 1\nroot = \"runtime\"\nid = \"0123";
    std::fs::create_dir_all(roots.state()).expect("the state root");
    std::fs::write(roots.place(), damaged).expect("a damaged file");
    let old = roots
        .runtime
        .join("telemetry-0123456789abcdef0123456789abcdef");
    std::fs::create_dir(&old).expect("an old directory");
    std::fs::write(old.join("telemetry.sqlite"), b"old rows").expect("an old store");

    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait_for_the_row();
    assert_eq!(std::fs::read(roots.place()).expect("the file"), damaged);
    assert_eq!(
        std::fs::read(old.join("telemetry.sqlite")).expect("the old store"),
        b"old rows"
    );
    assert!(roots.state().join("telemetry").is_dir());
    let log = roots.log();
    assert!(
        log.contains("telemetry.place does not read")
            && log.contains("telemetry-0123456789abcdef0123456789abcdef"),
        "{log}"
    );
    drop(server);
}

/// The device and the inode of the state root, which a record of a store in memory holds, so it is
/// bound to that state root.
fn state_root_identity(state_root: &Path) -> (u64, u64) {
    let metadata = std::fs::metadata(state_root).expect("the state root");
    (metadata.dev(), metadata.ino())
}

/// Plant the record of a store in memory that a change to the disk leaves: `telemetry-<id>` in the
/// runtime root with an old store in it, and `telemetry.place` that names it, with its identity and
/// the boot of this machine, as a start in memory writes it. No key of `node.toml` asks for memory
/// in these tests, so this stands for the start in memory. Gives the directory.
fn plant_a_store_in_memory(roots: &Roots) -> PathBuf {
    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait_for_the_row();
    drop(server);
    let text = std::fs::read_to_string(roots.place()).expect("telemetry.place is written");
    let id: query_log::StoreId = id_of(&text).parse().expect("an id");
    let old = roots.runtime.join(id.directory_name());
    std::fs::create_dir(&old).expect("the directory in memory");
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o700)).expect("its mode");
    std::fs::write(old.join("telemetry.sqlite"), b"old rows").expect("an old store");
    std::fs::write(old.join("telemetry.sqlite-wal"), b"old log").expect("its log");
    let directory = std::fs::metadata(&old).expect("the directory");
    query_log::place_file::write(
        &roots.state(),
        &query_log::place_file::Recorded {
            place: query_log::Place::new(query_log::Root::Runtime, id),
            identity: (directory.dev(), directory.ino()),
            boot: query_log::place_file::BootId::current(),
            runtime_root: None,
            state_root: Some(state_root_identity(&roots.state())),
            cleanup: None,
        },
    )
    .expect("the record of a store in memory");
    old
}

/// The bytes of each file of the old store, by name.
fn old_bytes(old: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<(String, Vec<u8>)> = std::fs::read_dir(old)
        .expect("the old directory")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("a file"),
            )
        })
        .collect();
    all.sort();
    all
}

/// A change from memory to the disk: the start opens the store on the disk,
/// keeps the old copy byte for byte, warns with its absolute directory and its files, as plain
/// values of the text log, and answers DNS. Once a person deletes the copy, the next start ends
/// the record with no warning. Break: end the record of a copy that is there.
#[test]
fn a_change_to_the_disk_reports_the_old_copy_and_keeps_it() {
    let roots = Roots::new("place-old-copy");
    let old = plant_a_store_in_memory(&roots);
    let kept = old_bytes(&old);

    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait_for_the_row();
    roots.wait("the warning of the old copy", || {
        roots
            .log()
            .contains("the old copy of the query log is still at its old place")
    });
    let log = roots.log();
    assert!(
        log.contains(&format!("directory={} ", old.display())),
        "{log}"
    );
    assert!(log.contains("telemetry.sqlite-wal ("), "{log}");
    assert!(!log.contains("rm "), "{log}");
    let text = std::fs::read_to_string(roots.place()).expect("the record");
    assert!(text.contains("root = \"state\"\n"), "{text}");
    assert!(text.contains("cleanup_root = \"runtime\"\n"), "{text}");
    drop(server);
    assert_eq!(old_bytes(&old), kept);

    std::fs::remove_dir_all(&old).expect("a person deletes the copy");
    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait_for_the_row();
    let text = std::fs::read_to_string(roots.place()).expect("the record");
    assert!(!text.contains("cleanup_root"), "{text}");
    assert!(
        !roots
            .log()
            .contains("the old copy of the query log is still at its old place")
    );
    drop(server);
}

/// A real crash right after the record of the place: the gate across processes holds the start
/// of the query log after the record of the change, and the test kills the server. The record holds the pending record, the
/// old copy is whole, and the next start reports it. Break: look before the record.
#[cfg(debug_assertions)]
#[test]
fn a_crash_after_the_record_of_a_change_reports_the_copy_at_the_next_start() {
    use query_log::gate;

    let roots = Roots::new("place-crash");
    let old = plant_a_store_in_memory(&roots);
    let kept = old_bytes(&old);
    let held = roots.dir.join("gate");
    std::fs::write(&held, b"").expect("the gate can be made");
    let mut asked = std::ffi::OsString::from("after-record:");
    asked.push(&held);
    let (server, _) = roots.start_with(&[
        (gate::VARIABLE, asked),
        (gate::ROOT, roots.state().into_os_string()),
    ]);
    roots.wait("the start at the gate", || {
        gate::reached_marker(&held).exists()
    });
    drop(server);
    let text = std::fs::read_to_string(roots.place()).expect("the record");
    assert!(text.contains("cleanup_root = \"runtime\"\n"), "{text}");
    assert!(
        !roots
            .log()
            .contains("the old copy of the query log is still at its old place")
    );
    assert_eq!(old_bytes(&old), kept);

    let (server, listen) = roots.start();
    assert_eq!(ask(&listen), 3);
    roots.wait("the warning of the old copy", || {
        roots
            .log()
            .contains("the old copy of the query log is still at its old place")
    });
    drop(server);
    assert_eq!(old_bytes(&old), kept);
}

/// A server started with relative roots reports the absolute directory of the old copy, so the
/// path names it from any working directory. Break: report the
/// path as the start was given it.
#[test]
fn a_relative_root_reports_an_absolute_directory() {
    let roots = Roots::new("place-relative");
    let old = plant_a_store_in_memory(&roots);
    let (server, listen) = roots.start_relative();
    assert_eq!(ask(&listen), 3);
    roots.wait("the warning of the old copy", || {
        roots
            .log()
            .contains("the old copy of the query log is still at its old place")
    });
    let log = roots.log();
    assert!(old.is_absolute());
    assert!(
        log.contains(&format!("directory={} ", old.display())),
        "{log}"
    );
    drop(server);
}

/// A start that takes the state root again as the place of the query log while `telemetry.place`
/// names the runtime root left its asides alone in the sweep, so an aside of a rewrite of the query
/// log there stops the start before the query log opens, and the line names it. The tree of the
/// first start stays as it was. With the aside gone, the same start runs (the control). Break: no
/// look for the asides, and the server starts beside one.
#[test]
fn an_aside_in_the_state_root_that_a_start_takes_again_stops_it() {
    let roots = Roots::new("aside-taken-back");
    let _old = plant_a_store_in_memory(&roots);
    let aside = roots
        .state()
        .join("telemetry.sqlite.rewrite-aside-1-2-3-0000");
    std::fs::write(&aside, b"a file that a rewrite held aside").expect("an aside");
    let store_files = |state: &Path| -> Vec<(String, Vec<u8>)> {
        let mut files = Vec::new();
        let mut walk = vec![state.join("telemetry")];
        while let Some(folder) = walk.pop() {
            for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
                let path = entry.path();
                match path.is_dir() {
                    true => walk.push(path),
                    false => files.push((
                        path.display().to_string(),
                        std::fs::read(&path).expect("a file of the tree"),
                    )),
                }
            }
        }
        files.sort();
        files
    };
    let kept = store_files(&roots.state());
    assert!(
        !kept.is_empty(),
        "the store of the first start is in the state root"
    );
    let listen = format!("127.0.0.1:{}", port());
    std::fs::write(
        roots.dir.join("config").join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(&roots.dir)
        .arg("--runtime-dir")
        .arg(&roots.runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the server starts");
    let began = Instant::now();
    let status = loop {
        if let Some(status) = process.try_wait().expect("a status") {
            break status;
        }
        if began.elapsed() > LIMIT {
            let _ = process.kill();
            panic!("the start did not stop in {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    process
        .stderr
        .take()
        .expect("standard error")
        .read_to_string(&mut said)
        .expect("standard error reads");
    assert!(!status.success(), "{said}");
    assert!(
        said.contains("telemetry.sqlite.rewrite-aside-1-2-3-0000")
            && said.contains("which a rewrite of the query log left"),
        "{said}"
    );
    assert_eq!(
        store_files(&roots.state()),
        kept,
        "the store of the state root stays"
    );
    std::fs::remove_file(&aside).expect("the aside goes");
    let (server, _) = roots.start();
    drop(server);
}

/// `tadoru` with `args` on the roots of `roots`, with the variables `variables`, run to its end
/// under [`LIMIT`]: a child that runs longer is killed and reaped, and the test fails. Only the
/// crash test uses it, which needs debug assertions.
#[cfg(debug_assertions)]
fn command(roots: &Roots, args: &[&str], variables: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(BINARY);
    command
        .arg("--data-dir")
        .arg(&roots.dir)
        .arg("--runtime-dir")
        .arg(&roots.runtime)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in variables {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("the command starts");
    let drain = |mut pipe: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    };
    let stdout = drain(Box::new(child.stdout.take().expect("standard output")));
    let stderr = drain(Box::new(child.stderr.take().expect("standard error")));
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("a status") {
            break status;
        }
        if began.elapsed() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("tadoru {args:?} did not end in {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    std::process::Output {
        status,
        stdout: stdout.join().expect("standard output reads"),
        stderr: stderr.join().expect("standard error reads"),
    }
}

/// A restore of an archive with a query log, over a state root whose query log runs in memory,
/// ended by `abort` at each new step: before and after the write of `telemetry.place`, and right
/// after the last file of the tree `telemetry/` is in place. The run of the same archive after it
/// finishes, `telemetry.place` names the state root with the store in memory as the pending
/// record, the restored tree holds the files of the archive, and the server starts on it and
/// reports the store in memory as the old copy. The control is the same restore with no abort.
/// Only a build with debug assertions has the gates. Break: write `telemetry.place` after the
/// files, and the run after the abort at the last file of the tree meets the refusal of an old
/// copy.
// The gates that end the restore are built only with debug assertions and the feature
// `test-support`, which the tests of this crate turn on.
#[cfg(debug_assertions)]
#[test]
fn a_restore_ended_at_each_step_of_the_query_log_finishes_at_the_next_run() {
    for step in [
        None,
        Some("before the place"),
        Some("after the place"),
        Some("the tree"),
    ] {
        let roots = Roots::new("restore-query-log");
        let (server, listen) = roots.start();
        assert_eq!(ask(&listen), 3);
        roots.wait_for_the_row();
        server.stop();
        let archive = roots.dir.join("backup.tar.gz");
        let backed = command(
            &roots,
            &[
                "backup",
                "--include-telemetry",
                "--output",
                archive.to_str().expect("a path"),
            ],
            &[],
        );
        assert!(backed.status.success(), "{backed:?}");
        // The files of the tree in the archive, in the order of the restore.
        let staged = state::backup::stage(&archive, env!("CARGO_PKG_VERSION"), None)
            .expect("the archive stages");
        let tree: Vec<PathBuf> = staged
            .manifest
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .filter(|path| path.starts_with("telemetry"))
            .collect();
        drop(staged);
        let last = tree.last().expect("the archive carries the tree").clone();
        // The query log runs in memory here now: the tree of the state root is removed by hand,
        // as after the report of an old copy, and the place names a store in memory.
        std::fs::remove_dir_all(roots.state().join("telemetry")).expect("the tree goes");
        let text = std::fs::read_to_string(roots.place()).expect("telemetry.place is written");
        let id: query_log::StoreId = id_of(&text).parse().expect("an id");
        let memory = roots.runtime.join(id.directory_name());
        std::fs::create_dir(&memory).expect("the directory in memory");
        std::fs::write(memory.join("telemetry.sqlite"), b"rows of memory").expect("a store");
        let directory = std::fs::metadata(&memory).expect("the directory");
        query_log::place_file::write(
            &roots.state(),
            &query_log::place_file::Recorded {
                place: query_log::Place::new(query_log::Root::Runtime, id),
                identity: (directory.dev(), directory.ino()),
                boot: query_log::place_file::BootId::current(),
                runtime_root: None,
                state_root: Some(state_root_identity(&roots.state())),
                cleanup: None,
            },
        )
        .expect("the record of a store in memory");

        let restore = ["restore", "--yes", archive.to_str().expect("a path")];
        if let Some(step) = step {
            let named = match step {
                "the tree" => format!("{}:after", last.display()),
                other => other.to_owned(),
            };
            let ended = command(
                &roots,
                &restore,
                &[("TADORU_TEST_RESTORE_ABORT", named.as_str())],
            );
            use std::os::unix::process::ExitStatusExt as _;
            assert_eq!(ended.status.signal(), Some(6), "{step}: {ended:?}");
            assert!(
                String::from_utf8_lossy(&ended.stderr).contains(&format!("reached {named}")),
                "{step}: {ended:?}"
            );
            assert!(state::backup::unfinished(&roots.state()), "{step}");
            // What the run left: the place written or not, and the tree of the archive in place
            // or not.
            let root_now = match query_log::place_file::read(&roots.state()) {
                query_log::place_file::PlaceFile::Read(recorded) => recorded.place.root(),
                other => panic!("{step}: {other:?}"),
            };
            let (root_then, tree_then) = match step {
                "before the place" => (query_log::Root::Runtime, false),
                "after the place" => (query_log::Root::State, false),
                _ => (query_log::Root::State, true),
            };
            assert_eq!(root_now, root_then, "{step}");
            assert_eq!(roots.state().join(&last).exists(), tree_then, "{step}");
        }
        let done = command(&roots, &restore, &[]);
        assert!(done.status.success(), "{step:?}: {done:?}");
        assert!(!state::backup::unfinished(&roots.state()), "{step:?}");
        let recorded = match query_log::place_file::read(&roots.state()) {
            query_log::place_file::PlaceFile::Read(recorded) => recorded,
            other => panic!("{step:?}: {other:?}"),
        };
        assert_eq!(
            recorded.place,
            query_log::Place::new(query_log::Root::State, id),
            "{step:?}"
        );
        assert_eq!(
            recorded.cleanup.map(|cleanup| cleanup.place),
            Some(query_log::Place::new(query_log::Root::Runtime, id)),
            "{step:?}"
        );
        for path in &tree {
            assert!(
                roots.state().join(path).exists(),
                "{step:?}: {}",
                path.display()
            );
        }
        assert_eq!(
            std::fs::read(memory.join("telemetry.sqlite")).expect("the store in memory"),
            b"rows of memory",
            "{step:?}"
        );
        let (server, _) = roots.start();
        roots.wait("the report of the old copy in memory", || {
            roots
                .log()
                .contains("the old copy of the query log is still at its old place")
        });
        drop(server);
    }
}
