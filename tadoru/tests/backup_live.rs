//! `tadoru backup --include-telemetry` beside a running server, through the built binary. The
//! backup reads where the query log is from `telemetry.place` alone, and copies the tree
//! `telemetry/` of the log of segments, so a running store gives the rows that it synced to the
//! archive. Where the file names the runtime root, or does not read, the archive carries no query
//! log and the backup says why.
//!
//! No `node.toml` asks for memory here, so no server here runs its store in memory. The test of the
//! runtime root writes the record of a store in memory beside a server on the disk, as
//! `telemetry_place.rs` plants one: the backup reads the file and nothing else.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;
#[path = "common/free_locks.rs"]
mod free_locks;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait and of each command. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The longest one request over the API socket takes, from its connect to the end of its answer.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

const USER: &str = "alice";
const PASSWORD: &str = "a long enough passphrase";

/// The line of a backup that ran beside a server, rather than with the lock of the state root.
const BESIDE: &str = "taken beside a running server";

/// The end of the line of a backup that leaves the query log out.
const LEFT_OUT: &str = "The archive carries no query log";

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

/// The roots of one test, deleted when it ends.
struct Roots {
    dir: PathBuf,
    runtime: PathBuf,
}

impl Roots {
    /// The roots, with a viewer account that reads the query log.
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tadoru-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runtime = dir.join("run");
        std::fs::create_dir_all(dir.join("config")).expect("the config root can be made");
        std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
        let roots = Self { dir, runtime };
        state::testing::state_file(&roots.dir.join("state"))
            .expect("a state file that a start made");
        free_locks::await_free_locks(&roots.dir.join("state"));
        let passphrase = roots.dir.join("passphrase");
        std::fs::write(&passphrase, PASSWORD).expect("the passphrase");
        let passphrase = passphrase.to_str().expect("a path");
        let added = roots.command(&[
            "accounts",
            "add",
            USER,
            "--role",
            "viewer",
            "--password-file",
            passphrase,
        ]);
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
        let listen = format!("127.0.0.1:{}", port());
        std::fs::write(
            self.dir.join("config").join("node.toml"),
            format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
        )
        .expect("node.toml can be written");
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

    /// `tadoru` with `args` on these roots, run to its end under [`LIMIT`]: a child that runs
    /// longer is killed and reaped, and the test fails.
    fn command(&self, args: &[&str]) -> Output {
        let mut child = Command::new(BINARY)
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--runtime-dir")
            .arg(&self.runtime)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the command starts");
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
        Output {
            status,
            stdout: stdout.join().expect("standard output reads"),
            stderr: stderr.join().expect("standard error reads"),
        }
    }

    /// `tadoru backup --include-telemetry` into `archive`, which ends well. Gives what it printed.
    fn backup(&self, archive: &Path) -> String {
        let backed = self.command(&[
            "backup",
            "--include-telemetry",
            "--output",
            archive.to_str().expect("a path"),
        ]);
        assert!(backed.status.success(), "{backed:?}\n{}", self.log());
        String::from_utf8(backed.stdout).expect("the report is text")
    }

    /// One request over the API socket, as HTTP/1.0, under one deadline: the status, the head and
    /// the body.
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

    /// Ask the server at `listen` for `name`, and wait until the running store gives its row in
    /// `GET /api/queries`, so the row has committed.
    fn record(&self, listen: &str, name: &str) {
        assert_eq!(ask(listen, name), 3, "{name} is NXDOMAIN (RFC 6761)");
        let cookie = self.log_in();
        let quoted = format!("\"{name}\"");
        self.wait(&format!("row of {name} in the query log"), || {
            let (status, _, body) = self.request("GET /api/queries", &cookie, "");
            status == 200 && body.contains(&quoted)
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

/// Ask for the A record of `name`, a name under `test.` with a dot at its end, until an answer
/// with the ID of the query comes, up to [`LIMIT`]. Gives the code of the answer.
fn ask(listen: &str, name: &str) -> u8 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let mut query = vec![0x4a, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        query.push(u8::try_from(label.len()).expect("a short label"));
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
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

/// The names of the rows of the query log in `archive`, read back from the frames of its tree,
/// sorted and each once, or `None` where the archive holds no query log.
fn archived_names(archive: &Path) -> Option<Vec<String>> {
    let staged =
        state::backup::stage(archive, env!("CARGO_PKG_VERSION"), None).expect("the archive stages");
    let carries = staged
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path.starts_with(query_log::backup::TREE));
    let tree = staged
        .directory
        .path()
        .join("state")
        .join(query_log::backup::TREE);
    assert_eq!(tree.exists(), carries, "the manifest names what is staged");
    if !carries {
        return None;
    }
    let mut names: Vec<String> = query_log::testing::names_in_tree(&tree)
        .into_iter()
        .flatten()
        .collect();
    names.sort();
    names.dedup();
    Some(names)
}

/// Wait until the tree of the running server in `roots` holds a row of `name` in a synced frame.
/// A row waits for the next flush of the log, which comes within `FLUSH_EVERY`, a minute, so
/// this wait takes up to a minute.
fn until_synced(roots: &Roots, name: &str) {
    let tree = roots.state().join(query_log::backup::TREE);
    roots.wait(&format!("{name} on the disk"), || {
        query_log::testing::names_in_tree(&tree)
            .iter()
            .any(|each| each.as_deref() == Some(name))
    });
}

/// The id of a text of `telemetry.place`.
fn id_of(text: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix("id = \""))
        .and_then(|id| id.strip_suffix('"'))
        .expect("an id")
        .to_owned()
}

/// The state root, with `telemetry.place` naming it: a backup beside the running server carries the
/// rows that this server recorded and synced, read back from the frames of the tree in the
/// archive, and says nothing of the query log. A second backup, after a second row, carries both,
/// so each copies the tree as it runs. The server answers DNS after both. Break: leave the tree
/// out of the archive, and the archive carries no query log.
#[test]
fn a_backup_beside_a_server_carries_the_rows_of_its_store_in_the_state_root() {
    let roots = Roots::new("backup-live-state");
    let (server, listen) = roots.start();
    roots.record(&listen, "first.test.");
    until_synced(&roots, "first.test.");
    let text = std::fs::read_to_string(roots.place()).expect("telemetry.place is written");
    assert!(text.contains("root = \"state\"\n"), "{text}");

    let archive = roots.dir.join("first.tar.gz");
    let said = roots.backup(&archive);
    assert!(said.contains(BESIDE), "{said}");
    assert!(!said.contains(LEFT_OUT), "{said}");
    assert_eq!(
        archived_names(&archive),
        Some(vec![String::from("first.test.")])
    );

    roots.record(&listen, "second.test.");
    until_synced(&roots, "second.test.");
    let archive = roots.dir.join("second.tar.gz");
    let said = roots.backup(&archive);
    assert!(said.contains(BESIDE), "{said}");
    assert_eq!(
        archived_names(&archive),
        Some(vec![
            String::from("first.test."),
            String::from("second.test.")
        ])
    );
    assert_eq!(ask(&listen, "third.test."), 3, "the server still answers");
    drop(server);
}

/// The runtime root: with `telemetry.place` naming a store in memory, a backup beside the running
/// server carries no query log and says why, and the store of the state root, an old copy then,
/// stays out of the archive. No `node.toml` asks for memory here, so the record is written beside a
/// server on the disk, with the identity of its directory in the runtime root and the boot of this
/// machine, as a start in memory writes it. Break: read a file that names the runtime root as the
/// state root, and the backup says nothing of the query log and carries the old copy as the log.
#[test]
fn a_backup_beside_a_server_leaves_out_a_query_log_in_memory_and_says_why() {
    let roots = Roots::new("backup-live-memory");
    let (server, listen) = roots.start();
    roots.record(&listen, "first.test.");
    let text = std::fs::read_to_string(roots.place()).expect("telemetry.place is written");
    let id: query_log::StoreId = id_of(&text).parse().expect("an id");
    let memory = roots.runtime.join(id.directory_name());
    std::fs::create_dir(&memory).expect("the directory in memory");
    std::fs::set_permissions(&memory, std::fs::Permissions::from_mode(0o700)).expect("its mode");
    let directory = std::fs::metadata(&memory).expect("the directory");
    query_log::place_file::write(
        &roots.state(),
        &query_log::place_file::Recorded {
            place: query_log::Place::new(query_log::Root::Runtime, id),
            identity: (directory.dev(), directory.ino()),
            boot: query_log::place_file::BootId::current(),
            runtime_root: None,
            state_root: Some({
                let state = std::fs::metadata(roots.state()).expect("the state root");
                (state.dev(), state.ino())
            }),
            cleanup: None,
        },
    )
    .expect("the record of a store in memory");
    assert!(roots.state().join(query_log::backup::TREE).is_dir());

    let archive = roots.dir.join("memory.tar.gz");
    let said = roots.backup(&archive);
    assert!(said.contains(BESIDE), "{said}");
    assert!(
        said.contains(
            "the query log is in memory, and a backup carries only a query log in the state \
             root. The archive carries no query log"
        ),
        "{said}"
    );
    assert_eq!(archived_names(&archive), None);
    assert_eq!(ask(&listen, "second.test."), 3, "the server still answers");
    drop(server);
}

/// A `telemetry.place` that does not read: the server runs its query log in the state root and
/// records a row there, and a backup beside it carries no query log and says why, with the reason
/// of the file. The file stays byte for byte. Break: read a file that does not read as the state
/// root, and the backup says nothing of the query log and carries a log whose place is not known.
#[test]
fn a_backup_beside_a_server_leaves_out_the_log_where_the_place_does_not_read() {
    let roots = Roots::new("backup-live-unread");
    let damaged = b"version = 1\nroot = \"runtime\"\nid = \"0123";
    std::fs::create_dir_all(roots.state()).expect("the state root");
    std::fs::write(roots.place(), damaged).expect("a damaged file");
    let (server, listen) = roots.start();
    roots.record(&listen, "first.test.");
    assert!(
        roots.state().join(query_log::backup::TREE).is_dir(),
        "the log runs in the state root"
    );

    let archive = roots.dir.join("unread.tar.gz");
    let said = roots.backup(&archive);
    assert!(said.contains(BESIDE), "{said}");
    assert!(
        said.contains(
            "telemetry.place is damaged: it is cut short, so where the query log is cannot be \
             known. The archive carries no query log"
        ),
        "{said}"
    );
    assert_eq!(archived_names(&archive), None);
    assert_eq!(std::fs::read(roots.place()).expect("the file"), damaged);
    assert_eq!(ask(&listen, "second.test."), 3, "the server still answers");
    drop(server);
}

/// A directory above the state root that the user can pass and not read takes no watch. The backup
/// says so on standard error, names the directory, writes the archive and ends with 0. With every
/// directory readable it says nothing there. As root every directory reads, so the test proves
/// nothing there and says so.
#[cfg(target_os = "linux")]
#[test]
fn a_backup_below_a_directory_that_does_not_read_warns_and_is_written() {
    let roots = Roots::new("backup-unwatched");
    let (server, _) = roots.start();
    drop(server);
    // The folder of the archive itself reads: the backup lists it.
    let out = roots.dir.join("out");
    std::fs::create_dir(&out).expect("the folder of the archive");
    let archive = out.join("backup.tar.gz");
    let output = archive.to_str().expect("a path");
    let passphrase = roots.dir.join("passphrase");
    let backup = ["backup", "--output", output, "--passphrase-file"];
    let backup = [&backup[..], &[passphrase.to_str().expect("a path")]].concat();
    let plain = roots.command(&backup);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(String::from_utf8_lossy(&plain.stderr), "");
    if std::fs::metadata(&roots.dir).expect("the folder").uid() == 0 {
        eprintln!("skipped: root reads every directory");
        return;
    }
    std::fs::remove_file(&archive).expect("the first archive");
    let mode = |mode| {
        std::fs::set_permissions(&roots.dir, std::fs::Permissions::from_mode(mode))
            .expect("the mode of the folder");
    };
    mode(0o311);
    let warned = roots.command(&backup);
    mode(0o755);
    assert!(warned.status.success(), "{warned:?}");
    assert!(archive.exists());
    let said = String::from_utf8_lossy(&warned.stderr);
    let folder = roots.dir.canonicalize().expect("a real path");
    assert!(
        said.starts_with("tadoru backup: warning: this backup cannot watch a part of the path of the state root for a move: ")
            && said.contains("it watches the others")
            && said.contains(&format!("{}: Permission denied", folder.display())),
        "{said}"
    );
}
