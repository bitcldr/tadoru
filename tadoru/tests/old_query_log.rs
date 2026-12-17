//! The files of the old query log, `telemetry.sqlite` with its side files, the copy of a rewrite
//! with its side files and a file that a rewrite held aside, beside a real start of the built
//! binary: the start neither reads, deletes nor changes one of them.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::io::BufRead as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// A server that a test started. Its drop kills it and reaps it, so a test that fails leaves no
/// server running.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The names of the old query log that an older build could leave in the state root, written out,
/// so a change of a constant of the code cannot change what this test plants: the store and its
/// side files, the copy of a rewrite with its side files, a file that a publication held aside,
/// and a damaged log set aside with its numbered sibling.
fn old_log_names() -> Vec<String> {
    [
        "telemetry.sqlite",
        "telemetry.sqlite-wal",
        "telemetry.sqlite-shm",
        "telemetry.sqlite-journal",
        "telemetry.sqlite.rewrite",
        "telemetry.sqlite.rewrite-wal",
        "telemetry.sqlite.rewrite-shm",
        "telemetry.sqlite.rewrite-journal",
        "telemetry.sqlite.rewrite-aside-1-2-3-0000000000000000000000000000000000000000000000000000000000000000",
        "telemetry.sqlite.damaged-20261201T000000Z",
        "telemetry.sqlite.damaged-20261201T000000Z.1",
    ]
    .map(String::from)
    .to_vec()
}

/// The bytes, the mode and the inode of a file.
type Found = (Vec<u8>, u32, u64);

/// The name, the bytes, the mode and the inode of each of [`old_log_names`] in `state`, `None`
/// for a name that is not there.
fn old_log_in(state: &Path) -> Vec<(String, Option<Found>)> {
    old_log_names()
        .into_iter()
        .map(|name| {
            let path = state.join(&name);
            let found = std::fs::symlink_metadata(&path).ok().map(|metadata| {
                (
                    std::fs::read(&path).unwrap(),
                    metadata.mode(),
                    metadata.ino(),
                )
            });
            (name, found)
        })
        .collect()
}

/// Whether the server at `listen` answers a question over UDP within 10 seconds: any answer to
/// it, whatever its code, shows that DNS serves.
fn answers(listen: &str) -> bool {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("a read timeout");
    let query = [
        0x4a, 0x21, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1,
    ];
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        socket.send_to(&query, listen).expect("the query goes out");
        let mut reply = [0u8; 512];
        if let Ok((read, _)) = socket.recv_from(&mut reply)
            && read >= 12
            && reply[..2] == query[..2]
        {
            return true;
        }
    }
    false
}

/// The steps of the start of a server on `dir` that listens on `port` alone, until `timer`, the
/// last one, within a minute, the server, still running, and the field `files` of each warning of
/// the files of the store of before.
fn started_until_the_timer(dir: &Path, port: u16) -> (Server, Vec<String>, Vec<String>) {
    let config = dir.join("config");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::write(
        config.join("node.toml"),
        format!("listen = [\"127.0.0.1:{port}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n"),
    )
    .unwrap();
    let mut server = Server(
        Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir)
            .arg("--runtime-dir")
            .arg(&runtime)
            .env("TADORU_LOG", "warn,tadoru::start=debug")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the server starts"),
    );
    let stdout = server.0.stdout.take().unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                return;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            let said = value["step"]
                .as_str()
                .or_else(|| value["fields"]["step"].as_str())
                .map(|step| format!("step:{step}"));
            let warned = value["fields"]["files"]
                .as_str()
                .or_else(|| value["files"].as_str())
                .map(|files| format!("files:{files}"));
            for said in said.into_iter().chain(warned) {
                if sent.send(said).is_err() {
                    return;
                }
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut seen, mut warned) = (Vec::new(), Vec::new());
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match received.recv_timeout(left) {
            Ok(said) => {
                if let Some(files) = said.strip_prefix("files:") {
                    warned.push(files.to_owned());
                    continue;
                }
                let step = said.strip_prefix("step:").unwrap_or(&said).to_owned();
                let done = step == "timer";
                seen.push(step);
                if done {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    (server, seen, warned)
}

/// A real start beside every name of the old query log, each with bytes and a mode of its own,
/// among them a rewrite of the old store that stopped and left its copy, the side files of the copy
/// and a file aside that no sweep can sort out, gets to its last step and answers DNS. Each name
/// keeps its bytes, its mode and its inode while the server runs and after it stops: the start
/// sweeps the copies of the state file alone. The one warning of the start names exactly those
/// files. Break: the sweep of the start takes `query_log::FILE` as a store, which deletes the copy
/// of a rewrite of the old store and its side files, and stops the start at the file aside.
#[test]
fn a_start_leaves_every_file_of_the_old_query_log() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    for (at, name) in old_log_names().iter().enumerate() {
        let path = state.join(name);
        std::fs::write(&path, format!("{name}, of the old query log")).unwrap();
        let mode = [0o600, 0o640, 0o400][at % 3];
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let before = old_log_in(&state);
    assert!(before.iter().all(|(_, found)| found.is_some()));

    let port = common::port();
    let (server, seen, warned) = started_until_the_timer(dir.path(), port);
    assert_eq!(seen.last().map(String::as_str), Some("timer"), "{seen:?}");
    assert!(answers(&format!("127.0.0.1:{port}")), "DNS answers");
    // One warning, whose entries are exactly the names planted, each once.
    assert_eq!(warned.len(), 1, "{warned:?}");
    let mut entries: Vec<String> = warned[0].split(", ").map(str::to_owned).collect();
    entries.sort();
    let mut planted: Vec<String> = old_log_names()
        .iter()
        .map(|name| state.join(name).display().to_string())
        .collect();
    planted.sort();
    assert_eq!(entries, planted, "the entries of the warning");
    assert_eq!(old_log_in(&state), before, "while the server runs");
    drop(server);
    assert_eq!(old_log_in(&state), before, "after the server stopped");
}

/// A start on the disk where `telemetry.place` names the runtime root, as after a run in memory,
/// beside a file that a rewrite of the old store held aside, starts, and the file keeps its bytes:
/// no store reads the old query log, so nothing of it refuses a start. Break: keep the refusal of
/// the start beside an aside of the old store, and the server does not start.
#[test]
fn an_aside_of_the_old_store_does_not_refuse_a_start_after_memory() {
    use query_log::place_file::{self, Recorded};
    use query_log::{Place, Root, StoreId};

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let aside = state.join(old_log_names().pop().unwrap());
    std::fs::write(&aside, b"aside").unwrap();
    let metadata = std::fs::metadata(&state).unwrap();
    let identity = (metadata.dev(), metadata.ino());
    place_file::write(
        &state,
        &Recorded {
            place: Place::new(Root::Runtime, StoreId::from_bytes([0x42; 16])),
            identity,
            boot: None,
            runtime_root: None,
            state_root: Some(identity),
            cleanup: None,
        },
    )
    .unwrap();
    let port = common::port();
    let (server, seen, _) = started_until_the_timer(dir.path(), port);
    assert_eq!(seen.last().map(String::as_str), Some("timer"), "{seen:?}");
    assert!(answers(&format!("127.0.0.1:{port}")), "DNS answers");
    drop(server);
    assert_eq!(std::fs::read(&aside).unwrap(), b"aside");
}
