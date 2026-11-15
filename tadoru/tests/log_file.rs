//! The log file through the built binary (`11-console-parity/04-logs-and-stats.md`, task 11): a
//! start with `log_file_days = 1` writes the file of the day in `STATE_ROOT/logs/`, owner-only in
//! an owner-only directory. It starts with the lines that the ring held since the start, and the
//! line that says so, and the setup token of a first start is never in it.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs: no test asserts that a step was
/// quick.
const LIMIT: Duration = Duration::from_secs(120);

/// A server this test started, killed when the test ends if it still runs.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A data directory of the test, removed at its end.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The text of the log files of `logs`, in the order of their names.
fn files(logs: &Path) -> Vec<(PathBuf, String)> {
    let Ok(entries) = std::fs::read_dir(logs) else {
        return Vec::new();
    };
    let mut files: Vec<(PathBuf, String)> = entries
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            (name.starts_with("tadoru-") && name.ends_with(".log")).then_some(())?;
            let text = std::fs::read_to_string(&path).ok()?;
            Some((path, text))
        })
        .collect();
    files.sort();
    files
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .expect("the path is there")
        .permissions()
        .mode()
        & 0o7777
}

/// The file of the day holds the lines of the start that the ring held, then the line that ends
/// the replay, in modes 0600 and 0700, with no setup token. Break: a switch that is never sent at
/// the commit of a revision.
#[test]
fn a_start_with_the_setting_writes_the_file_of_the_day() {
    let dir = Dir(std::env::temp_dir().join(format!("tadoru-log-file-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let runtime = dir.0.join("run");
    std::fs::create_dir_all(dir.0.join("config")).expect("the config root");
    std::fs::create_dir_all(&runtime).expect("the runtime root");
    std::fs::write(
        dir.0.join("config").join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
             log_file_days = 1\nlog_file_mib = 16\n",
            port()
        ),
    )
    .expect("node.toml");
    let out = dir.0.join("server.out");
    let log = std::fs::File::create(&out).expect("the output");
    let _server = Server(
        Command::new(BINARY)
            .arg("--data-dir")
            .arg(&dir.0)
            .arg("--runtime-dir")
            .arg(&runtime)
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .stdout(Stdio::from(log.try_clone().expect("the output twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    );
    let logs = dir.0.join("state").join("logs");
    let began = Instant::now();
    let found = loop {
        let found = files(&logs);
        if found.iter().any(|(_, text)| {
            text.contains("the log file starts with") && text.contains("tadoru started")
        }) {
            break found;
        }
        assert!(
            began.elapsed() < LIMIT,
            "no log file in {LIMIT:?}:\n{}",
            std::fs::read_to_string(&out).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(found.len(), 1, "one file of the day");
    let (path, text) = &found[0];
    assert_eq!(mode(&logs), 0o700);
    assert_eq!(mode(path), 0o600);
    let first = std::fs::read_to_string(&out)
        .unwrap_or_default()
        .lines()
        .find(|line| line.contains(" INFO ") || line.contains(" WARN "))
        .map(str::to_owned)
        .expect("standard output has a line of the start");
    assert!(
        text.starts_with(&first),
        "the file starts with the first line of the start:\n{first}\n---\n{text}"
    );
    let token = api::setup::read(&api::setup::path(&dir.0.join("state")))
        .expect("the first start wrote a setup token");
    let presented =
        tadoru_core::Presented::parse(token.expose()).expect("the token has both parts");
    assert!(
        !text.contains(presented.secret.expose()),
        "the setup token secret must not reach the log file"
    );
    let replayed = text
        .lines()
        .position(|line| line.contains("the log file starts with"))
        .expect("the line that ends the replay");
    assert!(replayed > 0, "lines of the start come before it");
}

/// The name of the log file of the day that began `ahead` days after the day of `at` in UTC.
fn name_of_day(at: std::time::SystemTime, ahead: i64) -> String {
    let seconds = at
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let days = i64::try_from(seconds / 86_400).expect("a day count") + ahead;
    let (year, month, day) = tadoru_core::retry::civil_from_days(days);
    format!("tadoru-{year:04}-{month:02}-{day:02}.log")
}

/// With `log_local_time = true` in a zone 24 hours east of UTC, the file of the day is named for
/// the next day in UTC, and its lines carry the offset: the zone of the log reaches the thread
/// `log-file` through the switch of the applier (review LT-A-004). Break: no `.in_zone(log.zone())`
/// at the switch in `main.rs`, and the file carries the day in UTC.
#[test]
fn a_local_zone_names_the_file_of_its_own_day() {
    let dir = Dir(std::env::temp_dir().join(format!("tadoru-log-zone-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    let runtime = dir.0.join("run");
    std::fs::create_dir_all(dir.0.join("config")).expect("the config root");
    std::fs::create_dir_all(&runtime).expect("the runtime root");
    std::fs::write(
        dir.0.join("config").join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
             log_file_days = 1\nlog_file_mib = 16\nlog_local_time = true\n",
            port()
        ),
    )
    .expect("node.toml");
    let out = dir.0.join("server.out");
    let log = std::fs::File::create(&out).expect("the output");
    let before = std::time::SystemTime::now();
    let _server = Server(
        Command::new(BINARY)
            .arg("--data-dir")
            .arg(&dir.0)
            .arg("--runtime-dir")
            .arg(&runtime)
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            // A rule of POSIX: the zone is 24 hours east of UTC, so its day is always the next one.
            .env("TZ", "XXX-24")
            .stdout(Stdio::from(log.try_clone().expect("the output twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    );
    let logs = dir.0.join("state").join("logs");
    let began = Instant::now();
    let found = loop {
        let found = files(&logs);
        if found
            .iter()
            .any(|(_, text)| text.contains("the log file starts with"))
        {
            break found;
        }
        assert!(
            began.elapsed() < LIMIT,
            "no log file in {LIMIT:?}:\n{}",
            std::fs::read_to_string(&out).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let after = std::time::SystemTime::now();
    assert_eq!(found.len(), 1, "one file of the day");
    let (path, text) = &found[0];
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a name");
    // The server runs between `before` and `after`, which can straddle midnight in UTC.
    let names = [name_of_day(before, 1), name_of_day(after, 1)];
    assert!(
        names.iter().any(|expected| expected == name),
        "{name} is not in {names:?}"
    );
    assert!(
        text.contains("+24:00"),
        "the lines carry the offset:\n{text}"
    );
}
