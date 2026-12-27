//! `tadoru debug-bundle` of the built binary, with the server running and stopped: what the archive
//! holds, that no text of the operator is in it, and that the command opens no secret, changes no
//! root and writes over no file.

#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use witness::{BINARY, a_zone_in, command, said, started, stop};

/// A piece of each text of the operator below, and of the path of the roots. None is in the archive,
/// in any case. [`planted`] shows that each is in the roots.
const MARKERS: [&str; 9] = [
    "marker",
    "lab.test",
    "lab-test",
    "192.0.2",
    "198.51.100",
    "192.168.77",
    "2001:db8",
    "correct horse",
    "admin",
];

/// A data directory with markers in every configuration file and in its own path. `node.toml` comes
/// from the start.
fn configured() -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix("marker-data-")
        .tempdir()
        .expect("a temporary directory");
    let path = dir.path();
    std::fs::create_dir_all(path.join("run")).expect("the runtime root");
    a_zone_in(path, "lab-test", "lab.test", "", 1);
    a_zone_in(
        path,
        "marker-lan",
        "marker-lan.test",
        "query_from = [\"192.168.77.0/24\"]\n",
        1,
    );
    let config = path.join("config");
    for (name, text) in [
        (
            "server.toml",
            "forwarders = [\"tls://a.marker.example (198.51.100.7)\", \"tls://b.marker.example (198.51.100.8)\"]\n\
             # a marker of a comment\n",
        ),
        (
            "blocking.toml",
            "mode = \"nxdomain\"\n[[block]]\nname = \"ads.marker.example\"\nnote = \"a marker\"\n",
        ),
        (
            "clients.toml",
            "[[group]]\nname = \"marker-kids\"\nsources = \"all\"\n\
             [[client]]\nname = \"marker-tv\"\naddresses = [\"192.168.77.20\", \"2001:db8::77\"]\n\
             group = \"marker-kids\"\n",
        ),
    ] {
        std::fs::write(config.join(name), text).expect("a file of the config root");
    }
    dir
}

/// `configured`, run once with a TSIG key and a secret of the node, and stopped.
fn stopped() -> tempfile::TempDir {
    let dir = configured();
    let (server, _) = started(dir.path(), 1);
    with_secrets(dir.path());
    stop(server);
    dir
}

/// Give the server of `dir` a TSIG key and the password of a PKCS #12 file.
fn with_secrets(dir: &Path) {
    let secret = dir.join("marker.key");
    std::fs::write(&secret, "marker correct horse battery\n").expect("the secret of the key");
    let secret = secret.to_str().expect("a path of text").to_owned();
    let made = command(
        dir,
        &["tsig", "add", "marker-xfr", "--secret-text-file", &secret],
    );
    assert!(made.status.success(), "{}", said(&made));
    let set = Command::new(BINARY)
        .args(["secret", "set", "tls_pkcs12_password", "--data-dir"])
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .stdin(Stdio::from(
            std::fs::File::open(dir.join("marker.key")).expect("the value"),
        ))
        .output()
        .expect("the command runs");
    assert!(set.status.success(), "{}", said(&set));
}

/// Whether the system shows which process holds the lock of a state root. Where it does not, the parts
/// of a server are `unproven`.
const PROVES: bool = cfg!(target_os = "linux");

/// The parts of a server, each missing with the word `why`.
fn no_live(why: &str) -> Value {
    json!(
        [
            "server version",
            "counters",
            "log places",
            "health",
            "revisions",
        ]
        .map(|part| json!({"part": part, "why": why}))
    )
}

/// Write a report of `dir` to `name` beside its roots.
fn report(dir: &Path, name: &str) -> (PathBuf, Output) {
    report_with(dir, dir, name, &[])
}

/// Write a report of `dir` to `name` in `folder`, with the flags `more`.
fn report_with(dir: &Path, folder: &Path, name: &str, more: &[&str]) -> (PathBuf, Output) {
    let path = folder.join(name);
    let output = path.to_str().expect("a path of text");
    let output = command(dir, &[&["debug-bundle", "--output", output], more].concat());
    (path, output)
}

/// Texts of the operator, each in a file of the config root of its own setting.
const PLANTED: [(&str, &str); 14] = [
    ("server.toml", "a.marker.example"),
    ("server.toml", "b.marker.example"),
    ("server.toml", "198.51.100.7"),
    ("server.toml", "# a marker of a comment"),
    ("blocking.toml", "ads.marker.example"),
    ("blocking.toml", "note = \"a marker\""),
    ("clients.toml", "name = \"marker-kids\""),
    ("clients.toml", "marker-tv"),
    ("clients.toml", "192.168.77.20"),
    ("clients.toml", "2001:db8::77"),
    ("zones/lab-test/zone.toml", "lab.test"),
    ("zones/lab-test/records.zone", "192.0.2"),
    ("zones/marker-lan/zone.toml", "marker-lan.test"),
    ("zones/marker-lan/zone.toml", "192.168.77.0/24"),
];

/// Each marker is in the path, a name or the bytes of an entry of `dir`, and each text of [`PLANTED`] is
/// in its file, so their absence from an archive says something.
fn planted(dir: &Path) {
    let mut held = dir.display().to_string();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder") {
            let entry = entry.expect("an entry");
            held.push_str(&entry.file_name().to_string_lossy());
            let kind = entry.file_type().expect("a kind");
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() {
                let bytes = std::fs::read(entry.path()).expect("a file");
                held.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
    }
    let held = held.to_ascii_lowercase();
    for marker in MARKERS {
        assert!(held.contains(marker), "{marker} is not planted");
    }
    for (file, text) in PLANTED {
        let held = std::fs::read_to_string(dir.join("config").join(file)).expect("a file");
        assert!(held.contains(text), "{text} is not in {file}");
    }
}

/// The answers of the server of `dir` hold a name of a zone in the counters, and a path and a summary
/// in the changes. `a_zone_has_one_stand_in_in_every_file` has a text in the health.
fn planted_in_the_answers(dir: &Path) {
    for (path, text) in [
        ("/api/debug-report", "{zone=\\\"marker-lan\\\"}"),
        ("/api/revisions?limit=50", "zones/marker-lan/"),
        (
            "/api/revisions?limit=50",
            "replace zones/marker-lan/records.zone",
        ),
    ] {
        let (status, body) = asked(dir, path);
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(text), "{text} is not in {path}: {body}");
    }
}

/// The archive at `path` without its compression: each header with its names, and each file. The
/// header of the compression holds no name, comment or other field that is optional.
fn raw(path: &Path) -> String {
    let packed = std::fs::read(path).expect("the archive");
    assert_eq!(
        packed[..4],
        [0x1f, 0x8b, 8, 0],
        "the header of the compression"
    );
    let done = Command::new("gzip")
        .arg("-dc")
        .arg(path)
        .output()
        .expect("gzip runs");
    assert!(done.status.success(), "{}", said(&done));
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// The files of the archive at `path` by their names in its folder. No byte of it is a marker.
fn unpacked(path: &Path) -> BTreeMap<String, String> {
    assert_no_marker(&raw(path));
    files_of(path)
}

/// The files of the archive at `path` by their names in its folder.
fn files_of(path: &Path) -> BTreeMap<String, String> {
    let into = tempfile::tempdir().expect("a folder for the archive");
    let done = Command::new("tar")
        .arg("-xzf")
        .arg(path)
        .arg("-C")
        .arg(into.path())
        .status()
        .expect("tar runs");
    assert!(done.success(), "tar reads the archive");
    let mut folders = std::fs::read_dir(into.path()).expect("the folder");
    let folder = folders.next().expect("one folder").expect("an entry");
    assert!(folders.next().is_none(), "one folder");
    let name = folder.file_name().into_string().expect("a name of text");
    assert!(name.starts_with("tadoru-debug-"), "{name}");
    std::fs::read_dir(folder.path())
        .expect("the files")
        .map(|entry| {
            let entry = entry.expect("an entry");
            let text = std::fs::read_to_string(entry.path()).expect("each file is text");
            (entry.file_name().into_string().expect("text"), text)
        })
        .collect()
}

fn parsed(files: &BTreeMap<String, String>, name: &str) -> Value {
    serde_json::from_str(&files[name]).expect("the file is JSON")
}

fn assert_no_marker(text: &str) {
    let lower = text.to_ascii_lowercase();
    for marker in MARKERS {
        assert!(!lower.contains(marker), "{marker} is in {text}");
    }
}

/// The answer of `GET path` on the socket of the server of `dir`, with no credential: the status and
/// the body.
fn asked(dir: &Path, path: &str) -> (u16, String) {
    let stream = std::os::unix::net::UnixStream::connect(dir.join("run/api.sock"))
        .expect("the socket answers");
    stream.set_read_timeout(LIMIT).expect("a read timeout");
    answered(stream, path)
}

/// How long a read of an answer waits.
const LIMIT: Option<std::time::Duration> = Some(std::time::Duration::from_secs(60));

/// The answer of `GET path` over `stream`: the status and the body.
fn answered(mut stream: impl std::io::Read + std::io::Write, path: &str) -> (u16, String) {
    // HTTP/1.0, so the answer comes in one piece.
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").expect("the request goes");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("the answer");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head.split(' ').nth(1).and_then(|code| code.parse().ok());
    (status.expect("a status"), body.to_owned())
}

/// Change the zone of the folder `id` of `dir` by hand, and wait until the first server of `dir` is done
/// with it. The pointer names the new revision before that: the server then still writes the revision
/// into the config root, and it puts back a file that somebody saves in between.
fn change_zone(dir: &Path, id: &str) {
    let done = || {
        witness::logged(dir, 1)
            .matches("an edit became a revision")
            .count()
    };
    let before = done();
    witness::records_of(dir, id, 2);
    let began = std::time::Instant::now();
    while done() == before {
        assert!(
            began.elapsed() < std::time::Duration::from_secs(60),
            "no revision took the change"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// A server with its metrics on, on the roots of `dir`, and the address of its metrics.
fn measured(dir: &Path) -> (witness::Server, String) {
    let listen = format!("127.0.0.1:{}", common::port());
    let metrics = format!("127.0.0.1:{}", common::port());
    std::fs::write(
        dir.join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n"
        ),
    )
    .expect("node.toml can be written");
    (witness::started_on(dir, 1, Some(&listen)).0, metrics)
}

/// The text of the warning that a start with no account logs, whose line also has a path of the state
/// root.
const NO_ACCOUNT: &str = "nobody can log in yet";

/// The lines of `tadoru/src/main.rs` that start a warning with [`NO_ACCOUNT`].
fn lines_of_no_account() -> Vec<u64> {
    let mut found = Vec::new();
    let mut start = 0;
    for (line, text) in (1..).zip(include_str!("../src/main.rs").lines()) {
        if text.trim_start().starts_with("tracing::warn!(") {
            start = line;
        }
        if text.contains(&format!("\"{NO_ACCOUNT}")) {
            found.push(start);
        }
    }
    assert!(!found.is_empty(), "the source has the warning");
    found
}

/// The report of the server of `dir`, once it holds the place of the warning of [`NO_ACCOUNT`]. The log
/// goes to the ring in its own thread, so the place can come after the socket answers.
fn report_with_the_warning(dir: &Path) -> (String, Value) {
    let lines = lines_of_no_account();
    let began = std::time::Instant::now();
    loop {
        let (status, body) = asked(dir, "/api/debug-report");
        assert_eq!(status, 200, "{body}");
        let held: Value = serde_json::from_str(&body).expect("the report is JSON");
        let places = held["log_places"].as_array().expect("a list");
        if places.iter().any(|place| {
            place["level"] == "warn"
                && place["file"] == "tadoru/src/main.rs"
                && place["line"]
                    .as_u64()
                    .is_some_and(|line| lines.contains(&line))
                && place["count"] == 1
        }) {
            return (body, held);
        }
        assert!(began.elapsed().as_secs() < 30, "no place of it in {body}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The names and the labels of the series of `text`, without their values.
fn series(text: &str) -> BTreeSet<&str> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| Some(line.rsplit_once(' ')?.0))
        .collect()
}

/// The socket gives the report of the running server to the user of the server with no credential:
/// the counters that `/metrics` serves, and the places of the warnings in the source, with no text and
/// no path of their lines. `log_text=true` gives that text, and the recent lines stay closed to it.
/// Breaks: the handle of another recorder, the counters missing with the metrics on, no place.
#[test]
fn the_socket_serves_the_report_of_the_server() {
    let dir = configured();
    let (server, metrics) = measured(dir.path());
    let (body, held) = report_with_the_warning(dir.path());
    for hidden in [NO_ACCOUNT, "marker-data-"] {
        assert!(!body.contains(hidden), "{hidden} is in {body}");
    }
    assert_eq!(held["version"], env!("CARGO_PKG_VERSION"));
    let text = held["counters"]["text"].as_str().expect("the counters");
    assert!(text.contains("# TYPE dns_"), "{text}");
    assert_eq!(held["counters"]["cut"], json!(false));
    // After the report, so each series of the report is there already.
    let stream = std::net::TcpStream::connect(&metrics).expect("the metrics answer");
    stream.set_read_timeout(LIMIT).expect("a read timeout");
    let (status, scraped) = answered(stream, "/metrics");
    assert_eq!(status, 200, "{scraped}");
    let (reported, scraped) = (series(text), series(&scraped));
    assert!(!reported.is_empty(), "{text}");
    let absent: Vec<_> = reported.difference(&scraped).collect();
    assert!(absent.is_empty(), "{absent:?}");
    let places = held["log_places"].as_array().expect("a list");
    for place in places {
        let file = place["file"].as_str().expect("a file of the source");
        assert!(
            file.starts_with("tadoru/src/") || file.starts_with("crates/"),
            "{file}"
        );
        assert!(place["line"].as_u64().is_some(), "{place}");
        assert_no_marker(&place.to_string());
    }
    assert!(held["log_since_ms"].as_u64().is_some(), "{held}");
    assert_eq!(asked(dir.path(), "/api/logs").0, 401);
    let (status, body) = asked(dir.path(), "/api/debug-report?log_text=true");
    assert_eq!(status, 200, "{body}");
    assert_eq!(asked(dir.path(), "/api/logs?log_text=true").0, 401);
    let with_text: Value = serde_json::from_str(&body).expect("the report is JSON");
    let lines = with_text["log_lines"].as_array().expect("the lines");
    let warned = |line: &Value| {
        let line = line.as_str().unwrap_or_default();
        line.contains(NO_ACCOUNT) && line.contains("marker-data-")
    };
    assert_eq!(
        lines.iter().filter(|line| warned(line)).count(),
        1,
        "{body}"
    );
    stop(server);
    // After the stop, which writes the last line, so the text and the path were there to hide.
    let log = std::fs::read_to_string(dir.path().join("run-1.log")).expect("the log");
    let warned = log.lines().find(|line| line.contains(NO_ACCOUNT));
    assert!(
        warned.is_some_and(|line| line.contains("marker-data-")),
        "{log}"
    );
}

/// The flag that adds the text of the log.
const FLAG: &[&str] = &["--include-log-text"];

/// The start of what the command says for [`FLAG`].
const WARNED: &str = "--include-log-text adds log-lines.txt";

/// `--include-log-text` adds the text of the warnings and errors in a file of its own, and the other
/// files keep their stand-ins. The command says what the text can hold before it asks or writes
/// anything, so it says so where the write fails too. Without the flag there is no such file and no such
/// word. Breaks: the flag on by default, an `INFO` line.
#[test]
#[cfg(target_os = "linux")]
fn only_the_flag_adds_the_text_of_the_log() {
    let dir = configured();
    let (server, _) = measured(dir.path());
    change_zone(dir.path(), "marker-lan");
    report_with_the_warning(dir.path());
    let (path, output) = report_with(dir.path(), dir.path(), "text.tar.gz", FLAG);
    assert!(output.status.success(), "{}", said(&output));
    let warned = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        warned.contains(WARNED) && warned.contains("no stand-ins"),
        "{warned}"
    );
    let mut files = files_of(&path);
    // Both texts name the servers that a line can name, not the clients alone.
    let readme = files["README.txt"].replace('\n', " ");
    for text in [&warned, &readme] {
        assert!(
            text.contains("clients and of other servers, such as a forwarder"),
            "{text}"
        );
    }
    let manifest = parsed(&files, "manifest.json");
    assert_eq!(manifest["log_text"], json!(true));
    assert_eq!(manifest["missing"], json!([]));
    let lines = files.remove("log-lines.txt").expect("the text");
    let found = |line: &&str| line.contains(NO_ACCOUNT) && line.contains("marker-data-");
    assert_eq!(lines.lines().filter(found).count(), 1, "{lines}");
    for line in lines.lines() {
        assert!(line.contains(" WARN ") || line.contains("ERROR "), "{line}");
    }
    for text in files.values() {
        assert_no_marker(text);
    }

    // The path is taken, and the warning still comes first.
    let (_, output) = report_with(dir.path(), dir.path(), "text.tar.gz", FLAG);
    let words = String::from_utf8_lossy(&output.stderr).into_owned();
    let (first, then) = (words.find(WARNED), words.find("is there already"));
    assert!(first.is_some() && first < then, "{words}");

    let (path, output) = report(dir.path(), "plain.tar.gz");
    assert!(!said(&output).contains("log-lines"), "{}", said(&output));
    let files = unpacked(&path);
    assert!(!files.contains_key("log-lines.txt"));
    assert_eq!(parsed(&files, "manifest.json")["log_text"], json!(false));
    stop(server);

    let (path, output) = report_with(dir.path(), dir.path(), "stopped.tar.gz", FLAG);
    assert!(output.status.success(), "{}", said(&output));
    let manifest = parsed(&unpacked(&path), "manifest.json");
    assert_eq!(manifest["log_text"], json!(true));
    let missing = manifest["missing"].as_array().expect("a list");
    assert!(
        missing.contains(&json!({"part": "log lines", "why": "no_server"})),
        "{manifest}"
    );
}

/// The mode, the inode, the two times with their fractions, and the bytes.
type Entry = (u32, u64, [i64; 4], Vec<u8>);

/// Everything under `root`: the kind, the mode, the times and the bytes of each entry by its path.
/// The time of the last read is not here, because a read is what the command does.
fn everything(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut found = BTreeMap::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for path in std::fs::read_dir(&folder)
            .expect("a folder")
            .map(|entry| entry.expect("an entry").path())
            .chain([folder.clone()])
        {
            let meta = std::fs::symlink_metadata(&path).expect("an entry");
            if meta.is_dir() && path != folder {
                folders.push(path);
                continue;
            }
            let bytes = if meta.is_file() {
                std::fs::read(&path).expect("a file")
            } else {
                Vec::new()
            };
            let entry = (
                meta.mode(),
                meta.ino(),
                [
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                ],
                bytes,
            );
            found.insert(path, entry);
        }
    }
    found
}

/// The parts that only a running server gives.
fn assert_live(files: &BTreeMap<String, String>) {
    let server = &parsed(files, "versions.json")["server"];
    assert_eq!(server["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(server["waits_for_restart"], json!([]));
    let health = parsed(files, "health.json");
    assert_eq!(health["live"], json!(true));
    assert!(health.get("unlisted").is_none(), "{health}");
    let counters = &files["counters.txt"];
    assert!(counters.contains("# TYPE dns_"), "{counters}");
    assert!(!counters.contains("unlisted"), "{counters}");
    assert!(!counters.contains("no row"), "{counters}");
    let places = parsed(files, "log-places.json");
    assert!(places["since_ms"].as_u64().is_some(), "{places}");
    for place in places["places"].as_array().expect("a list") {
        assert!(place["line"].as_u64().is_some(), "{place}");
        for key in ["level", "target", "file"] {
            assert_ne!(place[key], json!("other"), "{place}");
        }
    }
    let revisions = parsed(files, "revisions.json");
    let newest = &revisions["revisions"][0];
    assert_eq!(newest["running"], json!(true), "{revisions}");
    assert_eq!(newest["state"], json!("activated"));
    assert!(newest.get("actor").is_none() && newest.get("summary").is_none());
}

/// A name has one stand-in in the files of the configuration and in the parts of the server. The
/// metrics are off, so the last change is the first part of the server that names a zone, and it names
/// the second zone alone. No word of a refused change goes out. A run that numbers those parts on their
/// own gives it the number of the first. The counters are then missing, with their word. Break: the
/// stand-ins of the server numbered on their own.
#[test]
fn a_zone_has_one_stand_in_in_every_file() {
    let dir = configured();
    let (server, _) = started(dir.path(), 1);
    change_zone(dir.path(), "marker-lan");
    // A change that the server refuses, whose words in the health name the text of the operator.
    std::fs::write(
        dir.path().join("config/blocking.toml"),
        "mode = \"marker-mode\"\n",
    )
    .expect("a file");
    let began = std::time::Instant::now();
    while !asked(dir.path(), "/api/health").1.contains("marker-mode") {
        assert!(
            began.elapsed().as_secs() < 60,
            "the health names no refusal"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let (path, output) = report(dir.path(), "report.tar.gz");
    stop(server);
    assert!(output.status.success(), "{}", said(&output));
    let files = unpacked(&path);
    let zones: Vec<_> = parsed(&files, "config.json")["settings"]["files"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|file| file["zone"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(zones, ["zone-1", "zone-2"]);
    if !PROVES {
        let manifest = parsed(&files, "manifest.json");
        assert_eq!(manifest["missing"], no_live("unproven"));
        return;
    }
    let revisions = parsed(&files, "revisions.json");
    let rows = revisions["revisions"].as_array().expect("a list");
    let changed: Vec<_> = rows
        .iter()
        .filter_map(|row| row["files"][0]["of"]["zone"].as_str())
        .collect();
    assert_eq!(changed, ["zone-2"], "{revisions}");
    let health = parsed(&files, "health.json");
    assert!(health["last_failure"]["at"].as_u64().is_some(), "{health}");
    assert!(health["last_failure"].get("problem").is_none(), "{health}");
    assert_eq!(
        parsed(&files, "manifest.json")["missing"],
        json!([{"part": "counters", "why": "not_measured"}])
    );
}

/// The archive with the state root of one server and the runtime directory of another holds the
/// configuration of the first and nothing of the second. A server that runs another revision than the
/// saved one is said to. Breaks: the socket asked with no look at the lock, `true` for each revision.
#[test]
fn the_archive_mixes_no_two_servers_and_no_two_revisions() {
    let (dir, other) = (configured(), configured());
    let (server, _) = started(dir.path(), 1);
    let (second, _) = started(other.path(), 1);
    let path = dir.path().join("mixed.tar.gz");
    let output = Command::new(BINARY)
        .args(["debug-bundle", "--data-dir"])
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(other.path().join("run"))
        .arg("--output")
        .arg(&path)
        .output()
        .expect("the command runs");
    assert!(output.status.success(), "{}", said(&output));
    let files = unpacked(&path);
    let manifest = parsed(&files, "manifest.json");
    assert_eq!(manifest["server"], json!("unknown"));
    assert_eq!(manifest["same_revision"], json!(null));
    let why = if PROVES { "other_server" } else { "unproven" };
    assert_eq!(manifest["missing"], no_live(why));
    assert!(files.contains_key("config.json") && !files.contains_key("health.json"));
    stop(second);

    // The pointer goes back to the revision before, as it moves ahead of the server in a change.
    let pointer = dir.path().join("state/generations/current");
    let before = std::fs::read(&pointer).expect("the pointer");
    change_zone(dir.path(), "marker-lan");
    std::fs::write(&pointer, before).expect("the pointer goes back");
    let (path, output) = report(dir.path(), "behind.tar.gz");
    stop(server);
    assert!(output.status.success(), "{}", said(&output));
    let manifest = parsed(&unpacked(&path), "manifest.json");
    let same = PROVES.then_some(false);
    assert_eq!(manifest["same_revision"], json!(same), "{manifest}");
}

/// The archive of a running server and of the same server stopped: the files, the words, and no text
/// of the operator. Breaks: a path of a root kept in the manifest, a name in a header, the server
/// `connected` always, a name of a zone kept.
#[test]
fn the_archive_says_what_runs_and_names_nothing() {
    let dir = configured();
    let (server, _) = measured(dir.path());
    with_secrets(dir.path());
    change_zone(dir.path(), "marker-lan");
    planted(dir.path());
    planted_in_the_answers(dir.path());
    // The path of the output has no marker, so what the command prints has none either.
    let folder = tempfile::tempdir().expect("a folder");
    let (live, output) = report_with(dir.path(), folder.path(), "live.tar.gz", &[]);
    assert_no_marker(&said(&output));
    assert!(output.status.success(), "{}", said(&output));
    let printed = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(printed.contains("read it before you share it"), "{printed}");
    assert!(printed.contains("  config.json, "), "{printed}");
    let owner = format!(
        "the user {} owns the file, and its mode is 0600",
        rustix::process::geteuid()
    );
    assert!(printed.contains(&owner), "{printed}");
    stop(server);
    let (still, output) = report_with(dir.path(), folder.path(), "stopped.tar.gz", &[]);
    assert_no_marker(&said(&output));
    assert!(output.status.success(), "{}", said(&output));

    let running = if PROVES { "connected" } else { "unknown" };
    for (path, state) in [(&live, running), (&still, "not_connected")] {
        let mode = std::fs::metadata(path).expect("the archive").permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        let files = unpacked(path);
        let names: Vec<_> = files.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            match state {
                "connected" => vec![
                    "README.txt",
                    "config.json",
                    "counters.txt",
                    "health.json",
                    "log-places.json",
                    "manifest.json",
                    "revisions.json",
                    "versions.json",
                ],
                _ => vec![
                    "README.txt",
                    "config.json",
                    "manifest.json",
                    "versions.json"
                ],
            }
        );
        for text in files.values() {
            assert_no_marker(text);
        }

        let manifest = parsed(&files, "manifest.json");
        assert_eq!(manifest["format"], json!(1));
        assert_eq!(manifest["server"], json!(state));
        assert_eq!(manifest["log_text"], json!(false));
        let same = (state == "connected").then_some(true);
        assert_eq!(manifest["same_revision"], json!(same));
        match state {
            "connected" => {
                assert_eq!(manifest["missing"], json!([]));
                assert_live(&files);
            }
            _ => {
                let why = if state == "unknown" {
                    "unproven"
                } else {
                    "no_server"
                };
                assert_eq!(manifest["missing"], no_live(why));
                assert_eq!(parsed(&files, "versions.json")["server"], json!(null));
            }
        }
        for held in manifest["files"].as_array().expect("a list") {
            let text = &files[held["name"].as_str().expect("a name")];
            assert_eq!(held["bytes"], json!(text.len()));
        }

        let versions = parsed(&files, "versions.json");
        assert_eq!(versions["command"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(versions["system"]["os"], std::env::consts::OS);
        assert!(versions["free_bytes"]["state"].as_u64().is_some());

        let config = parsed(&files, "config.json");
        let settings = &config["settings"];
        assert_eq!(settings["from"], json!("saved_revision"));
        assert!(settings["revision"].as_u64().is_some(), "{settings}");
        let shown = settings["files"].as_array().expect("a list");
        let kinds: Vec<_> = shown.iter().map(|file| &file["file"]).collect();
        assert_eq!(
            kinds,
            [
                "node.toml",
                "server.toml",
                "blocking.toml",
                "clients.toml",
                "sign-in.toml",
                "zone.toml",
                "zone.toml"
            ]
        );
        assert!(shown.iter().all(|file| file["read"] == json!("read")));
        assert_eq!(
            shown[1]["settings"]["forwarders"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(shown[2]["settings"]["block"], json!(1));
        let checks = config["config_root"]["files"].as_array().expect("a list");
        assert!(
            checks
                .iter()
                .all(|file| file["same_as_saved"] == json!(true) && file["refused"].is_null()),
            "{checks:?}"
        );
        assert_eq!(config["config_root"]["only_in_saved"], json!(0));
    }
}

/// With the server stopped, the command changes no root and opens no file but those that hold the
/// configuration. Breaks: a file made in the state root, the lock taken, the keys of TSIG read, an
/// unknown file of the config root read.
#[test]
#[cfg(target_os = "linux")]
fn the_command_changes_no_root_and_opens_no_secret() {
    let dir = stopped();
    let config = dir.path().join("config");
    let state = dir.path().join("state");
    std::fs::write(config.join("marker.pem"), "a marker of a key").expect("a file beside");
    std::fs::write(config.join("zones/lab-test/marker.key"), "a marker").expect("a stray file");
    let before = [everything(&config), everything(&state)];
    let secrets: Vec<_> = before[1]
        .keys()
        .filter(|path| path.starts_with(state.join("secrets")) && path.is_file())
        .collect();
    assert!(secrets.len() >= 2, "the key and the password: {secrets:?}");

    let is_configuration = |file: &Path| {
        let name = file.file_name().expect("a name").to_string_lossy();
        [
            "current",
            "node.toml",
            "server.toml",
            "blocking.toml",
            "clients.toml",
            "sign-in.toml",
            "zone.toml",
        ]
        .contains(&&*name)
            || name.ends_with(".zone")
    };
    // The command opens the same files in each run, and a scanner of the machine opens one file once. So
    // the command opened what each run shows.
    let run = |name: &str| {
        Opens::wait_for_none(&[&config, &state]);
        let watch = Opens::of(&[&config, &state]);
        let (path, output) = report(dir.path(), name);
        assert!(output.status.success(), "{}", said(&output));
        (path, watch.seen())
    };
    let (path, mut opened) = run("report.tar.gz");
    for again in ["again-1.tar.gz", "again-2.tar.gz"] {
        if opened.iter().all(|file| is_configuration(file)) {
            break;
        }
        let (_, then) = run(again);
        opened.retain(|file| then.contains(file));
    }
    let others: Vec<_> = opened
        .iter()
        .filter(|file| !is_configuration(file))
        .collect();
    assert!(others.is_empty(), "the command opened {others:?}");
    assert!(opened.contains(&config.join("server.toml")), "{opened:?}");
    assert_eq!(before, [everything(&config), everything(&state)]);

    // The watch sees the open of a secret, so its silence above says something.
    let watch = Opens::of(&[&config, &state]);
    std::fs::read(secrets[0]).expect("the secret");
    assert_eq!(watch.seen(), BTreeSet::from([secrets[0].clone()]));

    let files = unpacked(&path);
    let root = &parsed(&files, "config.json")["config_root"];
    assert_eq!(root["not_opened"], json!(1));
    let stray = root["files"]
        .as_array()
        .expect("a list")
        .iter()
        .find(|file| file["read"] == json!("not_opened"))
        .expect("the stray file");
    assert_eq!(stray["file"], json!("stray"));
    assert_eq!(stray["same_as_saved"], json!(null));
    for text in files.values() {
        assert_no_marker(text);
    }
}

/// The files opened under some folders since this began.
#[cfg(target_os = "linux")]
struct Opens {
    queue: std::os::fd::OwnedFd,
    folders: BTreeMap<i32, PathBuf>,
}

#[cfg(target_os = "linux")]
impl Opens {
    fn of(roots: &[&Path]) -> Self {
        use rustix::fs::inotify;

        let queue = inotify::init(inotify::CreateFlags::NONBLOCK).expect("a queue of events");
        let mut folders = BTreeMap::new();
        let mut waiting: Vec<_> = roots.iter().map(|root| root.to_path_buf()).collect();
        while let Some(folder) = waiting.pop() {
            for entry in std::fs::read_dir(&folder).expect("a folder") {
                let entry = entry.expect("an entry");
                if entry.file_type().expect("a kind").is_dir() {
                    waiting.push(entry.path());
                }
            }
            let watch = inotify::add_watch(&queue, &folder, inotify::WatchFlags::OPEN)
                .expect("a watch of a folder");
            folders.insert(watch, folder);
        }
        Self { queue, folders }
    }

    /// Wait until no program opened a file under `roots` for a while. A scanner of the machine opens
    /// each new file a moment after its write, and that says nothing of the command.
    fn wait_for_none(roots: &[&Path]) {
        for _ in 0..40 {
            let watch = Self::of(roots);
            std::thread::sleep(std::time::Duration::from_millis(250));
            if watch.seen().is_empty() {
                return;
            }
        }
        panic!("another program opens the files of the roots without an end");
    }

    /// The files, and not the folders, which a listing opens.
    fn seen(self) -> BTreeSet<PathBuf> {
        use rustix::fs::inotify;

        let mut buffer = [std::mem::MaybeUninit::uninit(); 65_536];
        let mut events = inotify::Reader::new(&self.queue, &mut buffer);
        let mut seen = BTreeSet::new();
        loop {
            match events.next() {
                Ok(event) => {
                    assert!(!event.events().contains(inotify::ReadFlags::QUEUE_OVERFLOW));
                    if event.events().contains(inotify::ReadFlags::ISDIR) {
                        continue;
                    }
                    let name = event.file_name().expect("the name of a file");
                    let name = name.to_str().expect("a name of text");
                    seen.insert(self.folders[&event.wd()].join(name));
                }
                Err(rustix::io::Errno::AGAIN) => return seen,
                Err(error) => panic!("the queue of events: {error}"),
            }
        }
    }
}

/// The command writes over nothing and into no root, and it leaves the file that is there as it is.
/// Break: an open that truncates, a check of the roots left out.
#[test]
fn the_output_is_a_new_file_outside_the_roots() {
    let dir = configured();
    let path = dir.path().join("report.tar.gz");
    std::fs::write(&path, "a file of the operator").expect("a file");
    let (_, output) = report(dir.path(), "report.tar.gz");
    assert!(!output.status.success());
    assert!(
        said(&output).contains("is there already"),
        "{}",
        said(&output)
    );
    assert_eq!(
        std::fs::read(&path).expect("the file"),
        b"a file of the operator"
    );
    std::os::unix::fs::symlink("elsewhere", dir.path().join("link.tar.gz")).expect("a link");
    let (_, output) = report(dir.path(), "link.tar.gz");
    assert!(!output.status.success());
    assert!(!dir.path().join("elsewhere").exists());

    let (inside, output) = report(dir.path(), "config/zones/report.tar.gz");
    assert!(!output.status.success());
    assert!(
        said(&output).contains("a root that the server runs on"),
        "{}",
        said(&output)
    );
    assert!(!inside.exists());
}

/// A server that never started has a config root alone, and a report then holds its files. The state
/// root stays absent. Breaks: the state root made, no settings where no revision runs.
#[test]
fn a_server_that_never_started_has_a_report() {
    let dir = configured();
    std::fs::write(dir.path().join("config/server.toml"), "forwarders = 7\n").expect("a file");
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    assert!(!dir.path().join("state").exists());
    let files = unpacked(&path);
    let manifest = parsed(&files, "manifest.json");
    assert_eq!(manifest["server"], json!("not_connected"));
    assert_eq!(
        manifest["missing"][0],
        json!({"part": "saved revision", "why": "no_revision"})
    );
    let config = parsed(&files, "config.json");
    assert_eq!(config["settings"]["from"], json!("config_root"));
    assert_eq!(config["settings"]["revision"], json!(null));
    assert_eq!(config["settings"]["files"][0]["read"], json!("absent"));
    assert_eq!(config["settings"]["files"][1]["settings"], json!(null));
    let checks = config["config_root"]["files"].as_array().expect("a list");
    let server = checks
        .iter()
        .find(|file| file["file"] == json!("server.toml"))
        .expect("server.toml");
    assert!(!server["refused"].is_null(), "{server}");
    assert_eq!(server["same_as_saved"], json!(null));

    let empty = tempfile::tempdir().expect("a folder");
    let (path, output) = report(empty.path(), "report.tar.gz");
    assert!(!output.status.success());
    assert!(
        said(&output).contains("there is no config root"),
        "{}",
        said(&output)
    );
    assert!(!path.exists());
}

/// A `bootstrap.toml` that does not read can be the bug, so it stops no report, and the manifest names
/// it. The runtime directory is a guess where no flag names it, so its socket is not asked. The words
/// about this file come before the command asks or writes, and what it says for the text of the log
/// comes before them. Breaks: the command stops there, the manifest leaves the file out, the socket of a
/// guess asked, the text of the log named after the write.
#[test]
fn a_damaged_bootstrap_stops_no_report() {
    let dir = configured();
    std::fs::write(dir.path().join("config/bootstrap.toml"), "marker = [\n").expect("a file");
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    assert!(
        said(&output).contains("bootstrap.toml"),
        "{}",
        said(&output)
    );
    let named = json!({"part": "bootstrap.toml", "why": "unreadable"});
    let manifest = parsed(&unpacked(&path), "manifest.json");
    assert_eq!(manifest["missing"][0], named);
    assert_eq!(manifest["server"], json!("not_connected"));

    let path = dir.path().join("guessed.tar.gz");
    let output = Command::new(BINARY)
        .args(["debug-bundle", "--data-dir"])
        .arg(dir.path())
        .arg("--output")
        .arg(&path)
        .output()
        .expect("the command runs");
    assert!(output.status.success(), "{}", said(&output));
    let manifest = parsed(&unpacked(&path), "manifest.json");
    assert_eq!(manifest["server"], json!("unknown"));
    let missing = manifest["missing"].as_array().expect("a list");
    assert_eq!(missing[0], named);
    let not_asked = |part: &&Value| part["why"] == "not_asked";
    assert_eq!(missing.iter().filter(not_asked).count(), 5, "{manifest}");

    let (_, output) = report_with(dir.path(), dir.path(), "text.tar.gz", FLAG);
    assert!(output.status.success(), "{}", said(&output));
    let words = String::from_utf8_lossy(&output.stderr).into_owned();
    let (first, then) = (words.find(WARNED), words.find("bootstrap.toml"));
    assert!(first.is_some() && first < then, "{words}");
}

/// Run `command` to its end, which comes in a short time with the pipe `pipe` in the place of a file.
fn ends(command: &mut Command, pipe: &Path) {
    let mut process = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the command starts");
    let began = std::time::Instant::now();
    let status = loop {
        if let Some(status) = process.try_wait().expect("a status") {
            break status;
        }
        if began.elapsed() > std::time::Duration::from_secs(20) {
            let _ = process.kill();
            let _ = process.wait();
            panic!("the command waits on {}", pipe.display());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
}

/// A named pipe in the place of the state root holds no report, and the parts of the disk are there.
/// Break: an open that waits for a writer.
#[test]
fn a_pipe_as_the_state_root_holds_no_report() {
    let dir = configured();
    let pipe = dir.path().join("pipe");
    let made = Command::new("mkfifo").arg(&pipe).status();
    assert!(made.expect("mkfifo runs").success());
    let path = dir.path().join("report.tar.gz");
    ends(
        Command::new(BINARY)
            .args(["debug-bundle", "--config-dir"])
            .arg(dir.path().join("config"))
            .arg("--state-dir")
            .arg(&pipe)
            .arg("--runtime-dir")
            .arg(dir.path().join("run"))
            .arg("--output")
            .arg(&path),
        &pipe,
    );
    let files = unpacked(&path);
    assert!(files.contains_key("config.json"));
    let manifest = parsed(&files, "manifest.json");
    assert_eq!(manifest["server"], json!("not_connected"));
}

/// A named pipe in the place of `bootstrap.toml` or of the pointer holds no report. Break: a plain
/// read of either.
#[test]
fn a_pipe_in_a_root_holds_no_report() {
    let dir = configured();
    let pointer = dir.path().join("state/generations/current");
    std::fs::create_dir_all(pointer.parent().expect("a folder")).expect("the state root");
    for (pipe, part) in [
        (dir.path().join("config/bootstrap.toml"), "bootstrap.toml"),
        (pointer, "saved revision"),
    ] {
        let made = Command::new("mkfifo").arg(&pipe).status();
        assert!(made.expect("mkfifo runs").success());
        let path = dir.path().join("report.tar.gz");
        ends(
            Command::new(BINARY)
                .args(["debug-bundle", "--data-dir"])
                .arg(dir.path())
                .arg("--runtime-dir")
                .arg(dir.path().join("run"))
                .arg("--output")
                .arg(&path),
            &pipe,
        );
        let manifest = parsed(&unpacked(&path), "manifest.json");
        assert_eq!(
            manifest["missing"][0],
            json!({"part": part, "why": "unreadable"})
        );
        std::fs::remove_file(pipe).expect("the pipe goes");
        std::fs::remove_file(path).expect("the archive goes");
    }
}

/// A standard error that nobody reads changes neither the archive nor the exit code. Break: a print
/// that panics.
#[test]
fn a_closed_standard_error_changes_no_exit_code() {
    let dir = configured();
    std::fs::write(dir.path().join("config/bootstrap.toml"), "marker = [\n").expect("a file");
    let path = dir.path().join("report.tar.gz");
    // The second run meets the file of the first, so it fails and has a line to say.
    for code in [0, 1] {
        let (reader, closed) = std::io::pipe().expect("a pipe");
        drop(reader);
        let status = Command::new(BINARY)
            .args(["debug-bundle", "--data-dir"])
            .arg(dir.path())
            .arg("--runtime-dir")
            .arg(dir.path().join("run"))
            .arg("--output")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(closed)
            .status()
            .expect("the command runs");
        assert_eq!(status.code(), Some(code));
    }
    unpacked(&path);
}

/// A file that the server refuses to read shows no settings, and not the defaults of an absent file.
/// Break: the settings kept.
#[test]
fn a_file_that_does_not_read_shows_no_settings() {
    let dir = configured();
    let config = dir.path().join("config");
    std::os::unix::fs::symlink("server.toml", config.join("node.toml")).expect("a link");
    std::fs::write(config.join("server.toml"), b"# marker \xff\n").expect("a file");
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    let read = parsed(&unpacked(&path), "config.json");
    for (at, word) in [(0, "link"), (1, "not_text")] {
        let shown = &read["settings"]["files"][at];
        assert_eq!(shown["read"], json!(word), "{shown}");
        assert_eq!(shown["settings"], json!(null), "{shown}");
        assert_eq!(shown["refused"], json!(null), "{shown}");
    }
}

/// With no path, the archive goes to the current directory under a name with the time.
#[test]
fn the_archive_has_a_name_of_its_own() {
    let dir = configured();
    let into = tempfile::tempdir().expect("a folder");
    let output = Command::new(BINARY)
        .args(["debug-bundle", "--data-dir"])
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path().join("run"))
        .current_dir(into.path())
        .output()
        .expect("the command runs");
    assert!(output.status.success(), "{}", said(&output));
    let made: Vec<_> = std::fs::read_dir(into.path())
        .expect("the folder")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("text")
        })
        .collect();
    assert_eq!(made.len(), 1);
    assert!(
        made[0].starts_with("tadoru-debug-") && made[0].ends_with(".tar.gz"),
        "{made:?}"
    );
}

/// The running revision is judged as the start judges it, and the config root as a change. A
/// forwarder under `onion` with addresses is served with a warning, and no change takes it. The
/// warning names the host, and no stream of the command shows it. Break: one judge for both.
#[test]
fn a_running_revision_shows_what_no_change_is_taken_for() {
    let dir = stopped();
    let revision = witness::revision(dir.path());
    let running = dir
        .path()
        .join("state/generations")
        .join(revision.trim())
        .join("server.toml");
    assert!(running.exists(), "{}", running.display());
    let text = "forwarders = [\"tls://marker.onion (198.51.100.7)\"]\n";
    for file in [running, dir.path().join("config/server.toml")] {
        std::fs::write(file, text).expect("server.toml");
    }
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    // The line of the output names the path that the test gave.
    let line = said(&output).replace(&*dir.path().to_string_lossy(), "");
    assert_no_marker(&line);
    let config = parsed(&unpacked(&path), "config.json");
    assert_no_marker(&config.to_string());
    let shown = &config["settings"]["files"][1];
    assert_eq!(shown["file"], json!("server.toml"));
    assert!(shown["settings"]["forwarders"].is_array(), "{shown}");
    let checks = config["config_root"]["files"].as_array().expect("a list");
    let server = checks
        .iter()
        .find(|file| file["file"] == json!("server.toml"))
        .expect("server.toml");
    assert_eq!(server["refused"]["setting"], json!("forwarders[0]"));
    assert_eq!(server["same_as_saved"], json!(true));
}

/// Another user is refused before the command reads a root or makes the file, and the owner of the
/// config root counts where there is no state root. `/` is the root of another user here, so the test
/// says nothing where root runs it. Breaks: the owner not looked at, the owner of the state root
/// alone, `bootstrap.toml` read first.
#[test]
fn another_user_has_no_report() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = configured();
    let config = dir.path().join("config");
    std::fs::write(config.join("bootstrap.toml"), "marker = [\n").expect("a file");
    let path = dir.path().join("report.tar.gz");
    let root = Path::new("/");
    for (state, config, kind) in [
        (root, &*config, "state"),
        (&*dir.path().join("absent"), root, "config"),
    ] {
        let output = Command::new(BINARY)
            .args(["debug-bundle", "--state-dir"])
            .arg(state)
            .arg("--config-dir")
            .arg(config)
            .arg("--output")
            .arg(&path)
            .output()
            .expect("the command runs");
        assert_eq!(output.status.code(), Some(1));
        let said = said(&output);
        let refused = format!("the {kind} root / belongs to the user 0");
        assert!(said.contains(&refused), "{said}");
        assert!(!said.contains("bootstrap.toml"), "{said}");
        assert!(!path.exists());
    }
}
