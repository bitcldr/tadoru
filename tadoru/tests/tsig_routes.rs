//! The routes of the TSIG keys through the built server, over the socket with the word of the
//! kernel, with the log in JSON: an add with a made secret, one with base64, one with text that
//! needs escapes, the list, a repeat with an `Idempotency-Key`, a remove, and the document of the
//! API. After the stop, no file under the data directory but the key file, no line of the log and
//! no answer but the one 201 of the made secret holds a form of a secret, and the rows of the
//! commands, the audit and the keyed answers are as a start with no request left them.

#![allow(clippy::expect_used)]

mod common;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// A secret given as text, which needs escapes in JSON: a quote, a backslash, a letter outside
/// ASCII and a character outside the plane of the first 65,536 points.
const TEXT: &str = "MARKER-8b-text \"quoted\" back\\slash caf\u{e9} \u{1f600} end";

/// The same text as the body sends it, with `\u` escapes and a surrogate pair.
const TEXT_SENT: &str = r#"MARKER-8b-text \"quoted\" back\\slash caf\u00e9 \ud83d\ude00 end"#;

/// The octets of a secret given as base64.
const OCTETS: &[u8] = b"MARKER-8b-base64\x00\x01\xff octets of the peer";

/// A process of this test, killed when the test ends if it still runs.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Roots {
    dir: tempfile::TempDir,
}

impl Roots {
    fn new() -> Self {
        let roots = Self {
            dir: tempfile::tempdir().expect("a temporary directory"),
        };
        std::fs::create_dir_all(roots.dir.path().join("config")).expect("the config root");
        std::fs::create_dir_all(roots.runtime()).expect("the runtime root");
        let listen = format!("127.0.0.1:{}", common::port());
        std::fs::write(
            roots.dir.path().join("config/node.toml"),
            format!(
                "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
                 log_format = \"json\"\n"
            ),
        )
        .expect("node.toml can be written");
        roots
    }

    fn runtime(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn log_path(&self, run: usize) -> PathBuf {
        self.dir.path().join(format!("server-{run}.log"))
    }

    /// Start the server, with its output in the log of `run`, and wait for its socket.
    fn start(&self, run: usize) -> Running {
        let log = std::fs::File::create(self.log_path(run)).expect("the log");
        let mut server = Running(
            Command::new(BINARY)
                .arg("--data-dir")
                .arg(self.dir.path())
                .arg("--runtime-dir")
                .arg(self.runtime())
                .env_remove("TADORU_LOG")
                .env_remove("TADORU_LOG_FORMAT")
                .env_remove("RUST_LOG")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone().expect("the log twice")))
                .stderr(log)
                .spawn()
                .expect("the server starts"),
        );
        let socket = self.runtime().join("api.sock");
        let began = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            if let Some(status) = server.0.try_wait().expect("a status") {
                panic!("the server ended with {status}");
            }
            assert!(began.elapsed() < LIMIT, "no socket");
            std::thread::sleep(Duration::from_millis(50));
        }
        server
    }

    /// Stop the server and wait for its exit, so no write of it still runs.
    fn stop(&self, mut server: Running) {
        rustix::process::kill_process(
            rustix::process::Pid::from_child(&server.0),
            rustix::process::Signal::TERM,
        )
        .expect("the server is told to stop");
        let began = Instant::now();
        loop {
            if let Some(status) = server.0.try_wait().expect("a status") {
                assert!(status.success(), "the stop ended with {status}");
                return;
            }
            assert!(began.elapsed() < LIMIT, "the server did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One request over the socket, as HTTP/1.0, with no credential: the status, the head and the
    /// body.
    fn request(&self, line: &str, headers: &str, body: &str) -> (u16, String, String) {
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
            "{line} HTTP/1.0\r\nHost: localhost\r\n{headers}\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("the request goes");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("the answer reads");
        let answer = String::from_utf8(answer).expect("an answer in UTF-8");
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (status, head.to_owned(), body.to_owned())
    }
}

/// The forms that a secret can take in text: its octets, base64, hex in both cases, the text where
/// it is UTF-8, and its JSON string.
fn forms(octets: &[u8]) -> Vec<Vec<u8>> {
    let hex: String = octets.iter().map(|octet| format!("{octet:02x}")).collect();
    let mut forms = vec![
        octets.to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(octets)
            .into_bytes(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
    ];
    if let Ok(text) = std::str::from_utf8(octets) {
        let quoted = serde_json::to_string(text).expect("a JSON string");
        forms.push(quoted.trim_matches('"').as_bytes().to_vec());
    }
    forms
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// No string in `value` holds a form of a secret, read after its JSON escapes.
fn no_secret_in(value: &serde_json::Value, secrets: &[Vec<u8>], whole: &str) {
    match value {
        serde_json::Value::String(text) => {
            for secret in secrets {
                for form in forms(secret) {
                    assert!(!holds(text.as_bytes(), &form), "{whole}");
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                no_secret_in(item, secrets, whole);
            }
        }
        serde_json::Value::Object(members) => {
            for (key, item) in members {
                no_secret_in(&serde_json::Value::String(key.clone()), secrets, whole);
                no_secret_in(item, secrets, whole);
            }
        }
        _ => {}
    }
}

/// Every regular file under `dir`, but `skip`. An entry that is neither a file nor a directory, or
/// that does not read, fails the test.
fn files_under(dir: &Path, skip: &Path, found: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).expect("a directory reads") {
        let path = entry.expect("an entry reads").path();
        let kind = std::fs::symlink_metadata(&path)
            .expect("an entry has its kind")
            .file_type();
        if kind.is_dir() {
            files_under(&path, skip, found);
        } else if kind.is_file() {
            if path != skip {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("{} does not read: {error}", path.display()));
                found.push((path, bytes));
            }
        } else if kind.is_socket() {
            // The socket of the API, which holds no bytes.
        } else {
            panic!("{} is neither a file nor a directory", path.display());
        }
    }
}

/// Each SQLite store of the state root, in the order of its name: `state.sqlite`, and the ledger
/// file of an older build that keeps the part `control` in a file of its own.
fn stores(state: &Path) -> Vec<PathBuf> {
    let mut stores: Vec<PathBuf> = std::fs::read_dir(state)
        .expect("the state root reads")
        .map(|entry| entry.expect("an entry reads").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "sqlite")
        })
        .collect();
    stores.sort();
    assert!(!stores.is_empty(), "no store in {}", state.display());
    stores
}

/// The rows of each table of a command, of its audit and of a keyed answer, in every store of the
/// state root, read with the server stopped, and every text and blob cell of every table.
fn rows_and_cells(state: &Path) -> (Vec<(String, i64)>, Vec<Vec<u8>>) {
    let mut counts = Vec::new();
    let mut cells = Vec::new();
    let mut every = Vec::new();
    for path in stores(state) {
        let named = path
            .file_name()
            .expect("a store has a name")
            .to_string_lossy()
            .into_owned();
        let tables = rows_of(&path, &named, &mut counts, &mut cells);
        every.extend(tables);
    }
    for wanted in ["commands", "record_changes"] {
        assert!(
            every.iter().any(|table| table == wanted),
            "no table {wanted}: {every:?}"
        );
    }
    (counts, cells)
}

/// The rows and cells of the store at `path`, whose counts carry `named`, and the names of its
/// tables.
fn rows_of(
    path: &Path,
    named: &str,
    counts: &mut Vec<(String, i64)>,
    cells: &mut Vec<Vec<u8>>,
) -> Vec<String> {
    let store = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("a store opens");
    let tables: Vec<String> = store
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .expect("the tables")
        .query_map([], |row| row.get(0))
        .expect("the tables read")
        .collect::<Result<_, _>>()
        .expect("each table reads");
    for table in &tables {
        let quoted = table.replace('"', "\"\"");
        let mut rows = store
            .prepare(&format!("SELECT * FROM \"{quoted}\""))
            .expect("the rows");
        let columns = rows.column_count();
        let mut read = rows.query([]).expect("the rows read");
        let mut count = 0;
        while let Some(row) = read.next().expect("a row reads") {
            count += 1;
            for column in 0..columns {
                match row.get_ref(column).expect("a cell reads") {
                    rusqlite::types::ValueRef::Text(bytes)
                    | rusqlite::types::ValueRef::Blob(bytes) => cells.push(bytes.to_vec()),
                    _ => {}
                }
            }
        }
        // A timer writes the row of `audit_clock` some time after a start, with no request at all.
        if table == "commands"
            || table.starts_with("command_")
            || (table.contains("audit") && table != "audit_clock")
            || table.starts_with("record_change")
            || table == "keyed"
        {
            counts.push((format!("{named} {table}"), count));
        }
    }
    tables
}

/// Break: log the body of a creation, keep a keyed answer of it, or write a command for it.
#[test]
fn no_file_line_or_answer_holds_a_secret_of_a_key() {
    let roots = Roots::new();
    // A start with no request, whose rows the requests must leave as they are.
    let server = roots.start(0);
    roots.stop(server);
    let (before, _) = rows_and_cells(&roots.state());

    let server = roots.start(1);
    let mut answers = Vec::new();
    let made = {
        let (status, head, body) =
            roots.request("POST /api/tsig-keys", "", r#"{"name":"made.example"}"#);
        assert_eq!(status, 201, "{body}");
        assert!(
            head.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{head}"
        );
        let answer: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        base64::engine::general_purpose::STANDARD
            .decode(answer["secret_base64"].as_str().expect("the made secret"))
            .expect("base64")
    };
    assert_eq!(made.len(), 32);
    let base64_body = format!(
        r#"{{"name":"b64.example","algorithm":"hmac-sha512","secret_base64":"{}"}}"#,
        base64::engine::general_purpose::STANDARD.encode(OCTETS)
    );
    let text_body = format!(r#"{{"secret_text":"{TEXT_SENT}","name":"text.example"}}"#);
    answers.push(roots.request("POST /api/tsig-keys", "", &base64_body));
    answers.push(roots.request("POST /api/tsig-keys", "", &text_body));
    assert_eq!(answers[0].0, 201, "{}", answers[0].2);
    assert_eq!(answers[1].0, 201, "{}", answers[1].2);
    answers.push(roots.request("GET /api/tsig-keys", "", ""));
    let keyed = "idempotency-key: create-made-1\r\n";
    answers.push(roots.request("POST /api/tsig-keys", keyed, r#"{"name":"made.example"}"#));
    answers.push(roots.request("POST /api/tsig-keys", keyed, r#"{"name":"made.example"}"#));
    assert_eq!(answers[3].0, 409, "{}", answers[3].2);
    assert_eq!(answers[4].0, 409, "{}", answers[4].2);
    // Broken after the secret.
    answers.push(roots.request("POST /api/tsig-keys", "", &format!("{text_body} tail")));
    assert_eq!(answers[5].0, 400, "{}", answers[5].2);
    answers.push(roots.request("DELETE /api/tsig-keys/b64.example", "", ""));
    assert_eq!(answers[6].0, 200, "{}", answers[6].2);
    answers.push(roots.request("GET /api/openapi.json", "", ""));
    assert_eq!(answers[7].0, 200);
    let list: serde_json::Value = serde_json::from_str(&answers[2].2).expect("the list");
    assert_eq!(list["keys"].as_array().map(Vec::len), Some(3), "{list}");
    roots.stop(server);

    let secrets = [made.clone(), OCTETS.to_vec(), TEXT.as_bytes().to_vec()];
    // The control: the key file holds the base64 of each key that is still there, so the search
    // can find one.
    let key_file = roots.state().join("secrets/tsig/keys.toml");
    let held = std::fs::read(&key_file).expect("the key file reads");
    for secret in [&made, &TEXT.as_bytes().to_vec()] {
        let encoded = base64::engine::general_purpose::STANDARD.encode(secret);
        assert!(holds(&held, encoded.as_bytes()), "the control finds no key");
    }
    let mut files = Vec::new();
    files_under(roots.dir.path(), &key_file, &mut files);
    for store in stores(&roots.state()) {
        assert!(files.iter().any(|(path, _)| *path == store));
    }
    for (path, bytes) in &files {
        for secret in &secrets {
            for form in forms(secret) {
                assert!(!holds(bytes, &form), "{} holds a secret", path.display());
            }
        }
    }
    for run in [0, 1] {
        let log = std::fs::read_to_string(roots.log_path(run)).expect("the log reads");
        let mut lines = 0;
        for line in log.lines() {
            let value: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|_| panic!("a line of the log that is not JSON: {line}"));
            no_secret_in(&value, &secrets, line);
            lines += 1;
        }
        assert!(lines > 0, "the log of run {run} is empty");
    }
    let log = std::fs::read_to_string(roots.log_path(1)).expect("the log reads");
    assert_eq!(log.matches("added a TSIG key").count(), 3, "{log}");
    assert_eq!(log.matches("removed a TSIG key").count(), 1, "{log}");
    for (status, head, body) in &answers {
        let value: serde_json::Value = serde_json::from_str(body).expect("an answer in JSON");
        no_secret_in(&value, &secrets, body);
        for secret in &secrets {
            for form in forms(secret) {
                assert!(!holds(body.as_bytes(), &form), "{status} {head}");
            }
        }
    }
    let (after, cells) = rows_and_cells(&roots.state());
    assert_eq!(
        after, before,
        "a route of the keys wrote a row of a command"
    );
    for cell in &cells {
        for secret in &secrets {
            for form in forms(secret) {
                assert!(
                    !holds(cell, &form),
                    "a cell of the store of the commands holds a secret"
                );
            }
        }
    }
}
