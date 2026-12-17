//! The reader of the TSIG fixtures in `tests/fixtures/tsig/`, which `tests/tsig_fixtures.rs`,
//! `tests/tsig_judge.rs` and the unit tests of the check of a request share.
//!
//! It gives plain data alone: names and algorithm names as text, the secret and each message as
//! octets, the times, the skew, the transport and the sender. It names no type of this crate, so
//! the unit tests inside the crate and the tests outside it read it alike. A fixture that does not
//! read, or a field that no reader takes, fails the test that reads it, and the message names the
//! file, the case and the message.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// A key of a fixture: its name, its algorithm and its secret.
pub struct Key {
    /// The key name as text, with its trailing dot.
    pub name: String,
    /// The name of the algorithm in the file, such as `hmac-sha256-128`.
    pub algorithm: String,
    pub secret: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    Client,
    Server,
}

pub struct Exchange {
    pub case: String,
    pub tool: String,
    /// `udp` or `tcp`.
    pub transport: String,
    /// Seconds since 1970 at the exchange.
    pub time: u64,
    pub skew: Option<i64>,
    /// The key that signed the request where it is not the key of the fixture.
    pub client_key: Option<Key>,
    pub messages: Vec<(Sender, Vec<u8>)>,
}

pub struct Fixture {
    /// The name of the file, without `.json`.
    pub file: String,
    pub tools: Map<String, Value>,
    pub fudge: u16,
    pub key: Key,
    pub exchanges: Vec<Exchange>,
}

impl Exchange {
    /// The first message, which the client sent.
    pub fn request(&self) -> &[u8] {
        match self.messages.first() {
            Some((Sender::Client, request)) => request,
            _ => panic!("{}: the first message is not the request", self.case),
        }
    }

    /// The key that signed the request.
    pub fn signer<'k>(&'k self, fixture: &'k Fixture) -> &'k Key {
        self.client_key.as_ref().unwrap_or(&fixture.key)
    }
}

pub fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tsig")
}

/// The fields of `value`, which must be an object with exactly the fields `required`, and any of
/// `optional`.
fn object<'v>(
    value: &'v Value,
    required: &[&str],
    optional: &[&str],
    place: &str,
) -> &'v Map<String, Value> {
    let fields = value
        .as_object()
        .unwrap_or_else(|| panic!("{place}: not an object"));
    for name in required {
        assert!(fields.contains_key(*name), "{place}: no field {name}");
    }
    for name in fields.keys() {
        assert!(
            required.contains(&name.as_str()) || optional.contains(&name.as_str()),
            "{place}: a field {name} that this test does not read"
        );
    }
    fields
}

fn text<'v>(fields: &'v Map<String, Value>, name: &str, place: &str) -> &'v str {
    fields[name]
        .as_str()
        .unwrap_or_else(|| panic!("{place}: {name} is not text"))
}

fn number(fields: &Map<String, Value>, name: &str, place: &str) -> u64 {
    fields[name]
        .as_u64()
        .unwrap_or_else(|| panic!("{place}: {name} is not a number of seconds"))
}

pub fn hex(text: &str, place: &str) -> Vec<u8> {
    assert!(
        text.len().is_multiple_of(2),
        "{place}: an odd count of hex digits"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| {
            u8::from_str_radix(&text[at..at + 2], 16)
                .unwrap_or_else(|_| panic!("{place}: {:?} is not hex", &text[at..at + 2]))
        })
        .collect()
}

fn key(value: &Value, place: &str) -> Key {
    let fields = object(value, &["name", "algorithm", "secret_hex"], &[], place);
    Key {
        name: text(fields, "name", place).to_string(),
        algorithm: text(fields, "algorithm", place).to_string(),
        secret: hex(text(fields, "secret_hex", place), place),
    }
}

fn exchange(value: &Value, place: &str) -> Exchange {
    let fields = object(
        value,
        &["case", "tool", "transport", "time", "messages"],
        &["skew", "client_key"],
        place,
    );
    let case = text(fields, "case", place).to_string();
    let place = format!("{place} {case}");
    let messages = fields["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("{place}: messages is not a list"))
        .iter()
        .enumerate()
        .map(|(index, message)| {
            let place = format!("{place} message {index}");
            let fields = object(message, &["from", "wire"], &[], &place);
            let sender = match text(fields, "from", &place) {
                "client" => Sender::Client,
                "server" => Sender::Server,
                other => panic!("{place}: from {other:?}, not client or server"),
            };
            (sender, hex(text(fields, "wire", &place), &place))
        })
        .collect();
    Exchange {
        tool: text(fields, "tool", &place).to_string(),
        transport: text(fields, "transport", &place).to_string(),
        time: number(fields, "time", &place),
        skew: fields.get("skew").map(|skew| {
            skew.as_i64()
                .unwrap_or_else(|| panic!("{place}: skew is not a number of seconds"))
        }),
        client_key: fields
            .get("client_key")
            .map(|value| key(value, &format!("{place} client_key"))),
        messages,
        case,
    }
}

fn fixture(path: &Path) -> Fixture {
    let file = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_else(|| panic!("{}: a fixture has a name of UTF-8", path.display()))
        .to_string();
    let read = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    let value: Value =
        serde_json::from_str(&read).unwrap_or_else(|error| panic!("{file}: not JSON: {error}"));
    let fields = object(
        &value,
        &["recorded_by", "tools", "fudge", "key", "exchanges"],
        &[],
        &file,
    );
    assert_eq!(
        text(fields, "recorded_by", &file),
        "tools/differential/tsig-record.sh",
        "{file}: the script that recorded it"
    );
    Fixture {
        tools: fields["tools"]
            .as_object()
            .unwrap_or_else(|| panic!("{file}: tools is not an object"))
            .clone(),
        fudge: u16::try_from(number(fields, "fudge", &file))
            .unwrap_or_else(|_| panic!("{file}: the fudge passes 16 bits")),
        key: key(&fields["key"], &format!("{file} key")),
        exchanges: fields["exchanges"]
            .as_array()
            .unwrap_or_else(|| panic!("{file}: exchanges is not a list"))
            .iter()
            .map(|value| exchange(value, &file))
            .collect(),
        file,
    }
}

/// Every fixture of the directory, sorted by name, so a failure names the same one every run.
pub fn fixtures() -> Vec<Fixture> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory())
        .unwrap_or_else(|error| panic!("tests/fixtures/tsig: {error}"))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("an entry of the directory: {error}"))
                .path()
        })
        .collect();
    paths.sort();
    for path in &paths {
        assert_eq!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("json"),
            "{} is not a fixture",
            path.display()
        );
    }
    paths.iter().map(|path| fixture(path)).collect()
}
