//! The secrets of a real server, walked for marked values: a value is in its own file alone, and in
//! no other file of the roots, no answer, no log, no debug report and no archive in the clear. A
//! value that was refused or replaced is in none. The control plants a value in each kind of place,
//! and each check then finds it. The state root holds the entries of one list, each with its mode, so
//! a new file has to come into that list.
//!
//! The same search goes for the private keys that the server of the walk makes: of the self-signed
//! certificate and of the transfer identity. It covers no key of ACME and no key of a signed zone,
//! because that server has neither.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use base64::Engine as _;
use witness::{a_zone_at, command, logged, said, soa_of, started_logging, stop};

const PASSPHRASE: &str = "a long enough passphrase";

/// The values that end in force, each with its one file in the state root. The TSIG key is stored
/// in base64.
const KEPT: [(&str, &str); 4] = [
    ("walk-9d41-node", "secrets/node/tls_pkcs12_password"),
    ("walk-9d41-proxy", "secrets/node/outbound_proxy_password"),
    ("walk-9d41-client", "secrets/shared/oidc_client_secret"),
    (
        "walk-9d41-tsig-of-more-than-32-bytes",
        "secrets/tsig/keys.toml",
    ),
];

/// The values that a later write replaced, and the ones that a route refused.
const GONE: [&str; 6] = [
    "walk-9d41-replaced-node",
    "walk-9d41-replaced-client",
    "walk-9d41-refused-value",
    "walk-9d41-refused-body",
    "walk-9d41-refused-long",
    "walk-9d41-refused-name",
];

/// What the server logs: every target at `trace`. A bare `trace` keeps the libraries of HTTP and of
/// TLS at `info`, so each is named.
const LOG: &str = "trace,h2=trace,h3=trace,hyper=trace,quinn=trace,rustls=trace,\
                   tokio_rustls=trace,tower=trace";

/// A marked value that the server logs at `trace` alone, as the name of a query, and that query as
/// it goes on the wire. It proves that the log which the walk searches holds the lines of `trace`.
const ASKED: &str = "walk-9d41-asked";
const ASKED_WIRE: &[u8] = b"\x0fwalk-9d41-asked\x03lab\x04test\x00";

/// Every entry of the state root after the work, each with its mode, a directory with a `/` at its
/// end. `<serial>` stands for a number of a certificate, and a zero for each digit of a date. A file
/// of a key has mode 0600, below directories of mode 0700.
const ENTRIES: [(&str, u32); 54] = [
    ("aging.clock", 0o644),
    ("auth.gate", 0o644),
    ("auth.lock", 0o644),
    ("cache/", 0o750),
    ("cache/snapshot.bin", 0o600),
    ("generations/", 0o750),
    ("generations/1/", 0o750),
    ("generations/1/blocking.toml", 0o640),
    ("generations/1/clients.toml", 0o640),
    ("generations/1/node.toml", 0o640),
    ("generations/1/server.toml", 0o640),
    ("generations/1/sign-in.toml", 0o640),
    ("generations/1/zones/", 0o750),
    ("generations/1/zones/lab-test/", 0o750),
    ("generations/1/zones/lab-test/records.zone", 0o640),
    ("generations/1/zones/lab-test/zone.toml", 0o640),
    ("generations/current", 0o640),
    ("owner.lock", 0o644),
    ("pki/", 0o700),
    ("pki/self-signed/", 0o700),
    ("pki/self-signed/<serial>/", 0o700),
    ("pki/self-signed/<serial>/chain.pem", 0o600),
    ("pki/self-signed/<serial>/key.pem", 0o600),
    ("pki/self-signed/current", 0o600),
    ("pki/self-signed/lock", 0o600),
    ("pki/transfer-client/", 0o700),
    ("pki/transfer-client/<serial>/", 0o700),
    ("pki/transfer-client/<serial>/chain.pem", 0o600),
    ("pki/transfer-client/<serial>/key.pem", 0o600),
    ("pki/transfer-client/current", 0o600),
    ("pki/transfer-client/lock", 0o600),
    ("projected.toml", 0o640),
    ("prune.lock", 0o644),
    ("secrets/", 0o700),
    ("secrets/node/", 0o700),
    ("secrets/node/outbound_proxy_password", 0o600),
    ("secrets/node/tls_pkcs12_password", 0o600),
    ("secrets/shared/", 0o700),
    ("secrets/shared/oidc_client_secret", 0o600),
    ("secrets/tsig/", 0o700),
    ("secrets/tsig/keys.toml", 0o600),
    ("setup-token", 0o600),
    ("state.sqlite", 0o600),
    ("telemetry.place", 0o600),
    ("telemetry/", 0o700),
    ("telemetry/log/", 0o700),
    ("telemetry/log/0000/", 0o700),
    ("telemetry/log/0000/00/", 0o700),
    ("telemetry/log/0000/00/00/", 0o700),
    ("telemetry/log/0000/00/00/000.seg", 0o600),
    ("telemetry/rollups.lock", 0o600),
    ("telemetry/rollups/", 0o700),
    ("telemetry/rollups/0000-00.rollup", 0o600),
    ("trust-anchors.toml", 0o640),
];

/// Every marked value.
fn values() -> impl Iterator<Item = &'static str> {
    KEPT.iter().map(|(value, _)| *value).chain(GONE)
}

/// Whether `bytes` hold `value`: as it is, in hexadecimal, or in base64 from any of its three
/// offsets.
fn holds(bytes: &[u8], value: &str) -> bool {
    let shows = |form: &[u8]| bytes.windows(form.len()).any(|seen| seen == form);
    let hex: String = value.bytes().map(|byte| format!("{byte:02x}")).collect();
    let coded = (0..3).any(|skip| {
        let whole = &value.as_bytes()[skip..];
        let whole = &whole[..whole.len() / 3 * 3];
        shows(
            base64::engine::general_purpose::STANDARD
                .encode(whole)
                .as_bytes(),
        )
    });
    shows(value.as_bytes()) || shows(hex.as_bytes()) || coded
}

/// Each value that `bytes` hold.
fn found(bytes: &[u8]) -> Vec<&'static str> {
    values().filter(|value| holds(bytes, value)).collect()
}

/// Each regular file below `root` that holds a value, by its path from there, with the values.
fn walked(root: &Path) -> BTreeMap<PathBuf, Vec<&'static str>> {
    searched(root, found)
}

/// Each regular file below `root` where `search` finds something, by its path from there, with what
/// it found.
fn searched<T>(root: &Path, search: impl Fn(&[u8]) -> Vec<T>) -> BTreeMap<PathBuf, Vec<T>> {
    let mut leaks = BTreeMap::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder") {
            let entry = entry.expect("an entry");
            let kind = entry.file_type().expect("a kind");
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() {
                let held = search(&std::fs::read(entry.path()).expect("a file"));
                if !held.is_empty() {
                    let path = entry.path();
                    let below = path.strip_prefix(root).expect("a path below the root");
                    leaks.insert(below.to_path_buf(), held);
                }
            }
        }
    }
    leaks
}

/// The private keys that the server made in a walk, each with its file in the state root.
struct MadeKeys(Vec<(PathBuf, String)>);

/// The stores of the certificates that the server signs for itself, each with the most generations
/// that it holds. A renewal of the self-signed certificate keeps the key and the generation before
/// it, so two generations can hold one key.
const STORES: [(&str, usize); 2] = [("pki/self-signed", 2), ("pki/transfer-client", 1)];

impl MadeKeys {
    /// The key of every generation of the two stores of the state root `state`.
    fn of(state: &Path) -> Self {
        let mut keys = Vec::new();
        for store in STORES {
            let made = generations(state, store);
            for generation in made {
                let file = Path::new(store.0).join(generation).join("key.pem");
                let pem = std::fs::read_to_string(state.join(&file)).expect("a key");
                keys.push((file, pem));
            }
        }
        Self(keys)
    }

    /// The file of each key that `bytes` hold: a line of its PEM text, with the line feeds as they
    /// are or escaped, or the bytes that the text stands for, as they are or in hexadecimal.
    fn found(&self, bytes: &[u8]) -> Vec<PathBuf> {
        let shows = |form: &[u8]| bytes.windows(form.len()).any(|seen| seen == form);
        let holds = |pem: &str| {
            let lines = || pem.lines().filter(|line| !line.starts_with("-----"));
            let whole = base64::engine::general_purpose::STANDARD
                .decode(lines().collect::<String>())
                .expect("the base64 of a key");
            let hex: String = whole.iter().map(|byte| format!("{byte:02x}")).collect();
            let mut full = lines().filter(|line| line.len() == 64).peekable();
            assert!(full.peek().is_some(), "the text of a key has no full line");
            full.any(|line| shows(line.as_bytes())) || shows(&whole) || shows(hex.as_bytes())
        };
        let held = self.0.iter().filter(|(_, pem)| holds(pem));
        held.map(|(file, _)| file.clone()).collect()
    }

    /// What a search of a state root gives where each key is in its own files alone.
    fn own_files(&self) -> BTreeMap<PathBuf, Vec<PathBuf>> {
        let with = |key: &str| {
            let files = self.0.iter().filter(|(_, pem)| pem == key);
            files.map(|(file, _)| file.clone()).collect()
        };
        let files = self.0.iter();
        files.map(|(file, pem)| (file.clone(), with(pem))).collect()
    }
}

/// The name of each directory of a certificate in `store` of the state root `state`. They are the
/// ones that `current` names, one at least, so none is left behind.
fn generations(state: &Path, (store, most): (&str, usize)) -> BTreeSet<String> {
    let store = state.join(store);
    let entries = std::fs::read_dir(&store).expect("the store");
    let entries = entries.map(|entry| entry.expect("an entry"));
    let made: BTreeSet<_> = entries
        .filter(|entry| entry.file_type().expect("a kind").is_dir())
        .map(|entry| entry.file_name().into_string().expect("a name of text"))
        .collect();
    let current = std::fs::read_to_string(store.join("current")).expect("the pointer");
    let named: BTreeSet<_> = current.lines().map(String::from).collect();
    assert_eq!(made, named, "the generations of {}", store.display());
    let count = made.len();
    assert!((1..=most).contains(&count), "{count} generations");
    made
}

/// What [`walked`] gives of a state root where each value is in its own file alone.
fn own_files() -> BTreeMap<PathBuf, Vec<&'static str>> {
    KEPT.iter()
        .map(|(value, file)| (PathBuf::from(file), vec![*value]))
        .collect()
}

/// `METHOD path` on the socket, as the user of the server with no credential: the status, and the
/// whole answer with its head.
fn asked(dir: &Path, line: &str, body: &str) -> (u16, String) {
    let mut stream = std::os::unix::net::UnixStream::connect(dir.join("run/api.sock"))
        .expect("the socket answers");
    let limit = Some(Duration::from_secs(60));
    stream.set_read_timeout(limit).expect("a read timeout");
    write!(
        stream,
        "{line} HTTP/1.0\r\nHost: localhost\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("the request goes");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("an answer");
    let status = answer.split_whitespace().nth(1).expect("a status");
    (status.parse().expect("a number"), answer)
}

fn value_of(value: &str) -> String {
    serde_json::json!({ "value": value }).to_string()
}

/// The archive at `path` with its compression taken off.
fn unpressed(path: &Path) -> Vec<u8> {
    let mut gzip = Command::new("gzip");
    let done = gzip.arg("-dc").arg(path).output().expect("gzip runs");
    assert!(done.status.success(), "{}", said(&done));
    done.stdout
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a path of text")
}

/// A data directory where a server ran, took each value of [`KEPT`] and [`GONE`] over its socket, and
/// stopped, with every answer that it gave.
fn worked() -> (tempfile::TempDir, String) {
    let dir = a_zone_at(1);
    let path = dir.path();
    // Two doors, and a certificate that the server makes for the second one.
    let [listen, door] = [(); 2].map(|()| format!("127.0.0.1:{}", common::port()));
    std::fs::write(
        path.join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\napi_listen = [\"{door}\"]\ntls_self_signed = true\n\
             metrics_listen = \"\"\nclock_grace_minutes = 0\n"
        ),
    )
    .expect("node.toml can be written");
    let (server, _) = started_logging(path, 1, Some(&listen), LOG);
    soa_of(&listen, ASKED_WIRE);
    let [node, proxy, client, tsig] = KEPT.map(|(value, _)| value);
    let long = format!("{}{}", GONE[4], "x".repeat(1024));
    let mut answers = String::new();
    let mut put = |status: u16, name: &str, body: String| {
        let (got, answer) = asked(path, &format!("PUT /api/{name}"), &body);
        assert_eq!(got, status, "{name}: {answer}");
        answers.push_str(&answer);
    };
    let (own, shared) = (
        "node/secrets/tls_pkcs12_password",
        "secrets/oidc_client_secret",
    );
    put(200, own, value_of(GONE[0]));
    put(200, own, value_of(node));
    put(200, "node/secrets/outbound_proxy_password", value_of(proxy));
    put(200, shared, value_of(GONE[1]));
    put(200, shared, value_of(client));
    for name in [own, shared] {
        put(422, name, value_of(&format!("{}\n", GONE[2])));
        put(400, name, format!(r#"{{"value":"{}""#, GONE[3]));
        put(413, name, value_of(&long));
    }
    put(404, "secrets/tls_pkcs12_password", value_of(GONE[5]));
    put(404, "node/secrets/oidc_client_secret", value_of(GONE[5]));
    let key = serde_json::json!({ "name": "walk.example", "secret_text": tsig }).to_string();
    let (status, answer) = asked(path, "POST /api/tsig-keys", &key);
    assert!((200..300).contains(&status), "{answer}");
    answers.push_str(&answer);
    let (status, answer) = asked(path, "POST /api/node/transfer-identity", "{}");
    assert!((200..300).contains(&status), "{answer}");
    answers.push_str(&answer);
    for read in [
        "/api/secrets",
        "/api/tsig-keys",
        "/api/node/secrets",
        "/api/health",
        "/api/audit",
        "/api/revisions",
        "/api/debug-report",
    ] {
        let (status, answer) = asked(path, &format!("GET {read}"), "");
        assert_eq!(status, 200, "{read}: {answer}");
        answers.push_str(&answer);
    }
    // The answers are the ones that could hold a value: the list with the secret as set, and the
    // audit with the changes.
    for shown in ["oidc_client_secret", "secret-set", "reload"] {
        assert!(answers.contains(shown), "{shown} is in no answer");
    }
    let live = path.join("live.tar.gz");
    let report = command(path, &["debug-bundle", "--output", text(&live)]);
    assert!(report.status.success(), "{}", said(&report));
    answers.push_str(&said(&report));
    stop(server);
    (dir, answers)
}

/// Each entry below `root`, by its path from there with the parts that differ between two runs
/// written as [`ENTRIES`] writes them, with its mode.
fn entries(root: &Path) -> BTreeSet<(String, u32)> {
    let serial = |part: &str| part.len() == 32 && part.bytes().all(|byte| byte.is_ascii_hexdigit());
    let mut found = BTreeSet::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder") {
            let path = entry.expect("an entry").path();
            let held = std::fs::symlink_metadata(&path).expect("what an entry is");
            let below = path.strip_prefix(root).expect("a path below the root");
            let mut shown = below
                .iter()
                .map(|part| part.to_str().expect("a name of text"))
                .map(|part| if serial(part) { "<serial>" } else { part })
                .collect::<Vec<_>>()
                .join("/");
            // The folders of a year, a month and a day, and the names of the files in them.
            for above in ["telemetry/log/", "telemetry/rollups/"] {
                if let Some(day) = shown.strip_prefix(above) {
                    let day: String = day
                        .chars()
                        .map(|shown| if shown.is_ascii_digit() { '0' } else { shown })
                        .collect();
                    shown = format!("{above}{day}");
                }
            }
            if held.is_dir() {
                shown.push('/');
                folders.push(path);
            } else {
                assert!(held.is_file(), "{shown} is no file and no folder");
            }
            found.insert((shown, held.permissions().mode() & 0o7777));
        }
    }
    found
}

/// The state root holds the entries of the list alone, each with its mode: a new file of a key, a
/// temporary file that stays, and a wider mode each fail here. The runtime root holds the socket
/// alone. Break: write a key to a new file, or leave the mode of one to the umask.
#[test]
fn the_state_root_holds_the_entries_of_the_list() {
    let (dir, _) = worked();
    // Before the names are made equal, which makes one row of two generations.
    for store in STORES {
        generations(&dir.path().join("state"), store);
    }
    let expected: BTreeSet<_> = ENTRIES
        .iter()
        .map(|(path, mode)| (String::from(*path), *mode))
        .collect();
    let found = entries(&dir.path().join("state"));
    let new: Vec<_> = found.difference(&expected).collect();
    let gone: Vec<_> = expected.difference(&found).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "not in the list: {new:#?}\nnot in the state root: {gone:#?}"
    );
    let run = std::fs::read_dir(dir.path().join("run")).expect("the runtime root");
    for entry in run {
        assert_eq!(entry.expect("an entry").file_name(), "api.sock");
    }
}

/// After the work, each value in force is in its own file of mode 0600, below directories of mode
/// 0700, and in no other file of the state root, the configuration root, the runtime root and the
/// logs. A value that was replaced or refused is nowhere. Break: log the body of a refusal, put the
/// value in the row of the audit, or leave the temporary file of a write.
#[test]
fn each_value_is_in_its_own_file_alone() {
    let (dir, answers) = worked();
    let path = dir.path();
    assert_eq!(found(answers.as_bytes()), Vec::<&str>::new(), "{answers}");
    let state = path.join("state");
    assert_eq!(walked(&state), own_files());
    let below: BTreeMap<_, _> = own_files()
        .into_iter()
        .map(|(file, held)| (Path::new("state").join(file), held))
        .collect();
    assert_eq!(walked(path), below, "the other roots and the logs");
    let keys = MadeKeys::of(&state);
    assert_eq!(keys.found(answers.as_bytes()), Vec::<PathBuf>::new());
    let below: BTreeMap<_, _> = keys
        .own_files()
        .into_iter()
        .map(|(file, held)| (Path::new("state").join(file), held))
        .collect();
    assert_eq!(searched(path, |bytes| keys.found(bytes)), below, "a key");
    // The log that the walk went over has the lines that could hold a value, and those of `trace`: a
    // marked value that goes into such a line is found there.
    let log = logged(path, 1);
    assert!(log.contains("a change of a shared secret is in place"));
    let mut traced = log.lines().filter(|line| line.contains(" TRACE "));
    assert!(
        traced.any(|line| holds(line.as_bytes(), ASKED)),
        "the log has no line of trace with the marked name"
    );
    for (_, file) in KEPT {
        let file = state.join(file);
        let mode = |path: &Path| {
            let entry = std::fs::symlink_metadata(path).expect("an entry");
            entry.permissions().mode() & 0o7777
        };
        assert_eq!(mode(&file), 0o600, "{}", file.display());
        for above in file.ancestors().skip(1).take(2) {
            assert_eq!(mode(above), 0o700, "{}", above.display());
        }
    }

    // The report and the list of the stopped server.
    let live = path.join("live.tar.gz");
    let stopped = path.join("stopped.tar.gz");
    let report = command(path, &["debug-bundle", "--output", text(&stopped)]);
    assert!(report.status.success(), "{}", said(&report));
    for archive in [&live, &stopped] {
        let bytes = unpressed(archive);
        assert!(bytes.len() > 1024, "the report holds files");
        assert_eq!(found(&bytes), Vec::<&str>::new(), "{}", archive.display());
        assert_eq!(keys.found(&bytes), Vec::<PathBuf>::new(), "a key");
    }
    // Another system has no way to prove the lock of a stopped server, so the command refuses there.
    if cfg!(not(target_os = "linux")) {
        return;
    }
    let listed = command(path, &["secret", "list"]);
    assert!(listed.status.success(), "{}", said(&listed));
    let listed = said(&listed);
    assert!(
        listed.contains("oidc_client_secret (cluster): set, changed "),
        "{listed}"
    );
    assert_eq!(found(listed.as_bytes()), Vec::<&str>::new(), "{listed}");
}

/// An archive with a passphrase holds each file of a secret, sealed: the manifest names them, no
/// byte of the archive is a value, and a restore in a new root gives each value back. A backup with
/// no passphrase refuses and leaves no archive. Break: put a secret in the archive as it is, or
/// leave one out.
#[test]
fn an_archive_holds_each_value_sealed_and_gives_it_back() {
    let (dir, _) = worked();
    let path = dir.path();
    let away = tempfile::tempdir().expect("a folder for the archive");
    let archive = away.path().join("backup.tar.gz");
    let refused = command(path, &["backup", "--output", text(&archive)]);
    assert!(!refused.status.success(), "{}", said(&refused));
    assert!(!archive.exists(), "a refused backup left an archive");
    assert_eq!(found(said(&refused).as_bytes()), Vec::<&str>::new());

    let passphrase = away.path().join("passphrase");
    std::fs::write(&passphrase, PASSPHRASE).expect("the passphrase");
    let backed = command(
        path,
        &[
            "backup",
            "--output",
            text(&archive),
            "--passphrase-file",
            text(&passphrase),
        ],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    assert_eq!(found(said(&backed).as_bytes()), Vec::<&str>::new());
    let manifest = state::backup::manifest_of(&archive).expect("the manifest");
    let named = |file: &str| {
        let mut entries = manifest.entries.iter();
        entries.any(|entry| entry.path.to_string_lossy().contains(file))
    };
    for (_, file) in KEPT {
        assert!(named(file), "{file} is not in {:?}", manifest.entries);
    }
    let keys = MadeKeys::of(&path.join("state"));
    let sealed = unpressed(&archive);
    assert_eq!(found(&sealed), Vec::<&str>::new());
    assert_eq!(keys.found(&sealed), Vec::<PathBuf>::new(), "a key");

    let target = tempfile::tempdir().expect("a target");
    let secret = tadoru_core::Secret::new(PASSPHRASE);
    let staged = state::backup::stage(&archive, env!("CARGO_PKG_VERSION"), Some(&secret));
    let staged = staged.expect("the archive stages");
    let root = state::backup::PinnedRoot::open(target.path()).expect("the target opens");
    state::backup::put_in_place(&staged, &root).expect("it restores");
    drop(staged);
    assert_eq!(walked(target.path()), own_files());
    let restored = searched(target.path(), |bytes| keys.found(bytes));
    assert_eq!(restored, keys.own_files(), "a key");
}

/// The control of the two tests above: a value planted in each kind of place is found there, in
/// each form that a leak can have. Break: a walk that skips a kind of file, or a search that knows
/// one form alone.
#[test]
fn a_planted_value_is_found_in_each_place() {
    let dir = tempfile::tempdir().expect("a folder");
    let value = GONE[1];
    let coded = base64::engine::general_purpose::STANDARD;
    let hex: String = value.bytes().map(|byte| format!("{byte:02x}")).collect();
    let forms = [
        value.to_owned(),
        hex,
        coded.encode(value),
        coded.encode(format!("a{value}")),
        coded.encode(format!("ab{value}")),
    ];
    for (place, form) in [
        "state/audit",
        "state/deep/er/x",
        "run/x",
        "config/.x",
        "run-1.log",
    ]
    .iter()
    .zip(&forms)
    {
        let at = dir.path().join(place);
        std::fs::create_dir_all(at.parent().expect("a folder above")).expect("the folder");
        std::fs::write(&at, format!("before {form} after")).expect("the planted file");
        let leaks = walked(dir.path());
        assert_eq!(leaks.get(Path::new(place)), Some(&vec![value]), "{form}");
    }
    assert_eq!(walked(dir.path()).len(), 5);

    // A row of a database, and an archive.
    let base = dir.path().join("planted.sqlite");
    let rows = rusqlite::Connection::open(&base).expect("a database");
    rows.execute_batch(&format!(
        "CREATE TABLE audit (what TEXT); INSERT INTO audit VALUES ('{value}');"
    ))
    .expect("the row");
    drop(rows);
    assert!(walked(dir.path()).contains_key(Path::new("planted.sqlite")));
    let packed = dir.path().join("planted.tar.gz");
    let mut tar = Command::new("tar");
    let tar = tar.arg("-czf").arg(&packed).arg("-C").arg(dir.path());
    assert!(tar.arg("run-1.log").status().expect("tar runs").success());
    assert_eq!(found(&unpressed(&packed)), vec![value]);
    // A clean text has none.
    assert_eq!(found(b"walk-9d41 and nothing after it"), Vec::<&str>::new());

    // A key that the walk makes, in each form.
    let der = [0x30, 0x81, 0x87].into_iter().chain(0..=0x90);
    let der: Vec<u8> = der.collect();
    let text = coded.encode(&der);
    let lines: Vec<_> = text.as_bytes().chunks(64).collect();
    let lines = lines.iter().map(|line| String::from_utf8_lossy(line));
    let body = lines.collect::<Vec<_>>().join("\n");
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
    let file = PathBuf::from("pki/self-signed/00/key.pem");
    let keys = MadeKeys(vec![(file.clone(), pem.clone())]);
    let hex: String = der.iter().map(|byte| format!("{byte:02x}")).collect();
    for form in [
        pem.as_bytes(),
        pem.escape_debug().to_string().as_bytes(),
        &der,
        hex.as_bytes(),
    ] {
        let line = [b"before ", form, b" after"].concat();
        std::fs::write(dir.path().join("run-1.log"), line).expect("the planted key");
        let leaks = searched(dir.path(), |bytes| keys.found(bytes));
        assert_eq!(leaks.get(Path::new("run-1.log")), Some(&vec![file.clone()]));
        assert_eq!(leaks.len(), 1);
        let mut tar = Command::new("tar");
        let tar = tar.arg("-czf").arg(&packed).arg("-C").arg(dir.path());
        assert!(tar.arg("run-1.log").status().expect("tar runs").success());
        assert_eq!(keys.found(&unpressed(&packed)), vec![file.clone()]);
        std::fs::remove_file(&packed).expect("the archive goes");
    }
}

/// The state root of a running server is the one that it locked. A link above the configured path
/// names another data directory from now on: a write, a clear, the list and a new transfer identity
/// stay with the first root, and nothing comes into the other. A state root that is itself a link
/// is refused at the start. Break: open the configured path again.
#[test]
fn a_link_that_moves_sends_no_secret_to_another_root() {
    let (first, other) = (a_zone_at(1), tempfile::tempdir().expect("a folder"));
    let above = tempfile::tempdir().expect("a folder");
    let link = above.path().join("data");
    let state = |dir: &Path| dir.join("state");
    std::fs::create_dir(state(other.path())).expect("another state root");
    let mode = std::fs::Permissions::from_mode(0o750);
    std::fs::set_permissions(state(other.path()), mode).expect("its mode");
    let point_to = |dir: &Path| {
        let next = above.path().join("next");
        std::os::unix::fs::symlink(dir, &next).expect("a link");
        std::fs::rename(&next, &link).expect("the link moves");
    };
    point_to(first.path());
    let (server, _) = witness::started(&link, 1);
    let name = "secrets/oidc_client_secret";
    // The socket is in the first data directory, by its own path.
    let done = |line: &str, body: &str| {
        let (status, answer) = asked(first.path(), line, body);
        assert!((200..300).contains(&status), "{line}: {answer}");
        answer
    };
    let set = |of: &str| {
        let answer = done("GET /api/secrets", "");
        let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
        let list: serde_json::Value = serde_json::from_str(body).expect("the list");
        let mut rows = list["secrets"].as_array().expect("the rows").iter();
        let row = rows.find(|row| row["name"] == of).expect("the row");
        row["set"].as_bool().expect("set or not")
    };
    done(&format!("PUT /api/{name}"), &value_of("walk-9d41-first"));
    point_to(other.path());
    let own = state(first.path()).join("secrets/shared/oidc_client_secret");
    done(&format!("PUT /api/{name}"), &value_of("walk-9d41-second"));
    let held = std::fs::read_to_string(&own).expect("the first root");
    assert_eq!(held, "walk-9d41-second");
    assert!(!set("transfer_identity_key"));
    done("POST /api/node/transfer-identity", "{}");
    generations(&state(first.path()), STORES[1]);
    assert!(set("transfer_identity_key"));
    // A key that the other root alone has is not set.
    let account = state(other.path()).join("pki/acme/accounts/a");
    std::fs::create_dir_all(&account).expect("a folder");
    std::fs::write(account.join("key.pem"), "x").expect("a file");
    assert!(!set("acme_account_key"));
    done(&format!("DELETE /api/{name}"), "");
    assert!(!own.exists(), "the clear left the file");
    for place in ["secrets", STORES[1].0] {
        assert!(!state(other.path()).join(place).exists(), "{place}");
    }
    drop(server);
}
