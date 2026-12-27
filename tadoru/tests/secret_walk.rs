//! The secrets of a real server, walked for marked values: a value is in its own file alone, and in
//! no other file of the roots, no answer, no log, no debug report and no archive in the clear. A
//! value that was refused or replaced is in none. The control plants a value in each kind of place,
//! and each check then finds it.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use base64::Engine as _;
use witness::{a_zone_at, command, logged, said, started, stop};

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
    let mut leaks = BTreeMap::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder") {
            let entry = entry.expect("an entry");
            let kind = entry.file_type().expect("a kind");
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() {
                let held = found(&std::fs::read(entry.path()).expect("a file"));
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
    let (server, _) = started(path, 1);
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
    assert!(
        logged(path, 1).contains("a change of a shared secret is in place"),
        "the log has the lines that could hold a value"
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
    assert_eq!(found(&unpressed(&archive)), Vec::<&str>::new());

    let target = tempfile::tempdir().expect("a target");
    let secret = tadoru_core::Secret::new(PASSPHRASE);
    let staged = state::backup::stage(&archive, env!("CARGO_PKG_VERSION"), Some(&secret));
    let staged = staged.expect("the archive stages");
    let root = state::backup::PinnedRoot::open(target.path()).expect("the target opens");
    state::backup::put_in_place(&staged, &root).expect("it restores");
    drop(staged);
    assert_eq!(walked(target.path()), own_files());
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
}
