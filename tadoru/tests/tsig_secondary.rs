//! The built binary as a secondary that names `primary_key`, against the built binary as its
//! primary, whose rule of transfers takes that key alone. The secondary signs its check and its
//! transfer, and the primary checks them with the code of the server side. The denials first: a
//! secondary with another secret under the name, one with a key that the primary lacks, and one
//! whose key set lacks the key, each fail with their reason in `last_try`. Every wait has a
//! deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The name of the key that the primary holds and the zone names.
const KEY: &str = "xfr.copy.test";

/// The base64 of the secret of the key, and of another secret.
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";
const OTHER_SECRET: &str = "b3RoZXItc2VjcmV0LW9mLWEtdGVzdC0wMTIzNDU2Nzg=";

/// A server this test started, killed when the test ends if it still runs.
struct Running {
    process: Child,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The roots of one server in a new directory: `zone.toml` and `records.zone`, where some, of the
/// zone `copy-test`, a key file of `keys`, and a listener on loopback, which it gives.
fn roots(meta: &str, records: Option<&str>, keys: &[(&str, &str)]) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let zone = dir.path().join("config/zones/copy-test");
    std::fs::create_dir_all(&zone).expect("the zone directory");
    std::fs::write(zone.join("zone.toml"), meta).expect("zone.toml");
    if let Some(records) = records {
        std::fs::write(zone.join("records.zone"), records).expect("records.zone");
    }
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    let listen = format!("127.0.0.1:{}", port());
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml");
    if !keys.is_empty() {
        let tsig = dir.path().join("state/secrets/tsig");
        std::fs::create_dir_all(&tsig).expect("secrets/tsig");
        for directory in [tsig.parent().expect("secrets"), &tsig] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                .expect("the mode of a directory");
        }
        let mut file = String::from("version = 1\n");
        for (name, secret) in keys {
            file.push_str(&format!(
                "\n[[key]]\nname = \"{name}\"\nalgorithm = \"hmac-sha256\"\nsecret = \"{secret}\"\n\
                 created_at = 1796032800\nmade = false\n"
            ));
        }
        let path = tsig.join("keys.toml");
        std::fs::write(&path, file).expect("the key file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("the mode of the key file");
    }
    (dir, listen)
}

fn log_of(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("server.log")).unwrap_or_default()
}

/// Start the server of `dir`, with its output in `server.log`.
fn start(dir: &Path) -> Running {
    let log = std::fs::File::create(dir.join("server.log")).expect("the log");
    Running {
        process: Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir)
            .arg("--runtime-dir")
            .arg(dir.join("run"))
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    }
}

/// The body of `GET path` on the socket of the API of `dir`, once the socket answers.
fn get(dir: &Path, path: &str) -> Option<serde_json::Value> {
    let mut stream = UnixStream::connect(dir.join("run/api.sock")).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    )
    .ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    head.contains(" 200 ")
        .then(|| serde_json::from_str(body).ok())?
}

/// The `last_try` of `copy-test` at the secondary of `dir`, once one ended.
fn last_try(dir: &Path) -> serde_json::Value {
    let began = Instant::now();
    loop {
        if let Some(read) = get(dir, "/api/zones/copy-test")
            && !read["secondary"]["last_try"].is_null()
        {
            return read["secondary"]["last_try"].clone();
        }
        assert!(began.elapsed() < LIMIT, "no try ended:\n{}", log_of(dir));
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The `zone.toml` of the secondary of `primary` that names `key`.
fn secondary(primary: &str, key: &str) -> String {
    format!(
        "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n\
         primary_key = \"{key}\"\n"
    )
}

/// The denials first: another secret under the name of the key is `tsig-badsig`, since the
/// primary answers BADSIG; a key that the primary does not hold is `tsig-badkey`; a key that the
/// secondary does not hold is `tsig-no-key`. Then the secondary with the key loads the zone by
/// AXFR, signed. Break: the try passes no key to the check and the transfer, so the primary
/// refuses the transfer and the load never comes.
#[test]
fn a_secondary_signs_its_check_and_its_transfer() {
    let (primary_dir, primary) = roots(
        "name = \"copy.test\"\nkind = \"primary\"\n\n[[transfer.allow]]\nkey = [\"xfr.copy.test\"]\n",
        Some(
            "$TTL 300\n@ IN SOA ns admin ( 10 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww IN A 192.0.2.2\n",
        ),
        &[(KEY, SECRET)],
    );
    let _primary = start(primary_dir.path());
    let began = Instant::now();
    while get(primary_dir.path(), "/api/zones/copy-test").is_none() {
        assert!(
            began.elapsed() < LIMIT,
            "no primary:\n{}",
            log_of(primary_dir.path())
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    for (key, keys, reason) in [
        (KEY, vec![(KEY, OTHER_SECRET)], "tsig-badsig"),
        (
            "other.copy.test",
            vec![("other.copy.test", SECRET)],
            "tsig-badkey",
        ),
        (KEY, vec![], "tsig-no-key"),
    ] {
        let (dir, _) = roots(&secondary(&primary, key), None, &keys);
        let _server = start(dir.path());
        let last = last_try(dir.path());
        assert_eq!(last["outcome"], "failed", "{reason}: {last}");
        let detail = last["detail"].as_str().expect("the words of the try");
        assert!(
            detail.contains(&format!("{reason}: ")),
            "{reason}: {detail}\n{}",
            log_of(dir.path())
        );
    }

    let (dir, _) = roots(&secondary(&primary, KEY), None, &[(KEY, SECRET)]);
    let _server = start(dir.path());
    let last = last_try(dir.path());
    assert_eq!(last["outcome"], "loaded", "{last}\n{}", log_of(dir.path()));
    assert_eq!(last["transfer"], "axfr", "{last}");
    let read = get(dir.path(), "/api/zones/copy-test").expect("the read of the zone");
    assert_eq!(read["secondary"]["copy"]["serial"], 10, "{read}");
}
