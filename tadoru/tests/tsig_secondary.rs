//! The built binary as a secondary that names `primary_key`, against the built binary as its
//! primary, whose rule of transfers takes that key alone. The secondary signs its check and its
//! transfer, and the primary checks them with the code of the server side. The denials first: a
//! secondary with another secret under the name, one with a key that the primary lacks, and one
//! whose key set lacks the key, each fail with their reason in `last_try`. A secondary that
//! `POST /api/zones` makes with its key signs from its first request, read at a relay between the
//! two. Every wait has a deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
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

/// The status and the body of a request of `method` to `path` on the socket of the API of `dir`,
/// where the socket answers.
fn ask(dir: &Path, method: &str, path: &str, body: &str) -> Option<(u16, String)> {
    let mut stream = UnixStream::connect(dir.join("run/api.sock")).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    Some((status, body.to_owned()))
}

/// The body of `GET path` on the socket of the API of `dir`, once the socket answers.
fn get(dir: &Path, path: &str) -> Option<serde_json::Value> {
    let (status, body) = ask(dir, "GET", path, "")?;
    (status == 200).then(|| serde_json::from_str(&body).ok())?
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

/// A primary of `copy.test` at serial 10 that gives it to [`KEY`] alone, and its address, once it
/// serves the zone.
fn keyed_primary() -> (tempfile::TempDir, Running, String) {
    let (dir, listen) = roots(
        "name = \"copy.test\"\nkind = \"primary\"\n\n[[transfer.allow]]\nkey = [\"xfr.copy.test\"]\n",
        Some(
            "$TTL 300\n@ IN SOA ns admin ( 10 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww IN A 192.0.2.2\n",
        ),
        &[(KEY, SECRET)],
    );
    let running = start(dir.path());
    let began = Instant::now();
    while get(dir.path(), "/api/zones/copy-test").is_none() {
        assert!(
            began.elapsed() < LIMIT,
            "no primary:\n{}",
            log_of(dir.path())
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    (dir, running, listen)
}

/// The denials first: another secret under the name of the key is `tsig-badsig`, since the
/// primary answers BADSIG; a key that the primary does not hold is `tsig-badkey`; a key that the
/// secondary does not hold is `tsig-no-key`. Then the secondary with the key loads the zone by
/// AXFR, signed. Break: the try passes no key to the check and the transfer, so the primary
/// refuses the transfer and the load never comes.
#[test]
fn a_secondary_signs_its_check_and_its_transfer() {
    let (_primary_dir, _primary, primary) = keyed_primary();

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

/// Each DNS message that a relay took, in the order of their arrival.
type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// A relay on loopback in front of `primary`, over UDP and TCP at one port, which keeps each request
/// before it passes it on. Its address, and what it keeps. Its threads end with the test.
fn relay(primary: &str) -> (SocketAddr, Seen) {
    let primary: SocketAddr = primary.parse().expect("the address of the primary");
    let here = SocketAddr::from(([127, 0, 0, 1], port()));
    let seen = Seen::default();
    let udp = UdpSocket::bind(here).expect("the relay over UDP");
    let kept = Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut buffer = [0u8; 65_535];
        while let Ok((length, from)) = udp.recv_from(&mut buffer) {
            let request = buffer[..length].to_vec();
            kept.lock().expect("the requests").push(request.clone());
            let on = UdpSocket::bind("127.0.0.1:0").expect("a socket to the primary");
            on.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("a timeout");
            on.send_to(&request, primary).expect("the request goes on");
            if let Ok(length) = on.recv(&mut buffer) {
                let _ = udp.send_to(&buffer[..length], from);
            }
        }
    });
    let tcp = TcpListener::bind(here).expect("the relay over TCP");
    let kept = Arc::clone(&seen);
    std::thread::spawn(move || {
        for client in tcp.incoming().flatten() {
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || relay_stream(client, primary, &kept));
        }
    });
    (here, seen)
}

/// Pass each framed request of `client` on to `primary`, once `seen` holds it, and every octet of
/// the primary back.
fn relay_stream(mut client: TcpStream, primary: SocketAddr, seen: &Seen) {
    let mut on = TcpStream::connect(primary).expect("the primary over TCP");
    let (mut back_from, mut back_to) = (
        on.try_clone().expect("the primary again"),
        client.try_clone().expect("the client again"),
    );
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut back_from, &mut back_to);
        let _ = back_to.shutdown(std::net::Shutdown::Both);
    });
    let mut length = [0u8; 2];
    while client.read_exact(&mut length).is_ok() {
        let mut request = vec![0u8; usize::from(u16::from_be_bytes(length))];
        if client.read_exact(&mut request).is_err() {
            break;
        }
        seen.lock().expect("the requests").push(request.clone());
        if on.write_all(&length).is_err() || on.write_all(&request).is_err() {
            break;
        }
    }
    let _ = on.shutdown(std::net::Shutdown::Both);
}

/// The name of the key in the TSIG record of `request`, or `None` where it is unsigned.
fn signer(request: &[u8]) -> Option<String> {
    dns_proto::tsig::find(request)
        .expect("a TSIG record that reads")
        .map(|found| found.record().name().to_string())
}

/// `POST /api/zones` of a secondary with its `primary_key`, on a running server, against a primary
/// that gives the zone to the key alone. The denial first: a server that does not hold the key
/// makes the zone with the warning that names the key, and sends the primary nothing. A server that
/// holds it signs every request from the first on, and its first try loads the zone. No answer of either server holds the secret. Break: the key left
/// out of the file of the new zone, so the first request goes out unsigned.
#[test]
fn a_secondary_made_with_its_key_signs_its_first_request() {
    let (_primary_dir, _primary, primary) = keyed_primary();
    let zone = |relayed: SocketAddr| {
        serde_json::json!({
            "id": "copy-test",
            "name": "copy.test",
            "kind": "secondary",
            "primaries": [relayed.to_string()],
            "primary_key": KEY,
        })
        .to_string()
    };
    for holds in [false, true] {
        let keys: &[(&str, &str)] = if holds { &[(KEY, SECRET)] } else { &[] };
        let (dir, _) = roots("", None, keys);
        std::fs::remove_dir_all(dir.path().join("config/zones/copy-test"))
            .expect("no zone at the start");
        let _server = start(dir.path());
        let began = Instant::now();
        while get(dir.path(), "/api/zones").is_none() {
            assert!(
                began.elapsed() < LIMIT,
                "no server:\n{}",
                log_of(dir.path())
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let (relayed, seen) = relay(&primary);
        let (status, made) =
            ask(dir.path(), "POST", "/api/zones", &zone(relayed)).expect("an answer");
        assert_eq!(status, 200, "{made}");
        assert!(!made.contains(SECRET), "{made}");
        let made: serde_json::Value = serde_json::from_str(&made).expect("JSON");
        let warned: Vec<_> = made["warnings"]
            .as_array()
            .expect("the warnings")
            .iter()
            .filter(|warning| warning["code"] == "transfer_unheld_primary_key")
            .collect();
        let last = last_try(dir.path());
        let requests = seen.lock().expect("the requests").clone();
        let signers: Vec<_> = requests.iter().map(|one| signer(one)).collect();
        if holds {
            assert!(warned.is_empty(), "{made}");
            // The transfer at least, and not one request without the key, over UDP or TCP.
            assert!(!signers.is_empty(), "{last}");
            assert!(
                signers
                    .iter()
                    .all(|name| name.as_deref() == Some("xfr.copy.test.")),
                "{signers:?}: {last}"
            );
            assert_eq!(last["outcome"], "loaded", "{last}\n{}", log_of(dir.path()));
        } else {
            assert_eq!(warned.len(), 1, "{made}");
            assert!(warned[0].to_string().contains(KEY), "{made}");
            assert_eq!(last["outcome"], "failed", "{last}");
            assert!(
                last["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("tsig-no-key")),
                "{last}"
            );
            assert_eq!(signers, [], "a request without the key went out: {last}");
        }
        let (_, read) = ask(dir.path(), "GET", "/api/zones/copy-test", "").expect("the read");
        assert!(read.contains(KEY) && !read.contains(SECRET), "{read}");
    }
}
