//! The delete of an uploaded list through the query path of the running binary
//! (`11-console-parity/02-allow-and-block-lists.md`, "The list file of a source: read and delete",
//! review LD-002). A name of the list blocks before `DELETE /api/blocking/sources/{id}/list`, and
//! gets the answer of the upstream at once after it, while the sweep is held and the compiled set of
//! the list is still in memory (review LD-F-002). It blocks again after a rollback and the pass that
//! compiles the file again.

#![allow(clippy::expect_used)]

mod common;

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The name of the list, as it goes on the wire.
const NAME: &[u8] = b"\x03ads\x07example\x03com\x00";

const PASSWORD: &str = "a long enough passphrase";

/// A server this test started, killed when the test ends if it still runs.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The address that the upstream of the test answers for every name.
const UPSTREAM: [u8; 4] = [192, 0, 2, 7];

/// An upstream on loopback that answers each query with one A record of [`UPSTREAM`], with a TTL
/// of one second, and its address.
fn upstream() -> String {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("an upstream socket");
    let address = socket.local_addr().expect("its address").to_string();
    std::thread::spawn(move || {
        let mut query = [0u8; 512];
        while let Ok((read, from)) = socket.recv_from(&mut query) {
            if read < 12 {
                continue;
            }
            // The header and the question alone: the name, then its type and class.
            let mut end = 12;
            while end < read && query[end] != 0 {
                end += usize::from(query[end]) + 1;
            }
            end += 5;
            if end > read {
                continue;
            }
            let mut answer = query[..end].to_vec();
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[6..8].copy_from_slice(&[0, 1]);
            answer[8..12].copy_from_slice(&[0, 0, 0, 0]);
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
            answer.extend_from_slice(&UPSTREAM);
            let _ = socket.send_to(&answer, from);
        }
    });
    address
}

/// The one A record that `ads.example.com` gets, where the answer holds exactly one, or `None`
/// where no answer came within a second.
fn address_of(listen: &str) -> Option<[u8; 4]> {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let mut query = vec![0x5d, 0x11, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(NAME);
    query.extend_from_slice(&[0, 1, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let (read, _) = socket.recv_from(&mut reply).ok()?;
    (read >= 16
        && reply[..2] == [0x5d, 0x11]
        && reply[3] & 0x0f == 0
        && u16::from_be_bytes([reply[6], reply[7]]) == 1)
        .then(|| {
            [
                reply[read - 4],
                reply[read - 3],
                reply[read - 2],
                reply[read - 1],
            ]
        })
}

/// Whether `ads.example.com` gets the blocked answer of the mode `zero`: one A record of
/// `0.0.0.0`.
fn blocked(listen: &str) -> bool {
    address_of(listen) == Some([0, 0, 0, 0])
}

/// Wait until `ready`, by 60 seconds, or end the test with what the server wrote.
fn until(server: &mut Server, what: &str, ready: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !ready() {
        if let Some(status) = server.0.try_wait().expect("the status of the server") {
            let mut stderr = String::new();
            if let Some(mut pipe) = server.0.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("the server stopped with {status} before {what}: {stderr}");
        }
        assert!(
            Instant::now() < deadline,
            "{what} did not happen in 60 seconds"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One request of HTTP/1.1 over the socket of the API, with `headers`, and its status, its headers
/// and its body.
fn request(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut stream = UnixStream::connect(socket).expect("the socket of the API");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body.as_bytes()))
        .expect("the request goes out");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (top, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = top
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    (status, top.to_owned(), body.to_owned())
}

/// The cookie of a session and its forgery token, from a log in of `alice`.
fn logged_in(socket: &Path) -> (String, String) {
    let (status, head, body) = request(
        socket,
        "POST",
        "/api/session",
        &[("Content-Type", "application/json")],
        &format!("{{\"user\": \"alice\", \"password\": \"{PASSWORD}\"}}"),
    );
    assert_eq!(status, 200, "{head}\n{body}");
    let cookie = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("set-cookie").then(|| {
                value
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
        })
        .expect("a cookie");
    let csrf = body
        .split("\"csrf\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a forgery token")
        .to_owned();
    (cookie, csrf)
}

/// The revision of the answer `body` of a change.
fn revision_of(body: &str) -> u64 {
    body.split("\"revision\":")
        .nth(1)
        .and_then(|rest| {
            rest.trim_start()
                .split(|c: char| !c.is_ascii_digit())
                .next()
        })
        .and_then(|digits| digits.parse().ok())
        .expect("a revision")
}

#[test]
fn a_deleted_list_stops_blocking_at_once_and_a_rollback_brings_it_back() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = dir.path().join("config");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(config.join("blocklists")).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    let listen = format!("127.0.0.1:{}", common::port());
    std::fs::write(
        config.join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\n"),
    )
    .expect("node.toml can be written");
    // An upstream that answers every name with its own address, so an answer that is not blocked
    // is one that the test can tell from a blocked one and from none.
    std::fs::write(
        config.join("server.toml"),
        format!(
            "forwarders = [\"{}\"]\ndnssec_validation = false\n",
            upstream()
        ),
    )
    .expect("server.toml can be written");
    // The file that holds the sweep of the blocklists while it exists (`keep_current`).
    let hold = dir.path().join("hold-the-sweep");
    std::fs::write(
        config.join("blocking.toml"),
        "[[source]]\nid = \"home\"\npath = \"blocklists/home.txt\"\n\
         [[source]]\nid = \"other\"\npath = \"blocklists/other.txt\"\n",
    )
    .expect("blocking.toml can be written");
    // A second list that stays, so the groups still test their lists after the delete, and a
    // query path that read every set in memory would find the stale one.
    std::fs::write(config.join("blocklists/other.txt"), "other.example.net\n")
        .expect("the other list");
    std::fs::write(config.join("blocklists/home.txt"), "ads.example.com\n").expect("the list");
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, format!("{PASSWORD}\n")).expect("the passphrase");
    let added = Command::new(BINARY)
        .args([
            "accounts",
            "add",
            "alice",
            "--role",
            "admin",
            "--password-file",
        ])
        .arg(&passphrase)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .output()
        .expect("the command runs");
    assert!(
        added.status.success(),
        "the account was refused: {}",
        String::from_utf8_lossy(&added.stderr)
    );

    let mut server = Server(
        Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--runtime-dir")
            .arg(&runtime)
            .env("TADORU_LOG", "warn")
            .env("TADORU_TEST_HOLD_SWEEP", &hold)
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the server starts"),
    );
    until(&mut server, "the list blocked", || blocked(&listen));

    let socket = runtime.join("api.sock");
    let (cookie, csrf) = logged_in(&socket);
    let changing = [("Cookie", cookie.as_str()), ("X-CSRF-Token", csrf.as_str())];
    // The revision before the delete, from the tag of a read of the list: `"<revision>.<record>"`.
    let (status, head, body) = request(
        &socket,
        "GET",
        "/api/blocking/sources/home/list",
        &changing,
        "",
    );
    assert_eq!(status, 200, "{head}\n{body}");
    assert_eq!(body, "ads.example.com\n");
    let before: u64 = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("etag")
                .then(|| value.trim().to_owned())
        })
        .and_then(|tag| tag.trim_matches('"').split('.').next()?.parse().ok())
        .expect("the tag of the read names its revision");
    // The sweep waits from here, so the compiled set of the list stays in memory through the delete
    // and the queries after it. A run of the sweep that started before the hold could still narrow
    // the sets after the delete, so the test makes a revision that wakes the sweep, and waits until
    // the sweep says that it waits at the hold: no run is in progress then (review LD-G-004).
    std::fs::write(&hold, b"").expect("the hold of the sweep");
    let said = dir.path().join("hold-the-sweep.held");
    let (status, head, body) = request(
        &socket,
        "PATCH",
        "/api/server",
        &[
            ("Cookie", cookie.as_str()),
            ("X-CSRF-Token", csrf.as_str()),
            ("Content-Type", "application/json"),
        ],
        "{\"failure_ttl\": 61}",
    );
    assert_eq!(status, 200, "{head}\n{body}");
    until(&mut server, "the sweep waited at its hold", || {
        said.exists()
    });
    let (status, head, body) = request(
        &socket,
        "DELETE",
        "/api/blocking/sources/home/list",
        &changing,
        "",
    );
    assert_eq!(status, 200, "{head}\n{body}");
    assert!(revision_of(&body) > before, "{body}");
    // At once, with the set of the list still in memory: the groups of the revision that runs name
    // no key of the list, so the name gets the answer of the upstream, within 10 seconds, and never
    // the blocked one.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match address_of(&listen) {
            Some(UPSTREAM) => break,
            Some(other) => panic!("the name got {other:?} after the delete, with the sweep held"),
            None => assert!(
                Instant::now() < deadline,
                "no answer of the upstream in 10 seconds"
            ),
        }
    }
    std::fs::remove_file(&hold).expect("the release of the sweep");

    let (status, head, body) = request(
        &socket,
        "POST",
        &format!("/api/revisions/{before}/rollback"),
        &changing,
        "",
    );
    assert_eq!(status, 200, "{head}\n{body}");
    until(
        &mut server,
        "the list blocked again after the rollback",
        || blocked(&listen),
    );
}
