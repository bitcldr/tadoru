//! A secondary zone through the built binary. A manager of the test, which takes the kind, writes
//! a generation that holds one, as a later build writes it, and the binary starts on it. The route
//! of the refresh on demand hands its ask to the refresh task of the binary, and the read of the
//! zone shows the report of that task.
//!
//! A build with debug assertions alone holds the hook of `config` that makes the manager take the
//! kind.

#![cfg(debug_assertions)]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod common;
mod witness;

use witness::{logged, started_on, stop};

/// The answer of `method path` with `body` on the socket of the API in the runtime root
/// `runtime`, as the user that runs the server, so with no credential. Gives the status line and
/// the body. The answer of each route here is short and never chunked.
fn on_socket(runtime: &Path, method: &str, path: &str, body: &str) -> (String, String) {
    let mut stream = UnixStream::connect(runtime.join("api.sock")).expect("the socket answers");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read timeout");
    let kind = match body.is_empty() {
        true => String::new(),
        false => String::from("content-type: application/json\r\n"),
    };
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n{kind}\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("the request goes out");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer reads");
    let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    assert!(
        !head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "a chunked answer: {head}"
    );
    let status = head.lines().next().unwrap_or_default().to_owned();
    (status, body.to_owned())
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).expect("a JSON body")
}

/// The read of `copy-test` once the refresh task reports on it, within 20 seconds.
fn reported(runtime: &Path) -> serde_json::Value {
    let end = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (status, read) = on_socket(runtime, "GET", "/api/zones/copy-test", "");
        assert!(status.contains(" 200 "), "{status} {read}");
        let read = json(&read);
        assert_eq!(read["kind"], "secondary", "{read}");
        if read["secondary"]["state"] != "pending" {
            return read;
        }
        assert!(
            std::time::Instant::now() < end,
            "no report of the task: {read}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The binary gives the API its end of the refresh of the secondaries. A generation that holds the
/// secondary `copy-test`, whose primary is a silent socket on loopback, starts, and the read of the
/// zone leaves `pending` once the task reports. `POST /api/zones/copy-test/refresh`, with or
/// without `full`, is `202`, and its body is the answer of the task to an ask during its first
/// try: the try runs, or it ended inside the floor, so the ask starts none. On a slow host whose
/// floor passed, the ask starts a try, with a floor ahead. The read then names
/// the try that runs, or a last try against the silent primary. Break: keep `secondary_refresh:
/// None`, and the answer is `503 refresh-not-running`. Break: give the API the end of another
/// channel, and it is `503 refresh-not-running` too. Break: give the task a report of its own,
/// and the read stays `pending`.
#[test]
fn a_refresh_of_a_secondary_reaches_the_task_of_the_binary() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    // A primary that takes the questions of the binary and answers none.
    let udp = UdpSocket::bind("127.0.0.1:0").expect("a UDP socket on loopback");
    let primary = udp.local_addr().expect("its address");
    let _tcp = TcpListener::bind(primary).expect("a TCP socket on the same port");
    let listen = format!("127.0.0.1:{}", common::port());
    let zone = roots.config.path.join("zones").join("copy-test");
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::create_dir_all(&roots.runtime.path).expect("the runtime root can be made");
    std::fs::write(
        roots.config.path.join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml can be written");
    std::fs::write(
        zone.join("zone.toml"),
        format!("name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n"),
    )
    .expect("zone.toml can be written");
    config::prepare(&roots).expect("the roots are prepared");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    {
        let manager = config::take_secondaries_for_tests(
            config::ConfigManager::open(&roots).expect("the manager opens"),
        );
        let adopted = manager
            .adopt(i64::try_from(now).expect("a clock before 2262"))
            .expect("the adoption");
        assert_eq!(adopted, Some(1), "the first revision holds the secondary");
    }

    let (server, _) = started_on(dir.path(), 0, Some(&listen));
    let runtime = &roots.runtime.path;
    let first = reported(runtime);
    assert_ne!(first["secondary"]["state"], "fresh", "{first}");
    for body in ["", r#"{"full": true}"#] {
        let (status, answer) = on_socket(runtime, "POST", "/api/zones/copy-test/refresh", body);
        assert!(
            status.contains(" 202 "),
            "{body}: {status} {answer}\n{}",
            logged(dir.path(), 0)
        );
        let answer = json(&answer);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("a clock after 1970")
            .as_secs();
        assert_eq!(answer["zone"], "copy-test", "{answer}");
        assert_eq!(answer["queued"], false, "{answer}");
        let next = answer["next_refresh_at"].as_u64().expect("a next refresh");
        // `Running`, or `InsideFloor` after a first try that ended within the minute, or on a
        // slow host whose floor passed, `Started`: a try that runs, a minute of floor ahead.
        match answer["started"] == true {
            true => assert!(
                answer["running"] == true && next > now,
                "{body}: a start with no try or no floor: {answer}"
            ),
            false => assert!(
                answer["running"] == true || next > now,
                "{body}: neither running nor inside the floor: {answer}"
            ),
        }
    }
    let read = reported(runtime);
    let secondary = &read["secondary"];
    let named = secondary["last_try"]["detail"]
        .as_str()
        .is_some_and(|detail| detail.contains(&primary.ip().to_string()));
    assert!(
        secondary["running"] == true || named,
        "neither a try that runs nor one against the silent primary: {read}"
    );
    stop(server);
}
