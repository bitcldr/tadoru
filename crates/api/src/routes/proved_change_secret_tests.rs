//! No octet of a proof in the header leaves the request: through the real doors of HTTP/1.1, HTTP/2 and HTTP/3,
//! and through the router of the socket, with the log at `trace`.

use std::net::SocketAddr;
use std::path::Path;

use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::CertificateDer;

use super::*;
use crate::http3::tests as h3_door;
use crate::tcp::tests as tcp_door;

/// A password and a code that nothing else has.
const MARK: &str = "MARKED-pr00f-passphrase";
const MARK_CODE: &str = "MARKED-c0de";

type Sent = (Builder, &'static str, &'static str, String);

/// What the client sends on each connection: the session, the method, the path and the header. A door of the
/// network, where `tcp` is set, reads the session from a cookie of another name.
fn sent(changes: &mut Changes, tcp: bool, good: Option<String>) -> Vec<Sent> {
    let encoded = |text: String| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
    let wrong = header(MARK, Some(&other_code()));
    let extra = encoded(json!({"password": MARK, MARK_CODE: MARK}).to_string());
    let mut own = changes.of.sessions.pop().unwrap();
    let own = own.headers_mut().unwrap();
    if tcp {
        let cookie = format!("__Host-{}", own["cookie"].to_str().unwrap());
        own.insert("cookie", cookie.parse().unwrap());
    }
    let session = || {
        let mut builder = Request::builder();
        builder.headers_mut().unwrap().extend(own.clone());
        builder
    };
    let mut sent = vec![
        (session(), "PATCH", "/api/node", wrong.clone()),
        // A code that is no code.
        (
            session(),
            "PATCH",
            "/api/node",
            header(MARK, Some(MARK_CODE)),
        ),
        (session(), "PATCH", "/api/node", extra),
        // The value as it is, for a client that forgot the encoding.
        (
            session(),
            "PATCH",
            "/api/node",
            proof(MARK, None).to_string(),
        ),
        (session(), "GET", "/api/node", wrong.clone()),
        (Request::builder(), "PATCH", "/api/node", wrong.clone()),
        (session(), "PATCH", "/api/no-such-route", wrong),
    ];
    // The change and its repeat.
    let twice = good.into_iter().flat_map(|good| [good.clone(), good]);
    sent.extend(twice.map(|good| (session(), "PATCH", "/api/node", good)));
    sent
}

/// A recovery code that is not the one of the tester.
fn other_code() -> String {
    let code = RecoveryCode::new([6; RecoveryCode::LEN]);
    code.text().expose().to_string()
}

fn request((session, method, path, header): Sent, whole: bool) -> Request<Body> {
    let mut request = by(
        session,
        (method, path, "application/json", URL),
        Some("k1"),
        Some(&header),
    );
    let host = "console.example.test";
    match whole {
        true => *request.uri_mut() = format!("https://{host}{path}").parse().unwrap(),
        false => {
            request.headers_mut().insert("host", host.parse().unwrap());
        }
    }
    request
}

/// The answers to `sent` by HTTP/1.1, HTTP/2 and HTTP/3, each whole: its status, its headers and its body. The
/// client has a thread and a runtime of its own, so its libraries write nothing into the log of the server.
fn answers(
    tcp: (SocketAddr, CertificateDer<'static>),
    udp: (SocketAddr, CertificateDer<'static>),
    [first, second, third]: [Vec<Sent>; 3],
) -> Vec<(StatusCode, String)> {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async move {
        let mut answers = Vec::new();
        let stream = tcp_door::connect(tcp.0, &tcp.1, b"http/1.1").await;
        let io = TokioIo::new(stream);
        let (mut http1, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(connection);
        for one in first {
            http1.ready().await.unwrap();
            let answer = http1.send_request(request(one, false)).await.unwrap();
            answers.push(whole(answer.map(Body::new)).await);
        }
        let stream = tcp_door::connect(tcp.0, &tcp.1, b"h2").await;
        let io = TokioIo::new(stream);
        let (mut http2, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .unwrap();
        tokio::spawn(connection);
        for one in second {
            let answer = http2.send_request(request(one, true)).await.unwrap();
            answers.push(whole(answer.map(Body::new)).await);
        }
        let (mut http3, _connection) = h3_door::client(udp.0, udp.1).await;
        for one in third {
            let request = request(one, true).map(|_| ());
            let answer = h3_door::ask(&mut http3, request, URL.as_bytes()).await;
            let text = format!("{:?} {}", answer.headers, answer.text());
            answers.push((answer.status, text));
        }
        answers
    })
}

async fn whole(answer: axum::http::Response<Body>) -> (StatusCode, String) {
    let (head, body) = answer.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let body = String::from_utf8_lossy(&body);
    (head.status, format!("{:?} {body}", head.headers))
}

/// Each file under `root`, whole.
fn files(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut open = vec![root.to_path_buf()];
    while let Some(directory) = open.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                open.push(path);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).unwrap();
                found.push((path, bytes));
            }
        }
    }
    found
}

/// Whether `bytes` have `secret` as it is, or as a list of numbers, which is how a `Debug` of octets shows it.
fn holds(bytes: &[u8], secret: &str) -> bool {
    let numbers: Vec<_> = secret.bytes().map(|octet| octet.to_string()).collect();
    let numbers = numbers.join(", ");
    [secret, &numbers].iter().any(|text| {
        bytes
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    })
}

/// A password, a code and the octets of the header are in no answer, no file of the server, which has its ledger
/// and its revisions, and no line of the log, for a proof that is right, one that is wrong, one that nobody can
/// read, and one on a route that takes none. The debug bundle reads its lines from that log. Breaks: the header
/// stays in the request and a handler writes its headers down; the refusal repeats the value.
#[test]
fn no_part_of_a_proof_leaves_its_request() {
    let typed = recovery_text();
    let mut seen = None;
    let kept = &mut seen;
    let good = header(PASSWORD, Some(&typed));
    let right = good.clone();
    let log = crate::node_secrets::tests::traced(false, move || async move {
        let mut changes = Changes::new();
        let sent = [
            sent(&mut changes, true, None),
            sent(&mut changes, true, None),
            sent(&mut changes, true, Some(right)),
        ];
        let on_socket = self::sent(&mut changes, false, None);
        let state = changes.of.state.clone();
        let (tls, root) = tcp_door::certificate();
        let (address, _stop, _task) = tcp_door::door(state.clone(), tls, false);
        let app = crate::router(state, crate::Door::Console);
        let udp = h3_door::door(app, crate::http3::Waits::SERVED);
        let client = move || {
            let client = std::thread::spawn(move || answers((address, root), udp, sent));
            client.join().unwrap()
        };
        // Before the change lands, because its key gets its answer from then on.
        let mut answers = Vec::new();
        for one in on_socket {
            answers.push(changes.ask(request(one, false)).await);
        }
        answers.extend(tokio::task::spawn_blocking(client).await.unwrap());
        let landed = changes.revision() == changes.new + 1;
        *kept = Some((answers, landed, files(changes.of._dir.path())));
    });
    let (answers, landed, files) = seen.unwrap();
    let statuses: Vec<_> = answers.iter().map(|one| one.0.as_u16()).collect();
    let refused = [401, 422, 400, 400, 422, 401, 404];
    let whole = [&refused[..], &refused, &refused, &refused, &[200, 200]];
    assert_eq!(statuses, whole.concat());
    assert!(landed);
    assert!(files.len() > 5, "{}", files.len());

    let other = other_code();
    let wrong = header(MARK, Some(&other));
    // A part of the header is enough, because a log line can cut a long value.
    let secrets = [
        MARK,
        MARK_CODE,
        PASSWORD,
        &typed,
        &other,
        &wrong[16..56],
        &good[16..56],
    ];
    assert!(holds(wrong.as_bytes(), &wrong[16..56]));
    for (at, secret) in secrets.into_iter().enumerate() {
        for (status, answer) in &answers {
            assert!(!holds(answer.as_bytes(), secret), "{at} is in a {status}");
        }
        for (path, bytes) in &files {
            assert!(!holds(bytes, secret), "{at} is in {}", path.display());
        }
        let line = log.lines().find(|line| holds(line.as_bytes(), secret));
        let place = line.and_then(|line| line.split_whitespace().nth(2));
        assert!(place.is_none(), "{at} is in a line of {place:?}");
    }
}
