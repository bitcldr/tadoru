//! The keys of the failed logins by client: the trusted proxy, the client that it names, and what each failure counts under.

use crate::guard::Needs;
use axum::body::Body;
use axum::http::Request;

use super::*;

/// Trust the TCP peer of the test router, `192.0.2.9`, as a proxy of `api_trust`.
pub(super) fn trust_the_test_peer(manager: &config::ConfigManager) {
    let path = manager.roots().config.path.join("node.toml");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("trust-the-peer").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: PathBuf::from("node.toml"),
                    content: format!("api_trust = [\"192.0.2.0/24\"]\n{text}"),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
}

/// A read of `/api/server` with a token that this server does not know, and `forwarded` in
/// `X-Forwarded-For`.
fn guess_through(forwarded: Option<&str>) -> Request<Body> {
    let mut request = Request::builder()
        .uri("/api/server")
        .header("authorization", "Bearer guess.not-a-secret");
    if let Some(forwarded) = forwarded {
        request = request.header("x-forwarded-for", forwarded);
    }
    request.body(Body::empty()).unwrap()
}

/// Two requests of one trusted proxy, with two client addresses, count under two keys of the
/// address, and none under the proxy. A header from a peer outside `api_trust` changes
/// nothing: its failure counts under the peer.
#[tokio::test]
async fn the_client_of_a_trusted_proxy_keys_its_failures() {
    let (_dir, state, manager, _) = crate::testing::served();
    let attempts = std::sync::Arc::clone(&state.attempts);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, _) = call(&router, guess_through(Some("198.51.100.1"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        attempts.count("cred 192.0.2.9"),
        (1, 0),
        "an untrusted peer is the client"
    );
    assert_eq!(
        attempts.count("cred 198.51.100.1"),
        (0, 0),
        "its header counted"
    );

    trust_the_test_peer(&manager);
    for client in ["198.51.100.1", "203.0.113.7, 198.51.100.2"] {
        let (status, _) = call(&router, guess_through(Some(client))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{client}");
    }
    assert_eq!(attempts.count("cred 198.51.100.1"), (1, 0));
    assert_eq!(
        attempts.count("cred 198.51.100.2"),
        (1, 0),
        "the last entry is the proxy's"
    );
    assert_eq!(
        attempts.count("cred 203.0.113.7"),
        (0, 0),
        "an earlier entry counted"
    );
    assert_eq!(
        attempts.count("cred 192.0.2.9"),
        (1, 0),
        "the proxy counted the clients"
    );
}

/// A trusted proxy that names no single client answers 400 `proxy-header`, before anything
/// reads a credential.
#[tokio::test]
async fn a_trusted_proxy_with_no_single_client_is_400() {
    let (_dir, state, manager, _) = crate::testing::served();
    trust_the_test_peer(&manager);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    for forwarded in [
        None,
        Some("198.51.100.1:443"),
        Some("[2001:db8::1]"),
        Some("a.example"),
    ] {
        let (status, body) = call(&router, guess_through(forwarded)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{forwarded:?}: {body}");
        assert!(body.contains("proxy-header"), "{body}");
        for secret in ["192.0.2", "x-forwarded-for", "X-Forwarded-For"] {
            assert!(!body.contains(secret), "the answer names {secret}: {body}");
        }
    }
    let attempts = std::sync::Arc::clone(&state.attempts);
    let (status, _) = call(&router, guess_through(Some("::ffff:198.51.100.1"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        attempts.count("cred 198.51.100.1"),
        (1, 0),
        "a mapped address is its IPv4 address"
    );
}

/// Write `api_trust = <list>` into the `node.toml` of `manager`, as the command `id`.
fn trust_list(manager: &config::ConfigManager, id: &str, list: &str) {
    let path = manager.roots().config.path.join("node.toml");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let kept: String = text
        .lines()
        .filter(|line| !line.starts_with("api_trust"))
        .map(|line| format!("{line}\n"))
        .collect();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(id).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: PathBuf::from("node.toml"),
                    content: format!("api_trust = {list}\n{kept}"),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
}

/// A deny entry that holds the TCP peer `192.0.2.9` takes it out of `api_trust`:
/// whatever its client header says, a valid address, the mapped form, a malformed entry or
/// none, its request is the request of a client, never 400 `proxy-header`, and each failure
/// counts under the peer. Control: a deny entry of a neighbour leaves the peer a proxy, and
/// its header names the client again.
#[tokio::test]
async fn a_denied_proxy_is_its_own_client() {
    let (_dir, state, manager, _) = crate::testing::served();
    let attempts = std::sync::Arc::clone(&state.attempts);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    trust_list(
        &manager,
        "deny-the-peer",
        r#"["192.0.2.0/24", "!192.0.2.9"]"#,
    );
    let headers = [
        Some("198.51.100.1"),
        Some("::ffff:198.51.100.2"),
        Some("198.51.100.3:443"),
        None,
    ];
    for forwarded in headers {
        let (status, body) = call(&router, guess_through(forwarded)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{forwarded:?}: {body}");
    }
    assert_eq!(
        attempts.count("cred 192.0.2.9"),
        (4, 0),
        "the denied peer is the client"
    );
    for client in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
        assert_eq!(
            attempts.count(&format!("cred {client}")),
            (0, 0),
            "{client}"
        );
    }

    trust_list(
        &manager,
        "deny-a-neighbour",
        r#"["192.0.2.0/24", "!192.0.2.10"]"#,
    );
    let (status, _) = call(&router, guess_through(Some("198.51.100.5"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        attempts.count("cred 198.51.100.5"),
        (1, 0),
        "the proxy named it"
    );
    assert_eq!(
        attempts.count("cred 192.0.2.9"),
        (4, 0),
        "the proxy counted it"
    );
    let (status, body) = call(&router, guess_through(None)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// A `PATCH` of `api_trust` whose allow entries hold every public IPv4 address gets 422, a
/// deny entry inside or not, and the list of before stays.
#[tokio::test]
async fn a_patch_of_a_whole_family_with_a_deny_entry_is_refused() {
    let (_dir, router, _manager) = served();
    let request = signed()
        .method("PATCH")
        .uri("/api/node")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"api_trust": ["0.0.0.0/0", "!192.168.0.0/16"]}"#,
        ))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("api_trust"), "{body}");
    assert!(
        body.contains("allow entries together hold every public IPv4 address"),
        "{body}"
    );
    let (status, body) = call(&router, get("/api/node")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["api_trust"], serde_json::json!([]), "{body}");
}

/// The failures of a credential that `/api/health` reads on a TCP door count under the
/// client of the door.
#[tokio::test]
async fn health_counts_its_failures_under_the_client() {
    let (_dir, state, manager, _) = crate::testing::served();
    trust_the_test_peer(&manager);
    let attempts = std::sync::Arc::clone(&state.attempts);
    let router = crate::testing::router(state, crate::Door::Api);
    let request = Request::builder()
        .uri("/api/health")
        .header("authorization", "Bearer guess.not-a-secret")
        .header("x-forwarded-for", "198.51.100.4")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, request).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(attempts.count("cred 198.51.100.4"), (1, 0));
}

/// A request of a TCP door with no TCP peer fails closed: the accept loop gives every request
/// one, so a router without it is a defect.
#[tokio::test]
async fn a_tcp_request_with_no_peer_fails_closed() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::router(state, crate::Door::Api);
    let (status, body) = call(&router, get("/api/server")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(body.contains("no-peer"), "{body}");
}

/// A login of `user` with `password` through the test peer, which names `client`.
pub(in crate::routes) fn log_in_through(client: &str, user: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .header("x-forwarded-for", client)
        .body(Body::from(
            serde_json::json!({"user": user, "password": password}).to_string(),
        ))
        .unwrap()
}

/// Ten wrong passwords for alice from one client lock her name for that client alone: another
/// client behind the same proxy still logs in.
#[tokio::test]
async fn the_logins_of_one_client_leave_another_open() {
    let (_dir, state, manager, token) = crate::testing::fresh();
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let (status, body) = call(&socket, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    trust_the_test_peer(&manager);
    let router = crate::testing::router(state, crate::Door::Api);
    for _ in 0..10 {
        let wrong = log_in_through("198.51.100.1", "alice", "a wrong passphrase");
        let (status, body) = call(&router, wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    let right = "a long enough passphrase";
    let (status, _) = call(&router, log_in_through("198.51.100.1", "alice", right)).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the guesser is locked"
    );
    let (status, body) = call(&router, log_in_through("198.51.100.2", "alice", right)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "another client is locked too: {body}"
    );
}

/// A failed login logs at `info` with the door, the client and the name, and never the
/// password. The first 429 of a key in its window logs one `warn`, without the name, and each
/// 429 counts with its door and its class.
#[tokio::test]
async fn a_failed_login_logs_and_a_refusal_counts() {
    let (kept, _logging) = crate::testing::capture();
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    // A runtime of one thread, so every task of the test sees this recorder.
    let _recorder = metrics::set_default_local_recorder(&recorder);

    let (_dir, state, manager, token) = crate::testing::fresh();
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let (status, body) = call(&socket, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    trust_the_test_peer(&manager);
    let router = crate::testing::router(state, crate::Door::Api);
    for expected in [StatusCode::UNAUTHORIZED; 10]
        .into_iter()
        .chain([StatusCode::TOO_MANY_REQUESTS; 2])
    {
        let wrong = log_in_through("198.51.100.1", "alice", "a wrong passphrase");
        let (status, body) = call(&router, wrong).await;
        assert_eq!(status, expected, "{body}");
    }

    let logged = kept.text();
    let failed: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("a login failed"))
        .collect();
    assert_eq!(failed.len(), 10, "{logged}");
    for needle in ["INFO", "door=Api", "client=198.51.100.1", "user=\"alice\""] {
        assert!(failed[0].contains(needle), "{needle}: {logged}");
    }
    let warned: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("reached its limit"))
        .collect();
    assert_eq!(warned.len(), 1, "one line for a flood: {logged}");
    assert!(
        warned[0].contains("WARN")
            && warned[0].contains("class=login")
            && warned[0].contains("refusal=\"attempts\""),
        "{logged}"
    );
    assert!(!warned[0].contains("alice"), "{logged}");
    assert!(!logged.contains("a wrong passphrase"), "{logged}");
    let rendered = metrics.render();
    let refused = r#"dns_api_attempts_refused_total{door="api",class="login"} 2"#;
    assert!(rendered.contains(refused), "{rendered}");
}

/// A login name is the caller's, so the line of a failed login never holds it: it names the
/// stored account where the login found one, and "an unknown name" where it found none. Each
/// typed name holds a sentinel: a newline that would forge a line, an escape of a terminal, a
/// name of 10 KiB, a wide character and the override of the direction of text. The line is
/// there for each, so the capture reads it. The control: the stored name of an account with a
/// wrong password. Break: the typed name in the line.
#[tokio::test]
async fn a_failed_login_names_no_typed_name() {
    for json in [false, true] {
        let (kept, _logging) = crate::testing::capture_as(json);
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let socket = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, body) = call(&socket, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let router = crate::testing::router(state, crate::Door::Api);
        let long = format!("hunter2{}", "a".repeat(10 * 1024));
        let wide = format!("hunter2{}éz", "b".repeat(63));
        let hidden = "hunter2y\u{2028}z\u{202e}w";
        for name in ["hunter2x\nINFO forged\r\u{1b}[31m", &long, &wide, hidden] {
            let (status, body) =
                call(&router, log_in_through("198.51.100.1", name, "a guess")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        }
        let (status, body) = call(
            &router,
            log_in_through("198.51.100.1", "alice", "a wrong passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let logged = kept.text();
        let failed: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("a login failed"))
            .collect();
        assert_eq!(failed.len(), 5, "{json}: {logged}");
        let (unknown, stored) = match json {
            true => (r#""user":"an unknown name""#, r#""user":"alice""#),
            false => (r#"user="an unknown name""#, r#"user="alice""#),
        };
        for line in &failed[..4] {
            assert!(line.contains(unknown), "{logged}");
        }
        assert!(failed[4].contains(stored), "{logged}");
        assert!(!logged.contains("hunter2"), "{json}: {logged}");
        assert!(!logged.contains("forged"), "{json}: {logged}");
        assert!(!logged.contains("name_len"), "{json}: {logged}");
        assert!(
            !logged.contains('\u{1b}') && !logged.contains('\r'),
            "{logged}"
        );
    }
}

/// On a TCP door the name of a login has a word of its own in its key, so logins of the name
/// `setup <id>` cannot lock the setup token of that identifier. Found by review.
#[tokio::test]
async fn a_login_cannot_spend_the_setup_of_a_client() {
    let (_dir, state, manager, token) = crate::testing::fresh();
    trust_the_test_peer(&manager);
    let router = crate::testing::router(state, crate::Door::Api);
    let id = tadoru_core::Presented::parse(token.expose()).unwrap().id;
    for _ in 0..10 {
        let forged = log_in_through("198.51.100.1", &format!("setup {id}"), "a guess");
        let (status, body) = call(&router, forged).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    let mut setup = redeem_as(&token, "alice");
    setup
        .headers_mut()
        .insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
    let (status, body) = call(&router, setup).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A handler that proves its caller again counts a failure under the client, as the guard
/// does: the credential can end while the body arrives. Found by review.
#[tokio::test]
async fn the_check_of_a_handler_counts_under_the_client() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        "Bearer guess.not-a-secret".parse().unwrap(),
    );
    let client = crate::guard::Client(Some("198.51.100.5".parse().unwrap()), None, false);
    assert!(
        auth::reader(&state, &headers, client, Needs::Own, now_seconds)
            .await
            .is_err()
    );
    assert!(
        auth::writer(&state, &headers, client, Needs::Admin, now_seconds)
            .await
            .is_err()
    );
    assert_eq!(state.attempts.count("cred 198.51.100.5"), (2, 0));
}
