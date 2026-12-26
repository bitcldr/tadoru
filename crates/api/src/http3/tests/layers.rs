//! The layers of the router over HTTP/3: the forgery token of a write, the keys of a failed login
//! and of a guessed credential, and the rules of a proxy of `api_trust`, each as a TCP door has
//! them. The peer of each request is the address of its QUIC connection, 127.0.0.1, which the
//! adapter puts in. No layer of a test does.

use super::*;
use tadoru_core::UnixSeconds;

/// The store of the failed attempts of `state`.
fn attempts(state: &crate::ApiState) -> Arc<crate::auth::Attempts> {
    Arc::clone(&state.attempts)
}

/// Write `api_trust = <list>` into the `node.toml` of `manager`, as the command `id`.
fn trust(manager: &config::ConfigManager, id: &str, list: &str) {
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
                    path: std::path::PathBuf::from("node.toml"),
                    content: format!("api_trust = {list}\n{kept}"),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
}

/// A login of `tester` with a wrong password, naming each of `forwarded` in a field of
/// `X-Forwarded-For` of its own.
fn wrong_login(forwarded: &[&str]) -> Request<()> {
    let mut request = to("POST", "/api/session").header("content-type", "application/json");
    for field in forwarded {
        request = request.header("x-forwarded-for", *field);
    }
    request.body(()).unwrap()
}

/// Send a wrong login through `forwarded`, and give its answer.
async fn fail_login(asking: &mut Asking, forwarded: &[&str]) -> Answer {
    ask(asking, wrong_login(forwarded), &login("a wrong passphrase")).await
}

/// A write of a session with no forgery token, or with another one, is refused with 403
/// `forgery-token` and changes nothing. With its token, the same write is answered and the revision
/// moves.
#[tokio::test]
async fn a_write_needs_the_forgery_token_of_its_session() {
    let (_dir, state, _manager, address, root) = console_door(Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let logged = ask(
        &mut asking,
        to("POST", "/api/session")
            .header("content-type", "application/json")
            .body(())
            .unwrap(),
        &login("a long enough passphrase"),
    )
    .await;
    assert_eq!(logged.status, StatusCode::OK, "{}", logged.text());
    let cookie = logged.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let identity: serde_json::Value = serde_json::from_slice(&logged.body).unwrap();
    let csrf = identity["csrf"].as_str().unwrap().to_owned();
    let write = |token: Option<&str>| {
        let mut request = to("PATCH", "/api/node")
            .header("content-type", "application/json")
            .header(header::COOKIE, &cookie);
        if let Some(token) = token {
            request = request.header(crate::auth::CSRF_HEADER, token);
        }
        request.body(()).unwrap()
    };
    let before = state.live.revision();
    let change = br#"{"name": "dns1"}"#;
    for token in [None, Some("another-token")] {
        let refused = ask(&mut asking, write(token), change).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{token:?}");
        assert!(
            refused.text().contains("forgery-token"),
            "{}",
            refused.text()
        );
    }
    assert_eq!(
        state.live.revision(),
        before,
        "a refused write changed the revision"
    );
    let done = ask(&mut asking, write(Some(&csrf)), change).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert!(
        state.live.revision() > before,
        "the write moved no revision"
    );
}

/// A failed login counts under the address of the connection, by its address and by its name, as
/// over TCP.
#[tokio::test]
async fn a_failed_login_counts_the_address_of_the_connection() {
    let (_dir, state, _manager, address, root) = console_door(Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let failed = fail_login(&mut asking, &[]).await;
    assert_eq!(failed.status, StatusCode::UNAUTHORIZED, "{}", failed.text());
    let attempts = attempts(&state);
    assert_eq!(attempts.count("login 127.0.0.1"), (1, 0));
    assert_eq!(attempts.count("name 127.0.0.1 user tester"), (1, 0));
    assert_eq!(attempts.count("cred 127.0.0.1"), (0, 0));
}

/// A guessed credential counts under the address of the connection, in the class of credentials.
#[tokio::test]
async fn a_guessed_credential_counts_the_address_of_the_connection() {
    let (_dir, state, _manager, address, root) = console_door(Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let guess = to("GET", "/api/server")
        .header("authorization", "Bearer guess.not-a-secret")
        .body(())
        .unwrap();
    let refused = ask(&mut asking, guess, b"").await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        refused.text()
    );
    let attempts = attempts(&state);
    assert_eq!(attempts.count("cred 127.0.0.1"), (1, 0));
    assert_eq!(attempts.count("login 127.0.0.1"), (0, 0));
}

/// A proxy of `api_trust` carries two clients on one connection: each failed login counts under
/// the client that its request names, and none under the proxy. Of repeated fields, the last entry
/// of the last field counts, and the entries before it do not.
#[tokio::test]
async fn a_trusted_proxy_counts_each_client_on_one_connection() {
    let (_dir, state, manager, address, root) = console_door(Waits::SERVED);
    trust(&manager, "trust-loopback", r#"["127.0.0.0/8"]"#);
    let (mut asking, _connection) = client(address, root).await;
    for forwarded in [
        &["198.51.100.1"][..],
        &["198.51.100.2"],
        &["203.0.113.7, 198.51.100.3", "203.0.113.8, 198.51.100.4"],
    ] {
        let failed = fail_login(&mut asking, forwarded).await;
        assert_eq!(failed.status, StatusCode::UNAUTHORIZED, "{forwarded:?}");
    }
    let attempts = attempts(&state);
    for client in ["198.51.100.1", "198.51.100.2", "198.51.100.4"] {
        assert_eq!(
            attempts.count(&format!("login {client}")),
            (1, 0),
            "{client}"
        );
    }
    for counted_not in ["127.0.0.1", "198.51.100.3", "203.0.113.7", "203.0.113.8"] {
        assert_eq!(
            attempts.count(&format!("login {counted_not}")),
            (0, 0),
            "{counted_not}"
        );
    }
}

/// A deny entry that holds the peer takes it out of `api_trust`: its header is not read,
/// and its failure counts under itself. The control, a deny entry of a neighbour, leaves the peer a
/// proxy whose header names the client.
#[tokio::test]
async fn a_denied_proxy_is_its_own_client() {
    for (list, counted) in [
        (r#"["127.0.0.0/8", "!127.0.0.1"]"#, "127.0.0.1"),
        (r#"["127.0.0.0/8", "!127.0.0.2"]"#, "198.51.100.5"),
    ] {
        let (_dir, state, manager, address, root) = console_door(Waits::SERVED);
        trust(&manager, "trust-with-a-deny", list);
        let (mut asking, _connection) = client(address, root).await;
        let failed = fail_login(&mut asking, &["198.51.100.5"]).await;
        assert_eq!(failed.status, StatusCode::UNAUTHORIZED, "{list}");
        let attempts = attempts(&state);
        assert_eq!(
            attempts.count(&format!("login {counted}")),
            (1, 0),
            "{list}"
        );
        let other = match counted {
            "127.0.0.1" => "198.51.100.5",
            _ => "127.0.0.1",
        };
        assert_eq!(attempts.count(&format!("login {other}")), (0, 0), "{list}");
    }
}

/// A header from a peer outside `api_trust` is not read: the failure counts under the peer, and
/// nothing under the address that the header forged.
#[tokio::test]
async fn a_forged_header_from_another_peer_is_not_read() {
    let (_dir, state, _manager, address, root) = console_door(Waits::SERVED);
    let (mut asking, _connection) = client(address, root).await;
    let failed = fail_login(&mut asking, &["198.51.100.9"]).await;
    assert_eq!(failed.status, StatusCode::UNAUTHORIZED, "{}", failed.text());
    let attempts = attempts(&state);
    assert_eq!(attempts.count("login 127.0.0.1"), (1, 0));
    assert_eq!(attempts.count("login 198.51.100.9"), (0, 0));
}

/// A proxy of `api_trust` that names no single client gets 400 `proxy-header` before anything reads
/// its credential, so nothing counts.
#[tokio::test]
async fn a_trusted_proxy_with_no_single_client_gets_400() {
    let (_dir, state, manager, address, root) = console_door(Waits::SERVED);
    trust(&manager, "trust-loopback", r#"["127.0.0.0/8"]"#);
    let (mut asking, _connection) = client(address, root).await;
    for forwarded in [&[][..], &["198.51.100.1:443"], &["a.example"]] {
        let refused = fail_login(&mut asking, forwarded).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{forwarded:?}");
        assert!(
            refused.text().contains("proxy-header"),
            "{}",
            refused.text()
        );
    }
    let attempts = attempts(&state);
    assert_eq!(attempts.count("login 127.0.0.1"), (0, 0));
    assert_eq!(attempts.count("name 127.0.0.1 user tester"), (0, 0));
}
