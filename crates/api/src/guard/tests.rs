#![allow(clippy::unwrap_used, clippy::expect_used)]

/// A proxy of `api_trust` is trusted as its IPv4 address mapped into IPv6 too, and an address
/// outside the list is not.
#[test]
fn trusts_reads_the_list_of_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    std::fs::write(&path, "api_trust = [\"192.0.2.0/24\"]\n").unwrap();
    let node = settings::Node::read(&path).unwrap();
    assert!(super::trusts(&node, "::ffff:192.0.2.9".parse().unwrap()));
    assert!(!super::trusts(&node, "198.51.100.1".parse().unwrap()));
}

/// A deny entry inside the range of the proxies takes one peer out: its header is not
/// believed, in either form of its address, and a proxy beside it is still trusted.
/// An address that no entry holds stays outside, as before.
#[test]
fn a_denied_peer_is_no_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    std::fs::write(
        &path,
        "api_trust = [\"192.0.2.0/24\", \"!192.0.2.8/30\", \"192.0.2.10\", \"fd00::/64\"]\n",
    )
    .unwrap();
    let node = settings::Node::read(&path).unwrap();
    for (peer, trusted) in [
        ("192.0.2.1", true),
        ("::ffff:192.0.2.1", true),
        ("192.0.2.9", false),
        ("::ffff:192.0.2.9", false),
        ("192.0.2.10", true),
        ("192.0.2.11", false),
        ("192.0.2.12", true),
        ("fd00::1", true),
        ("198.51.100.1", false),
    ] {
        assert_eq!(
            super::trusts(&node, peer.parse().unwrap()),
            trusted,
            "{peer}"
        );
    }
}

/// The client of a request: none on the socket, the client of `Remote` on a TCP door, and a
/// 500 on a TCP door with no `Remote` or with no door at all.
#[tokio::test]
async fn the_client_of_a_request_fails_closed() {
    use axum::extract::FromRequestParts;
    let client = |door: Option<Door>, remote: Option<Remote>| async move {
        let mut parts = axum::http::Request::new(()).into_parts().0;
        if let Some(door) = door {
            parts.extensions.insert(door);
        }
        if let Some(remote) = remote {
            parts.extensions.insert(remote);
        }
        super::Client::from_request_parts(&mut parts, &()).await
    };
    let remote = Remote {
        peer: tadoru_core::PeerAddress::new("192.0.2.9:40000".parse().unwrap()).unwrap(),
        client: "198.51.100.1".parse().unwrap(),
    };
    assert_eq!(client(Some(Door::Socket), None).await.unwrap().0, None);
    assert_eq!(
        client(Some(Door::Api), Some(remote)).await.unwrap().0,
        Some(remote.client)
    );
    for (door, remote) in [
        (Some(Door::Api), None),
        (Some(Door::Console), None),
        (None, Some(remote)),
    ] {
        let refused = client(door, remote).await.unwrap_err();
        assert_eq!(
            refused.status,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}

/// The client a proxy names: the last entry of the last field, one address alone, as DoH
/// reads it (`server::https::request`).
#[test]
fn a_proxy_names_its_client_in_the_last_entry_of_the_last_field() {
    let read = |fields: &[&str]| {
        let mut headers = axum::http::HeaderMap::new();
        for field in fields {
            headers.append("x-forwarded-for", field.parse().unwrap());
        }
        super::named_client(&headers, "x-forwarded-for")
    };
    let ip = |text: &str| Some(text.parse::<std::net::IpAddr>().unwrap());
    assert_eq!(read(&["198.51.100.1"]), ip("198.51.100.1"));
    assert_eq!(read(&["203.0.113.7, 198.51.100.2"]), ip("198.51.100.2"));
    assert_eq!(read(&["198.51.100.3", "198.51.100.4"]), ip("198.51.100.4"));
    assert_eq!(read(&["::1"]), ip("::1"));
    assert_eq!(read(&["::ffff:198.51.100.1"]), ip("::ffff:198.51.100.1"));
    for refused in [
        &[][..],
        &["198.51.100.1, "],
        &["198.51.100.1:443"],
        &["[2001:db8::1]"],
        &["fe80::1%eth0"],
        &["a.example"],
        &["::192.0.2.1"],
        &["198.51.100.1", ""],
    ] {
        assert_eq!(read(refused), None, "{refused:?}");
    }
}

use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;
use tadoru_core::rights::Section;
use tower::ServiceExt as _;

/// A small router behind the role guard alone, so its tests see the guard without the
/// handlers of the API. Each handler answers `ran`, so an answer without it never reached a handler.
fn guarded(state: crate::ApiState, door: Door) -> axum::Router {
    async fn ran() -> &'static str {
        "ran"
    }
    axum::Router::new()
        .route("/api/health", axum::routing::get(ran))
        .route("/api/server", axum::routing::get(ran).patch(ran))
        .route("/api/queries", axum::routing::get(ran))
        .route("/api/accounts", axum::routing::get(ran).post(ran))
        .route("/api/tokens", axum::routing::get(ran).post(ran))
        .route("/api/nothing", axum::routing::get(ran))
        .route("/api/blocking/catalog", axum::routing::get(ran))
        .route("/api/blocking/refresh", axum::routing::post(ran))
        .route(
            "/api/blocking/sources/{id}/refresh",
            axum::routing::post(ran),
        )
        .route("/api/node/secrets", axum::routing::get(ran))
        .route(
            "/api/node/secrets/{name}",
            axum::routing::put(ran).delete(ran),
        )
        .route("/api/secrets", axum::routing::get(ran))
        .route("/api/secrets/{name}", axum::routing::put(ran).delete(ran))
        .route(
            "/api/node/transfer-identity",
            axum::routing::get(ran).post(ran),
        )
        .route("/api/tsig-keys", axum::routing::get(ran).post(ran))
        .route("/api/zone-signing/override/check", axum::routing::post(ran))
        .route("/api/zone-signing/override", axum::routing::post(ran))
        .route("/api/tsig-keys/{name}", axum::routing::delete(ran))
        .route_layer(axum::middleware::from_fn_with_state(state, role))
        .layer(axum::Extension(door))
}

/// The status of `method` on `path`, with the bearer `token` and, for the socket, the kernel's
/// word, and whether the handler ran.
async fn ask(
    router: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    local: bool,
) -> (StatusCode, bool) {
    let headers: Vec<(&str, String)> = token
        .map(|token| ("authorization", format!("Bearer {token}")))
        .into_iter()
        .collect();
    send(router, method, path, &headers, local).await
}

/// The status of `method` on `path` with `headers`, and whether the handler ran.
async fn send(
    router: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    local: bool,
) -> (StatusCode, bool) {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, value.as_str());
    }
    let mut request = request.body(Body::empty()).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    (status, body.as_ref() == b"ran")
}

/// An open row needs nothing. A protected row with no credential is 401, and its handler
/// never runs.
#[tokio::test]
async fn no_credential_is_401_on_a_protected_row() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = guarded(state, Door::Api);
    assert_eq!(
        ask(&router, "GET", "/api/health", None, false).await,
        (StatusCode::OK, true)
    );
    assert_eq!(
        ask(&router, "GET", "/api/server", None, false).await,
        (StatusCode::UNAUTHORIZED, false)
    );
    assert_eq!(
        ask(&router, "PATCH", "/api/server", None, false).await,
        (StatusCode::UNAUTHORIZED, false)
    );
}

/// A role too low is 403, and the role of the row decides.
#[tokio::test]
async fn a_role_too_low_is_403() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let router = guarded(state, Door::Api);
    let token = Some(viewer.as_str());
    assert_eq!(
        ask(&router, "GET", "/api/server", token, false).await,
        (StatusCode::OK, true)
    );
    assert_eq!(
        ask(&router, "HEAD", "/api/server", token, false).await.0,
        StatusCode::OK,
        "a GET row stands for HEAD"
    );
    assert_eq!(
        ask(&router, "GET", "/api/tokens", token, false).await,
        (StatusCode::OK, true),
        "a viewer reads their own tokens"
    );
    assert_eq!(
        ask(&router, "PATCH", "/api/server", token, false).await,
        (StatusCode::FORBIDDEN, false)
    );
    assert_eq!(
        ask(&router, "GET", "/api/accounts", token, false).await,
        (StatusCode::FORBIDDEN, false)
    );

    let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
    let router = guarded(state, Door::Api);
    let token = Some(operator.as_str());
    assert_eq!(
        ask(&router, "PATCH", "/api/server", token, false).await,
        (StatusCode::OK, true)
    );
    assert_eq!(
        ask(&router, "GET", "/api/accounts", token, false).await,
        (StatusCode::FORBIDDEN, false)
    );
}

/// Bad tokens reach the limit of their identifier, and the next one is 429.
#[tokio::test]
async fn too_many_bad_tokens_are_429() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = guarded(state, Door::Api);
    for _ in 0..10 {
        assert_eq!(
            ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await,
            (StatusCode::UNAUTHORIZED, false)
        );
    }
    assert_eq!(
        ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await,
        (StatusCode::TOO_MANY_REQUESTS, false)
    );
}

/// Each 429 of a bad token counts with the door of its request and the class `credential`, and
/// the socket counts none.
#[tokio::test]
async fn each_refused_token_counts_with_its_door() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (_dir, state, _manager, _) = crate::testing::served();
    // The socket has a count of the identifier of its own, apart from the one of an address.
    let statuses = [
        (Door::Console, [StatusCode::UNAUTHORIZED; 10].as_slice(), 2),
        (Door::Socket, &[StatusCode::UNAUTHORIZED; 10], 2),
    ];
    for (door, unauthorized, refused) in statuses {
        let router = crate::testing::router(state.clone(), door);
        let expected = unauthorized
            .iter()
            .copied()
            .chain(std::iter::repeat_n(StatusCode::TOO_MANY_REQUESTS, refused));
        for status in expected {
            let asked = ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await;
            assert_eq!(asked, (status, false), "{door:?}");
        }
    }
    let rendered = metrics.render();
    let refused = r#"dns_api_attempts_refused_total{door="console",class="credential"} 2"#;
    assert!(rendered.contains(refused), "{rendered}");
    assert_eq!(
        rendered.matches("dns_api_attempts_refused_total{").count(),
        1
    );
}

/// On the socket, the kernel's word counts for a row that takes it and for no other row, and
/// only through the socket's door.
#[tokio::test]
async fn the_socket_counts_for_a_row_that_takes_it() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let socket = guarded(state.clone(), Door::Socket);
    assert_eq!(
        ask(&socket, "GET", "/api/server", None, true).await,
        (StatusCode::OK, true)
    );
    assert_eq!(
        ask(&socket, "PATCH", "/api/server", None, true).await,
        (StatusCode::OK, true)
    );
    assert_eq!(
        ask(&socket, "GET", "/api/queries", None, true).await,
        (StatusCode::UNAUTHORIZED, false),
        "the query log does not take the socket's word"
    );
    assert_eq!(
        ask(
            &socket,
            "POST",
            "/api/blocking/sources/a/refresh",
            None,
            true
        )
        .await,
        (StatusCode::OK, true)
    );
    assert_eq!(
        ask(&socket, "POST", "/api/blocking/refresh", None, true).await,
        (StatusCode::UNAUTHORIZED, false),
        "a refresh of every source does not take the socket's word"
    );
    assert_eq!(
        ask(&socket, "GET", "/api/server", None, false).await,
        (StatusCode::UNAUTHORIZED, false),
        "a uid the policy refused carries no word"
    );

    let api = guarded(state, Door::Api);
    assert_eq!(
        ask(&api, "GET", "/api/server", None, true).await,
        (StatusCode::UNAUTHORIZED, false),
        "the word of the socket counts at its own door alone"
    );
}

/// The guard alone, before any handler: on the socket, the kernel's word with no credential lets
/// the routes of the secrets of the node, of the shared ones, of the TSIG keys and the read and the
/// make of the client identity of transfers through, and nothing else of an admin. The same word on
/// a TCP door, a bad token or a session cookie in a second `Cookie` header beside it, or the socket
/// with no word, never reach the handler. A viewer token on the read of the client identity is 403,
/// and an operator token on its make is 403. Break: drop `Needs::Admin` from the match of `admit`,
/// its check of the door, or its check of `presented`, one at a time, or `socket: true` from a row
/// of the client identity, or give its make the right to change the node.
#[tokio::test]
async fn the_guard_admits_the_socket_for_the_secrets_alone() {
    let routes = [
        ("GET", "/api/node/secrets"),
        ("PUT", "/api/node/secrets/tls_pkcs12_password"),
        ("DELETE", "/api/node/secrets/tls_pkcs12_password"),
        ("GET", "/api/secrets"),
        ("PUT", "/api/secrets/oidc_client_secret"),
        ("DELETE", "/api/secrets/oidc_client_secret"),
        ("GET", "/api/tsig-keys"),
        ("POST", "/api/tsig-keys"),
        ("DELETE", "/api/tsig-keys/xfr.example.com"),
        ("GET", "/api/node/transfer-identity"),
        ("POST", "/api/node/transfer-identity"),
        ("POST", "/api/zone-signing/override/check"),
        ("POST", "/api/zone-signing/override"),
    ];
    for (method, path) in routes {
        // A server of its own for each route, so the bad tokens of one never reach the limit of
        // bad tokens of a client.
        let (_dir, state, _manager, _) = crate::testing::served();
        let socket = guarded(state.clone(), Door::Socket);
        assert_eq!(
            ask(&socket, method, path, None, true).await,
            (StatusCode::OK, true),
            "{method} {path}"
        );
        assert_eq!(
            ask(&socket, method, path, None, false).await,
            (StatusCode::UNAUTHORIZED, false),
            "{method} {path} with no word of the kernel"
        );
        assert_eq!(
            ask(&socket, method, path, Some("guess.wrong"), true).await,
            (StatusCode::UNAUTHORIZED, false),
            "{method} {path} with a bad token"
        );
        let cookies = [
            ("cookie", String::from("other=1")),
            ("cookie", String::from("tadoru_session=guess.wrong")),
        ];
        assert_eq!(
            send(&socket, method, path, &cookies, true).await,
            (StatusCode::UNAUTHORIZED, false),
            "{method} {path} with a session in a second cookie header"
        );
        for door in [Door::Api, Door::Console] {
            let tcp = guarded(state.clone(), door);
            assert_eq!(
                ask(&tcp, method, path, None, true).await,
                (StatusCode::UNAUTHORIZED, false),
                "{method} {path} at {door:?}"
            );
        }
    }
    // The read of the client identity needs an operator, so a viewer token is refused there.
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    for door in [Door::Socket, Door::Api] {
        assert_eq!(
            ask(
                &guarded(state.clone(), door),
                "GET",
                "/api/node/transfer-identity",
                Some(&viewer),
                false
            )
            .await,
            (StatusCode::FORBIDDEN, false),
            "a viewer at {door:?}"
        );
    }
    // The make of the client identity needs an admin, so an operator token is refused there, and
    // an admin token is let through.
    let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
    let (_dir, admins, _manager, admin) = crate::testing::served_as(Role::Admin);
    for door in [Door::Socket, Door::Api] {
        assert_eq!(
            ask(
                &guarded(state.clone(), door),
                "POST",
                "/api/node/transfer-identity",
                Some(&operator),
                false
            )
            .await,
            (StatusCode::FORBIDDEN, false),
            "an operator at {door:?}"
        );
        assert_eq!(
            ask(
                &guarded(admins.clone(), door),
                "POST",
                "/api/node/transfer-identity",
                Some(&admin),
                false
            )
            .await,
            (StatusCode::OK, true),
            "an admin at {door:?}"
        );
    }
    // An admin row with no socket keeps refusing the word.
    let (_dir, state, _manager, _) = crate::testing::served();
    let socket = guarded(state, Door::Socket);
    assert_eq!(
        ask(&socket, "POST", "/api/accounts", None, true).await,
        (StatusCode::UNAUTHORIZED, false)
    );
}

/// The routes that refuse the socket's word have the flag false: two of the blocking, the recent
/// lines of the log, and the DNS client. No command of the command line uses those routes, and the
/// socket's word is extended per command, not per route. Break: set `socket` to true on the row of one.
#[test]
fn the_routes_that_refuse_the_socket_have_the_flag_false() {
    for (method, path) in [
        (Method::POST, "/api/blocking/refresh"),
        (Method::GET, "/api/blocking/search"),
        (Method::GET, "/api/logs"),
        (Method::POST, "/api/dns-client"),
    ] {
        let route = row(&method, path).unwrap_or_else(|| panic!("no row for {method} {path}"));
        assert!(
            !route.socket.counts(),
            "{method} {path} takes the socket's word"
        );
    }
}

/// The catalog refuses the socket's word at the guard, before its handler: the row has `socket`
/// false. The handler would refuse too, so only a sentinel handler tells. A viewer reaches it.
/// Break: set `socket` to true on the row of `GET /api/blocking/catalog`.
#[tokio::test]
async fn the_catalog_row_refuses_the_socket_before_the_handler() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let socket = guarded(state.clone(), Door::Socket);
    assert_eq!(
        ask(&socket, "GET", "/api/blocking/catalog", None, true).await,
        (StatusCode::UNAUTHORIZED, false)
    );
    let api = guarded(state, Door::Api);
    assert_eq!(
        ask(&api, "GET", "/api/blocking/catalog", Some(&viewer), false).await,
        (StatusCode::OK, true)
    );
}

/// A credential that arrives wins over the socket's word, so a bad one is refused there too.
#[tokio::test]
async fn a_credential_wins_over_the_socket() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let socket = guarded(state, Door::Socket);
    assert_eq!(
        ask(&socket, "GET", "/api/server", Some("guess.wrong"), true).await,
        (StatusCode::UNAUTHORIZED, false)
    );
    assert_eq!(
        ask(&socket, "PATCH", "/api/server", Some(&viewer), true).await,
        (StatusCode::FORBIDDEN, false),
        "the viewer's token, not the socket, decides"
    );
}

/// A session cookie for the tester, whose forgery token is `the-forgery-token`.
fn session(state: &crate::ApiState) -> String {
    let now = crate::routes::now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    assert!(
        state
            .auth
            .start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-forgery-token"),
                    created_at: tadoru_core::UnixSeconds::new(now),
                    expires_at: tadoru_core::UnixSeconds::new(now + 600),
                },
                &tester.mark,
                None
            )
            .unwrap()
            .is_done()
    );
    format!("tadoru_session={}", whole.expose())
}

/// A change with a session cookie needs its forgery token, and a read does not. On the
/// socket, the cookie wins over the kernel's word, so the forgery token is needed there too.
#[tokio::test]
async fn a_change_with_a_session_needs_its_forgery_token() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Operator);
    let cookie = ("cookie", session(&state));
    let forged = ("x-csrf-token", String::from("another"));
    let echoed = ("x-csrf-token", String::from("the-forgery-token"));
    let api = guarded(state.clone(), Door::Api);
    for (headers, want) in [
        (vec![cookie.clone()], (StatusCode::FORBIDDEN, false)),
        (vec![cookie.clone(), forged], (StatusCode::FORBIDDEN, false)),
        (vec![cookie.clone(), echoed.clone()], (StatusCode::OK, true)),
    ] {
        assert_eq!(
            send(&api, "PATCH", "/api/server", &headers, false).await,
            want
        );
    }
    for method in ["GET", "HEAD"] {
        assert_eq!(
            send(
                &api,
                method,
                "/api/server",
                std::slice::from_ref(&cookie),
                false
            )
            .await
            .0,
            StatusCode::OK,
            "{method} needs no forgery token"
        );
    }

    let socket = guarded(state, Door::Socket);
    assert_eq!(
        send(
            &socket,
            "PATCH",
            "/api/server",
            std::slice::from_ref(&cookie),
            true
        )
        .await,
        (StatusCode::FORBIDDEN, false)
    );
    assert_eq!(
        send(&socket, "PATCH", "/api/server", &[cookie, echoed], true).await,
        (StatusCode::OK, true)
    );
}

/// An administrator passes an Admin row, and a viewer passes an Own row that changes their own
/// credentials.
#[tokio::test]
async fn the_role_of_the_row_lets_its_callers_through() {
    let (_dir, state, _manager, admin) = crate::testing::served();
    let router = guarded(state, Door::Api);
    for method in ["GET", "POST"] {
        assert_eq!(
            ask(&router, method, "/api/accounts", Some(&admin), false).await,
            (StatusCode::OK, true),
            "{method} /api/accounts"
        );
    }

    let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
    let router = guarded(state, Door::Api);
    assert_eq!(
        ask(&router, "POST", "/api/accounts", Some(&operator), false).await,
        (StatusCode::FORBIDDEN, false)
    );

    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let cookie = [
        ("cookie", session(&state)),
        ("x-csrf-token", String::from("the-forgery-token")),
    ];
    let router = guarded(state, Door::Socket);
    assert_eq!(
        send(&router, "POST", "/api/tokens", &cookie, false).await,
        (StatusCode::OK, true)
    );
    // The row takes a session alone.
    assert_eq!(
        ask(&router, "POST", "/api/tokens", Some(&viewer), false).await,
        (StatusCode::FORBIDDEN, false)
    );
}

/// The rows of the writes of a zone that a local root takes refuse a viewer before the handler
/// runs, and let an operator through: the make of a zone, its change, the check of its change and
/// its delete, its refresh and its convert. Break: give each of them the right to view
/// the zones.
#[tokio::test]
async fn the_rows_of_the_zone_writes_refuse_a_viewer() {
    async fn ran() -> &'static str {
        "ran"
    }
    let router = |state: crate::ApiState| {
        use axum::routing::{patch, post};
        axum::Router::new()
            .route("/api/zones", post(ran))
            .route("/api/zones/{id}", patch(ran).delete(ran))
            .route("/api/zones/{id}/check", post(ran))
            .route("/api/zones/{id}/refresh", post(ran))
            .route("/api/zones/{id}/convert", post(ran))
            .route("/api/zones/{id}/convert/check", post(ran))
            .route_layer(axum::middleware::from_fn_with_state(state, role))
            .layer(axum::Extension(Door::Api))
    };
    let writes = [
        ("POST", "/api/zones"),
        ("PATCH", "/api/zones/root"),
        ("DELETE", "/api/zones/root"),
        ("POST", "/api/zones/root/check"),
        ("POST", "/api/zones/root/refresh"),
        ("POST", "/api/zones/root/convert"),
        ("POST", "/api/zones/root/convert/check"),
    ];
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let guarded = crate::testing::with_peer(router(state));
    for (method, path) in writes {
        assert_eq!(
            ask(&guarded, method, path, Some(&viewer), false).await,
            (StatusCode::FORBIDDEN, false),
            "{method} {path}"
        );
    }
    let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
    let guarded = crate::testing::with_peer(router(state));
    for (method, path) in writes {
        assert_eq!(
            ask(&guarded, method, path, Some(&operator), false).await,
            (StatusCode::OK, true),
            "{method} {path}"
        );
    }
}

/// The answers of the guard in the document: their reason, that they come before the body,
/// and a problem document. The expected texts are written out, so they do not come from the
/// code that writes them.
#[test]
fn the_document_declares_the_answers_of_the_guard() {
    let document: serde_json::Value =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let answer = |method: &str, path: &str, status: &str| {
        document["paths"][path][method]["responses"][status].clone()
    };
    let before = "comes before any 400 or 415";
    for (method, path, statuses) in [
        ("get", "/api/server", &["401", "429"][..]),
        ("patch", "/api/server", &["401", "403", "429"]),
        ("get", "/api/accounts", &["401", "403", "429"]),
        (
            "post",
            "/api/blocking/sources/{id}/refresh",
            &["401", "403", "429"],
        ),
        ("post", "/api/blocking/refresh", &["401", "403", "429"]),
        ("get", "/api/blocking/search", &["401", "429"]),
        ("get", "/api/blocking/catalog", &["401", "429"]),
        ("get", "/api/forwarders/catalog", &["401", "429"]),
        (
            "put",
            "/api/accounts/{account}/password",
            &["401", "403", "429"],
        ),
        ("delete", "/api/tokens/{token}", &["401", "403", "429"]),
    ] {
        for status in statuses {
            let answer = answer(method, path, status);
            let description = answer["description"].as_str().unwrap_or_default();
            assert!(
                description.contains(before),
                "{method} {path} {status}: {description:?}"
            );
            assert_eq!(
                answer["content"]["application/problem+json"]["schema"]["$ref"],
                "#/components/schemas/Problem",
                "{method} {path} {status}"
            );
            assert!(answer["content"].get("application/json").is_none());
        }
    }
    // An account without the right to read the settings gets the 403 of the guard.
    let read = answer("get", "/api/server", "403");
    assert!(
        read["description"]
            .as_str()
            .unwrap_or_default()
            .starts_with("An account that is not allowed to read this: the guard")
    );
    // Where the handler gives the answer for a reason of its own, the text says which reason
    // comes after the body.
    let other = answer("put", "/api/accounts/{account}/password", "403");
    let description = other["description"].as_str().unwrap();
    assert!(
        description.starts_with("Somebody else"),
        "the reason of the handler goes first: {description:?}"
    );
    assert!(description.ends_with("comes from the handler, after the guard let the request in."));
    // A reason of the guard itself is said once, with no other reason after it.
    assert_eq!(
        answer("get", "/api/server", "401")["description"],
        "No credentials, or none this server knows: the guard answers that before it reads \
             the body, so it comes before any 400 or 415 of the body. Or: The API token is right, and it \
             waits for a new login of its person at the login provider, because its account has no password \
             (`outside-login-needed`). The guard answers that too."
    );
    // A change of one's own credentials is refused for its forgery token, never for a role.
    for (method, path) in [("delete", "/api/session"), ("post", "/api/tokens")] {
        let description = answer(method, path, "403")["description"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(
            description.contains("forgery token"),
            "{method} {path}: {description:?}"
        );
        assert!(
            !description.contains("not allowed"),
            "{method} {path}: {description:?}"
        );
    }
    assert!(
        answer("get", "/api/accounts", "403")["description"]
            .as_str()
            .unwrap_or_default()
            .starts_with("An account that is not allowed to read this: the guard")
    );
    // Every route that reads a body declares the answers of its limits.
    for status in ["408", "413", "503"] {
        for (method, path) in [("post", "/api/session"), ("patch", "/api/server")] {
            let description = answer(method, path, status)["description"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(
                description.contains("body") || description.contains("bodies"),
                "{method} {path} {status}: {description:?}"
            );
        }
    }
    assert!(
        answer("patch", "/api/server", "413")["description"]
            .as_str()
            .unwrap_or_default()
            .contains("1 MiB")
    );
    assert!(
        answer("get", "/api/server", "413").is_null(),
        "a read takes no body"
    );
    // A route that needs a right is not for any role, and the text of its handler says so.
    for route in ROUTES
        .iter()
        .filter(|route| matches!(route.needs, Needs::Right(..)))
    {
        let method = route.method.as_str().to_ascii_lowercase();
        // The whole operation, its answers too, in one case and with one space between the words.
        let whole = document["paths"][route.path][&method].to_string();
        let whole = whole.replace("\\n", " ").to_ascii_lowercase();
        let whole = whole.split_whitespace().collect::<Vec<_>>().join(" ");
        for old in ["any role", "every role", "each role"] {
            assert!(!whole.contains(old), "{method} {}: {old}", route.path);
        }
        let refused = answer(&method, route.path, "403")["description"].clone();
        let refused = refused.as_str().unwrap_or_default();
        assert!(
            refused.contains("An account that is not allowed"),
            "{method} {}: {refused}",
            route.path
        );
    }
    // Every protected row has the 401 of the guard.
    for route in ROUTES.iter().filter(|route| route.needs != Needs::Open) {
        let method = route.method.as_str().to_ascii_lowercase();
        let description = answer(&method, route.path, "401")["description"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(description.contains(before), "{method} {}", route.path);
    }
}

/// A body that sends its parts, then stalls or ends.
pub(super) struct Parts {
    parts: std::collections::VecDeque<hyper::body::Bytes>,
    then_stall: bool,
}

impl Parts {
    /// A body that never sends a byte.
    fn stalled() -> Self {
        Self {
            parts: std::collections::VecDeque::new(),
            then_stall: true,
        }
    }

    /// A body that sends `length` bytes, then stalls.
    pub(super) fn trickle(length: usize) -> Self {
        Self {
            parts: [hyper::body::Bytes::from(vec![b' '; length])].into(),
            then_stall: true,
        }
    }
}

impl hyper::body::Body for Parts {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match this.parts.pop_front() {
            Some(part) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(part)))),
            None if this.then_stall => std::task::Poll::Pending,
            None => std::task::Poll::Ready(None),
        }
    }
}

/// A login whose head declares `length` bytes and whose body is `body`.
fn login(length: usize, body: Parts) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .header("content-length", length)
        .body(Body::new(body))
        .unwrap()
}

async fn status(router: &axum::Router, request: Request<Body>) -> StatusCode {
    router.clone().oneshot(request).await.unwrap().status()
}

/// The status and the problem type of one request.
async fn problem(router: &axum::Router, request: Request<Body>) -> (StatusCode, String) {
    let answer = router.clone().oneshot(request).await.unwrap();
    let status = answer.status();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    let document: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    (
        status,
        document["type"].as_str().unwrap_or_default().to_string(),
    )
}

/// Hold `count` logins that send 16 KiB each and then stall, and wait until they hold their
/// bytes.
async fn hold_logins(
    router: &axum::Router,
    state: &crate::ApiState,
    count: usize,
) -> Vec<tokio::task::JoinHandle<StatusCode>> {
    let held: Vec<_> = (0..count)
        .map(|_| {
            let router = router.clone();
            tokio::spawn(async move {
                status(&router, login(SMALL_BODY, Parts::trickle(SMALL_BODY))).await
            })
        })
        .collect();
    for _ in 0..1000 {
        if state.bodies.left().0 == OPEN_BUDGET - count * SMALL_BODY {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(state.bodies.left().0, OPEN_BUDGET - count * SMALL_BODY);
    held
}

/// A head that declares one byte past the limit of its row answers 413 at once, even with the
/// budget full, so it took nothing and waited for nothing.
#[tokio::test(start_paused = true)]
async fn one_byte_past_the_limit_is_413_and_takes_nothing() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
    let start = tokio::time::Instant::now();
    assert_eq!(
        problem(&router, login(SMALL_BODY + 1, Parts::stalled())).await,
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            String::from("/problems/body-too-large")
        )
    );
    assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    for login in held {
        login.abort();
    }
}

/// A body with no length that runs past the limit of its row answers 413, on a large row and
/// on a small one, and so does a head that declares one byte past it.
#[tokio::test]
async fn a_body_with_no_length_past_the_limit_is_413() {
    let (_dir, state, _manager, admin) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    for (method, path, limit) in [
        ("PATCH", "/api/server", SETTINGS_BODY),
        ("PATCH", "/api/clients", LISTS_BODY),
        ("POST", "/api/clients/check", LISTS_BODY),
        ("POST", "/api/zones", SMALL_BODY),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {admin}"))
            .header("content-type", "application/json")
            .body(Body::from(vec![b' '; limit + 1]))
            .unwrap();
        assert_eq!(
            problem(&router, request).await,
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                String::from("/problems/body-too-large")
            ),
            "{method} {path}"
        );
    }
    let declared = Request::builder()
        .method("POST")
        .uri("/api/zones")
        .header("authorization", format!("Bearer {admin}"))
        .header("content-type", "application/json")
        .header("content-length", SMALL_BODY + 1)
        .body(Body::new(Parts::stalled()))
        .unwrap();
    assert_eq!(
        problem(&router, declared).await,
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            String::from("/problems/body-too-large")
        )
    );
    assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
}

/// Heads that declare a body and send none take nothing, so a login still gets its answer
/// beside as many of them as fill the open budget by their declared length. Found by review.
#[tokio::test]
async fn heads_that_send_no_body_take_nothing() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let held: Vec<_> = (0..(OPEN_BUDGET / SMALL_BODY))
        .map(|_| {
            let router = router.clone();
            tokio::spawn(async move { status(&router, login(SMALL_BODY, Parts::stalled())).await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
    let body = r#"{"user": "tester", "password": "a wrong passphrase"}"#;
    let request = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    assert_eq!(status(&router, request).await, StatusCode::UNAUTHORIZED);
    for head in held {
        head.abort();
    }
}

/// Bodies that fill the open budget leave the protected routes their own: a protected change
/// gets the answer it gets with the budget empty.
#[tokio::test]
async fn a_full_open_budget_leaves_the_protected_routes_their_own() {
    let (_dir, state, _manager, admin) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let change = || {
        Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("authorization", format!("Bearer {admin}"))
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap()
    };
    let alone = status(&router, change()).await;
    let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
    assert_eq!(status(&router, change()).await, alone);
    assert_eq!(state.bodies.left().0, 0, "the open bodies are still held");
    for login in held {
        login.abort();
    }
}

/// A body that does not arrive answers 408 when 10 seconds have passed since the head, and its
/// bytes go back to the budget.
#[tokio::test(start_paused = true)]
async fn a_body_that_does_not_arrive_is_408_and_gives_its_bytes_back() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let start = tokio::time::Instant::now();
    assert_eq!(
        problem(&router, login(SMALL_BODY, Parts::trickle(100))).await,
        (
            StatusCode::REQUEST_TIMEOUT,
            String::from("/problems/body-too-slow")
        )
    );
    assert_eq!(start.elapsed(), BODY_WAIT);
    assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
}

/// The wait for a body is the one of the state. Break: the time of the server in place of it.
#[tokio::test(start_paused = true)]
async fn a_body_waits_for_the_time_of_the_state() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    let wait = std::time::Duration::from_secs(2);
    let server = state.waits;
    state.waits = crate::Waits::of_a_test(wait, server.change(), server.request());
    let router = crate::testing::router(state, crate::Door::Api);
    let start = tokio::time::Instant::now();
    let (status, _) = problem(&router, login(SMALL_BODY, Parts::trickle(100))).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(start.elapsed(), wait);
}

/// A full budget holds the next part for 5 seconds, then answers 503.
#[tokio::test(start_paused = true)]
async fn a_full_budget_is_503() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
    let start = tokio::time::Instant::now();
    assert_eq!(
        problem(&router, login(SMALL_BODY, Parts::trickle(SMALL_BODY))).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            String::from("/problems/busy")
        )
    );
    assert_eq!(start.elapsed(), BUDGET_WAIT);
    for login in held {
        assert_eq!(login.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
    }
    let rendered = metrics.render();
    let waiting = r#"dns_api_bodies_waiting_total{door="api"} 1"#;
    assert!(rendered.contains(waiting), "{rendered}");
    assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
}

/// The budget pays for the room of the buffer, so a body whose parts make it grow holds no
/// more than it paid for, and never more than the limit of its row. Found by review.
#[tokio::test]
async fn the_budget_pays_for_the_room_of_the_buffer() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(OPEN_BUDGET));
    let parts = Parts {
        parts: [
            hyper::body::Bytes::from(vec![b' '; 4096]),
            hyper::body::Bytes::from(vec![b' '; 1]),
        ]
        .into(),
        then_stall: false,
    };
    let deadline = tokio::time::Instant::now() + BODY_WAIT;
    let (bytes, held) = read_whole(Body::new(parts), SMALL_BODY, None, &budget, deadline, false)
        .await
        .unwrap();
    assert_eq!(bytes.len(), 4097);
    assert!(
        bytes.capacity() > bytes.len(),
        "the buffer grew past its length"
    );
    assert!(bytes.capacity() <= SMALL_BODY);
    assert_eq!(OPEN_BUDGET - budget.available_permits(), bytes.capacity());
    drop(held);
    assert_eq!(budget.available_permits(), OPEN_BUDGET);
}

/// A body that declares its length takes that length whole at its first part, and no more,
/// whatever its parts are. Review found a body of 9 MiB holding the 16 MiB that doubling its
/// buffer reached.
#[tokio::test]
async fn a_declared_length_is_taken_whole_at_the_first_part() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(OPEN_BUDGET));
    let parts = Parts {
        parts: [
            hyper::body::Bytes::from(vec![b' '; 1]),
            hyper::body::Bytes::from(vec![b' '; 4096]),
            hyper::body::Bytes::from(vec![b' '; 1000]),
        ]
        .into(),
        then_stall: false,
    };
    let deadline = tokio::time::Instant::now() + BODY_WAIT;
    let (bytes, held) = read_whole(
        Body::new(parts),
        SMALL_BODY,
        Some(5097),
        &budget,
        deadline,
        false,
    )
    .await
    .unwrap();
    assert_eq!(bytes.len(), 5097);
    assert_eq!(bytes.capacity(), 5097);
    assert_eq!(OPEN_BUDGET - budget.available_permits(), 5097);
    drop(held);
    assert_eq!(budget.available_permits(), OPEN_BUDGET);
}

/// The 10 seconds of a body count from the head, the wait for room included: a body that
/// waits 3 seconds for room and then stalls answers 408 at 10 seconds, not at 13.
#[tokio::test(start_paused = true)]
async fn the_wait_for_room_counts_against_the_body() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
    let start = tokio::time::Instant::now();
    let waiting = {
        let router = router.clone();
        tokio::spawn(async move {
            problem(&router, login(SMALL_BODY, Parts::trickle(SMALL_BODY))).await
        })
    };
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    held[0].abort();
    assert_eq!(
        waiting.await.unwrap(),
        (
            StatusCode::REQUEST_TIMEOUT,
            String::from("/problems/body-too-slow")
        )
    );
    assert_eq!(start.elapsed(), BODY_WAIT);
    for login in held {
        login.abort();
    }
}

/// A body of many short parts reaches the handler whole.
#[tokio::test]
async fn a_body_of_many_parts_reaches_the_handler_whole() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let text = r#"{"user": "tester", "password": "a wrong passphrase"}"#;
    let parts = Parts {
        parts: text
            .bytes()
            .map(|byte| hyper::body::Bytes::from(vec![byte]))
            .collect(),
        then_stall: false,
    };
    assert_eq!(
        status(&router, login(text.len(), parts)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
}

/// A read takes no body, so a body that one carries is never read or counted.
#[tokio::test]
async fn a_read_leaves_its_body_unread() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let request = Request::builder()
        .uri("/api/health")
        .header("content-length", 1)
        .body(Body::new(Parts::stalled()))
        .unwrap();
    assert_eq!(status(&router, request).await, StatusCode::OK);
}

/// No row reads more than the budget of its class, which would make every request to it
/// wait for room that never comes.
#[test]
fn every_row_fits_its_budget() {
    for route in ROUTES {
        let budget = if route.needs == Needs::Open {
            OPEN_BUDGET
        } else {
            PROTECTED_BUDGET
        };
        assert!(route.body <= budget, "{} {}", route.method, route.path);
    }
}

/// A route that the table does not name fails closed, and so does a router with no door.
#[tokio::test]
async fn a_route_with_no_row_or_no_door_fails_closed() {
    let (_dir, state, _manager, admin) = crate::testing::served();
    let router = guarded(state.clone(), Door::Api);
    assert_eq!(
        ask(&router, "GET", "/api/nothing", Some(&admin), false).await,
        (StatusCode::INTERNAL_SERVER_ERROR, false)
    );

    async fn ran() -> &'static str {
        "ran"
    }
    let doorless = axum::Router::new()
        .route("/api/health", axum::routing::get(ran))
        .route_layer(axum::middleware::from_fn_with_state(state, role));
    assert_eq!(
        ask(&doorless, "GET", "/api/health", None, false).await,
        (StatusCode::INTERNAL_SERVER_ERROR, false)
    );
}

#[test]
fn allow_names_every_method_of_a_template_and_head_after_get() {
    assert_eq!(
        allow("/api/server").as_deref(),
        Some("GET, HEAD, PATCH, PUT")
    );
    assert_eq!(
        allow("/api/session").as_deref(),
        Some("POST, GET, HEAD, DELETE")
    );
    assert_eq!(
        allow("/api/zones/{id}").as_deref(),
        Some("GET, HEAD, PATCH, DELETE")
    );
    assert_eq!(allow("/api/accounts/history").as_deref(), Some("GET, HEAD"));
    assert_eq!(
        allow("/api/accounts/{account}").as_deref(),
        Some("PATCH, DELETE")
    );
    assert_eq!(allow("/api/zones/home"), None, "a path is not a template");
    assert_eq!(allow("/api/nothing"), None);
}

/// Each method of a path has one row, so no route says two things about what it needs.
#[test]
fn no_operation_has_two_rows() {
    for (at, route) in ROUTES.iter().enumerate() {
        assert!(
            !ROUTES[at + 1..]
                .iter()
                .any(|other| other.method == route.method && other.path == route.path),
            "{} {} has two rows",
            route.method,
            route.path
        );
    }
}

/// A route that reads no body reads none, and every change has a limit, but the clear of a shared
/// secret, which reads none.
#[test]
fn a_read_takes_no_body_and_a_change_has_a_limit() {
    for route in ROUTES {
        let clear = (&route.method, route.path) == (&Method::DELETE, "/api/secrets/{name}");
        if route.method == Method::GET || clear {
            assert_eq!(route.body, 0, "{} {}", route.method, route.path);
        } else {
            assert!(route.body > 0, "{} {}", route.method, route.path);
        }
    }
}

/// The socket's word counts for a route that needs a right, and for the twelve rows of an admin: the
/// import of a signing key, the five that change a secret of the node or a TSIG key, the three of the shared secrets, the make of
/// the client identity of transfers, and the two of the override of the signing. Never for another
/// row of an admin, an open route or one of an account's own credentials. Break: give
/// `POST /api/accounts` the socket, or take it from a row of the TSIG keys, or take it from the
/// make of the client identity.
#[test]
fn the_socket_counts_for_the_rows_of_a_right_and_the_secret_changes() {
    let mut admin = Vec::new();
    for route in ROUTES.iter().filter(|route| route.socket.counts()) {
        match route.needs {
            Needs::Right(..) | Needs::Zones | Needs::Zone(_) | Needs::OfZone(_) => {}
            Needs::Admin => admin.push((route.method.clone(), route.path)),
            Needs::Open | Needs::Own => panic!(
                "{} {} takes the socket and needs {:?}",
                route.method, route.path, route.needs
            ),
        }
    }
    assert_eq!(
        admin,
        [
            (Method::POST, "/api/zones/{id}/signing/keys/import"),
            (Method::POST, "/api/zone-signing/override/check"),
            (Method::POST, "/api/zone-signing/override"),
            (Method::PUT, "/api/node/secrets/{name}"),
            (Method::DELETE, "/api/node/secrets/{name}"),
            (Method::PUT, "/api/node/pkcs12"),
            (Method::GET, "/api/secrets"),
            (Method::PUT, "/api/secrets/{name}"),
            (Method::DELETE, "/api/secrets/{name}"),
            (Method::POST, "/api/tsig-keys"),
            (Method::DELETE, "/api/tsig-keys/{name}"),
            (Method::POST, "/api/node/transfer-identity"),
        ]
    );
}

/// The two routes of the override of the signing and the import of a signing key alone count the word of
/// the kernel by the rule of no credential, and each needs an admin otherwise. Break: another row of an
/// admin gets the rule.
#[test]
fn the_rule_of_the_override_is_on_its_rows_alone() {
    let rows: Vec<_> = ROUTES
        .iter()
        .filter(|route| route.socket == SocketWord::Override)
        .map(|route| (&route.method, route.path, route.needs, route.socket_alone))
        .collect();
    let row = |path, alone| (&Method::POST, path, Needs::Admin, alone);
    assert_eq!(
        rows,
        [
            row("/api/zones/{id}/signing/keys/import", true),
            row("/api/zone-signing/override/check", false),
            row("/api/zone-signing/override", false),
        ]
    );
}

/// A credential decides at the guard of the two routes of the override, on the socket beside the
/// kernel's word too: an operator is refused, and an admin passes. Break: the rule of the override
/// does not ask for a credential.
#[tokio::test]
async fn a_credential_decides_at_the_routes_of_the_override() {
    let (_dir, operators, _manager, operator) = crate::testing::served_as(Role::Operator);
    let (_dir, admins, _manager, admin) = crate::testing::served_as(Role::Admin);
    for path in [
        "/api/zone-signing/override/check",
        "/api/zone-signing/override",
    ] {
        for (door, local) in [
            (Door::Socket, true),
            (Door::Socket, false),
            (Door::Api, true),
        ] {
            assert_eq!(
                ask(
                    &guarded(operators.clone(), door),
                    "POST",
                    path,
                    Some(&operator),
                    local
                )
                .await,
                (StatusCode::FORBIDDEN, false),
                "an operator at {door:?} {path}"
            );
            assert_eq!(
                ask(
                    &guarded(admins.clone(), door),
                    "POST",
                    path,
                    Some(&admin),
                    local
                )
                .await,
                (StatusCode::OK, true),
                "an admin at {door:?} {path}"
            );
        }
    }
}

/// Two routes are on the socket alone, and the word of the kernel counts for them. Break: the field
/// set on another row.
#[test]
fn the_debug_report_and_the_key_import_alone_are_on_the_socket_alone() {
    let alone: Vec<_> = ROUTES
        .iter()
        .filter(|route| route.socket_alone)
        .map(|route| {
            (
                &route.method,
                route.path,
                route.needs,
                route.socket.counts(),
            )
        })
        .collect();
    assert_eq!(
        alone,
        [
            (
                &Method::GET,
                "/api/debug-report",
                Needs::view(Section::Logs),
                true
            ),
            (
                &Method::POST,
                "/api/zones/{id}/signing/keys/import",
                Needs::Admin,
                true
            ),
        ]
    );
}

/// The bodies of these rows alone go through the wiped path, because they hold a secret: the setup and the login, the
/// secrets of the node and the shared ones, the change of the PKCS #12 file and its password, the accounts, the groups
/// and the own password, the two new API tokens with their password, new recovery codes and the two steps of a second
/// factor, at 16 KiB each. The removal of a second factor has 17 KiB, the `POST`
/// of a TSIG key 4 KiB, and the import of a signing key 8 KiB. The change of the sign-in settings has 64 KiB: somebody
/// can paste a secret of the provider into it. The map of the groups has 1 MiB with its proof. Break: set `wiped` on
/// another row, or take it from one of these.
#[test]
fn the_wiped_bodies_are_those_with_a_secret() {
    let wiped: Vec<_> = ROUTES
        .iter()
        .filter(|route| route.wiped)
        .map(|route| (route.method.clone(), route.path, route.body))
        .collect();
    assert_eq!(
        wiped,
        [
            (Method::POST, "/api/setup", SMALL_BODY),
            (Method::POST, "/api/session", SMALL_BODY),
            (Method::PATCH, "/api/sign-in-settings", 64 * 1024),
            (Method::PUT, "/api/sign-in-settings/groups", 1024 * 1024),
            (
                Method::POST,
                "/api/zones/{id}/signing/keys/import",
                config::KeyImport::MAX_OCTETS
            ),
            (Method::PUT, "/api/node/secrets/{name}", SMALL_BODY),
            (Method::PUT, "/api/node/pkcs12", SMALL_BODY),
            (Method::PUT, "/api/secrets/{name}", SMALL_BODY),
            (Method::POST, "/api/tsig-keys", KEY_BODY),
            (Method::POST, "/api/accounts", SMALL_BODY),
            (Method::PATCH, "/api/accounts/{account}", SMALL_BODY),
            (Method::POST, "/api/account-groups", SMALL_BODY),
            (Method::PATCH, "/api/account-groups/{group}", SMALL_BODY),
            (
                Method::PUT,
                "/api/account-groups/{group}/members/{account}",
                SMALL_BODY
            ),
            (Method::PUT, "/api/accounts/{account}/password", SMALL_BODY),
            (Method::POST, "/api/tokens", SMALL_BODY),
            (Method::POST, "/api/accounts/{account}/tokens", SMALL_BODY),
            (
                Method::POST,
                "/api/accounts/{account}/recovery-codes",
                SMALL_BODY
            ),
            (Method::POST, "/api/accounts/{account}/totp", SMALL_BODY),
            (Method::PUT, "/api/accounts/{account}/totp", SMALL_BODY),
            (Method::DELETE, "/api/accounts/{account}/totp", REMOVAL_BODY),
        ]
    );
    assert_eq!((KEY_BODY, SMALL_BODY, REMOVAL_BODY), (4096, 16_384, 17_408));
}

/// A wiped read of `parts`, with a limit of [`KEY_BODY`], from a budget of `budget` bytes.
async fn wiped(
    parts: Parts,
    budget: &std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<(Vec<u8>, Option<tokio::sync::OwnedSemaphorePermit>), Problem> {
    let deadline = tokio::time::Instant::now() + BODY_WAIT;
    let read = read_whole(Body::new(parts), KEY_BODY, None, budget, deadline, true);
    let (mut bytes, held) = read.await?;
    let room = bytes.capacity();
    let taken = std::mem::take(&mut *bytes);
    assert_eq!(taken.capacity(), room);
    Ok((taken, held))
}

/// A wiped buffer that cannot grow is refused at once and waits for no room, so a smaller body that fits gets its
/// room meanwhile. Here 8 KiB are held, 12 KiB are free, and the growth asks for 16 KiB. Break: wait for the room of
/// a growth.
#[tokio::test(start_paused = true)]
async fn a_growth_of_a_wiped_body_waits_for_no_room() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(20 * 1024));
    let start = tokio::time::Instant::now();
    let grows = {
        let budget = std::sync::Arc::clone(&budget);
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + BODY_WAIT;
            let parts = Body::new(numbered(&[8 * 1024, 1]));
            read_whole(parts, SMALL_BODY, None, &budget, deadline, true)
                .await
                .map(|_| ())
        })
    };
    // Past the growth of the first one, which would now wait in the queue of the budget.
    tokio::task::yield_now().await;
    let deadline = tokio::time::Instant::now() + BODY_WAIT;
    let small = Body::new(numbered(&[4 * 1024]));
    let small = read_whole(small, SMALL_BODY, None, &budget, deadline, true).await;
    assert_eq!(small.map(|(bytes, _)| bytes.len()).ok(), Some(4 * 1024));
    let refused = grows.await.unwrap().unwrap_err();
    assert_eq!(refused.kind, "/problems/busy");
    assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    assert_eq!(budget.available_permits(), 20 * 1024);
}

/// Parts of these lengths, each byte the number of its part, so a copy that loses or moves one shows.
fn numbered(lengths: &[usize]) -> Parts {
    let parts = lengths.iter().zip(1u8..);
    Parts {
        parts: parts
            .map(|(length, byte)| hyper::body::Bytes::from(vec![byte; *length]))
            .collect(),
        then_stall: false,
    }
}

/// A wiped body that grows keeps each byte, and ends charged the room of its buffer, up to the limit of its row.
#[tokio::test]
async fn a_wiped_body_that_grows_is_read_whole_and_charged_its_room() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(PROTECTED_BUDGET));
    let lengths = [1, 1, 3, 100, 1000, KEY_BODY - 1105];
    let (bytes, held) = wiped(numbered(&lengths), &budget).await.unwrap();
    let text: Vec<u8> = lengths
        .iter()
        .zip(1u8..)
        .flat_map(|(length, byte)| vec![byte; *length])
        .collect();
    assert_eq!(bytes, text);
    assert_eq!(bytes.capacity(), KEY_BODY);
    assert_eq!(PROTECTED_BUDGET - budget.available_permits(), KEY_BODY);
    drop(held);
    assert_eq!(budget.available_permits(), PROTECTED_BUDGET);
}

/// While a wiped buffer grows, the old one and the new one are both there, so the budget holds the room of both: a
/// growth from 1,000 to 2,000 bytes needs 3,000. A body with no secret needs 2,000. Break: grow a wiped buffer in
/// place, or give its room back before the new one is charged.
#[tokio::test(start_paused = true)]
async fn a_wiped_body_is_charged_both_buffers_while_it_grows() {
    for (room, wipe, fits) in [(3000, true, true), (2999, true, false), (2000, false, true)] {
        let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(room));
        let deadline = tokio::time::Instant::now() + BODY_WAIT;
        let parts = Body::new(numbered(&[1000, 1]));
        match read_whole(parts, KEY_BODY, None, &budget, deadline, wipe).await {
            Ok((bytes, held)) => {
                assert!(fits, "{room} {wipe}");
                assert_eq!((bytes.len(), bytes.capacity()), (1001, 2000));
                assert_eq!(room - budget.available_permits(), 2000);
                drop(held);
            }
            Err(refused) => {
                assert!(!fits, "{room} {wipe} {refused:?}");
                assert_eq!(refused.kind, "/problems/busy");
            }
        }
        assert_eq!(budget.available_permits(), room);
    }
}

/// A wiped body takes nothing from the budget before its first byte, as each other body, so heads that send no body
/// hold nothing of the open budget. Break: take the limit of the row before the read.
#[tokio::test(start_paused = true)]
async fn a_wiped_body_takes_nothing_before_its_first_byte() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(PROTECTED_BUDGET));
    let reading = {
        let budget = std::sync::Arc::clone(&budget);
        tokio::spawn(async move { wiped(Parts::stalled(), &budget).await.map(|_| ()) })
    };
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(budget.available_permits(), PROTECTED_BUDGET);
    let refused = reading.await.unwrap().unwrap_err();
    assert_eq!(refused.status, StatusCode::REQUEST_TIMEOUT.as_u16());
}

/// One byte past the limit is 413, streamed in parts with no length declared, and its budget goes
/// back. Break: take the limit as room for one more part.
#[tokio::test]
async fn a_wiped_body_past_its_limit_is_413() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(PROTECTED_BUDGET));
    let parts = Parts {
        parts: [
            hyper::body::Bytes::from(vec![b' '; KEY_BODY]),
            hyper::body::Bytes::from(vec![b' '; 1]),
        ]
        .into(),
        then_stall: false,
    };
    let refused = wiped(parts, &budget).await.unwrap_err();
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE.as_u16());
    assert_eq!(budget.available_permits(), PROTECTED_BUDGET);
}

/// A budget with no room for the first part holds the read for 5 seconds, then answers 503 `busy`.
#[tokio::test(start_paused = true)]
async fn a_wiped_body_with_no_budget_is_503() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let start = tokio::time::Instant::now();
    let refused = wiped(numbered(&[10]), &budget).await.unwrap_err();
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE.as_u16());
    assert_eq!(refused.kind, "/problems/busy");
    assert_eq!(start.elapsed(), BUDGET_WAIT);
}

/// A wiped body that stalls is 408 at its deadline, and its budget goes back.
#[tokio::test(start_paused = true)]
async fn a_wiped_body_that_stalls_is_408() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(PROTECTED_BUDGET));
    let start = tokio::time::Instant::now();
    let refused = wiped(Parts::trickle(100), &budget).await.unwrap_err();
    assert_eq!(refused.status, StatusCode::REQUEST_TIMEOUT.as_u16());
    assert_eq!(start.elapsed(), BODY_WAIT);
    assert_eq!(budget.available_permits(), PROTECTED_BUDGET);
}

/// Through the guard, the handler reads the body in the wiped buffer itself, not in a copy, and
/// the charge of its bytes stays while a clone of it is held after the answer, as an ask of a
/// change holds it. Break: copy the body into a `Vec` before the handler, or drop the charge
/// with the answer whatever holds it.
#[tokio::test]
async fn the_handler_reads_the_wiped_buffer_itself_and_its_charge_stays_with_a_clone() {
    type Kept = std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<Charge>>>>;
    async fn handler(
        axum::Extension(at): axum::Extension<WipedAt>,
        axum::Extension(charge): axum::Extension<std::sync::Arc<Charge>>,
        axum::Extension(kept): axum::Extension<Kept>,
        body: axum::body::Bytes,
    ) -> String {
        *kept.lock().unwrap() = Some(charge);
        format!("{}", usize::from(body.as_ptr() as usize == at.0))
    }
    let (_dir, state, _manager, _) = crate::testing::served();
    let kept: Kept = std::sync::Arc::default();
    let router = axum::Router::new()
        .route("/api/tsig-keys", axum::routing::post(handler))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), body))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), role))
        .layer(axum::Extension(Door::Socket))
        .layer(axum::Extension(std::sync::Arc::clone(&kept)));
    let text = br#"{"name":"xfr.example.com"}"#;
    let parts = Parts {
        parts: text
            .iter()
            .map(|byte| hyper::body::Bytes::from(vec![*byte]))
            .collect(),
        then_stall: false,
    };
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/tsig-keys")
        .header("content-type", "application/json")
        .body(Body::new(parts))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let answer = router.oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let said = axum::body::to_bytes(answer.into_body(), 64).await.unwrap();
    assert_eq!(said.as_ref(), b"1", "the handler read a copy");
    // No length is declared, so the buffer doubled as the parts came.
    let room = text.len().next_power_of_two();
    assert_eq!(state.bodies.left().1, PROTECTED_BUDGET - room);
    kept.lock().unwrap().take();
    assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
}
