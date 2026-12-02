#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::routes::*;
use axum::body::Body;
use axum::http::Request;
use tadoru_core::Role;
use tower::ServiceExt as _;

use crate::routes::tests::{answered, call, log_in_through, redeem_as, signed};

/// A login over a TCP door sets the cookie with `Secure`, and a logout clears it with the same
/// flags and `Max-Age=0`. On the socket the cookie carries no `Secure`. The expected headers are
/// written out, so they do not come from the code that writes them.
#[tokio::test]
async fn the_cookie_is_secure_on_a_tcp_door_alone() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    for (door, secure) in [
        (crate::Door::Api, true),
        (crate::Door::Console, true),
        (crate::Door::Socket, false),
    ] {
        let router = crate::testing::router(state.clone(), door);
        let login = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/session")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
        assert_eq!(login.status(), StatusCode::OK, "{door:?}");
        let set = login.headers()["set-cookie"].to_str().unwrap().to_string();
        let flags = if secure {
            " Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=28800"
        } else {
            " Path=/api; HttpOnly; SameSite=Strict; Max-Age=28800"
        };
        let (value, rest) = set.split_once(';').unwrap();
        assert_eq!(rest, flags, "{door:?}: {set}");
        let (id, secret) = value
            .strip_prefix("tadoru_session=")
            .unwrap()
            .split_once('.')
            .unwrap();
        assert!(
            id.len() == 12
                && secret.len() == 64
                && (id.bytes().chain(secret.bytes())).all(|byte| byte.is_ascii_hexdigit()),
            "{set}"
        );
        let csrf = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(login.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap()["csrf"]
            .as_str()
            .unwrap()
            .to_string();
        let cookie = set.split(';').next().unwrap().to_string();
        let out = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/session")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(out.status(), StatusCode::NO_CONTENT, "{door:?}");
        let cleared = if secure {
            "tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        } else {
            "tadoru_session=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0"
        };
        assert_eq!(out.headers()["set-cookie"], cleared, "{door:?}");
    }
}

/// A reload reads the session back, on every door: the read with the cookie alone answers what
/// the login answered, its forgery token makes a change, and a logout ends the read. Both
/// answers that carry the token are kept by no cache, and no answer admits another origin.
#[tokio::test]
async fn a_reload_reads_the_session_back() {
    let (_dir, state, _manager, _) = crate::testing::served();
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let evil = ("origin", "https://evil.example");
        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .header(evil.0, evil.1)
            .body(Body::from(
                r#"{"user": "tester", "password": "a long enough passphrase"}"#,
            ))
            .unwrap();
        let (status, logged_in, identity) = answered(&router, login).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {identity}");
        let jar = logged_in["set-cookie"].to_str().unwrap();
        let cookie = jar.split(';').next().unwrap().to_string();
        let read = |cookie: &str| {
            Request::builder()
                .uri("/api/session")
                .header("cookie", cookie)
                .header(evil.0, evil.1)
                .body(Body::empty())
                .unwrap()
        };
        let (status, headers, back) = answered(&router, read(&cookie)).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {back}");
        assert_eq!(back, identity, "{door:?}");
        let lifetime = back["expires_at"].as_i64().unwrap() - now_seconds();
        assert!((auth::SESSION_LIFETIME - 5..=auth::SESSION_LIFETIME).contains(&lifetime));
        // The answer names the account and its session, and no part of the cookie.
        let session_id = cookie.trim_start_matches("tadoru_session=");
        let session_id = session_id.split('.').next().unwrap();
        assert!(!back.to_string().contains(session_id), "{door:?} {back}");
        let (_, settings, _) = answered(
            &router,
            Request::builder()
                .uri("/api/server")
                .header("cookie", &cookie)
                .header(evil.0, evil.1)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        for (what, headers) in [("login", &logged_in), ("read", &headers)] {
            assert_eq!(headers["cache-control"], "no-store", "{door:?} {what}");
            assert_eq!(headers["vary"], "Cookie", "{door:?} {what}");
        }
        for headers in [&logged_in, &headers, &settings] {
            assert!(
                !headers.contains_key("access-control-allow-origin")
                    && !headers.contains_key("access-control-allow-credentials"),
                "{door:?} {headers:?}"
            );
        }

        let change = Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .header("x-csrf-token", back["csrf"].as_str().unwrap())
            .body(Body::from(r#"{"max_retries":6}"#))
            .unwrap();
        let (status, _, body) = answered(&router, change).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {body}");

        let out = Request::builder()
            .method("DELETE")
            .uri("/api/session")
            .header("cookie", &cookie)
            .header("x-csrf-token", back["csrf"].as_str().unwrap())
            .body(Body::empty())
            .unwrap();
        assert_eq!(answered(&router, out).await.0, StatusCode::NO_CONTENT);
        let (status, _, body) = answered(&router, read(&cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
    }
}

/// The read of the session refuses everything that is not a live session cookie: no
/// credential, a cookie the server does not know, a session past its end, and a bearer token,
/// which gets 400. The socket proves nobody for it, though it does for `GET /api/server`.
#[tokio::test]
async fn the_session_read_takes_a_live_session_cookie_alone() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let (presented, ended) = tadoru_core::Presented::generate();
    let now = now_seconds();
    let row = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: tester.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: UnixSeconds::new(now - auth::SESSION_LIFETIME),
        expires_at: UnixSeconds::new(now),
    };
    let verifier = tester.verifier.clone().unwrap();
    assert!(state.auth.start_session(&row, &verifier).unwrap());
    let ended = format!("tadoru_session={}", ended.expose());
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let read = |path: &str, credential: Option<(&str, &str)>| {
            let mut request = Request::builder().uri(path);
            if let Some((name, value)) = credential {
                request = request.header(name, value);
            }
            let mut request = request.body(Body::empty()).unwrap();
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            request
        };
        for (credential, want) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some(("cookie", "tadoru_session=gone.not-a-secret")),
                StatusCode::UNAUTHORIZED,
            ),
            (Some(("cookie", ended.as_str())), StatusCode::UNAUTHORIZED),
            (
                Some(("authorization", bearer.as_str())),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, _, body) = answered(&router, read("/api/session", credential)).await;
            assert_eq!(status, want, "{door:?} {credential:?} {body}");
            assert!(body.get("csrf").is_none(), "{door:?} {body}");
        }
        // The control: the same request on the socket reads the settings.
        let (status, _, body) = answered(&router, read("/api/server", None)).await;
        let want = match door {
            crate::Door::Socket => StatusCode::OK,
            crate::Door::Api | crate::Door::Console => StatusCode::UNAUTHORIZED,
        };
        assert_eq!(status, want, "{door:?} {body}");
    }
}

/// A verifier this build cannot read answers as a wrong password does, for a name with that
/// account and a name without one, counts as a failed attempt, and reaches the log as an error.
#[tokio::test]
async fn a_damaged_verifier_answers_as_a_wrong_password() {
    let (kept, _guard) = crate::testing::capture();
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, healthy) = call(
        &router,
        log_in_through("198.51.100.1", "alice", "a wrong passphrase"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{healthy}");
    let alice = state.auth.account_named("alice").unwrap().unwrap();
    let foreign =
        "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CmdRSCdEBsjjJxD+iCs5E";
    state
        .auth
        .set_password(
            &alice.id,
            foreign,
            alice.verifier.as_deref(),
            &state::Actor::nobody("test"),
            UnixSeconds::new(100),
        )
        .unwrap();

    let mut answers = Vec::new();
    for user in ["alice", "nobody"] {
        let (status, body) = call(
            &router,
            log_in_through("198.51.100.1", user, "a long enough passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        answers.push(body);
    }
    assert_eq!(answers[0], answers[1], "the name changes the answer");
    assert_eq!(answers[0], healthy, "the damage changes the answer");
    let log = kept.text();
    let errors: Vec<&str> = log.lines().filter(|line| line.contains("ERROR")).collect();
    assert_eq!(errors.len(), 1, "only the damaged account logs one: {log}");
    assert!(
        errors[0].contains("not one this build can read") && errors[0].contains("account=alice"),
        "{log}"
    );
    assert!(!log.contains("a long enough passphrase"), "{log}");
    let failed = log.lines().filter(|line| line.contains("a login failed"));
    assert_eq!(failed.count(), 3, "all count as failed attempts: {log}");
}

/// A wrong password and a name that does not exist take about the same time,
/// and neither answer says which half was wrong. A faster answer for one of
/// them tells somebody probing which names are real.
#[tokio::test]
async fn a_wrong_password_costs_what_a_right_one_costs() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    let setup = Request::builder()
        .method("POST")
        .uri("/api/setup")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": token.expose(),
                "user": "alice",
                "password": "a long enough passphrase",
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(call(&router, setup).await.0, StatusCode::OK);

    let attempt = |user: &str, password: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": user, "password": password}).to_string(),
            ))
            .unwrap()
    };
    let timed = |request| async {
        let at = std::time::Instant::now();
        let (status, body) = call(&router, request).await;
        (status, body, at.elapsed())
    };

    let (wrong, body, with_a_name) = timed(attempt("alice", "not the passphrase")).await;
    assert_eq!(wrong, StatusCode::UNAUTHORIZED);
    // It names both halves, which is the same as naming neither.
    assert!(body.contains("name or the password"), "{body}");

    let (unknown, other, without_one) = timed(attempt("nobody", "not the passphrase")).await;
    assert_eq!(unknown, StatusCode::UNAUTHORIZED);
    assert_eq!(body, other, "the two answers differ");

    // A wide tolerance on purpose: this is about one costing nothing, not about
    // the two being equal to the microsecond.
    let ratio = with_a_name.as_secs_f64() / without_one.as_secs_f64().max(f64::EPSILON);
    assert!(
        (0.25..=4.0).contains(&ratio),
        "a name that does not exist answered {ratio} times as fast"
    );
}

/// A viewer logs out and manages their own tokens. Neither is a configuration
/// change, and a viewer who could not log out would be one who cannot stop
/// being logged in.
#[tokio::test]
async fn a_viewer_can_log_out_and_keep_their_own_tokens() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let auth = std::sync::Arc::clone(&state.auth);

    // A session for the viewer, which is what logging out ends.
    let now = now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = auth.account_named("tester").unwrap().expect("the tester");
    let verifier = tester.verifier.clone().expect("the tester has a password");
    assert!(
        auth.start_session(
            &state::Session {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                account: tester.id.clone(),
                csrf: String::from("the-forgery-token"),
                created_at: UnixSeconds::new(now),
                expires_at: UnixSeconds::new(now + 600),
            },
            &verifier,
        )
        .unwrap()
    );
    let router = crate::testing::router(state, crate::Door::Socket);

    let out = Request::builder()
        .method("DELETE")
        .uri("/api/session")
        .header("cookie", format!("tadoru_session={}", whole.expose()))
        .header("x-csrf-token", "the-forgery-token")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, out).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "a viewer cannot log out: {body}"
    );
    assert!(auth.session(&presented.id).unwrap().is_none());

    let make = signed()
        .method("POST")
        .uri("/api/tokens")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"label":"a dashboard","password":"a long enough passphrase"}"#,
        ))
        .unwrap();
    let (status, body) = call(&router, make).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let revoke = signed()
        .method("DELETE")
        .uri(format!("/api/tokens/{id}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, revoke).await.0, StatusCode::NO_CONTENT);
}
