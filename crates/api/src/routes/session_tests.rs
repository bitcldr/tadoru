#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::routes::*;
use axum::body::Body;
use axum::http::Request;
use tadoru_core::Role;
use tower::ServiceExt as _;

use crate::routes::tests::{answered, call, log_in_through, redeem_as, signed};

/// The body of a login of `tester` with the password of the test accounts.
fn login() -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                .to_string(),
        ))
        .unwrap()
}

/// Every `Set-Cookie` of `answer`, in order.
fn set_cookies(answer: &axum::http::HeaderMap) -> Vec<String> {
    answer
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect()
}

/// A login over a TCP door sets `__Host-tadoru_session` with `Path=/` and `Secure`, which the
/// prefix needs, and ends an old `tadoru_session` of `Path=/api` in a second `Set-Cookie`. A logout
/// clears both. On the socket the cookie keeps `tadoru_session`, `Path=/api` and no `Secure`, alone.
/// The expected headers are written out, so they do not come from the code that writes them.
/// Break: the old name or path on a TCP door, the prefix on the socket, or no end of the old name.
#[tokio::test]
async fn each_door_sets_the_session_cookie_of_its_own_name() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let old = "tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0";
    for (door, name, flags) in [
        (
            crate::Door::Api,
            "__Host-tadoru_session",
            " Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=",
        ),
        (
            crate::Door::Console,
            "__Host-tadoru_session",
            " Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=",
        ),
        (
            crate::Door::Socket,
            "tadoru_session",
            " Path=/api; HttpOnly; SameSite=Strict; Max-Age=",
        ),
    ] {
        let tcp = door != crate::Door::Socket;
        let router = crate::testing::router(state.clone(), door);
        let login = router.clone().oneshot(login()).await.unwrap();
        assert_eq!(login.status(), StatusCode::OK, "{door:?}");
        let set = set_cookies(login.headers());
        assert_eq!(set.len(), if tcp { 2 } else { 1 }, "{door:?}: {set:?}");
        let (value, rest) = set[0].split_once(';').unwrap();
        assert_eq!(rest, format!("{flags}28800"), "{door:?}: {set:?}");
        if tcp {
            assert_eq!(set[1], old, "{door:?}");
        }
        let (id, secret) = value
            .strip_prefix(&format!("{name}="))
            .unwrap()
            .split_once('.')
            .unwrap();
        assert!(
            id.len() == 12
                && secret.len() == 64
                && (id.bytes().chain(secret.bytes())).all(|byte| byte.is_ascii_hexdigit()),
            "{set:?}"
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
        let out = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/session")
                    .header("cookie", value)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(out.status(), StatusCode::NO_CONTENT, "{door:?}");
        let mut cleared = vec![format!("{name}=;{flags}0")];
        if tcp {
            cleared.push(old.to_string());
        }
        assert_eq!(set_cookies(out.headers()), cleared, "{door:?}");
    }
}

/// Two values of the session cookie of a door get 400 `two-session-cookies`, in one `Cookie`
/// header or in two, on the read of the session, on a route behind the guard, and on the health
/// route of a TCP door. One value answers 200. Break: the first value wins, as before.
#[tokio::test]
async fn two_session_cookies_get_400() {
    let (_dir, state, _manager, _) = crate::testing::served();
    for door in [crate::Door::Api, crate::Door::Socket] {
        let router = crate::testing::router(state.clone(), door);
        let login = router.clone().oneshot(login()).await.unwrap();
        let mine = set_cookies(login.headers())[0]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let name = auth::cookie_name(door);
        let other = format!("{name}=feedfacecafe.{}", "0".repeat(64));
        let read = |path: &str, cookies: &[&str]| {
            let mut request = Request::builder().uri(path);
            for cookie in cookies {
                request = request.header("cookie", *cookie);
            }
            request.body(Body::empty()).unwrap()
        };
        let both = format!("{other}; {mine}");
        let mut paths = vec!["/api/session", "/api/server"];
        if door != crate::Door::Socket {
            paths.push("/api/health");
        }
        for path in paths {
            for cookies in [vec![both.as_str()], vec![other.as_str(), mine.as_str()]] {
                let (status, _, body) = answered(&router, read(path, &cookies)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{door:?} {path} {body}");
                assert_eq!(body["type"], "/problems/two-session-cookies", "{body}");
            }
            let (status, _, body) = answered(&router, read(path, &[mine.as_str()])).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {path} {body}");
        }
    }
}

/// The session cookie of the other door counts for nothing. On a TCP door, a live session under
/// `tadoru_session` reads no session and gets the liveness alone from the health route, and beside
/// the cookie of the door it changes nothing. On the socket, the same session under
/// `__Host-tadoru_session` reads no session. Break: a door that reads both names.
#[tokio::test]
async fn the_session_cookie_of_another_door_counts_for_nothing() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let login = api.clone().oneshot(login()).await.unwrap();
    let mine = set_cookies(login.headers())[0]
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let value = mine.strip_prefix("__Host-tadoru_session=").unwrap();
    let read = |path: &str, cookie: &str| {
        Request::builder()
            .uri(path)
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap()
    };
    let old = format!("tadoru_session={value}");
    let (status, _, body) = answered(&api, read("/api/session", &old)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, _, body) = answered(&api, read("/api/health", &old)).await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, serde_json::json!({"live": true}))
    );
    let beside = format!("tadoru_session=feedfacecafe.not-a-secret; {mine}");
    let (status, _, body) = answered(&api, read("/api/session", &beside)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let prefixed = format!("__Host-tadoru_session={value}");
    let (status, _, body) = answered(&socket, read("/api/session", &prefixed)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    // The control: the session itself is live on the socket under the name of the socket.
    let (status, _, body) = answered(&socket, read("/api/session", &old)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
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
        let session_id = cookie.split_once('=').unwrap().1;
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
    assert!(
        state
            .auth
            .start_session(
                &row,
                &state.auth.account(&row.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let name = auth::cookie_name(door);
        let gone = format!("{name}=gone.not-a-secret");
        let ended = format!("{name}={}", ended.expose());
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
            (Some(("cookie", gone.as_str())), StatusCode::UNAUTHORIZED),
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
            Some(state::Stood::Mark(&alice.mark)),
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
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
            &tester.mark,
            None
        )
        .unwrap()
        .is_done()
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
    let ended = auth.session_acts(1).unwrap().remove(0);
    assert_eq!(
        (ended.action.as_str(), &ended.account),
        ("logout", &tester.id)
    );
    assert_eq!(
        (&ended.actor, ended.actor_name.as_str()),
        (&tester.id, "tester")
    );
    assert_eq!(ended.credential.as_ref(), Some(&presented.id));

    let make = super::super::tests::person(&auth)
        .method("POST")
        .uri("/api/tokens")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"label":"a dashboard","proof":{"password":"a long enough passphrase"}}"#,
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

/// A session cookie of the name of `name` that no session has, so it reads as one.
fn stranger(name: &str, id: &str) -> String {
    format!("{name}={id}.{}", "0".repeat(64))
}

/// A request of the socket that the kernel names, with `cookie`.
pub(super) fn named_by_the_kernel(
    method: &str,
    uri: &str,
    body: &str,
    cookie: &str,
) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("cookie", cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

/// On the socket, a session cookie of the name of a TCP door is no credential, so the kernel's
/// word stands: for the guard, for a read and a change of the blocking switch, and for the whole
/// health report, which lists an account past the count to the kernel's word alone. Break: the
/// `presented` of the guard, of `reader_or_socket`, of `writer_or_socket` or of the health read
/// the name of a TCP door, one at a time.
#[tokio::test]
async fn a_cookie_of_a_tcp_door_leaves_the_kernels_word_on_the_socket() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    for _ in 0..100 {
        state.attempts.account_failed(Some((&tester.id, "tester")));
    }
    let socket = crate::testing::router(state, crate::Door::Socket);
    let cookie = stranger("__Host-tadoru_session", "feedfacecafe");
    for (method, uri, body) in [
        ("GET", "/api/server", ""),
        ("GET", "/api/blocking/state", ""),
        ("PUT", "/api/blocking/state", r#"{"disabled": true}"#),
    ] {
        let (status, _, answer) =
            answered(&socket, named_by_the_kernel(method, uri, body, &cookie)).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {answer}");
    }
    let (status, _, health) = answered(
        &socket,
        named_by_the_kernel("GET", "/api/health", "", &cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{health}");
    assert_eq!(
        health["guessed_accounts"],
        serde_json::json!([{"account": "tester", "failures": 100}])
    );
}

/// Two session cookies of the door get 400 on every route before any read of the store, and count
/// no failure: the login, the open read of the setup, a good bearer token beside them, and health
/// on the socket, with the kernel's word and without it. Two cookies of the name of the other door
/// get no 400. Break: no check in the guard.
#[tokio::test]
async fn two_session_cookies_are_refused_before_anything_is_read() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let two = |name: &str| {
        format!(
            "{}; {}",
            stranger(name, "feedfacecafe"),
            stranger(name, "deadbeefcafe")
        )
    };
    let (tcp, unix) = (two("__Host-tadoru_session"), two("tadoru_session"));
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let reads = || {
        state
            .auth_reads
            .started
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = reads();
    let mut login = login();
    login.headers_mut().insert("cookie", tcp.parse().unwrap());
    let setup = Request::builder()
        .uri("/api/setup")
        .header("cookie", &tcp)
        .body(Body::empty())
        .unwrap();
    let beside = Request::builder()
        .uri("/api/server")
        .header("authorization", &bearer)
        .header("cookie", &tcp)
        .body(Body::empty())
        .unwrap();
    let health = |local: bool| {
        if local {
            named_by_the_kernel("GET", "/api/health", "", &unix)
        } else {
            Request::builder()
                .uri("/api/health")
                .header("cookie", &unix)
                .body(Body::empty())
                .unwrap()
        }
    };
    for (router, request) in [
        (&api, login),
        (&api, setup),
        (&api, beside),
        (&socket, health(true)),
        (&socket, health(false)),
    ] {
        let uri = request.uri().to_string();
        let (status, _, body) = answered(router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["type"], "/problems/two-session-cookies", "{uri}");
    }
    assert_eq!(reads(), before, "a store was read");
    for key in ["cred 192.0.2.9", "login 192.0.2.9"] {
        assert_eq!(state.attempts.count(key), (0, 0), "{key}");
    }
    for id in ["feedfacecafe", "testtoken"] {
        assert_eq!(state.attempts.count_of_id(id), (0, 0), "{id}");
    }
    // The name of the other door, twice, is no session cookie of the door.
    let other = Request::builder()
        .uri("/api/server")
        .header("authorization", &bearer)
        .header("cookie", &unix)
        .body(Body::empty())
        .unwrap();
    assert_eq!(answered(&api, other).await.0, StatusCode::OK);
    let other = Request::builder()
        .uri("/api/server")
        .header("authorization", &bearer)
        .header("cookie", &tcp)
        .body(Body::empty())
        .unwrap();
    assert_eq!(answered(&socket, other).await.0, StatusCode::OK);
}

/// The proof itself refuses two session cookies beside a good bearer token, for a caller of a
/// handler that no guard covers. Break: the proof reads the bearer token before the cookies.
#[tokio::test]
async fn the_proof_refuses_two_session_cookies_beside_a_token() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", crate::testing::TOKEN).parse().unwrap(),
    );
    let two = format!(
        "{}; {}",
        stranger("__Host-tadoru_session", "feedfacecafe"),
        stranger("__Host-tadoru_session", "deadbeefcafe")
    );
    headers.insert("cookie", two.parse().unwrap());
    let client = Some(std::net::IpAddr::from([192, 0, 2, 9]));
    let refused = auth::prove(&state, &headers, client, now_seconds, auth::Changes::No)
        .await
        .map(|_| ())
        .unwrap_err();
    assert_eq!(refused.status, 400, "{refused:?}");
}

/// A login has its row in the ledger of the sessions, with the session and the address. Where that row
/// cannot be written, the login fails: no session, and no cookie. Break: write the row after the
/// answer, or keep the session where the row fails.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_login_with_no_row_starts_no_session() {
    let (dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let tester = auth.account_named("tester").unwrap().unwrap();
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, _, body) = answered(&router, login()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = auth.session_acts(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].action.as_str(), &rows[0].actor),
        ("login", &tester.id)
    );
    let session = rows[0].credential.clone().unwrap();
    assert!(auth.session(&session).unwrap().is_some());

    state::auth::testing::break_table(&dir.path().join("state"), "session_acts").unwrap();
    let (status, headers, body) = answered(&router, login()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(set_cookies(&headers).is_empty());
    assert_eq!(
        auth.forget_every_session().unwrap(),
        1,
        "the first login alone"
    );
}
