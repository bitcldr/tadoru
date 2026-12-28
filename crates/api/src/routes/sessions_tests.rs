//! The routes of the sessions: who sees and ends which one, and what no answer holds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{Acting, Role, UnixSeconds};

use crate::ApiState;
use crate::routes::tests::{answered, call};

/// A session of a person, as the test holds it: the cookie and what the store keeps.
struct Held {
    id: String,
    account: String,
    cookie: String,
    secrets: Vec<String>,
}

fn now() -> i64 {
    crate::routes::now_seconds()
}

fn account(state: &ApiState, name: &str, role: Role) -> String {
    let at = UnixSeconds::new(500);
    state
        .auth
        .create_account(
            name,
            role,
            None,
            Some("a-verifier"),
            state::Vouch::Host,
            &Acting::server(),
            at,
        )
        .unwrap()
        .unwrap()
        .id
}

/// Start a session of the account `name`, with a forgery token of its own.
fn session(state: &ApiState, name: &str) -> Held {
    let (presented, whole) = tadoru_core::Presented::generate();
    let account = state.auth.account_named(name).unwrap().unwrap();
    let session = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: account.id.clone(),
        csrf: format!("forgery-of-{}", presented.id),
        created_at: UnixSeconds::new(now()),
        expires_at: UnixSeconds::new(now() + 600),
    };
    assert_eq!(
        state
            .auth
            .start_session(&session, &account.mark, None)
            .unwrap(),
        state::PasswordWrite::Done
    );
    let (_, secret) = whole.expose().split_once('.').unwrap();
    Held {
        cookie: format!("tadoru_session={}", whole.expose()),
        secrets: vec![session.verifier.clone(), session.csrf, secret.to_string()],
        account: account.id,
        id: session.id,
    }
}

/// `method uri` in the session `held`, with its forgery token.
fn by(held: &Held, method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", &held.cookie)
        .header("x-csrf-token", format!("forgery-of-{}", held.id))
        .body(Body::empty())
        .unwrap()
}

struct Served {
    _dir: tempfile::TempDir,
    state: ApiState,
    router: axum::Router,
    /// Of the account `tester`, an admin.
    admin: Held,
    /// Of `bob`, a viewer.
    bob: Held,
}

fn served() -> Served {
    let (dir, state, _manager, _) = crate::testing::served_as(Role::Admin);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    account(&state, "bob", Role::Viewer);
    let admin = session(&state, "tester");
    let bob = session(&state, "bob");
    Served {
        _dir: dir,
        state,
        router,
        admin,
        bob,
    }
}

/// The ids in the list that `request` answers, sorted.
async fn listed(router: &axum::Router, request: Request<Body>) -> Vec<String> {
    let (status, body) = call(router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mut ids: Vec<String> = body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    ids
}

fn sorted(ids: &[&String]) -> Vec<String> {
    let mut ids: Vec<String> = ids.iter().map(|id| (*id).clone()).collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn a_person_sees_the_own_sessions_and_an_admin_each_one() {
    let held = served();
    let Served {
        router, admin, bob, ..
    } = &held;
    let own = format!("/api/sessions?account={}", bob.account);
    for uri in ["/api/sessions", own.as_str()] {
        assert_eq!(
            listed(router, by(bob, "GET", uri)).await,
            sorted(&[&bob.id])
        );
    }
    assert_eq!(
        listed(router, by(admin, "GET", "/api/sessions")).await,
        sorted(&[&admin.id])
    );
    assert_eq!(
        listed(router, by(admin, "GET", &own)).await,
        sorted(&[&bob.id])
    );
    assert_eq!(
        listed(router, by(admin, "GET", "/api/sessions?account=all")).await,
        sorted(&[&admin.id, &bob.id])
    );
    let (_, body) = call(router, by(bob, "GET", "/api/sessions")).await;
    assert!(body.contains("\"current\":true"), "{body}");
    let (_, body) = call(router, by(admin, "GET", &own)).await;
    assert!(body.contains("\"current\":false"), "{body}");

    let (status, _) = call(router, by(bob, "GET", "/api/sessions?account=all")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // An account of somebody else reads as one that is not there.
    let other = format!("/api/sessions?account={}", admin.account);
    let other = call(router, by(bob, "GET", &other)).await;
    let unknown = call(router, by(bob, "GET", "/api/sessions?account=no-such")).await;
    assert_eq!(other.0, StatusCode::NOT_FOUND);
    assert_eq!(other, unknown);
    let (status, _) = call(router, by(admin, "GET", "/api/sessions?account=no-such")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// No list holds the hash of a session, its forgery token or its cookie.
#[tokio::test]
async fn no_answer_holds_what_proves_a_session() {
    let held = served();
    let Served {
        router, admin, bob, ..
    } = &held;
    for (asker, uri) in [
        (admin, "/api/sessions"),
        (admin, "/api/sessions?account=all"),
        (bob, "/api/sessions"),
    ] {
        let (status, body) = call(router, by(asker, "GET", uri)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        for secret in admin.secrets.iter().chain(&bob.secrets) {
            assert!(!body.contains(secret.as_str()), "{uri}: {body}");
        }
    }
}

#[tokio::test]
async fn the_end_of_a_session_of_somebody_else_is_404_and_ends_nothing() {
    let held = served();
    let Served {
        state,
        router,
        admin,
        bob,
        ..
    } = &held;
    let one = |id: &str| format!("/api/sessions/{id}");
    let other = call(router, by(bob, "DELETE", &one(&admin.id))).await;
    let unknown = call(router, by(bob, "DELETE", &one("no-such"))).await;
    assert_eq!(other.0, StatusCode::NOT_FOUND);
    assert_eq!(other, unknown);
    let all = |account: &str| format!("/api/accounts/{account}/sessions");
    let other = call(router, by(bob, "DELETE", &all(&admin.account))).await;
    let unknown = call(router, by(bob, "DELETE", &all("no-such"))).await;
    assert_eq!(other.0, StatusCode::NOT_FOUND);
    assert_eq!(other, unknown);
    assert_eq!(
        state
            .auth
            .sessions(None, UnixSeconds::new(now()))
            .unwrap()
            .len(),
        2
    );

    // An admin ends it, once, and the ledger of the sessions has one row of it.
    let rows = || state.auth.session_acts(1_000).unwrap().len();
    let before = rows();
    let request = by(admin, "DELETE", &one(&bob.id));
    assert_eq!(call(router, request).await.0, StatusCode::NO_CONTENT);
    assert_eq!(rows(), before + 1);
    let request = by(admin, "DELETE", &one(&bob.id));
    assert_eq!(call(router, request).await.0, StatusCode::NOT_FOUND);
    assert_eq!(rows(), before + 1);
    let request = by(bob, "GET", "/api/sessions");
    assert_eq!(call(router, request).await.0, StatusCode::UNAUTHORIZED);
}

/// The end of the own current session, and of all the own sessions with no `keep`, answers 204, and the
/// next request of the session is 401.
#[tokio::test]
async fn ending_the_own_current_session_answers_204_and_the_next_request_401() {
    let held = served();
    let Served {
        state,
        router,
        admin,
        bob,
        ..
    } = &held;
    let second = session(state, "tester");
    let uris = [
        (bob, format!("/api/sessions/{}", bob.id), 1),
        (
            admin,
            format!("/api/accounts/{}/sessions", admin.account),
            2,
        ),
    ];
    let rows = || state.auth.session_acts(1_000).unwrap().len();
    for (who, uri, ended) in uris {
        let before = rows();
        let (status, body) = call(router, by(who, "DELETE", &uri)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{uri}: {body}");
        assert_eq!(rows(), before + ended, "{uri}");
        let (status, _) = call(router, by(who, "GET", "/api/sessions")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    let (status, _) = call(router, by(&second, "GET", "/api/sessions")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn keep_current_keeps_the_session_of_the_request() {
    let held = served();
    let Served {
        state, router, bob, ..
    } = &held;
    session(state, "bob");
    session(state, "bob");
    let all = format!("/api/accounts/{}/sessions", bob.account);
    let kept = by(bob, "DELETE", &format!("{all}?keep=current"));
    assert_eq!(call(router, kept).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        listed(router, by(bob, "GET", "/api/sessions")).await,
        sorted(&[&bob.id])
    );
}

/// The log has a line for the end of a session of somebody else, and none for one that is not there, such
/// as an own session that was ended before. The answer is the same 404. Break: log each 404 of a caller
/// with no right.
#[tokio::test]
async fn only_a_session_of_somebody_else_is_logged_as_refused() {
    let held = served();
    let Served {
        state,
        router,
        admin,
        bob,
        ..
    } = &held;
    let second = session(state, "bob");
    let end = |id: &str| by(bob, "DELETE", &format!("/api/sessions/{id}"));
    let (kept, guard) = crate::testing::capture();
    assert_eq!(
        call(router, end(&second.id)).await.0,
        StatusCode::NO_CONTENT
    );
    let again = call(router, end(&second.id)).await;
    assert_eq!(again.0, StatusCode::NOT_FOUND);
    let lines = || kept.text().matches("lacks a right").count();
    assert_eq!(lines(), 0, "{}", kept.text());
    let theirs = call(router, end(&admin.id)).await;
    drop(guard);
    assert_eq!(theirs.0, StatusCode::NOT_FOUND);
    assert_eq!(lines(), 1, "{}", kept.text());
}

/// Each query that a route does not take is refused, and so is a change with no forgery token, a bearer
/// token that asks to keep the current session, and a request with no credential.
#[tokio::test]
async fn the_refusals_end_nothing() {
    let held = served();
    let Served {
        state,
        router,
        admin,
        bob,
        ..
    } = &held;
    let all = format!("/api/accounts/{}/sessions", bob.account);
    for query in [
        "keep=all",
        "keep=",
        "keep=current&keep=current",
        "kept=current",
    ] {
        let request = by(bob, "DELETE", &format!("{all}?{query}"));
        assert_eq!(
            call(router, request).await.0,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }
    for query in ["acount=all", "account=all&account=all"] {
        let request = by(admin, "GET", &format!("/api/sessions?{query}"));
        assert_eq!(
            call(router, request).await.0,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }
    let token = |uri: &str| {
        Request::builder()
            .method("DELETE")
            .uri(uri)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(Body::empty())
            .unwrap()
    };
    let request = token(&format!(
        "/api/accounts/{}/sessions?keep=current",
        admin.account
    ));
    assert_eq!(call(router, request).await.0, StatusCode::BAD_REQUEST);
    for uri in [all.clone(), format!("/api/sessions/{}", bob.id)] {
        let mut request = by(bob, "DELETE", &uri);
        request.headers_mut().remove("x-csrf-token");
        assert_eq!(
            call(router, request).await.0,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
        let mut request = by(bob, "DELETE", &uri);
        request.headers_mut().remove("cookie");
        assert_eq!(
            call(router, request).await.0,
            StatusCode::UNAUTHORIZED,
            "{uri}"
        );
    }
    assert_eq!(
        state
            .auth
            .sessions(None, UnixSeconds::new(now()))
            .unwrap()
            .len(),
        2
    );

    // A token of an admin ends the session of another account.
    let request = token(&format!("/api/sessions/{}", bob.id));
    assert_eq!(call(router, request).await.0, StatusCode::NO_CONTENT);
}

/// A login keeps the agent of the request.
#[tokio::test]
async fn a_login_keeps_the_agent_of_the_request() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let request = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .header("user-agent", "a\tbrowser")
        .body(Body::from(
            r#"{"user":"tester","password":"a long enough passphrase"}"#,
        ))
        .unwrap();
    let (status, _, body) = answered(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sessions = state.auth.sessions(None, UnixSeconds::new(now())).unwrap();
    assert_eq!(sessions[0].agent.as_deref(), Some("a?browser"));
    assert_eq!(sessions[0].client.as_deref(), Some("192.0.2.9"));
}
