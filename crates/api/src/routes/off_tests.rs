//! An account that is off, at the doors: no credential of it works, a login of it answers as a wrong
//! password, and what was checked before it went off proves nothing after.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::Ordering;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{Acting, Role, UnixSeconds};

use crate::ApiState;
use crate::routes::tests::answered;

use super::tests::named_by_the_kernel;

const PASSWORD: &str = "a long enough passphrase";

fn change(state: &ApiState, change: &state::Change) {
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let done = state
        .auth
        .change_account(
            &tester.id,
            change,
            state::Vouch::Host,
            &Acting::cli("test", "test"),
            UnixSeconds::new(500),
        )
        .unwrap();
    assert!(matches!(done, state::Changed::Applied { .. }), "{done:?}");
}

fn turn(state: &ApiState, off: bool) {
    change(
        state,
        &state::Change {
            disabled: Some(off),
            ..state::Change::default()
        },
    );
}

fn give(state: &ApiState, role: Role) {
    change(
        state,
        &state::Change {
            role: Some(role),
            ..state::Change::default()
        },
    );
}

fn login(user: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"user": user, "password": password}).to_string(),
        ))
        .unwrap()
}

fn read_with(header: &str, value: &str) -> Request<Body> {
    Request::builder()
        .uri("/api/server")
        .header(header, value)
        .body(Body::empty())
        .unwrap()
}

/// The cookie of a login of `tester`.
async fn logged_in(router: &axum::Router) -> String {
    let (status, headers, body) = answered(router, login("tester", PASSWORD)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = headers.get("set-cookie").unwrap().to_str().unwrap();
    cookie.split(';').next().unwrap().to_string()
}

/// On each door a token and a session of an account that is off get the 401 of a credential that nobody
/// knows, which counts as a failure, and the word of the kernel does not help a credential on the socket.
/// On again, the token works and the session does not. Break: read the credential without its account.
#[tokio::test]
async fn no_credential_of_an_account_that_is_off_works() {
    for door in [crate::Door::Api, crate::Door::Socket] {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state.clone(), door);
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        let cookie = logged_in(&router).await;
        for (header, value) in [("authorization", &bearer), ("cookie", &cookie)] {
            let (status, _, body) = answered(&router, read_with(header, value)).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {header} {body}");
        }

        turn(&state, true);
        let id = bearer
            .trim_start_matches("Bearer ")
            .split('.')
            .next()
            .unwrap();
        let before = state.attempts.count(&format!("id {id}"));
        let (status, _, body) = answered(&router, read_with("authorization", &bearer)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
        let unknown = "Bearer feedfacecafe.0011223344";
        let (_, _, stranger) = answered(&router, read_with("authorization", unknown)).await;
        assert_eq!(body, stranger, "the answer says that the account is off");
        assert_ne!(state.attempts.count(&format!("id {id}")), before);
        let (status, _, body) = answered(&router, read_with("cookie", &cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
        if door == crate::Door::Socket {
            let request = named_by_the_kernel("GET", "/api/server", "", &cookie);
            assert_eq!(answered(&router, request).await.0, StatusCode::UNAUTHORIZED);
        }

        turn(&state, false);
        let (status, _, body) = answered(&router, read_with("authorization", &bearer)).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {body}");
        let (status, _, _) = answered(&router, read_with("cookie", &cookie)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{door:?} the session came back"
        );
    }
}

/// The right password of an account that is off answers as a wrong one: the status, the headers and the
/// body, and the try counts for the account. Break: an answer of its own, or a login that counts nothing.
#[tokio::test]
async fn a_login_of_an_account_that_is_off_is_a_wrong_password() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, headers, wrong) = answered(&router, login("tester", "not the passphrase")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (kept, _guard) = crate::testing::capture();
    turn(&state, true);
    // Two below the count that writes a line, so the line comes where both logins below count.
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    for _ in 0..97 {
        state
            .attempts
            .account_failed(Some((tester.id.as_str(), "tester")));
    }
    let (off, off_headers, body) = answered(&router, login("tester", PASSWORD)).await;
    assert_eq!((off, &off_headers, &body), (status, &headers, &wrong));
    let log = kept.text();
    assert!(
        log.contains("a login failed") && log.contains("the account is off"),
        "{log}"
    );
    assert_eq!(
        state.attempts.count("login 192.0.2.9").0,
        2,
        "both tries count"
    );
    assert_eq!(state.auth.forget_every_session().unwrap(), 0);

    // The log says the same for a wrong password, so it does not confirm a guess.
    let lines = || kept.text().matches("the account is off").count();
    assert_eq!(lines(), 1);
    let (_, _, body) = answered(&router, login("tester", "not the passphrase")).await;
    assert_eq!((body, lines()), (wrong, 2));
    let alarms = kept
        .text()
        .matches("reached the threshold of an hour")
        .count();
    assert_eq!(alarms, 1, "{}", kept.text());
}

/// A login of an account that is off still compares the password, so its time is that of a wrong one. The
/// line of a verifier that does not read shows the comparison. Break: answer before it.
#[tokio::test]
async fn a_login_of_an_account_that_is_off_still_compares_the_password() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let by = Acting::cli("test", "test");
    state
        .auth
        .set_password(
            &tester.id,
            "not a verifier",
            None,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(600),
        )
        .unwrap();
    turn(&state, true);
    let (kept, _guard) = crate::testing::capture();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, _, _) = answered(&router, login("tester", PASSWORD)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let line = "a stored password verifier is not one this build can read";
    assert!(kept.text().contains(line), "{}", kept.text());
}

/// Off and on between the read of a session and the read of its account: the request is refused, because
/// the session is gone. The token of the same moment still works, because it only rested. Break: read the
/// account without the credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_does_not_live_through_off_and_on() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let cookie = logged_in(&router).await;
    for (header, value, want) in [
        ("cookie", &cookie, None),
        ("authorization", &bearer, Some("tester")),
    ] {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header, value.parse().unwrap());
        let started = state.auth_reads.started.load(Ordering::SeqCst);
        let (arrived, go) = state.auth_reads.stop_at(started + 2);
        let proof = {
            let state = state.clone();
            tokio::spawn(async move {
                crate::auth::prove(
                    &state,
                    &headers,
                    None,
                    crate::routes::now_seconds,
                    crate::auth::Changes::No,
                )
                .await
                .map(|(caller, _)| caller.name)
            })
        };
        tokio::task::spawn_blocking(move || {
            arrived.recv_timeout(std::time::Duration::from_secs(5))
        })
        .await
        .unwrap()
        .expect("the read of the account reached its gate");
        turn(&state, true);
        turn(&state, false);
        go.send(()).unwrap();
        match (proof.await.unwrap(), want) {
            (Ok(name), Some(want)) => assert_eq!(name, want),
            (Err(problem), None) => assert_eq!(problem.status, 401),
            (answer, _) => panic!("{header}: {answer:?}"),
        }
    }
}

/// A token that ends while its account is read is refused, as a session is. Break: ask for the end before
/// the read alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_that_ends_during_the_read_of_its_account_is_refused() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicI64;
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let (presented, whole) = tadoru_core::Presented::generate();
    let token = state::Token {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(tester.id),
        created_at: UnixSeconds::new(500),
        expires_at: Some(UnixSeconds::new(1000)),
        spent_at: None,
    };
    state
        .auth
        .put_token(&token, &Acting::cli("test", "test"), UnixSeconds::new(500))
        .unwrap();
    let mut headers = axum::http::HeaderMap::new();
    let bearer = format!("Bearer {}", whole.expose());
    headers.insert("authorization", bearer.parse().unwrap());
    for ends in [false, true] {
        let clock = Arc::new(AtomicI64::new(999));
        let started = state.auth_reads.started.load(Ordering::SeqCst);
        let (arrived, go) = state.auth_reads.stop_at(started + 2);
        let proof = {
            let (state, headers, clock) = (state.clone(), headers.clone(), Arc::clone(&clock));
            tokio::spawn(async move {
                let now = move || clock.load(Ordering::SeqCst);
                crate::auth::prove(&state, &headers, None, now, crate::auth::Changes::No)
                    .await
                    .map(|(caller, _)| caller.name)
            })
        };
        tokio::task::spawn_blocking(move || {
            arrived.recv_timeout(std::time::Duration::from_secs(5))
        })
        .await
        .unwrap()
        .expect("the read of the account reached its gate");
        if ends {
            clock.store(1000, Ordering::SeqCst);
        }
        go.send(()).unwrap();
        match proof.await.unwrap() {
            Ok(name) => assert!(!ends, "{name}"),
            Err(problem) => assert_eq!((ends, problem.status), (true, 401)),
        }
    }
}

/// An account that goes off after the last read of a login answers as a wrong password too. The session is
/// refused for another reason first, and the account goes off before the answer. Break: answer that the
/// account changed, whatever it is now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_login_overtaken_at_its_end_does_not_tell_that_the_account_is_off() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let refused = answered(&router, login("tester", "not the passphrase"))
        .await
        .2;
    let started = state.auth_reads.started.load(Ordering::SeqCst);
    let gate = |at: usize| {
        let (arrived, go) = state.auth_reads.stop_at(started + at);
        let reached = tokio::task::spawn_blocking(move || {
            arrived.recv_timeout(std::time::Duration::from_secs(30))
        });
        (reached, go)
    };
    let (rights, go) = gate(2);
    let waiting = {
        let router = router.clone();
        tokio::spawn(async move { answered(&router, login("tester", PASSWORD)).await })
    };
    rights.await.unwrap().expect("the read of the rights");
    give(&state, Role::Operator);
    let (last, end) = gate(3);
    go.send(()).unwrap();
    last.await
        .unwrap()
        .expect("the read after the refused session");
    turn(&state, true);
    end.send(()).unwrap();
    let (status, _, body) = waiting.await.unwrap();
    assert_eq!((status, body), (StatusCode::UNAUTHORIZED, refused));
}

/// A change after the check of the password: no session, whether the account is off, was off, or had
/// another role in between. One that is off now answers as a wrong password. The control, with no change,
/// logs in. Break: compare the verifier, which none of these changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_during_a_login_starts_no_session() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let refused = answered(&router, login("tester", "not the passphrase"))
        .await
        .2;
    type Act = fn(&ApiState);
    let acts: [(&str, Act, Option<bool>); 4] = [
        ("nothing", |_| {}, None),
        (
            "off and on",
            |state| {
                turn(state, true);
                turn(state, false);
            },
            Some(false),
        ),
        (
            "another role",
            |state| {
                give(state, Role::Operator);
                give(state, Role::Viewer);
            },
            Some(false),
        ),
        ("off", |state| turn(state, true), Some(true)),
    ];
    for (what, act, wrong_password) in acts {
        // The account is the first read of a login, and its rights are the one after the hash.
        let started = state.auth_reads.started.load(Ordering::SeqCst);
        let (arrived, go) = state.auth_reads.stop_at(started + 2);
        let waiting = {
            let router = router.clone();
            tokio::spawn(async move { answered(&router, login("tester", PASSWORD)).await })
        };
        tokio::task::spawn_blocking(move || {
            arrived.recv_timeout(std::time::Duration::from_secs(30))
        })
        .await
        .unwrap()
        .expect("the login reached the read of the rights");
        act(&state);
        go.send(()).unwrap();
        let (status, headers, body) = waiting.await.unwrap();
        let sessions = state.auth.forget_every_session().unwrap();
        let Some(wrong_password) = wrong_password else {
            assert_eq!((status, sessions), (StatusCode::OK, 1), "{what}: {body}");
            continue;
        };
        assert_eq!(
            (status, sessions),
            (StatusCode::UNAUTHORIZED, 0),
            "{what}: {body}"
        );
        assert!(headers.get("set-cookie").is_none(), "{what}");
        assert_eq!(body == refused, wrong_password, "{what}: {body}");
    }
}

/// A credential that the proof refuses has no last use: a token of an account that is off, also where the
/// account goes off between the read of the token and the read of its account, and a session whose change
/// has no forgery token. Break: note the use before the account is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_credential_has_no_last_use() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let (id, _) = crate::testing::TOKEN.split_once('.').unwrap();
    let token = state::AccountCredential::Token(id.to_owned());
    let cookie = logged_in(&router).await;
    let (_, value) = cookie.split_once('=').unwrap();
    let (id, _) = value.split_once('.').unwrap();
    let session = state::AccountCredential::Session(id.to_owned());

    let unforged = Request::builder()
        .method("DELETE")
        .uri("/api/session")
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(answered(&router, unforged).await.0, StatusCode::FORBIDDEN);
    assert_eq!(state.auth.unwritten_use(&session), None);

    let started = state.auth_reads.started.load(Ordering::SeqCst);
    let (arrived, go) = state.auth_reads.stop_at(started + 2);
    let waiting = {
        let (router, request) = (router.clone(), read_with("authorization", &bearer));
        tokio::spawn(async move { answered(&router, request).await.0 })
    };
    tokio::task::spawn_blocking(move || arrived.recv_timeout(std::time::Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the read of the account reached its gate");
    turn(&state, true);
    go.send(()).unwrap();
    assert_eq!(waiting.await.unwrap(), StatusCode::UNAUTHORIZED);
    assert_eq!(state.auth.unwritten_use(&token), None);

    let (status, _, _) = answered(&router, read_with("authorization", &bearer)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(state.auth.unwritten_use(&token), None);
}
