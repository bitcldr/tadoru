//! The rows that take a session alone: who is refused before the body, and how much body a person can send.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::request::Builder;
use axum::http::{Method, Request, StatusCode};
use tadoru_core::{Acting, Role, Secret, UnixSeconds};

use super::{Door, ROUTES, SMALL_BODY};
use crate::routes::tests::{call, person, person_on_tcp, signed};

/// A body that says whether somebody asked for a part of it. It has none.
struct Watched(Arc<AtomicBool>);

impl hyper::body::Body for Watched {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.0.store(true, Ordering::SeqCst);
        std::task::Poll::Ready(None)
    }
}

/// The changes that make something that outlives the session of a person, and no other row. None takes the word
/// of the kernel. Break: take the flag from one of them, or give it to another row.
#[test]
fn a_session_alone_calls_the_changes_with_a_proof() {
    let alone: Vec<_> = ROUTES
        .iter()
        .filter(|route| route.session_alone)
        .inspect(|route| assert!(route.wiped && !route.socket.counts(), "{}", route.path))
        .map(|route| (route.method.clone(), route.path))
        .collect();
    assert_eq!(
        alone,
        [
            (Method::PATCH, "/api/sign-in-settings"),
            (Method::PUT, "/api/sign-in-settings/groups"),
            (Method::POST, "/api/tokens"),
            (Method::POST, "/api/accounts/{account}/tokens"),
            (Method::POST, "/api/accounts/{account}/recovery-codes"),
            (Method::POST, "/api/accounts/{account}/totp"),
            (Method::PUT, "/api/accounts/{account}/totp"),
            (Method::DELETE, "/api/accounts/{account}/totp"),
        ]
    );
}

/// At each door, each row that takes a session alone refuses an API token, a request with no credential and a
/// session with a wrong forgery token before one part of the body is asked for. The same request of a person
/// has its body read. The log names the account of the token once. Break: ask for the session in the handler
/// alone.
#[tokio::test]
async fn a_session_alone_is_asked_for_before_the_body() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Admin);
    let tester = state.auth.account_named("tester").unwrap().unwrap().id;
    let (kept, _logging) = crate::testing::capture();
    for door in [Door::Socket, Door::Api, Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let session = || match door {
            Door::Socket => person(&state.auth),
            Door::Api | Door::Console => person_on_tcp(&state.auth),
        };
        let forged = || {
            let mut session = session();
            let headers = session.headers_mut().unwrap();
            headers.insert("x-csrf-token", "not-the-forgery-token".parse().unwrap());
            session
        };
        for route in ROUTES.iter().filter(|route| route.session_alone) {
            let ask = async |builder: Builder| {
                let read = Arc::new(AtomicBool::new(false));
                let mut request = builder
                    .method(route.method.clone())
                    .uri(route.path.replace("{account}", &tester))
                    .header("content-type", "application/json")
                    .body(Body::new(Watched(Arc::clone(&read))))
                    .unwrap();
                if door == Door::Socket {
                    let host = crate::Local {
                        uid: 998,
                        pid: None,
                    };
                    request.extensions_mut().insert(host);
                }
                let (status, answer) = call(&router, request).await;
                let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
                let kind = answer["type"].as_str().unwrap().to_owned();
                (status, kind, read.load(Ordering::SeqCst))
            };
            let proof = String::from("/problems/proof-needed");
            let name = format!("{door:?} {}", route.path);
            assert_eq!(
                ask(signed()).await,
                (StatusCode::FORBIDDEN, proof.clone(), false),
                "{name}"
            );
            let (status, _, read) = ask(Request::builder()).await;
            assert_eq!((status, read), (StatusCode::UNAUTHORIZED, false), "{name}");
            let (status, kind, read) = ask(forged()).await;
            assert_eq!((status, read), (StatusCode::FORBIDDEN, false), "{name}");
            assert_ne!(kind, proof, "{name}");
            // No body is a body with no proof, which only the handler says. The first code of a seed comes with none,
            // and a proof in the header comes with a body that has to read.
            let unread = match route.method == Method::PUT || route.header_proof {
                true => (StatusCode::BAD_REQUEST, "/problems/unreadable-body".into()),
                false => (StatusCode::FORBIDDEN, proof),
            };
            assert_eq!(ask(session()).await, (unread.0, unread.1, true), "{name}");
        }
    }
    let said = kept.text();
    let lines = said.matches("needs a proof of the person").count();
    assert_eq!(lines, 1, "{said}");
}

/// The longest password that a login reads is one that a proof reads too, with a code beside it. So nobody has a
/// password that logs in and proves nothing. Break: give the row less body than the login.
#[tokio::test]
async fn the_longest_password_of_a_login_proves_a_person() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Admin);
    let router = crate::testing::router(state.clone(), Door::Socket);
    let login = |password: &str| {
        serde_json::json!({"user": "a", "password": password, "code": "123456"}).to_string()
    };
    let password = "p".repeat(SMALL_BODY - login("").len());
    assert_eq!(login(&password).len(), SMALL_BODY);

    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier = tadoru_core::hash_password(&Secret::new(password.clone())).unwrap();
    let by = Acting::cli("test", "test");
    let now = UnixSeconds::new(crate::routes::now_seconds());
    let set = state
        .auth
        .set_password(&tester.id, &verifier, None, state::Vouch::Host, &by, now);
    assert!(
        matches!(set, Ok(state::Replaced::Applied { .. })),
        "{set:?}"
    );

    let proof = serde_json::json!({"proof": {"password": password, "code": "123456"}}).to_string();
    for route in ROUTES.iter().filter(|route| route.session_alone) {
        assert!(proof.len() <= route.body, "{}", route.path);
        // The others look for a second factor before the password.
        if !route.path.ends_with("tokens") {
            continue;
        }
        let request = person(&state.auth)
            .method(route.method.clone())
            .uri(route.path.replace("{account}", &tester.id))
            .header("content-type", "application/json")
            .body(Body::from(proof.clone()))
            .unwrap();
        let (status, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{} {answer}", route.path);
    }
}
