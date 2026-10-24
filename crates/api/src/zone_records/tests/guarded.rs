//! Tests of the record route through the guard of the real router (task 10i): every caller that
//! the route refuses is refused before any byte of the body, with nothing written and the version
//! of the records as it was (review of the plan of task 10, T10P-006), and the body is bounded.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::{ADD, changes, records};
use crate::zones::tests::{call, four_zones_state};

/// A body that never sends a byte.
struct Stalled;

impl hyper::body::Body for Stalled {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

/// A POST of the record route whose body never arrives, with `headers`, and the kernel's word of
/// uid 998 where `local` says so.
fn stalled(headers: &[(&str, String)], local: bool) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/zones/static-zone/records")
        .header("content-type", "application/json")
        .header("content-length", "10")
        .header("idempotency-key", "k1");
    for (name, value) in headers {
        request = request.header(*name, value.as_str());
    }
    let mut request = request.body(Body::new(Stalled)).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    request
}

/// The status of `request`, which must come before a second, so no byte of its body was read.
async fn before_the_body(router: &axum::Router, request: Request<Body>) -> StatusCode {
    let answered = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        router.clone().oneshot(request),
    )
    .await
    .expect("an answer before the body");
    answered.unwrap().status()
}

/// A session cookie of the tester, whose forgery token is `the-forgery-token`.
fn session(state: &crate::ApiState) -> String {
    let now = crate::routes::now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier = tester.verifier.clone().unwrap();
    let started = state
        .auth
        .start_session(
            &state::Session {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                account: tester.id.clone(),
                csrf: String::from("the-forgery-token"),
                created_at: now,
                expires_at: now + 600,
            },
            &verifier,
        )
        .unwrap();
    assert!(started);
    format!("tadoru_session={}", whole.expose())
}

/// Every caller that the route refuses is refused before any byte of its body arrives: no
/// credential on each door, a viewer by a token on a TCP door and on the socket, a viewer on the
/// socket beside the kernel's word, a token that does not read and a dead session on the socket
/// beside the kernel's word, and a session without its forgery token. Nothing is written, and the
/// version of the records stays. An operator sends the same body whole, and it lands.
#[tokio::test]
async fn every_refused_caller_is_refused_before_the_body() {
    let bearer = |token: &str| (("authorization"), format!("Bearer {token}"));
    let (_dir, viewer, viewer_manager) = four_zones_state(Role::Viewer);
    let (_, before, _) = call(&super::bare(viewer.clone()), records("static-zone")).await;
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(viewer.clone(), door);
        let none = before_the_body(&router, stalled(&[], false)).await;
        assert_eq!(none, StatusCode::UNAUTHORIZED, "{door:?}");
        let token =
            before_the_body(&router, stalled(&[bearer(crate::testing::TOKEN)], false)).await;
        assert_eq!(token, StatusCode::FORBIDDEN, "{door:?}");
    }
    let socket = crate::testing::router(viewer.clone(), crate::Door::Socket);
    for (headers, status) in [
        (vec![bearer(crate::testing::TOKEN)], StatusCode::FORBIDDEN),
        (vec![bearer("not-a-token")], StatusCode::UNAUTHORIZED),
        (
            vec![(
                "cookie",
                String::from("tadoru_session=dead.0011223344556677"),
            )],
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let got = before_the_body(&socket, stalled(&headers, true)).await;
        assert_eq!(got, status, "{headers:?}");
    }
    let (_dir, operator, manager) = four_zones_state(Role::Operator);
    let socket = crate::testing::router(operator.clone(), crate::Door::Socket);
    let cookie = ("cookie", session(&operator));
    let forged = before_the_body(&socket, stalled(std::slice::from_ref(&cookie), true)).await;
    assert_eq!(
        forged,
        StatusCode::FORBIDDEN,
        "a cookie with no forgery token"
    );
    let (_, after, _) = call(&super::bare(viewer), records("static-zone")).await;
    assert_eq!(after, before, "the version stays");
    assert!(changes(&viewer_manager).is_empty() && changes(&manager).is_empty());
    let whole = super::post_as(
        "static-zone",
        "k1",
        ADD,
        (crate::Door::Socket, false),
        &[
            ("cookie", cookie.1.as_str()),
            ("x-csrf-token", "the-forgery-token"),
        ],
    );
    let (status, _, body) = call(&socket, whole).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut word = super::post_as(
        "static-zone",
        "k2",
        r#"{"add": ["w.static.test. 300 IN A 192.0.2.52"]}"#,
        (crate::Door::Socket, false),
        &[],
    );
    word.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, body) = call(&socket, word).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the kernel's word through the guard: {body}"
    );
}
