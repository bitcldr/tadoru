//! Tests of the record route through the guard of the real router: every caller that the route
//! refuses is refused before any byte of the body, with nothing written and the version of the
//! records as it was, and the body is bounded.

#[cfg(debug_assertions)]
use std::sync::{Arc, Mutex};
use tadoru_core::UnixSeconds;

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

/// A session of the tester, whose forgery token is `the-forgery-token`, as a `Cookie` header that
/// carries it under the name of the socket and under the name of a TCP door. Each door reads its own
/// name alone, so the one header serves the socket and a TCP door.
pub(super) fn session(state: &crate::ApiState) -> String {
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
                created_at: UnixSeconds::new(now),
                expires_at: UnixSeconds::new(now + 600),
            },
            &verifier,
            None,
        )
        .unwrap();
    assert!(started);
    let value = whole.expose();
    format!(
        "{}={value}; {}={value}",
        crate::auth::COOKIE,
        crate::auth::TCP_COOKIE
    )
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

/// A body past 1 MiB is `413` before the handler, declared or sent, and writes nothing.
#[tokio::test]
async fn a_body_past_1_mib_is_too_large() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);
    let mut declared = stalled(
        &[("authorization", format!("Bearer {}", crate::testing::TOKEN))],
        false,
    );
    declared.headers_mut().insert(
        axum::http::header::CONTENT_LENGTH,
        axum::http::HeaderValue::from(1024 * 1024 + 1),
    );
    assert_eq!(
        before_the_body(&router, declared).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let big = format!("{{\"add\": [\"{}\"]}}", "a".repeat(1024 * 1024));
    let mut sent = super::post("static-zone", "k1", &big);
    sent.headers_mut().remove("content-length");
    let (status, _, body) = call(&router, sent).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert!(body.contains("body-too-large"), "{body}");
    assert!(changes(&manager).is_empty());
}

/// The text of the key is in no answer, no header and no line of the log of a request that lands,
/// repeats, is refused by the zone, is `key-reused`, does not read, or meets a row of the ledger
/// that does not read. The submission holds the key id alone, so config never has the text.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_text_of_the_key_is_in_no_answer_and_no_log() {
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _logged = tracing::subscriber::set_default(subscriber);
    const KEY: &str = "key-that-must-not-show-7f3a";
    let (dir, state, manager) = four_zones_state(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);
    let other = r#"{"add": ["other.static.test. 300 IN A 192.0.2.51"]}"#;
    let mut seen = Vec::new();
    for (zone, body) in [
        ("static-zone", ADD),
        ("static-zone", ADD),
        ("static-zone", other),
        ("no-zone", ADD),
        ("static-zone", r#"{"add": ["relative A 192.0.2.1"]}"#),
    ] {
        let response = router
            .clone()
            .oneshot(super::post(zone, KEY, body))
            .await
            .unwrap();
        seen.push(format!("{:?}", response.headers()));
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        seen.push(String::from_utf8_lossy(&bytes).into_owned());
    }
    super::behavior::damage(&dir, &manager);
    let (status, _, body) = call(&router, super::post("static-zone", KEY, ADD)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    seen.push(body);
    let log = String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned();
    assert!(
        log.contains("row-unread"),
        "the log of the 500 is captured: {log}"
    );
    for text in seen.iter().chain([&log]) {
        assert!(!text.contains(KEY), "{text}");
    }
    let caller = crate::auth::Caller {
        read: std::time::Instant::now(),
        id: String::from("acct-7"),
        name: String::from("alice"),
        role: Role::Operator,
        rights: tadoru_core::rights::Rights::of_role(Role::Operator),
        how: crate::auth::How::Token,
        acting: tadoru_core::Acting::server(),
    };
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("idempotency-key", KEY.parse().unwrap());
    headers.insert("content-type", "application/json".parse().unwrap());
    let zone = zone::ZoneId::new("static-zone").unwrap();
    let submission = super::super::request::read(zone, &headers, ADD.as_bytes(), &caller).unwrap();
    assert!(!format!("{submission:?}").contains(KEY));
}
