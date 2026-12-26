#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use serde_json::json;
use tadoru_core::Role;
use tadoru_core::bands::{BANDS, Sums};
use tower::ServiceExt as _;

use super::*;

const PATH: &str = "/api/stats/upstreams";

/// The bands named, each with its number of answers.
fn times(held: &[(usize, u64)]) -> Sums {
    let mut counts = [0; BANDS];
    for (band, count) in held {
        counts[*band] = *count;
    }
    Sums::from(counts)
}

/// Two upstreams, one of them known by its name alone, and a walk. No two counts of a row are the same number.
fn canned() -> UpstreamReport {
    UpstreamReport {
        window: Duration::from_secs(3600),
        upstreams: vec![
            UpstreamFigures {
                route: String::from("ordinary"),
                upstream: String::from("192.0.2.1:853"),
                protocol: Transport::Tls,
                state: UpstreamState::InUse,
                counts: AttemptCounts {
                    since: UnixMillis::new(1_789_134_000_000),
                    answered: 100,
                    failed: 7,
                    dropped: 3,
                    // The rank of the median is 50 and that of the 95th percentile 95.
                    times: times(&[(1, 60), (9, 40)]),
                },
            },
            UpstreamFigures {
                route: String::from("corp.example."),
                upstream: String::from("dns.example:853"),
                protocol: Transport::Quic,
                state: UpstreamState::Resting,
                counts: AttemptCounts {
                    since: UnixMillis::new(1_789_137_000_000),
                    answered: 0,
                    failed: 5,
                    dropped: 0,
                    times: Sums::default(),
                },
            },
        ],
        walk: Some(AttemptCounts {
            since: UnixMillis::new(1_789_135_000_000),
            answered: 2,
            failed: 1,
            dropped: 0,
            times: times(&[(BANDS - 1, 2)]),
        }),
    }
}

/// How the task of the test answers.
#[derive(Clone, Copy)]
enum Answering {
    Promptly,
    /// Never, holding each request and its permit.
    Never,
}

fn served(role: Role, answering: Answering, wait: Duration) -> (tempfile::TempDir, Router, String) {
    let (dir, mut state, _manager, token) = crate::testing::served_as(role);
    let (control, mut asks) = UpstreamsControl::channel();
    state.upstreams = Some(control.with_wait(wait));
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(asked) = asks.recv().await {
            match answering {
                Answering::Promptly => {
                    let UpstreamsAsk { reply, permit } = asked;
                    // Before the reply, so the next read of the test finds the place free.
                    drop(permit);
                    let _ = reply.send(canned());
                }
                Answering::Never => held.push(asked),
            }
        }
    });
    let router = crate::testing::router(state, crate::Door::Socket);
    (dir, router, token)
}

fn read_as(token: &str) -> Request<Body> {
    Request::builder()
        .uri(PATH)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

async fn call(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    (status, headers, body)
}

/// The `detail` of a problem.
fn detail(body: &str) -> String {
    let problem: serde_json::Value = serde_json::from_str(body).unwrap();
    problem["detail"].as_str().unwrap().to_string()
}

/// The whole answer, word for word: each count under its own name, the bands of the two
/// percentiles apart, and no percentile where nothing was answered.
#[tokio::test]
async fn a_read_answers_what_each_upstream_did() {
    let (_dir, router, token) = served(Role::Viewer, Answering::Promptly, WRITE_TIMEOUT);
    let (status, _, body) = call(&router, read_as(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        answered,
        json!({
            "window_seconds": 3600,
            "upstreams": [
                {
                    "route": "ordinary",
                    "upstream": "192.0.2.1:853",
                    "protocol": "tls",
                    "state": "in-use",
                    "since": 1_789_134_000_000_i64,
                    "asked": 110,
                    "answered": 100,
                    "failed": 7,
                    "dropped": 3,
                    "p50": {"from_us": 100, "to_us": 133},
                    "p95": {"from_us": 1000, "to_us": 1330},
                },
                {
                    "route": "corp.example.",
                    "upstream": "dns.example:853",
                    "protocol": "quic",
                    "state": "resting",
                    "since": 1_789_137_000_000_i64,
                    "asked": 5,
                    "answered": 0,
                    "failed": 5,
                    "dropped": 0,
                },
            ],
            "walk": {
                "since": 1_789_135_000_000_i64,
                "asked": 3,
                "answered": 2,
                "failed": 1,
                "dropped": 0,
                "p50": {"from_us": 10_000_000},
                "p95": {"from_us": 10_000_000},
            },
        })
    );
}

/// A server that does not recurse leaves `walk` out, and one that does not forward has no row.
#[test]
fn what_the_server_does_not_do_is_left_out() {
    let nothing = UpstreamReport {
        window: Duration::from_secs(3600),
        upstreams: Vec::new(),
        walk: None,
    };
    assert_eq!(
        serde_json::to_value(Upstreams::from(nothing)).unwrap(),
        json!({"window_seconds": 3600, "upstreams": []})
    );
}

/// Each protocol answers with the word of its metric label, and each state with its own word.
#[test]
fn a_protocol_and_a_state_have_one_word_each() {
    let row = |protocol, state| {
        let mut figures = canned().upstreams.remove(0);
        (figures.protocol, figures.state) = (protocol, state);
        serde_json::to_value(UpstreamRow::from(figures)).unwrap()
    };
    for protocol in [
        Transport::Udp,
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        let row = row(protocol, UpstreamState::InUse);
        assert_eq!(row["protocol"], protocol.label());
    }
    for (state, word) in [
        (UpstreamState::InUse, "in-use"),
        (UpstreamState::Suspect, "suspect"),
        (UpstreamState::Resting, "resting"),
    ] {
        assert_eq!(row(Transport::Udp, state)["state"], word);
    }
}

#[tokio::test]
async fn every_role_reads_the_upstreams() {
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let (_dir, router, token) = served(role, Answering::Promptly, WRITE_TIMEOUT);
        let (status, _, body) = call(&router, read_as(&token)).await;
        assert_eq!(status, StatusCode::OK, "{role:?}: {body}");
    }
}

/// A caller with no credentials, or with a token that nobody made, gets 401 and no address of an
/// upstream.
#[tokio::test]
async fn a_caller_with_no_login_reads_nothing() {
    let (_dir, router, _token) = served(Role::Admin, Answering::Promptly, WRITE_TIMEOUT);
    let bare = Request::builder().uri(PATH).body(Body::empty()).unwrap();
    for request in [bare, read_as("tdr_nosuchtoken")] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(!body.contains("192.0.2.1"), "{body}");
    }
}

/// The word of the kernel on the socket is no credential here, because no command reads the route.
/// The handler refuses it on its own, so the row of the table is read as well.
#[tokio::test]
async fn the_socket_is_no_credential_for_the_upstreams() {
    let (_dir, router, _token) = served(Role::Viewer, Answering::Promptly, WRITE_TIMEOUT);
    let mut request = Request::builder().uri(PATH).body(Body::empty()).unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let row = crate::guard::ROUTES
        .iter()
        .find(|row| row.path == PATH)
        .unwrap();
    assert!(!row.socket.counts(), "{row:?}");
}

/// A read that outlasts its wait answers 503 and keeps the place, because the task still has the
/// request. The next read is then a 429 with `Retry-After: 1`.
#[tokio::test]
async fn a_second_read_is_refused_while_the_first_runs() {
    let (_dir, router, token) = served(Role::Viewer, Answering::Never, Duration::from_millis(100));
    let (status, _, body) = call(&router, read_as(&token)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        detail(&body),
        "the read of the upstreams did not end in time. Try again"
    );
    let (status, headers, body) = call(&router, read_as(&token)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(headers[header::RETRY_AFTER], "1");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], "/problems/busy");
}

/// The place is free again once a read ends.
#[tokio::test]
async fn a_read_gives_its_place_back() {
    let (_dir, router, token) = served(Role::Viewer, Answering::Promptly, WRITE_TIMEOUT);
    for at in 0..3 {
        let (status, _, body) = call(&router, read_as(&token)).await;
        assert_eq!(status, StatusCode::OK, "read {at}: {body}");
    }
}

/// No channel, and a channel whose task ended, are both a 503.
#[tokio::test]
async fn a_server_with_no_task_says_so() {
    for ended in [false, true] {
        let (_dir, mut state, _manager, token) = crate::testing::served_as(Role::Viewer);
        state.upstreams = ended.then(|| UpstreamsControl::channel().0);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, _, body) = call(&router, read_as(&token)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(
            detail(&body),
            "nothing answers for the upstreams, so there is nothing to read"
        );
    }
}
