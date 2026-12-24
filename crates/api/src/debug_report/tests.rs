//! `GET /api/debug-report` through the real router: the door, the guard, the permit, the counters
//! and the places. Each test names the break that it catches.

use axum::body::Body;
use axum::http::{Method, Request};
use http_body_util::BodyExt as _;
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::*;
use crate::logs::{Epoch, Level, NewLine, Place, Ring, Writer};
use crate::{Door, Local};

/// The counters that the server of a test gives.
const TEXT: &str = "# HELP a_total A \"quoted\" help\n# TYPE a_total counter\na_total 3\n";

/// A server with a caller of `role`, its ring, and `counters`.
fn served(
    role: Role,
    counters: Option<&'static str>,
) -> (tempfile::TempDir, ApiState, String, Writer) {
    let (dir, mut state, _manager, token) = crate::testing::served_as(role);
    let (writer, reader) = Ring::open(Epoch::new(7));
    state.logs = Some(crate::logs::Served::new(reader));
    state.info = Some(Arc::new(crate::info::Process {
        version: "0.1.0",
        build: Some("c1847881"),
        started: crate::info::Started::now(),
        host_name: Some(String::from("marker-host")),
        update: None,
    }));
    state.debug_report = Some(Served::new(move || counters.map(str::to_owned)));
    (dir, state, token, writer)
}

/// A request with the word of the kernel, and with the `token` where there is one.
fn asked(method: Method, token: Option<&str>) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(PATH);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request.body(Body::empty()).unwrap();
    request.extensions_mut().insert(Watch::new());
    request.extensions_mut().insert(Local { uid: 0, pid: None });
    request
}

async fn call(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let answer = router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (answer.status(), answer.headers().clone());
    let bytes = answer.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, body)
}

/// A read whose answer nobody took yet, which holds the permit.
async fn call_held(router: &axum::Router) -> Response {
    let answer = router
        .clone()
        .oneshot(asked(Method::GET, None))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    answer
}

/// The word of the kernel reads the report on the socket: what runs, the counters with their labels,
/// and the places of the warnings. No text of a line is there, and neither is the name of the
/// machine. Breaks: the text of a line in a place, no counters, the row with no word of the kernel.
#[tokio::test]
async fn the_socket_gives_the_report_to_the_kernels_word() {
    let (_dir, state, _token, mut writer) = served(Role::Viewer, Some(TEXT));
    for (level, at) in [(Level::Info, 1_000), (Level::Warn, 2_000)] {
        writer.push(NewLine {
            at_ms: crate::unsigned::unsigned_millis(at),
            level,
            target: Box::from("tadoru::test"),
            place: Some(Place {
                file: "tadoru/src/x.rs",
                line: 42,
            }),
            line: Arc::new(b"a marker of an operator\n".to_vec()),
        });
    }
    let router = crate::testing::router(state, Door::Socket);
    let (status, _, body) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["uptime_seconds"].as_u64().is_some(), "{body}");
    let mut rest = body.clone();
    rest.as_object_mut().unwrap().remove("uptime_seconds");
    assert_eq!(
        rest,
        serde_json::json!({
            "version": "0.1.0",
            "build": "c1847881",
            "waits_for_restart": [],
            "counters": {"text": TEXT, "cut": false},
            "log_places": [{
                "level": "warn", "target": "tadoru::test", "file": "tadoru/src/x.rs", "line": 42,
                "count": 1, "first_at_ms": 2_000, "last_at_ms": 2_000,
            }],
            "log_places_left_out": 0,
            "log_since_ms": 1_000,
            "log_lost": 0,
        })
    );
    assert!(!body.to_string().contains("marker"), "{body}");
    let head = router.oneshot(asked(Method::HEAD, None)).await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    let sent = head.into_body().collect().await.unwrap().to_bytes();
    assert!(sent.is_empty(), "{sent:?}");
}

/// A door of the network has no such route: `404` for nobody, for an admin and for the word of the
/// kernel, by each method. Break: the route in the router of every door.
#[tokio::test]
async fn no_door_of_the_network_has_the_report() {
    let (_dir, state, token, _writer) = served(Role::Admin, Some(TEXT));
    for door in [Door::Api, Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        for credential in [None, Some(token.as_str())] {
            for method in [Method::GET, Method::HEAD, Method::POST] {
                let (status, _, _) = call(&router, asked(method.clone(), credential)).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{door:?} {method}");
            }
        }
    }
}

/// On the socket a credential wins over the word of the kernel: an operator and an admin read the
/// report, a viewer gets `403` and a token that nobody knows `401`, from root too. A request that a
/// browser can have sent has no word, so it is `401` with no credential, and so is one with no word
/// at all. Two session cookies are `400`. The log itself stays closed to the word. Breaks: the row of
/// a viewer, the word before the credential.
#[tokio::test]
async fn a_credential_wins_over_the_kernels_word() {
    for (role, status) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, token, _writer) = served(role, None);
        let router = crate::testing::router(state, Door::Socket);
        let answer = call(&router, asked(Method::GET, Some(&token))).await;
        assert_eq!(answer.0, status, "{role:?}: {}", answer.2);
        let unknown = format!("{token}x");
        let answer = call(&router, asked(Method::GET, Some(&unknown))).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{role:?}");

        let mut request = asked(Method::GET, None);
        request.extensions_mut().remove::<Local>();
        assert_eq!(
            call(&router, request).await.0,
            StatusCode::UNAUTHORIZED,
            "no word"
        );
        let mut request = asked(Method::GET, None);
        let cookie = format!("{0}=a; {0}=b", crate::auth::COOKIE);
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        assert_eq!(call(&router, request).await.0, StatusCode::BAD_REQUEST);
        let mut request = asked(Method::GET, None);
        *request.uri_mut() = "/api/logs".parse().unwrap();
        assert_eq!(
            call(&router, request).await.0,
            StatusCode::UNAUTHORIZED,
            "the log"
        );
    }
}

/// The handler proves its caller again, apart from the guard: through a router of the route alone, a
/// request with no word is `401`, a viewer is `403`, and the word reads. Break: no check in the
/// handler.
#[tokio::test]
async fn the_handler_proves_its_caller_again() {
    let (_dir, state, viewer, _writer) = served(Role::Viewer, None);
    let unguarded = axum::Router::new()
        .route(PATH, axum::routing::get(read))
        .with_state(state);
    for (word, token, expected) in [
        (false, None, StatusCode::UNAUTHORIZED),
        (true, Some(viewer.as_str()), StatusCode::FORBIDDEN),
        (true, None, StatusCode::OK),
    ] {
        let mut request = asked(Method::GET, token);
        request.extensions_mut().insert(Door::Socket);
        if !word {
            request.extensions_mut().remove::<Local>();
        }
        let (status, _, body) = call(&unguarded, request).await;
        assert_eq!(status, expected, "{word} {token:?}: {body}");
    }
}

/// One read runs at a time: while the body of the first is not taken, the second is `429
/// debug-report-busy` with `Retry-After: 1`, and a read after its end is `200`. Breaks: no permit, a
/// permit given back before the body ends.
#[tokio::test]
async fn a_second_read_is_busy_until_the_first_is_taken() {
    let (_dir, state, _token, _writer) = served(Role::Operator, Some(TEXT));
    let router = crate::testing::router(state, Door::Socket);
    let first = call_held(&router).await;
    let (status, headers, body) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(headers["retry-after"], "1");
    assert!(body.to_string().contains("debug-report-busy"), "{body}");
    drop(first);
    let (status, _, _) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::OK);
}

/// A client that does not take the answer keeps the permit until the deadline of its body, and no
/// longer: the bytes go, the next read is `200`, and the first body ends with an error. The test asks
/// the watch itself. `a_page_not_taken_in_time_ends_its_socket_connection` holds that a connection of
/// the socket does so at the deadline, and then closes. Breaks: an answer that the watch does not
/// hold, a permit beside the bytes.
#[tokio::test]
async fn a_reader_that_stalls_loses_the_permit_at_its_deadline() {
    let (_dir, state, _token, _writer) = served(Role::Operator, Some(TEXT));
    let router = crate::testing::router(state, Door::Socket);
    let watch = Watch::new();
    let mut request = asked(Method::GET, None);
    request.extensions_mut().insert(watch.clone());
    let before = tokio::time::Instant::now();
    let stalled = router.clone().oneshot(request).await.unwrap();
    assert_eq!(stalled.status(), StatusCode::OK);
    let second = std::time::Duration::from_secs(1);
    let deadline = std::time::Duration::from_secs(30);
    assert_eq!(watch.drop_overdue(before + deadline - second), 0);
    let (status, _, _) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let now = tokio::time::Instant::now();
    assert_eq!(watch.drop_overdue(now + deadline), 1);
    let (status, _, _) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(stalled.into_body().collect().await.is_err());
}

/// The text of a warning, which can hold the address of a client, is in the answer only with
/// `log_text=true`, and the text of an `INFO` line is not there with it either. The two answers are the
/// same but for the text. The word opens no log with it, and a viewer gets no text. Breaks: the text
/// by default, the text of `INFO`, `GET /api/logs` open to the word.
#[tokio::test]
async fn only_the_parameter_gives_the_text_of_the_warnings() {
    let (_dir, state, viewer, mut writer) = served(Role::Viewer, None);
    for (level, text) in [
        (Level::Error, "the first of 192.0.2.7\n"),
        (Level::Info, "a secret of an info line\n"),
        (Level::Warn, "the client 192.0.2.8 is \"slow\"\n"),
    ] {
        writer.push(NewLine {
            at_ms: crate::unsigned::unsigned_millis(1_000),
            level,
            target: Box::from("tadoru::test"),
            place: None,
            line: Arc::new(text.as_bytes().to_vec()),
        });
    }
    let router = crate::testing::router(state, Door::Socket);
    let with = |path: &str, token: Option<&str>| {
        let mut request = asked(Method::GET, token);
        *request.uri_mut() = path.parse().unwrap();
        request
    };
    let mut plain = None;
    for query in ["", "?", "?log_text=false"] {
        let (status, _, body) = call(&router, with(&format!("{PATH}{query}"), None)).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        assert!(!body.to_string().contains("192.0.2"), "{query}: {body}");
        assert!(body.get("log_lines").is_none(), "{query}: {body}");
        assert!(body.get("log_lines_left_out").is_none(), "{query}: {body}");
        plain = Some(body);
    }
    let asked_for = format!("{PATH}?log_text=true");
    let (status, _, mut body) = call(&router, with(&asked_for, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let fields = body.as_object_mut().unwrap();
    assert_eq!(
        fields.remove("log_lines"),
        Some(serde_json::json!([
            "the first of 192.0.2.7",
            "the client 192.0.2.8 is \"slow\"",
        ]))
    );
    assert_eq!(fields.remove("log_lines_left_out"), Some(0.into()));
    let mut plain = plain.unwrap();
    for body in [&mut body, &mut plain] {
        body.as_object_mut().unwrap().remove("uptime_seconds");
    }
    assert_eq!(body, plain);

    let (status, _, body) = call(&router, with(&asked_for, Some(&viewer))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body.to_string().contains("192.0.2"), "{body}");
    for path in ["/api/logs", "/api/logs?level=warn"] {
        let (status, _, body) = call(&router, with(path, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
        assert!(!body.to_string().contains("192.0.2"), "{path}: {body}");
    }
}

/// Any other query is `400` with no part of it in the answer, also while another read runs, and a
/// caller that the guard refuses gets its own answer. Breaks: a query that is passed over, a query that
/// is read after the permit, a word that counts as `true`.
#[tokio::test]
async fn a_query_parameter_is_refused() {
    let (_dir, state, token, _writer) = served(Role::Viewer, Some(TEXT));
    let router = crate::testing::router(state, Door::Socket);
    let with = |query: &str, token: Option<&str>| {
        let mut request = asked(Method::GET, token);
        *request.uri_mut() = format!("{PATH}{query}").parse().unwrap();
        request
    };
    let running = call_held(&router).await;
    for query in [
        "?log_text",
        "?log_text=1",
        "?log_text=TRUE",
        "?log_text=hunter2",
        "?log_text=true&log_text=true",
        "?log_text=true&hunter2=1",
        "?hunter2=1",
        "?hunter2",
    ] {
        let (status, _, body) = call(&router, with(query, None)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(
            body["detail"],
            "this route takes one query parameter, log_text, with the value true or false"
        );
        assert!(!body.to_string().contains("hunter2"), "{body}");
        let (status, _, _) = call(&router, with(query, Some(&token))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{query}");
    }
    drop(running);
    let (status, _, _) = call(&router, with("?", None)).await;
    assert_eq!(status, StatusCode::OK);
}

/// A credential that failed too often is `429` with the word of the kernel too, and the answer is the
/// one of the guard. The word alone still reads. Break: a word that stands in for a credential that
/// is refused.
#[tokio::test]
async fn a_credential_that_failed_too_often_is_throttled() {
    let (_dir, state, _token, _writer) = served(Role::Operator, None);
    let router = crate::testing::router(state, Door::Socket);
    for _ in 0..10 {
        let (status, _, _) = call(&router, asked(Method::GET, Some("guess.wrong"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, body) = call(&router, asked(Method::GET, Some("guess.wrong"))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(!body.to_string().contains("debug-report-busy"), "{body}");
    let (status, _, _) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::OK);
}

/// The whole answer stays under 2.5 MiB with the counters, the places and the text of the log past
/// their bounds, also where each octet of a text needs an escape. The text alone stays under 1 MiB and
/// says what it left out. Break: a bound of the octets before the escapes.
#[tokio::test]
async fn the_answer_stays_under_its_bound() {
    let (_dir, mut state, _token, mut writer) = served(Role::Operator, None);
    let line = format!("a_total{{b=\"{}\"}} 1\n", "\u{1}".repeat(1_000));
    let text = line.repeat(3 * 1024);
    state.debug_report = Some(Served::new(move || Some(text.clone())));
    for at in 0..5_000 {
        writer.push(NewLine {
            at_ms: crate::unsigned::unsigned_millis(u64::from(at)),
            level: Level::Error,
            target: "\u{1}".repeat(100).into(),
            place: Some(Place {
                file: "tadoru/src/x.rs",
                line: at,
            }),
            line: Arc::new(format!("{at}{}\n", "\u{1}".repeat(100)).into_bytes()),
        });
    }
    let router = crate::testing::router(state, Door::Socket);
    let mut request = asked(Method::GET, None);
    *request.uri_mut() = format!("{PATH}?log_text=true").parse().unwrap();
    let answer = router.oneshot(request).await.unwrap();
    let bytes = answer.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.len() < 5 * 1024 * 1024 / 2, "{}", bytes.len());
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["counters"]["cut"], true);
    let shown = body["log_places"].as_array().unwrap().len() as u64;
    assert!(shown > 0);
    assert_eq!(body["log_places_left_out"], 5_000 - shown);
    let text = serde_json::to_vec(&body["log_lines"]).unwrap().len();
    assert!((1_000_000..=1024 * 1024).contains(&text), "{text}");
    let lines = body["log_lines"].as_array().unwrap();
    assert_eq!(body["log_lines_left_out"], 5_000 - lines.len());
    assert!(lines[lines.len() - 1].as_str().unwrap().starts_with("4999"));
}

/// With no recorder the report has no counters, and with nothing behind the API it is `503`. Break:
/// an empty text given for no recorder.
#[tokio::test]
async fn a_part_that_is_not_there_is_absent() {
    let (_dir, mut state, _token, _writer) = served(Role::Operator, None);
    let router = crate::testing::router(state.clone(), Door::Socket);
    let (status, _, body) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("counters").is_none(), "{body}");
    assert!(body.get("log_since_ms").is_none(), "{body}");

    let mut request = asked(Method::GET, None);
    request.extensions_mut().remove::<Watch>();
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    state.debug_report = None;
    let router = crate::testing::router(state, Door::Socket);
    let (status, _, body) = call(&router, asked(Method::GET, None)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body.to_string().contains("debug-report-unavailable"),
        "{body}"
    );
}

/// The counters stay under their bound as JSON writes them, and end at a whole line. Breaks: the
/// bound of the plain octets, a cut inside a line.
#[test]
fn the_counters_are_cut_at_a_whole_line() {
    let line = "a_total{b=\"\\\\\"} 1\n";
    let all = line.repeat(50);
    let whole = cut(all.clone(), usize::MAX);
    assert_eq!((whole.text.as_str(), whole.cut), (all.as_str(), false));
    let bound = counted(all.as_str());
    assert_eq!(cut(all.clone(), bound), whole);
    let short = cut(all.clone(), bound - 1);
    assert_eq!(short.text, line.repeat(49));
    assert!(short.cut);
    assert!(counted(short.text.as_str()) < bound);
    let none = cut(all, 1);
    assert_eq!((none.text.as_str(), none.cut), ("", true));
}
