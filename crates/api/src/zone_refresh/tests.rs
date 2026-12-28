//! `POST /api/zones/{id}/refresh` through the real router, with a refresh task of the test that
//! answers each ask as the test says, and the tries of a learned stub in `GET /api/zones/{id}`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

use crate::zones::tests::{call, get};

/// The report of the tries, the other end of the handle of the API, which a test fills as the
/// refresh task does.
type Tries = Arc<arc_swap::ArcSwap<zone::StubTries>>;

/// The id of each ask that a refresh task of the test took, with what its reply gave.
type Asked = Arc<Mutex<Vec<(String, bool)>>>;

/// The router of [`state_as`].
fn zones_as(role: Role, refresh: Option<crate::StubRefresh>) -> (tempfile::TempDir, Router) {
    let (dir, state) = state_as(role, refresh);
    (dir, crate::router(state, crate::Door::Socket))
}

/// A server whose caller has `role`, with the primary `home-zone`, the catalog zone `cat-zone`,
/// the static stub `corp-stub`, the static stub `quiet-stub` that `zone.toml` turns off, the
/// learned stub `lab-stub`, and the learned stub `off-stub` that `zone.toml` turns off. `refresh`
/// is the API's end of the refresh, or none.
fn state_as(
    role: Role,
    refresh: Option<crate::StubRefresh>,
) -> (tempfile::TempDir, crate::ApiState) {
    let (dir, mut state, manager, _token) = crate::testing::served_as(role);
    state.stub_refresh = refresh;
    let file = |id: &str, name: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content: content.into(),
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stubs").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    file(
                        "home-zone",
                        "zone.toml",
                        "name = \"home.test\"\nkind = \"primary\"\n",
                    ),
                    file(
                        "home-zone",
                        "records.zone",
                        "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                         ns IN A 192.0.2.1\n",
                    ),
                    file(
                        "cat-zone",
                        "zone.toml",
                        "name = \"cat.invalid\"\nkind = \"catalog\"\n",
                    ),
                    file(
                        "corp-stub",
                        "zone.toml",
                        "name = \"corp.example\"\nkind = \"stub\"\n",
                    ),
                    file(
                        "corp-stub",
                        "records.zone",
                        "corp.example. 300 IN NS ns.corp.example.\n\
                         ns.corp.example. 300 IN A 192.0.2.53\n",
                    ),
                    file(
                        "quiet-stub",
                        "zone.toml",
                        "name = \"quiet.example\"\nkind = \"stub\"\nenabled = false\n",
                    ),
                    file(
                        "quiet-stub",
                        "records.zone",
                        "quiet.example. 300 IN NS ns.quiet.example.\n\
                         ns.quiet.example. 300 IN A 192.0.2.54\n",
                    ),
                    file(
                        "lab-stub",
                        "zone.toml",
                        "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
                    ),
                    file(
                        "off-stub",
                        "zone.toml",
                        "name = \"off.example\"\nkind = \"stub\"\nenabled = false\n\
                         primaries = [\"192.0.2.9\"]\n",
                    ),
                ]),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    (dir, state)
}

/// An ask to refresh `zone` with the token of the test server and `body`, which is JSON where it
/// is not empty.
fn post_refresh(zone: &str, body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/zones/{zone}/refresh"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    if !body.is_empty() {
        request = request.header("content-type", "application/json");
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// The ends of a refresh of the test whose task answers each ask with `answer`, and the ids that
/// it was asked about, with what each reply gave.
fn answering(answer: zone::RefreshAsked) -> (crate::StubRefresh, Tries, Asked) {
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    let tries = Tries::default();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let took = (ask.reply)(answer);
            kept.lock()
                .unwrap()
                .push((ask.zone.as_str().to_owned(), took));
        }
    });
    let refresh = crate::StubRefresh::new(sender, crate::Published::new(Arc::clone(&tries)));
    (refresh, tries, asked)
}

/// The time `seconds` and `nanos` after 1970.
fn at(seconds: u64, nanos: u32) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos)
}

/// Each answer of the task gives its body, with the time rounded up to the second, and a stub
/// that the task does not follow is `409 zone-pending`. The task took each answer.
#[tokio::test]
async fn each_answer_of_the_task_gives_its_body() {
    let cases = [
        (
            zone::RefreshAsked::Started {
                next_refresh_at: at(1_795_680_060, 0),
            },
            r#"{"zone":"lab-stub","started":true,"running":true,"queued":false,"next_refresh_at":1795680060}"#,
        ),
        (
            zone::RefreshAsked::Running {
                next_refresh_at: at(1_795_680_060, 500_000_000),
            },
            r#"{"zone":"lab-stub","started":false,"running":true,"queued":false,"next_refresh_at":1795680061}"#,
        ),
        (
            zone::RefreshAsked::InsideFloor {
                next_refresh_at: at(1_795_680_059, 1),
            },
            r#"{"zone":"lab-stub","started":false,"running":false,"queued":false,"next_refresh_at":1795680060}"#,
        ),
        (
            zone::RefreshAsked::Waiting,
            r#"{"zone":"lab-stub","started":false,"running":false,"queued":true}"#,
        ),
    ];
    for (answer, expected) in cases {
        let (refresh_end, _, asked) = answering(answer);
        let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
        let (status, _, body) = call(&router, post_refresh("lab-stub", "")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body, expected);
        assert_eq!(*asked.lock().unwrap(), [(String::from("lab-stub"), true)]);
    }
    let (refresh_end, _, _) = answering(zone::RefreshAsked::NotFollowed);
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    let (status, _, body) = call(&router, post_refresh("lab-stub", "{}")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["type"], "/problems/zone-pending");
}

/// The ask names the apex that the caller was asked for, so the task can tell a zone that got another
/// name since. Break: send no apex.
#[tokio::test]
async fn an_ask_names_the_apex_of_its_zone() {
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(1);
    let refresh_end = crate::StubRefresh::new(sender, crate::Published::default());
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    let view = async {
        let ask = asks.recv().await.unwrap();
        let apex = ask.apex.clone();
        assert!((ask.reply)(zone::RefreshAsked::Waiting));
        apex
    };
    let ((status, _, body), apex) = tokio::join!(call(&router, post_refresh("lab-stub", "")), view);
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        apex,
        Some(dns_proto::Name::from_text("lab.example").unwrap())
    );
}

/// A full queue is `503 refresh-busy`, and the queue holds the ask that filled it alone. Break:
/// answer a full queue as `refresh-not-running`.
#[tokio::test]
async fn a_full_queue_is_busy_and_starts_nothing() {
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(1);
    let reply = Box::new(|_: zone::RefreshAsked| true);
    let lab = zone::ZoneId::new("lab-stub").unwrap();
    sender
        .try_send(zone::RefreshAsk {
            zone: lab,
            full: false,
            root: None,
            apex: None,
            reply,
        })
        .unwrap();
    let refresh_end = crate::StubRefresh::new(sender, crate::Published::default());
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    let (status, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-busy");
    assert!(asks.try_recv().is_ok(), "the ask that filled the queue");
    assert!(asks.try_recv().is_err(), "the refused ask was queued");
}

/// A task that does not answer within the wait is `503 refresh-busy`, and the reply of its ask
/// then gives `false`, so the task starts nothing. Control: an answer within the wait is taken.
/// Break: answer `refresh-busy` before the wait, and the control fails. The close of the end of
/// the reply shuts the moment between the end of the wait and the drop of that end, which no test
/// can time.
#[tokio::test]
async fn a_task_that_does_not_answer_is_busy_and_its_reply_is_closed() {
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    let refresh_end = crate::StubRefresh::new(sender, crate::Published::default());
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    let (status, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-busy");
    let late = asks.try_recv().expect("the ask reached the queue");
    assert!(
        !(late.reply)(zone::RefreshAsked::Waiting),
        "the late reply was taken"
    );

    let ask = call(&router, post_refresh("lab-stub", ""));
    let answer = async {
        let ask = tokio::time::timeout(Duration::from_secs(10), asks.recv())
            .await
            .expect("the ask reached the task within 10 seconds")
            .unwrap();
        assert!((ask.reply)(zone::RefreshAsked::Waiting));
    };
    let ((status, _, body), ()) = tokio::join!(ask, answer);
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
}

/// No end of a refresh, a queue whose task is gone, and a task that drops the ask with no answer
/// are each `503 refresh-not-running`.
#[tokio::test]
async fn no_task_is_refresh_not_running() {
    let (_dir, router) = zones_as(Role::Operator, None);
    let (status, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-not-running");

    let (sender, asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    drop(asks);
    let refresh_end = crate::StubRefresh::new(sender, crate::Published::default());
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    let (status, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-not-running");

    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            drop(ask);
        }
    });
    let refresh_end = crate::StubRefresh::new(sender, crate::Published::default());
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    let (status, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-not-running");
}

/// A primary, a catalog zone, a static stub on or off, a learned stub that is off and an unknown id
/// are refused, each with its type. A key other than `full`, a `full` that is not a boolean, and a
/// body that is no object are refused, before any ask reaches the task. `{}` is an ask as the
/// empty body is. Break: judge off before the kind, and the static stub that is off answers
/// `zone-off`. Break: take any JSON value as `full`, and `{"full": 1}` reaches the task.
#[tokio::test]
async fn a_zone_with_nothing_to_refresh_is_refused() {
    let (refresh_end, _, asked) = answering(zone::RefreshAsked::Waiting);
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    let refused = [
        (
            "home-zone",
            "",
            StatusCode::CONFLICT,
            "/problems/zone-kind",
            "primary zone",
        ),
        (
            "cat-zone",
            "",
            StatusCode::CONFLICT,
            "/problems/zone-kind",
            "catalog zone",
        ),
        (
            "corp-stub",
            "",
            StatusCode::CONFLICT,
            "/problems/zone-kind",
            "static stub",
        ),
        (
            "quiet-stub",
            "",
            StatusCode::CONFLICT,
            "/problems/zone-kind",
            "static stub",
        ),
        (
            "off-stub",
            "",
            StatusCode::CONFLICT,
            "/problems/zone-off",
            "turns the stub",
        ),
        (
            "no-zone",
            "",
            StatusCode::NOT_FOUND,
            "/problems/not-found",
            "no zone no-zone",
        ),
        (
            "Bad_Id",
            "",
            StatusCode::BAD_REQUEST,
            "/problems/bad-request",
            "Bad_Id",
        ),
        (
            "lab-stub",
            r#"{"full": 1}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/unreadable-body",
            "takes true or false, and it holds 1",
        ),
        (
            "lab-stub",
            r#"{"full": null}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/unreadable-body",
            "takes true or false, and it holds null",
        ),
        (
            "lab-stub",
            r#"{"other": true}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/unreadable-body",
            "\"other\"",
        ),
        (
            "lab-stub",
            r#"{"full": false, "other": true}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/unreadable-body",
            "\"other\"",
        ),
        (
            "lab-stub",
            "[]",
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/unreadable-body",
            "",
        ),
        (
            "lab-stub",
            "{",
            StatusCode::BAD_REQUEST,
            "/problems/unreadable-body",
            "",
        ),
    ];
    for (zone, body, status, kind, words) in refused {
        let (got, _, answer) = call(&router, post_refresh(zone, body)).await;
        assert_eq!(got, status, "{zone} {body}: {answer}");
        let answer = json(&answer);
        assert_eq!(answer["type"], kind, "{zone} {body}: {answer}");
        let detail = answer["detail"].as_str().unwrap();
        assert!(detail.contains(words), "{zone} {body}: {detail}");
    }
    let (_, _, home) = call(&router, post_refresh("home-zone", "")).await;
    assert_eq!(
        json(&home)["title"],
        "The kind of this zone does not take this route"
    );
    let unread = Request::builder()
        .method("POST")
        .uri("/api/zones/lab-stub/refresh")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = call(&router, unread).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
    assert!(
        asked.lock().unwrap().is_empty(),
        "a refused ask reached the task"
    );
    for body in ["", "{}"] {
        let (status, _, answer) = call(&router, post_refresh("lab-stub", body)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body:?}: {answer}");
    }
    assert_eq!(asked.lock().unwrap().len(), 2);
}

/// A learned stub refuses `{"full": true}` as `409 zone-kind` with the setting `kind`, on or off,
/// and no ask reaches the task. `{"full": false}` is an ordinary ask, with `full` false. Break: let
/// `full` through for a stub, and the ask reaches the task. Break: refuse `full: false`, and the
/// ordinary ask is refused.
#[tokio::test]
async fn a_learned_stub_refuses_a_whole_transfer() {
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    let refresh_end = crate::StubRefresh::new(sender, crate::Published::default());
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    for zone in ["lab-stub", "off-stub"] {
        let (status, _, body) = call(&router, post_refresh(zone, r#"{"full": true}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{zone}: {body}");
        let body = json(&body);
        assert_eq!(body["type"], "/problems/zone-kind", "{zone}: {body}");
        assert_eq!(body["setting"], "kind", "{zone}: {body}");
        assert_eq!(
            body["detail"],
            format!(
                "{zone} is a stub zone that learns its servers, and only a secondary zone takes \
                 a whole transfer. Send no body, or {{}}"
            ),
            "{body}"
        );
    }
    assert!(asks.try_recv().is_err(), "a refused ask reached the task");
    let ask = call(&router, post_refresh("lab-stub", r#"{"full": false}"#));
    let answer = async {
        let asked = tokio::time::timeout(Duration::from_secs(10), asks.recv())
            .await
            .expect("the ask reached the task within 10 seconds")
            .unwrap();
        assert_eq!((asked.zone.as_str(), asked.full), ("lab-stub", false));
        assert!((asked.reply)(zone::RefreshAsked::Waiting));
    };
    let ((status, _, body), ()) = tokio::join!(ask, answer);
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
}

/// A primary, a catalog zone and a static stub with `{"full": true}` are `409 zone-kind` with the
/// words of their kind and no setting, as with no body. Break: judge `full` before the kind, and
/// they get the words of a learned stub.
#[tokio::test]
async fn a_whole_transfer_keeps_the_refusal_of_each_kind() {
    let (refresh_end, _, asked) = answering(zone::RefreshAsked::Waiting);
    let (_dir, router) = zones_as(Role::Operator, Some(refresh_end));
    for zone in ["home-zone", "cat-zone", "corp-stub", "quiet-stub"] {
        let (status, _, plain) = call(&router, post_refresh(zone, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{zone}: {plain}");
        let (status, _, full) = call(&router, post_refresh(zone, r#"{"full": true}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{zone}: {full}");
        let full = json(&full);
        assert_eq!(full["type"], "/problems/zone-kind", "{zone}: {full}");
        assert_eq!(full, json(&plain), "{zone}");
        assert!(full.get("setting").is_none(), "{zone}: {full}");
    }
    assert!(
        asked.lock().unwrap().is_empty(),
        "a refused ask reached the task"
    );
}

/// The end of a wait takes an answer that the task sent before it, and with no answer it is
/// `refresh-busy`, after which a send of the task fails. Break: drop the `try_recv` after the
/// close, and the answer that came first is lost.
#[test]
fn the_end_of_a_wait_takes_an_answer_that_came_first() {
    let (answer, answered) = tokio::sync::oneshot::channel();
    answer.send(zone::RefreshAsked::Waiting).unwrap();
    assert_eq!(
        crate::zone_refresh::late(answered),
        Ok(zone::RefreshAsked::Waiting)
    );
    let (answer, answered) = tokio::sync::oneshot::channel();
    assert_eq!(
        crate::zone_refresh::late(answered),
        Err(crate::zone_refresh::Unanswered::Busy)
    );
    assert!(answer.send(zone::RefreshAsked::Waiting).is_err());
}

/// A viewer is refused, and the server's own uid on the socket asks as an operator.
#[tokio::test]
async fn a_viewer_is_refused_and_the_socket_proves_an_operator() {
    let (refresh_end, _, asked) = answering(zone::RefreshAsked::Waiting);
    let (_dir, router) = zones_as(Role::Viewer, Some(refresh_end));
    let (status, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let mut local = Request::builder()
        .method("POST")
        .uri("/api/zones/lab-stub/refresh")
        .body(Body::empty())
        .unwrap();
    local.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, body) = call(&router, local).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(*asked.lock().unwrap(), [(String::from("lab-stub"), true)]);
}

/// The handler itself refuses a viewer, with no row of the guard in front of it, and takes an
/// operator. Break: let the role `viewer` in at the handler, and the viewer gets `202`.
#[tokio::test]
async fn the_handler_refuses_a_viewer_without_the_guard() {
    for (role, status) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::ACCEPTED),
    ] {
        let (refresh_end, _, asked) = answering(zone::RefreshAsked::Waiting);
        let (_dir, state) = state_as(role, Some(refresh_end));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {}", crate::testing::TOKEN).parse().unwrap(),
        );
        let answer = crate::zone_refresh::refresh(
            axum::extract::State(state),
            headers,
            crate::auth::FromSocket(None),
            crate::guard::Client(None, None, false),
            Ok(axum::extract::Path(String::from("lab-stub"))),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(answer.status(), status, "{role:?}");
        let took = asked.lock().unwrap().len();
        assert_eq!(
            took,
            usize::from(status == StatusCode::ACCEPTED),
            "{role:?}"
        );
    }
}

/// The read of a learned stub that the report holds gives its last try, whether one runs, and
/// the next time an ask can start one. A start ahead of the clock gives the time of the read. A
/// static stub, a stub that is off, and the list give none. Break: leave `running` out of the read.
#[tokio::test]
async fn the_read_gives_the_tries_of_a_learned_stub() {
    let (refresh_end, tries, _) = answering(zone::RefreshAsked::Waiting);
    let (_dir, router) = zones_as(Role::Viewer, Some(refresh_end));
    let start = at(1_700_000_000, 0);
    let tried = |started: SystemTime| zone::StubTry {
        last_try: Some(zone::LastTry::new(
            at(1_700_000_002, 0),
            zone::TryOutcome::Failed,
            "192.0.2.9:53: the primary answers the SOA question with REFUSED",
        )),
        running: true,
        started: Some(started),
    };
    let report = |started: SystemTime| {
        let stubs = ["lab-stub", "off-stub", "corp-stub"]
            .iter()
            .map(|id| (zone::ZoneId::new(id).unwrap(), tried(started)))
            .collect();
        Arc::new(zone::StubTries { stubs })
    };
    tries.store(report(start));
    let (status, _, body) = call(&router, get("/api/zones/lab-stub")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stub = &json(&body)["stub"];
    assert_eq!(
        stub["last_try"],
        serde_json::json!({
            "at": 1_700_000_002,
            "outcome": "failed",
            "detail": "192.0.2.9:53: the primary answers the SOA question with REFUSED",
        })
    );
    assert_eq!(stub["running"], true);
    assert_eq!(stub["next_refresh_at"], 1_700_000_060);

    tries.store(report(SystemTime::now() + Duration::from_secs(3600)));
    let before = now_seconds();
    let (_, _, body) = call(&router, get("/api/zones/lab-stub")).await;
    let after = now_seconds();
    let next = json(&body)["stub"]["next_refresh_at"].as_u64().unwrap();
    assert!(
        (before..=after + 1).contains(&next),
        "{before} {next} {after}"
    );

    for id in ["corp-stub", "off-stub"] {
        let (_, _, body) = call(&router, get(&format!("/api/zones/{id}"))).await;
        let stub = &json(&body)["stub"];
        for field in ["last_try", "running", "next_refresh_at"] {
            assert!(stub.get(field).is_none(), "{id} {field}: {stub}");
        }
    }
    let (_, _, list) = call(&router, get("/api/zones")).await;
    assert!(!list.contains("last_try"), "{list}");
}

/// The wall clock in whole seconds since 1970.
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
