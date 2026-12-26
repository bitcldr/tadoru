//! `POST /api/zones/{id}/refresh` for a secondary zone, through the real router of a server that
//! takes the kind secondary, with refresh tasks of the test that answer each ask as the test says.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tadoru_core::Role;

use crate::zone_secondary::tests::{PLAIN_META, Served, served_with};
use crate::zones::tests::call;

/// The `zone.toml` of a learned stub beside the secondary.
const LAB: &str = "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";

/// The `zone.toml` of a secondary that is off.
const OFF: &str =
    "name = \"off.test\"\nkind = \"secondary\"\nenabled = false\nprimaries = [\"192.0.2.53\"]\n";

/// The zone, the `full` and what the reply gave, of each ask that a task of the test took.
type Asked = Arc<Mutex<Vec<(String, bool, bool)>>>;

/// A server whose caller has `role`, with the primary `plain-test`, the secondary `copy-test`, the
/// secondary `off-test` that `zone.toml` turns off, and the learned stub `lab-stub`.
fn server(role: Role) -> Served {
    served_with(
        role,
        &[
            ("copy-test", PLAIN_META),
            ("off-test", OFF),
            ("lab-stub", LAB),
        ],
    )
}

/// The sender of a task of the test that answers each ask with `answer`, and the asks that it
/// took.
fn answering(answer: zone::RefreshAsked) -> (tokio::sync::mpsc::Sender<zone::RefreshAsk>, Asked) {
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    let asked = Asked::default();
    let kept = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let took = (ask.reply)(answer);
            kept.lock()
                .unwrap()
                .push((ask.zone.as_str().to_owned(), ask.full, took));
        }
    });
    (sender, asked)
}

/// The router of `served` with `copy` as the sender of the refresh of the secondaries and `stub`
/// as that of the stubs, or no end where one is `None`.
fn router_of(
    served: &mut Served,
    copy: Option<tokio::sync::mpsc::Sender<zone::RefreshAsk>>,
    stub: Option<tokio::sync::mpsc::Sender<zone::RefreshAsk>>,
) -> axum::Router {
    served.state.secondary_refresh =
        copy.map(|sender| crate::CopyRefresh::new(sender, crate::Published::default()));
    served.state.stub_refresh =
        stub.map(|sender| crate::StubRefresh::new(sender, crate::Published::default()));
    served.router()
}

/// An ask to refresh `zone` over the socket, as the server's own uid, with `body`, which is JSON
/// where it is not empty.
fn post_refresh(zone: &str, body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/zones/{zone}/refresh"));
    if !body.is_empty() {
        request = request.header("content-type", "application/json");
    }
    let mut request = request.body(Body::from(body.to_owned())).unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

/// The time `seconds` and `nanos` after 1970.
fn at(seconds: u64, nanos: u32) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos)
}

/// Each answer of the task of the secondaries gives its body, with the time rounded up to the
/// second, and a secondary that the task does not follow is `409 zone-pending`. The task took each
/// answer. Break: map `Waiting` to `queued` false.
#[tokio::test]
async fn each_answer_of_the_task_gives_its_body_for_a_secondary() {
    let mut served = server(Role::Operator);
    let cases = [
        (
            zone::RefreshAsked::Started {
                next_refresh_at: at(1_795_680_060, 0),
            },
            r#"{"zone":"copy-test","started":true,"running":true,"queued":false,"next_refresh_at":1795680060}"#,
        ),
        (
            zone::RefreshAsked::Running {
                next_refresh_at: at(1_795_680_060, 500_000_000),
            },
            r#"{"zone":"copy-test","started":false,"running":true,"queued":false,"next_refresh_at":1795680061}"#,
        ),
        (
            zone::RefreshAsked::InsideFloor {
                next_refresh_at: at(1_795_680_059, 1),
            },
            r#"{"zone":"copy-test","started":false,"running":false,"queued":false,"next_refresh_at":1795680060}"#,
        ),
        (
            zone::RefreshAsked::Waiting,
            r#"{"zone":"copy-test","started":false,"running":false,"queued":true}"#,
        ),
    ];
    for (answer, expected) in cases {
        let (sender, asked) = answering(answer);
        let router = router_of(&mut served, Some(sender), None);
        let (status, _, body) = call(&router, post_refresh("copy-test", "")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body, expected);
        assert_eq!(
            *asked.lock().unwrap(),
            [(String::from("copy-test"), false, true)]
        );
    }
    let (sender, _) = answering(zone::RefreshAsked::NotFollowed);
    let router = router_of(&mut served, Some(sender), None);
    let (status, _, body) = call(&router, post_refresh("copy-test", "{}")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(json(&body)["type"], "/problems/zone-pending");
}

/// The ask of a secondary reaches the task of the secondaries with `full` as the body says: no
/// body, `{}` and `{"full": false}` give `false`, and `{"full": true}` gives `true`. The task of
/// the stubs gets nothing. Break: send the ask to the stubs. Break: drop `full` on the way.
#[tokio::test]
async fn the_ask_of_a_secondary_carries_full_to_its_task() {
    let mut served = server(Role::Operator);
    let (copy, copies) = answering(zone::RefreshAsked::Waiting);
    let (stub, stubs) = answering(zone::RefreshAsked::Waiting);
    let router = router_of(&mut served, Some(copy), Some(stub));
    let bodies = [
        ("", false),
        ("{}", false),
        (r#"{"full": false}"#, false),
        (r#"{"full": true}"#, true),
    ];
    for (body, _) in bodies {
        let (status, _, answer) = call(&router, post_refresh("copy-test", body)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}: {answer}");
    }
    let expected: Vec<_> = bodies
        .iter()
        .map(|(_, full)| (String::from("copy-test"), *full, true))
        .collect();
    assert_eq!(*copies.lock().unwrap(), expected);
    assert!(stubs.lock().unwrap().is_empty(), "the stubs got an ask");
}

/// A secondary that `zone.toml` turns off is `409 zone-off` with its own words, with or without
/// `full`, and its task gets nothing. Break: skip the check of off for a secondary, and the ask
/// reaches the task.
#[tokio::test]
async fn a_secondary_that_is_off_is_zone_off() {
    let mut served = server(Role::Operator);
    let (copy, copies) = answering(zone::RefreshAsked::Waiting);
    let router = router_of(&mut served, Some(copy), None);
    for body in ["", r#"{"full": true}"#] {
        let (status, _, answer) = call(&router, post_refresh("off-test", body)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}: {answer}");
        let answer = json(&answer);
        assert_eq!(answer["type"], "/problems/zone-off", "{answer}");
        assert_eq!(
            answer["detail"],
            "zone.toml turns the secondary zone off-test off, so the refresh task does not \
             follow it. Turn it on to refresh it",
            "{answer}"
        );
    }
    assert!(copies.lock().unwrap().is_empty(), "an ask reached the task");
}

/// For a secondary, a full queue is `503 refresh-busy`, and so is a task that does not answer
/// within the wait, whose reply then gives `false`. No end of the refresh of the secondaries, and
/// a closed queue, are `503 refresh-not-running`. Break: answer a full queue as
/// `refresh-not-running`.
#[tokio::test]
async fn a_secondary_with_no_answer_is_busy_or_not_running() {
    let mut served = server(Role::Operator);
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(1);
    sender
        .try_send(zone::RefreshAsk {
            zone: crate::zone_secondary::tests::copy_id(),
            full: false,
            root: None,
            apex: None,
            reply: Box::new(|_| true),
        })
        .unwrap();
    let router = router_of(&mut served, Some(sender), None);
    let (status, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-busy");
    assert!(asks.try_recv().is_ok(), "the ask that filled the queue");
    assert!(asks.try_recv().is_err(), "the refused ask was queued");

    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    let router = router_of(&mut served, Some(sender), None);
    let (status, _, body) = call(&router, post_refresh("copy-test", r#"{"full": true}"#)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-busy");
    let late = asks.try_recv().expect("the ask reached the queue");
    assert!(late.full, "the late ask lost its full");
    assert!(
        !(late.reply)(zone::RefreshAsked::Waiting),
        "the late reply was taken"
    );

    let router = router_of(&mut served, None, None);
    let (status, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-not-running");

    let (sender, asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(16);
    drop(asks);
    let router = router_of(&mut served, Some(sender), None);
    let (status, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/refresh-not-running");
}

/// A viewer is refused the refresh of a secondary, and the server's own uid on the socket asks as
/// an operator. The row of the guard and the handler each refuse the viewer. Break: let the role
/// `viewer` in at both, and the viewer gets `202`.
#[tokio::test]
async fn a_viewer_is_refused_the_refresh_of_a_secondary() {
    let mut served = server(Role::Viewer);
    let (sender, asked) = answering(zone::RefreshAsked::Waiting);
    let router = router_of(&mut served, Some(sender), None);
    let request = Request::builder()
        .method("POST")
        .uri("/api/zones/copy-test/refresh")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        asked.lock().unwrap().is_empty(),
        "the viewer's ask was taken"
    );
    let (status, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        *asked.lock().unwrap(),
        [(String::from("copy-test"), false, true)]
    );
}

/// The words of `zone-pending`, `refresh-not-running` and `refresh-busy` name a secondary zone for
/// a secondary, and a stub zone for a stub. With no end of the refresh of the secondaries, or with
/// a closed one, a secondary reads that no task refreshes the secondary zones. Break: one set of
/// words for both kinds. Break: the words of a build with no refresh on demand of a secondary.
#[tokio::test]
async fn the_words_of_each_answer_name_the_kind() {
    let mut served = server(Role::Operator);
    let (copy, _) = answering(zone::RefreshAsked::NotFollowed);
    let (stub, _) = answering(zone::RefreshAsked::NotFollowed);
    let router = router_of(&mut served, Some(copy), Some(stub));
    let detail = |body: &str| json(body)["detail"].as_str().unwrap().to_owned();
    let (_, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(
        detail(&body),
        "the refresh task does not follow the secondary zone copy-test as the running revision \
         holds it yet, as for a moment after a revision, or it waits to forget the zone. Nothing \
         started. Ask again"
    );
    let (_, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(
        detail(&body),
        "the refresh task does not follow the stub zone lab-stub as the running revision holds \
         it yet, as for a moment after a revision, or it waits to forget the zone. Nothing \
         started. Ask again"
    );

    let router = router_of(&mut served, None, None);
    let (_, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(
        detail(&body),
        "no task refreshes the secondary zones, so nothing can take the ask"
    );
    let (sender, asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(1);
    drop(asks);
    let router = router_of(&mut served, Some(sender), None);
    let (_, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(
        detail(&body),
        "no task refreshes the secondary zones, so nothing can take the ask"
    );
    let router = router_of(&mut served, None, None);
    let (_, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(
        detail(&body),
        "no task refreshes the stub zones that learn their servers, so nothing can take the ask"
    );

    let full = |id: &str| {
        let (sender, asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(1);
        sender
            .try_send(zone::RefreshAsk {
                zone: zone::ZoneId::new(id).unwrap(),
                full: false,
                root: None,
                apex: None,
                reply: Box::new(|_| true),
            })
            .unwrap();
        (sender, asks)
    };
    let ((copy, _copies), (stub, _stubs)) = (full("copy-test"), full("lab-stub"));
    let router = router_of(&mut served, Some(copy), Some(stub));
    let (_, _, body) = call(&router, post_refresh("copy-test", "")).await;
    assert_eq!(
        detail(&body),
        "the queue of asks is full, or the task that refreshes the secondary zones did not \
         answer within 2 seconds. Nothing started. Ask again"
    );
    let (_, _, body) = call(&router, post_refresh("lab-stub", "")).await;
    assert_eq!(
        detail(&body),
        "the queue of asks is full, or the task that refreshes the stub zones that learn their \
         servers did not answer within 2 seconds. Nothing started. Ask again"
    );
}

/// A caller with a right on one zone refreshes that zone where it is a secondary, and the task gets its
/// apex. Another secondary, a primary and one that is off answer as a zone that is not there, before
/// their kind and their state. A stub takes the right on all zones, because it decides whom the resolver asks. Each refusal
/// starts nothing. Break: ask for the zone after the kind, send no apex, or let a stub go by its own right.
#[tokio::test]
async fn a_right_on_a_zone_refreshes_a_secondary_alone() {
    use tadoru_core::rights::{Level, Rights, Section};
    let mut served = server(Role::Operator);
    let (sender, mut asks) = tokio::sync::mpsc::channel::<zone::RefreshAsk>(4);
    let _router = router_of(&mut served, Some(sender.clone()), Some(sender));
    let with = |rights| crate::auth::Caller {
        rights,
        how: crate::auth::How::Token,
        acting: tadoru_core::Acting::server(),
        role: Role::Limited,
        ..crate::auth::Caller::local(crate::Local {
            uid: 998,
            pid: None,
        })
    };
    let name = |text: &str| dns_proto::Name::from_text(text).unwrap();
    let on = |zone: &str| with(Rights::on_zone(name(zone), Level::Modify));
    let headers = axum::http::HeaderMap::new();
    let ask = async |zone: &str, caller: &crate::auth::Caller| {
        let path = Ok(axum::extract::Path(zone.to_owned()));
        crate::zone_refresh::refreshed_by(&served.state, &headers, caller, path, b"").await
    };
    let mut refusals = Vec::new();
    for zone in ["copy-test", "off-test", "plain-test", "lab-stub", "no-zone"] {
        let refused = ask(zone, &on("other.test")).await.unwrap_err();
        assert_eq!(refused.status, 404, "{zone} {}", refused.detail);
        let words = serde_json::to_string(&refused).unwrap();
        refusals.push(words.replace(zone, "no-zone"));
    }
    refusals.dedup();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let stub = ask("lab-stub", &on("lab.example")).await.unwrap_err();
    assert_eq!(stub.status, 403, "{}", stub.detail);
    assert!(
        stub.detail.contains("`modify` on `zones`"),
        "{}",
        stub.detail
    );
    assert!(asks.try_recv().is_err(), "a refused ask was queued");

    let every = with(Rights::on_section(Section::Zones, Level::Modify).unwrap());
    for (zone, caller, apex) in [
        ("copy-test", on("copy.test"), "copy.test"),
        ("lab-stub", every, "lab.example"),
    ] {
        let took = async {
            let ask = asks.recv().await.unwrap();
            assert_eq!(ask.apex, Some(name(apex)));
            assert!((ask.reply)(zone::RefreshAsked::Waiting));
        };
        let (asked, ()) = tokio::join!(ask(zone, &caller), took);
        assert!(asked.is_ok(), "{zone}");
    }
}
