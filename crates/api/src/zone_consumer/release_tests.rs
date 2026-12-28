//! `POST /api/zones/{id}/catalog/release`: the role, through the guard and through the handler
//! apart, the refusals before anything reaches the task, the body and its digest, and the answer of
//! each thing that the task answers, from a test end that answers as it is told.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use config::{CatalogRelease, CatalogReleased};
use serde_json::{Value, json};
use tadoru_core::Role;
use tower::ServiceExt as _;
use utoipa::OpenApi as _;
use zone::catalog::{LastSync, PlanDigest, SyncOutcome};

use super::read_tests::{CATALOG, held, member};
use crate::zone_secondary::tests::{Served, served_with};

/// What the test end does with each release.
#[derive(Clone)]
enum Act {
    /// Answer it.
    Answer(CatalogReleased),
    /// Answer each with the next of these.
    Answers(Arc<Mutex<VecDeque<CatalogReleased>>>),
    /// Drop it with no answer.
    Drop,
    /// Keep it and never answer.
    Hold,
}

/// What reached the test end: each release by its catalog and its digest.
type Seen = Arc<Mutex<Vec<(String, PlanDigest)>>>;

/// A server of `role` with the catalog `catalog`, its member `shop-b`, the produced catalog `cat`,
/// a stub and a plain secondary, whose end of the releases is a task of the test that does `act`
/// with each, and a queue of `room`.
fn with_end(role: Role, act: Act, room: usize) -> (Served, Seen) {
    let mut served = served_with(
        role,
        &[
            ("catalog", CATALOG),
            ("shop-b", &member("b.partner.example", "bbbbbbbb", "")),
            ("cat", "name = \"cat.invalid\"\nkind = \"catalog\"\n"),
            (
                "plain",
                "name = \"plain.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
            ),
            (
                "stub",
                "name = \"stub.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
            ),
        ],
    );
    let (releases, mut queue) = tokio::sync::mpsc::channel::<CatalogRelease>(room);
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(release) = queue.recv().await {
            record
                .lock()
                .unwrap()
                .push((release.catalog.to_string(), release.digest));
            match act.clone() {
                Act::Answer(answer) => (release.reply)(answer),
                Act::Answers(answers) => {
                    let next = answers.lock().unwrap().pop_front();
                    (release.reply)(next.expect("an answer for each release"))
                }
                Act::Drop => drop(release),
                Act::Hold => held.push(release),
            }
        }
    });
    let ends = crate::CatalogEnds::new(crate::Published::default(), releases);
    served.state.secondary_refresh = served
        .state
        .secondary_refresh
        .take()
        .map(|refresh| refresh.with_catalogs(ends));
    (served, seen)
}

/// The digest of the octet 0xab in hex, in lower case.
fn hex() -> String {
    "ab".repeat(32)
}

fn post(path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// The same request from the server's own uid on the socket, with no credential.
fn on_socket(path: &str, body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

fn release_body() -> String {
    json!({"digest": hex()}).to_string()
}

async fn answer(served: &Served, request: Request<Body>) -> (StatusCode, Value, Option<String>) {
    let response = served.router().oneshot(request).await.unwrap();
    let status = response.status();
    let retry = response
        .headers()
        .get("retry-after")
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
        retry,
    )
}

/// The guard alone refuses a viewer the release, with a handler that only says that it ran, and
/// lets an operator through. Break: `Needs::Reader` in the row of the release.
#[tokio::test]
async fn the_guard_refuses_a_viewer() {
    async fn ran() -> &'static str {
        "ran"
    }
    for (role, wanted) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
    ] {
        let (_dir, state, _manager, token) = crate::testing::served_as(role);
        let router = axum::Router::new()
            .route("/api/zones/{id}/catalog/release", axum::routing::post(ran))
            .route_layer(axum::middleware::from_fn_with_state(
                state,
                crate::guard::role,
            ))
            .layer(axum::Extension(crate::Door::Api));
        let router = crate::testing::with_peer(router);
        let request = Request::builder()
            .method("POST")
            .uri("/api/zones/catalog/catalog/release")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let status = router.oneshot(request).await.unwrap().status();
        assert_eq!(status, wanted, "{role:?}");
    }
}

/// The handler alone refuses a viewer, with no guard in front of it, and nothing reaches the task.
/// Break: the role check of the handler dropped.
#[tokio::test]
async fn the_handler_refuses_a_viewer() {
    let (served, seen) = with_end(Role::Viewer, Act::Answer(CatalogReleased::NotHeld), 4);
    // The socket door, so no guard and no peer is needed, and a credential that proves a viewer.
    let router = axum::Router::new()
        .route(
            "/api/zones/{id}/catalog/release",
            axum::routing::post(super::release::release),
        )
        .with_state(served.state.clone())
        .layer(axum::Extension(crate::Door::Socket));
    let response = router
        .oneshot(post("/api/zones/catalog/catalog/release", &release_body()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    tokio::task::yield_now().await;
    assert!(seen.lock().unwrap().is_empty());
}

/// A zone that is no secondary catalog zone is `409 zone-kind` with `setting` `kind`, and a zone
/// that is not there is `404`, and nothing reaches the task. Break: the send before the look at
/// the zone.
#[tokio::test]
async fn a_zone_of_another_kind_is_refused_before_the_send() {
    let (served, seen) = with_end(Role::Operator, Act::Answer(CatalogReleased::NotHeld), 4);
    for id in ["plain-test", "stub", "cat", "plain", "shop-b"] {
        let path = format!("/api/zones/{id}/catalog/release");
        let (status, body, _) = answer(&served, post(&path, &release_body())).await;
        assert_eq!(status, StatusCode::CONFLICT, "{id}: {body}");
        assert_eq!(body["type"], "/problems/zone-kind", "{body}");
        assert_eq!(body["setting"], "kind", "{body}");
    }
    let (status, _, _) = answer(
        &served,
        post("/api/zones/none/catalog/release", &release_body()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    tokio::task::yield_now().await;
    assert!(seen.lock().unwrap().is_empty());
}

/// The local root is a zone of another kind too: `409 zone-kind` with `setting` `kind`, and
/// nothing reaches the task. Break: the look at the kind without the local root.
#[tokio::test]
async fn the_local_root_is_a_zone_of_another_kind() {
    use crate::zone_local_root::tests::harness::{RECURSE, ROOT_META, rooted};
    let mut rooted = rooted(Role::Operator, ROOT_META, RECURSE);
    let (releases, mut queue) = tokio::sync::mpsc::channel::<CatalogRelease>(4);
    let ends = crate::CatalogEnds::new(crate::Published::default(), releases);
    rooted.state.secondary_refresh = rooted
        .state
        .secondary_refresh
        .take()
        .map(|refresh| refresh.with_catalogs(ends));
    let body = json!({"digest": hex()});
    let (status, answer) = rooted
        .send("POST", "/api/zones/root/catalog/release", Some(&body))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
    assert_eq!(answer["setting"], "kind", "{answer}");
    assert!(queue.try_recv().is_err(), "{answer}");
}

/// Each answer of the task, as the route gives it: its status, its `type`, its `setting`, `held`
/// and `Retry-After`. Break: `catalog-moved` without `held`.
#[tokio::test]
async fn each_answer_of_the_task_has_its_answer() {
    let later = SystemTime::now() + Duration::from_secs(600);
    let synced = LastSync {
        at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_032_800),
        outcome: SyncOutcome::Applied,
        revision: Some(412),
        added: 0,
        removed: 12,
        changed: 1,
    };
    let cases: Vec<(CatalogReleased, StatusCode, &str, Option<&str>)> = vec![
        (CatalogReleased::Synced(synced), StatusCode::OK, "", None),
        (
            CatalogReleased::NotAllowed(tadoru_core::rights::Touched::Zone(
                dns_proto::Name::from_text("hidden.example").unwrap(),
                tadoru_core::rights::Level::Delete,
            )),
            StatusCode::FORBIDDEN,
            "not-permitted",
            None,
        ),
        (
            CatalogReleased::NotHeld,
            StatusCode::CONFLICT,
            "catalog-not-held",
            None,
        ),
        (
            CatalogReleased::Moved(Some(held())),
            StatusCode::CONFLICT,
            "catalog-moved",
            Some("digest"),
        ),
        (
            CatalogReleased::Moved(None),
            StatusCode::CONFLICT,
            "catalog-moved",
            Some("digest"),
        ),
        (
            CatalogReleased::NotCatalog,
            StatusCode::CONFLICT,
            "zone-pending",
            None,
        ),
        (
            CatalogReleased::Paced {
                frees_at: Some(later),
            },
            StatusCode::CONFLICT,
            "catalog-paced",
            None,
        ),
        (
            CatalogReleased::Paced { frees_at: None },
            StatusCode::CONFLICT,
            "catalog-paced",
            None,
        ),
        (
            CatalogReleased::Busy,
            StatusCode::SERVICE_UNAVAILABLE,
            "refresh-busy",
            None,
        ),
        (
            CatalogReleased::Failed(String::from(
                "revision 9 runs and revision 8 serves, so the sync waits",
            )),
            StatusCode::SERVICE_UNAVAILABLE,
            "catalog-release-failed",
            None,
        ),
        (
            CatalogReleased::Unknown,
            StatusCode::SERVICE_UNAVAILABLE,
            "catalog-release-unknown",
            None,
        ),
    ];
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let conflict = document["paths"]["/api/zones/{id}/catalog/release"]["post"]["responses"]["409"]
        ["content"]["application/problem+json"]["schema"]
        .clone();
    let moved = json!({"$ref": "#/components/schemas/CatalogMoved"});
    // One server for all of them: the answer of the task is all that differs.
    let answers = cases
        .iter()
        .map(|(answered, ..)| answered.clone())
        .collect();
    let act = Act::Answers(Arc::new(Mutex::new(answers)));
    let (served, seen) = with_end(Role::Operator, act, 4);
    for (at, (answered, status, kind, setting)) in cases.into_iter().enumerate() {
        let (got, body, retry) = answer(
            &served,
            post("/api/zones/catalog/catalog/release", &release_body()),
        )
        .await;
        assert_eq!(got, status, "{answered:?}: {body}");
        assert_eq!(seen.lock().unwrap().len(), at + 1, "{answered:?}");
        match &answered {
            CatalogReleased::Synced(_) => assert_eq!(
                body,
                json!({"last_sync": {"at": 1_796_032_800, "outcome": "applied", "revision": 412,
                                     "added": 0, "removed": 12, "changed": 1}})
            ),
            _ => {
                assert_eq!(body["type"], format!("/problems/{kind}"), "{body}");
                assert_eq!(
                    body.get("setting").and_then(Value::as_str),
                    setting,
                    "{body}"
                );
            }
        }
        // Each 409 matches the schema of the 409 of the route, and only `catalog-moved` matches
        // `CatalogMoved`, whose `held` tells it from another problem.
        if got == StatusCode::CONFLICT {
            assert!(
                super::read_tests::matches(&document, &conflict, &body),
                "{conflict}: {body}"
            );
            assert_eq!(
                super::read_tests::matches(&document, &moved, &body),
                kind == "catalog-moved",
                "{body}"
            );
        }
        match &answered {
            CatalogReleased::Moved(Some(_)) => {
                assert_eq!(body["held"]["digest"], hex(), "{body}");
                assert_eq!(body["held"]["removes"], 12, "{body}");
            }
            CatalogReleased::Moved(None) => assert_eq!(body["held"], Value::Null, "{body}"),
            CatalogReleased::Paced { frees_at: Some(_) } => {
                let wait: u64 = retry.as_deref().unwrap().parse().unwrap();
                // Ten minutes from the start of the test, less what the test took to get here.
                assert!((1..=600).contains(&wait), "{wait}");
            }
            CatalogReleased::Paced { frees_at: None } => {
                assert_eq!(retry, None);
                assert!(
                    body["detail"]
                        .as_str()
                        .unwrap()
                        .contains("for the server to trust its clock"),
                    "{body}"
                );
            }
            CatalogReleased::Busy => assert_eq!(retry.as_deref(), Some("1")),
            CatalogReleased::Failed(words) => {
                let detail = body["detail"].as_str().unwrap();
                assert!(detail.contains(words.as_str()), "{body}");
                assert!(detail.contains("Read the zone"), "{body}");
            }
            _ => {}
        }
    }
}

/// A full queue is `503 refresh-busy`, no end of the task `refresh-not-running`, a release that
/// the task drops with no answer `refresh-not-running`, and one that it keeps past the wait
/// `catalog-release-unknown`, with the words that it can still apply. Break: a dropped release
/// answered as one whose outcome is not known.
#[tokio::test]
async fn a_release_with_no_answer_says_what_is_known() {
    let (served, _) = with_end(Role::Operator, Act::Drop, 4);
    let (status, body, _) = answer(
        &served,
        post("/api/zones/catalog/catalog/release", &release_body()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/refresh-not-running", "{body}");

    let mut served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let (releases, queue) = tokio::sync::mpsc::channel(1);
    drop(queue);
    served.state.secondary_refresh = served.state.secondary_refresh.take().map(|refresh| {
        refresh.with_catalogs(crate::CatalogEnds::new(
            crate::Published::default(),
            releases,
        ))
    });
    let (status, body, _) = answer(
        &served,
        post("/api/zones/catalog/catalog/release", &release_body()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/refresh-not-running", "{body}");

    let mut served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let (releases, _queue) = tokio::sync::mpsc::channel(1);
    let ends = crate::CatalogEnds::new(crate::Published::default(), releases.clone());
    served.state.secondary_refresh = served
        .state
        .secondary_refresh
        .take()
        .map(|refresh| refresh.with_catalogs(ends));
    releases
        .try_send(CatalogRelease {
            catalog: zone::ZoneId::new("catalog").unwrap(),
            digest: PlanDigest::from_bytes([0; 32]),
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            reply: Box::new(|_| {}),
        })
        .unwrap();
    let (status, body, retry) = answer(
        &served,
        post("/api/zones/catalog/catalog/release", &release_body()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/refresh-busy", "{body}");
    assert_eq!(retry.as_deref(), Some("1"));
}

/// A release that the task keeps past the wait answers that its outcome is not known and that it
/// can still apply, under a paused clock, from the socket. Break: a wait with no end.
#[tokio::test(start_paused = true)]
async fn a_release_past_the_wait_can_still_apply() {
    let (served, seen) = with_end(Role::Operator, Act::Hold, 4);
    let (status, body, _) = answer(
        &served,
        on_socket("/api/zones/catalog/catalog/release", &release_body()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/catalog-release-unknown", "{body}");
    assert!(
        body["detail"].as_str().unwrap().contains("can still apply"),
        "{body}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// The digest takes either case, and both reach the task as one digest. A digest of 63 or 65
/// characters, or with a character that is not hex, is `422 unreadable-body` with `setting`
/// `digest`, and another key or a body that is no object is `422` too, and nothing is sent.
/// Break: the check of the length dropped.
#[tokio::test]
async fn the_digest_is_64_hex_characters_in_either_case() {
    let (served, seen) = with_end(Role::Operator, Act::Answer(CatalogReleased::NotHeld), 8);
    for digest in [hex(), hex().to_uppercase()] {
        let (status, body, _) = answer(
            &served,
            post(
                "/api/zones/catalog/catalog/release",
                &json!({"digest": digest}).to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].1, seen[1].1);
        assert_eq!(seen[0].1, PlanDigest::from_bytes([0xab; 32]));
    }
    let short = "ab".repeat(31) + "a";
    let long = "ab".repeat(32) + "a";
    let wrong = "g".to_owned() + &"b".repeat(63);
    let signed = "+".to_owned() + &"b".repeat(63);
    for digest in [short, long, wrong, signed] {
        let (status, body, _) = answer(
            &served,
            post(
                "/api/zones/catalog/catalog/release",
                &json!({"digest": digest}).to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{digest}: {body}");
        assert_eq!(body["type"], "/problems/unreadable-body", "{body}");
        assert_eq!(body["setting"], "digest", "{body}");
    }
    for text in [
        json!({"digest": hex(), "full": true}).to_string(),
        String::from("[1]"),
    ] {
        let (status, body, _) =
            answer(&served, post("/api/zones/catalog/catalog/release", &text)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}: {body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2, "nothing more was sent");
}

/// The log names the actor, the zone and the digest of each release before the send.
#[tokio::test]
async fn a_release_is_logged_with_its_actor() {
    let (kept, _guard) = crate::testing::capture();
    let (served, _) = with_end(Role::Operator, Act::Answer(CatalogReleased::NotHeld), 4);
    let _ = answer(
        &served,
        post("/api/zones/catalog/catalog/release", &release_body()),
    )
    .await;
    let text = kept.text();
    let line = text
        .lines()
        .find(|line| line.contains("released the plan of a catalog zone"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        line.contains("zone=catalog") && line.contains(&hex()) && line.contains("actor="),
        "{line}"
    );
}
