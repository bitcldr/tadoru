#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::routes::*;
use axum::body::Body;
use tadoru_core::Role;
use tower::ServiceExt as _;

use crate::Blocking;
use crate::routes::tests::{call, served, signed};

/// The whole row, from a state that has a source serving and a source refused.
///
/// The route is what an operator reads when a list stops working, so every field it promises is
/// asserted here rather than left to the shape of the type. Found by review of a slice whose only
/// test was the 503.
#[tokio::test]
async fn the_sources_route_reports_what_each_source_is_doing() {
    use blocklist::gate::Refusal;
    use blocklist::record::{Attempt, Records, State};

    let (_dir, mut state, _manager, _token) = crate::testing::served();

    // Two sources in the running configuration.
    let blocking_file = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"serving\"\nurl = \"https://lists.example.com/a\"\n\
             [[source]]\nid = \"refused\"\nurl = \"https://lists.example.com/b\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let sources = blocking_file.sources().to_vec();
    state.live.publish(settings::Snapshot::new(
        Revision::new(7),
        settings::Node::default(),
        settings::Server::default(),
        blocking_file,
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    ));

    // One of them serving a set of one rule.
    let mut compiler = blocklist::Compiler::new(sources[0].reading());
    compiler
        .read_body(b"ads.example.com\n")
        .expect("a body of one name");
    let (rules, counts) = compiler.finish();
    let held = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        blocklist::Sources::empty().with(std::sync::Arc::new(blocklist::Compiled {
            id: sources[0].id().clone(),
            rules,
            scope: sources[0].scope(),
            counts,
            inputs: sources[0].inputs(),
        })),
    ));

    // And the records of both passes, as a pass writes them.
    let mut records = Records::new();
    let mut worked = Attempt::worked(sources[0].id().clone(), State::Read, 1000);
    worked.inputs = Some(sources[0].inputs());
    worked.origin = Some(String::from("https://lists.example.com/a"));
    worked.content_at = Some(990);
    worked.interval_minutes = Some(480);
    worked.declared_expiry = Some(480);
    records.insert(sources[0].id().clone(), worked);
    let mut refused = Attempt::refused(
        sources[1].id().clone(),
        2000,
        Refusal::TooFew {
            rules: 3,
            floor: 100,
            action: blocklist::Action::Block,
        },
        Some(blocklist::Checksum::new([9u8; 32])),
    );
    refused.inputs = Some(sources[1].inputs());
    refused.origin = Some(String::from("https://lists.example.com/b"));
    records.insert(sources[1].id().clone(), refused);

    state.blocking = Some(Blocking {
        held,
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: None,
    });
    let router = crate::testing::router(state, crate::Door::Socket);

    let response = router
        .clone()
        .oneshot(
            signed()
                .uri("/api/blocking/sources")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The revision it answered under names its record, like every other read here. Revision 7
    // of this test has no record in the ledger, so the answer carries no tag, and the read
    // still answers.
    assert_eq!(response.headers().get(header::ETAG), None);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    let serving = &rows[0];
    assert_eq!(serving["id"], "serving");
    assert_eq!(serving["origin"], "https://lists.example.com/a");
    assert_eq!(serving["action"], "block");
    assert_eq!(serving["state"], "ok");
    assert_eq!(serving["interval_minutes"], 480);
    assert_eq!(serving["serving"]["rules"], 1);
    assert!(serving["serving"]["bytes"].as_u64().unwrap() > 0);
    assert_eq!(serving["serving"]["fetched_at"], 990);
    assert_eq!(serving["serving"]["counts"]["candidates"], 1);
    assert_eq!(serving["last_attempt"]["state"], "read");
    assert_eq!(serving["last_attempt"]["at"], 1000);
    assert_eq!(serving["last_attempt"]["succeeded_at"], 1000);
    assert_eq!(serving["last_attempt"]["declared_expiry"], 480);
    assert!(serving["last_attempt"]["problem"].is_null());
    // The ordinary case is out of the answer rather than in it as `true`.
    assert!(serving["last_attempt"]["stored"].is_null());

    let refused = &rows[1];
    assert_eq!(refused["id"], "refused");
    assert_eq!(refused["action"], "block");
    assert_eq!(refused["state"], "refused");
    assert!(refused["serving"].is_null(), "it is serving nothing");
    assert_eq!(refused["last_attempt"]["state"], "refused");
    let problem = refused["last_attempt"]["problem"].as_str().unwrap();
    assert!(problem.contains("100"), "{problem}");
    assert_eq!(
        refused["last_attempt"]["refused"].as_str().unwrap().len(),
        64,
        "the checksum of the body an operator can accept"
    );
}

/// A record from before a change of address is not this source's record.
///
/// The fingerprint a set is keyed by leaves the URL out on purpose, so a URL an operator
/// corrected keeps the old content serving. That makes the fingerprint alone too weak to say
/// whether a record is about the list this source names now. Found by review.
#[tokio::test]
async fn a_record_from_another_address_is_not_reported() {
    use blocklist::record::{Attempt, Records, State};

    let (_dir, mut state, _manager, _token) = crate::testing::served();
    let blocking_file = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"moved\"\nurl = \"https://lists.example.com/new\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let source = blocking_file.sources()[0].clone();
    state.live.publish(settings::Snapshot::new(
        Revision::new(2),
        settings::Node::default(),
        settings::Server::default(),
        blocking_file,
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    ));

    let mut records = Records::new();
    let mut before = Attempt::worked(source.id().clone(), State::Read, 1000);
    before.inputs = Some(source.inputs());
    before.origin = Some(String::from("https://lists.example.com/old"));
    records.insert(source.id().clone(), before);

    state.blocking = Some(Blocking {
        held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty())),
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: None,
    });
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(
        &router,
        signed()
            .uri("/api/blocking/sources")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rows[0]["state"], "empty");
    assert!(
        rows[0]["last_attempt"].is_null(),
        "a pass over another address is not a pass over this source"
    );
}

/// A refresh of a source nothing configured is a 404, and a bad id is one too.
///
/// The refusals are what a caller meets first, and each of them names the id rather than saying
/// "not found" about a route.
#[tokio::test]
async fn refreshing_a_source_nobody_configured_is_refused() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.blocking = Some(Blocking {
        held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty())),
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            blocklist::record::Records::new(),
        )),
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        // No refresher, which is the same answer as a task that ended: there is nothing that
        // could run a pass.
        refresher: None,
    });
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/blocking/sources/nothing/refresh")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("blocking-not-running"), "{body}");

    // An id no source can have is refused before anything is asked of the server.
    let (status, body) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/blocking/sources/NOT%20AN%20ID/accept")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("is not an id"), "{body}");
}

/// An accept without the checksum of the body is refused before anything else.
///
/// The checksum is what makes an accept about one body rather than about an address. A route that
/// took the id alone would take whatever is refused when it runs, which is not what the operator
/// read.
#[tokio::test]
async fn an_accept_names_the_body_it_accepts() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let router = crate::testing::router(state, crate::Door::Socket);

    // No body at all.
    let (status, body) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/blocking/sources/ours/accept")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("checksum-needed"), "{body}");

    // And text that is not a checksum.
    let (status, body) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/blocking/sources/ours/accept")
            .header("content-type", "application/json")
            .body(Body::from("{\"checksum\": \"not one\"}"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("64 hexadecimal"), "{body}");
}

/// Both routes need a caller who may write, and a viewer is not one.
#[tokio::test]
async fn refreshing_a_source_needs_more_than_a_reader() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    for route in [
        "/api/blocking/sources/ours/refresh",
        "/api/blocking/sources/ours/accept",
    ] {
        let (status, _) = call(
            &router,
            signed()
                .method("POST")
                .uri(route)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{route} took a viewer");
    }
}

/// A build with no refresh task behind it says so rather than answering an empty list.
///
/// An empty list is a server with no sources configured, and "nothing keeps them current" is a
/// different thing. A caller that could not tell them apart would report a server with no lists
/// as a server with no blocking.
#[tokio::test]
async fn the_sources_route_says_when_nothing_keeps_them_current() {
    let (_dir, router, _) = served();
    let (status, body) = call(
        &router,
        signed()
            .uri("/api/blocking/sources")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("blocking-not-running"), "{body}");
}
