#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::routes::*;
use axum::body::Body;
use axum::http::Request;
use tadoru_core::Role;

use crate::Blocking;
use crate::routes::tests::{call, get, served, signed};

/// A signed write of the disable switch, with this body.
fn put_switch(body: &str) -> Request<Body> {
    signed()
        .method("PUT")
        .uri("/api/blocking/state")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// A read answers what the switch holds, and a write changes it: on by default, off until
/// an enable is asked for, and on again once it is.
#[tokio::test]
async fn a_caller_reads_and_changes_the_switch() {
    let (_dir, router, _) = served();

    let (status, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

    let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);

    let (status, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a read agrees with what the write did"
    );
    assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);

    let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

    // And a read after the enable. Without this the test passed on a route that answered the
    // enable and left the switch off. Found by review.
    let (status, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body, r#"{"state":"on","enabled":true,"in_force":"on"}"#,
        "the enable is what a read finds"
    );
}

/// A timed disable answers with how long it has left, and a caller reading it back gets the
/// same number, give or take the time the two requests took.
#[tokio::test]
async fn a_timed_disable_reports_what_is_left() {
    let (_dir, router, _) = served();
    let (status, body) = call(&router, put_switch(r#"{"disabled": true, "seconds": 600}"#)).await;
    assert_eq!(status, StatusCode::OK);
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["state"], "off");
    assert_eq!(
        answered["remaining_seconds"], 600,
        "the deadline and the answer come from one reading of the clock: {body}"
    );

    // Read back through the switch rather than out of the answer the write built. A route
    // that answered correctly and stored nothing passed the first half of this test. Found by
    // review.
    let (status, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(status, StatusCode::OK);
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["state"], "off");
    let remaining = answered["remaining_seconds"]
        .as_u64()
        .expect("a number of seconds left");
    assert!(remaining > 0 && remaining <= 600, "{remaining}");
}

/// A timed disable outside 1 to 86400 seconds is refused, with the bound in the message. Both
/// ends of the range are taken. An untimed disable is not refused, because it is the safety
/// valve a timed one cannot be.
#[tokio::test]
async fn a_timed_disable_outside_the_range_is_refused() {
    let (_dir, router, _) = served();
    for seconds in [0_u64, 86401] {
        let body = format!(r#"{{"disabled": true, "seconds": {seconds}}}"#);
        let (status, answered) = call(&router, put_switch(&body)).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{seconds}: {answered}"
        );
        assert!(
            answered.contains(&seconds.to_string()) && answered.contains("86400"),
            "the refusal names what was asked for and the bound: {answered}"
        );
    }
    // Both ends of the range are inside it. Zero and a day and a second are the two the code
    // gets wrong when the comparison is the wrong one. Found by review.
    for seconds in [1_u64, 86400] {
        let body = format!(r#"{{"disabled": true, "seconds": {seconds}}}"#);
        let (status, answered) = call(&router, put_switch(&body)).await;
        assert_eq!(status, StatusCode::OK, "{seconds}: {answered}");
        let answered: serde_json::Value = serde_json::from_str(&answered).unwrap();
        assert_eq!(answered["state"], "off");
        assert_eq!(answered["remaining_seconds"], seconds);
    }
    let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body, r#"{"state":"off","enabled":true,"in_force":"off"}"#,
        "an untimed disable stands"
    );
}

/// A body this route cannot use is refused, and the refusal says which part.
///
/// The misspelled field is the case this route is stricter than the rest of the API for. A
/// body read leniently leaves `seconds` unset, and unset means off until an enable, so a typo
/// turns a ten-minute disable into an unbounded one. Found by review.
#[tokio::test]
async fn a_switch_body_this_route_cannot_use_is_refused() {
    let (_dir, router, _) = served();

    let (status, body) = call(&router, put_switch(r#"{"disabled": true, "seonds": 600}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body.contains("seonds"),
        "the refusal names the field: {body}"
    );

    // A length with an enable asks for two things at once.
    let (status, body) = call(
        &router,
        put_switch(r#"{"disabled": false, "seconds": 600}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("unusable-switch"), "{body}");

    // No `disabled` at all. Read fine, and not a switch.
    let (status, body) = call(&router, put_switch("{}")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // Not JSON, which is the other refusal: 400 for a body nobody can read.
    let (status, body) = call(&router, put_switch("{")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // JSON, sent as something else.
    let (status, body) = call(
        &router,
        signed()
            .method("PUT")
            .uri("/api/blocking/state")
            .header("content-type", "text/plain")
            .body(Body::from(r#"{"disabled": true}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");

    // And blocking is still on after all five, because a refusal changes nothing.
    let (_, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);
}

/// The route writes the pointer the rest of the server reads.
///
/// `main.rs` clones one `Arc<ArcSwap<Switch>>` into this state and into the pipeline, so a
/// write here is a change the query path finds. This holds the route to writing that pointer
/// rather than to answering as though it had. Found by review.
#[tokio::test]
async fn the_route_writes_the_switch_the_server_reads() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let shared = std::sync::Arc::clone(&state.switch);
    let router = crate::testing::router(state, crate::Door::Socket);
    assert_eq!(**shared.load(), tadoru_core::Switch::On);

    let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(**shared.load(), tadoru_core::Switch::OffUntilRestart);

    let (status, body) = call(&router, put_switch(r#"{"disabled": true, "seconds": 600}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(matches!(**shared.load(), tadoru_core::Switch::OffUntil(_)));

    let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(**shared.load(), tadoru_core::Switch::On);
}

/// A timed disable past its deadline reads as on, on the route and in the health line.
///
/// Nothing owns a timer, so the deadline passing is not an event anything acts on. Every read
/// compares against the clock, and this test sets a deadline in the past rather than waiting
/// for one. Found by review.
#[tokio::test]
async fn an_expired_timed_disable_reads_as_on() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let past = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("the process has been running for a second");
    state
        .switch
        .store(std::sync::Arc::new(tadoru_core::Switch::OffUntil(past)));
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(health.get("blocking_disabled").is_none(), "{health}");
}

/// Changing the switch needs a caller who may write, the same as the two blocklist routes
/// above it. Reading it takes any role, the same as `/api/blocking/sources`.
///
/// Three callers, because a test that only refuses a viewer passes on a route that refuses
/// everybody. The socket caller is the one with no credential at all, and the kernel's word is
/// what makes them an operator. Found by review.
#[tokio::test]
async fn changing_the_switch_needs_more_than_a_reader() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(status, StatusCode::OK, "a viewer reads the switch");
    assert_eq!(
        body, r#"{"state":"on","enabled":true,"in_force":"on"}"#,
        "and the refusal changed nothing"
    );

    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
    assert_eq!(status, StatusCode::OK, "an operator turns it off: {body}");

    // The account behind the token is a viewer on purpose. What the server accepts here is
    // the connection, so a pass that needed the token would be the wrong pass.
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let mut request = Request::builder()
        .method("PUT")
        .uri("/api/blocking/state")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"disabled": true}"#))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "the socket caller turns it off");
    assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);
}

/// The state names the switch, the setting and blocking in force, for each pair of the
/// switch and the setting. Blocking is in force where both say on. The setting false can only
/// come from a revision once the key reads, so this pair is built here by hand.
///
/// Breaks it: give `in_force` the switch alone, or drop `enabled` from the body.
#[test]
fn the_state_names_the_switch_the_setting_and_blocking_in_force() {
    let now = std::time::Instant::now();
    let until = tadoru_core::Switch::OffUntil(now + std::time::Duration::from_secs(600));
    for (switch, enabled, want) in [
        (
            tadoru_core::Switch::On,
            true,
            r#"{"state":"on","enabled":true,"in_force":"on"}"#,
        ),
        (
            tadoru_core::Switch::On,
            false,
            r#"{"state":"on","enabled":false,"in_force":"off"}"#,
        ),
        (
            until,
            true,
            r#"{"state":"off","remaining_seconds":600,"enabled":true,"in_force":"off"}"#,
        ),
        (
            tadoru_core::Switch::OffUntilRestart,
            false,
            r#"{"state":"off","enabled":false,"in_force":"off"}"#,
        ),
    ] {
        let body = serde_json::to_string(&blocking_state_of(switch, enabled, now)).unwrap();
        assert_eq!(body, want, "{switch:?}, enabled {enabled}");
    }
}

/// The field of the health is there while blocking is not in force: the switch off, or the
/// setting false. It is absent only where both say on.
///
/// Breaks it: test the switch alone for the field.
#[test]
fn the_health_field_is_there_while_blocking_is_not_in_force() {
    let now = std::time::Instant::now();
    let on = tadoru_core::Switch::On;
    let off = tadoru_core::Switch::OffUntilRestart;
    assert!(blocking_disabled_of(on, true, now).is_none());
    let by_setting = blocking_disabled_of(on, false, now).expect("the setting is false");
    assert_eq!(
        (by_setting.state, by_setting.enabled, by_setting.in_force),
        (BlockingSwitch::On, false, BlockingSwitch::Off),
        "the field says which state keeps blocking off"
    );
    let by_switch = blocking_disabled_of(off, true, now).expect("the switch is off");
    assert_eq!(
        (by_switch.state, by_switch.enabled, by_switch.in_force),
        (BlockingSwitch::Off, true, BlockingSwitch::Off)
    );
    assert!(blocking_disabled_of(off, false, now).is_some());
}

/// The health and the state route report the switch on and off alike with and without the
/// task of the lists. The field `blocking_disabled` does not depend on `blocking`, which is
/// there only with the task.
///
/// Breaks it: build `blocking_disabled` inside the field `blocking`, or only where it is there.
#[tokio::test]
async fn the_reports_of_the_switch_do_not_depend_on_the_task_of_the_lists() {
    for with_task in [false, true] {
        let (_dir, mut state, _manager, _token) = crate::testing::served();
        if with_task {
            state.blocking = Some(Blocking {
                held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
                    blocklist::Sources::empty(),
                )),
                records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
                    blocklist::record::Records::new(),
                )),
                refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                refresher: None,
            });
        }
        let router = crate::testing::router(state, crate::Door::Socket);
        let health = |body: &str| -> serde_json::Value { serde_json::from_str(body).unwrap() };

        let (status, body) = call(&router, get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);
        let on = health(&body);
        assert_eq!(on.get("blocking").is_some(), with_task, "{on}");
        assert!(
            on.get("blocking_disabled").is_none(),
            "task {with_task}: {on}"
        );
        let (_, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

        let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);

        let (_, body) = call(&router, get("/api/health")).await;
        let off = health(&body);
        assert_eq!(off.get("blocking").is_some(), with_task, "{off}");
        assert_eq!(
            off["blocking_disabled"].to_string(),
            r#"{"enabled":true,"in_force":"off","state":"off"}"#,
            "task {with_task}"
        );
    }
}

/// Each pair of the setting `enabled` of the running revision and the switch: what the state
/// route and the health give, with no task of the lists. An enable while the setting is false
/// answers `200` with `enabled: false` and `in_force: off`, and the health keeps the field.
///
/// Breaks it: read `enabled` from anything but the running revision, or build the field of the
/// health from the switch alone.
#[tokio::test]
async fn each_pair_of_the_setting_and_the_switch_reports_what_is_in_force() {
    for enabled in [true, false] {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let file = settings::blocking::Blocking::from_text(
            &format!("enabled = {enabled}\n"),
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        state.live.publish(settings::Snapshot::new(
            Revision::new(2),
            settings::Node::default(),
            settings::Server::default(),
            file,
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        ));
        assert!(state.blocking.is_none(), "no task of the lists");
        let router = crate::testing::router(state, crate::Door::Socket);
        let health = || async {
            let (status, body) = call(&router, get("/api/health")).await;
            assert_eq!(status, StatusCode::OK);
            let health: serde_json::Value = serde_json::from_str(&body).unwrap();
            health.get("blocking_disabled").map(ToString::to_string)
        };

        let (status, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(status, StatusCode::OK);
        let (on, field) = match enabled {
            true => (r#"{"state":"on","enabled":true,"in_force":"on"}"#, None),
            false => (
                r#"{"state":"on","enabled":false,"in_force":"off"}"#,
                Some(r#"{"enabled":false,"in_force":"off","state":"on"}"#),
            ),
        };
        assert_eq!(body, on, "enabled = {enabled}");
        assert_eq!(health().await.as_deref(), field, "enabled = {enabled}");

        let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            format!(r#"{{"state":"off","enabled":{enabled},"in_force":"off"}}"#)
        );
        assert_eq!(
            health().await,
            Some(format!(
                r#"{{"enabled":{enabled},"in_force":"off","state":"off"}}"#
            )),
            "enabled = {enabled}"
        );

        // The enable turns the switch on, and the setting decides what is in force.
        let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, on, "an enable, enabled = {enabled}");
        assert_eq!(health().await.as_deref(), field, "enabled = {enabled}");
    }
}

/// A timed disable that ended while the setting is false reads `state: on` and stays off in
/// force, on the route and in the health.
///
/// Breaks it: give `in_force` the switch alone.
#[tokio::test]
async fn a_timed_disable_that_ended_while_the_setting_is_false_stays_off_in_force() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let file = settings::blocking::Blocking::from_text(
        "enabled = false\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    state.live.publish(settings::Snapshot::new(
        Revision::new(2),
        settings::Node::default(),
        settings::Server::default(),
        file,
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    ));
    let past = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("the process has been running for a second");
    state
        .switch
        .store(std::sync::Arc::new(tadoru_core::Switch::OffUntil(past)));
    let router = crate::testing::router(state, crate::Door::Socket);

    let (_, body) = call(&router, get("/api/blocking/state")).await;
    assert_eq!(body, r#"{"state":"on","enabled":false,"in_force":"off"}"#);
    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["blocking_disabled"]["in_force"], "off", "{health}");
    assert_eq!(health["blocking_disabled"]["state"], "on", "{health}");
}

/// The health line says nothing about the switch while it is on, and says so once it is
/// off, the same fact `GET /api/blocking/state` gives a caller who asks it directly.
#[tokio::test]
async fn the_health_line_says_when_blocking_is_off() {
    let (_dir, router, _) = served();
    // The write is read rather than discarded. A version of this test threw the status away,
    // so a route that refused every disable still passed it. Found by review.
    let (status, body) = call(&router, put_switch(r#"{"disabled": true, "seconds": 600}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(&router, get("/api/health")).await;
    assert_eq!(status, StatusCode::OK);
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["blocking_disabled"]["state"], "off");
    let left = health["blocking_disabled"]["remaining_seconds"]
        .as_u64()
        .expect("a number of seconds left");
    assert!(left > 0 && left <= 600, "{health}");

    // The same fact the route gives a caller who asks about the switch directly.
    let (_, body) = call(&router, get("/api/blocking/state")).await;
    let direct: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(direct["state"], "off");

    // And the field goes away again, rather than staying with `state: "on"` inside it.
    let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(health.get("blocking_disabled").is_none(), "{health}");
}
