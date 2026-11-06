//! The settle of the setup token runs in the step of the change that it follows (ADR-336 point 8).

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt as _;

use super::gate;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// A request of the test's token to `uri`, with `body` as JSON where there is one.
fn asked(method: &str, uri: &str, body: Option<serde_json::Value>) -> Request<Body> {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    match body {
        Some(body) => request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap()
}

async fn status(router: axum::Router, request: Request<Body>) -> u16 {
    router.oneshot(request).await.unwrap().status().as_u16()
}

/// Wait up to five seconds for `done`.
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(ms(5)).await;
    }
}

/// The answer of a removal waits for the settle that follows it. With the gate of the settle
/// shut, no answer comes. Once it opens, the answer is 204 and the settle went through. Break:
/// the settle in a task of its own that the handler does not wait for. The answer then comes with
/// the gate shut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_of_a_removal_waits_for_the_settle() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let gate = gate::shut(&state.config.roots().state.path);
    let keeper = state.auth.account_named("keeper").unwrap().unwrap();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let uri = format!("/api/accounts/{}", keeper.id);
    let answer = tokio::spawn(status(router, asked("DELETE", &uri, None)));

    // The settle says that it waits at the gate, and only then is the answer judged.
    until("the settle reached the gate", || {
        gate.gate.reached.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(ms(100)).await;
    assert!(!answer.is_finished(), "the answer came before the settle");
    gate.gate.open();
    assert_eq!(answer.await.unwrap(), 204);
    assert_eq!(gate.gate.passed.load(Ordering::SeqCst), 1);
}

/// A change that the store refuses settles nothing, and one that it applies settles once. Break: a
/// settle after any answer of the store.
#[tokio::test]
async fn a_refused_change_settles_nothing() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let shut = gate::shut(&state.config.roots().state.path);
    let gate = &shut.gate;
    gate.open();
    let keeper = state.auth.account_named("keeper").unwrap().unwrap();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let uri = format!("/api/accounts/{}", keeper.id);

    let taken = asked("PATCH", &uri, Some(serde_json::json!({"name": "tester"})));
    assert_eq!(status(router.clone(), taken).await, 409);
    assert_eq!(gate.reached.load(Ordering::SeqCst), 0);

    let shown = asked(
        "PATCH",
        &uri,
        Some(serde_json::json!({"display": "Keeper"})),
    );
    assert_eq!(status(router, shown).await, 200);
    assert_eq!(gate.reached.load(Ordering::SeqCst), 1);
}

/// A client that goes away while its removal waits for the write lock does not skip the settle.
/// Another connection holds the write lock, as a `tadoru accounts` command does, so the removal
/// waits inside its step. The request is dropped there, the lock is given back, and the removal
/// and its settle both happen. Break: the settle back in the handler, after the wait for the step.
/// The dropped request then never settles.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_client_left_still_settles() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let root = state.config.roots().state.path.clone();
    let shut = gate::shut(&root);
    let gate = &shut.gate;
    gate.open();
    let keeper = state.auth.account_named("keeper").unwrap().unwrap();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let uri = format!("/api/accounts/{}", keeper.id);

    let held = state::auth::testing::hold_writes(&root).unwrap();
    let answer = tokio::spawn(status(router, asked("DELETE", &uri, None)));
    // The removal holds the lock of the store while it waits for the write lock. A read holds it
    // for a moment too, so the lock has to stay held for 100 ms in a row.
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        assert!(Instant::now() < deadline, "the removal never waited");
        if state::auth::testing::busy(&state.auth) {
            tokio::time::sleep(ms(100)).await;
            if state::auth::testing::busy(&state.auth) {
                break;
            }
        }
        tokio::time::sleep(ms(5)).await;
    }
    answer.abort();
    drop(held);

    until("the settle went through", || {
        gate.passed.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(state.auth.account_named("keeper").unwrap().is_none());
}
