//! The settle of the setup token runs in the step of the change that it follows.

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

/// A client that goes away before its removal is done does not skip the settle. The runtime has one
/// thread for blocking work, and the test keeps it, so the step of the removal waits for that thread
/// and holds nothing that another test needs. The request is dropped there, the thread comes free,
/// and the removal and its settle both happen. Break: the settle back in the handler, after the wait
/// for the step. The dropped request then never settles.
#[test]
fn a_change_whose_client_left_still_settles() {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().max_blocking_threads(1).build();
    runtime.unwrap().block_on(client_leaves());
}

async fn client_leaves() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    // The reads of the request need no thread for blocking work then.
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    let root = state.config.roots().state.path.clone();
    let shut = gate::shut(&root);
    let gate = &shut.gate;
    gate.open();
    let keeper = state.auth.account_named("keeper").unwrap().unwrap();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let uri = format!("/api/accounts/{}", keeper.id);

    let (free, freed) = std::sync::mpsc::channel::<()>();
    let kept = tokio::task::spawn_blocking(move || {
        let _ = freed.recv_timeout(Duration::from_secs(10));
    });
    let answer = tokio::spawn(status(router, asked("DELETE", &uri, None)));
    // Nothing but the step makes the request wait, so after these turns the step is asked for.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    let reads = &state.auth_reads.started;
    assert!(reads.load(Ordering::SeqCst) > 0, "the request did not run");
    assert!(!answer.is_finished(), "the removal did not wait");
    assert!(state.auth.account_named("keeper").unwrap().is_some());
    answer.abort();
    assert!(answer.await.unwrap_err().is_cancelled());
    drop(free);
    kept.await.unwrap();

    until("the settle went through", || {
        gate.passed.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(state.auth.account_named("keeper").unwrap().is_none());
}
