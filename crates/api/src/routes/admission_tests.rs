//! The admission of the routes of the log: a flow that waits for its ids, and the places of the
//! reads that scan, which both top routes take.

#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use tadoru_core::Role;

use super::tests::log_answers;
use crate::routes::tests::{LOG_OUTER, call, get, settled, with_unplaced_log};

/// A flow that the start published, and that waits for its ids while a backup holds its tree:
/// each of the six routes of the log answers 503 `query-log-starting` and does not wait, and the
/// health says `opening`. Once the backup lets go, the routes answer. Break: answer a flow with
/// no ids as a log that is off, and the routes answer `unavailable`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_routes_answer_starting_while_a_published_flow_waits_for_its_ids() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let mut running = with_unplaced_log(&mut state);
    let root = tempfile::tempdir().unwrap();
    let held = Arc::new(AtomicBool::new(true));
    query_log::testing::place_on_disk_held(
        &mut running.placer,
        root.path(),
        query_log::Privacy::STORE_ALL,
        Arc::clone(&held),
    );
    let began = std::time::Instant::now();
    while running.store.reports().1.is_none() {
        assert!(began.elapsed() < LOG_OUTER, "the start published no flow");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let router = crate::testing::router(state, crate::Door::Socket);
    for (status, kind) in log_answers(&router).await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{kind}");
        assert_eq!(kind, "/problems/query-log-starting");
    }
    assert_eq!(
        running.store.reports().0.lifecycle,
        query_log::Lifecycle::Opening
    );
    held.store(false, Ordering::Release);
    assert_eq!(settled(&running.store).await, query_log::Lifecycle::Ready);
    drop((running, writer));
}

/// The two top routes take the places of the reads that scan, and keep them while their reads
/// run on held jobs: a third read of a top list waits [`crate::SCANNING_WAIT`] and answers 429
/// `busy` with `Retry-After: 1`. A caller that goes away keeps its place until its read ends.
/// Once the jobs go on, the place comes back. Break: let `top` take no place, and the third read
/// answers.
#[cfg(debug_assertions)]
#[tokio::test]
async fn both_top_routes_hold_their_places_while_they_read() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let store = state.queries.clone().expect("a query log");
    let scanning = Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    let gate = Arc::new(query_log::testing::hold_reads(&store));
    let read = |path: &'static str| {
        let router = router.clone();
        tokio::spawn(async move { call(&router, get(path)).await })
    };
    let top = read("/api/stats/top?kind=domains");
    let blocked = read("/api/stats/top-blocked");
    let reached = tokio::task::spawn_blocking({
        let gate = Arc::clone(&gate);
        move || gate.until_held(2, LOG_OUTER)
    });
    assert!(
        reached.await.unwrap(),
        "the two reads did not reach their hold"
    );
    assert_eq!(scanning.available_permits(), 0, "a top read took no place");

    top.abort();
    assert!(top.await.unwrap_err().is_cancelled());
    assert_eq!(
        scanning.available_permits(),
        0,
        "a caller that left freed its place"
    );
    let began = tokio::time::Instant::now();
    let third = tower::ServiceExt::oneshot(router.clone(), get("/api/stats/top?kind=clients"));
    let answer = tokio::time::timeout(LOG_OUTER, third)
        .await
        .expect("the third read answers within its wait")
        .unwrap();
    assert!(
        began.elapsed() >= crate::SCANNING_WAIT,
        "{:?}",
        began.elapsed()
    );
    assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer.headers()[axum::http::header::RETRY_AFTER], "1");

    drop(gate);
    let (status, body) = tokio::time::timeout(LOG_OUTER, blocked)
        .await
        .expect("the read answers")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let deadline = tokio::time::Instant::now() + LOG_OUTER;
    while scanning.available_permits() < crate::SCANNING_AT_ONCE {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the place never came back"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop(writer);
}

/// The body of a page of 1,000 long rows is never whole in memory: a client that takes each
/// frame and drops it before the next sees at most two chunks of the page alive at once, through
/// the route and its delivery. Break: collect the chunks of the page in the handler first, and
/// every chunk of it is alive at once.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_page_is_never_whole_in_memory() {
    use http_body_util::BodyExt as _;
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let (_log, running) = crate::testing::filled_log().await;
    state.queries = Some(running.store.clone());
    state.query_log = Some(running.log.clone());
    let router = crate::testing::router(state, crate::Door::Socket);
    let answer = tower::ServiceExt::oneshot(router, get("/api/queries?limit=1000"))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let mut body = answer.into_body();
    let mut taken = 0;
    while let Some(frame) = body.frame().await {
        taken += frame.unwrap().into_data().unwrap().len();
    }
    assert!(
        taken > 8 * query_log::CHUNK_BYTES,
        "a page of {taken} octets"
    );
    let most = query_log::testing::most_chunks_at_once();
    // At least one: the cuts of the page ran on this thread, so the count saw them.
    assert!(
        (1..=2).contains(&most),
        "{most} chunks of the page alive at once"
    );
    drop((running, writer));
}
