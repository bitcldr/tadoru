//! `GET /api/logs` through the real router: the guard, the query, the page, the permits, the
//! cancel of a read and the registration of a page with the watch of its connection.
//! Each test names the break that it catches. Each wait has a bound.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use tower::ServiceExt as _;

use super::super::{Epoch, Level, NewLine, Ring, Writer};
use super::*;
use crate::Door;
use tadoru_core::Role;

/// The most that a wait of these tests takes, so a broken bound fails rather than hangs.
const AT_MOST: Duration = Duration::from_secs(10);

/// A server of the test with a caller of `role`, a ring of the epoch 7 that the route reads, and
/// its writer.
fn served(role: Role) -> (tempfile::TempDir, ApiState, String, Writer, Served) {
    let (dir, mut state, _manager, token) = crate::testing::served_as(role);
    let (writer, reader) = Ring::open(Epoch::new(7));
    let served = Served::new(reader);
    state.logs = Some(served.clone());
    (dir, state, token, writer, served)
}

/// Push a line of `text` at `level` and `at_ms` into the ring.
fn push(writer: &mut Writer, level: Level, at_ms: u64, text: &str) {
    writer.push(NewLine {
        at_ms: crate::unsigned::unsigned_millis(at_ms),
        level,
        target: Box::from("tadoru::test"),
        place: None,
        line: Arc::new(format!("{text}\n").into_bytes()),
    });
}

/// A request of `path` by `method`, with the bearer `token` where there is one, and a watch of
/// its connection where `watch` is one.
fn asked(method: Method, path: &str, token: Option<&str>, watch: Option<&Watch>) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request.body(Body::empty()).unwrap();
    if let Some(watch) = watch {
        request.extensions_mut().insert(watch.clone());
    }
    request
}

/// The status, the headers and the body of one request.
async fn call(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// The page of a `200`, as JSON.
fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// The texts of the lines of a page, in its order.
fn texts(page: &serde_json::Value) -> Vec<String> {
    page["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["line"].as_str().unwrap().to_owned())
        .collect()
}

/// Wait, within [`AT_MOST`], until `done` holds.
async fn until(done: impl Fn() -> bool) -> bool {
    crate::testing::within(AT_MOST, done).await
}

/// Two reads of an operator held at the gate after their snapshots, so both permits are taken,
/// and the tasks of their requests.
async fn two_held(
    router: &axum::Router,
    served: &Served,
    token: &str,
) -> (
    Arc<hooks::Gate>,
    Vec<tokio::task::JoinHandle<(StatusCode, axum::http::HeaderMap, String)>>,
) {
    let gate = served.hold_reads();
    let mut held = Vec::new();
    for _ in 0..2 {
        let router = router.clone();
        let request = asked(Method::GET, "/api/logs", Some(token), Some(&Watch::new()));
        held.push(tokio::spawn(async move { call(&router, request).await }));
    }
    assert!(
        until(|| gate.arrived() == 2).await,
        "the two reads did not reach the gate"
    );
    assert_eq!(served.permits_left(), 0);
    (gate, held)
}

/// The guard refuses before the route, on the socket and on a door, for `GET` and `HEAD`: no
/// credential `401`, a viewer `403` with the text of a read, also with a query that does not read
/// or a key given twice, and also while both permits are held. An operator gets the `400` of the
/// query. No refusal of the guard reads the ring. Breaks: no row (a `500`); a row of
/// the right to view the node (the viewer reads).
#[tokio::test]
async fn the_guard_refuses_before_the_route() {
    for door in [Door::Socket, Door::Api] {
        let (_dir, viewer_state, viewer, _writer, viewer_served) = served(Role::Viewer);
        let (_dir2, state, operator, _writer2, served) = served(Role::Operator);
        let viewers = crate::testing::router(viewer_state, door);
        let router = crate::testing::router(state, door);
        for method in [Method::GET, Method::HEAD] {
            for path in [
                "/api/logs",
                "/api/logs?limit=x",
                "/api/logs?level=warn&level=info",
            ] {
                let watch = Watch::new();
                let (status, _, _) =
                    call(&viewers, asked(method.clone(), path, None, Some(&watch))).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {method} {path}");
                let (status, _, body) = call(
                    &viewers,
                    asked(method.clone(), path, Some(&viewer), Some(&watch)),
                )
                .await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{door:?} {method} {path}");
                if method == Method::GET {
                    assert!(
                        body.contains("does not have the right `view` on `logs`"),
                        "{body}"
                    );
                }
            }
            for path in ["/api/logs?limit=x", "/api/logs?level=warn&level=info"] {
                let (status, _, _) = call(
                    &router,
                    asked(method.clone(), path, Some(&operator), Some(&Watch::new())),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{door:?} {method} {path}");
            }
        }
        assert_eq!(
            viewer_served.reads_made(),
            0,
            "a refusal of the guard read the ring"
        );
        assert_eq!(served.reads_made(), 0, "a bad query read the ring");
    }
    // With both permits held, a viewer is still 403, and not 429.
    let (_dir, state, viewer, _writer, served) = served(Role::Viewer);
    let router = crate::testing::router(state, Door::Api);
    let held = [
        Arc::clone(&served.reads).try_acquire_owned().unwrap(),
        Arc::clone(&served.reads).try_acquire_owned().unwrap(),
    ];
    let (status, _, _) = call(
        &router,
        asked(Method::GET, "/api/logs", Some(&viewer), Some(&Watch::new())),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    drop(held);
}

/// The socket's word proves nobody for the log: a request of the uid that owns
/// the socket with no credential is `401`. Break: the row with its socket field set.
#[tokio::test]
async fn the_socket_proves_nobody_for_the_log() {
    let (_dir, state, _token, _writer, served) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Socket);
    let mut request = asked(Method::GET, "/api/logs", None, Some(&Watch::new()));
    request
        .extensions_mut()
        .insert(crate::Local { uid: 0, pid: None });
    let (status, _, _) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(served.reads_made(), 0);
}

/// `source` and `text` reach the read through the route, percent-encoded too, with the level and
/// the cursors: a page and the page before it hold the matches alone. An empty value of each is no
/// filter, and a `text` given twice is the `400` of a parameter given twice. Breaks: `text` not
/// read, where the page holds four lines; `source` read as the exact target, where
/// `tadoru::doors::tls` is left out.
#[tokio::test]
async fn the_route_filters_by_source_and_text() {
    let (_dir, state, token, mut writer, _served) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Api);
    let watch = Watch::new();
    for (target, level, text) in [
        ("tadoru::doors", Level::Warn, "door 1 Refused a peer"),
        ("tadoru::doors::tls", Level::Warn, "door 2 refused a peer"),
        ("api", Level::Warn, "door 3 refused a peer"),
        ("tadoru::doors", Level::Info, "door 4 refused a peer"),
        ("tadoru::doors", Level::Warn, "door 5 serves"),
    ] {
        writer.push(NewLine {
            at_ms: crate::unsigned::unsigned_millis(1_000),
            level,
            target: Box::from(target),
            place: None,
            line: Arc::new(format!("{text}\n").into_bytes()),
        });
    }
    let page = |path: String| {
        let router = router.clone();
        let request = asked(Method::GET, &path, Some(&token), Some(&watch));
        async move {
            let (status, _, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            json(&body)
        }
    };
    let first =
        page("/api/logs?level=warn&source=tadoru::doors&text=REFUSED%20a&limit=1".into()).await;
    assert_eq!(texts(&first), ["door 2 refused a peer"]);
    let older = first["older"].as_str().unwrap().to_owned();
    let past = page(format!(
        "/api/logs?level=warn&source=tadoru%3A%3Adoors&text=refused+a&limit=1&before={older}"
    ))
    .await;
    assert_eq!(texts(&past), ["door 1 Refused a peer"]);
    assert!(past.get("older").is_none(), "{past}");
    let every = page("/api/logs?level=trace&source=&text=".into()).await;
    assert_eq!(texts(&every).len(), 5);
    let (status, _, body) = call(
        &router,
        asked(
            Method::GET,
            "/api/logs?text=a&text=b",
            Some(&token),
            Some(&watch),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("a parameter is given twice, or is not text"),
        "{body}"
    );
}

/// A page by level and by time, the pages of `before`, a poll with `after`, a cursor of another
/// run, and a cursor that left the ring, through the route. Breaks: the level read as the
/// loudest; `since` read as milliseconds; a page built from the asked anchor.
#[tokio::test]
async fn the_route_pages_the_ring() {
    let (_dir, state, token, mut writer, _served) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Api);
    let watch = Watch::new();
    push(&mut writer, Level::Info, 1_000, "an info at 1 s");
    push(&mut writer, Level::Warn, 2_000, "a warning at 2 s");
    push(&mut writer, Level::Error, 3_000, "an error at 3 s");
    push(&mut writer, Level::Debug, 4_000, "a debug at 4 s");

    let page = |path: &str| {
        let router = router.clone();
        let request = asked(Method::GET, path, Some(&token), Some(&watch));
        async move {
            let (status, headers, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(headers["content-type"], "application/json");
            json(&body)
        }
    };
    let newest = page("/api/logs").await;
    assert_eq!(
        texts(&newest),
        ["an error at 3 s", "a warning at 2 s", "an info at 1 s"]
    );
    let warn = page("/api/logs?level=warn").await;
    assert_eq!(texts(&warn), ["an error at 3 s", "a warning at 2 s"]);
    let all = page("/api/logs?level=trace&since=2&until=4").await;
    assert_eq!(texts(&all), ["an error at 3 s", "a warning at 2 s"]);

    let first = page("/api/logs?limit=1").await;
    assert_eq!(texts(&first), ["an error at 3 s"]);
    let older = first["older"].as_str().unwrap().to_owned();
    let past = page(&format!("/api/logs?before={older}&limit=1")).await;
    assert_eq!(texts(&past), ["a warning at 2 s"]);
    let newer = newest["newer"].as_str().unwrap().to_owned();
    push(&mut writer, Level::Error, 5_000, "an error at 5 s");
    let poll = page(&format!("/api/logs?after={newer}")).await;
    assert_eq!(texts(&poll), ["an error at 5 s"]);
    assert_eq!(poll["reset"], false);

    let other_run = format!("{:016x}-1", 8);
    let reset = page(&format!("/api/logs?after={other_run}")).await;
    assert_eq!(reset["reset"], true);
    assert_eq!(
        texts(&reset).first().map(String::as_str),
        Some("an error at 5 s")
    );

    for at in 0..Ring::LINES as u64 + 10 {
        push(
            &mut writer,
            Level::Info,
            6_000 + at,
            "a line that turns the ring",
        );
    }
    let gap = page(&format!("/api/logs?after={newer}&limit=1")).await;
    assert!(gap["gap"].as_u64().unwrap() > 0, "{gap}");
}

/// A ring whose writer ended in a panic says so through the route: `stopped`, and `lost` with
/// the lines of its backlog that it could not place, `writer_gone`. Breaks: a
/// page that leaves out `stopped`; a `lost` that leaves out `writer_gone`.
#[tokio::test]
async fn a_stopped_log_says_so() {
    let (_dir, state, token, writer, served) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Api);
    let held = served.reader.hold();
    let thread = std::thread::spawn(move || {
        let mut writer = writer;
        for at in 0..3 {
            push(
                &mut writer,
                Level::Error,
                at,
                "a line that waits in the backlog",
            );
        }
        #[allow(clippy::panic)]
        {
            panic!("a writer of a test that ends in a panic");
        }
    });
    assert!(thread.join().is_err());
    drop(held);
    let (status, _, body) = call(
        &router,
        asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page = json(&body);
    assert_eq!(page["stopped"], true, "{page}");
    assert_eq!(page["lost"], 3, "{page}");
}

/// Two reads held after their snapshots while the ring turns over twice: the copies that are alive
/// stay within two snapshots and the ring, and the ring took each line. Break: a snapshot that
/// copies every match.
#[tokio::test]
async fn two_snapshots_held_across_the_turn_of_the_ring() {
    let (_dir, state, token, mut writer, served) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Api);
    let long = "y".repeat(70_000);
    for at in 0..100 {
        push(&mut writer, Level::Info, at, &long);
    }
    let (gate, held) = two_held(&router, &served, &token).await;
    for at in 0..25_000 {
        push(&mut writer, Level::Info, 1_000 + at, &long);
    }
    // A snapshot holds at most 1 MiB and one line, so two hold at most 17 lines each, and the
    // ring holds 4 MiB. The copies of 70,000 octets are cuts of 64 KiB.
    let bound = 2 * 17 * (Ring::CUT + 64) + Ring::BYTES;
    // The two reads are still held at the gate as the copies are counted, so the count holds
    // their snapshots.
    assert_eq!(gate.arrived(), 2);
    assert_eq!(
        served.permits_left(),
        0,
        "a read left the gate before the count"
    );
    assert!(
        held.iter().all(|read| !read.is_finished()),
        "a read ended before the count"
    );
    assert!(
        served.reader.live() <= bound,
        "{} > {bound}",
        served.reader.live()
    );
    assert_eq!(served.reader.lost(), 0);
    gate.open();
    for read in held {
        assert_eq!(read.await.unwrap().0, StatusCode::OK);
    }
}

/// A third read is `429 logs-busy` with `Retry-After: 1` while two run, and the next read after
/// one of them ended is `200`. Break: the permit dropped before the page is built.
#[tokio::test]
async fn a_third_read_is_busy() {
    let (_dir, state, token, _writer, served) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Api);
    let (gate, held) = two_held(&router, &served, &token).await;
    let (status, headers, body) = call(
        &router,
        asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new())),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(headers["retry-after"], "1");
    assert!(body.contains("logs-busy"), "{body}");
    gate.open();
    for read in held {
        assert_eq!(read.await.unwrap().0, StatusCode::OK);
    }
    let (status, _, _) = call(
        &router,
        asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// The permit lives with the bytes of the page, which the watch of its connection holds: while the
/// body has sent its first chunk and not its last, the permit is held, and a chunk that the
/// transport keeps is a copy that holds no permit. The permit goes back when the body drops, or
/// with its last chunk. Breaks: a permit given back before the body ends; the bytes of the page
/// kept past the body.
#[tokio::test]
async fn the_permit_lives_with_the_bytes_of_the_page() {
    use http_body_util::BodyExt as _;
    let (_dir, state, token, mut writer, served) = served(Role::Operator);
    let line = "z".repeat(1_000);
    for at in 0..100 {
        push(&mut writer, Level::Error, at, &line);
    }
    let router = crate::testing::router(state, Door::Api);
    let request = || asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new()));
    let response = router.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let chunk = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(!chunk.is_empty());
    assert_eq!(
        served.permits_left(),
        Served::READS - 1,
        "the permit went back before the body ended"
    );
    drop(body);
    assert_eq!(
        served.permits_left(),
        Served::READS,
        "a kept chunk, or the dropped body, holds the permit"
    );
    drop(chunk);
    // Read whole, the body gives the permit back with its last chunk.
    let response = router.clone().oneshot(request()).await.unwrap();
    let mut body = response.into_body();
    while let Some(frame) = body.frame().await {
        frame.unwrap();
    }
    assert_eq!(served.permits_left(), Served::READS);
}

/// A read that is cancelled gives its permit back. With the one blocking thread of a runtime held
/// busy, a read queued behind it whose handler is dropped gives its permit back at once, and makes
/// no read when the thread is free. A read running at the gate whose handler is dropped keeps its
/// permit until the gate opens. A read whose task panics answers `500` that names the task and no
/// text of the panic, and its permit is back. Breaks: the permit left in the handoff at the end of
/// the handler; no abort of the task and a closure that reads with no permit, together. Each of
/// those two alone is covered by the other: the abort keeps a cancelled closure from running, and a
/// closure that runs finds no permit and reads nothing.
#[test]
fn cancelled_reads_give_their_permits_back() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (_dir, state, token, _writer, served) = served(Role::Operator);
        let router = crate::testing::router(state, Door::Api);

        // The read takes its permit and waits before it spawns its task. The guard proved the
        // caller on the blocking thread already, so the thread is free to be held now.
        let spawn = served.hold_spawn();
        let queued = tokio::spawn({
            let router = router.clone();
            let request = asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new()));
            async move { call(&router, request).await }
        });
        assert!(until(|| served.permits_left() == Served::READS - 1).await);
        // The one blocking thread, held, then the read spawns its task behind it.
        let (free, freed) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel::<()>();
        let busy = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            let _ = freed.recv_timeout(AT_MOST);
        });
        running.recv_timeout(AT_MOST).unwrap();
        let collect = served.hold_collect();
        spawn.notify_one();
        assert!(
            until(|| served.collecting()).await,
            "the read did not spawn its task"
        );
        queued.abort();
        assert!(
            until(|| served.permits_left() == Served::READS).await,
            "a queued read held its permit while the thread was busy"
        );
        free.send(()).unwrap();
        busy.await.unwrap();
        // The pool takes its queue in order, so the aborted closure was taken before this one.
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert_eq!(served.reads_made(), 0, "a cancelled read read the ring");

        // A read that runs, at the gate.
        collect.notify_waiters();
        served.clear_spawn_and_collect_holds();
        let gate = served.hold_reads();
        let running = tokio::spawn({
            let router = router.clone();
            let request = asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new()));
            async move { call(&router, request).await }
        });
        assert!(until(|| gate.arrived() == 1).await);
        running.abort();
        let _ = running.await;
        assert_eq!(
            served.permits_left(),
            Served::READS - 1,
            "a running read keeps its permit"
        );
        gate.open();
        assert!(until(|| served.permits_left() == Served::READS).await);

        // A read whose task panics.
        served.panic_next();
        let (status, _, body) = call(
            &router,
            asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new())),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(
            body.contains("the task") && body.contains("panicked"),
            "{body}"
        );
        assert!(!body.contains("hunter2"), "{body}");
        assert!(until(|| served.permits_left() == Served::READS).await);
    });
}

/// A page is registered with the watch of its connection as it is built, before the handler
/// takes it: with the handler held after its blocking task, the watch already
/// has the page, with its deadline. Break: the page registered by the handler after the task.
#[tokio::test]
async fn a_page_is_watched_from_when_it_is_built() {
    let (_dir, state, token, mut writer, served) = served(Role::Operator);
    push(&mut writer, Level::Error, 1, "a line of a page");
    let router = crate::testing::router(state, Door::Api);
    let hold = served.hold_collect();
    let watch = Watch::new();
    let started = tokio::time::Instant::now();
    let reading = tokio::spawn({
        let request = asked(Method::GET, "/api/logs", Some(&token), Some(&watch));
        async move { call(&router, request).await }
    });
    assert!(
        until(|| watch.due().is_some()).await,
        "the page was not registered while the handler waited"
    );
    assert!(!reading.is_finished());
    let due = watch.due().unwrap();
    let (earliest, latest) = (
        started + super::super::watch::DELIVERY,
        tokio::time::Instant::now() + super::super::watch::DELIVERY,
    );
    assert!(
        earliest <= due && due <= latest,
        "the deadline is not 30 s from the build"
    );
    hold.notify_one();
    let (status, _, _) = tokio::time::timeout(AT_MOST, reading)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(
        until(|| watch.due().is_none()).await,
        "the page that went out is still watched"
    );
}

/// A bad query is refused before the permit: with both permits held, an
/// operator gets `400` for a value that does not read and for a key given twice, with no part of
/// the value in the problem, and a good query gets `429`. The detail of a value that does not read
/// is the whole text of its refusal. Breaks: the decode after the permit, or the refusal written as
/// its debug form.
#[tokio::test]
async fn a_bad_query_is_refused_before_the_permit() {
    let (_dir, state, token, _writer, served) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Api);
    let (gate, held) = two_held(&router, &served, &token).await;
    for (path, detail) in [
        (
            "/api/logs?limit=hunter2",
            "limit: write a number of lines from 1 to 1000",
        ),
        (
            "/api/logs?since=hunter2",
            "since: write the seconds since 1970, in decimal digits",
        ),
        (
            "/api/logs?after=hunter2",
            "after: this is not a cursor of the log",
        ),
        (
            "/api/logs?level=info&level=hunter2",
            "a parameter is given twice, or is not text",
        ),
    ] {
        let (status, _, body) = call(
            &router,
            asked(Method::GET, path, Some(&token), Some(&Watch::new())),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert!(!body.contains("hunter2"), "{path}: {body}");
        assert_eq!(json(&body)["detail"], detail, "{path}: {body}");
    }
    let (status, headers, _) = call(
        &router,
        asked(
            Method::GET,
            "/api/logs?level=warn",
            Some(&token),
            Some(&Watch::new()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers["retry-after"], "1");
    gate.open();
    for read in held {
        assert_eq!(read.await.unwrap().0, StatusCode::OK);
    }
}

/// A server with no ring, and a connection with no watch, are `503 logs-unavailable`. Break: a
/// page served with no watch.
#[tokio::test]
async fn no_ring_and_no_watch_are_unavailable() {
    let (_dir, mut state, token, _writer, served) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), Door::Api);
    let (status, _, body) =
        call(&router, asked(Method::GET, "/api/logs", Some(&token), None)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("logs-unavailable"), "{body}");
    assert_eq!(served.reads_made(), 0);
    state.logs = None;
    let router = crate::testing::router(state, Door::Api);
    let (status, _, body) = call(
        &router,
        asked(Method::GET, "/api/logs", Some(&token), Some(&Watch::new())),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("logs-unavailable"), "{body}");
}

/// A change keeps its refusal text, and a read of the log has its own: a viewer's `PATCH` of a
/// setting names the right to change the resolver, and a viewer's read of the log the right to view
/// the log. Break: one text for both.
#[tokio::test]
async fn a_change_keeps_its_refusal_text() {
    let (_dir, state, viewer, _writer, _served) = served(Role::Viewer);
    let router = crate::testing::router(state, Door::Api);
    let mut change = asked(Method::PATCH, "/api/server", Some(&viewer), None);
    change
        .headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    *change.body_mut() = Body::from(r#"{"cache_size":100}"#);
    let (status, _, body) = call(&router, change).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("the right `modify` on `resolver`"), "{body}");
    let (status, _, body) = call(
        &router,
        asked(Method::GET, "/api/logs", Some(&viewer), Some(&Watch::new())),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("does not have the right `view` on `logs`"),
        "{body}"
    );
    assert!(!body.contains("changing the configuration"), "{body}");
}

/// The handler proves its caller again, apart from the guard: through a router
/// of the route alone, with no guard, a request with no credential is `401` and a viewer is `403`
/// with the text of a read, and neither reads the ring. An operator reads. Break: no check in the
/// handler.
#[tokio::test]
async fn the_handler_proves_its_caller_again() {
    for (role, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(Role::Viewer), StatusCode::FORBIDDEN),
        (Some(Role::Operator), StatusCode::OK),
    ] {
        let (_dir, state, token, _writer, served) = served(role.unwrap_or(Role::Operator));
        let unguarded = axum::Router::new()
            .route("/api/logs", axum::routing::get(logs))
            .with_state(state);
        let token = role.map(|_| token);
        let mut request = asked(
            Method::GET,
            "/api/logs",
            token.as_deref(),
            Some(&Watch::new()),
        );
        request.extensions_mut().insert(Door::Socket);
        let (status, _, body) = call(&unguarded, request).await;
        assert_eq!(status, expected, "{role:?}: {body}");
        if role == Some(Role::Viewer) {
            assert!(
                body.contains("does not have the right `view` on `logs`"),
                "{body}"
            );
        }
        let reads = usize::from(expected == StatusCode::OK);
        assert_eq!(served.reads_made(), reads, "{role:?}");
    }
}

/// The answers `401` and `403` of the route in the OpenAPI document are those of the guard, which
/// come before the body, and say nothing of the handler. Break: a text of the
/// route that the guard does not know as its own.
#[test]
fn the_refusals_of_the_guard_are_described_as_the_guard_s() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let answers = &document["paths"]["/api/logs"]["get"]["responses"];
    for status in ["401", "403"] {
        let said = answers[status]["description"].as_str().unwrap();
        assert!(said.contains("the guard answers that"), "{status}: {said}");
        assert!(!said.contains("comes from the handler"), "{status}: {said}");
    }
}
