use std::sync::atomic::Ordering;
use std::sync::mpsc;

use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt as _;

use super::*;

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// A thread that holds the lock of a store, as a write that waits for the disk does, until
/// [`Holding::let_go`]. A test that panics drops the sender, so the thread ends too.
#[cfg(debug_assertions)]
struct Holding {
    release: mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

/// Hold the lock of `store`, and return once it is held.
#[cfg(debug_assertions)]
fn holding(store: &Arc<AuthStore>) -> Holding {
    let store = Arc::clone(store);
    let (held, is_held) = mpsc::channel();
    let (release, wait) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        let _held = state::auth::testing::hold(&store);
        held.send(()).unwrap();
        let _ = wait.recv();
    });
    is_held.recv().unwrap();
    Holding { release, thread }
}

#[cfg(debug_assertions)]
impl Holding {
    fn let_go(self) {
        drop(self.release);
        self.thread.join().unwrap();
    }
}

/// Wait up to five seconds for `done`.
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(ms(5)).await;
    }
}

fn started(state: &ApiState) -> usize {
    state.auth_reads.started.load(Ordering::SeqCst)
}

/// Assert that `answer` is the 503 of a read whose budget ran out while it was `waiting`.
fn assert_late<T: std::fmt::Debug>(answer: Result<Result<T, StoreError>, Problem>, waiting: &str) {
    let problem = answer.unwrap_err();
    assert_eq!(
        (problem.status, problem.kind.as_str()),
        (503, "/problems/accounts-busy"),
        "{problem:?}"
    );
    assert!(problem.detail.contains(waiting), "{}", problem.detail);
}

/// Two places, both taken by reads that the store holds. Their requests answer 503 at the end of
/// the budget, and the reads go on and keep their places. A second wave then finds no place: it
/// starts no read, and answers 503 waiting for a place. The places come back when the store lets
/// go. Break: the future of the request owns the place, so it goes back at the end of the wait.
/// The second wave then starts five more reads.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_wave_finds_no_place() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(Reads::new(2, ms(200)));
    let held = holding(&state.auth);
    let wave = |state: &ApiState, size: usize| {
        (0..size)
            .map(|_| {
                let state = state.clone();
                tokio::spawn(async move { read(&state, |store| store.tokens()).await })
            })
            .collect::<Vec<_>>()
    };

    let first = wave(&state, 2);
    until("two reads started", || started(&state) == 2).await;
    for task in first {
        assert_late(task.await.unwrap(), "still reading");
    }
    assert_eq!(state.auth_reads.free(), 0);

    for task in wave(&state, 5) {
        assert_late(task.await.unwrap(), "waiting for a place");
    }
    assert_eq!(started(&state), 2);

    held.let_go();
    until("the places came back", || state.auth_reads.free() == 2).await;
    assert_eq!(started(&state), 2);
}

/// A read that waits for a blocking thread when its budget runs out gives its place back at
/// once, and never runs. Break: the closure takes the place when it is submitted, not when it
/// starts. The place then stays with the read that waits for a thread.
#[test]
fn a_read_that_has_not_started_gives_its_place_back() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(Reads::new(2, ms(200)));
    let (busy, is_busy) = mpsc::channel();
    let (free, wait) = mpsc::channel::<()>();
    runtime.spawn_blocking(move || {
        busy.send(()).unwrap();
        let _ = wait.recv();
    });
    is_busy.recv().unwrap();

    let answer = runtime.block_on(read(&state, |store| store.tokens()));
    assert_late(answer, "waiting for a thread");
    assert_eq!(state.auth_reads.free(), 2);

    drop(free);
    runtime.block_on(async { tokio::time::sleep(ms(300)).await });
    assert_eq!(started(&state), 0);
    assert_eq!(state.auth_reads.free(), 2);
}

/// A read that panics answers 500 `storage`, and its place comes back. Break: a panic of the read
/// goes on as a panic of the request (`std::panic::resume_unwind`).
#[tokio::test]
async fn a_read_that_panics_is_500_and_gives_its_place_back() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let answer = read(&state, |_store| -> Result<(), StoreError> {
        panic!("a read that panics")
    })
    .await;
    let problem = answer.unwrap_err();
    assert_eq!(
        (problem.status, problem.kind.as_str()),
        (500, "/problems/storage")
    );
    assert_eq!(state.auth_reads.free(), Reads::AT_ONCE);
}

/// The status, the type and the detail of one request.
async fn sent(router: &axum::Router, request: Request<Body>) -> (u16, String, String) {
    let answer = tokio::time::timeout(Duration::from_secs(2), router.clone().oneshot(request))
        .await
        .expect("an answer within 2 seconds, while the store is held")
        .unwrap();
    let status = answer.status().as_u16();
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (
        status,
        body["type"].as_str().unwrap_or_default().to_string(),
        body["detail"].as_str().unwrap_or_default().to_string(),
    )
}

fn json(method: &str, uri: &str, body: &serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// The open routes that read the store answer 503 `accounts-busy` while it is held, within the
/// budget: the state of setup, the first check of a setup token, and the account of a login.
/// Break: the old `spawn_blocking` with no budget for each. The request then waits for the store,
/// and gets no answer within 2 seconds.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_open_routes_answer_accounts_busy_while_the_store_is_held() {
    let (_dir, mut state, _manager, token) = crate::testing::fresh();
    state.auth_reads = Arc::new(Reads::new(Reads::AT_ONCE, ms(200)));
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let held = holding(&state.auth);
    let asked = [
        Request::builder()
            .uri("/api/setup")
            .body(Body::empty())
            .unwrap(),
        json(
            "POST",
            "/api/setup",
            &serde_json::json!({
                "token": token.expose(),
                "user": "alice",
                "password": "a long enough passphrase",
            }),
        ),
        json(
            "POST",
            "/api/session",
            &serde_json::json!({"user": "alice", "password": "a long enough passphrase"}),
        ),
    ];
    for request in asked {
        let what = format!("{} {}", request.method(), request.uri());
        let (status, kind, detail) = sent(&router, request).await;
        assert_eq!(
            (status, kind.as_str()),
            (503, "/problems/accounts-busy"),
            "{what}: {detail}"
        );
    }
    held.let_go();
    // The places come back, and the store answers again.
    until("the places came back", || {
        state.auth_reads.free() == Reads::AT_ONCE
    })
    .await;
    let (status, _, detail) = sent(
        &router,
        Request::builder()
            .uri("/api/setup")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, 200, "{detail}");
}

/// Each route of the accounts and of the tokens reads the store through the places, once in the
/// handler. The proofs of the caller are not counted yet: they still read on the request thread.
/// Break: a handler that reads `state.auth` itself, such as `state.auth.accounts()`. Its count is
/// then 0.
#[tokio::test]
async fn each_account_route_reads_through_the_bound() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let with = |method: &str, uri: &str, body: Option<serde_json::Value>| {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", &bearer);
        match body {
            Some(body) => request
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap()
    };
    let cases = [
        (with("GET", "/api/accounts", None), 200, 1),
        (with("GET", "/api/accounts/history", None), 200, 1),
        (with("GET", "/api/tokens", None), 200, 1),
        (with("DELETE", "/api/tokens/nosuchtoken", None), 404, 1),
        (
            with(
                "PATCH",
                "/api/accounts/nosuchaccount",
                Some(serde_json::json!({"display": "X"})),
            ),
            404,
            1,
        ),
        (with("DELETE", "/api/accounts/nosuchaccount", None), 404, 1),
        (
            with(
                "PUT",
                "/api/accounts/nosuchaccount/password",
                Some(serde_json::json!({"password": "a long enough passphrase"})),
            ),
            404,
            1,
        ),
        (with("GET", "/api/setup", None), 200, 1),
        (
            json(
                "POST",
                "/api/setup",
                &serde_json::json!({
                    "token": crate::testing::TOKEN,
                    "user": "alice",
                    "password": "a long enough passphrase",
                }),
            ),
            401,
            1,
        ),
        (
            json(
                "POST",
                "/api/session",
                &serde_json::json!({"user": "tester", "password": "not the password at all"}),
            ),
            401,
            1,
        ),
    ];
    for (request, status, reads) in cases {
        let what = format!("{} {}", request.method(), request.uri());
        let before = started(&state);
        let (answered, _, detail) = sent(&router, request).await;
        assert_eq!(
            (answered, started(&state) - before),
            (status, reads),
            "{what}: {detail}"
        );
    }
}
