use std::sync::atomic::Ordering;
use std::sync::mpsc;
use tadoru_core::UnixSeconds;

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
#[cfg(debug_assertions)]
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

/// Each route of the accounts and of the tokens reads the store through the places: the token and
/// the account in the guard, the same two in the proof of the handler, then once more in the
/// handler. An open route reads once. Break: a handler that reads `state.auth` itself, such as
/// `state.auth.accounts()`. Its count is then one less.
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
        (with("GET", "/api/accounts", None), 200, 5),
        (with("GET", "/api/accounts/history", None), 200, 5),
        (with("GET", "/api/tokens", None), 200, 5),
        (with("DELETE", "/api/tokens/nosuchtoken", None), 404, 5),
        (
            with(
                "PATCH",
                "/api/accounts/nosuchaccount",
                Some(serde_json::json!({"display": "X"})),
            ),
            404,
            5,
        ),
        (with("DELETE", "/api/accounts/nosuchaccount", None), 404, 5),
        (
            with(
                "PUT",
                "/api/accounts/nosuchaccount/password",
                Some(serde_json::json!({"password": "a long enough passphrase"})),
            ),
            404,
            5,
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

/// Two reads in one budget of 1 second: the first waits 700 ms for a held store and gets its
/// answer, and the second, on a store held again, answers 503 with what was left. Break: each read
/// takes a whole budget. The second then waits the whole second.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_budget_is_shared_by_the_reads_of_a_request() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let request = async {
        let held = holding(&state.auth);
        let letting = std::thread::spawn(move || {
            std::thread::sleep(ms(700));
            held.let_go();
        });
        let first = read(&state, |store| store.tokens()).await;
        letting.join().unwrap();
        assert!(matches!(first, Ok(Ok(_))), "{first:?}");

        let held = holding(&state.auth);
        let since = Instant::now();
        let second = read(&state, |store| store.tokens()).await;
        let waited = since.elapsed();
        held.let_go();
        assert_late(second, "still reading");
        assert!(waited < ms(600), "the second read waited {waited:?}");
    };
    with_budget(Duration::from_secs(1), request).await;
}

/// The token of the test with another secret, which proves nobody.
fn wrong_token() -> String {
    let (id, secret) = crate::testing::TOKEN.split_once('.').unwrap();
    let flipped = if secret.ends_with('f') { "e" } else { "f" };
    format!("{id}.{}{flipped}", &secret[..secret.len() - 1])
}

fn headers(pairs: &[(&str, &str)]) -> axum::http::HeaderMap {
    let mut headers = axum::http::HeaderMap::new();
    for (name, value) in pairs {
        headers.append(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            axum::http::HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

/// A session of `tester` that ends at `ends`, and the value of its cookie.
fn session_of_tester(state: &ApiState, ends: i64) -> String {
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let (presented, whole) = tadoru_core::Presented::generate();
    let row = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: tester.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: UnixSeconds::new(900),
        expires_at: UnixSeconds::new(ends),
    };
    assert!(
        state
            .auth
            .start_session(
                &row,
                &state.auth.account(&row.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
    whole.expose().to_string()
}

/// The `Cookie` value of `session` on the socket, where the proofs below read it with no client.
fn on_the_socket(session: &str) -> String {
    format!(
        "{}={session}",
        crate::auth::cookie_name(crate::Door::Socket)
    )
}

/// The proof reads the clock after the read of the session. A session that ends at 1000 is read
/// while the clock says 999, and the clock moves to 1000 while the read waits: 401. With the
/// clock left at 999 it proves the caller, and read at 1000 with no wait it is refused. The refusal
/// is the verdict of the session, which counts a failure. Break: the clock read before the read of
/// the session. The check after the read of the account still refuses, and counts nothing.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_ends_while_its_read_waits_is_refused() {
    use std::sync::atomic::AtomicI64;
    let (_dir, state, _manager, _token) = crate::testing::served();
    let cookie = on_the_socket(&session_of_tester(&state, 1000));
    let asked = headers(&[("cookie", &cookie)]);
    let clock = Arc::new(AtomicI64::new(999));
    let proving = |state: &ApiState| {
        let (state, asked, clock) = (state.clone(), asked.clone(), Arc::clone(&clock));
        tokio::spawn(async move {
            crate::auth::prove(
                &state,
                &asked,
                None,
                move || clock.load(Ordering::SeqCst),
                crate::auth::Changes::No,
            )
            .await
            .map(|proven| proven.whole().name)
        })
    };

    assert_eq!(proving(&state).await.unwrap().unwrap(), "tester");

    let held = holding(&state.auth);
    let before = started(&state);
    let waiting = proving(&state);
    until("the read of the session started", || {
        started(&state) > before
    })
    .await;
    clock.store(1000, Ordering::SeqCst);
    held.let_go();
    let refused = waiting.await.unwrap().unwrap_err();
    assert_eq!(refused.status, 401, "{refused:?}");
    // Refused at the verdict of the session, which counts a failure, and not only by the check
    // after the read of the account, which counts none.
    let id = cookie
        .split_once('=')
        .and_then(|(_, value)| value.split_once('.'))
        .map(|(id, _)| id)
        .unwrap();
    assert_eq!(state.attempts.count_of_id(id), (1, 0));

    assert_eq!(proving(&state).await.unwrap().unwrap_err().status, 401);
}

/// A wrong secret is refused before the rights of the account are read, and so is a change by a session
/// without its forgery token. With the table of the members of the groups broken, those two answer 401 and 403, and a
/// good token, or a session with its token, answers 500. Breaks: the rights read before the
/// verdict of the token; the same for the session.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_refusal_of_the_credential_never_reads_the_rights() {
    let (dir, state, _manager, _token) = crate::testing::served();
    let cookie = on_the_socket(&session_of_tester(&state, 2000));
    state::auth::testing::break_table(&dir.path().join("state"), "group_members").unwrap();
    let proved = |asked: axum::http::HeaderMap, changes| {
        let state = state.clone();
        async move {
            crate::auth::prove(&state, &asked, None, || 1000, changes)
                .await
                .map(|_| ())
                .unwrap_err()
                .status
        }
    };
    let bearer = |token: &str| headers(&[("authorization", &format!("Bearer {token}"))]);
    use crate::auth::Changes;
    assert_eq!(proved(bearer(&wrong_token()), Changes::No).await, 401);
    assert_eq!(
        proved(bearer(crate::testing::TOKEN), Changes::No).await,
        500
    );
    assert_eq!(
        proved(headers(&[("cookie", &cookie)]), Changes::Yes).await,
        403
    );
    let with_token = headers(&[
        ("cookie", &cookie),
        (crate::auth::CSRF_HEADER, "the-forgery-token"),
    ]);
    assert_eq!(proved(with_token, Changes::Yes).await, 500);
}

/// A wrong token whose read runs out of the budget answers 503, and counts no failure on its
/// identifier. Break: the attempt reserved and counted as a failure on the 503.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_that_waited_counts_no_failure() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(Reads::new(Reads::AT_ONCE, ms(200)));
    let wrong = wrong_token();
    let asked = headers(&[("authorization", &format!("Bearer {wrong}"))]);
    let held = holding(&state.auth);
    let answer = crate::auth::prove(&state, &asked, None, || 1000, crate::auth::Changes::No).await;
    held.let_go();
    let problem = answer.map(|_| ()).unwrap_err();
    assert_eq!(
        (problem.status, problem.kind.as_str()),
        (503, "/problems/accounts-busy")
    );
    let (id, _) = wrong.split_once('.').unwrap();
    assert_eq!(state.attempts.count_of_id(id), (0, 0));
    // The control: the same token with the store free counts one failure.
    let refused = crate::auth::prove(&state, &asked, None, || 1000, crate::auth::Changes::No).await;
    assert_eq!(refused.map(|_| ()).unwrap_err().status, 401);
    assert_eq!(state.attempts.count_of_id(id), (1, 0));
}

/// Sixteen proofs of one token at once, all waiting for a held store, all prove the caller once
/// the store answers: no reservation of the attempt waits for the store, so none is refused as a
/// try in flight. Break: the attempt reserved before the read, as `allow` there. Past the 10 of
/// the identifier, the proofs then answer 429 `too-many-in-flight`.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_proofs_of_one_token_at_once_are_not_refused() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let asked = headers(&[(
        "authorization",
        &format!("Bearer {}", crate::testing::TOKEN),
    )]);
    let held = holding(&state.auth);
    let proofs: Vec<_> = (0..16)
        .map(|_| {
            let (state, asked) = (state.clone(), asked.clone());
            tokio::spawn(async move {
                crate::auth::prove(&state, &asked, None, || 1000, crate::auth::Changes::No)
                    .await
                    .map(|proven| proven.whole().name)
            })
        })
        .collect();
    until("the sixteen reads hold their places", || {
        state.auth_reads.free() == 0
    })
    .await;
    held.let_go();
    for proof in proofs {
        assert_eq!(proof.await.unwrap().unwrap(), "tester");
    }
}

/// A credential past its limit is refused before its read: ten failures of a wrong token, and the
/// eleventh try answers 429 with no read of the store. Break: no check before the read. The try is
/// then read, and refused after it.
#[tokio::test]
async fn a_credential_past_its_limit_costs_no_read() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let asked = headers(&[("authorization", &format!("Bearer {}", wrong_token()))]);
    let prove = || crate::auth::prove(&state, &asked, None, || 1000, crate::auth::Changes::No);
    for _ in 0..10 {
        assert_eq!(prove().await.map(|_| ()).unwrap_err().status, 401);
    }
    let before = started(&state);
    assert_eq!(prove().await.map(|_| ()).unwrap_err().status, 429);
    assert_eq!(started(&state), before);
}

/// While the store is held, `GET /api/health` on a TCP door with no credential says that the
/// server lives, and with a cookie it answers 503 `accounts-busy` and leaves the cookie alone. The
/// socket gives its whole report, with no read. Break: the cookie cleared on any refusal.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_answers_by_door_in_a_stall() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(Reads::new(Reads::AT_ONCE, ms(200)));
    let session = session_of_tester(&state, i64::MAX);
    let cookie_of = |door| format!("{}={session}", crate::auth::cookie_name(door));
    let tcp = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let held = holding(&state.auth);
    let health = |cookie: Option<&str>| {
        let request = Request::builder().uri("/api/health");
        match cookie {
            Some(cookie) => request.header("cookie", cookie),
            None => request,
        }
        .body(Body::empty())
        .unwrap()
    };
    let read = |router: axum::Router, request: Request<Body>| async move {
        let answer = router.oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let cleared = answer
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .is_some();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, cleared, body)
    };

    let (status, cleared, body) = read(tcp.clone(), health(None)).await;
    assert_eq!((status, cleared), (200, false));
    assert_eq!(body, serde_json::json!({"live": true}));

    let (status, cleared, body) = read(tcp, health(Some(&cookie_of(crate::Door::Api)))).await;
    assert_eq!((status, cleared), (503, false), "{body}");
    assert_eq!(body["type"], "/problems/accounts-busy");

    let (status, _, body) = read(socket, health(Some(&cookie_of(crate::Door::Socket)))).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("upstreams").is_some(), "{body}");
    held.let_go();
}

/// The OpenAPI document gives the 503 `accounts-busy` to every protected operation and to the open
/// ones that read the store. A route that had a 503 of its own keeps that reason first. Breaks:
/// the guard adds no 503; the annotation of `GET /api/health` without its 503.
#[test]
fn the_document_declares_accounts_busy() {
    let document: serde_json::Value =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let busy = |method: &str, path: &str| {
        document["paths"][path][method]["responses"]["503"]["description"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    for route in crate::guard::ROUTES {
        let method = route.method.as_str().to_ascii_lowercase();
        if route.needs == crate::guard::Needs::Open
            || document["paths"][route.path][&method].is_null()
        {
            continue;
        }
        let said = busy(&method, route.path);
        assert!(
            said.contains("`accounts-busy`"),
            "{method} {}: {said:?}",
            route.path
        );
    }
    for (method, path) in [
        ("get", "/api/health"),
        ("get", "/api/setup"),
        ("post", "/api/setup"),
        ("post", "/api/session"),
    ] {
        assert!(
            busy(method, path).contains("`accounts-busy`"),
            "{method} {path}"
        );
    }
    assert!(
        busy("get", "/api/queries").starts_with("The query log is not running"),
        "{}",
        busy("get", "/api/queries")
    );
}

/// The reads of a held store hold no worker of the runtime. With two workers and eight requests
/// whose proofs wait for the store, `GET /api/health` with no credential answers, and a task of
/// the same runtime runs, each within 500 ms. Judged on the test thread, because a runtime whose
/// workers are blocked runs no timer. Break: the read runs as a task on a worker.
#[cfg(debug_assertions)]
#[test]
fn a_held_store_holds_no_worker() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (_dir, state, _manager, _token) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let held = holding(&state.auth);
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let waiting: Vec<_> = (0..8)
        .map(|_| {
            let request = Request::builder()
                .uri("/api/server")
                .header("authorization", &bearer)
                .body(Body::empty())
                .unwrap();
            runtime.spawn(router.clone().oneshot(request))
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(2);
    while started(&state) < 8 && Instant::now() < deadline {
        std::thread::sleep(ms(5));
    }

    let (seen, heard) = mpsc::channel();
    let probe = router.clone();
    let told = seen.clone();
    runtime.spawn(async move {
        let request = Request::builder()
            .uri("/api/health")
            .body(Body::empty())
            .unwrap();
        let answer = probe.oneshot(request).await.unwrap();
        let _ = told.send(("health", answer.status().as_u16()));
    });
    runtime.spawn(async move {
        let _ = seen.send(("task", 0));
    });
    let mut answers = Vec::new();
    for _ in 0..2 {
        answers.push(
            heard
                .recv_timeout(ms(500))
                .expect("an answer while the store is held"),
        );
    }
    answers.sort_unstable();
    assert_eq!(answers, [("health", 200), ("task", 0)]);
    assert_eq!(started(&state), 8);

    held.let_go();
    for request in waiting {
        let answer = runtime.block_on(request).unwrap().unwrap();
        assert_eq!(answer.status(), 200);
    }
}

/// A session that ends while its account is read is refused: the session ends at 1000, its read
/// passes at 999, and the clock moves to 1000 while the read of the account waits at a gate. The
/// control, with the clock left at 999, proves the caller. Break: no check of the session after the
/// read of the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_ends_during_the_read_of_its_account_is_refused() {
    use std::sync::atomic::AtomicI64;
    let (_dir, state, _manager, _token) = crate::testing::served();
    let cookie = on_the_socket(&session_of_tester(&state, 1000));
    let asked = headers(&[("cookie", &cookie)]);
    let clock = Arc::new(AtomicI64::new(999));
    for moves in [false, true] {
        clock.store(999, Ordering::SeqCst);
        // The read of the session is the next read, and the read of the account the one after.
        let (arrived, go) = state.auth_reads.stop_at(started(&state) + 2);
        let proof = {
            let (state, asked, clock) = (state.clone(), asked.clone(), Arc::clone(&clock));
            tokio::spawn(async move {
                crate::auth::prove(
                    &state,
                    &asked,
                    None,
                    move || clock.load(Ordering::SeqCst),
                    crate::auth::Changes::No,
                )
                .await
                .map(|proven| proven.whole().name)
            })
        };
        tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(5)))
            .await
            .unwrap()
            .expect("the read of the account reached its gate");
        if moves {
            clock.store(1000, Ordering::SeqCst);
        }
        go.send(()).unwrap();
        let answer = proof.await.unwrap();
        if moves {
            assert_eq!(answer.unwrap_err().status, 401);
        } else {
            assert_eq!(answer.unwrap(), "tester");
        }
    }
}

/// The age of the rights counts from before their read. Break: take the moment once the store answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_age_of_the_rights_counts_from_before_their_read() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let cookie = on_the_socket(&session_of_tester(&state, 1000));
    let asked = headers(&[("cookie", &cookie)]);
    let (arrived, go) = state.auth_reads.stop_at(started(&state) + 2);
    let proof = {
        let state = state.clone();
        tokio::spawn(async move {
            crate::auth::prove(&state, &asked, None, || 999, crate::auth::Changes::No)
                .await
                .map(|proven| proven.whole().read)
        })
    };
    tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .expect("the read of the account reached its gate");
    let reading = std::time::Instant::now();
    go.send(()).unwrap();
    assert!(proof.await.unwrap().unwrap() <= reading);
}

/// A wrong token of its own identifier, numbered `at`.
#[cfg(debug_assertions)]
fn wrong_token_numbered(at: usize) -> String {
    let (_, secret) = crate::testing::TOKEN.split_once('.').unwrap();
    format!("burst{at}.{secret}")
}

/// The texts of the keys of an address that a try of a credential from `address` counts under:
/// its prefix, then its `/48` where it has one.
#[cfg(debug_assertions)]
fn address_keys(address: std::net::IpAddr) -> Vec<String> {
    crate::auth::Key::of(crate::auth::Class::Credential, Some(address), "x")
        .into_iter()
        .filter(|key| !key.clears)
        .map(|key| key.text)
        .collect()
}

/// The answers of a burst: `tries` proofs at once against a held store. The proofs that the limits
/// refuse before their read answer while the store is held. Once `reads` reads have started and
/// those refusals are in, the store goes, and the rest answer.
#[cfg(debug_assertions)]
async fn answers_of_a_burst(
    state: &ApiState,
    tries: Vec<(String, Option<std::net::IpAddr>)>,
    reads: usize,
) -> Vec<u16> {
    let held = holding(&state.auth);
    let before = started(state);
    let proofs: Vec<_> = tries
        .into_iter()
        .map(|(token, address)| {
            let state = state.clone();
            let asked = headers(&[("authorization", &format!("Bearer {token}"))]);
            tokio::spawn(async move {
                crate::auth::prove(&state, &asked, address, || 1000, crate::auth::Changes::No)
                    .await
                    .map_or_else(|problem| problem.status, |_| 200)
            })
        })
        .collect();
    let refused = proofs.len() - reads;
    until(
        "the reads of the burst started and the refusals came",
        || {
            started(state) - before == reads
                && proofs.iter().filter(|proof| proof.is_finished()).count() == refused
        },
    )
    .await;
    // Nothing more reads while the store is held, and nothing more answers.
    tokio::time::sleep(ms(100)).await;
    assert_eq!(started(state) - before, reads);
    let mut answers = Vec::new();
    held.let_go();
    for proof in proofs {
        answers.push(proof.await.unwrap());
    }
    answers.sort_unstable();
    answers
}

/// How many of `answers` are `status`.
#[cfg(debug_assertions)]
fn of(answers: &[u16], status: u16) -> usize {
    answers.iter().filter(|answer| **answer == status).count()
}

/// Forty wrong tries at one identifier at once, on the socket, against a held store: all forty read,
/// because the key of the identifier is reserved after the read, and ten are judged,
/// the limit of the identifier. The thirty others answer 429 after their read, which is the cost
/// of the choice: a read each. The places all come back. Break: no reservation of the key of the
/// identifier after the read. Then every try is judged.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_at_one_identifier_judges_ten() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(Reads::new(256, Duration::from_secs(10)));
    let token = wrong_token_numbered(0);
    let answers = answers_of_a_burst(&state, vec![(token.clone(), None); 40], 40).await;
    assert_eq!((of(&answers, 401), of(&answers, 429)), (10, 30));
    let (id, _) = token.split_once('.').unwrap();
    assert_eq!(state.attempts.count_of_id(id), (10, 0));
    until("the places came back", || state.auth_reads.free() == 256).await;
}

/// Fifty wrong tries at distinct identifiers from one IPv4 address at once, against a held store:
/// the keys of the address are reserved before the read, so thirty read and twenty answer 429 with
/// no read. The thirty are judged as failures of the address. Break: the keys of the
/// address reserved after the read, with the key of the identifier. Then all fifty read.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_from_one_address_is_cut_before_it_reads() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(Reads::new(256, Duration::from_secs(10)));
    let address: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let tries = (0..50)
        .map(|at| (wrong_token_numbered(at), Some(address)))
        .collect();
    let answers = answers_of_a_burst(&state, tries, 30).await;
    assert_eq!((of(&answers, 401), of(&answers, 429)), (30, 20));
    assert_eq!(state.attempts.count(&address_keys(address)[0]), (30, 0));
    until("the places came back", || state.auth_reads.free() == 256).await;
}

/// 180 wrong tries at distinct identifiers from six `/64`s of one `/48` at once, against a held
/// store: each `/64` lets 30 in flight, and the `/48` 120, so 120 read and 60 answer 429 with no
/// read. The 120 are failures of the `/48`. Break: no key of the `/48` reserved before the read.
/// Then all 180 read.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_from_the_slash_64s_of_one_slash_48_judges_120() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = Arc::new(Reads::new(256, Duration::from_secs(10)));
    let addresses: Vec<std::net::IpAddr> = (0..6)
        .map(|at| format!("2001:db8:1:{at}::1").parse().unwrap())
        .collect();
    let tries = (0..180)
        .map(|at| (wrong_token_numbered(at), Some(addresses[at % 6])))
        .collect();
    let answers = answers_of_a_burst(&state, tries, 120).await;
    assert_eq!((of(&answers, 401), of(&answers, 429)), (120, 60));
    let wide = &address_keys(addresses[0])[1];
    assert!(wide.ends_with("/48"), "{wide}");
    assert_eq!(state.attempts.count(wide), (120, 0));
    until("the places came back", || state.auth_reads.free() == 256).await;
}

/// One route of each file of handlers proves its caller twice through the places: in the guard and
/// in the handler, two reads each. Break: a handler that proves its caller on the request thread,
/// such as `GET /api/info` before this change. Its count is then 2.
#[tokio::test]
async fn every_handler_proof_reads_through_the_bound() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let with = |method: &str, uri: &str, body: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", &bearer)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let cases = [
        with("GET", "/api/server", ""),
        with("GET", "/api/zones", ""),
        with("POST", "/api/server/check", r#"{"max_retries":3}"#),
        with("POST", "/api/zones", "{}"),
        with("GET", "/api/cache", ""),
        with("GET", "/api/blocking/search?name=example.test", ""),
        with("GET", "/api/info", ""),
        with("GET", "/api/stats/upstreams", ""),
        with("POST", "/api/blocking/refresh", ""),
        with("POST", "/api/zones/nosuchzone/thaw", ""),
        with("POST", "/api/zones/nosuchzone/records", "{}"),
        with("POST", "/api/zones/nosuchzone/checkpoint", ""),
        with("PUT", "/api/zones/nosuchzone/import", ""),
        with("GET", "/api/revisions/1/difference", ""),
        with("GET", "/api/revisions/1/changes", ""),
    ];
    for request in cases {
        let what = format!("{} {}", request.method(), request.uri());
        let before = started(&state);
        let (status, _, detail) = sent(&router, request).await;
        assert!(
            started(&state) - before >= 4,
            "{what}: {} reads, answered {status} {detail}",
            started(&state) - before
        );
    }
}

/// A body that the test hands over in parts, and ends when the sender goes.
#[cfg(debug_assertions)]
struct Fed(tokio::sync::mpsc::UnboundedReceiver<axum::body::Bytes>);

#[cfg(debug_assertions)]
impl hyper::body::Body for Fed {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|part| part.map(|bytes| Ok(hyper::body::Frame::data(bytes))))
    }
}

/// A `PATCH /api/server` of the test's token whose body comes from the sender returned.
#[cfg(debug_assertions)]
fn fed_patch() -> (
    Request<Body>,
    tokio::sync::mpsc::UnboundedSender<axum::body::Bytes>,
) {
    let (sender, parts) = tokio::sync::mpsc::unbounded_channel();
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/server")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .body(Body::new(Fed(parts)))
        .unwrap();
    (request, sender)
}

/// The two proofs of one request share its budget, and the body does not count. The read of the
/// guard waits 1 second for a held store. The body then takes 1 second, and the store is held
/// again for the proof of the handler, which answers 503 with the 2 seconds left. Break: each
/// read takes a whole budget, and the answer takes 3 seconds.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_proofs_of_a_request_share_its_budget() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let (request, body) = fed_patch();
    let held = holding(&state.auth);
    let answer = tokio::spawn(async move {
        let answer = router.oneshot(request).await.unwrap();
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
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = started(&state);
    held.let_go();
    until("the guard read the token and the account", || {
        started(&state) > before
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let held = holding(&state.auth);
    let since = Instant::now();
    body.send(axum::body::Bytes::from_static(br#"{"max_retries":3}"#))
        .unwrap();
    drop(body);
    let (status, kind, detail) = tokio::time::timeout(Duration::from_secs(5), answer)
        .await
        .expect("an answer")
        .unwrap();
    let waited = since.elapsed();
    held.let_go();
    assert_eq!(
        (status, kind.as_str()),
        (503, "/problems/accounts-busy"),
        "{detail}"
    );
    assert!(
        waited > ms(1400) && waited < ms(2600),
        "the proof of the handler waited {waited:?}"
    );
}

/// A proof that takes most of its budget, a body that takes most of its time, and a change that
/// never settles still answer with the problem document of the change, before the timeout of
/// the layer. The three waits are short here, and the time of the request leaves the room past their
/// sum that the times of the server leave: 3, 10 and 20 seconds inside 35. Breaks: a budget of 6
/// seconds for the server, with the assertion of the sum taken out; a budget here that takes the
/// room of the change; a change that waits for the time of the server.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_proof_and_body_leave_room_for_the_change() {
    let hold = Arc::new(crate::testing::Hold::default());
    let (_dir, mut state, _manager, _token, _writer) =
        crate::testing::served_holding(tadoru_core::Role::Admin, Arc::clone(&hold));
    let server = crate::Waits::SERVER;
    let room = server
        .request()
        .checked_sub(Reads::BUDGET + server.body() + server.change())
        .expect("the waits of the server fit in the time of its request");
    let (budget, body_wait, change) = (ms(1000), ms(1500), ms(1000));
    state.auth_reads = Arc::new(Reads::new(Reads::AT_ONCE, budget));
    let request = budget + body_wait + change + room;
    state.waits = crate::Waits::of_a_test(body_wait, change, request);
    hold.held.store(true, Ordering::SeqCst);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let (request, body) = fed_patch();
    let held = holding(&state.auth);
    let answer = tokio::spawn(async move {
        let answer = router.oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    });
    tokio::time::sleep(budget.saturating_sub(ms(500))).await;
    held.let_go();
    tokio::time::sleep(body_wait.saturating_sub(ms(500))).await;
    body.send(axum::body::Bytes::from_static(br#"{"max_retries":3}"#))
        .unwrap();
    drop(body);
    let (status, text) = answer.await.unwrap();
    hold.held.store(false, Ordering::SeqCst);
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("/problems/still-writing"), "{text}");
}

/// Each request judges the login at a provider by the time of now: the group counts at one request and not at the next
/// one, with no change of the store in between. Break: a time that does not move, or none at all.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_request_loses_the_groups_of_a_login_that_ran_out() {
    use state::auth::testing::{
        count_outside, put_outside_group, put_outside_identity, put_sign_in_state,
    };
    use tadoru_core::{Role, UnixSeconds};
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Limited);
    let host = tadoru_core::Acting::cli("root", "uid 0");
    let at = UnixSeconds::new(1000);
    let account = state.auth.account_named("tester").unwrap().unwrap();
    let made =
        state
            .auth
            .create_account_group("chiefs", Role::Admin, state::Vouch::Host, &host, at);
    let state::GroupMade::Applied(group) = made.unwrap() else {
        panic!("the group is not there");
    };
    let issuer = "https://login.home.example";
    put_sign_in_state(&state.auth, Some(issuer), Some([7; 16]), 30).unwrap();
    put_outside_identity(&state.auth, "link", &account.id, issuer, Some(at)).unwrap();
    put_outside_group(&state.auth, "link", &group.id).unwrap();
    count_outside(&state.auth, true).unwrap();
    for (now, is_admin) in [(1000 + 30 * 86_400 - 1, true), (1000 + 30 * 86_400, false)] {
        let asked = headers(&[("authorization", &format!("Bearer {token}"))]);
        let proved =
            crate::auth::prove(&state, &asked, None, || now, crate::auth::Changes::No).await;
        let caller = proved.unwrap().whole();
        assert_eq!(caller.rights.is_admin(), is_admin, "{now}");
    }
}
