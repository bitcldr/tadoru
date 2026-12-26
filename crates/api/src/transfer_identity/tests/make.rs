//! `POST /api/node/transfer-identity` over a door of a test in place of the store: who may make,
//! the body, one make at a time, the deadline of the store, a worker that outlasts its request or
//! starts late, each refusal with its type, the audit line, and the document. No answer and no line
//! of the log holds a sentinel of the body or of the store.

use super::*;

mod seen;

/// The words of every refusal of the body, but the one of a `pin` of a wrong shape.
const BODY_WORDS: &str = "the body is `{}` or `{\"replace\": true}`, and `{\"replace\": false}` is \
                          the same as `{}`. A `pin` goes only with `\"replace\": true`. This \
                          answer repeats no part of the body";

/// A door of a test for a make: what `known` gives, what a make answers, and a gate that holds a
/// make. With no answer set, a make without a replace over an identity in force is `Exists`, and
/// each other make makes the next identity.
struct Maker {
    known: Mutex<TransferIdentityLook>,
    answer: Mutex<Option<Result<TransferIdentityMade, TransferIdentityRefusal>>>,
    /// While true, each make waits, at most [`HANG`].
    held: Mutex<bool>,
    released: Condvar,
    /// The makes that started, held or not.
    entered: AtomicUsize,
    /// Told once for each make that started, so a test on a paused clock waits for it with no
    /// timer.
    entry: tokio::sync::Notify,
    /// Whether each make panics once it is let go.
    panics: std::sync::atomic::AtomicBool,
    /// What each make asked, and its deadline.
    asked: Mutex<Vec<(IdentityAsk, Instant)>>,
}

impl Maker {
    fn new(known: TransferIdentityLook) -> Arc<Self> {
        Arc::new(Self {
            known: Mutex::new(known),
            answer: Mutex::new(None),
            held: Mutex::new(false),
            released: Condvar::new(),
            entered: AtomicUsize::new(0),
            entry: tokio::sync::Notify::new(),
            panics: std::sync::atomic::AtomicBool::new(false),
            asked: Mutex::new(Vec::new()),
        })
    }

    /// A door whose every make answers `answer`.
    fn answering(answer: Result<TransferIdentityMade, TransferIdentityRefusal>) -> Arc<Self> {
        let maker = Self::new(TransferIdentityLook::Absent);
        *maker.answer.lock().unwrap() = Some(answer);
        maker
    }

    fn hold(&self) {
        *self.held.lock().unwrap() = true;
    }

    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.released.notify_all();
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    fn asked(&self) -> Vec<(IdentityAsk, Instant)> {
        self.asked.lock().unwrap().clone()
    }

    /// The door of this maker, as the control holds it, for the hook of a worker.
    fn door(self: &Arc<Self>) -> Arc<dyn IdentityDoor> {
        Arc::clone(self) as Arc<dyn IdentityDoor>
    }
}

impl IdentityDoor for Maker {
    fn known(&self) -> TransferIdentityLook {
        self.known.lock().unwrap().clone()
    }

    fn opened(&self, _deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal> {
        Ok(self.known())
    }

    fn make(
        &self,
        ask: IdentityAsk,
        deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        self.asked.lock().unwrap().push((ask, deadline));
        self.entry.notify_one();
        let end = Instant::now() + HANG;
        let mut held = self.held.lock().unwrap();
        while *held && Instant::now() < end {
            held = self.released.wait_timeout(held, STEP).unwrap().0;
        }
        drop(held);
        assert!(
            !self.panics.load(Ordering::SeqCst),
            "a planted panic of the door"
        );
        if let Some(answer) = self.answer.lock().unwrap().clone() {
            return answer;
        }
        let mut known = self.known.lock().unwrap();
        let replaced = match &*known {
            TransferIdentityLook::Ready(_) if ask == IdentityAsk::Make => {
                return Err(TransferIdentityRefusal::Exists);
            }
            TransferIdentityLook::Ready(_) => TransferIdentityReplaced::Readable,
            TransferIdentityLook::Unreadable(_) => TransferIdentityReplaced::Unreadable,
            TransferIdentityLook::Absent
            | TransferIdentityLook::Unopened(_)
            | TransferIdentityLook::Unasked => TransferIdentityReplaced::Nothing,
        };
        let facts = pinned(0x40 + self.entered() as u8);
        *known = TransferIdentityLook::Ready(facts.clone());
        Ok(TransferIdentityMade { facts, replaced })
    }
}

/// The facts of an identity whose pin is 32 octets of `octet`.
fn pinned(octet: u8) -> TransferIdentityFacts {
    TransferIdentityFacts {
        fingerprints: tadoru_core::Fingerprints {
            certificate: [octet; 32],
            public_key: [octet; 32],
        },
        ..facts()
    }
}

/// The pin of `facts`, as the answers and the audit line write it.
fn pin_of(facts: &TransferIdentityFacts) -> String {
    CertificateFingerprints::from(&facts.fingerprints).public_key_sha256
}

/// A server with a caller of `role`, its token, and `maker` behind the route, whose makes wait
/// `wait`.
fn served(
    role: Role,
    maker: &Arc<Maker>,
    wait: Duration,
) -> (tempfile::TempDir, ApiState, String, IdentityControl) {
    let (dir, state, _manager, token) = crate::testing::served_as(role);
    let control = IdentityControl::new(maker.door()).with_wait(wait);
    let state = ApiState {
        transfer_identity: Some(control.clone()),
        ..state
    };
    (dir, state, token, control)
}

/// How a request proves its caller.
#[derive(Clone, Copy)]
enum Proof<'a> {
    /// The kernel's word of uid 998, as the accept loop of the socket inserts it, and no credential.
    Socket,
    /// No word and no credential.
    Nobody,
    Token(&'a str),
    /// A bearer token beside the kernel's word.
    SocketToken(&'a str),
    Session {
        cookie: &'a str,
        csrf: Option<&'a str>,
    },
}

/// A `POST` of the route, with `body` as JSON where `json`, proved by `proof`.
fn post_as(proof: Proof<'_>, body: &[u8], json: bool) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri(PATH);
    match proof {
        Proof::Socket | Proof::Nobody => {}
        Proof::Token(token) | Proof::SocketToken(token) => {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        Proof::Session { cookie, csrf } => {
            builder = builder.header("cookie", cookie);
            if let Some(csrf) = csrf {
                builder = builder.header(crate::auth::CSRF_HEADER, csrf);
            }
        }
    }
    if json {
        builder = builder.header("content-type", "application/json");
    }
    let mut request = builder.body(Body::from(body.to_vec())).unwrap();
    if matches!(proof, Proof::Socket | Proof::SocketToken(_)) {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    request
}

/// A `POST` of `body` over the socket with the kernel's word.
fn post(body: &str) -> Request<Body> {
    post_as(Proof::Socket, body.as_bytes(), true)
}

/// A session of the tester through the login route of `state` at the API door: its cookie and its
/// forgery token.
async fn session(state: &ApiState) -> (String, String) {
    let login = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                .to_string(),
        ))
        .unwrap();
    let response = tokio::time::timeout(
        HANG,
        crate::testing::router(state.clone(), crate::Door::Api).oneshot(login),
    )
    .await
    .expect("the login answered within the bound")
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .find(|value| value.starts_with(crate::auth::cookie_name(crate::Door::Api)))
        .and_then(|value| value.split(';').next())
        .expect("a session cookie")
        .to_owned();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let csrf = body["csrf"].as_str().expect("a forgery token").to_owned();
    (cookie, csrf)
}

/// A capture of the log at `trace`, every target, for `run` on a runtime of one thread whose
/// blocking threads log to the capture too. `run` gets what the capture keeps, so a test can wait
/// for the line of a worker. A control line of a blocking thread must be in the capture.
fn captured<F: std::future::Future<Output = ()>>(
    run: impl FnOnce(crate::testing::Kept) -> F,
) -> String {
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = crate::testing::Kept::default();
    let sink = kept.clone();
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || sink.clone())
            .finish(),
    );
    tracing::dispatcher::with_default(&dispatch, || {
        let inherited = dispatch.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(4)
            .on_thread_start(move || {
                std::mem::forget(tracing::dispatcher::set_default(&inherited));
            })
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::task::spawn_blocking(|| tracing::trace!(control = "blocking", "a control line"))
                .await
                .unwrap();
            run(kept.clone()).await;
        });
    });
    let text = kept.text();
    assert!(text.contains("control=\"blocking\""), "{text}");
    text
}

/// The audit lines of a capture.
fn audits(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("a make of the client identity of transfers"))
        .collect()
}

/// Whether the capture holds an audit line with each of `fields`, within [`STEP`].
async fn audited(kept: &crate::testing::Kept, fields: &[&str]) -> bool {
    crate::testing::within(STEP, || {
        audits(&kept.text())
            .iter()
            .any(|line| fields.iter().all(|field| line.contains(field)))
    })
    .await
}

/// Whether the one make permit of `control` is free again, within [`STEP`].
async fn freed(control: &IdentityControl) -> bool {
    crate::testing::within(STEP, || control.changing.available_permits() == 1).await
}

/// A second make while one runs is 429 `busy` with `Retry-After: 1`, and reaches no door: the test
/// waits until the door holds the first make. Break: no permit (the second make reaches the door).
#[test]
fn a_second_make_while_one_runs_is_busy() {
    captured(|kept| async move {
        let maker = Maker::new(TransferIdentityLook::Absent);
        maker.hold();
        let (_dir, state, _token, control) = served(Role::Admin, &maker, STEP);
        let router = crate::testing::router(state, crate::Door::Socket);
        let first = tokio::spawn({
            let router = router.clone();
            async move { call(&router, post("{}")).await }
        });
        let held = crate::testing::within(STEP, || maker.entered() == 1).await;
        let second = call(&router, post("{\"replace\": true}")).await;
        maker.release();
        assert!(held, "the door holds the first make");
        assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS, "{second:?}");
        assert_eq!(second.kind(), "/problems/busy");
        assert_eq!(second.retry.as_deref(), Some("1"));
        let first = tokio::time::timeout(HANG, first).await.unwrap().unwrap();
        assert_eq!(first.status, StatusCode::CREATED, "{first:?}");
        assert_eq!(maker.entered(), 1);
        assert!(audited(&kept, &["outcome=\"made\""]).await);
        assert!(freed(&control).await);
    });
}

/// The answer of `request` through `router`, with no bound of the test's own, so the test can
/// move a paused clock past [`HANG`] while it waits.
async fn unbounded(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let retry = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    Answer {
        status,
        retry,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

/// One step of the timer of tokio, which rounds each deadline up to the next millisecond: a paused
/// clock moved by a wait plus this has passed the deadline of that wait.
const TICK: Duration = Duration::from_millis(1);

/// Send `request` through `router` on a task of its own, and wait until the door of `maker` holds
/// its make, with no timer, so a paused clock does not move meanwhile. An answer that comes first
/// fails the test. The request has no bound of its own, so the test can move the clock past
/// [`HANG`]: the test bounds the wait for its answer.
async fn entered(
    router: &axum::Router,
    maker: &Arc<Maker>,
    request: Request<Body>,
) -> tokio::task::JoinHandle<Answer> {
    let mut sent = tokio::spawn({
        let router = router.clone();
        async move { unbounded(&router, request).await }
    });
    let held = maker.entry.notified();
    tokio::pin!(held);
    tokio::select! {
        biased;
        () = &mut held => {}
        answer = &mut sent => panic!("answered before the door held the make: {answer:?}"),
    }
    sent
}

/// A make that outlasts the wait of its request is 503 `uncertain`, and keeps its permit: a second
/// make is 429. Once the door ends, the worker logs the actor, `made` and the new pin, `GET` shows
/// that pin, and a make without a replace is 409 `exists`. The clock is paused: the test waits until
/// the door holds the make, then moves the clock past the wait of 30 seconds, which is under the
/// bound of the request, so the deadline of the store, 22.5 seconds in by the clock of the system,
/// is never near. Breaks: drop the permit in the
/// handler at its timeout (the second make is not 429), or log the audit line in the handler (no
/// line).
#[test]
fn a_make_past_the_wait_is_uncertain_and_keeps_its_permit() {
    captured(|kept| async move {
        tokio::time::pause();
        let wait = Duration::from_secs(30);
        let maker = Maker::new(TransferIdentityLook::Absent);
        maker.hold();
        let (_dir, state, _token, control) = served(Role::Admin, &maker, wait);
        let router = crate::testing::router(state, crate::Door::Socket);
        let first = entered(&router, &maker, post("{}")).await;
        tokio::time::advance(wait + TICK).await;
        let first = tokio::time::timeout(HANG, first).await.unwrap().unwrap();
        assert_eq!(first.status, StatusCode::SERVICE_UNAVAILABLE, "{first:?}");
        assert_eq!(first.kind(), "/problems/transfer-identity-uncertain");
        assert_eq!(
            first.detail(),
            "the make did not answer within 30 seconds. It can still end, and its result goes to \
             the log. Wait, then read `GET` and compare the pin, before you send a replace again"
        );
        assert_eq!(first.retry, None);
        let second = call(&router, post("{}")).await;
        assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS, "{second:?}");
        assert!(audits(&kept.text()).is_empty(), "{}", kept.text());
        maker.release();
        let pin = pin_of(&pinned(0x41));
        let pin_field = format!("public_key_sha256={pin}");
        assert!(
            audited(
                &kept,
                &[
                    "actor=\"uid:998\"",
                    "replace=false",
                    "outcome=\"made\"",
                    "replaced=\"nothing\"",
                    pin_field.as_str()
                ]
            )
            .await,
            "{}",
            kept.text()
        );
        assert!(freed(&control).await);
        let read = call(&router, get(None, true)).await;
        assert_eq!(read.status, StatusCode::OK, "{read:?}");
        assert_eq!(read.json()["public_key_sha256"], pin.as_str());
        let third = call(&router, post("{}")).await;
        assert_eq!(third.status, StatusCode::CONFLICT, "{third:?}");
        assert_eq!(third.kind(), "/problems/transfer-identity-exists");
        assert_eq!(maker.entered(), 2);
    });
}

/// A worker that starts at or past the deadline of the store calls no door. (a) Held by the hook
/// until the deadline passed, within the wait of its request: 503 `busy` with `Retry-After: 5`,
/// whose words say that this request wrote nothing and name `GET`. The clock of the runtime is
/// paused for (a), so the wait of the request does not end while the hook holds the worker on its
/// blocking thread, and the hook waits on the clock of the system, which the deadline uses. (b) Held until its request
/// answered `uncertain`. Both log `skipped`, drop the permit, and the next make reaches the door.
/// Breaks: no check of the deadline in the worker (the door gets a make), or `uncertain` for a
/// worker that skipped while its request waits (a fails).
#[test]
fn a_worker_that_starts_late_makes_nothing() {
    captured(|kept| async move {
        let wait = Duration::from_secs(2);
        // (a) The worker starts past the deadline, which is 1.5 seconds into the wait of 2.
        tokio::time::pause();
        let paused = Instant::now();
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, wait);
        let router = crate::testing::router(state, crate::Door::Socket);
        let started = hooks::at_start(&maker.door(), |deadline| {
            let end = Instant::now() + HANG;
            while Instant::now() <= deadline && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let late = call(&router, post("{\"replace\": true}")).await;
        assert_eq!(late.status, StatusCode::SERVICE_UNAVAILABLE, "{late:?}");
        assert_eq!(late.kind(), "/problems/transfer-identity-busy");
        assert_eq!(late.retry.as_deref(), Some("5"));
        assert_eq!(
            late.detail(),
            "this request was not let in before its deadline, so it wrote nothing. An earlier \
             answer of `uncertain` can still hold. Read `GET` before you send a replace"
        );
        assert_eq!(maker.entered(), 0);
        assert!(audited(&kept, &["outcome=\"skipped\"", "replace=true"]).await);
        assert!(freed(&control).await);
        drop(started);
        // The paused clock stood still while the hook waited, so it moves on by that much first,
        // or the deadline of the next make, which it counts from, would be past already.
        tokio::time::advance(paused.elapsed()).await;
        let next = call(&router, post("{}")).await;
        assert_eq!(next.status, StatusCode::CREATED, "{next:?}");
        assert_eq!(maker.entered(), 1);
        tokio::time::resume();

        // (b) The worker waits until its request answered.
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, wait);
        let router = crate::testing::router(state, crate::Door::Socket);
        let answered = Arc::new((Mutex::new(false), Condvar::new()));
        let started = hooks::at_start(&maker.door(), {
            let answered = Arc::clone(&answered);
            move |_| {
                let (done, told) = &*answered;
                let end = Instant::now() + HANG;
                let mut done = done.lock().unwrap();
                while !*done && Instant::now() < end {
                    done = told.wait_timeout(done, STEP).unwrap().0;
                }
            }
        });
        let gone = call(&router, post("{}")).await;
        *answered.0.lock().unwrap() = true;
        answered.1.notify_all();
        assert_eq!(gone.status, StatusCode::SERVICE_UNAVAILABLE, "{gone:?}");
        assert_eq!(gone.kind(), "/problems/transfer-identity-uncertain");
        assert!(freed(&control).await);
        assert_eq!(maker.entered(), 0);
        assert_eq!(
            audits(&kept.text())
                .iter()
                .filter(|line| line.contains("outcome=\"skipped\""))
                .count(),
            2,
            "{}",
            kept.text()
        );
        drop(started);
        let next = call(&router, post("{}")).await;
        assert_eq!(next.status, StatusCode::CREATED, "{next:?}");
    });
}

/// A client that goes while its make runs leaves the make running: the permit stays taken, so a
/// second make is 429, and after the door ends the worker logs its line and frees the permit.
/// Breaks: a worker that the drop of the request stops, or the permit held by the request.
#[test]
fn a_client_that_goes_keeps_the_make_running() {
    captured(|kept| async move {
        let maker = Maker::new(TransferIdentityLook::Absent);
        maker.hold();
        let (_dir, state, _token, control) = served(Role::Admin, &maker, STEP);
        let router = crate::testing::router(state, crate::Door::Socket);
        let request = tokio::spawn({
            let router = router.clone();
            async move { call(&router, post("{}")).await }
        });
        let held = crate::testing::within(STEP, || maker.entered() == 1).await;
        request.abort();
        let aborted = request.await;
        let second = call(&router, post("{}")).await;
        maker.release();
        assert!(held, "the door holds the make");
        assert!(aborted.unwrap_err().is_cancelled());
        assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS, "{second:?}");
        assert!(
            audited(&kept, &["outcome=\"made\""]).await,
            "{}",
            kept.text()
        );
        assert!(freed(&control).await);
        assert_eq!(maker.entered(), 1);
    });
}

/// A worker that unwinds after its request answered `uncertain` still logs its audit line, with the
/// actor, the ask and the fixed outcome `uncertain`, since `current` may have moved, and then frees
/// the permit: the next make reaches the door. The clock is paused, and the test moves it past the
/// wait once the door holds the make. Break: log the line only where the worker returns (no line,
/// and the permit can go first).
#[test]
fn a_worker_that_unwinds_logs_uncertain_with_its_actor() {
    captured(|kept| async move {
        tokio::time::pause();
        let wait = Duration::from_secs(30);
        let maker = Maker::new(TransferIdentityLook::Absent);
        maker.hold();
        maker.panics.store(true, Ordering::SeqCst);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, wait);
        let router = crate::testing::router(state, crate::Door::Socket);
        let first = entered(&router, &maker, post("{\"replace\": true}")).await;
        tokio::time::advance(wait + TICK).await;
        let first = tokio::time::timeout(HANG, first).await.unwrap().unwrap();
        assert_eq!(
            first.kind(),
            "/problems/transfer-identity-uncertain",
            "{first:?}"
        );
        assert!(audits(&kept.text()).is_empty(), "{}", kept.text());
        maker.release();
        assert!(
            audited(
                &kept,
                &["actor=\"uid:998\"", "replace=true", "outcome=\"uncertain\""]
            )
            .await,
            "{}",
            kept.text()
        );
        assert!(freed(&control).await);
        assert_eq!(audits(&kept.text()).len(), 1, "{}", kept.text());
        maker.panics.store(false, Ordering::SeqCst);
        let next = call(&router, post("{}")).await;
        assert_eq!(next.status, StatusCode::CREATED, "{next:?}");
    });
}

/// The words of the answer of the bound of a request whose make still runs.
const LATE_WORDS: &str = "the make did not answer within the bound of this request. It can still \
                          end, and its result goes to the log. Wait, then read `GET` and compare \
                          the pin, before you send a replace again";

/// Yield to the other tasks until `done` holds, with no timer, so a paused clock does not move,
/// within [`STEP`] by the clock of the system.
async fn until(done: impl Fn() -> bool) -> bool {
    let end = Instant::now() + STEP;
    while !done() && Instant::now() < end {
        tokio::task::yield_now().await;
    }
    done()
}

/// The bound of a request still ends a route that does not answer and started no work that
/// outlasts it: a read whose open the door holds, with a wait of the read past `REQUEST_TIMEOUT`,
/// is a bare 503 with no body once the paused clock passes the bound, and not a moment before.
/// Break: no bound on the router (the read answers when the door lets go).
#[test]
fn a_route_that_does_not_answer_is_a_bare_503_at_the_bound() {
    captured(|_kept| async move {
        tokio::time::pause();
        let door = Fake::cold(Ok(TransferIdentityLook::Absent));
        door.hold();
        let wait = crate::REQUEST_TIMEOUT + Duration::from_secs(10);
        let (_dir, state, _token, _control) = super::served(Role::Admin, &door, wait);
        let router = crate::testing::router(state, crate::Door::Socket);
        let sent = tokio::spawn({
            let router = router.clone();
            async move { unbounded(&router, get(None, true)).await }
        });
        assert!(until(|| door.opens() == 1).await, "the door holds the open");
        tokio::time::advance(crate::REQUEST_TIMEOUT - TICK).await;
        tokio::task::yield_now().await;
        assert!(!sent.is_finished(), "no answer before the bound");
        tokio::time::advance(TICK * 2).await;
        let answer = tokio::time::timeout(HANG, sent).await.unwrap().unwrap();
        door.release();
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
        assert_eq!(answer.body, "", "{answer:?}");
    });
}

/// A make whose worker started and outlasts the bound of its request answers `uncertain` at the
/// bound, never the bare 503, and the worker goes on and logs its line. The wait of the make is
/// past the bound, so the bound answers first. Breaks: the timeout layer of tower-http, or a bound
/// that gives the bare 503 whatever the route asked (the answer is bare).
#[test]
fn a_make_that_outlasts_the_bound_answers_uncertain() {
    captured(|kept| async move {
        tokio::time::pause();
        let maker = Maker::new(TransferIdentityLook::Absent);
        maker.hold();
        let wait = crate::REQUEST_TIMEOUT + Duration::from_secs(10);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, wait);
        let router = crate::testing::router(state, crate::Door::Socket);
        let sent = entered(&router, &maker, post("{}")).await;
        tokio::time::advance(crate::REQUEST_TIMEOUT - TICK).await;
        tokio::task::yield_now().await;
        assert!(!sent.is_finished(), "no answer before the bound");
        tokio::time::advance(TICK * 2).await;
        let answer = tokio::time::timeout(HANG, sent).await.unwrap().unwrap();
        assert!(!answer.body.is_empty(), "a bare answer {answer:?}");
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
        assert_eq!(answer.kind(), "/problems/transfer-identity-uncertain");
        assert_eq!(answer.detail(), LATE_WORDS);
        maker.release();
        assert!(
            audited(&kept, &["outcome=\"made\""]).await,
            "{}",
            kept.text()
        );
        assert!(freed(&control).await);
    });
}

/// Where the wait of the make ends at the same instant as the bound of the request, the bound
/// answers first, as its timer is polled first, and its answer is `uncertain` with its own words,
/// never the bare 503, which says nothing of a make that may have taken. Sixteen rounds on a
/// paused clock, so a bound that picks either side at random fails all but once in 65536 runs.
/// Breaks: the timeout layer of tower-http (every round is bare), or the route polled first (the
/// words of the wait of the make).
#[test]
fn the_bound_wins_a_tie_with_the_wait_and_answers_uncertain() {
    captured(|_kept| async move {
        tokio::time::pause();
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, crate::REQUEST_TIMEOUT);
        let router = crate::testing::router(state, crate::Door::Socket);
        for round in 0..16 {
            maker.hold();
            let sent = entered(&router, &maker, post("{\"replace\": true}")).await;
            tokio::time::advance(crate::REQUEST_TIMEOUT + TICK).await;
            let answer = tokio::time::timeout(HANG, sent).await.unwrap().unwrap();
            assert!(
                !answer.body.is_empty(),
                "round {round}: a bare answer {answer:?}"
            );
            assert_eq!(
                answer.kind(),
                "/problems/transfer-identity-uncertain",
                "round {round}: {answer:?}"
            );
            assert_eq!(answer.detail(), LATE_WORDS, "round {round}");
            maker.release();
            assert!(freed(&control).await, "round {round}");
        }
    });
}

/// A body whose one chunk comes when the test sends it.
struct Later(Option<tokio::sync::oneshot::Receiver<Vec<u8>>>);

impl hyper::body::Body for Later {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future as _;
        let Some(receiver) = self.0.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        let chunk = std::task::ready!(std::pin::Pin::new(receiver).poll(cx));
        self.0 = None;
        std::task::Poll::Ready(
            chunk
                .ok()
                .map(|bytes| Ok(hyper::body::Frame::data(axum::body::Bytes::from(bytes)))),
        )
    }
}

/// A request that a stall of the runtime brings to the route past its bound, before the timer of
/// the bound fired, starts no worker: 503 `busy` whose words say that it wrote nothing, no call of
/// the door, the audit line `skipped`, and the permit back. The test sends the body, then moves the
/// paused clock past the bound, so the request runs before the timer fires: the timer fires only
/// where the runtime next turns its driver. Break: no check of the bound before the spawn (the door
/// gets a make).
#[test]
fn a_request_past_its_bound_starts_no_worker() {
    captured(|kept| async move {
        tokio::time::pause();
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, STEP);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (send, later) = tokio::sync::oneshot::channel();
        let mut request = Request::builder()
            .method("POST")
            .uri(PATH)
            .header("content-type", "application/json")
            .body(Body::new(Later(Some(later))))
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let sent = tokio::spawn(async move { router.oneshot(request).await.unwrap() });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!sent.is_finished(), "the request waits for its body");
        send.send(b"{\"replace\": true}".to_vec()).unwrap();
        tokio::time::advance(crate::REQUEST_TIMEOUT + TICK).await;
        let response = tokio::time::timeout(HANG, sent).await.unwrap().unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            problem["type"], "/problems/transfer-identity-busy",
            "{body}"
        );
        assert_eq!(
            problem["detail"],
            "this request was not let in before its deadline, so it wrote nothing. An earlier \
             answer of `uncertain` can still hold. Read `GET` before you send a replace"
        );
        assert_eq!(maker.entered(), 0);
        assert!(audited(&kept, &["outcome=\"skipped\"", "replace=true"]).await);
        assert!(freed(&control).await);
    });
}

/// A worker that a preemption or the queue of the blocking pool holds past the bound of its
/// request writes nothing: the worker and the store admit the make until that bound at most, here
/// well before three quarters of the wait. The request carries a bound of 300 ms, on a router with
/// no timer of its own. The hook of the worker sees the bound as its deadline and holds the worker
/// until the bound passed, by the clock of the system. The worker then calls no door, and the
/// answer says that the request wrote nothing. The clock of the runtime is paused, so the wait of
/// the make does not end meanwhile. Break: the deadline of the store alone (the hook sees another
/// deadline, and the door gets a make).
#[test]
fn a_worker_held_past_the_bound_writes_nothing() {
    captured(|kept| async move {
        tokio::time::pause();
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, STEP);
        let router = super::unguarded(state, crate::Door::Socket);
        let bound = crate::RequestBound {
            until: tokio::time::Instant::now() + Duration::from_millis(300),
            late: Arc::default(),
        };
        let ends = bound.until().into_std();
        let seen = Arc::new(Mutex::new(None));
        let started = hooks::at_start(&maker.door(), {
            let seen = Arc::clone(&seen);
            move |deadline| {
                *seen.lock().unwrap() = Some(deadline);
                let end = Instant::now() + HANG;
                while Instant::now() <= ends && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let mut request = post("{\"replace\": true}");
        request.extensions_mut().insert(bound);
        let answer = call(&router, request).await;
        drop(started);
        assert_eq!(
            *seen.lock().unwrap(),
            Some(ends),
            "the deadline is the bound"
        );
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
        assert_eq!(answer.kind(), "/problems/transfer-identity-busy");
        assert_eq!(
            answer.detail(),
            "this request was not let in before its deadline, so it wrote nothing. An earlier \
             answer of `uncertain` can still hold. Read `GET` before you send a replace"
        );
        assert_eq!(maker.entered(), 0);
        assert!(audited(&kept, &["outcome=\"skipped\"", "replace=true"]).await);
        assert!(freed(&control).await);
    });
}

/// The door gets a deadline of admission at three quarters of the wait of the make, 15 seconds
/// with the wait of 20, so a make that the store lets in late still ends before the answer and
/// before the store's own bound of 30 seconds. Break: give the door the end of the wait, or the
/// bound of the store.
#[tokio::test]
async fn the_store_deadline_is_three_quarters_of_the_wait() {
    let start = Instant::now();
    assert_eq!(
        store_deadline(start, WRITE_TIMEOUT),
        start + Duration::from_secs(15)
    );
    assert!(store_deadline(start, WRITE_TIMEOUT) < start + Duration::from_secs(30));
    let maker = Maker::new(TransferIdentityLook::Absent);
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Admin);
    let state = ApiState {
        transfer_identity: Some(IdentityControl::new(maker.door())),
        ..state
    };
    let router = crate::testing::router(state, crate::Door::Socket);
    let before = Instant::now();
    let answer = call(&router, post("{}")).await;
    let after = Instant::now();
    assert_eq!(answer.status, StatusCode::CREATED, "{answer:?}");
    let [(IdentityAsk::Make, deadline)] = maker.asked()[..] else {
        panic!("one make: {:?}", maker.asked());
    };
    let fifteen = Duration::from_secs(15);
    assert!(deadline >= before + fifteen, "{:?}", deadline - before);
    assert!(deadline <= after + fifteen, "{:?}", deadline - before);
}

/// Each answer of the door gives its status, its `type` and its words, and the audit line names
/// its outcome. A make is 201 with the five fields and `replaced`. `exists` and `unreadable` are
/// 409, and both say which `pin` a replace names and that it makes a new pin, which each primary
/// that pins the old one then refuses. A store that let nothing in is 503 `busy`, whose words say
/// that no change started and not that the request wrote nothing. `unwritten` says that the identity of before stands, and
/// `uncertain` that the put-back can fail again. The reason of the store, which names paths, goes
/// to these callers, who see it in full. The detail of `unreadable` on `GET` for a full view names
/// the replace. No line of the log holds a reason. Breaks: map `Exists` to 201, `Uncertain` to
/// `unwritten`, or `Busy` to the words of a worker that skipped.
#[test]
fn post_answers_each_refusal() {
    let text = captured(|kept| async move {
        let reason = || String::from(SENTINEL);
        let made = |replaced| {
            Ok(TransferIdentityMade {
                facts: pinned(0x07),
                replaced,
            })
        };
        let cases = [
            (
                made(TransferIdentityReplaced::Nothing),
                StatusCode::CREATED,
                "",
                "made",
            ),
            (
                Err(TransferIdentityRefusal::Exists),
                StatusCode::CONFLICT,
                "/problems/transfer-identity-exists",
                "exists",
            ),
            (
                Err(TransferIdentityRefusal::Unreadable(reason())),
                StatusCode::CONFLICT,
                "/problems/transfer-identity-unreadable",
                "unreadable",
            ),
            (
                Err(TransferIdentityRefusal::Busy(reason())),
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/transfer-identity-busy",
                "busy",
            ),
            (
                Err(TransferIdentityRefusal::Unopened(reason())),
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/transfer-identity-unopened",
                "unopened",
            ),
            (
                Err(TransferIdentityRefusal::Unwritten(reason())),
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/transfer-identity-unwritten",
                "unwritten",
            ),
            (
                Err(TransferIdentityRefusal::Uncertain(reason())),
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/transfer-identity-uncertain",
                "uncertain",
            ),
        ];
        for (answer, status, kind, outcome) in cases {
            let maker = Maker::answering(answer);
            let (_dir, state, admin, control) = served(Role::Admin, &maker, STEP);
            let router = crate::testing::router(state, crate::Door::Api);
            let answer = call(
                &router,
                post_as(Proof::Token(&admin), b"{\"replace\": false}", true),
            )
            .await;
            assert_eq!(answer.status, status, "{outcome}: {answer:?}");
            let line = format!("outcome=\"{outcome}\"");
            assert!(
                audited(&kept, &[line.as_str(), "replace=false"]).await,
                "{outcome}: {}",
                kept.text()
            );
            assert!(freed(&control).await);
            let detail = answer.detail();
            match outcome {
                "made" => {
                    let hex = ["07"; 32].join(":");
                    assert_eq!(
                        answer.json(),
                        serde_json::json!({
                            "public_key_sha256": format!("{}Bwc=", "BwcH".repeat(10)),
                            "certificate_sha256": hex,
                            "certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                            "not_before": 1_796_000_000_i64,
                            "not_after": 2_111_360_000_i64,
                            "replaced": false,
                        })
                    );
                    continue;
                }
                "exists" => assert_eq!(
                    detail,
                    "the node has a client identity of transfers in force, and a make without \
                     `replace` keeps it. To make a new one, read `GET`, then send `\"replace\": true` \
                     with that `pin`. It has a new pin, and each primary that pins the old one \
                     then refuses this node until it gets the new pin"
                ),
                "unreadable" => assert_eq!(
                    detail,
                    format!(
                        "the client identity of transfers in force does not read, and a make \
                         without `replace` keeps it: {SENTINEL}. `{{\"replace\": true, \
                         \"pin\": null}}` makes a new one, with a new pin, and each primary that \
                         pins the old one then refuses this node until it gets the new pin"
                    )
                ),
                "busy" => {
                    assert_eq!(
                        detail,
                        "this request was not let in before its deadline, so no change of the \
                         identity started. A directory of the store that it made can stay, and it \
                         holds no key. An earlier answer of `uncertain` can still hold. Read `GET` \
                         before you send a replace"
                    );
                    assert_eq!(answer.retry.as_deref(), Some("5"));
                }
                "unopened" => assert_eq!(
                    detail,
                    format!(
                        "the store of the client identity of transfers did not open: {SENTINEL}"
                    )
                ),
                "unwritten" => assert_eq!(
                    detail,
                    format!(
                        "the change did not take, and the store owes nothing, so the identity of \
                         before stands: {SENTINEL}"
                    )
                ),
                _ => assert_eq!(
                    detail,
                    format!(
                        "whether the change took is not known: {SENTINEL}. The store can still \
                         owe a put-back of the old `current`, from this change or from one before, \
                         and each next change of the store tries it first, which can fail again. \
                         `GET` settles the store first and names the identity that the disk \
                         holds, or answers busy while it cannot settle it. Read `GET`, and \
                         compare the pin, before you send a replace again"
                    )
                ),
            }
            assert_eq!(answer.kind(), kind, "{outcome}");
            assert_eq!(
                answer.retry.is_some(),
                outcome == "busy",
                "{outcome}: {answer:?}"
            );
        }
        // The replaced flag of a replace over each kind of identity.
        for (replaced, flag) in [
            (TransferIdentityReplaced::Readable, true),
            (TransferIdentityReplaced::Unreadable, true),
        ] {
            let maker = Maker::answering(made(replaced));
            let (_dir, state, _token, _control) = served(Role::Admin, &maker, STEP);
            let router = crate::testing::router(state, crate::Door::Socket);
            let answer = call(&router, post("{\"replace\": true}")).await;
            assert_eq!(answer.status, StatusCode::CREATED, "{answer:?}");
            assert_eq!(answer.json()["replaced"], flag, "{replaced:?}");
        }
        // The read of an identity that does not read names the replace, for a full view.
        let door = Fake::new(
            TransferIdentityLook::Unreadable(String::from(SENTINEL)),
            Err(TransferIdentityRefusal::Exists),
        );
        let (_dir, state, admin, _control) = super::served(Role::Admin, &door, STEP);
        let router = crate::testing::router(state, crate::Door::Api);
        let read = call(&router, get(Some(&admin), false)).await;
        assert_eq!(
            read.detail(),
            format!(
                "the client identity of transfers does not read: {SENTINEL}. `POST \
                 /api/node/transfer-identity` with `{{\"replace\": true, \"pin\": null}}` makes a \
                 new one, with a new pin, and each primary that pins the old one then refuses \
                 this node until it gets the new pin"
            )
        );
    });
    assert!(!text.contains(SENTINEL), "{text}");
}

/// A body with no `pin` is `{}`, `{"replace": true}` or `{"replace": false}`, and no other reaches the door.
/// Every other body is refused with the one fixed detail, so no answer repeats a byte of it: 400 for
/// a body that does not read, 422 for one that reads, 415 for one that is not JSON. Then every
/// deletion of one byte from a good body, and every change of one byte to one of 16 bytes, gives
/// the make of a good body or the fixed words. Breaks: read the body into a struct with serde, drop
/// the check of a member named twice, or read with the reader of the settings.
#[test]
fn the_body_with_no_pin_is_one_of_three() {
    let text = captured(|_kept| async move {
        let maker = Maker::new(TransferIdentityLook::Absent);
        let (_dir, state, _token, control) = served(Role::Admin, &maker, STEP);
        let router = crate::testing::router(state, crate::Door::Socket);
        // The three good bodies, each a make of its own: absent, then over the one it made.
        for (body, ask, status) in [
            ("{}", IdentityAsk::Make, StatusCode::CREATED),
            (
                "{\"replace\": false}",
                IdentityAsk::Make,
                StatusCode::CONFLICT,
            ),
            (
                "{\"replace\": true}",
                IdentityAsk::Replace,
                StatusCode::CREATED,
            ),
        ] {
            let before = maker.asked().len();
            let answer = call(&router, post(body)).await;
            assert_eq!(answer.status, status, "{body}: {answer:?}");
            assert_eq!(maker.asked().len(), before + 1, "{body}");
            assert_eq!(maker.asked()[before].0, ask, "{body}");
            assert!(freed(&control).await);
        }
        let asked = maker.asked().len();
        let mut not_utf8 = b"{\"replace\": \"tadoru-sentinel-u".to_vec();
        not_utf8.extend_from_slice(&[0xff, 0xfe]);
        not_utf8.extend_from_slice(b"tadoru-sentinel-u\"}");
        let refused: [(&[u8], StatusCode); 13] = [
            (b"[true]", StatusCode::UNPROCESSABLE_ENTITY),
            (b"[false]", StatusCode::UNPROCESSABLE_ENTITY),
            (
                b"{\"replace\": false, \"replace\": true}",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                b"{\"replace\": true, \"replace\": false}",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                b"{\"replace\": \"tadoru-sentinel-v\"}",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                b"{\"tadoru-sentinel-k\": true}",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (b"{\"replace\": 1}", StatusCode::UNPROCESSABLE_ENTITY),
            (b"{\"replace\": null}", StatusCode::UNPROCESSABLE_ENTITY),
            (
                b"{\"replace\": true, \"tadoru-sentinel-k\": 1}",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (b"{\"replace\": tadoru-sentinel-s", StatusCode::BAD_REQUEST),
            (&not_utf8, StatusCode::BAD_REQUEST),
            (b"null", StatusCode::UNPROCESSABLE_ENTITY),
            (b"", StatusCode::BAD_REQUEST),
        ];
        for (body, status) in refused {
            let shown = String::from_utf8_lossy(body).into_owned();
            let answer = call(&router, post_as(Proof::Socket, body, true)).await;
            assert_eq!(answer.status, status, "{shown}: {answer:?}");
            assert_eq!(answer.kind(), "/problems/unreadable-body", "{shown}");
            assert_eq!(answer.detail(), BODY_WORDS, "{shown}");
            assert!(!answer.body.contains("sentinel"), "{shown}: {answer:?}");
        }
        for body in ["true", "{\"replace\": [true]}"] {
            let answer = call(&router, post(body)).await;
            assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        }
        let answer = call(&router, post_as(Proof::Socket, b"{}", false)).await;
        assert_eq!(
            answer.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{answer:?}"
        );
        assert_eq!(answer.kind(), "/problems/wrong-content-type");
        assert_eq!(
            maker.asked().len(),
            asked,
            "no refused body reached the door"
        );
    });
    assert!(!text.contains("sentinel"), "{text}");

    // Each body one byte away from a good one: the make of a good body or the fixed words. A good
    // body is a good one with its JSON whitespace taken out.
    let json = HeaderMap::from_iter([(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    )]);
    let good = |text: &[u8]| {
        let bare: Vec<u8> = text
            .iter()
            .copied()
            .filter(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
            .collect();
        match &bare[..] {
            b"{}" | b"{\"replace\":false}" => Some(IdentityAsk::Make),
            b"{\"replace\":true}" => Some(IdentityAsk::Replace),
            _ => None,
        }
    };
    let bytes = b" \t\n\"{}:,\\0tfx[\xff\x00";
    let mut cases = 0;
    for body in [&b"{}"[..], b"{\"replace\": true}", b"{\"replace\": false}"] {
        let mut near = Vec::new();
        for at in 0..body.len() {
            let mut deleted = body.to_vec();
            deleted.remove(at);
            near.push(deleted);
            for byte in bytes {
                let mut changed = body.to_vec();
                changed[at] = *byte;
                near.push(changed);
            }
        }
        for text in near {
            cases += 1;
            let shown = String::from_utf8_lossy(&text).into_owned();
            match (ask_of(&json, &text), good(&text)) {
                (Ok(ask), Some(expected)) => assert_eq!(ask, expected, "{shown:?}"),
                (Err(problem), None) => {
                    let value = serde_json::to_value(&problem).unwrap();
                    assert_eq!(value["detail"], BODY_WORDS, "{shown:?}");
                }
                (read, expected) => panic!("{shown:?}: {read:?}, and a good body {expected:?}"),
            }
        }
    }
    assert_eq!(cases, (2 + 17 + 18) * 17);
}

/// The handler checks the caller on its own, with no guard in front of it: a viewer token and an
/// operator token are 403 and reach no door, and so is an operator token on the socket beside the
/// kernel's word. A session needs its forgery token. A socket request with no word and no
/// credential is 401. An admin token, a session with its forgery token and the kernel's word make.
/// The guard in front gives the same answers. Breaks: drop the role check of the handler, read the
/// session with no forgery token, or let the word of the socket win over a token.
#[test]
fn the_handlers_check_the_caller_on_their_own() {
    captured(|_kept| async move {
        let maker = Maker::answering(Err(TransferIdentityRefusal::Exists));
        for guarded in [false, true] {
            let router = |state: ApiState, door| match guarded {
                true => crate::testing::router(state, door),
                false => unguarded(state, door),
            };
            for role in [Role::Viewer, Role::Operator] {
                let (_dir, state, token, _control) = served(role, &maker, STEP);
                for (door, proof) in [
                    (crate::Door::Api, Proof::Token(&token)),
                    (crate::Door::Socket, Proof::SocketToken(&token)),
                ] {
                    let answer =
                        call(&router(state.clone(), door), post_as(proof, b"{}", true)).await;
                    assert_eq!(
                        answer.status,
                        StatusCode::FORBIDDEN,
                        "{role:?} at {door:?}, guarded {guarded}"
                    );
                }
            }
            let (_dir, state, admin, control) = served(Role::Admin, &maker, STEP);
            let api = router(state.clone(), crate::Door::Api);
            let socket = router(state.clone(), crate::Door::Socket);
            assert_eq!(
                call(&socket, post_as(Proof::Nobody, b"{}", true))
                    .await
                    .status,
                StatusCode::UNAUTHORIZED,
                "guarded {guarded}"
            );
            assert_eq!(
                call(&api, post_as(Proof::Socket, b"{}", true)).await.status,
                StatusCode::UNAUTHORIZED,
                "the word on a TCP door, guarded {guarded}"
            );
            assert_eq!(maker.entered(), 0, "guarded {guarded}");
            let (cookie, csrf) = session(&state).await;
            let answer = call(
                &api,
                post_as(
                    Proof::Session {
                        cookie: &cookie,
                        csrf: None,
                    },
                    b"{}",
                    true,
                ),
            )
            .await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "guarded {guarded}");
            assert_eq!(maker.entered(), 0, "guarded {guarded}");
            let made = [
                (&api, post_as(Proof::Token(&admin), b"{}", true)),
                (
                    &api,
                    post_as(
                        Proof::Session {
                            cookie: &cookie,
                            csrf: Some(&csrf),
                        },
                        b"{}",
                        true,
                    ),
                ),
                (&socket, post("{}")),
            ];
            for (at, request) in made {
                let before = maker.entered();
                let answer = call(at, request).await;
                assert_eq!(
                    answer.status,
                    StatusCode::CONFLICT,
                    "guarded {guarded}: {answer:?}"
                );
                assert_eq!(maker.entered(), before + 1, "guarded {guarded}");
                assert!(freed(&control).await);
            }
            maker.entered.store(0, Ordering::SeqCst);
        }
    });
}

/// The row of the guard of the make: an admin, the socket's word, a small body, and not wiped,
/// because the body holds no secret. Break: give the row the right to change the node, or take the socket.
#[test]
fn the_row_of_the_make() {
    use crate::guard::{Needs, SMALL_BODY, row};
    let route = row(&axum::http::Method::POST, PATH).unwrap();
    assert_eq!(
        (route.needs, route.socket.counts(), route.body, route.wiped),
        (Needs::Admin, true, SMALL_BODY, false)
    );
    assert_eq!(SMALL_BODY, 16 * 1024);
}

/// The document names the make with each answer. The answer of a make is the five fields and
/// `replaced`, each required, and the body is the two optional members `pin`, which can be null, and `replace`. No field can hold
/// a key. Break: leave the 409 out of the document, or `replaced` out of the answer.
#[test]
fn the_document_names_the_make_and_no_key() {
    let document: serde_json::Value =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let post = &document["paths"]["/api/node/transfer-identity"]["post"];
    let description = post["description"].as_str().unwrap_or_default();
    assert!(
        description.contains(
            "Role: `admin`. On the socket, the server's own uid or root needs no credential."
        ),
        "{description}"
    );
    for status in [
        "201", "400", "401", "403", "409", "413", "415", "422", "429", "503",
    ] {
        assert!(post["responses"][status].is_object(), "{status}: {post}");
    }
    assert_eq!(
        post["responses"]["201"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/TransferIdentityMade"
    );
    assert_eq!(
        post["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/TransferIdentityAsk"
    );
    let ids: Vec<&str> = document["paths"]["/api/node/transfer-identity"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|operation| operation["operationId"].as_str())
        .collect();
    assert_eq!(ids, ["read_transfer_identity", "make_transfer_identity"]);
    let schema = &document["components"]["schemas"]["TransferIdentityMade"];
    let mut fields: Vec<&str> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "certificate",
            "certificate_sha256",
            "not_after",
            "not_before",
            "public_key_sha256",
            "replaced"
        ]
    );
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    required.sort_unstable();
    assert_eq!(required, fields);
    for field in &fields {
        for word in ["key", "private", "pem"] {
            assert!(
                *field == "public_key_sha256" || !field.contains(word),
                "{field} names {word}"
            );
        }
    }
    let ask = &document["components"]["schemas"]["TransferIdentityAsk"];
    let members: Vec<&String> = ask["properties"].as_object().unwrap().keys().collect();
    assert_eq!(members, ["pin", "replace"]);
    assert_eq!(
        ask["properties"]["pin"]["type"],
        serde_json::json!(["string", "null"]),
        "{ask}"
    );
    assert!(
        ask["required"]
            .as_array()
            .is_none_or(|required| required.is_empty()),
        "{ask}"
    );
}
