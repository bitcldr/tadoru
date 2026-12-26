//! `GET /api/node/transfer-identity` over a door of a test in place of the store: each state and
//! its answer, who reads the reason, the roles and the socket, one open at a time within the wait
//! of a read, and the document. The tests of `POST` are in `make`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use axum::body::Body;
use axum::http::Request;
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::*;

mod make;

/// The bound of every wait of these tests. None of them passes by waiting it out.
const HANG: Duration = Duration::from_secs(10);

/// The bound of a wait for a step of the route.
const STEP: Duration = Duration::from_secs(5);

/// The reason that the door gives, which only a full view may read.
const SENTINEL: &str = "tadoru-sentinel-r";

/// A door of a test: what `known` gives, what `opened` answers, and a gate that holds `opened`.
struct Fake {
    known: Mutex<TransferIdentityLook>,
    /// The answer of each `opened`. An answer of a look becomes what `known` gives.
    answer: Mutex<Result<TransferIdentityLook, TransferIdentityRefusal>>,
    /// While true, each `opened` waits, at most [`HANG`].
    held: Mutex<bool>,
    released: Condvar,
    opens: AtomicUsize,
    makes: AtomicUsize,
    deadlines: Mutex<Vec<Instant>>,
}

impl Fake {
    fn new(
        known: TransferIdentityLook,
        answer: Result<TransferIdentityLook, TransferIdentityRefusal>,
    ) -> Arc<Self> {
        Arc::new(Self {
            known: Mutex::new(known),
            answer: Mutex::new(answer),
            held: Mutex::new(false),
            released: Condvar::new(),
            opens: AtomicUsize::new(0),
            makes: AtomicUsize::new(0),
            deadlines: Mutex::new(Vec::new()),
        })
    }

    /// A store that no call opened yet, which opens to `answer`.
    fn cold(answer: Result<TransferIdentityLook, TransferIdentityRefusal>) -> Arc<Self> {
        Self::new(TransferIdentityLook::Unasked, answer)
    }

    fn hold(&self) {
        *self.held.lock().unwrap() = true;
    }

    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.released.notify_all();
    }

    fn opens(&self) -> usize {
        self.opens.load(Ordering::SeqCst)
    }
}

impl IdentityDoor for Fake {
    fn known(&self) -> TransferIdentityLook {
        self.known.lock().unwrap().clone()
    }

    fn opened(&self, deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        self.deadlines.lock().unwrap().push(deadline);
        let end = Instant::now() + HANG;
        let mut held = self.held.lock().unwrap();
        while *held && Instant::now() < end {
            held = self.released.wait_timeout(held, STEP).unwrap().0;
        }
        drop(held);
        let answer = self.answer.lock().unwrap().clone();
        if let Ok(look) = &answer {
            *self.known.lock().unwrap() = look.clone();
        }
        answer
    }

    fn make(
        &self,
        _ask: IdentityAsk,
        _deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal> {
        self.makes.fetch_add(1, Ordering::SeqCst);
        Err(TransferIdentityRefusal::Exists)
    }
}

/// The facts of an identity that reads, with fingerprints that a test writes out by hand.
fn facts() -> TransferIdentityFacts {
    TransferIdentityFacts {
        fingerprints: tadoru_core::Fingerprints {
            certificate: [0xAB; 32],
            public_key: [0x02; 32],
        },
        certificate: String::from("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
        not_before: 1_796_000_000,
        not_after: 2_111_360_000,
    }
}

/// A server with a caller of `role`, its token, and `door` behind the route, whose reads wait
/// `wait`.
fn served(
    role: Role,
    door: &Arc<Fake>,
    wait: Duration,
) -> (tempfile::TempDir, ApiState, String, IdentityControl) {
    let (dir, state, _manager, token) = crate::testing::served_as(role);
    let door: Arc<dyn IdentityDoor> = Arc::clone(door) as Arc<dyn IdentityDoor>;
    let control = IdentityControl::new(door).with_look_wait(wait);
    let state = ApiState {
        transfer_identity: Some(control.clone()),
        ..state
    };
    (dir, state, token, control)
}

/// A `GET` of the route, with the bearer `token` where given, and the kernel's word of uid 998
/// where `local`, as the accept loop of the socket inserts it.
fn get(token: Option<&str>, local: bool) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(PATH);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut request = builder.body(Body::empty()).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    request
}

/// The answer of one call: the status, the `Retry-After`, and the body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    retry: Option<String>,
    body: String,
}

impl Answer {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }

    fn kind(&self) -> String {
        self.json()["type"].as_str().unwrap_or_default().to_owned()
    }

    fn detail(&self) -> String {
        self.json()["detail"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

async fn call(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = tokio::time::timeout(HANG, router.clone().oneshot(request))
        .await
        .expect("the route answered within the bound")
        .unwrap();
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

/// The routes with no guard of the role, so each handler is held to its own checks. A TCP door
/// gets the client of a TCP peer, and the socket none.
fn unguarded(state: ApiState, door: crate::Door) -> axum::Router {
    async fn remote(mut request: axum::extract::Request) -> axum::extract::Request {
        let peer =
            tadoru_core::PeerAddress::new(std::net::SocketAddr::from(([192, 0, 2, 9], 40000)))
                .expect("not mapped");
        request.extensions_mut().insert(crate::guard::Remote {
            peer,
            client: peer.ip(),
        });
        request
    }
    let router = axum::Router::new()
        .nest("/api", crate::routes::router())
        .with_state(state);
    match door {
        crate::Door::Socket => router,
        crate::Door::Api | crate::Door::Console => {
            router.layer(axum::middleware::map_request(remote))
        }
    }
    .layer(axum::Extension(door))
}

/// An identity that reads is 200 with its five fields, written out by hand, and no field of a key.
/// A store with no identity is 404. Control: the door reads no file for either, so `opened` never
/// runs. Break: map `Absent` to 200, or the fingerprint of the key to `certificate_sha256`.
#[tokio::test]
async fn an_identity_that_reads_is_200_and_none_is_404() {
    let ready = Fake::new(
        TransferIdentityLook::Ready(facts()),
        Err(TransferIdentityRefusal::Exists),
    );
    let (_dir, state, token, _control) = served(Role::Operator, &ready, STEP);
    let router = crate::testing::router(state, crate::Door::Api);
    let answer = call(&router, get(Some(&token), false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    let hex = ["AB"; 32].join(":");
    assert_eq!(
        answer.json(),
        serde_json::json!({
            "public_key_sha256": format!("{}AgI=", "AgIC".repeat(10)),
            "certificate_sha256": hex,
            "certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "not_before": 1_796_000_000_i64,
            "not_after": 2_111_360_000_i64,
        })
    );
    assert_eq!(ready.opens(), 0);

    let absent = Fake::new(
        TransferIdentityLook::Absent,
        Err(TransferIdentityRefusal::Exists),
    );
    let (_dir, state, token, _control) = served(Role::Operator, &absent, STEP);
    let router = crate::testing::router(state, crate::Door::Api);
    let answer = call(&router, get(Some(&token), false)).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND, "{answer:?}");
    assert_eq!(answer.kind(), "/problems/transfer-identity-absent");
    assert_eq!(absent.opens(), 0);
    assert_eq!(
        ready.makes.load(Ordering::SeqCst) + absent.makes.load(Ordering::SeqCst),
        0
    );
}

/// An identity that does not read and a store that did not open are 503, each with its own type.
/// An admin token and the socket with the kernel's word read the reason in `detail`. An operator
/// token reads fixed words that say who sees it, and no byte of the reason. Break: give the reason
/// to an operator, or map `Unreadable` to 404.
#[tokio::test]
async fn the_reason_goes_to_a_full_view_alone() {
    let cases = [
        (
            "unreadable",
            Fake::new(
                TransferIdentityLook::Unreadable(String::from(SENTINEL)),
                Err(TransferIdentityRefusal::Exists),
            ),
            "/problems/transfer-identity-unreadable",
            "the client identity of transfers does not read. An admin, or the socket of the \
             server's own user, sees the reason",
        ),
        (
            "unopened",
            Fake::cold(Err(TransferIdentityRefusal::Unopened(String::from(
                SENTINEL,
            )))),
            "/problems/transfer-identity-unopened",
            "the store of the client identity of transfers did not open. An admin, or the socket \
             of the server's own user, sees the reason",
        ),
    ];
    for (name, door, kind, coarse) in cases {
        // An admin token, and the socket with the kernel's word and no credential.
        let (_dir, state, admin, _control) = served(Role::Admin, &door, STEP);
        let api = crate::testing::router(state.clone(), crate::Door::Api);
        let socket = crate::testing::router(state, crate::Door::Socket);
        for (who, answer) in [
            ("admin", call(&api, get(Some(&admin), false)).await),
            ("socket", call(&socket, get(None, true)).await),
        ] {
            assert_eq!(
                answer.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{name} {who}"
            );
            assert_eq!(answer.kind(), kind, "{name} {who}");
            assert!(
                answer.detail().contains(SENTINEL),
                "{name} {who}: {answer:?}"
            );
            assert_eq!(answer.retry, None, "{name} {who}");
        }
        let (_dir, state, operator, _control) = served(Role::Operator, &door, STEP);
        let api = crate::testing::router(state, crate::Door::Api);
        let answer = call(&api, get(Some(&operator), false)).await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
        assert_eq!(answer.kind(), kind, "{name}");
        assert_eq!(answer.detail(), coarse, "{name}");
        assert!(!answer.body.contains(SENTINEL), "{name}: {answer:?}");
        assert!(!answer.body.contains("sentinel"), "{name}: {answer:?}");
    }
}

/// A store that a backup held until the deadline is 503 `busy` with `Retry-After: 5`, and its
/// words are fixed, also for an admin. So is a store that owes a put-back of `current` that
/// failed. A state with no door is 503 `unavailable`. Break: map a `Busy` or an `Uncertain` of the
/// door to `unopened`, or leave out the header.
#[tokio::test]
async fn a_held_store_is_busy_and_no_door_is_unavailable() {
    let door = Fake::cold(Err(TransferIdentityRefusal::Busy(String::from(SENTINEL))));
    let (_dir, state, admin, _control) = served(Role::Admin, &door, STEP);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let answer = call(&router, get(Some(&admin), false)).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
    assert_eq!(answer.kind(), "/problems/transfer-identity-busy");
    assert_eq!(answer.retry.as_deref(), Some("5"));
    assert!(!answer.body.contains(SENTINEL), "{answer:?}");
    assert_eq!(door.opens(), 1);

    // A store that owes a put-back that failed asks for a read again too, and repeats nothing.
    let owing = Fake::cold(Err(TransferIdentityRefusal::Uncertain(String::from(
        SENTINEL,
    ))));
    let (_dir, owes, admin, _control) = served(Role::Admin, &owing, STEP);
    let answer = call(
        &crate::testing::router(owes, crate::Door::Api),
        get(Some(&admin), false),
    )
    .await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
    assert_eq!(answer.kind(), "/problems/transfer-identity-busy");
    assert_eq!(answer.retry.as_deref(), Some("5"));
    assert!(!answer.body.contains(SENTINEL), "{answer:?}");

    let state = ApiState {
        transfer_identity: None,
        ..state
    };
    let router = crate::testing::router(state, crate::Door::Api);
    let answer = call(&router, get(Some(&admin), false)).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
    assert_eq!(answer.kind(), "/problems/unavailable");
}

/// A store whose change is not settled reads as `Unasked`, so a read opens the door, as for a
/// store that did not open. Where the door still finds the change not settled, the read is
/// 503 `busy` and names no pin: for a refusal `Busy`, and for a look that is still `Unasked`. Where
/// the door settles it, the read names the identity. Breaks: answer `Unasked` with no open (the
/// door is not called); map `Unasked` to `unopened`.
#[tokio::test]
async fn a_change_that_is_not_settled_is_busy_and_names_no_pin() {
    for answer in [
        Err(TransferIdentityRefusal::Busy(String::from(
            "a change of the client identity of transfers is not settled yet",
        ))),
        Ok(TransferIdentityLook::Unasked),
    ] {
        let door = Fake::new(TransferIdentityLook::Unasked, answer.clone());
        let (_dir, state, admin, _control) = served(Role::Admin, &door, STEP);
        let router = crate::testing::router(state, crate::Door::Api);
        let got = call(&router, get(Some(&admin), false)).await;
        assert_eq!(
            door.opens(),
            1,
            "{answer:?}: the read did not open the door"
        );
        assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE, "{got:?}");
        assert_eq!(got.kind(), "/problems/transfer-identity-busy", "{got:?}");
        assert_eq!(got.retry.as_deref(), Some("5"));
        assert!(!got.body.contains("public_key_sha256"), "{got:?}");
    }
    let door = Fake::new(
        TransferIdentityLook::Unasked,
        Ok(TransferIdentityLook::Ready(facts())),
    );
    let (_dir, state, admin, _control) = served(Role::Admin, &door, STEP);
    let router = crate::testing::router(state, crate::Door::Api);
    let got = call(&router, get(Some(&admin), false)).await;
    assert_eq!(got.status, StatusCode::OK, "{got:?}");
    assert_eq!(door.opens(), 1);
}

/// The route needs an operator, and takes the socket's word. Through the guard: a viewer token is
/// 403, the socket with the word and no credential reads, and the same word on a TCP door is 401.
/// With no guard, the handler refuses the same callers on its own. Break: take the role check out
/// of the handler, or give the row the right to view the node.
#[tokio::test]
async fn the_route_needs_an_operator_or_the_socket() {
    let door = Fake::new(
        TransferIdentityLook::Ready(facts()),
        Err(TransferIdentityRefusal::Exists),
    );
    let (_dir, state, viewer, _control) = served(Role::Viewer, &door, STEP);
    for guarded in [true, false] {
        let at = |at: crate::Door| match guarded {
            true => crate::testing::router(state.clone(), at),
            false => unguarded(state.clone(), at),
        };
        let api = at(crate::Door::Api);
        let socket = at(crate::Door::Socket);
        let console = at(crate::Door::Console);
        assert_eq!(
            call(&api, get(Some(&viewer), false)).await.status,
            StatusCode::FORBIDDEN,
            "a viewer, guarded {guarded}"
        );
        assert_eq!(
            call(&socket, get(Some(&viewer), true)).await.status,
            StatusCode::FORBIDDEN,
            "a viewer on the socket decides over the word, guarded {guarded}"
        );
        assert_eq!(
            call(&socket, get(None, true)).await.status,
            StatusCode::OK,
            "the socket's word, guarded {guarded}"
        );
        assert_eq!(
            call(&socket, get(None, false)).await.status,
            StatusCode::UNAUTHORIZED,
            "the socket with no word, guarded {guarded}"
        );
        for tcp in [&api, &console] {
            assert_eq!(
                call(tcp, get(None, true)).await.status,
                StatusCode::UNAUTHORIZED,
                "the word on a TCP door, guarded {guarded}"
            );
        }
    }
    let (_dir, state, operator, _control) = served(Role::Operator, &door, STEP);
    let answer = call(
        &unguarded(state, crate::Door::Api),
        get(Some(&operator), false),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
}

/// The row of the guard: an operator, the socket's word, and no body. Break: take the socket from
/// the row.
#[test]
fn the_row_of_the_guard() {
    use crate::guard::{Needs, row};
    let route = row(&axum::http::Method::GET, PATH).unwrap();
    assert_eq!(
        (route.needs, route.socket.counts(), route.body),
        (Needs::modify(tadoru_core::rights::Section::Node), true, 0)
    );
    assert_eq!(PATH, "/api/node/transfer-identity");
}

/// Eight reads at once of a store that no call opened run one open. The test waits until the door
/// holds one `opened` and seven reads wait for the permit, then lets the open end: all eight are
/// 200, from the one open. Break: no permit (eight opens, and no read waits), or no read of `known`
/// after the permit (a second open).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gets_at_once_run_one_open() {
    let door = Fake::cold(Ok(TransferIdentityLook::Ready(facts())));
    door.hold();
    let (_dir, state, operator, control) = served(Role::Operator, &door, Duration::from_secs(30));
    let counted = hooks::count(&control.opening);
    let router = crate::testing::router(state, crate::Door::Api);
    let reads: Vec<_> = (0..8)
        .map(|_| {
            let (router, operator) = (router.clone(), operator.clone());
            tokio::spawn(async move { call(&router, get(Some(&operator), false)).await })
        })
        .collect();
    let met = crate::testing::within(STEP, || door.opens() == 1 && counted.waiters() == 7).await;
    door.release();
    assert!(
        met,
        "one open held and seven reads waited: {} opens, {} waiters",
        door.opens(),
        counted.waiters()
    );
    for read in reads {
        let answer = tokio::time::timeout(HANG, read).await.unwrap().unwrap();
        assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    }
    assert_eq!(door.opens(), 1);
}

/// A read whose open outlasts its wait is 503 `busy`, and the open goes on. A second read while
/// the open runs is `busy` too, and starts no second open. Once the open ends, a read is 200 from
/// what it opened. Break: no bound on the wait (the first read waits for the open), or a second
/// worker (two opens).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_open_is_busy_and_ends_later() {
    let door = Fake::cold(Ok(TransferIdentityLook::Ready(facts())));
    door.hold();
    let (_dir, state, operator, control) = served(Role::Operator, &door, Duration::from_millis(50));
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    for read in ["first", "second"] {
        let answer = call(&router, get(Some(&operator), false)).await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{read}: {answer:?}"
        );
        assert_eq!(answer.kind(), "/problems/transfer-identity-busy", "{read}");
        assert_eq!(answer.retry.as_deref(), Some("5"), "{read}");
    }
    assert_eq!(door.opens(), 1, "the second read started no open");
    door.release();
    // The same door and permit, with a wait that outlasts the end of the open.
    let state = ApiState {
        transfer_identity: Some(control.with_look_wait(STEP)),
        ..state
    };
    let router = crate::testing::router(state, crate::Door::Api);
    let answer = call(&router, get(Some(&operator), false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    assert_eq!(door.opens(), 1);
}

/// The door gets a deadline of admission at three quarters of the wait of the read, counted from
/// the start of the wait, so an open that the store lets in late ends before the read gives up.
/// The clock of the runtime is paused, so it moves only where every task waits for a timer, and
/// never while the door runs on its blocking thread: the read first waits 100 ms of that clock for
/// the permit, which the test holds, and the deadline is still 600 ms after the start, exactly.
/// Break: give the door the end of the wait, or count the three quarters from the permit.
#[tokio::test(start_paused = true)]
async fn the_door_gets_three_quarters_of_the_wait() {
    let door = Fake::cold(Ok(TransferIdentityLook::Absent));
    let control = IdentityControl::new(Arc::clone(&door) as Arc<dyn IdentityDoor>)
        .with_look_wait(Duration::from_millis(800));
    let held = Arc::clone(&control.opening).try_acquire_owned().unwrap();
    let start = tokio::time::Instant::now();
    let read = tokio::spawn({
        let control = control.clone();
        async move { control.look().await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(door.opens(), 0, "the read waits for the permit");
    drop(held);
    let looked = tokio::time::timeout(HANG, read).await.unwrap().unwrap();
    assert!(matches!(looked, Looked::Look(TransferIdentityLook::Absent)));
    let deadlines = door.deadlines.lock().unwrap().clone();
    assert_eq!(
        deadlines,
        [(start + Duration::from_millis(600)).into_std()],
        "the deadline, {:?} after the start",
        deadlines
            .iter()
            .map(|deadline| deadline.saturating_duration_since(start.into_std()))
            .collect::<Vec<_>>()
    );
}

/// The document names the route with its answers, and the schema of the answer holds the five
/// fields alone, each required, and no field that could hold a key. Its description names the
/// roles. Break: leave the 404 out of the document, add a field of the key, or drop the role line.
#[test]
fn the_document_names_the_route_and_no_key() {
    let document: serde_json::Value =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let get = &document["paths"]["/api/node/transfer-identity"]["get"];
    let description = get["description"].as_str().unwrap_or_default();
    assert!(
        description.contains(
            "Role: `operator` or `admin`. On the socket, the server's own uid or root needs no \
             credential."
        ),
        "{description}"
    );
    for status in ["200", "401", "403", "404", "503"] {
        assert!(get["responses"][status].is_object(), "{status}: {get}");
    }
    assert_eq!(
        get["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/TransferIdentity"
    );
    let schema = &document["components"]["schemas"]["TransferIdentity"];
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
            "public_key_sha256"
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
    for field in fields {
        for word in ["key", "private", "pem"] {
            assert!(
                field == "public_key_sha256" || !field.contains(word),
                "{field} names {word}"
            );
        }
    }
}
