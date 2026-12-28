//! The route `POST /api/dns-client` through the real router and its guards, with a scripted task
//! at the other end of the channel in place of the task of the binary: the roles and the proofs,
//! the handler's own check after the body, the rules of a body, each refusal of the control, each
//! outcome, the actor, and the document. Each wait
//! ends on a signal of the code, at a paused clock, or at a bound of seconds that fails rather than
//! hangs.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{Role, Transport};
use tokio::sync::{mpsc, oneshot};
use tower::ServiceExt as _;

use super::super::{
    Accepted, DnsClientAsk, DnsClientAttempt, DnsClientAttemptOutcome, DnsClientRequest,
    DnsClientServer, DnsClientTransport, MOST_ENTRIES, Unanswered, Unconverted,
};
use super::*;

/// The bound of every wait that no clock of the test ends. None of them passes by waiting it out.
const BOUND: Duration = Duration::from_secs(10);

/// A reply of ID 0x1234 to `a. A IN`, with the record `a. 300 IN A 192.0.2.1`.
fn small() -> Vec<u8> {
    [
        &[0x12, 0x34, 0x81, 0x80][..],
        &[0, 1, 0, 1, 0, 0, 0, 0],
        &[1, b'a', 0, 0, 1, 0, 1],
        &[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1],
    ]
    .concat()
}

/// A reply to `. A IN` with `count` A records of the root.
fn many(count: u16) -> Vec<u8> {
    let mut out = [
        &[0x12, 0x34, 0x81, 0x80][..],
        &[0, 1],
        &count.to_be_bytes(),
        &[0, 0, 0, 0],
    ]
    .concat();
    out.extend_from_slice(&[0, 0, 1, 0, 1]);
    for _ in 0..count {
        out.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
    }
    out
}

fn server() -> DnsClientServer {
    DnsClientServer {
        address: Some("192.0.2.53".parse().unwrap()),
        port: 53,
        certificate_name: None,
        path: None,
        host_name: None,
        resolved: Vec::new(),
    }
}

fn attempt(transport: DnsClientTransport, outcome: DnsClientAttemptOutcome) -> DnsClientAttempt {
    DnsClientAttempt {
        transport,
        outcome,
        problem: None,
        handshake_us: None,
        elapsed_us: 900,
        size: Some(32),
        status: None,
        content_type: None,
        dropped_datagrams: None,
        age: None,
    }
}

/// A query whose one UDP attempt answered with `octets`.
fn answered(octets: Vec<u8>) -> Unconverted {
    Unconverted::answered(
        server(),
        vec![attempt(
            DnsClientTransport::Udp,
            DnsClientAttemptOutcome::Answered,
        )],
        octets,
    )
}

/// What the scripted task does with the next ask.
enum Step {
    /// Accept, and send this.
    Answer(Unconverted),
    /// Refuse with each address and its rule.
    Refuse(Vec<RefusedAddress>),
    /// Drop the ask before any decision.
    DropAsk,
    /// Accept, and drop the way back.
    AcceptDrop,
    /// Accept, and keep the query until the test lets it go.
    Hold(oneshot::Receiver<Unconverted>),
}

/// The task of a test in place of the binary. An ask with no step answers with [`small`].
#[derive(Default)]
struct Script {
    steps: Mutex<VecDeque<Step>>,
    seen: Mutex<Vec<(DnsClientRequest, String)>>,
}

impl Script {
    fn then(&self, step: Step) {
        self.steps.lock().unwrap().push_back(step);
    }

    fn seen(&self) -> Vec<(DnsClientRequest, String)> {
        self.seen.lock().unwrap().clone()
    }

    fn asks(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

/// Answer each ask of `asks` by `script`.
async fn run(script: Arc<Script>, mut asks: mpsc::Receiver<DnsClientAsk>) {
    while let Some(ask) = asks.recv().await {
        script
            .seen
            .lock()
            .unwrap()
            .push((ask.request().clone(), ask.actor().as_str().to_owned()));
        let step = script.steps.lock().unwrap().pop_front();
        match step.unwrap_or_else(|| Step::Answer(answered(small()))) {
            Step::Refuse(addresses) => ask.refuse(addresses),
            Step::DropAsk => drop(ask),
            Step::Answer(reply) => {
                if let Ok(Accepted { reply: back, .. }) = ask.accept() {
                    back.send(reply);
                }
            }
            Step::AcceptDrop => drop(ask.accept()),
            Step::Hold(release) => {
                if let Ok(accepted) = ask.accept() {
                    tokio::spawn(async move {
                        if let Ok(reply) = release.await {
                            accepted.reply.send(reply);
                        }
                    });
                }
            }
        }
    }
}

/// A server with a caller of `role`, its token, and the scripted task behind the route.
fn served(role: Role) -> (tempfile::TempDir, ApiState, String, Arc<Script>) {
    let (dir, state, _manager, token) = crate::testing::served_as(role);
    let (control, asks) = DnsClientControl::channel();
    let script = Arc::new(Script::default());
    tokio::spawn(run(Arc::clone(&script), asks));
    let state = ApiState {
        dns_client: Some(control),
        ..state
    };
    (dir, state, token, script)
}

/// A session cookie of the tester for a TCP door, whose forgery token is `the-forgery-token`.
fn session(state: &ApiState) -> String {
    let now = crate::routes::now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    assert!(
        state
            .auth
            .start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-forgery-token"),
                    created_at: UnixSeconds::new(now),
                    expires_at: UnixSeconds::new(now + 600),
                },
                &tester.mark,
                None
            )
            .unwrap()
            .is_done()
    );
    format!("{}={}", crate::auth::TCP_COOKIE, whole.expose())
}

/// How a request proves its caller.
#[derive(Clone, Copy)]
enum Proof<'a> {
    Nobody,
    Token(&'a str),
    Session {
        cookie: &'a str,
        csrf: Option<&'a str>,
    },
    /// A bearer token and a session cookie with its forgery token, at once.
    Both {
        token: &'a str,
        cookie: &'a str,
    },
}

/// A request of the route with `body`, as JSON.
fn ask(proof: Proof<'_>, body: Body) -> Request<Body> {
    asked(proof, "application/json", body)
}

fn asked(proof: Proof<'_>, content_type: &str, body: Body) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(PATH)
        .header("content-type", content_type);
    match proof {
        Proof::Nobody => {}
        Proof::Token(token) => builder = builder.header("authorization", format!("Bearer {token}")),
        Proof::Session { cookie, csrf } => {
            builder = builder.header("cookie", cookie);
            if let Some(csrf) = csrf {
                builder = builder.header(auth::CSRF_HEADER, csrf);
            }
        }
        Proof::Both { token, cookie } => {
            builder = builder
                .header("authorization", format!("Bearer {token}"))
                .header("cookie", cookie)
                .header(auth::CSRF_HEADER, "the-forgery-token");
        }
    }
    builder.body(body).unwrap()
}

/// The body of a question of `a.test` to `server`.
fn to(server: &str) -> Body {
    Body::from(serde_json::json!({"server": server, "name": "a.test"}).to_string())
}

/// The status, the headers and the body of one call.
async fn call(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, body)
}

/// The same, within [`BOUND`].
async fn within(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    tokio::time::timeout(BOUND, call(router, request))
        .await
        .expect("the route answered within the bound")
}

/// Assert a problem: its literal status, its type, and its content type.
fn refused_with(
    (status, headers, body): &(StatusCode, axum::http::HeaderMap, serde_json::Value),
    want: StatusCode,
    kind: &str,
) {
    assert_eq!(*status, want, "{body}");
    assert_eq!(body["type"], format!("/problems/{kind}"), "{body}");
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/problem+json",
        "{body}"
    );
}

/// A body that tells the test when the guard first reads it, then waits for its bytes. The guard
/// reads a body only after it proved the caller.
struct Held {
    first: Option<oneshot::Sender<()>>,
    parts: mpsc::Receiver<axum::body::Bytes>,
}

impl hyper::body::Body for Held {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(first) = self.first.take() {
            let _ = first.send(());
        }
        self.parts
            .poll_recv(cx)
            .map(|part| part.map(|bytes| Ok(hyper::body::Frame::data(bytes))))
    }
}

/// A held body, the signal of its first read, and the sender of its bytes.
fn held() -> (Body, oneshot::Receiver<()>, mpsc::Sender<axum::body::Bytes>) {
    let (first, read) = oneshot::channel();
    let (send, parts) = mpsc::channel(1);
    let body = Body::new(Held {
        first: Some(first),
        parts,
    });
    (body, read, send)
}

/// Wait until the budgets of the bodies of `state` are whole again.
async fn budget_whole(state: &ApiState) {
    let whole = (crate::guard::OPEN_BUDGET, crate::guard::PROTECTED_BUDGET);
    tokio::time::timeout(BOUND, async {
        while state.bodies.left() != whole {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the budget of the bodies is whole again");
}

/// An operator's token asks, the task answers, and the answer holds the message and the time of
/// the attempt. Break: answer 202 with no body, or leave the conversion out.
#[tokio::test]
async fn an_operator_gets_the_reply_of_the_task() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = within(&router, ask(Proof::Token(&token), to("192.0.2.53"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "answered", "{body}");
    assert_eq!(body["attempts"][0]["elapsed_us"], 900, "{body}");
    assert_eq!(body["message"]["answer"][0]["data"], "192.0.2.1", "{body}");
    assert_eq!(script.asks(), 1);
}

/// Each role and each proof gets what the row and the handler say, with the literal type of its
/// problem. Only the cases of 200 reach the task. The socket's word counts on a row that takes it
/// (the control, `GET /api/server`) and not here. The guard and the handler each refuse, so a break
/// of one alone passes here: `the_handler_proves_the_caller_after_the_body` holds the handler, and
/// `the_routes_that_refuse_the_socket_have_the_flag_false` the row. Break: give the row
/// the right to view the node, and ask for that right in the handler.
#[tokio::test]
async fn each_role_and_proof_gets_its_status() {
    for (role, want) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, token, script) = served(role);
        let router = crate::testing::router(state, crate::Door::Api);
        let answer = within(&router, ask(Proof::Token(&token), to("192.0.2.53"))).await;
        match want {
            StatusCode::OK => assert_eq!(answer.0, StatusCode::OK, "{}", answer.2),
            _ => refused_with(&answer, want, "forbidden"),
        }
        assert_eq!(script.asks(), usize::from(want == StatusCode::OK));
    }
    let (_dir, state, _token, script) = served(Role::Operator);
    let cookie = session(&state);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    for csrf in [None, Some("wrong")] {
        let answer = within(
            &router,
            ask(
                Proof::Session {
                    cookie: &cookie,
                    csrf,
                },
                to("192.0.2.53"),
            ),
        )
        .await;
        refused_with(&answer, StatusCode::FORBIDDEN, "forgery-token");
    }
    let answer = within(&router, ask(Proof::Nobody, to("192.0.2.53"))).await;
    refused_with(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    assert_eq!(script.asks(), 0);
    let (status, _, body) = within(
        &router,
        ask(
            Proof::Session {
                cookie: &cookie,
                csrf: Some("the-forgery-token"),
            },
            to("192.0.2.53"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(script.asks(), 1);

    let socket = crate::testing::router(state, crate::Door::Socket);
    let with_word = |request: Request<Body>| {
        let mut request = request;
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        request
    };
    let control = Request::builder()
        .method("GET")
        .uri("/api/server")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = within(&socket, with_word(control)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the socket's word counts on /api/server"
    );
    let answer = within(&socket, with_word(ask(Proof::Nobody, to("192.0.2.53")))).await;
    refused_with(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    assert_eq!(script.asks(), 1, "the socket's word asks nothing");
}

/// The socket with an operator's token asks. Break: refuse every request of the socket.
#[tokio::test]
async fn a_token_on_the_socket_asks() {
    let (_dir, state, token, script) = served(Role::Operator);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (status, _, body) = within(&socket, ask(Proof::Token(&token), to("192.0.2.53"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(script.asks(), 1);
}

/// The handler proves the caller again after the body. The guard proves an
/// operator and starts to read the body. While the body waits, the account becomes a viewer, and
/// the answer is 403 with no ask. While another body waits, the token is revoked, and the answer is
/// 401. Each time the budget of the bodies is whole again. Break: replace `auth::writer` with
/// `auth::reader` in the handler.
#[tokio::test]
async fn the_handler_proves_the_caller_after_the_body() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    let now = crate::routes::now_seconds();

    let (body, read, send) = held();
    let asking = {
        let (router, token) = (router.clone(), token.clone());
        tokio::spawn(async move { within(&router, ask(Proof::Token(&token), body)).await })
    };
    tokio::time::timeout(BOUND, read)
        .await
        .expect("the guard reads the body")
        .unwrap();
    state
        .auth
        .change_account(
            &tester.id,
            &state::Change {
                role: Some(Role::Viewer),
                ..state::Change::default()
            },
            state::Vouch::Host,
            &by,
            UnixSeconds::new(now),
        )
        .unwrap();
    send.send(axum::body::Bytes::from(
        r#"{"server": "192.0.2.53", "name": "a.test"}"#,
    ))
    .await
    .unwrap();
    drop(send);
    let answer = asking.await.unwrap();
    refused_with(&answer, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(script.asks(), 0);
    budget_whole(&state).await;

    state
        .auth
        .change_account(
            &tester.id,
            &state::Change {
                role: Some(Role::Operator),
                ..state::Change::default()
            },
            state::Vouch::Host,
            &by,
            UnixSeconds::new(now),
        )
        .unwrap();
    let (body, read, send) = held();
    let asking = {
        let (router, token) = (router.clone(), token.clone());
        tokio::spawn(async move { within(&router, ask(Proof::Token(&token), body)).await })
    };
    tokio::time::timeout(BOUND, read)
        .await
        .expect("the guard reads the body")
        .unwrap();
    let id = tadoru_core::Presented::parse(&token).unwrap().id;
    let asker = state::Asker {
        account: state.auth.token(&id).unwrap().unwrap().account.unwrap(),
        credential: state::AccountCredential::Token(id.clone()),
    };
    let by = tadoru_core::Acting::cli("test", "test");
    let clock = || UnixSeconds::new(now);
    let gone = state.auth.forget_token(&asker, &id, &by, &clock).unwrap();
    assert_eq!(gone, state::TokenRevoked::Revoked);
    send.send(axum::body::Bytes::from(
        r#"{"server": "192.0.2.53", "name": "a.test"}"#,
    ))
    .await
    .unwrap();
    drop(send);
    let answer = asking.await.unwrap();
    refused_with(&answer, StatusCode::UNAUTHORIZED, "unauthenticated");
    assert_eq!(script.asks(), 0);
    budget_whole(&state).await;
}

/// A client that goes away while its body waits asks nothing, and gives its bytes back. Break: keep
/// the charge past the end of the request.
#[tokio::test]
async fn a_client_that_goes_away_during_its_body_asks_nothing() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (body, read, send) = held();
    send.send(axum::body::Bytes::from(&b"{\"server\": "[..]))
        .await
        .unwrap();
    let asking = {
        let router = router.clone();
        tokio::spawn(async move { call(&router, ask(Proof::Token(&token), body)).await })
    };
    tokio::time::timeout(BOUND, read)
        .await
        .expect("the guard reads the body")
        .unwrap();
    asking.abort();
    let _ = asking.await;
    drop(send);
    budget_whole(&state).await;
    assert_eq!(script.asks(), 0);
}

/// The rules of a body, each with its literal type, and none reaches the task. Break: drop the
/// limit of the row, or read the body with `json_of`, whose words quote the body.
#[tokio::test]
async fn the_rules_of_a_body_hold() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let proof = Proof::Token(&token);
    let large = vec![b' '; crate::guard::SMALL_BODY + 1];
    let answer = within(&router, ask(proof, Body::from(large))).await;
    refused_with(&answer, StatusCode::PAYLOAD_TOO_LARGE, "body-too-large");
    let answer = within(&router, asked(proof, "text/plain", to("192.0.2.53"))).await;
    refused_with(
        &answer,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "wrong-content-type",
    );
    let answer = within(&router, ask(proof, Body::from("{\"server\": "))).await;
    refused_with(&answer, StatusCode::BAD_REQUEST, "unreadable-body");
    for body in [
        r#"{"server": "192.0.2.53", "name": "a.test", "hunter2": 1}"#,
        r#"{"server": "192.0.2.53", "name": "a.test", "edns": "hunter2"}"#,
        r#"["hunter2"]"#,
    ] {
        let answer = within(&router, ask(proof, Body::from(body))).await;
        refused_with(&answer, StatusCode::UNPROCESSABLE_ENTITY, "unreadable-body");
        assert!(!answer.2.to_string().contains("hunter2"), "{}", answer.2);
    }
    assert_eq!(script.asks(), 0);
    budget_whole(&state).await;
}

/// A body that does not arrive is 408 10 seconds after the head, though the proof of the caller
/// took 4 of them. The pause takes the one request that carries its marker, so
/// another test that asks this path cannot take it. Breaks: take the route out
/// of the match of `guard::body`; drop the hook of the marker from `guard::role`.
#[tokio::test(start_paused = true)]
async fn the_body_counts_its_seconds_from_the_head() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let pause = hooks::pause_proof("from-the-head");
    let (body, _read, send) = held();
    let start = tokio::time::Instant::now();
    let mut request = ask(Proof::Token(&token), body);
    request.headers_mut().insert(
        hooks::MARKER,
        axum::http::HeaderValue::from_static("from-the-head"),
    );
    let asking = {
        let router = router.clone();
        tokio::spawn(async move { call(&router, request).await })
    };
    tokio::time::timeout(BOUND, pause.reached.notified())
        .await
        .expect("the proof of the marked request pauses");
    tokio::time::advance(Duration::from_secs(4)).await;
    pause.resume.notify_one();
    let answer = asking.await.unwrap();
    refused_with(&answer, StatusCode::REQUEST_TIMEOUT, "body-too-slow");
    let elapsed = start.elapsed();
    assert!(
        elapsed >= crate::guard::BODY_WAIT
            && elapsed < crate::guard::BODY_WAIT + Duration::from_secs(1),
        "{elapsed:?}"
    );
    drop(send);
    assert_eq!(script.asks(), 0);
}

/// A full budget of the bodies answers 503 `busy` after 5 seconds. Break: let the route read a
/// body outside the budget.
#[tokio::test(start_paused = true)]
async fn a_full_budget_of_bodies_is_busy() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let whole = u32::try_from(crate::guard::PROTECTED_BUDGET).unwrap();
    let held = crate::guard::Charge::for_test(&state.bodies, whole).expect("the whole budget");
    let start = tokio::time::Instant::now();
    let answer = call(&router, ask(Proof::Token(&token), to("192.0.2.53"))).await;
    refused_with(&answer, StatusCode::SERVICE_UNAVAILABLE, "busy");
    assert!(
        start.elapsed() >= Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    drop(held);
    assert_eq!(script.asks(), 0);
}

/// A field that the checks refuse is `unusable-query`, with the field in `setting`, and no text of
/// `server`. Break: answer the refusal with `bad-request`.
#[tokio::test]
async fn a_refused_field_is_an_unusable_query() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    for (body, setting) in [
        (
            serde_json::json!({"server": "192.0.2.53", "name": "a.test", "timeout_ms": 1}),
            "timeout_ms",
        ),
        (
            serde_json::json!({"server": "https://user:hunter2@dns.example", "name": "a.test"}),
            "server",
        ),
    ] {
        let answer = within(
            &router,
            ask(Proof::Token(&token), Body::from(body.to_string())),
        )
        .await;
        refused_with(&answer, StatusCode::UNPROCESSABLE_ENTITY, "unusable-query");
        assert_eq!(answer.2["setting"], setting, "{}", answer.2);
        assert!(!answer.2.to_string().contains("hunter2"), "{}", answer.2);
    }
    assert_eq!(script.asks(), 0);
}

/// A target that the task refuses is `422 target-refused`, with `setting` `server` and each
/// address with its rule, and charges nothing: 60 queries are still taken after it. Break: charge
/// the window before the rule.
#[tokio::test]
async fn a_refused_target_is_422_and_charges_nothing() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let address: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let refusal = tadoru_core::destination::client_allowed(address, 5353, Transport::Udp, &[], &[])
        .unwrap_err();
    script.then(Step::Refuse(vec![RefusedAddress { address, refusal }]));
    let answer = within(&router, ask(Proof::Token(&token), to("127.0.0.1:5353"))).await;
    refused_with(&answer, StatusCode::UNPROCESSABLE_ENTITY, "target-refused");
    assert_eq!(answer.2["setting"], "server", "{}", answer.2);
    let detail = answer.2["detail"].as_str().unwrap();
    assert!(detail.contains("127.0.0.1 is loopback"), "{detail}");
    for _ in 0..DnsClientControl::PLACES {
        let (status, _, body) = within(&router, ask(Proof::Token(&token), to("192.0.2.53"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// Each outcome of the task and of the conversion answers 200 with its word. Break: answer an
/// outcome other than `answered` with a problem.
#[tokio::test]
async fn each_outcome_answers_200() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let mut cases: Vec<(Unconverted, &str)> = [
        (Unanswered::Timeout, "timeout"),
        (Unanswered::Unreachable, "unreachable"),
        (Unanswered::Refused, "refused"),
        (Unanswered::Tls, "tls"),
        (Unanswered::Http, "http"),
        (Unanswered::Malformed, "malformed"),
        (Unanswered::Local, "local"),
        (Unanswered::Unresolved, "unresolved"),
    ]
    .into_iter()
    .map(|(outcome, word)| {
        (
            Unconverted::unanswered(server(), Vec::new(), outcome, Some(String::from("why"))),
            word,
        )
    })
    .collect();
    let past = u16::try_from(MOST_ENTRIES + 1).unwrap();
    cases.push((answered(small()), "answered"));
    cases.push((answered(many(past)), "too-large"));
    cases.push((answered(vec![1, 2, 3]), "malformed"));
    for (reply, word) in cases {
        script.then(Step::Answer(reply));
        let (status, _, body) = within(&router, ask(Proof::Token(&token), to("192.0.2.53"))).await;
        assert_eq!(status, StatusCode::OK, "{word}: {body}");
        assert_eq!(body["outcome"], word, "{body}");
    }
}

/// Each refusal of the control and of the task has its status, its type and its `Retry-After`.
/// Break: answer `Busy` with 503, or leave out the header of the rate.
#[tokio::test]
async fn each_refusal_of_the_control_has_its_status() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let proof = Proof::Token(&token);

    let (release, holding) = oneshot::channel();
    script.then(Step::Hold(holding));
    let first = {
        let (router, token) = (router.clone(), token.clone());
        tokio::spawn(
            async move { within(&router, ask(Proof::Token(&token), to("192.0.2.53"))).await },
        )
    };
    tokio::time::timeout(BOUND, async {
        while script.asks() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first query reaches the task");
    let busy = within(&router, ask(proof, to("192.0.2.53"))).await;
    refused_with(&busy, StatusCode::TOO_MANY_REQUESTS, "dns-client-busy");
    assert_eq!(busy.1.get("retry-after").unwrap(), "1");
    release.send(answered(small())).unwrap();
    assert_eq!(first.await.unwrap().0, StatusCode::OK);

    script.then(Step::DropAsk);
    let failed = within(&router, ask(proof, to("192.0.2.53"))).await;
    refused_with(
        &failed,
        StatusCode::SERVICE_UNAVAILABLE,
        "dns-client-unavailable",
    );
    script.then(Step::AcceptDrop);
    let failed = within(&router, ask(proof, to("192.0.2.53"))).await;
    refused_with(
        &failed,
        StatusCode::SERVICE_UNAVAILABLE,
        "dns-client-unavailable",
    );

    // The window: two queries are charged above, so 58 more fill it.
    for _ in 0..DnsClientControl::PLACES - 2 {
        let (status, _, body) = within(&router, ask(proof, to("192.0.2.53"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let rate = within(&router, ask(proof, to("192.0.2.53"))).await;
    refused_with(&rate, StatusCode::TOO_MANY_REQUESTS, "dns-client-rate");
    let wait: u64 = rate
        .1
        .get("retry-after")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&wait), "{wait}");

    let (_dir, state, token, _script) = served(Role::Operator);
    let (control, asks) = DnsClientControl::channel();
    drop(asks);
    let gone = crate::testing::router(
        ApiState {
            dns_client: Some(control),
            ..state.clone()
        },
        crate::Door::Api,
    );
    let answer = within(&gone, ask(Proof::Token(&token), to("192.0.2.53"))).await;
    refused_with(
        &answer,
        StatusCode::SERVICE_UNAVAILABLE,
        "dns-client-unavailable",
    );
    let none = crate::testing::router(
        ApiState {
            dns_client: None,
            ..state.clone()
        },
        crate::Door::Api,
    );
    let answer = within(&none, ask(Proof::Token(&token), to("192.0.2.53"))).await;
    refused_with(
        &answer,
        StatusCode::SERVICE_UNAVAILABLE,
        "dns-client-unavailable",
    );
    let (control, _unread) = DnsClientControl::channel();
    let stalled = crate::testing::router(
        ApiState {
            dns_client: Some(control),
            ..state
        },
        crate::Door::Api,
    );
    let answer = within(&stalled, ask(Proof::Token(&token), to("192.0.2.53"))).await;
    refused_with(
        &answer,
        StatusCode::SERVICE_UNAVAILABLE,
        "dns-client-unavailable",
    );
    assert!(
        answer.2["detail"]
            .as_str()
            .unwrap()
            .contains("within 1 second"),
        "{}",
        answer.2
    );
}

/// A query that the task accepts and never answers is 503 at its deadline and one second more.
/// Break: wait for the reply with no bound.
#[tokio::test(start_paused = true)]
async fn a_query_with_no_answer_is_503_at_its_deadline() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let (_release, holding) = oneshot::channel();
    script.then(Step::Hold(holding));
    let start = tokio::time::Instant::now();
    let answer = call(&router, ask(Proof::Token(&token), to("192.0.2.53"))).await;
    refused_with(
        &answer,
        StatusCode::SERVICE_UNAVAILABLE,
        "dns-client-unavailable",
    );
    assert!(
        answer.2["detail"].as_str().unwrap().contains("deadline"),
        "{}",
        answer.2
    );
    assert!(
        start.elapsed() >= DnsClientControl::QUERY_TIME + DnsClientControl::WAIT_PAST,
        "{:?}",
        start.elapsed()
    );
}

/// The pure map of each refusal: the status, the type and `Retry-After`. Break: drop the header of
/// the rate, or give `Late` the status of `Busy`.
#[tokio::test]
async fn the_map_names_each_refusal() {
    for (unasked, status, kind, retry) in [
        (NotAsked::Busy, 429, "dns-client-busy", Some("1")),
        (
            NotAsked::Rate {
                wait: Duration::from_millis(2500),
            },
            429,
            "dns-client-rate",
            Some("3"),
        ),
        (NotAsked::Gone, 503, "dns-client-unavailable", None),
        (NotAsked::Failed, 503, "dns-client-unavailable", None),
        (NotAsked::NotAccepted, 503, "dns-client-unavailable", None),
        (NotAsked::Late, 503, "dns-client-unavailable", None),
    ] {
        let response = refusal(unasked);
        assert_eq!(response.status().as_u16(), status, "{unasked:?}");
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .map(|value| value.to_str().unwrap()),
            retry,
            "{unasked:?}"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["type"], format!("/problems/{kind}"), "{unasked:?}");
    }
}

/// The actor of the line of the task: the account of a session, `token:<id>` for a bearer token,
/// and the token where a request carries both, as the proof judges the bearer token first. Break:
/// name the account for a token.
#[tokio::test]
async fn the_task_hears_who_asked() {
    let (_dir, state, token, script) = served(Role::Operator);
    let cookie = session(&state);
    let router = crate::testing::router(state, crate::Door::Api);
    let id = tadoru_core::Presented::parse(&token).unwrap().id;
    for proof in [
        Proof::Session {
            cookie: &cookie,
            csrf: Some("the-forgery-token"),
        },
        Proof::Token(&token),
        Proof::Both {
            token: &token,
            cookie: &cookie,
        },
    ] {
        let (status, _, body) = within(&router, ask(proof, to("192.0.2.53"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let actors: Vec<String> = script.seen().into_iter().map(|(_, actor)| actor).collect();
    let token_actor = format!("token:{id}");
    assert_eq!(
        actors,
        vec![String::from("tester"), token_actor.clone(), token_actor]
    );
}

/// The forms `h3://` and `tcp://` with a host name reach the task with their transports, and an
/// attempt over HTTP/3 answers with the word `h3` and its status. Break: drop the
/// `rename` of `Http3`.
#[tokio::test]
async fn h3_and_a_named_tcp_server_reach_the_task() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let over_h3 = Unconverted::answered(
        DnsClientServer {
            port: 443,
            certificate_name: Some(String::from("dns.example")),
            path: Some(String::from("/dns-query")),
            ..server()
        },
        vec![DnsClientAttempt {
            status: Some(200),
            content_type: Some(String::from("application/dns-message")),
            ..attempt(DnsClientTransport::Http3, DnsClientAttemptOutcome::Answered)
        }],
        small(),
    );
    script.then(Step::Answer(over_h3));
    let body = serde_json::json!({
        "server": "h3://dns.example/dns-query (192.0.2.1)",
        "transport": "h3",
        "name": "a.test",
    });
    let (status, _, answer) = within(
        &router,
        ask(Proof::Token(&token), Body::from(body.to_string())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["attempts"][0]["transport"], "h3", "{answer}");
    assert_eq!(answer["attempts"][0]["status"], 200, "{answer}");
    let (status, _, answer) =
        within(&router, ask(Proof::Token(&token), to("tcp://dns.example"))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let seen = script.seen();
    assert_eq!(seen[0].0.target.transport(), Transport::Http3);
    assert_eq!(seen[1].0.target.transport(), Transport::Tcp);
    assert!(
        matches!(seen[1].0.target, tadoru_core::ClientTarget::Named(_)),
        "{:?}",
        seen[1].0
    );
}

/// The document names the route with each answer of the table, the guard's included, and the
/// schemas of its body and its answer. Break: leave a status out of the `#[utoipa::path]`.
#[test]
fn the_document_names_each_answer() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let operation = &document["paths"][PATH]["post"];
    for status in [
        "200", "400", "401", "403", "408", "413", "415", "422", "429", "503",
    ] {
        assert!(
            operation["responses"].get(status).is_some(),
            "{status}: {operation}"
        );
    }
    assert_eq!(operation["tags"][0], "DNS client");
    assert!(
        crate::reference::page().contains("\n## DNS client\n"),
        "the heading of the group writes DNS in capitals"
    );
    for schema in ["DnsClientQuery", "DnsClientReply", "DnsClientAttempt"] {
        assert!(
            document["components"]["schemas"].get(schema).is_some(),
            "{schema}"
        );
    }
}
