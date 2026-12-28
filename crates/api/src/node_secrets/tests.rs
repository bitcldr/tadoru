//! The three routes of the secrets of the node, against a scripted task in place of the binary: the
//! roles, the forgery token, the checks of each handler with no guard, the grammar of a body, the
//! answers, one change at a time, and no value in any answer or line of the log, at `trace` and
//! over a real connection.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{
    BadValue, NodeSecret, PasswordMisfit, Refusal, Reload, ReloadFailure, Role, SecretFault,
    UnixSeconds,
};
use tower::ServiceExt as _;

use super::*;

const SECRET: NodeSecret = NodeSecret::TlsPkcs12Password;
const PATH: &str = "/api/node/secrets/tls_pkcs12_password";
pub(crate) const MARKER: &str = "MARKER-5ec7";
/// The bound of every wait of these tests. None of them passes by waiting it out.
pub(crate) const DEADLINE: Duration = Duration::from_secs(10);
/// The wait of a route that a test lets pass. A change must reach the task within it, also on a slow
/// disk.
const SHORT: Duration = Duration::from_secs(2);

/// A change that the scripted task saw: its name, its value, and who asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) secret: ServerSecret,
    pub(crate) value: Option<String>,
    pub(crate) actor: String,
}

/// What the scripted task does with the next change.
pub(crate) enum Step {
    Answer(ChangeAnswer),
    /// Hold the change, its permit with it, until the test sends its answer.
    Hold(oneshot::Receiver<ChangeAnswer>),
    /// Drop the reply unanswered.
    Drop,
}

/// The task of a test in place of the binary.
#[derive(Default)]
pub(crate) struct Script {
    steps: Mutex<VecDeque<Step>>,
    seen: Mutex<Vec<Seen>>,
    listing: Mutex<Vec<SecretListing>>,
    pub(crate) every: Mutex<Vec<crate::secrets::Listed>>,
}

impl Script {
    pub(crate) fn then(&self, step: Step) {
        self.steps.lock().unwrap().push_back(step);
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// `state` with a scripted task behind its routes, whose answers wait at most `wait`.
pub(crate) fn scripted(state: ApiState, wait: Duration) -> (ApiState, Arc<Script>) {
    let (control, mut asks) = SecretControl::channel();
    let script = Arc::new(Script::default());
    let answering = Arc::clone(&script);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let ChangeAsk {
                secret,
                change,
                actor,
                reply,
                permit,
                keep,
                ..
            } = match ask {
                SecretAsk::List(reply) => {
                    let _ = reply.send(answering.listing.lock().unwrap().clone());
                    continue;
                }
                SecretAsk::Every(reply) => {
                    let _ = reply.send(answering.every.lock().unwrap().clone());
                    continue;
                }
                SecretAsk::Change(ask) => ask,
                SecretAsk::Pkcs12(_) => panic!("no route of these tests asks for a pair"),
                SecretAsk::Sealing(_) => panic!("no route of these tests seals a factor"),
                SecretAsk::ClientSecret { .. } => {
                    panic!("no route of these tests asks for its state")
                }
            };
            let value = match &change {
                SecretChange::Write(value) => Some(value.expose().to_owned()),
                SecretChange::Clear => None,
            };
            answering.seen.lock().unwrap().push(Seen {
                secret,
                value,
                actor,
            });
            let step = answering.steps.lock().unwrap().pop_front();
            match step.unwrap_or(Step::Answer(Ok(ChangeDone {
                reload: Reload::None,
                durable: true,
                bound: None,
                provider: None,
            }))) {
                // The charge of the body goes with the permit, as the task of the binary drops
                // the ask whole once it answered it.
                Step::Answer(answer) => {
                    drop((permit, keep));
                    let _ = reply.send(answer);
                }
                Step::Hold(release) => {
                    tokio::spawn(async move {
                        let answer = release.await.unwrap_or(Err(ChangeFailed::Stopping));
                        drop((permit, keep));
                        let _ = reply.send(answer);
                    });
                }
                Step::Drop => drop((permit, keep, reply)),
            }
        }
    });
    let state = ApiState {
        node_secrets: Some(control.with_wait(wait)),
        ..state
    };
    (state, script)
}

/// A server with a caller of `role`, its token, and a scripted task.
pub(crate) fn served(role: Role) -> (tempfile::TempDir, ApiState, String, Arc<Script>) {
    let (dir, state, _manager, token) = crate::testing::served_as(role);
    let (state, script) = scripted(state, DEADLINE);
    (dir, state, token, script)
}

/// How a request proves its caller.
#[derive(Clone, Copy)]
pub(crate) enum Proof<'a> {
    Nobody,
    Token(&'a str),
    Session {
        cookie: &'a str,
        csrf: Option<&'a str>,
    },
}

pub(crate) fn request(
    method: &str,
    path: &str,
    proof: Proof<'_>,
    body: Option<&[u8]>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    match proof {
        Proof::Nobody => {}
        Proof::Token(token) => builder = builder.header("authorization", format!("Bearer {token}")),
        Proof::Session { cookie, csrf } => {
            builder = builder.header("cookie", cookie);
            if let Some(csrf) = csrf {
                builder = builder.header(crate::auth::CSRF_HEADER, csrf);
            }
        }
    }
    match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_vec()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

fn put(proof: Proof<'_>, body: &[u8]) -> Request<Body> {
    request("PUT", PATH, proof, Some(body))
}

fn delete(proof: Proof<'_>) -> Request<Body> {
    request("DELETE", PATH, proof, None)
}

fn get(proof: Proof<'_>) -> Request<Body> {
    request("GET", "/api/node/secrets", proof, None)
}

/// The JSON body of a write of `value`.
pub(crate) fn body_of(value: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "value": value })).unwrap()
}

/// The status, the headers as text, and the body of one call.
pub(crate) async fn call(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, String, String) {
    let response = tokio::time::timeout(DEADLINE, router.clone().oneshot(request))
        .await
        .expect("the route answered within the deadline")
        .unwrap();
    let status = response.status();
    let headers = format!("{:?}", response.headers());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

pub(crate) fn kind(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body).unwrap()["type"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A session cookie of the tester on `door`, whose forgery token is `the-forgery-token`.
pub(crate) fn session(state: &ApiState, door: crate::Door) -> String {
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
    format!("{}={}", crate::auth::cookie_name(door), whole.expose())
}

/// No credential is 401 on all three. A viewer gets 403 on all three, an operator reads the list
/// and gets 403 on a change, and an admin does all three. Only the changes of the admin reach the
/// task. Break: give `PUT` the need of an operator.
#[tokio::test]
async fn each_role_gets_what_its_row_says() {
    for (role, read, change) in [
        (Role::Viewer, StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK, StatusCode::FORBIDDEN),
        (Role::Admin, StatusCode::OK, StatusCode::OK),
    ] {
        let (_dir, state, token, script) = served(role);
        let router = crate::testing::router(state, crate::Door::Api);
        for proof in [Proof::Nobody, Proof::Token(&token)] {
            let unproved = matches!(proof, Proof::Nobody);
            let expect = |status| {
                if unproved {
                    StatusCode::UNAUTHORIZED
                } else {
                    status
                }
            };
            let (status, _, body) = call(&router, get(proof)).await;
            assert_eq!(status, expect(read), "{role:?} GET: {body}");
            let (status, _, body) = call(&router, put(proof, &body_of("pass"))).await;
            assert_eq!(status, expect(change), "{role:?} PUT: {body}");
            let (status, _, body) = call(&router, delete(proof)).await;
            assert_eq!(status, expect(change), "{role:?} DELETE: {body}");
        }
        let seen = script.seen().len();
        assert_eq!(seen, if role == Role::Admin { 2 } else { 0 }, "{role:?}");
    }
}

/// The rows of the guard of the three routes: what each needs, the socket's word for all three,
/// and the limit of a body. The handlers refuse the same callers, so this alone
/// holds the rows. Break: give `PUT` the need of an operator, or take the socket from the list.
#[test]
fn the_rows_of_the_guard() {
    use crate::guard::{Needs, SMALL_BODY, row};
    use axum::http::Method;
    let list = row(&Method::GET, "/api/node/secrets").unwrap();
    assert_eq!(
        (list.needs, list.socket.counts(), list.body),
        (Needs::modify(tadoru_core::rights::Section::Node), true, 0)
    );
    for method in [Method::PUT, Method::DELETE] {
        let change = row(&method, "/api/node/secrets/{name}").unwrap();
        assert_eq!(
            (change.needs, change.socket.counts(), change.body),
            (Needs::Admin, true, SMALL_BODY),
            "{method}"
        );
    }
}

/// The refusal of an admin row names the role that is missing, and no account work.
/// Break: the text of the accounts for each row of an admin.
#[tokio::test]
async fn the_refusal_of_an_operator_says_that_it_needs_an_admin() {
    let (_dir, state, token, _script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = call(&router, put(Proof::Token(&token), &body_of("pass"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("does not have the role `admin`"), "{body}");
    assert!(!body.contains("who exists"), "{body}");
}

/// `request` with the kernel's word of uid 998, as the accept loop of the socket inserts it.
pub(crate) fn local(mut request: Request<Body>) -> Request<Body> {
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

/// `request` with a second `Cookie` header that holds `session`, after one of another cookie.
pub(crate) fn second_cookie(mut request: Request<Body>, session: &str) -> Request<Body> {
    let headers = request.headers_mut();
    headers.append("cookie", axum::http::HeaderValue::from_static("other=1"));
    headers.append(
        "cookie",
        axum::http::HeaderValue::from_str(session).unwrap(),
    );
    request
}

/// On the socket, through the guard and the handler, the kernel's word with no credential reads
/// the list, writes and clears, and the change names `uid:998`. Break: take the
/// socket from one row.
#[tokio::test]
async fn the_socket_alone_reads_writes_and_clears() {
    let (_dir, state, _token, script) = served(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    for request in [
        get(Proof::Nobody),
        put(Proof::Nobody, &body_of("pass")),
        delete(Proof::Nobody),
    ] {
        let (status, _, body) = call(&router, local(request)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let seen = script.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|seen| seen.actor == "uid:998"), "{seen:?}");
}

/// On the socket, a credential that arrives decides, through the guard and the handler: a bad
/// token is 401, a viewer 403, an operator reads and is refused a change, an admin changes as
/// itself, and a session in a second `Cookie` header needs its forgery token. Break: let the
/// kernel's word win over a credential that arrived.
#[tokio::test]
async fn on_the_socket_a_credential_decides_instead_of_the_user() {
    for (role, read, change) in [
        (Role::Viewer, StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK, StatusCode::FORBIDDEN),
        (Role::Admin, StatusCode::OK, StatusCode::OK),
    ] {
        let (_dir, state, token, script) = served(role);
        let account = state.auth.account_named("tester").unwrap().unwrap().id;
        let router = crate::testing::router(state, crate::Door::Socket);
        for (proof, read, change) in [
            (
                Proof::Token("guess.wrong"),
                StatusCode::UNAUTHORIZED,
                StatusCode::UNAUTHORIZED,
            ),
            (Proof::Token(&token), read, change),
        ] {
            let (status, _, body) = call(&router, local(get(proof))).await;
            assert_eq!(status, read, "{role:?} GET: {body}");
            let (status, _, body) = call(&router, local(put(proof, &body_of("pass")))).await;
            assert_eq!(status, change, "{role:?} PUT: {body}");
            let (status, _, body) = call(&router, local(delete(proof))).await;
            assert_eq!(status, change, "{role:?} DELETE: {body}");
        }
        let seen = script.seen();
        assert_eq!(
            seen.len(),
            if role == Role::Admin { 2 } else { 0 },
            "{role:?}"
        );
        assert!(seen.iter().all(|seen| seen.actor == account), "{seen:?}");
    }
    let (_dir, state, _token, script) = served(Role::Admin);
    let cookie = session(&state, crate::Door::Socket);
    let account = state.auth.account_named("tester").unwrap().unwrap().id;
    let router = crate::testing::router(state, crate::Door::Socket);
    for request in [put(Proof::Nobody, &body_of("pass")), delete(Proof::Nobody)] {
        let (status, _, body) = call(&router, local(second_cookie(request, &cookie))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    assert!(script.seen().is_empty());
    let mut request = second_cookie(put(Proof::Nobody, &body_of("pass")), &cookie);
    request.headers_mut().insert(
        crate::auth::CSRF_HEADER,
        axum::http::HeaderValue::from_static("the-forgery-token"),
    );
    assert_eq!(call(&router, local(request)).await.0, StatusCode::OK);
    assert_eq!(script.seen()[0].actor, account);
}

/// On the socket, a uid that the accept loop does not trust carries no `Local`, and is 401 on all
/// three, through the guard and the handler. Break: admit on the socket's door alone.
#[tokio::test]
async fn the_socket_with_no_word_of_the_kernel_proves_nobody() {
    let (_dir, state, _token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    for request in [
        get(Proof::Nobody),
        put(Proof::Nobody, &body_of("pass")),
        delete(Proof::Nobody),
    ] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    assert!(script.seen().is_empty());
}

/// A session changes a secret with its forgery token alone, and reads the list without it.
/// Break: read the change with `Changes::No`.
#[tokio::test]
async fn a_session_changes_with_its_forgery_token_and_reads_without_it() {
    let (_dir, state, _token, script) = served(Role::Admin);
    let cookie = session(&state, crate::Door::Api);
    let router = crate::testing::router(state, crate::Door::Api);
    for csrf in [None, Some("another-token")] {
        let proof = Proof::Session {
            cookie: &cookie,
            csrf,
        };
        let (status, _, body) = call(&router, put(proof, &body_of("pass"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{csrf:?}: {body}");
        let (status, _, body) = call(&router, delete(proof)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{csrf:?}: {body}");
    }
    assert!(script.seen().is_empty());
    let read = Proof::Session {
        cookie: &cookie,
        csrf: None,
    };
    assert_eq!(call(&router, get(read)).await.0, StatusCode::OK);
    let proof = Proof::Session {
        cookie: &cookie,
        csrf: Some("the-forgery-token"),
    };
    assert_eq!(
        call(&router, put(proof, &body_of("pass"))).await.0,
        StatusCode::OK
    );
    assert_eq!(call(&router, delete(proof)).await.0, StatusCode::OK);
    assert_eq!(script.seen().len(), 2);
}

/// The routes with no guard of the role, with the door and the client of a TCP door in each
/// request, so each handler is held to its own checks.
fn unguarded(state: ApiState) -> axum::Router {
    unguarded_at(state, crate::Door::Api)
}

/// [`unguarded`] at `door`. A TCP door gets the client of a TCP peer, and the socket none.
pub(crate) fn unguarded_at(state: ApiState, door: crate::Door) -> axum::Router {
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

/// With no guard, each handler takes the kernel's word on the socket's door alone: on the socket
/// it reads, writes and clears as `uid:998`, and the same word on the door of the API or of the
/// console is 401 on all three. Break: drop the arm of the socket in `changer` or in the read, or
/// the check of the door in `FromSocket`, one at a time.
#[tokio::test]
async fn each_handler_takes_the_word_of_the_kernel_on_the_socket_alone() {
    let (_dir, state, _token, script) = served(Role::Viewer);
    let router = unguarded_at(state.clone(), crate::Door::Socket);
    for request in [
        get(Proof::Nobody),
        put(Proof::Nobody, &body_of("pass")),
        delete(Proof::Nobody),
    ] {
        let (status, _, body) = call(&router, local(request)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let seen = script.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|seen| seen.actor == "uid:998"), "{seen:?}");
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = unguarded_at(state.clone(), door);
        for request in [
            get(Proof::Nobody),
            put(Proof::Nobody, &body_of("pass")),
            delete(Proof::Nobody),
        ] {
            let (status, _, body) = call(&router, local(request)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?}: {body}");
        }
    }
    assert_eq!(script.seen().len(), 2);
}

/// With no guard, on the socket, a session cookie of the name of a TCP door is no credential, so
/// each handler takes the kernel's word: it reads, writes and clears as `uid:998`. Break: the
/// `presented` of `changer` reads the name of a TCP door.
#[tokio::test]
async fn a_cookie_of_a_tcp_door_leaves_the_kernels_word_in_each_handler() {
    let (_dir, state, _token, script) = served(Role::Viewer);
    let router = unguarded_at(state, crate::Door::Socket);
    let cookie = format!("__Host-tadoru_session=feedfacecafe.{}", "0".repeat(64));
    for request in [
        get(Proof::Nobody),
        put(Proof::Nobody, &body_of("pass")),
        delete(Proof::Nobody),
    ] {
        let mut request = local(request);
        request
            .headers_mut()
            .insert("cookie", cookie.parse().unwrap());
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let seen = script.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|seen| seen.actor == "uid:998"), "{seen:?}");
}

/// With no guard, on the socket, a credential that arrived decides in each handler, and the
/// kernel's word does not stand in for it: a bad token is 401, a viewer's token 403, and an admin
/// session in a second `Cookie` header with no forgery token 403 on a change. Break: drop the check
/// of `presented` in `changer`, or read the list with the kernel's word over a credential.
#[tokio::test]
async fn each_handler_lets_a_credential_on_the_socket_decide() {
    let (_dir, state, token, script) = served(Role::Viewer);
    let router = unguarded_at(state, crate::Door::Socket);
    for (proof, read, change) in [
        (
            Proof::Token("guess.wrong"),
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
        ),
        (
            Proof::Token(&token),
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, _, body) = call(&router, local(get(proof))).await;
        assert_eq!(status, read, "GET: {body}");
        let (status, _, body) = call(&router, local(put(proof, &body_of("pass")))).await;
        assert_eq!(status, change, "PUT: {body}");
        let (status, _, body) = call(&router, local(delete(proof))).await;
        assert_eq!(status, change, "DELETE: {body}");
    }
    assert!(script.seen().is_empty());
    let (_dir, state, _token, script) = served(Role::Admin);
    let cookie = session(&state, crate::Door::Socket);
    let router = unguarded_at(state, crate::Door::Socket);
    for request in [put(Proof::Nobody, &body_of("pass")), delete(Proof::Nobody)] {
        let (status, _, body) = call(&router, local(second_cookie(request, &cookie))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    assert!(script.seen().is_empty());
}

/// With no guard, an operator's change, a viewer's read, and an admin session's change with no
/// forgery token are each refused by the handler, and nothing reaches the task. Break: drop
/// the check of the need in `auth::writer`, that of the list, or `Changes::Yes`, one at a time.
#[tokio::test]
async fn each_handler_checks_its_caller_on_its_own() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = unguarded(state);
    let (status, _, body) = call(&router, put(Proof::Token(&token), &body_of("pass"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, _, body) = call(&router, delete(Proof::Token(&token))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(script.seen().is_empty());

    let (_dir, state, token, _script) = served(Role::Viewer);
    let router = unguarded(state);
    let (status, _, body) = call(&router, get(Proof::Token(&token))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (_dir, state, token, script) = served(Role::Admin);
    let cookie = session(&state, crate::Door::Api);
    let router = unguarded(state);
    let proof = Proof::Session {
        cookie: &cookie,
        csrf: None,
    };
    let (status, _, body) = call(&router, put(proof, &body_of("pass"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, _, body) = call(&router, delete(proof)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(script.seen().is_empty());
    // The control: an admin token passes the handler.
    let (status, _, body) = call(&router, put(Proof::Token(&token), &body_of("pass"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A name outside the closed set is 404 for a write and a clear, with no echo of the name, and
/// nothing reaches the task. Break: compare the names with no case.
#[tokio::test]
async fn a_name_outside_the_set_is_404() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    for name in [
        "TLS_PKCS12_PASSWORD",
        "tls_pkcs12",
        MARKER,
        "tls_pkcs12_password%20",
        "OUTBOUND_PROXY_PASSWORD",
        "outbound_proxy",
    ] {
        let path = format!("/api/node/secrets/{name}");
        for method in ["PUT", "DELETE"] {
            let request = request(method, &path, Proof::Token(&token), Some(&body_of("pass")));
            let (status, _, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {name}: {body}");
            assert!(!body.contains(MARKER), "{body}");
        }
    }
    let request = request(
        "PUT",
        "/api/node/secrets/",
        Proof::Token(&token),
        Some(b"{}"),
    );
    assert_eq!(call(&router, request).await.0, StatusCode::NOT_FOUND);
    assert!(script.seen().is_empty());
}

/// A value of 1024 bytes goes to the task whole. Past 1024 bytes it is 413, an empty value and a
/// NUL or a line break are 422, and a body past 16 KiB is 413 from the guard. No refusal reaches
/// the task. Break: let 1025 bytes through, or check the value after the send.
#[tokio::test]
async fn the_bounds_of_a_value() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let longest = "a".repeat(1024);
    assert_eq!(
        call(&router, put(proof, &body_of(&longest))).await.0,
        StatusCode::OK
    );
    assert_eq!(script.seen()[0].value.as_deref(), Some(longest.as_str()));
    for (value, status, word) in [
        (
            "a".repeat(1025),
            StatusCode::PAYLOAD_TOO_LARGE,
            "secret-too-long",
        ),
        (
            "€".repeat(342),
            StatusCode::PAYLOAD_TOO_LARGE,
            "secret-too-long",
        ),
        (
            String::new(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-secret",
        ),
        (
            String::from("pass\nword"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-secret",
        ),
        (
            String::from("pass\rword"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-secret",
        ),
        (
            String::from("pass\0word"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-secret",
        ),
    ] {
        let (answered, _, body) = call(&router, put(proof, &body_of(&value))).await;
        assert_eq!(answered, status, "{body}");
        assert_eq!(kind(&body), format!("/problems/{word}"), "{body}");
    }
    let large = body_of(&"a".repeat(17 * 1024));
    let (status, _, body) = call(&router, put(proof, &large)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(kind(&body), "/problems/body-too-large");
    assert_eq!(script.seen().len(), 1);
}

/// The bodies that read, each to the value it holds, the escapes of JSON decoded.
const VALID: &[(&str, &str)] = &[
    (r#"{"value":"pass"}"#, "pass"),
    (" \n{ \"value\" :\t\"pass\" } \r\n", "pass"),
    (r#"{"value":"a\"b\\c\/d"}"#, "a\"b\\c/d"),
    (r#"{"value":"\u00e9t\u00E9"}"#, "été"),
    (r#"{"value":"\ud83d\ude00"}"#, "😀"),
    (r#"{"value":"tab\there"}"#, "tab\there"),
    (r#"{"value":"€uro"}"#, "€uro"),
];

/// The bodies that do not read. Each is the one fixed problem, and none reaches the task.
const INVALID: &[&[u8]] = &[
    b"",
    b" ",
    b"null",
    b"\"pass\"",
    b"[\"pass\"]",
    b"[[\"pass\"]]",
    b"[{\"value\":\"pass\"}]",
    b"{}",
    b"{\"value\":\"pass\",\"value\":\"other\"}",
    b"{\"value\":\"pass\",\"other\":1}",
    b"{\"other\":1,\"value\":\"pass\"}",
    b"{\"Value\":\"pass\"}",
    b"{\"value \":\"pass\"}",
    b"{\"value\":1}",
    b"{\"value\":null}",
    b"{\"value\":true}",
    b"{\"value\":[\"pass\"]}",
    b"{\"value\":{\"value\":\"pass\"}}",
    b"{\"value\":\"pass\"} x",
    b"{\"value\":\"pass\"}{}",
    b"{\"value\":\"pass\"",
    b"{\"value\":\"pass",
    b"{'value':'pass'}",
    b"{value:\"pass\"}",
    b"{\"value\":\"pa\xffss\"}",
    b"{\"value\":\"\\ud83d\"}",
    b"{\"value\":\"\\x41\"}",
    b"{\"value\":\"pass\",}",
];

/// The grammar of a body: each valid body reaches the task with its value, and each invalid one is
/// 400 `unreadable-body`, the same problem byte for byte, with nothing sent.
/// Break: derive `Deserialize` for the body, so an array reads, or skip `end`.
#[tokio::test]
async fn a_body_is_one_object_with_one_string_member() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for (at, (body, value)) in VALID.iter().enumerate() {
        let (status, _, answer) = call(&router, put(proof, body.as_bytes())).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        assert_eq!(script.seen()[at].value.as_deref(), Some(*value), "{body}");
        assert_eq!(body::read(body.as_bytes()).unwrap().expose(), *value);
    }
    let (_, _, first) = call(&router, put(proof, INVALID[0])).await;
    for body in INVALID {
        let (status, _, answer) = call(&router, put(proof, body)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(body)
        );
        assert_eq!(answer, first, "{}", String::from_utf8_lossy(body));
        assert_eq!(body::read(body), Err(body::Unread::Unreadable));
    }
    assert_eq!(kind(&first), "/problems/unreadable-body");
    assert_eq!(script.seen().len(), VALID.len());
}

/// A body that is not JSON by its type is 415, and a type with a parameter is JSON. Break: drop the
/// check of the type.
#[tokio::test]
async fn a_body_is_json_by_its_type() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    for (kind_of, status) in [
        (None, StatusCode::UNSUPPORTED_MEDIA_TYPE),
        (Some("text/plain"), StatusCode::UNSUPPORTED_MEDIA_TYPE),
        (Some("application/json; charset=utf-8"), StatusCode::OK),
    ] {
        let mut builder = Request::builder()
            .method("PUT")
            .uri(PATH)
            .header("authorization", format!("Bearer {token}"));
        if let Some(kind_of) = kind_of {
            builder = builder.header("content-type", kind_of);
        }
        let request = builder.body(Body::from(body_of("pass"))).unwrap();
        assert_eq!(call(&router, request).await.0, status, "{kind_of:?}");
    }
    assert_eq!(script.seen().len(), 1);
}

/// Each body that holds the marker, in a value, a member name or an escape, as each refusal.
pub(crate) fn marked_bodies() -> Vec<Vec<u8>> {
    let escaped: String = MARKER
        .chars()
        .map(|c| format!("\\u{:04x}", u32::from(c)))
        .collect();
    [
        format!("[\"{MARKER}\"]"),
        format!("{{\"{MARKER}\":\"pass\"}}"),
        format!("{{\"value\":\"{MARKER}\",\"{MARKER}\":1}}"),
        format!("{{\"value\":\"{MARKER}\",\"value\":\"{MARKER}\"}}"),
        format!("{{\"value\":\"{MARKER}\"}} {MARKER}"),
        format!("{{\"value\":\"{MARKER}"),
        format!("{{\"value\":[\"{MARKER}\"]}}"),
        format!("{{\"value\":\"{escaped}\",\"x\":1}}"),
        format!("{{\"{escaped}\":\"pass\"}}"),
        format!("{{\"value\":\"{MARKER}\\n\"}}"),
        format!("{{\"value\":\"{MARKER}\\u0000\"}}"),
        format!("{{\"value\":\"{}{MARKER}\"}}", "a".repeat(1024)),
    ]
    .into_iter()
    .map(String::into_bytes)
    .collect()
}

/// What each answer of the task becomes: the status, the type, and the body of a success.
pub(crate) fn answers() -> Vec<(ChangeAnswer, StatusCode, &'static str)> {
    let done = |reload, durable| {
        Ok(ChangeDone {
            reload,
            durable,
            bound: None,
            provider: None,
        })
    };
    vec![
        (
            done(Reload::Served, true),
            StatusCode::OK,
            r#"{"reload":"served"}"#,
        ),
        (
            done(Reload::Failed(ReloadFailure::DoesNotOpen), true),
            StatusCode::OK,
            r#"{"reload":"failed","reason":"does_not_open"}"#,
        ),
        (
            done(Reload::Failed(ReloadFailure::Refused), true),
            StatusCode::OK,
            r#"{"reload":"failed","reason":"refused"}"#,
        ),
        (
            done(Reload::Failed(ReloadFailure::Moved), true),
            StatusCode::OK,
            r#"{"reload":"failed","reason":"moved"}"#,
        ),
        (
            done(Reload::NextRequest, true),
            StatusCode::OK,
            r#"{"reload":"next_request"}"#,
        ),
        (
            done(Reload::None, true),
            StatusCode::OK,
            r#"{"reload":"none"}"#,
        ),
        (
            done(Reload::Served, false),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/secret-uncertain",
        ),
        (
            Err(ChangeFailed::Refused(Refusal::DoesNotOpen)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/secret-refused",
        ),
        (
            Err(ChangeFailed::Refused(Refusal::CannotServe)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/secret-refused",
        ),
        (
            Err(ChangeFailed::Refused(Refusal::Proxy(
                PasswordMisfit::Socks5TooLong,
            ))),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/secret-refused",
        ),
        (
            Err(ChangeFailed::Refused(Refusal::Proxy(
                PasswordMisfit::BasicControl,
            ))),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/secret-refused",
        ),
        (
            Err(ChangeFailed::BadValue(BadValue::TooLong)),
            StatusCode::PAYLOAD_TOO_LARGE,
            "/problems/secret-too-long",
        ),
        (
            Err(ChangeFailed::BadValue(BadValue::LineBreak)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/invalid-secret",
        ),
        (
            Err(ChangeFailed::Unwritten),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/secret-unwritten",
        ),
        (
            Err(ChangeFailed::Stopping),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/secret-unwritten",
        ),
        (
            Err(ChangeFailed::Unknown),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/secret-uncertain",
        ),
        (
            Err(ChangeFailed::Lost),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/secret-uncertain",
        ),
    ]
}

/// Each answer of the task, for a write and for a clear: its status, and its body or its type.
/// A reply that the task drops is 503 `secret-uncertain`, and so is `Lost`, whose detail claims
/// neither that the value of before stands nor that the name reads as unsettled. Break: map
/// `Unknown` or `Lost` to `secret-unwritten`, or drop `reason`.
#[tokio::test]
async fn each_answer_of_the_task_has_its_status() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for (answer, status, said) in answers() {
        for clear in [false, true] {
            script.then(Step::Answer(answer.clone()));
            let request = if clear {
                delete(proof)
            } else {
                put(proof, &body_of("pass"))
            };
            let (answered, _, body) = call(&router, request).await;
            assert_eq!(answered, status, "{answer:?}: {body}");
            match status {
                StatusCode::OK => assert_eq!(body, said),
                _ => assert_eq!(kind(&body), said, "{body}"),
            }
            if answer == Err(ChangeFailed::Lost) {
                assert!(body.contains("ended before it answered"), "{body}");
                assert!(!body.contains("stand"), "{body}");
                assert!(!body.contains("unsettled"), "{body}");
            }
        }
    }
    script.then(Step::Drop);
    let (status, _, body) = call(&router, put(proof, &body_of("pass"))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kind(&body), "/problems/secret-uncertain");
    // A dropped reply promises nothing: the change may finish or not.
    assert!(body.contains("took the change"), "{body}");
    assert!(body.contains("may still finish or not"), "{body}");
    assert!(!body.contains("finishes it"), "{body}");
    assert!(
        script
            .seen()
            .iter()
            .all(|seen| seen.actor == script.seen()[0].actor)
    );
    assert!(!script.seen()[0].actor.is_empty());
}

/// A value that the source cannot serve with, such as a file whose key is not the key of its leaf,
/// is refused with the cause as it is, and the cause names no read of a file.
/// Break: give `CannotServe` the text of an unread file.
#[tokio::test]
async fn a_value_that_the_source_cannot_serve_with_says_so() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    script.then(Step::Answer(Err(ChangeFailed::Refused(
        Refusal::CannotServe,
    ))));
    let (status, _, body) = call(&router, put(Proof::Token(&token), &body_of("pass"))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        problem["detail"],
        "the running certificate source cannot serve with this value, so nothing was written \
         and the value of before stays"
    );
}

/// The password of the proxy reaches the task by its own name, for a write and for a clear, and a
/// refusal of its kind says the sentence of the kind and holds nothing of the value. The list
/// gives both names in the order of the contract, written here by hand.
/// Break: send the change of the new name as the first name, or list the names in another order.
#[tokio::test]
async fn the_password_of_the_proxy_has_its_own_name() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let path = "/api/node/secrets/outbound_proxy_password";
    script.then(Step::Answer(Ok(ChangeDone {
        reload: Reload::NextRequest,
        durable: true,
        bound: None,
        provider: None,
    })));
    let (status, _, body) =
        call(&router, request("PUT", path, proof, Some(&body_of("pass")))).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"reload":"next_request"}"#)
    );
    let (status, _, body) = call(&router, request("DELETE", path, proof, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    script.then(Step::Answer(Err(ChangeFailed::Refused(Refusal::Proxy(
        PasswordMisfit::BasicControl,
    )))));
    let marked = body_of(&format!("{MARKER}\t"));
    let (status, _, body) = call(&router, request("PUT", path, proof, Some(&marked))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(!body.contains(MARKER), "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        problem["detail"],
        "the password holds a character that Basic does not carry, so nothing was written and \
         the value of before stays"
    );
    let seen = script.seen();
    let changes: Vec<_> = seen
        .iter()
        .map(|seen| (seen.secret, seen.value.clone()))
        .collect();
    assert_eq!(
        changes,
        vec![
            (
                ServerSecret::from(NodeSecret::OutboundProxyPassword),
                Some("pass".into())
            ),
            (ServerSecret::from(NodeSecret::OutboundProxyPassword), None),
            (
                ServerSecret::from(NodeSecret::OutboundProxyPassword),
                Some(format!("{MARKER}\t"))
            ),
        ]
    );

    *script.listing.lock().unwrap() = NodeSecret::ALL
        .into_iter()
        .map(|secret| SecretListing {
            secret,
            state: SecretState::Unset,
        })
        .collect();
    let (status, _, body) = call(&router, get(proof)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        concat!(
            r#"{"secrets":[{"name":"tls_pkcs12_password","set":false,"readable":true},"#,
            r#"{"name":"outbound_proxy_password","set":false,"readable":true}]}"#
        )
    );
}

/// The list shows each state of a name, with no value. Break: answer `set: false` for an
/// unreadable secret.
#[tokio::test]
async fn the_list_shows_each_state() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    for (state, said) in [
        (
            SecretState::Unset,
            r#"{"name":"tls_pkcs12_password","set":false,"readable":true}"#,
        ),
        (
            SecretState::Set {
                changed_at: Some(UnixSeconds::new(1_763_100_000)),
            },
            r#"{"name":"tls_pkcs12_password","set":true,"readable":true,"changed_at":1763100000}"#,
        ),
        (
            SecretState::Set { changed_at: None },
            r#"{"name":"tls_pkcs12_password","set":true,"readable":true}"#,
        ),
        (
            SecretState::Unreadable(SecretFault::Unsettled),
            r#"{"name":"tls_pkcs12_password","set":true,"readable":false,"reason":"unsettled"}"#,
        ),
        (
            SecretState::Unreadable(SecretFault::WrongMode),
            r#"{"name":"tls_pkcs12_password","set":true,"readable":false,"reason":"wrong_mode"}"#,
        ),
    ] {
        *script.listing.lock().unwrap() = vec![SecretListing {
            secret: SECRET,
            state,
        }];
        let (status, _, body) = call(&router, get(Proof::Token(&token))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, format!(r#"{{"secrets":[{said}]}}"#));
    }
}

/// With nothing behind the routes, as in the binary until 8d, all three are 503 `unavailable`.
/// Break: answer a change with no channel as written.
#[tokio::test]
async fn with_no_channel_each_route_is_unavailable() {
    let (_dir, state, _manager, token) = crate::testing::served();
    assert!(state.node_secrets.is_none());
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for request in [get(proof), put(proof, &body_of("pass")), delete(proof)] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(kind(&body), "/problems/unavailable");
    }
}

/// A channel whose room stays full for the whole wait, while its task lives: a write is 503
/// `secret-unwritten` with the busy writer in its words, the list is 503 `unavailable` the same
/// way, the change never reaches the channel, and the permit goes back. Break:
/// answer a full channel as a stop.
#[tokio::test]
async fn a_channel_that_stays_full_refuses_with_the_value_of_before() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let (control, mut asks) = SecretControl::channel();
    let control = control.with_wait(SHORT);
    // Two lists fill the room of the channel, and nothing reads it.
    let mut lists = Vec::new();
    for _ in 0..2 {
        let (reply, answer) = oneshot::channel();
        control.asks.try_send(SecretAsk::List(reply)).unwrap();
        lists.push(answer);
    }
    let changing = Arc::clone(&control.changing);
    let state = ApiState {
        node_secrets: Some(control),
        ..state
    };
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(&router, put(proof, &body_of("pass"))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kind(&body), "/problems/secret-unwritten", "{body}");
    assert!(body.contains("busy for the whole wait"), "{body}");
    assert!(!body.contains("stopping"), "{body}");
    assert_eq!(changing.available_permits(), 1);
    let (status, _, body) = call(&router, get(proof)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("busy for the whole wait"), "{body}");
    // The channel holds the two lists alone: the change never reached it.
    for _ in 0..2 {
        assert!(matches!(asks.try_recv(), Ok(SecretAsk::List(_))));
    }
    assert!(asks.try_recv().is_err());
    drop(lists);
}

/// A channel that nothing reads any more, as after the stop of the task of the binary while the API
/// still serves: a write and a clear are 503 `secret-unwritten`, the list is 503 `unavailable` with
/// the stop in its words, and the permit goes back each time. Break: answer an ask that was not
/// sent as not answered.
#[tokio::test]
async fn a_channel_that_nothing_reads_refuses_with_the_value_of_before() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let (control, asks) = SecretControl::channel();
    drop(asks);
    let changing = Arc::clone(&control.changing);
    let state = ApiState {
        node_secrets: Some(control),
        ..state
    };
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for request in [put(proof, &body_of("pass")), delete(proof)] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(kind(&body), "/problems/secret-unwritten", "{body}");
        assert!(body.contains("value of before stands"), "{body}");
        assert_eq!(changing.available_permits(), 1);
    }
    let (status, _, body) = call(&router, get(proof)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kind(&body), "/problems/unavailable", "{body}");
    assert!(body.contains("stopping"), "{body}");
}

/// One change at a time: while the task holds one, a second change is 429 with `Retry-After`,
/// also after the first answered 503 at the end of its wait. Once the task answers it, the
/// permit is free. A list still answers while the change is held. Break: drop the permit at the
/// send, or give the control two permits.
#[tokio::test]
async fn one_change_at_a_time_until_the_task_answers() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let (state, script) = scripted(state, SHORT);
    let control = state.node_secrets.clone().unwrap();
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (release, held) = oneshot::channel();
    script.then(Step::Hold(held));
    let first = tokio::spawn({
        let router = router.clone();
        let request = put(proof, &body_of("pass"));
        async move { call(&router, request).await }
    });
    assert!(crate::testing::within(DEADLINE, || script.seen().len() == 1).await);
    let (status, headers, body) = call(&router, put(proof, &body_of("other"))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(headers.contains(r#""retry-after": "1""#), "{headers}");
    assert_eq!(call(&router, get(proof)).await.0, StatusCode::OK);

    let (status, _, body) = tokio::time::timeout(DEADLINE, first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kind(&body), "/problems/secret-uncertain");
    assert!(body.contains("the wait"), "{body}");
    assert_eq!(
        call(&router, delete(proof)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    release
        .send(Ok(ChangeDone {
            reload: Reload::None,
            durable: true,
            bound: None,
            provider: None,
        }))
        .unwrap();
    let changing = Arc::clone(&control.changing);
    assert!(crate::testing::within(DEADLINE, || changing.available_permits() == 1).await);
    assert_eq!(call(&router, delete(proof)).await.0, StatusCode::OK);
    assert_eq!(script.seen().len(), 2);
}

/// The end of a change counts from the check of its caller: a change that did other work since then,
/// such as its row in the ledger, has less time left. Break: count from the moment of the ask.
#[tokio::test]
async fn the_end_of_a_change_counts_from_the_check_of_its_caller() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Admin);
    let (control, mut asks) = SecretControl::channel();
    let wait = control.wait();
    let state = ApiState {
        node_secrets: Some(control),
        ..state
    };
    let since = tokio::time::Instant::now() - Duration::from_secs(5);
    let by = Acting::socket(String::from("uid:998"));
    let changing = tokio::spawn(async move {
        let secret = NodeSecret::TlsPkcs12Password.into();
        change(
            &state,
            Changer { by, since },
            secret,
            SecretChange::Clear,
            None,
        )
        .await
    });
    let ask = tokio::time::timeout(DEADLINE, asks.recv()).await.unwrap();
    let Some(SecretAsk::Change(ask)) = ask else {
        panic!("another ask")
    };
    assert_eq!(ask.deadline, since + wait);
    drop(ask);
    changing.await.unwrap();
}

/// A write that the task holds past the wait of its handler keeps the charge of its body after the
/// `503 secret-uncertain`, and gives it back when the task answers and drops the ask.
/// A clear carries no charge. Break: send the write with no charge.
#[tokio::test]
async fn a_held_write_keeps_its_charge_past_its_answer() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let (state, script) = scripted(state, SHORT);
    let bodies = Arc::clone(&state.bodies);
    let charged = || crate::guard::PROTECTED_BUDGET - bodies.left().1;
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (release, held) = oneshot::channel();
    script.then(Step::Hold(held));
    let body = body_of("pass");
    let (status, _, answer) = call(&router, put(proof, &body)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(kind(&answer), "/problems/secret-uncertain");
    assert_eq!(script.seen().len(), 1);
    assert_eq!(
        charged(),
        body.len(),
        "the ask that the task holds keeps the bytes of its body"
    );

    release
        .send(Ok(ChangeDone {
            reload: Reload::None,
            durable: true,
            bound: None,
            provider: None,
        }))
        .unwrap();
    assert!(crate::testing::within(DEADLINE, || charged() == 0).await);

    // A clear reads no body, so its ask keeps nothing past the wait.
    let (release, held) = oneshot::channel();
    script.then(Step::Hold(held));
    let request = request("DELETE", PATH, proof, Some(b"anything"));
    let (status, _, answer) = call(&router, request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(charged(), 0, "a clear keeps no charge past its answer");
    drop(release);
}

/// A body of a `DELETE` is read by the guard and dropped, and a body that never ends is 408 before
/// anything reaches the task. The time of the body is a short one of this test, because a body that
/// sends no byte waits all of it. Break: give the `DELETE` row a body of 0.
#[tokio::test]
async fn a_delete_drops_its_body_and_a_stalled_body_is_408() {
    let (_dir, state, token, script) = served(Role::Admin);
    let mut short = state.clone();
    let server = state.waits;
    let wait = Duration::from_millis(200);
    short.waits = crate::Waits::of_a_test(wait, server.change(), server.request());
    let router = crate::testing::router(state, crate::Door::Api);
    let request = request("DELETE", PATH, Proof::Token(&token), Some(b"anything"));
    assert_eq!(call(&router, request).await.0, StatusCode::OK);
    assert_eq!(script.seen().len(), 1);
    let request = Request::builder()
        .method("DELETE")
        .uri(PATH)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::new(Stalled))
        .unwrap();
    let router = crate::testing::router(short, crate::Door::Api);
    let answered = tokio::time::timeout(DEADLINE, router.oneshot(request))
        .await
        .expect("the guard answered")
        .unwrap();
    let status = answered.status();
    let bytes = axum::body::to_bytes(answered.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{body}");
    assert_eq!(kind(&body), "/problems/body-too-slow");
    assert_eq!(script.seen().len(), 1);
}

/// A capture of the log at `trace`, every target, in the text form or the JSON form, for the run
/// of `run` on a runtime of one thread. The dispatcher goes to each blocking thread, and spawned
/// tasks run on the thread of the capture. A second dispatcher is registered first, so a callsite
/// that another test met first is not read as never wanted. Each run writes three
/// control lines, from the thread, a spawned task and a blocking thread, which the capture must
/// hold.
pub(crate) fn traced<F: std::future::Future<Output = ()>>(
    json: bool,
    run: impl FnOnce() -> F,
) -> String {
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = crate::testing::Kept::default();
    let sink = kept.clone();
    let builder = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone());
    let dispatch = match json {
        true => tracing::Dispatch::new(builder.json().finish()),
        false => tracing::Dispatch::new(builder.finish()),
    };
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
            tracing::trace!(control = "thread", "a control line");
            tokio::spawn(async { tracing::trace!(control = "task", "a control line") })
                .await
                .unwrap();
            tokio::task::spawn_blocking(|| tracing::trace!(control = "blocking", "a control line"))
                .await
                .unwrap();
            run().await;
        });
    });
    let text = kept.text();
    for control in ["thread", "task", "blocking"] {
        assert!(
            text.contains(control),
            "the capture lost the control line of {control}: {text}"
        );
    }
    text
}

/// The capture sees a line at `trace` with the marker from each place a value can be logged, so a
/// test that finds no marker would find one. Break: capture at `info`.
#[test]
fn the_capture_sees_a_marker_at_trace() {
    for json in [false, true] {
        let text = traced(json, || async move {
            tokio::task::spawn_blocking(|| tracing::trace!(value = MARKER, "injected"))
                .await
                .unwrap();
        });
        assert!(text.contains(MARKER), "{text}");
    }
}

/// A value with the marker, in each bad body and through each answer of the task, the wait that
/// passes and the reply that drops: no answer and no line of the log at `trace`, in either form,
/// holds it. Break: put the error of the parser in the detail, or log the body.
#[test]
fn no_answer_and_no_line_holds_a_value() {
    for json in [false, true] {
        let mut answered = Vec::new();
        let kept = &mut answered;
        let text = traced(json, || async move {
            let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
            let (state, script) = scripted(state, SHORT);
            let router = crate::testing::router(state, crate::Door::Api);
            let proof = Proof::Token(&token);
            for body in marked_bodies() {
                kept.push(call(&router, put(proof, &body)).await);
            }
            for (answer, _, _) in answers() {
                script.then(Step::Answer(answer.clone()));
                kept.push(call(&router, put(proof, &body_of(MARKER))).await);
            }
            script.then(Step::Drop);
            kept.push(call(&router, put(proof, &body_of(MARKER))).await);
            let (release, held) = oneshot::channel();
            script.then(Step::Hold(held));
            kept.push(call(&router, put(proof, &body_of(MARKER))).await);
            let _ = release.send(Err(ChangeFailed::Unknown));
        });
        assert!(!text.contains(MARKER), "{text}");
        assert_eq!(answered.len(), marked_bodies().len() + answers().len() + 2);
        for (status, headers, body) in &answered {
            assert!(!headers.contains(MARKER), "{headers}");
            assert!(!body.contains(MARKER), "{status}: {body}");
        }
    }
}

/// One `PUT` of `body` with the admin token, as a client of `hyper` sends it.
fn put_over(token: &str, body: Vec<u8>) -> hyper::Request<Body> {
    hyper::Request::builder()
        .method("PUT")
        .uri(format!("https://console.example.test{PATH}"))
        .header("host", "console.example.test")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// Each marked body, then a write that the task refuses and a write that it takes, over one
/// connection of `sender`. No answer holds the marker.
async fn send_marked<B>(
    mut send: impl FnMut(hyper::Request<Body>) -> B,
    token: &str,
    script: &Script,
) where
    B: std::future::Future<Output = hyper::Result<hyper::Response<hyper::body::Incoming>>>,
{
    let before = script.seen().len();
    let mut bodies = marked_bodies();
    script.then(Step::Answer(Err(ChangeFailed::Refused(
        Refusal::DoesNotOpen,
    ))));
    bodies.push(body_of(MARKER));
    bodies.push(body_of(MARKER));
    for body in bodies {
        let (headers, bytes) = whole(DEADLINE, send(put_over(token, body)))
            .await
            .expect("the whole answer within the deadline");
        assert!(!headers.contains(MARKER));
        assert!(!String::from_utf8_lossy(&bytes).contains(MARKER));
    }
    assert_eq!(script.seen().len(), before + 2);
}

/// The head and the whole body of one answer, all within `bound`, or `None` past it.
async fn whole<B, F>(bound: Duration, answer: F) -> Option<(String, axum::body::Bytes)>
where
    F: std::future::Future<Output = hyper::Result<hyper::Response<B>>>,
    B: axum::body::HttpBody<Data = axum::body::Bytes> + Send + 'static,
    B::Error: Into<axum::BoxError>,
{
    tokio::time::timeout(bound, async {
        let answer = answer.await.unwrap();
        let headers = format!("{:?}", answer.headers());
        let bytes = axum::body::to_bytes(Body::new(answer.into_body()), 1 << 20)
            .await
            .unwrap();
        (headers, bytes)
    })
    .await
    .ok()
}

/// A body that never sends a byte.
pub(crate) struct Stalled;

impl axum::body::HttpBody for Stalled {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

/// An answer whose head comes and whose body never ends fails the read within its bound, so the
/// test over a real connection cannot hang on one. Break: bound the head alone.
#[tokio::test]
async fn a_stalled_answer_fails_within_its_bound() {
    let answer = async { Ok::<_, hyper::Error>(hyper::Response::new(Stalled)) };
    let read = tokio::time::timeout(DEADLINE, whole(Duration::from_millis(200), answer))
        .await
        .expect("the read ended within its bound, long before the deadline");
    assert!(read.is_none());
}

/// The same over real connections: HTTP/1.1 on the socket that `crate::serve` serves, and HTTP/2
/// over TLS on a door of `console_listen`, so the transports log at `trace` too, and none of their
/// lines holds the value. `hyper` writes no line without its unstable `cfg`, and
/// `rustls` writes to `log` and not to `tracing`. `h2` writes lines, which the capture must hold. Break: log the body in a layer of the router.
#[test]
fn no_line_of_a_real_connection_holds_a_value() {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    for json in [false, true] {
        let text = traced(json, || async move {
            let (dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
            let (state, script) = scripted(state, DEADLINE);

            let runtime_dir = dir.path().join("run");
            let socket = runtime_dir.join(crate::SOCKET);
            let on_socket = state.clone();
            let serving = tokio::spawn(async move { crate::serve(&runtime_dir, on_socket).await });
            assert!(crate::testing::within(DEADLINE, || socket.exists()).await);
            let (mut sender, connection) = tokio::time::timeout(DEADLINE, async {
                let stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap()
            })
            .await
            .expect("the connection to the socket within the deadline");
            let connection = tokio::spawn(connection);
            send_marked(|request| sender.send_request(request), &token, &script).await;
            drop(sender);
            let _ = tokio::time::timeout(DEADLINE, connection).await;
            serving.abort();

            let (tls, root) = crate::tcp::tests::certificate();
            let (address, _stop, _task) = crate::tcp::tests::door(state, tls, false);
            let (mut sender, connection) = tokio::time::timeout(DEADLINE, async {
                let stream = crate::tcp::tests::connect(address, &root, b"h2").await;
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .unwrap()
            })
            .await
            .expect("the connection over TLS within the deadline");
            let connection = tokio::spawn(connection);
            send_marked(|request| sender.send_request(request), &token, &script).await;
            drop(sender);
            let _ = tokio::time::timeout(DEADLINE, connection).await;
        });
        assert!(!text.contains(MARKER), "{text}");
        assert!(text.contains("h2::"), "the capture holds no line of h2");
    }
}

/// The command takes no escape in an answer, so a client id that a JSON string escapes is left out,
/// and the rest stays. Break: put each client id in the answer.
#[test]
fn a_client_id_that_a_string_escapes_is_left_out_of_the_answer() {
    for id in ["a\"b", "a\\b"] {
        let at = tadoru_core::SecretBinding::new("https://id.example", id, "").unwrap();
        let answer = SecretChanged::of(Reload::None, Some(true), Some(at));
        assert_eq!(
            serde_json::to_string(&answer).unwrap(),
            r#"{"reload":"none","bound":true,"issuer":"https://id.example"}"#
        );
    }
}
