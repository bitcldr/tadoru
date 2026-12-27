//! The three routes of the TSIG keys, against a scripted task in place of the binary: the roles and
//! the doors, the checks of each handler with no guard, each refusal with its `type` and
//! `setting`, each answer of the task, the channel, one change at a time, the one answer that holds
//! a made secret, and no secret in any other answer or line of the log.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use tadoru_core::{Role, UnixSeconds};
use tower::ServiceExt as _;

use super::*;

const PATH: &str = "/api/tsig-keys";
const KEY: &str = "/api/tsig-keys/xfr.example.com";
/// The bound of every wait of these tests. None of them passes by waiting it out.
const DEADLINE: Duration = Duration::from_secs(10);
/// The octets of the secret that the scripted task makes.
const MADE: [u8; 32] = *b"MADE-secret-of-the-script-0123ab";

/// A change that the scripted task saw.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// `add <name> <algorithm> <secret>` or `remove <name>`, with the secret as hex or `make`.
    change: String,
    actor: String,
}

/// What the scripted task does with the next change.
enum Step {
    Answer(KeyAnswer),
    /// Hold the change, its permit with it, until the test sends its answer.
    Hold(oneshot::Receiver<KeyAnswer>),
    /// Drop the reply unanswered.
    Drop,
}

/// The task of a test in place of the binary.
struct Script {
    steps: Mutex<VecDeque<Step>>,
    seen: Mutex<Vec<Seen>>,
    listing: Mutex<KeyList>,
    /// Whether a list gets no answer.
    lists_unanswered: std::sync::atomic::AtomicBool,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            steps: Mutex::default(),
            seen: Mutex::default(),
            listing: Mutex::new(KeyList::Keys(Vec::new())),
            lists_unanswered: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Script {
    fn then(&self, step: Step) {
        self.steps.lock().unwrap().push_back(step);
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// What the task of the binary answers to `change` where it succeeds.
fn done(change: &KeyChange) -> KeyAnswer {
    match change {
        KeyChange::Add {
            name,
            algorithm,
            secret,
        } => {
            let (secret_octets, made, shown) = match secret {
                AddSecret::Given(octets) => (octets.len(), false, None),
                AddSecret::Make => (
                    MADE.len(),
                    true,
                    Some(ShownSecret::new(Zeroizing::new(
                        base64::engine::general_purpose::STANDARD.encode(MADE),
                    ))),
                ),
            };
            Ok(KeyDone::Added(AddedKey {
                name: name.clone(),
                algorithm: *algorithm,
                secret_octets,
                made,
                created_at: 1_796_032_800,
                durable: true,
                secret: shown,
            }))
        }
        KeyChange::Remove { .. } => Ok(KeyDone::Removed { durable: true }),
    }
}

/// `state` with a scripted task behind its routes, whose answers wait at most `wait`.
fn scripted(state: ApiState, wait: Duration) -> (ApiState, Arc<Script>) {
    let (control, mut asks) = TsigControl::channel();
    let script = Arc::new(Script::default());
    let answering = Arc::clone(&script);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let KeyAsk {
                change,
                actor,
                reply,
                permit,
                keep,
            } = match ask {
                TsigAsk::List(reply) => {
                    if answering
                        .lists_unanswered
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        drop(reply);
                    } else {
                        let _ = reply.send(answering.listing.lock().unwrap().clone());
                    }
                    continue;
                }
                TsigAsk::Change(ask) => ask,
            };
            let described = match &change {
                KeyChange::Add {
                    name,
                    algorithm,
                    secret,
                } => format!(
                    "add {name} {} {}",
                    algorithm.name(),
                    match secret {
                        AddSecret::Given(octets) => hex(octets),
                        AddSecret::Make => String::from("make"),
                    }
                ),
                KeyChange::Remove { name } => format!("remove {name}"),
            };
            answering.seen.lock().unwrap().push(Seen {
                change: described,
                actor,
            });
            let step = answering.steps.lock().unwrap().pop_front();
            match step.unwrap_or_else(|| Step::Answer(done(&change))) {
                Step::Answer(answer) => {
                    drop((permit, keep));
                    let _ = reply.send(answer);
                }
                Step::Hold(release) => {
                    tokio::spawn(async move {
                        let answer = release.await.unwrap_or(Err(KeyFailed::Stopping));
                        drop((permit, keep));
                        let _ = reply.send(answer);
                    });
                }
                Step::Drop => drop((permit, keep, reply)),
            }
        }
    });
    let state = ApiState {
        tsig_control: Some(control.with_wait(wait)),
        ..state
    };
    (state, script)
}

/// A server with a caller of `role`, its token, and a scripted task.
fn served(role: Role) -> (tempfile::TempDir, ApiState, String, Arc<Script>) {
    let (dir, state, _manager, token) = crate::testing::served_as(role);
    let (state, script) = scripted(state, DEADLINE);
    (dir, state, token, script)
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
}

fn request(method: &str, path: &str, proof: Proof<'_>, body: Option<&[u8]>) -> Request<Body> {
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

fn post(proof: Proof<'_>, body: &[u8]) -> Request<Body> {
    request("POST", PATH, proof, Some(body))
}

fn delete(proof: Proof<'_>) -> Request<Body> {
    request("DELETE", KEY, proof, None)
}

fn get(proof: Proof<'_>) -> Request<Body> {
    request("GET", PATH, proof, None)
}

/// A body that makes a key, with the algorithm of the default.
const MAKE: &[u8] = br#"{"name":"xfr.example.com"}"#;

/// The status, the headers as text, and the body of one call.
async fn call(router: &axum::Router, request: Request<Body>) -> (StatusCode, String, String) {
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

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|_| panic!("not JSON: {body}"))
}

fn kind(body: &str) -> String {
    json(body)["type"].as_str().unwrap_or_default().to_owned()
}

fn setting(body: &str) -> Option<String> {
    json(body)["setting"].as_str().map(str::to_owned)
}

/// The members of a JSON object, in order.
fn members(body: &str) -> Vec<String> {
    json(body)
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// A session cookie of the tester on `door`, whose forgery token is `the-forgery-token`.
fn session(state: &ApiState, door: crate::Door) -> String {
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

/// `request` with the kernel's word of uid 998, as the accept loop of the socket inserts it.
fn local(mut request: Request<Body>) -> Request<Body> {
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

/// The routes with no guard of the role, with the door and the client of a TCP door in each
/// request, so each handler is held to its own checks.
fn unguarded_at(state: ApiState, door: crate::Door) -> axum::Router {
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

/// No credential is 401 on all three. A viewer gets 403 on all three, an operator reads the list
/// and gets 403 on a change, and an admin does all three, on the door of the API and on the door
/// of the console with a bearer token. Only the changes of the admin reach the task. Break: give
/// `POST` the need of an operator.
#[tokio::test]
async fn each_role_gets_what_its_row_says() {
    for door in [crate::Door::Api, crate::Door::Console] {
        for (role, read, add, remove) in [
            (
                Role::Viewer,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN,
            ),
            (
                Role::Operator,
                StatusCode::OK,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN,
            ),
            (
                Role::Admin,
                StatusCode::OK,
                StatusCode::CREATED,
                StatusCode::OK,
            ),
        ] {
            let (_dir, state, token, script) = served(role);
            let router = crate::testing::router(state, door);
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
                assert_eq!(status, expect(read), "{door:?} {role:?} GET: {body}");
                let (status, _, body) = call(&router, post(proof, MAKE)).await;
                assert_eq!(status, expect(add), "{door:?} {role:?} POST: {body}");
                let (status, _, body) = call(&router, delete(proof)).await;
                assert_eq!(status, expect(remove), "{door:?} {role:?} DELETE: {body}");
            }
            let seen = script.seen().len();
            assert_eq!(seen, if role == Role::Admin { 2 } else { 0 }, "{role:?}");
        }
    }
}

/// The rows of the guard of the three routes: what each needs, the socket's word for all three,
/// the limit of a body, and the wiped body of the `POST` alone. Break: give `POST` the need of an
/// operator, or take `wiped` from it.
#[test]
fn the_rows_of_the_guard() {
    use crate::guard::{KEY_BODY, Needs, SMALL_BODY, row};
    use axum::http::Method;
    let list = row(&Method::GET, PATH).unwrap();
    assert_eq!(
        (list.needs, list.socket.counts(), list.body, list.wiped),
        (
            Needs::modify(tadoru_core::rights::Section::Node),
            true,
            0,
            false
        )
    );
    let add = row(&Method::POST, PATH).unwrap();
    assert_eq!(
        (add.needs, add.socket.counts(), add.body, add.wiped),
        (Needs::Admin, true, KEY_BODY, true)
    );
    let remove = row(&Method::DELETE, "/api/tsig-keys/{name}").unwrap();
    assert_eq!(
        (
            remove.needs,
            remove.socket.counts(),
            remove.body,
            remove.wiped
        ),
        (Needs::Admin, true, SMALL_BODY, false)
    );
}

/// Through the router, an operator meets the guard's refusal of an admin row, and with no guard the
/// handler refuses too. Break: ask for no role in `changer`.
#[tokio::test]
async fn an_operator_meets_the_guard_then_the_handler() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    for request in [
        post(Proof::Token(&token), MAKE),
        delete(Proof::Token(&token)),
    ] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(kind(&body), "/problems/forbidden");
        assert!(body.contains("does not have the role `admin`"), "{body}");
        assert!(!body.contains("TSIG"), "{body}");
    }
    let router = unguarded_at(state, crate::Door::Api);
    for request in [
        post(Proof::Token(&token), MAKE),
        delete(Proof::Token(&token)),
    ] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("does not have the role `admin`"), "{body}");
    }
    assert!(script.seen().is_empty());
}

/// On the socket, through the guard and the handler, the kernel's word with no credential reads
/// the list, adds and removes, and the change names `uid:998`. A credential that arrives decides
/// instead: a bad token is 401, and an operator is refused a change. With no word of the kernel,
/// each is 401. Break: take the socket from one row, or let the word win over a credential.
#[tokio::test]
async fn on_the_socket_the_word_or_a_credential_decides() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let (status, _, body) = call(&router, local(get(Proof::Nobody))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = call(&router, local(post(Proof::Nobody, MAKE))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _, body) = call(&router, local(delete(Proof::Nobody))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seen = script.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|seen| seen.actor == "uid:998"), "{seen:?}");
    for request in [
        get(Proof::Nobody),
        post(Proof::Nobody, MAKE),
        delete(Proof::Nobody),
    ] {
        assert_eq!(call(&router, request).await.0, StatusCode::UNAUTHORIZED);
    }
    for request in [
        get(Proof::Token("guess.wrong")),
        post(Proof::Token("guess.wrong"), MAKE),
        delete(Proof::Token("guess.wrong")),
    ] {
        assert_eq!(
            call(&router, local(request)).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (status, _, body) = call(&router, local(post(Proof::Token(&token), MAKE))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        call(&router, local(get(Proof::Token(&token)))).await.0,
        StatusCode::OK
    );
    assert_eq!(script.seen().len(), 2);
    // The word on a door of TCP proves nobody.
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        for request in [
            get(Proof::Nobody),
            post(Proof::Nobody, MAKE),
            delete(Proof::Nobody),
        ] {
            assert_eq!(
                call(&router, local(request)).await.0,
                StatusCode::UNAUTHORIZED
            );
        }
    }
}

/// With no guard, each handler takes the kernel's word on the socket's door alone. Break: drop the
/// arm of the socket in `changer`, or the check of the door in `FromSocket`.
#[tokio::test]
async fn each_handler_takes_the_word_of_the_kernel_on_the_socket_alone() {
    let (_dir, state, _token, script) = served(Role::Viewer);
    let router = unguarded_at(state.clone(), crate::Door::Socket);
    let (status, _, body) = call(&router, local(get(Proof::Nobody))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = call(&router, local(post(Proof::Nobody, MAKE))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _, body) = call(&router, local(delete(Proof::Nobody))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(script.seen().len(), 2);
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = unguarded_at(state.clone(), door);
        for request in [
            get(Proof::Nobody),
            post(Proof::Nobody, MAKE),
            delete(Proof::Nobody),
        ] {
            let (status, _, body) = call(&router, local(request)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?}: {body}");
        }
    }
    assert_eq!(script.seen().len(), 2);
}

/// A session reads the list without its forgery token, and changes only with it. Without it, the
/// guard answers `forgery-token`. Break: read the change with `Changes::No`.
#[tokio::test]
async fn a_session_changes_with_its_forgery_token_alone() {
    let (_dir, state, _token, script) = served(Role::Admin);
    for door in [crate::Door::Api, crate::Door::Console] {
        let cookie = session(&state, door);
        let router = crate::testing::router(state.clone(), door);
        for csrf in [None, Some("another-token")] {
            let proof = Proof::Session {
                cookie: &cookie,
                csrf,
            };
            for request in [post(proof, MAKE), delete(proof)] {
                let (status, _, body) = call(&router, request).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{csrf:?}: {body}");
                assert_eq!(kind(&body), "/problems/forgery-token", "{body}");
            }
        }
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
            call(&router, post(proof, MAKE)).await.0,
            StatusCode::CREATED
        );
        assert_eq!(call(&router, delete(proof)).await.0, StatusCode::OK);
    }
    assert_eq!(script.seen().len(), 4);
}

/// The name of 128 octets in wire format: two labels of 62 and 63 octets.
fn longest_name(octet: char) -> String {
    format!(
        "{}.{}",
        std::iter::repeat_n(octet, 62).collect::<String>(),
        std::iter::repeat_n(octet, 63).collect::<String>()
    )
}

/// Each refusal of the handler before the task, with its status, `type` and `setting`, beside
/// the control that passes. None reaches the task, and no problem holds an octet of the secret
/// that was sent. Break: drop one check, or one `setting`.
#[tokio::test]
async fn each_refusal_has_its_type_and_setting() {
    let base64 =
        |octets: usize| base64::engine::general_purpose::STANDARD.encode(vec![b'S'; octets]);
    let text = |octets: usize| "T".repeat(octets);
    let too_long_name = format!("a{}", longest_name('b'));
    let refused: Vec<(String, StatusCode, &str, Option<&str>)> = vec![
        (
            String::from("[]"),
            StatusCode::BAD_REQUEST,
            "/problems/unreadable-body",
            None,
        ),
        (
            String::from(r#"{"name":"k.example","value":"x"}"#),
            StatusCode::BAD_REQUEST,
            "/problems/unreadable-body",
            None,
        ),
        (
            String::from(r#"{"name":"k.example","name":"l"}"#),
            StatusCode::BAD_REQUEST,
            "/problems/unreadable-body",
            None,
        ),
        (
            String::from(r#"{"name":"k.example","secret_text":7}"#),
            StatusCode::BAD_REQUEST,
            "/problems/unreadable-body",
            None,
        ),
        (
            String::from(r#"{"name":"a..b"}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-key-name",
            Some("name"),
        ),
        (
            String::from(r#"{"name":"."}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-key-name",
            Some("name"),
        ),
        (
            format!(r#"{{"name":"{too_long_name}"}}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-key-name",
            Some("name"),
        ),
        (
            String::from(r#"{"name":"k.example","algorithm":"hmac-md5"}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-algorithm",
            Some("algorithm"),
        ),
        (
            String::from(r#"{"name":"k.example","algorithm":"hmac-sha1"}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-algorithm",
            Some("algorithm"),
        ),
        (
            String::from(r#"{"name":"k.example","algorithm":"HMAC-SHA1-96"}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-algorithm",
            Some("algorithm"),
        ),
        (
            format!(
                r#"{{"name":"k.example","secret_base64":"{}","secret_text":"{}"}}"#,
                base64(32),
                text(32)
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
        (
            format!(
                r#"{{"secret_text":"{}","name":"k.example","secret_base64":"{}"}}"#,
                text(32),
                base64(32)
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
        (
            String::from(r#"{"name":"k.example","secret_base64":"not base64 at all!"}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_base64"),
        ),
        (
            // No padding.
            format!(
                r#"{{"name":"k.example","secret_base64":"{}"}}"#,
                base64(32).trim_end_matches('=')
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_base64"),
        ),
        (
            // Bits past the end: `RR==` is one octet with its last bits set.
            String::from(r#"{"name":"k.example","secret_base64":"U1NTU1NTU1NTU1NTU1NTU1NTRR=="}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_base64"),
        ),
        (
            format!(r#"{{"name":"k.example","secret_base64":"{}"}}"#, base64(15)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_base64"),
        ),
        (
            format!(
                r#"{{"name":"k.example","secret_base64":"{}"}}"#,
                base64(513)
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_base64"),
        ),
        (
            format!(
                r#"{{"name":"k.example","secret_base64":"{}"}}"#,
                base64(700)
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_base64"),
        ),
        (
            format!(r#"{{"name":"k.example","secret_text":"{}"}}"#, text(15)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
        (
            format!(r#"{{"name":"k.example","secret_text":"{}"}}"#, text(513)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
        (
            format!(
                r#"{{"name":"k.example","secret_text":"{}\u0000"}}"#,
                text(20)
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
        (
            format!(r#"{{"name":"k.example","secret_text":"{}\n"}}"#, text(20)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
        (
            format!(r#"{{"name":"k.example","secret_text":"{}\r"}}"#, text(20)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
    ];
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for (body, status, kind_of, setting_of) in &refused {
        let (got, _, answer) = call(&router, post(proof, body.as_bytes())).await;
        assert_eq!(got, *status, "{body}: {answer}");
        assert_eq!(kind(&answer), *kind_of, "{body}: {answer}");
        assert_eq!(setting(&answer).as_deref(), *setting_of, "{body}: {answer}");
        for secret in [base64(32), text(20), base64(15)] {
            assert!(!answer.contains(&secret), "{body}: {answer}");
        }
    }
    assert!(script.seen().is_empty(), "{:?}", script.seen());
    // The controls, each at a bound that passes.
    let passed = [
        format!(r#"{{"name":"{}"}}"#, longest_name('b')),
        format!(r#"{{"name":"{}."}}"#, longest_name('c')),
        format!(
            r#"{{"name":"k1.example","secret_base64":"{}"}}"#,
            base64(16)
        ),
        format!(
            r#"{{"name":"k2.example","secret_base64":"{}"}}"#,
            base64(512)
        ),
        format!(r#"{{"name":"k3.example","secret_text":"{}"}}"#, text(16)),
        format!(r#"{{"name":"k4.example","secret_text":"{}"}}"#, text(512)),
        format!(
            r#"{{"name":"k5.example","algorithm":"hmac-sha1","secret_text":"{}"}}"#,
            text(20)
        ),
        String::from(r#"{"name":"k6.example","algorithm":"HMAC-SHA512-256"}"#),
    ];
    for body in &passed {
        let (status, _, answer) = call(&router, post(proof, body.as_bytes())).await;
        assert_eq!(status, StatusCode::CREATED, "{body}: {answer}");
    }
    assert_eq!(script.seen().len(), passed.len());
    let seen = script.seen();
    assert!(
        seen[4].change.ends_with(&hex(text(16).as_bytes())),
        "{seen:?}"
    );
    assert!(seen[7].change.contains("hmac-sha512-256 make"), "{seen:?}");
}

/// The refusals of the guard and of the content type on a `POST`: a body of 4096 bytes reads, one
/// of 4097 is 413 `body-too-large` declared or streamed, and a body that is not JSON by its type
/// is 415. Break: give the row `SMALL_BODY`.
#[tokio::test]
async fn the_limit_and_the_type_of_a_body() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let sized = |length: usize| {
        let head = r#"{"name":"k.example","algorithm":""#;
        let tail = r#""}"#;
        let mut body = String::from(head);
        body.push_str(&"x".repeat(length - head.len() - tail.len()));
        body.push_str(tail);
        body
    };
    let (status, _, body) = call(&router, post(proof, sized(4096).as_bytes())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(kind(&body), "/problems/tsig-algorithm");
    let (status, _, body) = call(&router, post(proof, sized(4097).as_bytes())).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(kind(&body), "/problems/body-too-large");
    // Streamed, with no length declared.
    let mut request = post(proof, b"");
    *request.body_mut() = Body::new(OneByte(sized(4097).into_bytes().into_iter()));
    request.headers_mut().remove("content-length");
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    let mut request = post(proof, MAKE);
    request.headers_mut().insert(
        "content-type",
        axum::http::HeaderValue::from_static("text/plain"),
    );
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
    assert_eq!(kind(&body), "/problems/wrong-content-type");
    assert!(script.seen().is_empty());
}

/// A body in parts of one byte, with no length declared.
struct OneByte(std::vec::IntoIter<u8>);

impl hyper::body::Body for OneByte {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.0.next().map(|byte| {
            Ok(hyper::body::Frame::data(axum::body::Bytes::from(vec![
                byte,
            ])))
        }))
    }
}

/// Each answer of the task, with the status, `type` and `setting` of the route. Break: answer
/// `Unknown` or `Lost` as unwritten, or `Exists` with no `setting`.
#[tokio::test]
async fn each_answer_of_the_task_has_its_status() {
    /// A body, what the task answers it, and the status, `type` and `setting` of the route.
    type Case = (
        &'static [u8],
        KeyAnswer,
        StatusCode,
        &'static str,
        Option<&'static str>,
    );
    let answers: Vec<Case> = vec![
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Exists),
            StatusCode::CONFLICT,
            "/problems/tsig-key-exists",
            Some("name"),
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Full),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-keys-full",
            None,
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Key(TsigKeyProblem::Root)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-key-name",
            Some("name"),
        ),
        (
            br#"{"name":"k.example","secret_text":"a phrase of sixteen"}"#,
            Err(KeyFailed::Key(TsigKeyProblem::SecretTooShort { octets: 3 })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_text"),
        ),
        (
            br#"{"name":"k.example","secret_base64":"U1NTU1NTU1NTU1NTU1NTUw=="}"#,
            Err(KeyFailed::Key(TsigKeyProblem::SecretTooLong {
                octets: 600,
            })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-secret",
            Some("secret_base64"),
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Old(TsigAlgorithm::HmacSha1)),
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/tsig-algorithm",
            Some("algorithm"),
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Unreadable(TsigFileFault::WrongMode)),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-unreadable",
            None,
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Unwritten),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-unwritten",
            None,
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Stopping),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-unwritten",
            None,
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Unknown),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-uncertain",
            None,
        ),
        (
            br#"{"name":"k.example"}"#,
            Err(KeyFailed::Lost),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-uncertain",
            None,
        ),
    ];
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for (body, answer, status, kind_of, setting_of) in answers {
        script.then(Step::Answer(answer));
        let (got, _, text) = call(&router, post(proof, body)).await;
        assert_eq!(got, status, "{text}");
        assert_eq!(kind(&text), kind_of, "{text}");
        assert_eq!(setting(&text).as_deref(), setting_of, "{text}");
    }
    // The same of a remove.
    for (answer, status, kind_of) in [
        (
            Err(KeyFailed::NotHeld),
            StatusCode::NOT_FOUND,
            "/problems/tsig-key-unknown",
        ),
        (
            Err(KeyFailed::Unreadable(TsigFileFault::NotToml)),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-unreadable",
        ),
        (
            Ok(KeyDone::Removed { durable: false }),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-uncertain",
        ),
        (
            Err(KeyFailed::Unknown),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-uncertain",
        ),
        (
            Err(KeyFailed::Lost),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-uncertain",
        ),
        (
            Err(KeyFailed::Unwritten),
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/tsig-keys-unwritten",
        ),
    ] {
        script.then(Step::Answer(answer));
        let (got, _, text) = call(&router, delete(proof)).await;
        assert_eq!(got, status, "{text}");
        assert_eq!(kind(&text), kind_of, "{text}");
        assert_eq!(setting(&text), None, "{text}");
    }
    let (got, _, text) = call(&router, delete(proof)).await;
    assert_eq!(got, StatusCode::OK, "{text}");
    assert_eq!(
        json(&text),
        serde_json::json!({"name": "xfr.example.com", "removed": true})
    );
}

/// An add whose result is not known says that a secret the server made for it is lost, and an
/// add of a given secret and a remove do not. A lost reply claims neither that the keys of before
/// stand nor that no key serves. Break: leave the sentence off the detail of `Unknown`.
#[tokio::test]
async fn an_uncertain_add_of_a_made_secret_says_that_the_secret_is_lost() {
    const LOST: &str = "A secret that the server made for this change is lost: remove the key, and \
                        make it again";
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for failed in [KeyFailed::Unknown, KeyFailed::Lost] {
        let lost = failed == KeyFailed::Lost;
        let cases: [(Request<Body>, bool); 3] = [
            (post(proof, br#"{"name":"k.example"}"#), true),
            (
                post(
                    proof,
                    br#"{"name":"k.example","secret_text":"a phrase of sixteen"}"#,
                ),
                false,
            ),
            (delete(proof), false),
        ];
        for (request, made) in cases {
            script.then(Step::Answer(Err(failed)));
            let (status, _, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(kind(&body), "/problems/tsig-keys-uncertain", "{body}");
            let detail = json(&body)["detail"].as_str().unwrap().to_owned();
            assert_eq!(detail.contains(LOST), made, "{detail}");
            if lost {
                assert!(detail.contains("ended before it answered"), "{detail}");
                assert!(!detail.contains("stand"), "{detail}");
                assert!(!detail.contains("holds no key"), "{detail}");
            }
        }
    }
}

/// The document says what the reader of the body takes: `name` is required, and no member of
/// the body is nullable, since the reader refuses `null` as an unreadable body. `secret_base64`
/// of the 201 and `zone` of a use are never `null` either: each is there or absent. `fault` of the
/// list is always there, and `null` where the file reads. Break: drop
/// `#[schema(nullable = false)]` from one member, or `#[schema(required = true)]` from `fault`.
#[test]
fn no_member_of_the_body_or_the_answer_is_nullable() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    let body = &schemas["NewTsigKey"];
    assert_eq!(body["required"], serde_json::json!(["name"]), "{body}");
    let properties = body["properties"].as_object().unwrap();
    assert_eq!(properties.len(), 4, "{body}");
    for (member, schema) in properties {
        assert!(!crate::reference::nullable(schema), "{member}: {schema}");
        assert!(!schema.to_string().contains("null"), "{member}: {schema}");
    }
    let added = &schemas["TsigKeyAdded"]["properties"]["secret_base64"];
    assert!(!crate::reference::nullable(added), "{added}");
    assert!(!added.to_string().contains("null"), "{added}");
    let required = &schemas["TsigKeyAdded"]["required"];
    assert!(
        !required
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("secret_base64")),
        "{required}"
    );
    // `fault` of the list is always there, `null` where the file reads.
    let list = &schemas["TsigKeyList"];
    assert_eq!(
        list["required"],
        serde_json::json!(["keys", "fault"]),
        "{list}"
    );
    let fault = &list["properties"]["fault"];
    assert!(crate::reference::nullable(fault), "{fault}");
    // `zone` of a use is absent for `server.toml`, never `null`.
    let used = &schemas["TsigKeyUse"];
    assert_eq!(used["required"], serde_json::json!(["setting"]), "{used}");
    let zone = &used["properties"]["zone"];
    assert!(!crate::reference::nullable(zone), "{zone}");
    assert!(!zone.to_string().contains("null"), "{zone}");
}

/// Only the `POST` that made its secret answers it: a 201 with `secret_base64`, `durable`, and
/// `Cache-Control: no-store`, also where the sync failed. A `POST` with a given secret, the list,
/// a remove and each problem hold no such member. Break: write `secret_base64` always.
#[tokio::test]
async fn only_the_post_that_made_the_secret_answers_it() {
    let made = base64::engine::general_purpose::STANDARD.encode(MADE);
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, headers, body) =
        call(&router, post(proof, br#"{"name":"XFR.Example.COM."}"#)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(
        headers.contains("\"cache-control\": \"no-store\""),
        "{headers}"
    );
    assert!(
        headers.contains("\"content-type\": \"application/json\""),
        "{headers}"
    );
    assert_eq!(
        json(&body),
        serde_json::json!({
            "name": "xfr.example.com",
            "algorithm": "hmac-sha256",
            "secret_octets": 32,
            "made": true,
            "created_at": 1_796_032_800,
            "durable": true,
            "secret_base64": made,
        })
    );
    // Where the sync after the rename failed, the answer still holds the secret, which no later
    // answer can give.
    let Ok(KeyDone::Added(mut added)) = done(&KeyChange::Add {
        name: Name::from_text("k.example").unwrap(),
        algorithm: TsigAlgorithm::HmacSha256,
        secret: AddSecret::Make,
    }) else {
        panic!("added");
    };
    added.durable = false;
    script.then(Step::Answer(Ok(KeyDone::Added(added))));
    let (status, _, body) = call(&router, post(proof, br#"{"name":"k.example"}"#)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(json(&body)["durable"], false);
    assert_eq!(json(&body)["secret_base64"], made.as_str());
    // A given secret is never answered.
    let given = br#"{"name":"g.example","secret_text":"the phrase that the peer holds"}"#;
    let (status, _, body) = call(&router, post(proof, given)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        members(&body),
        [
            "algorithm",
            "created_at",
            "durable",
            "made",
            "name",
            "secret_octets"
        ]
    );
    assert!(!body.contains("the phrase"), "{body}");
    // The list, a remove and a problem hold no member of a secret.
    *script.listing.lock().unwrap() = KeyList::Keys(vec![KeyListing {
        name: Name::from_text("xfr.example.com").unwrap(),
        algorithm: TsigAlgorithm::HmacSha256,
        secret_octets: 32,
        made: true,
        created_at: 1_796_032_800,
    }]);
    let (_, _, body) = call(&router, get(proof)).await;
    assert_eq!(members(&body), ["fault", "keys"]);
    let key = &json(&body)["keys"][0];
    let names: std::collections::BTreeSet<&String> = key.as_object().unwrap().keys().collect();
    let names: Vec<&String> = names.into_iter().collect();
    assert_eq!(
        names,
        [
            "algorithm",
            "created_at",
            "made",
            "name",
            "secret_octets",
            "used_by"
        ]
    );
    let (_, _, body) = call(&router, delete(proof)).await;
    assert_eq!(members(&body), ["name", "removed"]);
    script.then(Step::Answer(Err(KeyFailed::Exists)));
    let (_, _, body) = call(&router, post(proof, MAKE)).await;
    assert!(!body.contains("secret_base64"), "{body}");
    assert!(!body.contains(&made), "{body}");
}

/// A `POST` repeated with the same `Idempotency-Key` is a second creation: the task refuses it as
/// in place, and the answer holds no secret. That the ledger holds no row for either is the test
/// of the binary, which reads it. Break: answer a repeat from a book of keyed answers.
#[tokio::test]
async fn a_repeat_with_an_idempotency_key_is_refused_with_no_secret() {
    let made = base64::engine::general_purpose::STANDARD.encode(MADE);
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let keyed = |body: &[u8]| {
        let mut request = post(proof, body);
        request.headers_mut().insert(
            "idempotency-key",
            axum::http::HeaderValue::from_static("create-xfr-1"),
        );
        request
    };
    let (status, _, body) = call(&router, keyed(MAKE)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(json(&body)["secret_base64"], made.as_str());
    script.then(Step::Answer(Err(KeyFailed::Exists)));
    let (status, _, body) = call(&router, keyed(MAKE)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(kind(&body), "/problems/tsig-key-exists");
    assert!(!body.contains(&made), "{body}");
    assert_eq!(script.seen().len(), 2, "both reached the task");
}

/// The list in each state of the file, and of the channel. Break: answer an unreadable file with
/// its keys, or a list that did not come as 200.
#[tokio::test]
async fn the_list_in_each_state() {
    let (_dir, state, token, script) = served(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(&router, get(proof)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body), serde_json::json!({"keys": [], "fault": null}));
    *script.listing.lock().unwrap() = KeyList::Keys(vec![
        KeyListing {
            name: Name::from_text("k-1.example").unwrap(),
            algorithm: TsigAlgorithm::HmacSha1Trunc96,
            secret_octets: 20,
            made: false,
            created_at: 7,
        },
        KeyListing {
            name: Name::from_text("xfr.example.com").unwrap(),
            algorithm: TsigAlgorithm::HmacSha512,
            secret_octets: 64,
            made: true,
            created_at: 1_796_032_800,
        },
    ]);
    let (_, _, body) = call(&router, get(proof)).await;
    assert_eq!(
        json(&body),
        serde_json::json!({"keys": [
            {"name": "k-1.example", "algorithm": "hmac-sha1-96", "secret_octets": 20, "made": false, "created_at": 7, "used_by": []},
            {"name": "xfr.example.com", "algorithm": "hmac-sha512", "secret_octets": 64, "made": true, "created_at": 1_796_032_800, "used_by": []},
        ], "fault": null})
    );
    *script.listing.lock().unwrap() = KeyList::Unreadable(TsigFileFault::WrongOwner);
    let (_, _, body) = call(&router, get(proof)).await;
    assert_eq!(
        json(&body),
        serde_json::json!({"keys": [], "fault": "wrong_owner"})
    );
    script
        .lists_unanswered
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, _, body) = call(&router, get(proof)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kind(&body), "/problems/unavailable");
    assert!(body.contains("did not come in time"), "{body}");
}

/// The name of each algorithm is the name of `TsigAlgorithm`. Break: rename one.
#[test]
fn each_algorithm_has_its_name() {
    for algorithm in TsigAlgorithm::ALL {
        assert_eq!(
            serde_json::to_value(TsigAlgorithmName::from(algorithm)).unwrap(),
            algorithm.name()
        );
    }
}

/// A remove reads its name in any case, with or without its last dot, and percent-encoded. A path
/// that cannot be the name of a key, also one that does not decode to UTF-8, is 404 and reaches
/// no task, and only after the check of the caller. Break: answer such a path 422, or take the
/// path with a bare `Path`, whose refusal is a 400 in plain text.
#[tokio::test]
async fn a_remove_reads_its_name() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for (path, shown) in [
        ("/api/tsig-keys/XFR.Example.com.", "xfr.example.com"),
        ("/api/tsig-keys/a%2Fb.example", "a/b.example"),
        ("/api/tsig-keys/a%5C.b.example", "a\\.b.example"),
    ] {
        let (status, _, body) = call(&router, request("DELETE", path, proof, None)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert_eq!(json(&body)["name"], shown, "{path}");
    }
    let seen = script.seen();
    assert_eq!(seen[0].change, "remove XFR.Example.com.");
    for path in [
        "/api/tsig-keys/a..b",
        "/api/tsig-keys/.",
        &format!("/api/tsig-keys/a{}", longest_name('b')),
        "/api/tsig-keys/%FF",
        "/api/tsig-keys/a%FF.example",
    ] {
        let (status, _, body) = call(&router, request("DELETE", path, proof, None)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert_eq!(kind(&body), "/problems/tsig-key-unknown");
    }
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/%FF", Proof::Nobody, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(script.seen().len(), 3);
}

/// The answer of a key that the revision in force names: 409 with `used_by` beside the problem,
/// as its builder writes it.
#[tokio::test]
async fn a_key_in_use_answers_where_it_is_named() {
    let answer = in_use(vec![
        TsigKeyUse {
            zone: Some(String::from("example-com")),
            setting: String::from("transfer.allow[0].key"),
        },
        TsigKeyUse {
            zone: None,
            setting: String::from("zones.transfer.allow[0].key"),
        },
    ]);
    assert_eq!(answer.status(), StatusCode::CONFLICT);
    assert_eq!(
        answer.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    let body = json(std::str::from_utf8(&body).unwrap());
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    assert_eq!(body["status"], 409);
    assert_eq!(
        body["used_by"],
        serde_json::json!([
            {"zone": "example-com", "setting": "transfer.allow[0].key"},
            {"setting": "zones.transfer.allow[0].key"},
        ])
    );
}

/// With no channel each route is 503 `unavailable`, after the checks of the caller, and refusals
/// of the body before it still answer. Break: answer a missing channel with 500.
#[tokio::test]
async fn with_no_channel_each_route_is_unavailable() {
    let (_dir, state, _manager, token) = crate::testing::served();
    assert!(state.tsig_control.is_none());
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    for request in [get(proof), post(proof, MAKE), delete(proof)] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(kind(&body), "/problems/unavailable");
    }
    let (status, _, _) = call(&router, post(proof, b"[]")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// A channel whose room stays full: a change is `tsig-keys-unwritten`, the list `unavailable`, and
/// the permit goes back. A channel that nothing reads: the same, with the stop in the words.
/// Break: answer a full channel as uncertain.
#[tokio::test]
async fn a_channel_that_does_not_take_the_ask_leaves_the_keys() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let (control, mut asks) = TsigControl::channel();
    let control = control.with_wait(Duration::from_millis(300));
    let mut lists = Vec::new();
    for _ in 0..2 {
        let (reply, answer) = oneshot::channel();
        control.asks.try_send(TsigAsk::List(reply)).unwrap();
        lists.push(answer);
    }
    let changing = Arc::clone(&control.changing);
    let full = ApiState {
        tsig_control: Some(control),
        ..state.clone()
    };
    let router = crate::testing::router(full, crate::Door::Api);
    let proof = Proof::Token(&token);
    for request in [post(proof, MAKE), delete(proof)] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(kind(&body), "/problems/tsig-keys-unwritten", "{body}");
        assert!(body.contains("busy for the whole wait"), "{body}");
        assert_eq!(changing.available_permits(), 1);
    }
    let (_, _, body) = call(&router, get(proof)).await;
    assert_eq!(kind(&body), "/problems/unavailable");
    assert!(body.contains("busy for the whole wait"), "{body}");
    for _ in 0..2 {
        assert!(matches!(asks.try_recv(), Ok(TsigAsk::List(_))));
    }
    assert!(asks.try_recv().is_err());
    drop(lists);

    let (control, asks) = TsigControl::channel();
    drop(asks);
    let closed = ApiState {
        tsig_control: Some(control),
        ..state
    };
    let router = crate::testing::router(closed, crate::Door::Api);
    for request in [post(proof, MAKE), delete(proof)] {
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(kind(&body), "/problems/tsig-keys-unwritten", "{body}");
        assert!(body.contains("stopping"), "{body}");
    }
    let (_, _, body) = call(&router, get(proof)).await;
    assert_eq!(kind(&body), "/problems/unavailable");
    assert!(body.contains("stopping"), "{body}");
}

/// A change that the task took and did not answer is `tsig-keys-uncertain`, never unwritten, and
/// its words say that a made secret is lost. Break: answer it as unwritten.
#[tokio::test]
async fn a_taken_change_with_no_answer_is_uncertain() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let (state, script) = scripted(state, Duration::from_millis(300));
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    script.then(Step::Drop);
    let (status, _, body) = call(&router, post(proof, MAKE)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kind(&body), "/problems/tsig-keys-uncertain", "{body}");
    assert!(body.contains("make it again"), "{body}");
    let (_release, held) = oneshot::channel();
    script.then(Step::Hold(held));
    let (status, _, body) = call(&router, delete(proof)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(kind(&body), "/problems/tsig-keys-uncertain", "{body}");
    assert!(!body.contains("make it again"), "{body}");
}

/// One change at a time: while the task holds one, a second is 429 with `Retry-After`, also after
/// the first answered 503 at the end of its wait and after its client went away. Once the task
/// answers, the permit is free. A list still answers. Break: drop the permit at the send.
#[tokio::test]
async fn one_change_at_a_time_until_the_task_answers() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let (state, script) = scripted(state, Duration::from_millis(300));
    let control = state.tsig_control.clone().unwrap();
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (release, held) = oneshot::channel();
    script.then(Step::Hold(held));
    // The first client goes away before any answer.
    let first = tokio::spawn({
        let router = router.clone();
        let request = post(proof, MAKE);
        async move { router.oneshot(request).await }
    });
    tokio::time::timeout(DEADLINE, async {
        while script.seen().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    first.abort();
    let _ = first.await;
    let (status, headers, body) = call(&router, delete(proof)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(headers.contains("\"retry-after\": \"1\""), "{headers}");
    assert_eq!(kind(&body), "/problems/busy");
    assert_eq!(control.changing.available_permits(), 0);
    assert_eq!(call(&router, get(proof)).await.0, StatusCode::OK);
    release
        .send(Ok(KeyDone::Removed { durable: true }))
        .unwrap();
    tokio::time::timeout(DEADLINE, async {
        while control.changing.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(call(&router, delete(proof)).await.0, StatusCode::OK);
}

/// The largest answer of a creation fits its room: a name of 128 octets that each print as `\DDD`,
/// then as `\\DDD` in JSON, the longest algorithm name, and the base64 of 64 octets. It is more
/// than 800 octets, so a room of 800 octets fails it with a 500. Break: a room of 800 octets.
#[tokio::test]
async fn the_largest_answer_fits_its_room() {
    let label = |length: usize| "\\001".repeat(length);
    let name = Name::from_text(&format!("{}.{}", label(62), label(63))).unwrap();
    assert_eq!(name.wire_len(), TsigKey::NAME_MAX);
    let answer = added_answer(AddedKey {
        name,
        algorithm: TsigAlgorithm::HmacSha512Trunc256,
        secret_octets: 64,
        made: true,
        created_at: u64::MAX,
        durable: false,
        secret: Some(ShownSecret::new(Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode([0xFF; 64]),
        ))),
    });
    assert_eq!(answer.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    assert!(
        body.len() > 800 && body.len() <= ADDED_ROOM,
        "{}",
        body.len()
    );
    let body = json(std::str::from_utf8(&body).unwrap());
    assert_eq!(body["name"].as_str().unwrap().len(), 125 * 4 + 1);
}

/// No `Debug` of an ask or an answer prints an octet of a secret. Break: derive `Debug` on
/// `AddSecret` or `ShownSecret`.
#[test]
fn no_debug_prints_a_secret() {
    let secret = b"MARKER-octets-of-the-secret-0001".to_vec();
    let (reply, _answer) = oneshot::channel();
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let ask = TsigAsk::Change(KeyAsk {
        change: KeyChange::Add {
            name: Name::from_text("k.example").unwrap(),
            algorithm: TsigAlgorithm::HmacSha256,
            secret: AddSecret::Given(Zeroizing::new(secret.clone())),
        },
        actor: String::from("uid:998"),
        reply,
        permit,
        keep: None,
    });
    let shown = ShownSecret::new(Zeroizing::new(String::from("TUFSS0VSLW1hZGU=")));
    let added = KeyDone::Added(AddedKey {
        name: Name::from_text("k.example").unwrap(),
        algorithm: TsigAlgorithm::HmacSha256,
        secret_octets: 32,
        made: true,
        created_at: 1,
        durable: true,
        secret: Some(shown),
    });
    let answer = TsigKeyAdded {
        name: String::from("k.example"),
        algorithm: TsigAlgorithmName::HmacSha256,
        secret_octets: 32,
        made: true,
        created_at: 1,
        durable: true,
        secret_base64: Some(ShownSecret::new(Zeroizing::new(String::from(
            "TUFSS0VSLW1hZGU=",
        )))),
    };
    for printed in [
        format!("{ask:?}"),
        format!("{ask:#?}"),
        format!("{added:?}"),
        format!("{answer:?}"),
        format!("{:?}", AddSecret::Given(Zeroizing::new(secret.clone()))),
    ] {
        assert!(!printed.contains("MARKER"), "{printed}");
        assert!(!printed.contains(&hex(&secret)), "{printed}");
        assert!(!printed.contains("TUFSS0VS"), "{printed}");
        assert!(!printed.contains("77, 65, 82"), "{printed}");
    }
}

/// The capture of every line of the log, at `trace`, of the thread of `run`, its tasks and its
/// blocking threads, in the text form or in JSON. A second dispatcher is registered first, so a
/// callsite that another test met first is not read as never wanted. Each run writes a control line
/// from the thread, a task and a blocking thread, which the capture must hold.
fn traced<F: std::future::Future<Output = ()>>(json: bool, run: impl FnOnce() -> F) -> String {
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

/// The forms that a secret can take in text: its octets as UTF-8 where they are, base64, hex in
/// both cases, and its JSON string.
pub(crate) fn forms(octets: &[u8]) -> Vec<String> {
    let mut forms = vec![
        base64::engine::general_purpose::STANDARD.encode(octets),
        hex(octets),
        hex(octets).to_uppercase(),
    ];
    if let Ok(text) = std::str::from_utf8(octets) {
        forms.push(text.to_owned());
        let quoted = serde_json::to_string(text).unwrap();
        forms.push(quoted.trim_matches('"').to_owned());
    }
    forms
}

/// The secrets of the run, each of which needs JSON escapes, and the bodies that send them with
/// `\u` escapes and a surrogate pair.
fn escaped_secrets() -> Vec<(Vec<u8>, String)> {
    let text = "MARKER \"quoted\" back\\slash caf\u{e9} \u{1f600} end";
    let escaped = r#"MARKER \"quoted\" back\\slash caf\u00e9 \ud83d\ude00 end"#;
    let octets = b"MARKER\x00\x01\"\\binary octets of the peer".to_vec();
    vec![
        (
            text.as_bytes().to_vec(),
            format!(r#"{{"name":"t.example","secret_text":"{escaped}"}}"#),
        ),
        (
            octets.clone(),
            format!(
                r#"{{"name":"b.example","secret_base64":"{}"}}"#,
                base64::engine::general_purpose::STANDARD.encode(&octets)
            ),
        ),
    ]
}

/// Each given secret, sent with escapes, in each bad body beside it and through each answer of the
/// task, and the made secret of the script: no line of the log at `trace`, in either form, holds a
/// form of one, and no answer but the one 201 of the made secret holds it. Each line of JSON is
/// also read, and each string in it compared whole. Break: log the body, or put a member in a
/// problem.
#[test]
fn no_answer_and_no_line_holds_a_secret() {
    for json_log in [false, true] {
        let mut answered = Vec::new();
        let kept = &mut answered;
        let text = traced(json_log, || async move {
            let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
            let (state, script) = scripted(state, Duration::from_millis(300));
            let router = crate::testing::router(state, crate::Door::Api);
            let proof = Proof::Token(&token);
            for (_, body) in escaped_secrets() {
                kept.push((false, call(&router, post(proof, body.as_bytes())).await));
                // The same body, broken after the secret.
                let broken = format!("{} tail", body);
                kept.push((false, call(&router, post(proof, broken.as_bytes())).await));
                for answer in [
                    Err(KeyFailed::Exists),
                    Err(KeyFailed::Unknown),
                    Err(KeyFailed::Unwritten),
                    Err(KeyFailed::Key(TsigKeyProblem::SecretTooShort { octets: 1 })),
                ] {
                    script.then(Step::Answer(answer));
                    kept.push((false, call(&router, post(proof, body.as_bytes())).await));
                }
                script.then(Step::Drop);
                kept.push((false, call(&router, post(proof, body.as_bytes())).await));
            }
            kept.push((true, call(&router, post(proof, MAKE)).await));
            script.then(Step::Drop);
            kept.push((false, call(&router, post(proof, MAKE)).await));
            kept.push((false, call(&router, get(proof)).await));
            kept.push((false, call(&router, delete(proof)).await));
        });
        let made = MADE.to_vec();
        let mut secrets: Vec<Vec<u8>> = escaped_secrets()
            .into_iter()
            .map(|(octets, _)| octets)
            .collect();
        secrets.push(made.clone());
        for secret in &secrets {
            for form in forms(secret) {
                assert!(!text.contains(&form), "the log holds {form}: {text}");
            }
        }
        if json_log {
            for line in text.lines() {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_no_secret_in(&value, &secrets, line);
            }
        }
        let mut shown = 0;
        for (may_show, (status, _, body)) in &answered {
            let value = json(body);
            if *may_show {
                assert_eq!(*status, StatusCode::CREATED);
                shown += 1;
                continue;
            }
            assert_no_secret_in(&value, &secrets, body);
            for secret in &secrets {
                for form in forms(secret) {
                    assert!(!body.contains(&form), "{body}");
                }
            }
        }
        assert_eq!(shown, 1);
    }
}

/// No string anywhere in `value` holds a form of a secret, read after its JSON escapes.
fn assert_no_secret_in(value: &serde_json::Value, secrets: &[Vec<u8>], whole: &str) {
    match value {
        serde_json::Value::String(text) => {
            for secret in secrets {
                for form in forms(secret) {
                    assert!(!text.contains(&form), "{whole}");
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_secret_in(item, secrets, whole);
            }
        }
        serde_json::Value::Object(members) => {
            for (key, item) in members {
                assert_no_secret_in(&serde_json::Value::String(key.clone()), secrets, whole);
                assert_no_secret_in(item, secrets, whole);
            }
        }
        _ => {}
    }
}

/// A change of the configuration of `manager` that writes `payloads`, applied.
fn applied(manager: &config::ConfigManager, id: &str, payloads: Vec<config::Payload>) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(id).unwrap(),
                origin: tadoru_core::ChangeOrigin::Api {
                    user: "tester".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(payloads),
            },
            UnixSeconds::new(400),
        )
        .unwrap();
}

fn replaced(path: &str, content: &str) -> config::Payload {
    config::Payload::ReplaceFile {
        path: std::path::PathBuf::from(path),
        content: content.to_owned(),
    }
}

fn created(path: &str, content: &str) -> config::Payload {
    config::Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: content.to_owned(),
    }
}

/// A zone `id` at `apex` whose `zone.toml` ends with `rules`.
fn zone_with(id: &str, apex: &str, rules: &str) -> Vec<config::Payload> {
    vec![
        created(
            &format!("zones/{id}/zone.toml"),
            &format!("name = \"{apex}\"\n{rules}"),
        ),
        created(
            &format!("zones/{id}/records.zone"),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        ),
    ]
}

/// The rules of a zone and of `[zones]` that name `xfr.example.com`, and `held.example` in the
/// second rule of the zone.
fn naming_rules() -> Vec<config::Payload> {
    let mut payloads = zone_with(
        "home",
        "home.arpa",
        "\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n\n[[transfer.allow]]\n\
         key = [\"held.example\", \"XFR.example.com.\"]\n",
    );
    payloads.push(replaced(
        "server.toml",
        "[[zones.transfer.allow]]\nkey = [\"xfr.example.com\"]\n",
    ));
    payloads
}

/// A server of an admin whose task lists `names`, with its manager.
fn served_listing(
    names: &[&str],
) -> (
    tempfile::TempDir,
    ApiState,
    Arc<config::ConfigManager>,
    String,
    Arc<Script>,
) {
    let (dir, state, manager, token) = crate::testing::served_as(Role::Admin);
    let (state, script) = scripted(state, DEADLINE);
    *script.listing.lock().unwrap() = KeyList::Keys(
        names
            .iter()
            .map(|name| KeyListing {
                name: Name::from_text(name).unwrap(),
                algorithm: TsigAlgorithm::HmacSha256,
                secret_octets: 32,
                made: true,
                created_at: 7,
            })
            .collect(),
    );
    (dir, state, manager, token, script)
}

/// Through the real router, a `DELETE` of a key that the revision in force names answers 409
/// `tsig-key-in-use` with each place: `server.toml` and the zone, in the order of the files. It
/// reaches no task. The control: a key that no rule names is removed. Break: `uses` that answers
/// nothing.
#[tokio::test]
async fn a_remove_of_a_key_in_use_answers_each_place() {
    let (_dir, state, manager, token, script) = served_listing(&[]);
    applied(&manager, "rules", naming_rules());
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/Xfr.Example.Com", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = json(&body);
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    assert_eq!(
        body["used_by"],
        serde_json::json!([
            {"setting": "zones.transfer.allow[0].key"},
            {"zone": "home", "setting": "transfer.allow[1].key"},
        ])
    );
    assert!(script.seen().is_empty(), "no task met the refused remove");
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/free.example", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the control: {body}");
}

/// Through the real router, a `DELETE` of a key that only a rule of `[[update.forward]]` of a
/// secondary names answers 409 `tsig-key-in-use` with its place, and the list names it in
/// `used_by`. It reaches no task. Break: `KeyUses::of` that skips the rules of a forward.
#[tokio::test]
async fn a_remove_of_a_key_of_a_forward_answers_its_place() {
    let (_dir, state, manager, token, script) = served_listing(&["admin.example"]);
    let payloads = vec![created(
        "zones/corp/zone.toml",
        "name = \"corp.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n\n\
         [[update.forward]]\nfrom = [\"192.0.2.0/24\"]\n\n\
         [[update.forward]]\nkey = [\"Admin.Example\"]\n",
    )];
    applied(&manager, "forward", payloads);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/admin.example", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = json(&body);
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    let place = serde_json::json!([{"zone": "corp", "setting": "update.forward[1].key"}]);
    assert_eq!(body["used_by"], place);
    assert!(script.seen().is_empty(), "no task met the refused remove");
    let (status, _, body) = call(&router, request("GET", "/api/tsig-keys", proof, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["keys"][0]["used_by"], place);
}

/// Through the real router, a `DELETE` of a key that only a rule of updates names answers 409
/// `tsig-key-in-use` with its place, `update.allow[1].key`, and the list names it in `used_by`. It
/// reaches no task. Break: `KeyUses::of` that skips the policy of a zone.
#[tokio::test]
async fn a_remove_of_a_key_of_a_rule_of_updates_answers_its_place() {
    let (_dir, state, manager, token, script) = served_listing(&["up.example"]);
    let rules = "\n[[update.allow]]\nfrom = [\"192.0.2.53\"]\nnames = [\"*.home.arpa\"]\n\
                 types = [\"A\"]\n\n[[update.allow]]\nkey = [\"UP.example\"]\n\
                 names = [\"home.arpa\"]\ntypes = [\"*\"]\n";
    applied(&manager, "updates", zone_with("home", "home.arpa", rules));
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/up.example", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = json(&body);
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    let place = serde_json::json!([{"zone": "home", "setting": "update.allow[1].key"}]);
    assert_eq!(body["used_by"], place);
    assert!(script.seen().is_empty(), "no task met the refused remove");
    let (status, _, body) = call(&router, request("GET", "/api/tsig-keys", proof, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["keys"][0]["used_by"], place);
}

/// Through the real router, a `DELETE` of a key that only the `notify_key` of a zone and of
/// `[zones]` name answers 409 `tsig-key-in-use` with both places, and the list names them in
/// `used_by`. It reaches no task. Break: `KeyUses::of` that skips the key of a NOTIFY.
#[tokio::test]
async fn a_remove_of_the_key_of_a_notify_answers_its_places() {
    let (_dir, state, manager, token, script) = served_listing(&["notify.example"]);
    let mut payloads = zone_with("home", "home.arpa", "notify_key = \"Notify.Example\"\n");
    payloads.push(replaced(
        "server.toml",
        "[zones]\nnotify_key = \"notify.example\"\n",
    ));
    applied(&manager, "notify", payloads);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/notify.example", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = json(&body);
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    let places = serde_json::json!([
        {"setting": "zones.notify_key"},
        {"zone": "home", "setting": "notify_key"},
    ]);
    assert_eq!(body["used_by"], places);
    assert!(script.seen().is_empty(), "no task met the refused remove");
    let (status, _, body) = call(&router, request("GET", "/api/tsig-keys", proof, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["keys"][0]["used_by"], places);
}

/// Through the real router, a `DELETE` of a key that only the `primary_key` of a disabled member
/// of a secondary catalog zone names answers 409 `tsig-key-in-use` with that place, and the list
/// names it in `used_by`. It reaches no task. Break: `KeyUses::of` that skips the key of the
/// primaries.
#[tokio::test]
async fn a_remove_of_the_key_of_the_primaries_answers_its_place() {
    let (_dir, state, manager, token, script) = served_listing(&["shop.key"]);
    applied(
        &manager,
        "primaries",
        vec![
            created(
                "zones/catalog/zone.toml",
                "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                 primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
            ),
            created(
                "zones/shop/zone.toml",
                "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \
                 \"catalog\"\nmember_label = \"xcagvnti\"\nenabled = false\n\
                 primary_key = \"Shop.Key\"\n",
            ),
        ],
    );
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/shop.key", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = json(&body);
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    let places = serde_json::json!([{"zone": "shop", "setting": "primary_key"}]);
    assert_eq!(body["used_by"], places);
    assert!(script.seen().is_empty(), "no task met the refused remove");
    let (status, _, body) = call(&router, request("GET", "/api/tsig-keys", proof, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["keys"][0]["used_by"], places);
}

/// Through the real router, a `DELETE` of a key that only a profile of a secondary catalog zone
/// names, for the primaries of its members, answers 409 `tsig-key-in-use` with the place of the
/// profile in the file of the catalog, and the list names it in `used_by`. A member that takes the
/// key names no place. It reaches no task. Break: `KeyUses::of` that skips the tables.
#[tokio::test]
async fn a_remove_of_the_key_of_a_profile_answers_its_place() {
    let (_dir, state, manager, token, script) = served_listing(&["group.key"]);
    applied(
        &manager,
        "profiles",
        vec![
            created(
                "zones/catalog/zone.toml",
                "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                 primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n\
                 [[group]]\nname = \"g\"\nprimary_key = \"Group.Key\"\n",
            ),
            created(
                "zones/shop/zone.toml",
                "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \
                 \"catalog\"\nmember_label = \"xcagvnti\"\nmember_groups = [\"g\"]\n",
            ),
        ],
    );
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/group.key", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = json(&body);
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    let places = serde_json::json!([{"zone": "catalog", "setting": "group[0].primary_key"}]);
    assert_eq!(body["used_by"], places);
    assert!(script.seen().is_empty(), "no task met the refused remove");
    let (status, _, body) = call(&router, request("GET", "/api/tsig-keys", proof, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["keys"][0]["used_by"], places);
}

/// An update of `home.arpa` that adds `a.home.arpa` A 192.0.2.9, signed by `key` over TCP.
fn update_of_key(key: &str) -> config::Command {
    let apex = b"\x04home\x04arpa\x00";
    let mut bytes = vec![0x12, 0x35, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(apex);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    bytes.extend_from_slice(b"\x01a");
    bytes.extend_from_slice(apex);
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9]);
    let update = dns_proto::Update::parse(&bytes).unwrap().into_owned();
    let sender = zone::Sender::new(
        std::net::IpAddr::from([192, 0, 2, 1]),
        zone::Transport::Stream,
    )
    .with_key(Name::from_text(key).unwrap());
    config::command::update_command(
        zone::ZoneId::new("home").unwrap(),
        update,
        sender,
        tadoru_core::Transport::Tcp,
    )
}

/// Through the real router, a `DELETE` of a key while an update of that key waits under the lock
/// of the applier answers 409 `tsig-key-in-use` with the place of its rule, reaches no task, and
/// the key stays in the list. Then the update applies. Break: the remove goes to the task before
/// the read of the uses, so the key goes while its rule names it.
#[tokio::test]
async fn a_remove_of_a_key_whose_update_waits_answers_409_and_the_update_applies() {
    let (_dir, state, manager, token, script) = served_listing(&["up.example"]);
    let rules = "query_from = [\"0.0.0.0/0\", \"::/0\"]\n\n[[update.allow]]\nkey = [\"up.example\"]\n\
                 names = [\"*.home.arpa\"]\ntypes = [\"A\"]\n";
    applied(&manager, "updates", zone_with("home", "home.arpa", rules));
    let live = Arc::clone(&state.live);
    let router = crate::testing::router(state, crate::Door::Api);
    let proof = Proof::Token(&token);
    // The applier holds the update in `wanted`, under its lock, until the remove is answered.
    let (waiting, waits) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let held = Mutex::new(Some((waiting, released)));
    let applier = Arc::clone(&manager);
    let applying = std::thread::spawn(move || {
        let wanted = || {
            if let Some((waiting, released)) = held.lock().unwrap().take() {
                waiting.send(()).unwrap();
                released.recv().unwrap();
            }
            true
        };
        applier.zones().submit_update_while(
            update_of_key("up.example."),
            UnixSeconds::new(500),
            config::Client {
                wanted: &wanted,
                commits: &|| None,
                deadline: None,
            },
            &|| UnixSeconds::new(500),
        )
    });
    tokio::task::spawn_blocking(move || waits.recv_timeout(Duration::from_secs(60)))
        .await
        .unwrap()
        .expect("the applier holds the update");
    let (status, _, body) = call(
        &router,
        request("DELETE", "/api/tsig-keys/up.example", proof, None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let body = json(&body);
    assert_eq!(body["type"], "/problems/tsig-key-in-use");
    let place = serde_json::json!([{"zone": "home", "setting": "update.allow[0].key"}]);
    assert_eq!(body["used_by"], place);
    assert!(script.seen().is_empty(), "no task met the refused remove");
    let (status, _, body) = call(&router, request("GET", "/api/tsig-keys", proof, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["keys"][0]["name"], "up.example");
    release.send(()).unwrap();
    let done = tokio::task::spawn_blocking(move || applying.join().unwrap())
        .await
        .unwrap();
    assert_eq!(done.unwrap(), config::UpdateDone::Applied);
    let name = Name::from_text("a.home.arpa.").unwrap();
    let snapshot = live.snapshot();
    assert!(
        snapshot
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == name))
    );
}

/// The list names the places of each key from the revision in force: `used_by` of a key that no
/// rule names is empty. Break: the uses of `server.toml` left out.
#[tokio::test]
async fn the_list_names_the_places_of_each_key() {
    let (_dir, state, manager, token, _script) =
        served_listing(&["free.example", "held.example", "xfr.example.com"]);
    applied(&manager, "rules", naming_rules());
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = call(&router, get(Proof::Token(&token))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let uses: Vec<serde_json::Value> = json(&body)["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["used_by"].clone())
        .collect();
    assert_eq!(
        uses,
        [
            serde_json::json!([]),
            serde_json::json!([{"zone": "home", "setting": "transfer.allow[1].key"}]),
            serde_json::json!([
                {"setting": "zones.transfer.allow[0].key"},
                {"zone": "home", "setting": "transfer.allow[1].key"},
            ]),
        ]
    );
}

/// One list reads one revision: a revision that lands after the first row, and names the keys of
/// the later rows, changes none of them. Break: a load of the snapshot for each key.
#[tokio::test]
async fn one_list_reads_one_revision() {
    let (_dir, state, manager, token, _script) =
        served_listing(&["a.example", "held.example", "xfr.example.com"]);
    let router = crate::testing::router(state, crate::Door::Api);
    let landing = Arc::clone(&manager);
    let mut landed = false;
    AFTER_ROW.with_borrow_mut(|step| {
        *step = Some(Box::new(move || {
            if !landed {
                landed = true;
                applied(&landing, "between", naming_rules());
            }
        }));
    });
    let (status, _, body) = call(&router, get(Proof::Token(&token))).await;
    AFTER_ROW.with_borrow_mut(|step| *step = None);
    assert_eq!(status, StatusCode::OK, "{body}");
    for key in json(&body)["keys"].as_array().unwrap() {
        assert_eq!(key["used_by"], serde_json::json!([]), "{body}");
    }
    // The control: the next list reads the revision that landed.
    let (_, _, body) = call(&router, get(Proof::Token(&token))).await;
    assert_ne!(
        json(&body)["keys"][2]["used_by"],
        serde_json::json!([]),
        "{body}"
    );
}

/// A name that a rule names is in use whether the set holds a key of it or not: the remove is 409
/// before it meets the task, which would answer that no key has the name. The command line with
/// the server stopped answers the same. Break: the uses read after the task answers.
#[tokio::test]
async fn a_rule_that_names_a_key_that_is_not_held_still_holds_its_remove() {
    let (_dir, state, manager, token, script) = served_listing(&[]);
    applied(&manager, "rules", naming_rules());
    script.then(Step::Answer(Err(KeyFailed::NotHeld)));
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = call(
        &router,
        request(
            "DELETE",
            "/api/tsig-keys/held.example",
            Proof::Token(&token),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(kind(&body), "/problems/tsig-key-in-use");
    assert!(script.seen().is_empty(), "no task met the remove");
}
