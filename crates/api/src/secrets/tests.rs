//! The three routes of the shared secrets and of the list, against the scripted task of the tests
//! of the node secrets: who may ask, on each door, with the guard and with none, the names of the
//! two sets, the bounds of a value, the order of the refusals, the rows of the audit, and no value
//! in any answer or line of the log.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::{NodeSecret, Reload, Role};
use tokio::sync::oneshot;

use super::*;
use crate::guard::Needs;
use crate::node_secrets::tests::{
    DEADLINE, MARKER, Proof, Step, answers, body_of, call, kind, local, marked_bodies, request,
    scripted, second_cookie, served, session, traced, unguarded_at,
};
use crate::node_secrets::{ChangeDone, ChangeFailed};
use crate::testing::router;
use crate::{Door, guard};
use state::control::ActOutcome;

const LIST: &str = "/api/secrets";
const PATH: &str = "/api/secrets/oidc_client_secret";
const PASS: &[u8] = br#"{"value":"pass"}"#;

/// The four requests of a caller: the list by `GET` and by `HEAD`, a write and a clear.
fn asks(proof: Proof<'_>) -> [Request<Body>; 4] {
    [
        request("GET", LIST, proof, None),
        request("HEAD", LIST, proof, None),
        request("PUT", PATH, proof, Some(PASS)),
        request("DELETE", PATH, proof, None),
    ]
}

/// The statuses of the four requests of `proof`, each changed by `with`.
async fn asked(
    router: &axum::Router,
    proof: Proof<'_>,
    with: impl Fn(Request<Body>) -> Request<Body>,
) -> [u16; 4] {
    let mut statuses = [0; 4];
    for (status, request) in statuses.iter_mut().zip(asks(proof)) {
        *status = call(router, with(request)).await.0.as_u16();
    }
    statuses
}

/// Each role on the three doors, through the guard and with none before the handler: nobody is 401,
/// a role under admin is 403 also on the list, and an admin does all of it. On the socket, a
/// credential decides also where the kernel gave its word.
/// Break: give a row or a handler the need of an operator, or let the word win over a credential.
#[tokio::test]
async fn an_admin_alone_reads_and_changes() {
    for (role, expected) in [
        (Role::Viewer, [403; 4]),
        (Role::Operator, [403; 4]),
        (Role::Admin, [200; 4]),
    ] {
        for door in [Door::Api, Door::Console, Door::Socket] {
            for guarded in [true, false] {
                let (_dir, state, token, script) = served(role);
                let router = match guarded {
                    true => router(state, door),
                    false => unguarded_at(state, door),
                };
                let shown = format!("{role:?} {door:?} guarded: {guarded}");
                let same = |request| request;
                assert_eq!(
                    asked(&router, Proof::Nobody, same).await,
                    [401; 4],
                    "{shown}"
                );
                let own = asked(&router, Proof::Token(&token), same).await;
                assert_eq!(own, expected, "{shown}");
                let own = asked(&router, Proof::Token(&token), local).await;
                assert_eq!(own, expected, "{shown}, with the word of the kernel");
                let guess = asked(&router, Proof::Token("guess.wrong"), local).await;
                assert_eq!(guess, [401; 4], "{shown}");
                let changes = if role == Role::Admin { 4 } else { 0 };
                assert_eq!(script.seen().len(), changes, "{shown}");
            }
        }
    }
}

/// The word of the kernel counts on the socket alone, where no credential came, and the change
/// names the user. On a TCP door it is nothing. Break: ask for the word with no look at the door,
/// or give the list the right of the operator that the word has elsewhere.
#[tokio::test]
async fn the_word_of_the_kernel_counts_on_the_socket_alone() {
    for guarded in [true, false] {
        for (door, expected) in [
            (Door::Socket, [200; 4]),
            (Door::Api, [401; 4]),
            (Door::Console, [401; 4]),
        ] {
            let (_dir, state, _token, script) = served(Role::Viewer);
            let router = match guarded {
                true => router(state, door),
                false => unguarded_at(state, door),
            };
            assert_eq!(
                asked(&router, Proof::Nobody, local).await,
                expected,
                "{door:?}"
            );
            let seen = script.seen();
            assert_eq!(seen.len(), if door == Door::Socket { 2 } else { 0 });
            assert!(seen.iter().all(|seen| seen.actor == "uid:998"), "{seen:?}");
        }
    }
}

/// A session of an admin reads the list alone, and changes with its forgery token, on each door and
/// in each handler. On the socket, a session in a second `Cookie` header beside the word of the
/// kernel needs the token too. Break: read the session with no token in `changer`, or look at the
/// first `Cookie` header alone.
#[tokio::test]
async fn a_session_needs_its_forgery_token_for_a_change() {
    for guarded in [true, false] {
        for door in [Door::Api, Door::Console, Door::Socket] {
            let (_dir, state, _token, script) = served(Role::Admin);
            let cookie = session(&state, door);
            let router = match guarded {
                true => router(state, door),
                false => unguarded_at(state, door),
            };
            for (csrf, expected) in [
                (None, [200, 200, 403, 403]),
                (Some("another-token"), [200, 200, 403, 403]),
                (Some("the-forgery-token"), [200; 4]),
            ] {
                let proof = Proof::Session {
                    cookie: &cookie,
                    csrf,
                };
                assert_eq!(
                    asked(&router, proof, |request| request).await,
                    expected,
                    "{door:?}"
                );
            }
            assert_eq!(script.seen().len(), 2);
            if door == Door::Socket {
                let beside = |request| local(second_cookie(request, &cookie));
                let statuses = asked(&router, Proof::Nobody, beside).await;
                assert_eq!(statuses, [200, 200, 403, 403]);
                assert_eq!(script.seen().len(), 2);
            }
        }
    }
}

/// The rows of the guard: an admin, the word of the socket, a wiped body with the limit of a small
/// one for the write, and no body for the clear and the list. Break: any field of a row.
#[test]
fn the_rows_of_the_guard() {
    use axum::http::Method;
    for (method, path, body, wiped) in [
        (Method::GET, LIST, 0, false),
        (Method::HEAD, LIST, 0, false),
        (Method::PUT, "/api/secrets/{name}", guard::SMALL_BODY, true),
        (Method::DELETE, "/api/secrets/{name}", 0, false),
    ] {
        let row = guard::row(&method, path).unwrap();
        assert_eq!(
            (row.needs, row.socket, row.body, row.wiped),
            (Needs::Admin, guard::SocketWord::Counts, body, wiped),
            "{method}"
        );
    }
}

/// A name of one set does not exist in the other, in both directions, and neither does a name of
/// the list that no route changes. A caller who may not change gets the same 403 for each name.
/// Break: take a name of either set in one route, or look at the name before the caller.
#[tokio::test]
async fn a_name_of_the_other_set_is_404() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = router(state, Door::Api);
    for path in [
        "/api/secrets/tls_pkcs12_password",
        "/api/secrets/outbound_proxy_password",
        "/api/secrets/tsig_keys",
        "/api/secrets/setup_token",
        "/api/secrets/OIDC_CLIENT_SECRET",
        "/api/secrets/.oidc_client_secret.tmp",
        "/api/secrets/%2e%2e%2fnode%2ftls_pkcs12_password",
        "/api/node/secrets/oidc_client_secret",
    ] {
        for (method, body) in [("PUT", Some(PASS)), ("DELETE", None)] {
            let request = request(method, path, Proof::Token(&token), body);
            let (status, _, answer) = call(&router, request).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
        }
    }
    assert!(script.seen().is_empty());
    let (_dir, state, token, _script) = served(Role::Operator);
    let router = crate::testing::router(state, Door::Api);
    for path in [PATH, "/api/secrets/no_such_name"] {
        let request = request("PUT", path, Proof::Token(&token), Some(PASS));
        assert_eq!(
            call(&router, request).await.0,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

/// The value at each bound: 1 and 1024 bytes of printable ASCII pass whole, with an escape and with
/// the space and the tilde at the edges, and each other one is refused with its kind. Break: the
/// rule of a secret of the node, or a trim.
#[tokio::test]
async fn the_bounds_of_a_value() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = router(state, Door::Api);
    let longest = "k".repeat(1024);
    for value in ["x", " ", " ~a\"\\b ", &longest] {
        let request = request("PUT", PATH, Proof::Token(&token), Some(&body_of(value)));
        let (status, _, answer) = call(&router, request).await;
        assert_eq!((status, &*answer), (StatusCode::OK, r#"{"reload":"none"}"#));
        let seen = script.seen().pop().unwrap();
        assert_eq!(seen.value.as_deref(), Some(value));
        assert_eq!(seen.secret, SharedSecret::OidcClientSecret.into());
    }
    let passed = script.seen().len();
    let over = "k".repeat(1025);
    for (value, status, word) in [
        ("", 422, "invalid-secret"),
        ("a\u{0}b", 422, "invalid-secret"),
        ("a\n", 422, "invalid-secret"),
        ("a\tb", 422, "invalid-secret"),
        ("a\u{7f}", 422, "invalid-secret"),
        ("\u{e9}", 422, "invalid-secret"),
        (&over, 413, "secret-too-long"),
    ] {
        let request = request("PUT", PATH, Proof::Token(&token), Some(&body_of(value)));
        let (found, _, answer) = call(&router, request).await;
        assert_eq!(
            (found.as_u16(), kind(&answer)),
            (status, format!("/problems/{word}")),
            "{value:?}"
        );
    }
    assert_eq!(script.seen().len(), passed);
}

/// The refusals come in the order that the document of the route says: the caller, the size of the
/// body, the name, the content type, the body, the value, and the permit. No row of the audit is
/// there for any of them. Break: any two checks swapped, or the row before the permit.
#[tokio::test]
async fn the_refusals_come_in_one_order() {
    let (_dir, state, token, script) = served(Role::Admin);
    let control = state.node_secrets.clone().unwrap();
    let permit = Arc::clone(control.changing()).try_acquire_owned().unwrap();
    let acts = state.config.acts();
    let before = acts.recent(100).unwrap().len();
    let router = router(state.clone(), Door::Api);
    let bad = "/api/secrets/no_such_name";
    let large = vec![b' '; guard::SMALL_BODY + 1];
    let typed = |path, body: &[u8], json: bool| {
        let mut request = request("PUT", path, Proof::Token(&token), Some(body));
        if !json {
            request.headers_mut().remove(header::CONTENT_TYPE);
        }
        request
    };
    let stranger = request("PUT", bad, Proof::Nobody, Some(&large));
    for (request, expected) in [
        (stranger, 401),
        (typed(bad, &large, false), 413),
        (typed(bad, b"{", false), 404),
        (typed(PATH, b"{", false), 415),
        (typed(PATH, b"{", true), 400),
        (typed(PATH, &body_of(""), true), 422),
        (typed(PATH, PASS, true), 429),
    ] {
        let (status, _, answer) = call(&router, request).await;
        assert_eq!(status.as_u16(), expected, "{answer}");
    }
    assert_eq!(acts.recent(100).unwrap().len(), before);
    drop(permit);
    let (status, ..) = call(&router, typed(PATH, PASS, true)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(script.seen().len(), 1);
}

/// One permit holds both sets: while the task holds a change of the node, a shared one is 429, and
/// the other way round. The list still answers. Break: a permit for each set.
#[tokio::test]
async fn one_change_of_either_set_at_a_time() {
    const NODE: &str = "/api/node/secrets/tls_pkcs12_password";
    for (first, second) in [(NODE, PATH), (PATH, NODE)] {
        let (_dir, state, token, script) = served(Role::Admin);
        let router = router(state, Door::Api);
        let (release, held) = oneshot::channel();
        script.then(Step::Hold(held));
        let running = tokio::spawn({
            let router = router.clone();
            let request = request("PUT", first, Proof::Token(&token), Some(PASS));
            async move { call(&router, request).await }
        });
        assert!(crate::testing::within(DEADLINE, || script.seen().len() == 1).await);
        let request_of = |method, path| request(method, path, Proof::Token(&token), None);
        let (status, headers, answer) = call(&router, request_of("DELETE", second)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{answer}");
        assert!(headers.contains(r#""retry-after": "1""#), "{headers}");
        assert_eq!(
            call(&router, request_of("GET", LIST)).await.0,
            StatusCode::OK
        );
        let done = ChangeDone {
            reload: Reload::None,
            durable: true,
            bound: None,
            provider: None,
        };
        release.send(Ok(done)).unwrap();
        assert_eq!(running.await.unwrap().0, StatusCode::OK);
    }
}

/// A write has its row with the name alone, begun before the task gets it and ended after the
/// answer: a held write shows a row with no end. A change that the task came to too late ends with
/// `expired`, answers 503 `secret-unwritten`, and says that nothing changed. Break: write the row
/// after the change, or end an expired change as unknown.
#[tokio::test]
async fn each_change_has_a_row_that_says_how_it_ended() {
    let (_dir, state, token, script) = served(Role::Admin);
    let config = Arc::clone(&state.config);
    let last = move || config.acts().recent(1).unwrap().remove(0);
    let router = router(state, Door::Api);
    let (release, held) = oneshot::channel();
    script.then(Step::Hold(held));
    let running = tokio::spawn({
        let router = router.clone();
        let request = request("PUT", PATH, Proof::Token(&token), Some(&body_of(MARKER)));
        async move { call(&router, request).await }
    });
    assert!(crate::testing::within(DEADLINE, || script.seen().len() == 1).await);
    let row = last();
    assert_eq!(row.action, state::control::ActAction::SecretSet.label());
    assert_eq!(row.object.as_deref(), Some("oidc_client_secret"));
    assert_eq!(row.outcome, ActOutcome::Started);
    release.send(Err(ChangeFailed::Expired)).unwrap();
    let (status, _, answer) = running.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(kind(&answer), "/problems/secret-unwritten");
    assert!(answer.contains("nothing changed"), "{answer}");
    assert!(crate::testing::within(DEADLINE, || last().outcome != ActOutcome::Started).await);
    let row = last();
    assert!(
        matches!(&row.outcome, ActOutcome::Failed { problem, .. } if problem == "expired"),
        "{row:?}"
    );
    assert!(!format!("{row:?}").contains(MARKER), "{row:?}");
}

/// The name in the document is the one that the route takes, and it is of no secret of the node.
/// Break: a name of one of the two.
#[test]
fn the_name_of_the_document_is_the_name_of_the_route() {
    let shared = serde_json::to_value(SharedSecretName::OidcClientSecret).unwrap();
    assert_eq!([shared], SharedSecret::ALL.map(SharedSecret::name));
    assert!(NodeSecret::from_name(SharedSecret::ALL[0].name()).is_none());
}

/// With nothing behind the routes, each of the three is 503. Break: an empty list in place of it.
#[tokio::test]
async fn with_no_task_each_route_is_unavailable() {
    let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
    let router = router(state, Door::Api);
    assert_eq!(
        asked(&router, Proof::Token(&token), |request| request).await,
        [503; 4]
    );
}

/// A body of a clear stays unread: one that never ends does not hold the answer. Break: give the
/// row of the clear a limit.
#[tokio::test]
async fn a_clear_reads_no_body() {
    let (_dir, state, token, script) = served(Role::Admin);
    let router = router(state, Door::Api);
    let mut request = request("DELETE", PATH, Proof::Token(&token), None);
    *request.body_mut() = Body::new(crate::node_secrets::tests::Stalled);
    let (status, _, answer) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(script.seen().len(), 1);
}

/// Whether `text` holds the marker, or half of it, as it is or as the escapes of JSON spell it.
fn leaks(text: &str) -> bool {
    text.contains(MARKER) || text.contains(&MARKER[..8])
}

/// A value with the marker, in each bad body and through each answer of the task: no answer and no
/// line at `trace` holds it. The look sees a line that is planted, so it can see a leak.
/// Break: put the error of the parser in the detail, or log the ask.
#[test]
fn no_answer_and_no_line_holds_a_value() {
    for json in [false, true] {
        let mut answered = Vec::new();
        let kept = &mut answered;
        let text = traced(json, || async move {
            let (_dir, state, _manager, token) = crate::testing::served_as(Role::Admin);
            let (state, script) = scripted(state, DEADLINE);
            let router = router(state, Door::Api);
            let write = |body: &[u8]| request("PUT", PATH, Proof::Token(&token), Some(body));
            for body in marked_bodies() {
                kept.push(call(&router, write(&body)).await);
            }
            for (answer, ..) in answers() {
                script.then(Step::Answer(answer.clone()));
                kept.push(call(&router, write(&body_of(MARKER))).await);
            }
            script.then(Step::Drop);
            kept.push(call(&router, write(&body_of(MARKER))).await);
        });
        assert!(!leaks(&text), "{text}");
        assert_eq!(answered.len(), marked_bodies().len() + answers().len() + 1);
        for (status, headers, body) in &answered {
            assert!(!leaks(headers) && !leaks(body), "{status}: {body}");
        }
        let planted = traced(json, || async move {
            tracing::trace!(value = MARKER, "planted")
        });
        assert!(leaks(&planted));
    }
}

/// One request over a new connection of the socket at `path`.
async fn over(path: &std::path::Path, request: Request<Body>) -> u16 {
    let stream = tokio::net::UnixStream::connect(path).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(connection);
    let answer = sender.send_request(request);
    let answer = tokio::time::timeout(DEADLINE, answer).await.unwrap();
    answer.unwrap().status().as_u16()
}

/// Over a real socket, where the accept loop asks the kernel who the peer is: the user of the
/// server does all four requests with no credential. The same user with the token of an operator is
/// 403, and with a request that a page of a browser sends, 401. Where the socket is of another
/// user, the peer is not trusted, and each request is 401. Root counts on each socket, so a run as
/// root sees no refusal of the last kind. Break: insert the word for each peer, or leave out the
/// look at a credential in one handler.
#[tokio::test]
async fn over_the_real_socket_the_user_of_the_server_alone_needs_no_credential() {
    let (dir, state, token, script) = served(Role::Operator);
    let own = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.path()).unwrap());
    for (owner, plain) in [(own, 200), (own + 1, if own == 0 { 200 } else { 401 })] {
        let path = dir.path().join(format!("{owner}.sock"));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let serving = tokio::spawn(crate::serve_on(listener, state.clone(), Some(owner)));
        for request in asks(Proof::Nobody) {
            let shown = format!("{} {owner}", request.method());
            assert_eq!(over(&path, request).await, plain, "{shown}");
        }
        let changed = script.seen().len();
        for request in asks(Proof::Token(&token)) {
            assert_eq!(over(&path, request).await, 403, "{owner}");
        }
        for mut request in asks(Proof::Nobody) {
            let origin = header::HeaderValue::from_static("http://127.0.0.1:8080");
            request.headers_mut().insert(header::ORIGIN, origin);
            assert_eq!(over(&path, request).await, 401, "{owner}");
        }
        assert_eq!(script.seen().len(), changed);
        serving.abort();
    }
}
