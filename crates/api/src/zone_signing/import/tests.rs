//! The route of the import in a build that signs no zone. The import of a key in a build that signs
//! is in the tests of the binary, which can open signing for a whole process.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use dns_proto::Name;
use serde_json::{Value, json};
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::*;
use crate::guard::zone_tests::tester_session;
use crate::zones::tests::four_zones_state;

const STATIC: &str = "/api/zones/static-zone/signing/keys/import";

/// The base64 text of one private key of PKCS #8.
fn key_body() -> String {
    let apex = Name::from_text("static.test").unwrap();
    let (octets, _) = config::key_file_for_tests(&apex);
    let text = String::from_utf8(octets).unwrap();
    // The private key is the longest value of the file.
    let private = text.split('"').max_by_key(|part| part.len());
    private.unwrap().to_owned()
}

fn block(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The word of the kernel on the socket.
const KERNEL: Option<crate::Local> = Some(crate::Local { uid: 0, pid: None });

fn asks(
    path: &str,
    headers: &[(&str, &str)],
    local: Option<crate::Local>,
    body: Body,
) -> Request<Body> {
    let mut request = Request::builder().method(Method::POST).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(body).unwrap();
    if let Some(local) = local {
        request.extensions_mut().insert(local);
    }
    request
}

async fn answer(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let answer = router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (answer.status(), answer.headers().clone());
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// What the kernel's word gets for `body` on the zone of `STATIC`.
async fn by_the_kernel(router: &Router, body: &str) -> (StatusCode, HeaderMap, String) {
    answer(
        router,
        asks(STATIC, &[], KERNEL, Body::from(body.to_owned())),
    )
    .await
}

fn code(body: &str) -> String {
    let body: Value = serde_json::from_str(body).unwrap();
    let code = body["type"].as_str().unwrap();
    code.trim_start_matches("/problems/").to_owned()
}

/// No door of the network has the route. Each role gets the answer of a path that is not there, with
/// a token and with a session. Break: the route is in the router of every door.
#[tokio::test]
async fn no_door_of_the_network_has_the_route() {
    let key = block("PRIVATE KEY", &key_body());
    for role in [Role::Admin, Role::Operator, Role::Viewer, Role::Limited] {
        for door in [crate::Door::Api, crate::Door::Console] {
            let (_dir, state, manager) = four_zones_state(role);
            let cookie = tester_session(&state);
            let router = crate::testing::router(state, door);
            let bearer = format!("Bearer {}", crate::testing::TOKEN);
            let token = [("authorization", bearer.as_str())];
            let session = [
                (cookie[0].0, cookie[0].1.as_str()),
                (cookie[1].0, cookie[1].1.as_str()),
            ];
            for headers in [&token[..], &session[..], &[]] {
                for local in [None, KERNEL] {
                    let ask = |path| asks(path, headers, local, Body::from(key.clone()));
                    let (status, _, body) = answer(&router, ask(STATIC)).await;
                    assert_eq!(status, StatusCode::NOT_FOUND, "{role:?} {door:?}: {body}");
                    let other = "/api/zones/static-zone/signing/keys/imporx";
                    let unknown = answer(&router, ask(other)).await;
                    let as_unknown = unknown.2.replace(other, STATIC);
                    assert_eq!((status, body), (unknown.0, as_unknown), "{role:?} {door:?}");
                }
            }
            assert!(!manager.roots().state.path.join("secrets").exists());
        }
    }
}

/// On the socket the word of the kernel alone counts. A credential is refused, also the one of an
/// admin, and a peer that the kernel gives no word for needs one. Breaks: the handler takes each
/// caller that the guard admits. The row counts no word of the kernel.
#[tokio::test]
async fn the_socket_takes_the_word_of_the_kernel_alone() {
    let key = block("PRIVATE KEY", &key_body());
    for (role, with_credential) in [
        (Role::Admin, "forbidden"),
        (Role::Operator, "forbidden"),
        (Role::Viewer, "forbidden"),
    ] {
        let (_dir, state, manager) = four_zones_state(role);
        let cookie = tester_session(&state);
        let router = crate::testing::router(state, crate::Door::Socket);
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        let token = [("authorization", bearer.as_str())];
        let session = [
            (cookie[0].0, cookie[0].1.as_str()),
            (cookie[1].0, cookie[1].1.as_str()),
        ];
        for headers in [&token[..], &session[..]] {
            for local in [None, KERNEL] {
                let request = asks(STATIC, headers, local, Body::from(key.clone()));
                let (status, _, body) = answer(&router, request).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{role:?}: {body}");
                assert_eq!(code(&body), with_credential, "{role:?}: {body}");
            }
        }
        let none = asks(STATIC, &[], None, Body::from(key.clone()));
        let (status, _, body) = answer(&router, none).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        // The word of the kernel reaches the change, which this build refuses.
        let (status, _, body) = by_the_kernel(&router, &key).await;
        assert_eq!(status, StatusCode::CONFLICT, "{role:?}: {body}");
        assert_eq!(code(&body), "signing-refused", "{body}");
        assert!(body.contains("cannot sign zones yet"), "{body}");
        assert!(body.contains("The key was not imported"), "{body}");
        assert!(!manager.roots().state.path.join("secrets").exists());
    }
}

/// An input that is no key gets the reason of its kind, and no octet of it comes back. Breaks: two
/// kinds share their words. The words hold the input.
#[tokio::test]
async fn an_input_that_is_no_key_gets_its_reason_and_nothing_of_itself() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    let body = key_body();
    let marker = "c2VudGluZWwtc2VudGluZWw";
    let cases = [
        (format!("sentinel {marker}"), "not one PKCS #8 key"),
        (block("ENCRYPTED PRIVATE KEY", &body), "is encrypted"),
        (block("EC PRIVATE KEY", &body), "is not a PRIVATE KEY"),
        (
            format!(
                "{}{}",
                block("PRIVATE KEY", &body),
                block("PRIVATE KEY", &body)
            ),
            "something follows the first key",
        ),
    ];
    let mut details = std::collections::BTreeSet::new();
    for (input, reason) in cases {
        let (status, _, answer) = by_the_kernel(&router, &input).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{reason}: {answer}"
        );
        assert_eq!(code(&answer), "invalid-key", "{reason}: {answer}");
        assert!(answer.contains(reason), "{reason}: {answer}");
        assert!(!answer.contains(marker), "{answer}");
        for part in [&body[..32], &body[52..84]] {
            assert!(!answer.contains(part), "{reason}: {answer}");
        }
        assert!(details.insert(answer), "{reason}");
    }
}

/// A body that comes in parts.
struct Parts(std::collections::VecDeque<Bytes>);

impl axum::body::HttpBody for Parts {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        std::task::Poll::Ready(
            self.0
                .pop_front()
                .map(|part| Ok(hyper::body::Frame::data(part))),
        )
    }
}

/// The body has 8 KiB at most, with a length header and without one. Break: the row takes the limit
/// of a small body.
#[tokio::test]
async fn a_body_past_8_kib_is_too_large() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    assert_eq!(KeyImport::MAX_OCTETS, 8 * 1024);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    for (length, status) in [
        (8 * 1024, StatusCode::UNPROCESSABLE_ENTITY),
        (8 * 1024 + 1, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let octets = vec![b'a'; length];
        let whole = answer(
            &router,
            asks(STATIC, &[], KERNEL, Body::from(octets.clone())),
        )
        .await;
        assert_eq!(whole.0, status, "{length}: {}", whole.2);
        let sized = [(header::CONTENT_LENGTH.as_str(), length.to_string())];
        let sized = [(sized[0].0, sized[0].1.as_str())];
        let request = asks(STATIC, &sized, KERNEL, Body::from(octets.clone()));
        assert_eq!(answer(&router, request).await.0, status, "{length}");
        // A body in parts has no length of its own.
        let parts = octets.chunks(1000).map(Bytes::copy_from_slice);
        let stream = Body::new(Parts(parts.collect()));
        let chunked = answer(&router, asks(STATIC, &[], KERNEL, stream)).await;
        assert_eq!(chunked.0, status, "{length}: {}", chunked.2);
    }
}

/// One import runs at a time, and the second one is told when to come back. Break: no permit.
#[tokio::test]
async fn a_second_import_at_once_is_busy() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let key = block("PRIVATE KEY", &key_body());
    let held = state.bodies.import_place().unwrap();
    let (status, headers, body) = by_the_kernel(&router, &key).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(code(&body), "busy", "{body}");
    assert_eq!(headers.get(header::RETRY_AFTER).unwrap(), "1");
    drop(held);
    // Each answer gives the place back, also a refusal.
    for input in [key.as_str(), "no key", key.as_str()] {
        let (status, _, body) = by_the_kernel(&router, input).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    }
}

/// A query that does not read and a zone that is not there are refused. Break: a query of another
/// name is left out of the read.
#[tokio::test]
async fn a_request_that_does_not_read_is_refused() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    let key = block("PRIVATE KEY", &key_body());
    for (path, status) in [
        (
            format!("{STATIC}?algorithm=rsasha1"),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{STATIC}?algoritm=ed25519"),
            StatusCode::BAD_REQUEST,
        ),
        (
            String::from("/api/zones/no-such-zone/signing/keys/import"),
            StatusCode::NOT_FOUND,
        ),
        // The load of the key comes after the look at the build, which refuses it here.
        (format!("{STATIC}?algorithm=ed25519"), StatusCode::CONFLICT),
    ] {
        let request = asks(&path, &[], KERNEL, Body::from(key.clone()));
        let (got, _, body) = answer(&router, request).await;
        assert_eq!(got, status, "{path}: {body}");
    }
}

/// The command of a request is of its caller, the route, the zone and the header. The row of the command
/// compares the algorithm and the key. Break: the algorithm of the query is in it, so the same header with
/// another algorithm is a new command, which puts a second key in the place of the first.
#[tokio::test]
async fn one_header_names_one_command_with_each_algorithm() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let caller = auth::Caller::local(crate::Local { uid: 0, pid: None });
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", "one".parse().unwrap());
    let command = |algorithm| {
        let path = Ok(Path(String::from("static-zone")));
        let query = Ok(Query(ImportQuery { algorithm }));
        let (_, _, command, again) = read(&state, &headers, &caller, path, query).unwrap();
        assert_eq!(again, SentAgain::ByKey);
        command
    };
    let first = command(None);
    for algorithm in [AskedAlgorithm::Ecdsap256sha256, AskedAlgorithm::Ed25519] {
        assert_eq!(command(Some(algorithm)), first);
    }
}

/// The buffer of the body goes with the read of the key, before the change. Break: the body lives to
/// the end of the request.
#[test]
fn the_read_of_the_key_drops_the_body() {
    struct Flagged(Vec<u8>, Arc<AtomicBool>);
    impl AsRef<[u8]> for Flagged {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Drop for Flagged {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
        }
    }
    let gone = Arc::new(AtomicBool::new(false));
    let input = block("PRIVATE KEY", &key_body()).into_bytes();
    let body = Bytes::from_owner(Flagged(input, Arc::clone(&gone)));
    let id = ZoneId::new("static-zone").unwrap();
    assert!(taken(id, body, None).is_ok());
    assert!(gone.load(Ordering::SeqCst));
}

/// The warning on the backup comes with each key that is in its place or can be. Break: it comes
/// with a key that did not come.
#[test]
fn the_warning_on_the_backup_comes_with_a_key_in_place() {
    let made = KeyOutcome::Made {
        tag: 7,
        algorithm: dns_proto::Algorithm::ED25519,
        retired: None,
    };
    for (key, is_warned) in [
        (made, true),
        (KeyOutcome::InPlaceBefore, true),
        (KeyOutcome::NotKnown, true),
        (KeyOutcome::NotInPlace, false),
    ] {
        let answer = serde_json::to_value(answered(key, None, str::to_owned)).unwrap();
        assert!(answer.get("revision").is_none(), "{answer}");
        let warnings = is_warned.then(|| json!(["backup_needs_passphrase"]));
        assert_eq!(answer.get("warnings"), warnings.as_ref(), "{answer}");
    }
}

/// A change that goes on and a store that failed tell the person to keep the key file. Break: they
/// have the words of turning signing on.
#[tokio::test]
async fn an_import_that_is_open_says_to_keep_the_key_file() {
    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let caller = auth::Caller::local(crate::Local { uid: 0, pid: None });
    let id = ZoneId::new("static-zone").unwrap();
    let own = config::CommandId::new("api:import:one").unwrap();
    let of = |error, again| refusal(&state, &caller, (&id, (&own, again)), error);
    let open = || {
        SignOnError::Command(CommandError::NotSettled {
            command: own.clone(),
        })
    };
    for (again, next) in [
        (SentAgain::ByKey, "with the same Idempotency-Key"),
        (SentAgain::IsNew, "before you send it again"),
    ] {
        let told = of(open(), again);
        assert_eq!(told.status, 409);
        assert!(told.detail.contains(KEEP), "{}", told.detail);
        assert!(told.detail.contains(next), "{}", told.detail);
        assert!(
            told.detail.contains("/api/zones/static-zone/signing")
                && told.detail.contains("/api/audit"),
            "{}",
            told.detail
        );
    }
    let failed = SignOnError::Command(CommandError::AlreadyFailed {
        id: own.clone(),
        problem: String::from("why"),
    });
    let told = of(failed, SentAgain::ByKey);
    assert!(told.detail.ends_with(KEEP), "{}", told.detail);
    assert!(
        told.detail
            .contains("GET /api/zones/static-zone/signing and GET /api/audit"),
        "{}",
        told.detail
    );
}

/// A request that ran out of time takes back the leave of a write that did not begin, and then the write
/// never begins. One that began goes on, and the answer does not say that nothing changed.
/// Breaks: the leave stays. Each request that ran out of time says that nothing changed.
#[test]
fn an_import_that_ran_out_of_time_says_what_is_true() {
    let id = ZoneId::new("static-zone").unwrap();
    let command = config::CommandId::new("api:import:one").unwrap();
    let leave = || FirstWrite::until(Instant::now() + Duration::from_secs(60));
    let late = leave();
    let told = ran_out(&late, &id, &command);
    assert_eq!(told.status, 503);
    assert!(told.kind.ends_with("/out-of-time"), "{}", told.kind);
    assert!(
        told.detail.contains("this request changed nothing"),
        "{}",
        told.detail
    );
    assert!(told.detail.contains(KEEP), "{}", told.detail);
    assert!(!late.begins());
    let began = leave();
    assert!(began.begins());
    let told = ran_out(&began, &id, &command);
    assert!(told.kind.ends_with("/still-writing"), "{}", told.kind);
    assert!(
        !told.detail.contains("nothing") && !told.detail.contains("revision"),
        "{}",
        told.detail
    );
    for part in [
        KEEP,
        "/api/zones/static-zone/signing",
        "/api/audit",
        "api:import:one",
    ] {
        assert!(told.detail.contains(part), "{}", told.detail);
    }
}

/// Only a request that ran out of time gets the words of that. Another error that comes past the deadline
/// stays, and a write that the work found too late has the words of the import.
/// Breaks: each error past the deadline says that the time ran out. The late work has the words of an
/// account whose rights are old.
#[tokio::test]
async fn an_unrelated_error_stays_and_a_late_work_has_the_words_of_the_import() {
    let id = ZoneId::new("static-zone").unwrap();
    let command = config::CommandId::new("api:import:one").unwrap();
    let kind_of = async |status: StatusCode, is_late| {
        let leave = FirstWrite::until(Instant::now() + Duration::from_secs(60));
        let given = Problem::new(status, "given", "t", "d").into_response();
        let got = unanswered(given, is_late, (&leave, &id, &command));
        let (status, bytes) = (got.status(), got.into_body());
        let bytes = axum::body::to_bytes(bytes, 1 << 20).await.unwrap();
        (status, code(&String::from_utf8_lossy(&bytes)))
    };
    let internal = StatusCode::INTERNAL_SERVER_ERROR;
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    assert_eq!(kind_of(internal, true).await, (internal, "given".into()));
    assert_eq!(
        kind_of(unavailable, false).await,
        (unavailable, "given".into())
    );
    assert_eq!(
        kind_of(unavailable, true).await,
        (unavailable, "out-of-time".into())
    );

    let (_dir, state, _manager) = four_zones_state(Role::Admin);
    let caller = auth::Caller::local(crate::Local { uid: 0, pid: None });
    let late = SignOnError::Command(CommandError::TooLate);
    let told = refusal(&state, &caller, (&id, (&command, SentAgain::ByKey)), late);
    assert_eq!(told.status, 503);
    assert!(told.kind.ends_with("/out-of-time"), "{}", told.kind);
    assert!(
        told.detail.contains("this request changed nothing"),
        "{}",
        told.detail
    );
}
