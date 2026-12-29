#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use super::*;
use axum::body::Body;
use axum::http::Request;
pub(super) use client_keys::log_in_through;
use tadoru_core::{Role, UnixSeconds};
use tower::ServiceExt as _;

pub(super) fn served() -> (
    tempfile::TempDir,
    Router,
    std::sync::Arc<config::ConfigManager>,
) {
    let (dir, state, manager, _) = crate::testing::served();
    (
        dir,
        crate::testing::router(state, crate::Door::Socket),
        manager,
    )
}

/// Wait until the query log holds this many rows.
///
/// The writer batches, so a test that records rows and reads them at once reads
/// none. This is the same wait a dashboard would see.
pub(super) async fn wait_for_rows(router: &Router, want: usize) {
    for _ in 0..40 {
        let (_, body) = call(router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        if answered["rows"]
            .as_array()
            .is_some_and(|rows| rows.len() >= want)
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the query log never held {want} rows");
}

/// A request that carries the test server's token.
///
/// Every route but `/health`, `/openapi.json` and `/setup` needs credentials,
/// so the default here is to have them. The tests that
/// are about not having them build their own request.
pub(crate) fn signed() -> axum::http::request::Builder {
    Request::builder().header("authorization", format!("Bearer {}", crate::testing::TOKEN))
}

/// A request of a session of the tester that starts here, on the socket, with its forgery token.
pub(crate) fn person(auth: &state::AuthStore) -> axum::http::request::Builder {
    person_until(auth, now_seconds() + 600)
}

/// The same, for a session that ends at `ends`.
pub(super) fn person_until(auth: &state::AuthStore, ends: i64) -> axum::http::request::Builder {
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = auth.account_named("tester").unwrap().unwrap();
    let session = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: tester.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: UnixSeconds::new(now_seconds()),
        expires_at: UnixSeconds::new(ends),
    };
    assert!(
        auth.start_session(&session, &tester.mark, None)
            .unwrap()
            .is_done()
    );
    Request::builder()
        .header("cookie", format!("tadoru_session={}", whole.expose()))
        .header("x-csrf-token", "the-forgery-token")
}

/// [`person`] on a TCP door, where the cookie of a session has another name.
pub(crate) fn person_on_tcp(auth: &state::AuthStore) -> axum::http::request::Builder {
    let mut session = person(auth);
    let headers = session.headers_mut().unwrap();
    let cookie = format!("__Host-{}", headers["cookie"].to_str().unwrap());
    headers.insert("cookie", cookie.parse().unwrap());
    session
}

/// The status and the body of one request.
pub(crate) async fn call(router: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    // The document of the API is over 1 MiB.
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn patch(body: &str) -> Request<Body> {
    signed()
        .method("PATCH")
        .uri("/api/server")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

pub(super) fn get(path: &str) -> Request<Body> {
    signed().uri(path).body(Body::empty()).unwrap()
}

/// Every route is in the schema. A route without an entry is a route nobody
/// outside can discover, and this is the test that catches one being added
/// without documentation.
#[tokio::test]
async fn every_route_is_in_the_schema() {
    let (_dir, router, _) = served();
    let (status, body) = call(&router, get("/api/openapi.json")).await;
    assert_eq!(status, StatusCode::OK);

    let document: serde_json::Value = serde_json::from_str(&body).unwrap();
    let paths = document["paths"]
        .as_object()
        .expect("the document has paths");
    for route in PATHS {
        assert!(
            paths.contains_key(*route),
            "{route} is served and not in the schema"
        );
    }
    assert_eq!(
        paths.len(),
        PATHS.len(),
        "the schema and the router disagree about how many routes there are"
    );
}

/// The mount is `/api`, and the old versioned prefix is gone rather than answering both ways. A
/// move that leaves the old paths working leaves two interfaces, which is the thing that this
/// mount avoids.
#[tokio::test]
async fn the_mount_is_api_and_nothing_else() {
    let (_dir, router, _) = served();

    assert_eq!(call(&router, get("/api/health")).await.0, StatusCode::OK);
    for gone in [
        "/api/v1/health",
        "/api/health/",
        "/apiary/health",
        "/health",
    ] {
        assert_eq!(
            call(&router, get(gone)).await.0,
            StatusCode::NOT_FOUND,
            "{gone} still answers"
        );
    }

    // A known path with the wrong method is 405, not 404. A client that gets 404
    // there looks for a path that is right in front of it.
    let posted = signed()
        .method("POST")
        .uri("/api/health")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        call(&router, posted).await.0,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

/// The schema carries the contract version, because the path no longer carries
/// one. A client with no discriminator anywhere cannot tell what it is
/// talking to.
#[tokio::test]
async fn the_schema_says_which_contract_it_is() {
    let (_dir, router, _) = served();
    let (_, body) = call(&router, get("/api/openapi.json")).await;
    let document: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(document["info"]["version"], CONTRACT_VERSION);
    // The query log on a log of segments changes the answers of its routes and of the health,
    // which breaks a client of contract 4.
    // A change that can make somebody an administrator, and a new token, take a proof in the body.
    assert_eq!(CONTRACT_VERSION, "8");
}

/// A repeat that the ledger holds unsettled goes on to the applier, which decides it under its
/// lock, and a settled one is answered at once.
#[test]
fn an_unsettled_repeat_goes_on_to_the_applier() {
    let id = config::CommandId::new("api:race").unwrap();
    let unfinished = CommandError::Unfinished {
        id: id.clone(),
        state: tadoru_core::CommandState::Received,
    };
    assert!(super::settled(Some(unfinished)).is_none());
    assert!(super::settled(None).is_none());
    let applied = CommandError::AlreadyApplied(config::Applied {
        id,
        revision: Revision::new(7),
        moved_serials: Vec::new(),
    });
    assert!(super::settled(Some(applied)).is_some());
}

/// A change while a change of signed zones is not at its end is a 409 of its own type that names the
/// open change. It leaves no row, so the same request under the same key goes through after that
/// end. Break: the refusal mapped to another type, or a row kept for it.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_change_waits_for_a_change_of_signed_zones() {
    let (_dir, router, manager) = served();
    let request = || {
        signed()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .header("idempotency-key", "waits")
            .body(Body::from(r#"{"udp_workers": 4}"#))
            .unwrap()
    };
    let open = config::CommandId::new("signs").unwrap();
    config::open_change_for_tests(&manager, &open, true);
    let before = manager.generations().current().unwrap();
    let (status, body) = call(&router, request()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], "/problems/not-settled");
    let detail = problem["detail"].as_str().unwrap();
    assert!(detail.contains("change signs of signed zones"), "{detail}");
    config::open_change_for_tests(&manager, &open, false);
    assert_eq!(manager.generations().current().unwrap(), before);
    let (status, body) = call(&router, request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A session in a later `Cookie` header is a credential that arrives, so it wins over the
/// kernel's word on the socket: a viewer's session there changes nothing, though the first
/// `Cookie` header holds another cookie alone. Review found the first header read alone, and
/// the socket peer acting as the local operator.
#[tokio::test]
async fn a_session_in_a_later_cookie_header_wins_over_the_socket() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let login = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                .to_string(),
        ))
        .unwrap();
    let response = router.clone().oneshot(login).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let jar = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let csrf = identity["csrf"].as_str().unwrap().to_owned();
    let mut request = Request::builder()
        .method("PATCH")
        .uri("/api/node")
        .header("content-type", "application/json")
        .header("cookie", "theme=dark")
        .header("cookie", &jar)
        .header("x-csrf-token", &csrf)
        .body(Body::from(r#"{"udp_workers": 4}"#))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// A session cookie with no value is a credential that arrived, so a peer of the socket that
/// sends it is refused with 401 rather than taken for the local operator. Review found the name
/// alone passed over.
#[tokio::test]
async fn a_bare_session_cookie_wins_over_the_socket() {
    let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let mut request = Request::builder()
        .method("PATCH")
        .uri("/api/node")
        .header("content-type", "application/json")
        .header("cookie", "tadoru_session")
        .body(Body::from(r#"{"udp_workers": 4}"#))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// A stale `If-Match` is a conflict carrying the current revision, and the
/// file is unchanged.
#[tokio::test]
async fn a_stale_if_match_is_a_conflict() {
    let (_dir, router, manager) = served();
    let first = crate::entity_tag::tag_of_for_tests(&manager, 1);
    call(&router, patch(r#"{"max_retries":4}"#)).await;
    let running = manager.generations().current().unwrap().unwrap();

    let (status, body) = call(&router, patch_against(&first, r#"{"max_retries":5}"#)).await;

    assert_eq!(status, StatusCode::CONFLICT);
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["current_revision"], running.value());
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(running),
        "the conflicting change was applied"
    );
}

/// A `PATCH` of `/api/server` with `body`, written against the entity tag `tag`.
pub(super) fn patch_against(tag: &str, body: &str) -> Request<Body> {
    signed()
        .method("PATCH")
        .header("content-type", "application/json")
        .uri("/api/server")
        .header("if-match", tag)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// A tag of the running revision with another record, as a tag from before a restore that
/// brought the revision number back, is the conflict of a stale tag, for each digit of its
/// record, and nothing is applied. The applier decides it under its lock.
#[tokio::test]
async fn a_tag_of_another_record_is_a_conflict() {
    let (_dir, router, manager) = served();
    let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
    let start = tag.find('.').unwrap() + 1;
    for position in start..start + 32 {
        let mut other = tag.clone().into_bytes();
        other[position] = if other[position] == b'0' { b'1' } else { b'0' };
        let other = String::from_utf8(other).unwrap();
        // A key of its own for each, so each is a command of its own and not the repeat of
        // the refusal before it.
        let mut request = patch_against(&other, r#"{"max_retries":5}"#);
        request.headers_mut().insert(
            "idempotency-key",
            format!("digit-{position}").parse().unwrap(),
        );
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::CONFLICT, "{other}: {body}");
        assert!(body.contains("stale-revision"), "{body}");
        assert!(body.contains("written against If-Match"), "{body}");
    }
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
    let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":5}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A change with no key against a tag of another record is refused, and the same change
/// against the tag of a read then applies: the two are two commands, because the identifier of
/// a change with no key names its tags and not the revision alone. The test over the socket
/// found the second refused as the repeat of the first.
#[tokio::test]
async fn a_refused_tag_does_not_answer_the_change_against_a_new_read() {
    let (_dir, router, manager) = served();
    let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
    let mut other = tag.clone().into_bytes();
    let last = other.len() - 2;
    other[last] = if other[last] == b'0' { b'1' } else { b'0' };
    let other = String::from_utf8(other).unwrap();
    let (status, body) = call(&router, patch_against(&other, r#"{"max_retries":5}"#)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("stale-revision"), "{body}");
    let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":5}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A bare revision, as an older server gave it, is the conflict of a stale tag even where it is
/// the running revision, and nothing is applied.
#[tokio::test]
async fn a_bare_revision_is_a_conflict() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch_against("\"1\"", r#"{"max_retries":5}"#)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["current_revision"], 1);
    assert!(body.contains("names no record"), "{body}");
    // Without its quotes it is no entity tag at all, so it does not read.
    let (status, body) = call(&router, patch_against("1", r#"{"max_retries":5}"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A repeated idempotency key applies once, and the second answer is the
/// first. That is what a client retrying after a timeout is asking for.
#[tokio::test]
async fn a_repeated_idempotency_key_applies_once() {
    let (_dir, router, manager) = served();
    let keyed = || {
        signed()
            .method("PATCH")
            .header("content-type", "application/json")
            .uri("/api/server")
            .header("idempotency-key", "the-same-change")
            .body(Body::from(r#"{"latency_alpha":42}"#))
            .unwrap()
    };

    let (first_status, first) = call(&router, keyed()).await;
    let (second_status, second) = call(&router, keyed()).await;

    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(second_status, StatusCode::OK);
    assert_eq!(first, second, "the retry got a different answer");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2)),
        "it applied twice"
    );
}

/// A, then B, then A again is three changes. The derived identifier carries
/// the revision that is running, so the last one is not read as a repeat of
/// the first. Without that, the third change silently did not happen.
#[tokio::test]
async fn the_same_change_twice_with_another_in_between_applies_three_times() {
    let (_dir, router, manager) = served();

    let (first, _) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    let (middle, _) = call(&router, patch(r#"{"max_retries":5}"#)).await;
    let (last, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_eq!(
        (first, middle, last),
        (StatusCode::OK, StatusCode::OK, StatusCode::OK)
    );

    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(revision, 4, "the third change was read as a repeat: {body}");
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(text.contains("max_retries = 4"), "{text}");
}

/// Without a key and without `If-Match`, the same change sent twice applies
/// twice. The server cannot tell a retry from somebody asking for the same
/// thing again, and the header is how a client says which it is. What it must
/// not do is answer the second one as though it were the first, which is what
/// the test above is about.
#[tokio::test]
async fn the_same_change_twice_makes_one_revision() {
    let (_dir, router, manager) = served();
    let (first, _) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    let (second, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;

    assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
    // The second one changed nothing, so it spent no revision number. Not because of
    // the identifier, which differs without a key: because the content it would
    // write is the content that is running. The answer
    // names the revision holding the change either way, which is what a retry after
    // a timeout needs to read.
    assert!(
        body.contains("\"revision\":2"),
        "the second answer does not name the revision that holds the change: {body}"
    );
    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(revision, 2);
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(text.contains("max_retries = 4"), "{text}");

    // A different change is a change, and it is the next revision.
    call(&router, patch(r#"{"max_retries":5}"#)).await;
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );
}

/// With `If-Match`, a retry of a change that was applied gets the first
/// attempt's answer rather than a second application. The revision is in the
/// derived identifier, so the two attempts are one command. That is the
/// protection a client gets without choosing a key.
#[tokio::test]
async fn with_if_match_a_retry_cannot_apply_twice() {
    let (_dir, router, manager) = served();
    let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
    let against = || patch_against(&tag, r#"{"max_retries":4}"#);

    let (first, first_body) = call(&router, against()).await;
    let (second, second_body) = call(&router, against()).await;

    assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
    assert_eq!(first_body, second_body, "the retry got a different answer");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// A body this server cannot read answers with a problem document.
///
/// Every failure a handler raises is `application/problem+json`,
/// and an extractor's refusal used to be the exception: a bare status and a line of
/// text, which a client matching on the problem type cannot use. Found by review.
#[tokio::test]
async fn an_unreadable_body_is_a_problem_document() {
    let (_dir, router, _manager) = served();

    // A route with no credential, refused by the extractor.
    let (status, body) = call(
        &router,
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from("{not json"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("unreadable-body"), "{body}");

    // The same route with no content type at all.
    let (status, body) = call(
        &router,
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .body(Body::from(r#"{"user":"a","password":"b"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(body.contains("wrong-content-type"), "{body}");

    // A route that needs a credential says 401 first, and says nothing about the
    // body: a caller told their content type is wrong has learned the route is there.
    let (status, body) = call(
        &router,
        Request::builder()
            .method("POST")
            .uri("/api/accounts")
            .body(Body::from("{not json"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!body.contains("unreadable-body"), "{body}");

    // With a credential, a body that lacks a field names it. The body of a route that takes a password names none.
    let (status, body) = call(
        &router,
        signed()
            .method("PUT")
            .uri("/api/blocking/state")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"seconds":60}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("unreadable-body"), "{body}");
    assert!(
        body.contains("disabled"),
        "the detail does not name the field: {body}"
    );

    // And a `PUT` of a file, with bytes that are not text. A `PUT` takes any
    // content type, and this one is refused for its bytes rather than its label.
    let (status, body) = call(
        &router,
        signed()
            .method("PUT")
            .uri("/api/server")
            .body(Body::from(vec![0xff, 0xfe, 0xfd]))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("unreadable-body"), "{body}");

    // A `PATCH` of the same file takes JSON, so it needs the type that says so.
    // The route declares this answer, and review found the declaration true of
    // every other JSON route and not of this one.
    let (status, body) = call(
        &router,
        signed()
            .method("PATCH")
            .uri("/api/server")
            .body(Body::from(r#"{"max_retries":4}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(body.contains("wrong-content-type"), "{body}");
}

/// A keyed change is recorded even when it writes what is already there.
///
/// A key promises exact replay, and a command that was never recorded cannot keep
/// that promise: after the content moved on, the same key would apply rather than
/// answer with the first outcome. So the no-op rule is asked for by a caller without
/// a key, and a keyed request spends its revision.
/// Found by review.
#[tokio::test]
async fn a_keyed_change_is_recorded_even_when_it_changes_nothing() {
    let (_dir, router, manager) = served();
    let keyed = || {
        signed()
            .method("PATCH")
            .uri("/api/server")
            .header("idempotency-key", "the-same-key")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"max_retries":4}"#))
            .unwrap()
    };

    let (first, first_body) = call(&router, keyed()).await;
    assert_eq!(first, StatusCode::OK);
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );

    // The same value again, under the same key: the first outcome, from the ledger.
    let (second, second_body) = call(&router, keyed()).await;
    assert_eq!(second, StatusCode::OK);
    assert_eq!(first_body, second_body, "the replay got a different answer");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );

    // And again after the content moved away. The ledger still answers, because the
    // key is what the command is filed under.
    call(&router, patch(r#"{"max_retries":9}"#)).await;
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );
    let (third, third_body) = call(&router, keyed()).await;
    assert_eq!(third, StatusCode::OK);
    assert_eq!(
        third_body, first_body,
        "a replay after the content moved applied instead of answering"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3)),
        "the replay spent a revision"
    );
}

/// One key cannot answer for two different changes. A client that reuses a key
/// by mistake used to be told its second change was applied when the first one
/// was.
#[tokio::test]
async fn one_key_does_not_answer_for_another_change() {
    let (_dir, router, manager) = served();
    let keyed = |body: &str| {
        signed()
            .method("PATCH")
            .header("content-type", "application/json")
            .uri("/api/server")
            .header("idempotency-key", "reused")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    call(&router, keyed(r#"{"max_retries":4}"#)).await;
    let (status, body) = call(&router, keyed(r#"{"max_retries":6}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let revision = manager.generations().current().unwrap().unwrap();
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(
        text.contains("max_retries = 6"),
        "the second change was lost: {text}"
    );
}

/// An empty key is refused rather than treated as no key, because a client
/// sending one believes it is protected and it would not be.
#[tokio::test]
async fn an_empty_idempotency_key_is_refused() {
    let (_dir, router, manager) = served();
    let request = signed()
        .method("PATCH")
        .header("content-type", "application/json")
        .uri("/api/server")
        .header("idempotency-key", "   ")
        .body(Body::from(r#"{"max_retries":4}"#))
        .unwrap();

    let (status, _) = call(&router, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A read carries the revision it answered from, which is the value the client
/// sends back in `If-Match`. Without it a client has to read the revision from
/// somewhere else, and that races with whatever is changing the configuration.
#[tokio::test]
async fn a_read_carries_the_revision_as_an_entity_tag() {
    let (_dir, router, manager) = served();
    let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
    let record = tag.trim_matches('"').strip_prefix("1.").unwrap();
    assert_eq!(record.len(), 32, "{tag}");
    for path in ["/api/server", "/api/node", "/api/blocking", "/api/clients"] {
        let response = router.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(
            response.headers().get("etag").unwrap(),
            tag.as_str(),
            "{path} answered without the revision it answered from and its record"
        );
    }
    // A read of state that moves with no new revision carries no tag.
    for path in ["/api/health", "/api/blocking/sources"] {
        let response = router.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(response.headers().get("etag"), None, "{path}");
    }

    // And the tag a read gives is a tag a change is accepted against.
    let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":4}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// `Applied` and `GET /api/info` name each setting of the running revision that waits for a
/// restart, against what the process serves, and leave the list out while none waits. A repeat
/// of a keyed change answers the list of now too.
#[tokio::test]
async fn a_change_names_what_waits_for_a_restart() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    state.info = Some(std::sync::Arc::new(crate::info::Process {
        version: "0.1.0",
        build: None,
        started: crate::info::Started::now(),
        host_name: None,
        update: None,
    }));
    // What a process that started with the running revision serves, with one UDP worker on
    // each address.
    let node = state.live.snapshot().node.clone();
    state.serving = Some(std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        tadoru_core::Serving {
            metrics: node.metrics_listen(),
            udp_workers: node.listen().iter().map(|at| (at.address(), 1)).collect(),
            devices: tadoru_core::ListenList::ALL
                .into_iter()
                .flat_map(|list| {
                    node.listen_list(list)
                        .iter()
                        .map(move |at| ((list, at.address()), at.device().cloned()))
                })
                .collect(),
            clock_grace: node.clock_grace(),
            telemetry: Some(node.telemetry_served()),
            retention: Some(state.live.snapshot().server.retention_served()),
        },
    )));
    let router = crate::testing::router(state, crate::Door::Socket);
    let change = |body: &str, key: Option<&str>| {
        let mut request = signed()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json");
        if let Some(key) = key {
            request = request.header("idempotency-key", key);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    };
    let waiting = |body: &str| {
        let read: serde_json::Value = serde_json::from_str(body).unwrap();
        read.get("waits_for_restart").cloned()
    };

    // The running revision asks for one worker per core, so the first change asks for the one
    // worker that runs.
    let (status, body) = call(&router, change(r#"{"udp_workers": 1}"#, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(waiting(&body), None, "the count that runs: {body}");

    let (status, body) = call(&router, change(r#"{"name": "dns1"}"#, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        waiting(&body),
        None,
        "a change that applies at once: {body}"
    );
    let (_, body) = call(&router, get("/api/info")).await;
    assert_eq!(waiting(&body), None, "{body}");

    let more = r#"{"udp_workers": 2}"#;
    let named = Some(serde_json::json!(["udp_workers"]));
    let (status, body) = call(&router, change(more, Some("one"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(waiting(&body), named, "{body}");
    let (status, body) = call(&router, change(more, Some("one"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(waiting(&body), named, "a repeat: {body}");
    let (_, body) = call(&router, get("/api/info")).await;
    assert_eq!(waiting(&body), named, "{body}");
    let (_, body) = call(&router, get("/api/health")).await;
    assert!(!body.contains("waits_for_restart"), "{body}");
}

/// A keyed change that applied gets its first answer from a retry of its key, whatever tag the
/// retry sends: the ledger answers a repeat before the tag is compared.
#[tokio::test]
async fn a_keyed_retry_gets_its_first_answer_whatever_its_tag() {
    let (_dir, router, manager) = served();
    let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
    let keyed = |tag: &str| {
        let mut request = patch_against(tag, r#"{"max_retries":4}"#);
        request
            .headers_mut()
            .insert("idempotency-key", "the-one".parse().unwrap());
        request
    };
    let (first, first_body) = call(&router, keyed(&tag)).await;
    assert_eq!(first, StatusCode::OK, "{first_body}");
    for retry in ["\"1\"", "W/\"1\"", tag.as_str()] {
        let (status, body) = call(&router, keyed(retry)).await;
        assert_eq!((status, &body), (first, &first_body), "{retry}");
    }
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// A read answers the change once it is applied, which is the whole promise of
/// reading from the snapshot rather than from the files.
#[tokio::test]
async fn a_read_answers_the_change_that_was_applied() {
    let (_dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":6}"#)).await;

    let (status, body) = call(&router, get("/api/server")).await;
    assert_eq!(status, StatusCode::OK);
    let settings: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(settings["max_retries"], 6, "{body}");

    let (_, health) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&health).unwrap();
    assert_eq!(health["revision"], 2);
}

/// Every method the schema documents is a method the router accepts, and every
/// other method on those paths is refused. The path list above cannot catch a
/// route added with a method nobody documented, and this does.
#[tokio::test]
async fn the_schema_and_the_router_agree_about_methods() {
    let (_dir, router, _) = served();
    let (_, body) = call(&router, get("/api/openapi.json")).await;
    let document: serde_json::Value = serde_json::from_str(&body).unwrap();

    for path in PATHS {
        let documented = document["paths"][path]
            .as_object()
            .expect("a documented path")
            .keys()
            .map(|method| method.to_uppercase())
            .collect::<Vec<String>>();

        for method in [
            "GET", "HEAD", "PATCH", "PUT", "POST", "DELETE", "TRACE", "CONNECT", "OPTIONS",
        ] {
            // axum answers HEAD wherever it answers GET, without an entry of
            // its own. A test that did not know that would call the router
            // wrong rather than the schema.
            let expected = if method == "HEAD" {
                documented.contains(&String::from("GET"))
            } else {
                documented.contains(&method.to_string())
            };
            let request = signed()
                .method(method)
                .uri(path.replace("{revision}", "1"))
                .body(Body::empty())
                .unwrap();
            let status = router.clone().oneshot(request).await.unwrap().status();
            let refused = status == StatusCode::METHOD_NOT_ALLOWED;

            assert_eq!(
                expected, !refused,
                "{method} {path} is served and documented differently"
            );
        }
    }
}

/// `ROUTES` and the operations of the OpenAPI document match, method and path, in both
/// directions. A second method on a path that is already there changes nothing in `PATHS`,
/// so this is the test that holds such a method to a row of what it needs.
#[tokio::test]
async fn every_operation_of_the_schema_has_a_row_of_what_it_needs() {
    let (_dir, router, _) = served();
    let (_, body) = call(&router, get("/api/openapi.json")).await;
    let document: serde_json::Value = serde_json::from_str(&body).unwrap();

    let mut documented: Vec<(String, String)> = Vec::new();
    for (path, operations) in document["paths"].as_object().expect("paths") {
        for method in operations.as_object().expect("operations").keys() {
            documented.push((method.to_uppercase(), path.clone()));
        }
    }
    let rows: Vec<(String, String)> = crate::guard::ROUTES
        .iter()
        .map(|route| (route.method.to_string(), String::from(route.path)))
        .collect();
    for operation in &documented {
        assert!(
            rows.contains(operation),
            "{operation:?} is documented and has no row"
        );
    }
    for row in &rows {
        assert!(
            documented.contains(row),
            "{row:?} has a row and is not documented"
        );
    }
}

/// Every 405 carries `Allow` with the methods that the path takes, `OPTIONS` included,
/// on an open path and on a protected one (RFC 9110 section 15.5.6). The methods that the
/// path takes come from the router itself: each method that does not answer 405.
#[tokio::test]
async fn every_405_names_the_methods_of_its_path() {
    let (_dir, router, _) = served();
    let all = [
        "GET", "HEAD", "PATCH", "PUT", "POST", "DELETE", "TRACE", "CONNECT", "OPTIONS",
    ];
    // `PATHS` holds `/api/accounts/history`, a fixed path that also matches the template
    // `/api/accounts/{account}`, and an empty `{id}` reaches its route too.
    let mut paths: Vec<String> = PATHS
        .iter()
        .map(|path| path.replace('{', "x").replace('}', ""))
        .collect();
    paths.push(String::from("/api/zones//records"));
    for path in &paths {
        let mut answers = Vec::new();
        for method in all {
            let request = signed()
                .method(method)
                .uri(path.as_str())
                .body(Body::empty())
                .unwrap();
            answers.push((method, router.clone().oneshot(request).await.unwrap()));
        }
        let taken: Vec<&str> = answers
            .iter()
            .filter(|(_, answer)| answer.status() != StatusCode::METHOD_NOT_ALLOWED)
            .map(|(method, _)| *method)
            .collect();
        for (method, answer) in &answers {
            if answer.status() != StatusCode::METHOD_NOT_ALLOWED {
                continue;
            }
            // RFC 9110 gives `Allow` no order, so the two are compared as sets.
            let mut allow: Vec<&str> = answer
                .headers()
                .get("allow")
                .map(|value| value.to_str().unwrap().split(", ").collect())
                .unwrap_or_default();
            allow.sort_unstable();
            let mut expected = taken.clone();
            expected.sort_unstable();
            assert_eq!(allow, expected, "{method} {path}");
        }
    }
}

/// The answer of the probe of the door: which door the request came through.
pub(super) async fn the_door(crate::FromDoor(door): crate::FromDoor) -> String {
    format!("{door:?}")
}

/// The real router of each door inserts that door into every request, over any door that the
/// request already carries. A 405 through it reads the door too, and answers.
#[tokio::test]
async fn the_router_of_each_door_names_its_door() {
    let (_dir, state, _, _) = crate::testing::served();
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let mut request = Request::builder()
            .uri("/api/door")
            .body(Body::empty())
            .unwrap();
        // A door that something before the router put in, which the router replaces.
        request.extensions_mut().insert(crate::Door::Socket);
        let answer = router.clone().oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(answer.into_body(), 64).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&body), format!("{door:?}"));

        let request = Request::builder()
            .method("OPTIONS")
            .uri("/api/server")
            .body(Body::empty())
            .unwrap();
        let answer = router.oneshot(request).await.unwrap();
        assert_eq!(answer.status(), StatusCode::METHOD_NOT_ALLOWED, "{door:?}");
    }
}

/// A router built without the layer of its door answers 500 to a handler that reads the
/// door, and never reads as the socket.
#[tokio::test]
async fn a_request_with_no_door_fails_closed() {
    async fn door(crate::FromDoor(door): crate::FromDoor) -> String {
        format!("{door:?}")
    }
    let doorless: Router = Router::new().route("/door", axum::routing::get(door));
    let answer = doorless
        .oneshot(Request::builder().uri("/door").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let with = Router::new()
        .route("/door", axum::routing::get(door))
        .layer(axum::Extension(crate::Door::Api));
    let answer = with
        .oneshot(Request::builder().uri("/door").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let body = axum::body::to_bytes(answer.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(&body[..], b"Api");
}

/// A replay of a change that was refused says it was refused, and carries the
/// reason. The audit row records the reason and not the status the first
/// attempt was given, so this is deliberately not that status.
#[tokio::test]
async fn a_replay_of_a_refused_change_says_it_was_refused() {
    let (_dir, router, manager) = served();
    let keyed = || {
        signed()
            .method("PATCH")
            .header("content-type", "application/json")
            .uri("/api/server")
            .header("idempotency-key", "the-bad-one")
            .body(Body::from(r#"{"max_retries":900}"#))
            .unwrap()
    };

    let (first, first_body) = call(&router, keyed()).await;
    assert_eq!(first, StatusCode::UNPROCESSABLE_ENTITY, "{first_body}");

    let (again, body) = call(&router, keyed()).await;
    assert_eq!(again, StatusCode::CONFLICT, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], "/problems/already-refused");
    assert!(
        problem["detail"].as_str().unwrap().contains("0 to 10"),
        "{body}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// Two clients sending the same change against the same revision at the same
/// time are one command. They asked for one thing and both are told it is
/// applied, which is the answer both wanted.
#[tokio::test]
async fn two_clients_asking_for_one_change_get_one_revision() {
    let (_dir, router, manager) = served();
    let send = || {
        let router = router.clone();
        async move { call(&router, patch(r#"{"max_retries":4}"#)).await }
    };

    let (left, right) = tokio::join!(send(), send());
    assert_eq!(left.0, StatusCode::OK, "{}", left.1);
    assert_eq!(right.0, StatusCode::OK, "{}", right.1);
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2)),
        "one change became two revisions"
    );
}

/// Without credentials, nothing but liveness and the schema answers. A
/// management interface that answers a stranger is the failure this whole file
/// exists to prevent.
#[tokio::test]
async fn a_request_without_credentials_is_refused() {
    let (_dir, router, manager) = served();
    let bare = |method: &str, path: &str| {
        Request::builder()
            .method(method)
            .uri(path)
            .body(Body::from(r#"{"max_retries":4}"#))
            .unwrap()
    };

    for (method, path) in [
        ("GET", "/api/server"),
        ("GET", "/api/node"),
        ("GET", "/api/revisions"),
        ("GET", "/api/tokens"),
        ("PATCH", "/api/server"),
        ("PUT", "/api/node"),
        ("POST", "/api/tokens"),
        ("POST", "/api/revisions/1/rollback"),
        ("DELETE", "/api/tokens/abc"),
        ("GET", "/api/accounts"),
        ("POST", "/api/accounts"),
        ("PATCH", "/api/accounts/alice"),
        ("DELETE", "/api/accounts/alice"),
        ("GET", "/api/accounts/history"),
        ("GET", "/api/clients"),
    ] {
        let (status, body) = call(&router, bare(method, path)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} answered a stranger: {body}"
        );
    }

    // Liveness and the schema are open, because a monitoring system has to be
    // able to ask whether the server is up.
    for path in ["/api/health", "/api/openapi.json"] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        assert_eq!(call(&router, request).await.0, StatusCode::OK, "{path}");
    }
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A token that does not exist, or one whose account is gone, is not a way in.
/// The account and what proves it are one row, so a token that names a row which
/// is not there names nobody.
#[tokio::test]
async fn a_token_that_names_nobody_is_refused() {
    let (_dir, router, _) = served();
    let with = |token: &str| {
        Request::builder()
            .uri("/api/server")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };

    assert_eq!(
        call(&router, with("nosuch.0011223344")).await.0,
        StatusCode::UNAUTHORIZED
    );
    // The right identifier and the wrong secret is refused as well, which is
    // what the stored hash is for.
    let (id, _) = crate::testing::TOKEN.split_once('.').unwrap();
    assert_eq!(
        call(&router, with(&format!("{id}.0011223344"))).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// A viewer reads and changes nothing, and the refusal is 403: the caller is
/// known and not allowed, which a 404 would hide.
#[tokio::test]
async fn a_viewer_cannot_change_a_setting() {
    let (_dir, state, manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);

    let (read, _) = call(&router, get("/api/server")).await;
    assert_eq!(read, StatusCode::OK, "a viewer reads");

    let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("the right `modify` on `resolver`"),
        "{body}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// Every protected row of `ROUTES` answers 401 through the real router with no credential,
/// and no open row does. A change answers it with its body unread, which only the guard does.
#[tokio::test]
async fn every_protected_row_answers_401_with_no_credential() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let doors = [crate::Door::Api, crate::Door::Socket]
        .map(|door| crate::testing::router(state.clone(), door));
    for route in crate::guard::ROUTES {
        let router = &doors[usize::from(route.socket_alone)];
        let path: String = route
            .path
            .split('/')
            .map(|part| if part.starts_with('{') { "x" } else { part })
            .collect::<Vec<_>>()
            .join("/");
        // A change carries a body that says whether anybody read it. Its handler would read it
        // before its own check, so only the guard can answer it unread. A read has no body, so
        // for a read this holds the weaker rule: no route serves without a credential.
        let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request = Request::builder()
            .method(route.method.clone())
            .uri(path.as_str())
            .header("content-type", "application/json")
            .header("content-length", 16)
            .body(Body::new(Watched {
                read: std::sync::Arc::clone(&read),
                left: if route.body > 0 { 16 } else { 0 },
            }))
            .unwrap();
        let (status, body) = call(router, request).await;
        if route.needs == crate::guard::Needs::Open {
            assert_ne!(status, StatusCode::UNAUTHORIZED, "{} {path}", route.method);
        } else {
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{} {path}: {body}",
                route.method
            );
            assert!(
                !read.load(std::sync::atomic::Ordering::SeqCst),
                "{} {path} read its body before the guard",
                route.method
            );
        }
    }
}

/// A body that says whether anybody read it.
struct Watched {
    read: std::sync::Arc<std::sync::atomic::AtomicBool>,
    left: usize,
}

impl hyper::body::Body for Watched {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        this.read.store(true, std::sync::atomic::Ordering::SeqCst);
        let left = std::mem::take(&mut this.left);
        std::task::Poll::Ready(
            (left > 0).then(|| Ok(hyper::body::Frame::data(vec![b' '; left].into()))),
        )
    }
}

/// 8 MiB to a write route with no credential is 401, and with the token of a viewer 403. The
/// server reads the head alone for both. An operator's small body is read, which proves the
/// probe.
#[tokio::test]
async fn the_role_comes_before_the_body() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let size = crate::MAX_BODY;
    let send = |token: Option<String>| {
        let router = router.clone();
        async move {
            let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut request = Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("content-type", "application/json")
                .header("content-length", size);
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            let body = Body::new(Watched {
                read: std::sync::Arc::clone(&read),
                left: size,
            });
            let (status, _) = call(&router, request.body(body).unwrap()).await;
            (status, read.load(std::sync::atomic::Ordering::SeqCst))
        }
    };
    assert_eq!(send(None).await, (StatusCode::UNAUTHORIZED, false));
    assert_eq!(send(Some(viewer)).await, (StatusCode::FORBIDDEN, false));

    let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);
    let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/server")
        .header("content-type", "application/json")
        .header("content-length", 1024)
        .header("authorization", format!("Bearer {operator}"))
        .body(Body::new(Watched {
            read: std::sync::Arc::clone(&read),
            left: 1024,
        }))
        .unwrap();
    let (status, _) = call(&router, request).await;
    assert!(read.load(std::sync::atomic::Ordering::SeqCst), "{status}");
}

/// Every answer of every door carries the headers of an API answer: a read, a refusal, a
/// path nobody serves, on the socket and on a TCP door.
#[tokio::test]
async fn every_answer_carries_the_headers_of_the_api() {
    let (_dir, state, _manager, _) = crate::testing::served();
    for door in [crate::Door::Socket, crate::Door::Api] {
        let router = crate::testing::router(state.clone(), door);
        for (path, signed_in) in [
            ("/api/health", false),
            ("/api/server", true),
            ("/api/server", false),
            ("/api/nothing", false),
        ] {
            let mut request = Request::builder().uri(path);
            if signed_in {
                request =
                    request.header("authorization", format!("Bearer {}", crate::testing::TOKEN));
            }
            let answer = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let headers = answer.headers();
            for (name, value) in [
                ("cache-control", "no-store"),
                (
                    "content-security-policy",
                    "default-src 'none'; frame-ancestors 'none'",
                ),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("cross-origin-resource-policy", "same-origin"),
            ] {
                assert_eq!(
                    headers.get(name).and_then(|value| value.to_str().ok()),
                    Some(value),
                    "{door:?} {path} {}: {name}",
                    answer.status()
                );
            }
        }
    }
}

/// The cookie goes only where the session is what proved nobody. A live session beside a
/// wrong bearer token stays, and so does a session refused with 429. A session cookie that
/// does not read as one is dead too, and goes. Health on a TCP door counts its failures, so
/// the eleventh wrong token is 429, and the door of the console reads as the door of the API.
#[tokio::test]
async fn health_clears_a_cookie_only_when_the_session_proved_nobody() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let tcp = crate::testing::router(state.clone(), crate::Door::Api);
    let health = |method: &str, headers: &[(&str, &str)]| {
        let mut request = Request::builder().method(method).uri("/api/health");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::empty()).unwrap()
    };
    let cleared = |answer: &axum::response::Response| {
        answer
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            == Some("__Host-tadoru_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
    };
    let kept = |answer: &axum::response::Response| answer.headers().get("set-cookie").is_none();

    // A live session, from a login.
    let login = tcp
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let live = login
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap()
        .to_string();
    let answer = tcp
        .clone()
        .oneshot(health(
            "GET",
            &[
                ("cookie", &live),
                ("authorization", "Bearer gone.not-a-secret"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    assert!(kept(&answer), "a wrong token took the live session with it");

    // An `Authorization` that is not a bearer token is not in front of the cookie.
    let basic = ("authorization", "Basic eDp5");
    let answer = tcp
        .clone()
        .oneshot(health("GET", &[basic, ("cookie", &live)]))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let answer = tcp
        .clone()
        .oneshot(health(
            "GET",
            &[basic, ("cookie", "__Host-tadoru_session=gone.not-a-secret")],
        ))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    assert!(cleared(&answer));

    // Another cookie with a byte that is not ASCII neither hides the session nor stands for
    // one.
    let mut beside = health("GET", &[]);
    beside.headers_mut().insert(
        "cookie",
        axum::http::HeaderValue::from_bytes(format!("{live}; x=d\u{e4}rk").as_bytes()).unwrap(),
    );
    let answer = tcp.clone().oneshot(beside).await.unwrap();
    assert_eq!(
        answer.status(),
        StatusCode::OK,
        "the live session was not read"
    );
    let mut alone = health("GET", &[]);
    alone.headers_mut().insert(
        "cookie",
        axum::http::HeaderValue::from_bytes("x=d\u{e4}rk".as_bytes()).unwrap(),
    );
    let (status, body) = call(&tcp, alone).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"live":true}"#)
    );

    for unreadable in [
        "__Host-tadoru_session=garbage",
        "__Host-tadoru_session=",
        "__Host-tadoru_session",
    ] {
        let answer = tcp
            .clone()
            .oneshot(health("GET", &[("cookie", unreadable)]))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED, "{unreadable}");
        assert!(cleared(&answer), "{unreadable} stayed");
    }

    for _ in 0..10 {
        let answer = tcp
            .clone()
            .oneshot(health(
                "GET",
                &[("cookie", "__Host-tadoru_session=spent.not-a-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    }
    let answer = tcp
        .clone()
        .oneshot(health(
            "GET",
            &[("cookie", "__Host-tadoru_session=spent.not-a-secret")],
        ))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(kept(&answer), "a 429 proves nothing about the session");

    let head = tcp
        .clone()
        .oneshot(health(
            "HEAD",
            &[("cookie", "__Host-tadoru_session=gone.other-secret")],
        ))
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::UNAUTHORIZED);
    assert!(cleared(&head), "a HEAD clears a dead cookie too");
    let (status, body) = call(
        &tcp,
        health("HEAD", &[("authorization", &format!("Bearer {viewer}"))]),
    )
    .await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, ""),
        "a HEAD has no body"
    );
    let console = crate::testing::router(state, crate::Door::Console);
    let (status, body) = call(&console, health("GET", &[])).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"live":true}"#)
    );
}

/// A dead session cookie stands in the way of no open route: the schema, a setup and a
/// login answer as they do without it, and the login sets a new session.
#[tokio::test]
async fn a_dead_cookie_stands_in_the_way_of_no_open_route() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Api);
    let dead = "__Host-tadoru_session=gone.not-a-secret";
    let with = |request: axum::http::request::Builder, cookie: bool| {
        if cookie {
            request.header("cookie", dead)
        } else {
            request
        }
    };
    let json = |method: &str, uri: &str, body: serde_json::Value, cookie: bool| {
        with(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json"),
            cookie,
        )
        .body(Body::from(body.to_string()))
        .unwrap()
    };
    for cookie in [false, true] {
        let schema = with(Request::builder().uri("/api/openapi.json"), cookie)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, schema).await.0, StatusCode::OK);
        // A real setup, on a fresh server each time, so a guard that read the dead cookie
        // first would refuse the one that carries it.
        let (_fresh, fresh, _manager, token) = crate::testing::fresh();
        let fresh = crate::testing::router(fresh, crate::Door::Api);
        let setup = json(
            "POST",
            "/api/setup",
            serde_json::json!({"token": token.expose(), "user": "alice", "password": "a long enough passphrase"}),
            cookie,
        );
        let (status, body) = call(&fresh, setup).await;
        assert_eq!(status, StatusCode::OK, "{cookie}: {body}");
    }
    let login = router
        .clone()
        .oneshot(json(
            "POST",
            "/api/session",
            serde_json::json!({"user": "tester", "password": "a long enough passphrase"}),
            true,
        ))
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let session = login
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        session.starts_with("__Host-tadoru_session=")
            && !session.starts_with("__Host-tadoru_session=;"),
        "{session:?}"
    );
}

/// Over TCP only the role counts: every route that takes the socket's word answers 401 on a
/// TCP door with no credential, even with the word of the kernel in the request. A route of the
/// socket alone is not there.
#[tokio::test]
async fn the_socket_word_counts_for_nothing_over_tcp() {
    let (_dir, state, _manager, _) = crate::testing::served();
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        for route in crate::guard::ROUTES
            .iter()
            .filter(|route| route.socket.counts())
        {
            let path: String = route
                .path
                .split('/')
                .map(|part| if part.starts_with('{') { "x" } else { part })
                .collect::<Vec<_>>()
                .join("/");
            let mut request = Request::builder()
                .method(route.method.clone())
                .uri(path.as_str())
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            let (status, body) = call(&router, request).await;
            let refused = match route.socket_alone {
                true => StatusCode::NOT_FOUND,
                false => StatusCode::UNAUTHORIZED,
            };
            assert_eq!(status, refused, "{door:?} {} {path}: {body}", route.method);
        }
    }
}

/// One request to `router`: its status, the headers named, and the body as JSON, or `null`.
pub(super) async fn answered(
    router: &Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let answer = router.clone().oneshot(request).await.unwrap();
    let (status, headers) = (answer.status(), answer.headers().clone());
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, body)
}

/// A setup request for one name, with the token as it is.
pub(super) fn redeem_as(token: &tadoru_core::Secret, user: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/setup")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": token.expose(),
                "user": user,
                "password": "a long enough passphrase",
            })
            .to_string(),
        ))
        .unwrap()
}

/// The `Debug` of the bodies of setup, a login and a new password shows none of their secrets:
/// the token, the name and the password of a setup, the name and the password of a login, and
/// both passwords of a change. Break: a derived `Debug`.
#[test]
fn the_debug_of_a_body_shows_no_secret() {
    let secret = |text: &str| tadoru_core::Secret::new(String::from(text));
    let setup = Setup {
        token: secret("hunter2-token"),
        user: String::from("hunter2-user"),
        password: secret("hunter2-password"),
    };
    let login = Login {
        user: String::from("hunter2-user"),
        password: secret("hunter2-password"),
        code: Some(secret("123456")),
    };
    let change = NewPassword {
        password: secret("hunter2-new"),
        code: Some(secret("123456")),
        current: Some(crate::secret_decode::SecretText(secret("hunter2-current"))),
        proof: None,
    };
    for shown in [
        format!("{setup:?}"),
        format!("{login:?}"),
        format!("{change:?}"),
    ] {
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}

/// A store that fails while `POST /api/session` reads the account answers a 500 with no
/// cause in it, the same for a name with an account and a name without one.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_500_of_reading_the_account_of_a_login_names_no_store_error() {
    let (kept, _guard) = crate::testing::capture();
    let (dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    state::auth::testing::break_table(&dir.path().join("state"), "accounts").unwrap();

    let mut answers = Vec::new();
    for user in ["alice", "nobody"] {
        let (status, body) = call(
            &router,
            log_in_through("198.51.100.1", user, "a long enough passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_fixed_login_500(
            &body,
            &kept,
            "the account of a login could not be read",
            "accounts",
        );
        let errors = kept
            .text()
            .lines()
            .filter(|line| line.contains("ERROR"))
            .count();
        assert_eq!(errors, answers.len() + 1, "one error line per login");
        answers.push(body);
    }
    assert_eq!(answers[0], answers[1], "the name changes the answer");
    assert_log_holds_no_secret(&kept, &token);
}

/// The same for the write of the session: the account reads and the password is right, and
/// the table `sessions` fails.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_500_of_starting_a_session_names_no_store_error() {
    let (kept, _guard) = crate::testing::capture();
    let (dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    state::auth::testing::break_table(&dir.path().join("state"), "sessions").unwrap();

    let (status, body) = call(
        &router,
        log_in_through("198.51.100.1", "alice", "a long enough passphrase"),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_fixed_login_500(
        &body,
        &kept,
        "the session of a login could not be started",
        "sessions",
    );
    assert_log_holds_no_secret(&kept, &token);
}

#[cfg(debug_assertions)]
fn assert_fixed_login_500(body: &str, kept: &crate::testing::Kept, line: &str, table: &str) {
    assert!(
        body.contains("the server could not finish the login. The log of the server says why"),
        "{body}"
    );
    for leaked in ["sqlite", table, "no such table", "database"] {
        assert!(!body.contains(leaked), "{leaked} in {body}");
    }
    let log = kept.text();
    assert!(
        log.lines().any(|logged| logged.contains("ERROR")
            && logged.contains(line)
            && logged.contains(table)),
        "the error line names its cause: {log}"
    );
}

#[cfg(debug_assertions)]
pub(super) fn assert_log_holds_no_secret(kept: &crate::testing::Kept, token: &tadoru_core::Secret) {
    let log = kept.text();
    assert!(!log.contains(token.expose()), "the token is in the log");
    assert!(
        !log.contains("a long enough passphrase"),
        "the password is in the log"
    );
}

/// A login gives a cookie and a forgery token. The cookie reads, and it changes
/// something only when the forgery token comes with it.
#[tokio::test]
async fn a_cookie_needs_the_forgery_token_to_change_anything() {
    let (_dir, state, manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);

    let setup = Request::builder()
        .method("POST")
        .uri("/api/setup")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": token.expose(),
                "user": "alice",
                "password": "a long enough passphrase",
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(call(&router, setup).await.0, StatusCode::OK);

    let login = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"user": "alice", "password": "a long enough passphrase"})
                .to_string(),
        ))
        .unwrap();
    let response = router.clone().oneshot(login).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response
        .headers()
        .get("set-cookie")
        .expect("a session cookie")
        .to_str()
        .unwrap()
        .to_string();
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    let jar = cookie.split(';').next().unwrap().to_string();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let csrf = identity["csrf"]
        .as_str()
        .expect("a forgery token")
        .to_string();

    // A read needs no forgery token: another site cannot see the answer.
    let read = Request::builder()
        .uri("/api/server")
        .header("cookie", &jar)
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, read).await.0, StatusCode::OK);

    // A change without it is refused, because a browser sends a cookie whether
    // or not the page meant to.
    let change = |csrf: Option<&str>| {
        let mut builder = Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("cookie", &jar)
            .header("content-type", "application/json");
        if let Some(csrf) = csrf {
            builder = builder.header("x-csrf-token", csrf);
        }
        builder.body(Body::from(r#"{"max_retries":4}"#)).unwrap()
    };

    let (refused, body) = call(&router, change(None)).await;
    assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
    // Still the adopted generation. Redeeming the token made an account and not a
    // revision, because an account is not configuration.
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );

    let (allowed, body) = call(&router, change(Some(&csrf))).await;
    assert_eq!(allowed, StatusCode::OK, "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );

    // Logging out ends it, and the cookie stops working at once.
    let out = Request::builder()
        .method("DELETE")
        .uri("/api/session")
        .header("cookie", &jar)
        .header("x-csrf-token", &csrf)
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, out).await.0, StatusCode::NO_CONTENT);
    let read = Request::builder()
        .uri("/api/server")
        .header("cookie", &jar)
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, read).await.0, StatusCode::UNAUTHORIZED);
}

/// A bearer token needs no forgery token, because a browser does not send one
/// by itself. That is the whole reason the two are treated differently.
#[tokio::test]
async fn a_bearer_token_needs_no_forgery_token() {
    let (_dir, router, _) = served();
    let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A session cookie is refused when the secret is wrong, when the session has
/// ended, and when the forgery token is present and wrong.
#[tokio::test]
async fn a_session_is_refused_when_anything_about_it_is_wrong() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let now = now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = auth.account_named("tester").unwrap().expect("the tester");
    assert!(
        auth.start_session(
            &state::Session {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                account: tester.id.clone(),
                csrf: String::from("the-right-one"),
                created_at: UnixSeconds::new(now),
                expires_at: UnixSeconds::new(now + 60),
            },
            &tester.mark,
            None
        )
        .unwrap()
        .is_done()
    );
    let router = crate::testing::router(state, crate::Door::Socket);

    let with = |cookie: String, csrf: Option<&str>| {
        let mut builder = Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("cookie", cookie)
            .header("content-type", "application/json");
        if let Some(csrf) = csrf {
            builder = builder.header("x-csrf-token", csrf);
        }
        builder.body(Body::from(r#"{"max_retries":4}"#)).unwrap()
    };
    let good = format!("tadoru_session={}", whole.expose());

    // The right cookie and a wrong forgery token.
    let (status, body) = call(&router, with(good.clone(), Some("not-the-right-one"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // The right identifier and a wrong secret.
    let wrong = format!("tadoru_session={}.0011223344", presented.id);
    let (status, body) = call(&router, with(wrong, Some("the-right-one"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // The right cookie, the right forgery token, and the session is over. The same
    // identifier, so the cookie above is the one presented, which means the first
    // session goes before the ended one starts.
    let tester = auth.account_named("tester").unwrap().expect("the tester");
    assert!(
        auth.forget_session(&presented.id, None, tadoru_core::UnixSeconds::new(100))
            .unwrap()
    );
    assert!(
        auth.start_session(
            &state::Session {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                account: tester.id.clone(),
                csrf: String::from("the-right-one"),
                created_at: UnixSeconds::new(now - 120),
                expires_at: UnixSeconds::new(now - 1),
            },
            &tester.mark,
            None
        )
        .unwrap()
        .is_done()
    );
    let (status, body) = call(&router, with(good, Some("the-right-one"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// A path nobody serves and a method a path does not take answer with a problem
/// document, the same as every other failure. A client that has one way of reading a
/// failure had two before this. Found by review.
#[tokio::test]
async fn an_unknown_path_and_a_wrong_method_are_problem_documents() {
    let (_dir, router, _) = served();

    let (status, body) = call(&router, get("/api/nothing-here")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(body.contains("/problems/not-found"), "{body}");

    let wrong = signed()
        .method("DELETE")
        .uri("/api/server")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, wrong).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
    assert!(body.contains("/problems/method-not-allowed"), "{body}");
}

/// How long a test of the query log routes waits for a signal. Only a hung test meets it.
pub(super) const LOG_OUTER: std::time::Duration = std::time::Duration::from_secs(60);

/// A query log made the way the server makes it before its place is known, put in place of the
/// one the test server holds. Its routes answer 503 `query-log-starting` until the caller places
/// it with [`place_log`]. The placer is the caller's to keep: its drop stops the log.
pub(super) fn with_unplaced_log(state: &mut ApiState) -> query_log::Running {
    let running = query_log::LogStore::start_unplaced();
    state.queries = Some(running.store.clone());
    state.query_log = Some(running.log.clone());
    running
}

/// Place the log of [`with_unplaced_log`] on the disk of `state_root`, with every column stored.
pub(super) fn place_log(running: &mut query_log::Running, state_root: &std::path::Path) {
    query_log::testing::place_on_disk(
        &mut running.placer,
        state_root,
        query_log::Privacy::STORE_ALL,
    );
}

/// Wait until the log has left `Opening`, and say where it is.
pub(super) async fn settled(store: &query_log::LogStore) -> query_log::Lifecycle {
    let began = std::time::Instant::now();
    while store.lifecycle() == query_log::Lifecycle::Opening && began.elapsed() < LOG_OUTER {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    store.lifecycle()
}

mod client_keys;
mod given;
