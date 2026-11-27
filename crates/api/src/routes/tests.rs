#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use axum::body::Body;
use axum::http::Request;
use client_keys::log_in_through;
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
pub(super) fn signed() -> axum::http::request::Builder {
    Request::builder().header("authorization", format!("Bearer {}", crate::testing::TOKEN))
}

/// The status and the body of one request.
pub(super) async fn call(router: &Router, request: Request<Body>) -> (StatusCode, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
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
    // The entity tag and `If-Match` changed, and so did the answer of `GET /api/stats/top`, and
    // each of the two breaks a client.
    assert_eq!(CONTRACT_VERSION, "3");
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
    let applied = CommandError::AlreadyApplied(config::Applied { id, revision: 7 });
    assert!(super::settled(Some(applied)).is_some());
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

/// One setting changed, and the rest of the file left alone. The comments are
/// what a program writing the whole file back would lose.
#[tokio::test]
async fn a_patch_changes_one_setting_and_keeps_the_comments() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let revision = manager.generations().current().unwrap().unwrap();
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(text.contains("max_retries = 6"), "{text}");
    assert!(text.contains("#: server.toml"), "the comments went: {text}");
}

/// A setting the server cannot use is a problem document naming the field, not
/// a bare 400. A web interface has to know which field to put the message
/// next to.
#[tokio::test]
async fn a_value_the_server_refuses_names_the_setting() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch(r#"{"max_retries":900}"#)).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["setting"], "max_retries");
    assert!(
        problem["detail"].as_str().unwrap().contains("0 to 10"),
        "{body}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(1),
        "a refused change became a revision"
    );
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
    assert_eq!(problem["current_revision"], running);
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(running),
        "the conflicting change was applied"
    );
}

/// A `PATCH` of `/api/server` with `body`, written against the entity tag `tag`.
fn patch_against(tag: &str, body: &str) -> Request<Body> {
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
    assert_eq!(manager.generations().current().unwrap(), Some(1));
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
    assert_eq!(manager.generations().current().unwrap(), Some(1));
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
        Some(2),
        "it applied twice"
    );
}

/// A rollback is a new revision with the old content.
#[tokio::test]
async fn a_rollback_restores_an_older_revision() {
    let (_dir, router, manager) = served();
    call(&router, patch(r#"{"max_retries":7}"#)).await;

    let request = signed()
        .method("POST")
        .uri("/api/revisions/1/rollback")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(revision, 3, "a rollback moved a number backwards");
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(!text.contains("max_retries = 7"), "{text}");
}

/// The history says what was applied, what refused, and where each came from.
#[tokio::test]
async fn the_history_shows_what_happened() {
    let (_dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;

    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK);
    let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();

    assert!(
        history
            .iter()
            .any(|row| row["origin"] == "api" && row["state"] == "activated"),
        "{body}"
    );
    assert!(
        history
            .iter()
            .any(|row| row["state"] == "failed" && row["problem"].is_string()),
        "the refusal is not in the history: {body}"
    );
}

/// A first adoption that the build refused, and the next one that it took, are both in the
/// history: the refused one with its reason, and the one that runs as revision 2, with names of
/// their own.
#[tokio::test]
async fn the_history_holds_a_refused_adoption_and_the_one_after_it() {
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    hold.refuse_adoption
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_dir, state, manager, _, _writer) =
        crate::testing::served_holding(tadoru_core::Role::Admin, hold);
    assert_eq!(manager.generations().current().unwrap(), Some(2));
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK);
    let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let rows: Vec<(u64, &str, &str)> = history
        .iter()
        .map(|row| {
            (
                row["revision"].as_u64().unwrap(),
                row["state"].as_str().unwrap(),
                row["origin"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![(2, "activated", "filesystem"), (1, "failed", "filesystem")],
        "{body}"
    );
    assert!(
        history[1]["problem"]
            .as_str()
            .is_some_and(|problem| problem.contains("holds no console")),
        "{body}"
    );
    assert_ne!(history[0]["command"], history[1]["command"], "{body}");
}

/// The history lists the revisions however many changes of records came after them, because
/// it takes the rows with a revision before its limit. Review found the route filtering after
/// the limit, which a page of changes of records through the API would have emptied.
#[tokio::test]
async fn the_history_keeps_its_revisions_under_changes_of_records() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    for at in 0..250 {
        let id = tadoru_core::CommandId::new(format!("record-{at}")).unwrap();
        ledger
            .record_without_revision(
                &id,
                &api,
                "add a record",
                &["example-test"],
                UnixSeconds::new(i64::MAX / 2 + at),
            )
            .unwrap();
    }
    drop(ledger);

    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(
        history
            .iter()
            .any(|row| row["origin"] == "api" && row["state"] == "activated"),
        "{body}"
    );
    assert!(history.iter().all(|row| row["revision"].is_u64()), "{body}");
}

/// The revisions of one page of the history, newest first, with the status of the answer.
async fn revisions_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
    let (status, body) = call(router, get(&format!("/api/revisions{query}"))).await;
    if status != StatusCode::OK {
        return (status, Vec::new());
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let revisions = rows.iter().map(|row| row["revision"].as_u64().unwrap());
    (status, revisions.collect())
}

/// The pages cover the list once: 450 revisions, refused ones among them, come in pages of
/// 200, 200 and 50 by `before`, each once and newest first, and then an empty page. A revision
/// that lands between two reads moves no row of the next page.
#[tokio::test]
async fn the_pages_cover_the_history_once() {
    let (dir, router, _) = served();
    let (_, first) = revisions_of(&router, "?limit=1000").await;
    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    let record = |name: String| {
        let id = tadoru_core::CommandId::new(name).unwrap();
        ledger
            .record(&id, &api, "a change", UnixSeconds::new(100))
            .unwrap();
        id
    };
    for at in first.len()..450 {
        let id = record(format!("change-{at}"));
        if at % 7 == 0 {
            let refused = tadoru_core::CommandState::Failed;
            ledger
                .set_state(&id, refused, Some("refused"), UnixSeconds::new(101))
                .unwrap();
        }
    }

    let (status, page) = revisions_of(&router, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.len(), 200, "the default is 200 rows");
    let mut seen = Vec::new();
    let mut before = None;
    let mut lengths = Vec::new();
    // Bounded, so a cursor that does not move fails here rather than looping.
    for _ in 0..10 {
        let query = before.map_or("?limit=200".to_owned(), |before: u64| {
            format!("?limit=200&before={before}")
        });
        let (status, page) = revisions_of(&router, &query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        if page.is_empty() {
            break;
        }
        lengths.push(page.len());
        before = page.last().copied();
        seen.extend(page);
    }
    assert_eq!(lengths, [200, 200, 50]);
    assert_eq!(seen, (1..=450).rev().collect::<Vec<u64>>());

    let (_, top) = revisions_of(&router, "?limit=200").await;
    record("one-more".to_owned());
    let next = format!("?limit=200&before={}", top.last().unwrap());
    let (_, next) = revisions_of(&router, &next).await;
    assert_eq!(
        next,
        (51..=250).rev().collect::<Vec<u64>>(),
        "a new row moved the page"
    );
    let (_, newest) = revisions_of(&router, "?limit=1").await;
    assert_eq!(newest, [451], "control: the new row is on the first page");
}

/// A page that does not read is a problem document, not the plain text 400 of the extractor.
/// Control: the bounds themselves read.
#[tokio::test]
async fn a_bad_page_of_the_history_is_a_problem() {
    let (_dir, router, _) = served();
    for query in [
        "?limit=0",
        "?limit=1001",
        "?limit=x",
        "?before=x",
        "?before=-1",
        "?limit=1&limit=2",
    ] {
        let response = router
            .clone()
            .oneshot(get(&format!("/api/revisions{query}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
        assert_eq!(kind, "application/problem+json", "{query}");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/bad-request", "{query}");
    }
    for query in [
        "?limit=1",
        "?limit=1000",
        "?before=0",
        "?before=18446744073709551615",
    ] {
        let (status, _) = revisions_of(&router, query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
    }
}

/// The `seq` of each row of one page of the account history, newest first, with the status.
async fn seqs_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
    let (status, body) = call(router, get(&format!("/api/accounts/history{query}"))).await;
    if status != StatusCode::OK {
        return (status, Vec::new());
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    (
        status,
        rows.iter()
            .map(|row| row["seq"].as_u64().unwrap())
            .collect(),
    )
}

/// The pages of the account history cover each change once by `seq`, and a change written
/// between two reads moves no row of the next page.
#[tokio::test]
async fn the_pages_cover_the_account_history_once() {
    let (_dir, state, _, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    let account = auth.accounts().unwrap().remove(0);
    let actor = state::Actor::nobody("test");
    let token = |id: String| state::Token {
        id,
        verifier: String::from("hashed"),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    };
    let (_, first) = seqs_of(&router, "?limit=1000").await;
    for n in first.len()..250 {
        auth.put_token(&token(format!("t{n}")), Some(&actor), UnixSeconds::new(100))
            .unwrap();
    }

    let (status, page) = seqs_of(&router, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.len(), 200, "the default is 200 rows");
    let mut seen = Vec::new();
    let mut before = None;
    let mut lengths = Vec::new();
    for _ in 0..10 {
        let query = before.map_or("?limit=100".to_owned(), |before: u64| {
            format!("?limit=100&before={before}")
        });
        let (status, page) = seqs_of(&router, &query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        if page.is_empty() {
            break;
        }
        lengths.push(page.len());
        before = page.last().copied();
        seen.extend(page);
    }
    assert_eq!(lengths, [100, 100, 50]);
    let newest = seen[0];
    assert_eq!(seen, (1..=newest).rev().collect::<Vec<u64>>());

    let (_, top) = seqs_of(&router, "?limit=100").await;
    auth.put_token(
        &token("late".to_owned()),
        Some(&actor),
        UnixSeconds::new(100),
    )
    .unwrap();
    let next = format!("?limit=100&before={}", top.last().unwrap());
    let (_, next) = seqs_of(&router, &next).await;
    assert_eq!(
        next,
        (newest - 199..=newest - 100).rev().collect::<Vec<u64>>()
    );
    let (_, latest) = seqs_of(&router, "?limit=1").await;
    assert_eq!(
        latest,
        [newest + 1],
        "control: the new row is on the first page"
    );
}

/// A page of the account history that does not read is a problem document. Control: the
/// bounds themselves read.
#[tokio::test]
async fn a_bad_page_of_the_account_history_is_a_problem() {
    let (_dir, router, _) = served();
    for query in [
        "?limit=0",
        "?limit=1001",
        "?limit=x",
        "?before=x",
        "?before=-1",
        "?limit=1&limit=2",
    ] {
        let response = router
            .clone()
            .oneshot(get(&format!("/api/accounts/history{query}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
        assert_eq!(kind, "application/problem+json", "{query}");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/bad-request", "{query}");
    }
    for query in ["?limit=1", "?limit=1000"] {
        let (status, _) = seqs_of(&router, query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
    }
    let (status, none) = seqs_of(&router, "?before=0").await;
    assert_eq!((status, none), (StatusCode::OK, Vec::new()));
    let (_, all) = seqs_of(&router, "").await;
    assert!(!all.is_empty());
    let past = format!("?before={}", all[0] + 1);
    for query in ["?before=18446744073709551615", past.as_str()] {
        let (status, page) = seqs_of(&router, query).await;
        assert_eq!((status, &page), (StatusCode::OK, &all), "{query}");
    }
}

/// One row runs: after two applied revisions and a refused change, the newest applied one is
/// the one row with `running` true. A rollback with its tag in `If-Match` applies, and with
/// the tag of the revision before it answers 409.
#[tokio::test]
async fn one_row_of_the_history_runs() {
    let (_dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":4}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let running: Vec<&serde_json::Value> =
        rows.iter().filter(|row| row["running"] == true).collect();
    assert_eq!(running.len(), 1, "{body}");
    assert_eq!(running[0]["revision"], 3, "{body}");
    let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
    assert_eq!(refused["running"], false, "{body}");
    assert!(rows.iter().all(|row| row["running"].is_boolean()), "{body}");
    let tag = |revision: u64| {
        let row = rows.iter().find(|row| row["revision"] == revision).unwrap();
        row["tag"].as_str().unwrap().to_owned()
    };
    let rollback = |tag: String| {
        signed()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .header("if-match", tag)
            .body(Body::empty())
            .unwrap()
    };
    let (status, body) = call(&router, rollback(tag(2))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = call(&router, rollback(tag(3))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// `running` follows the live revision, not the newest activated row: a newer row that says
/// `activated` while nothing published it, as a crash between the flip and the publish can
/// leave, is not the one that runs.
#[tokio::test]
async fn running_is_the_live_revision_and_not_the_newest_activated_row() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let id = tadoru_core::CommandId::new("unpublished".to_owned()).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    ledger
        .record(&id, &api, "a change", UnixSeconds::new(100))
        .unwrap();
    let activated = tadoru_core::CommandState::Activated;
    ledger
        .set_state(&id, activated, None, UnixSeconds::new(101))
        .unwrap();
    drop(ledger);
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(rows[0]["revision"], 3, "{body}");
    assert_eq!(rows[0]["state"], "activated", "{body}");
    assert_eq!(rows[0]["running"], false, "{body}");
    let running: Vec<&serde_json::Value> =
        rows.iter().filter(|row| row["running"] == true).collect();
    assert_eq!(running.len(), 1, "{body}");
    assert_eq!(running[0]["revision"], 2, "{body}");
}

/// Where the running row is not on the page, no row of the page says `running`.
#[tokio::test]
async fn a_page_without_the_running_row_has_none_running() {
    let (_dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let (status, body) = call(&router, get("/api/revisions?before=2")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(rows.len(), 1, "{body}");
    assert_eq!(rows[0]["running"], false, "{body}");
    let (_, body) = call(&router, get("/api/revisions?limit=1")).await;
    assert!(body.contains(r#""running":true"#), "control: {body}");
}

/// The rows of the newest page of the history, by revision.
async fn history_by_revision(
    router: &Router,
) -> std::collections::BTreeMap<u64, serde_json::Value> {
    let (status, body) = call(router, get("/api/revisions?limit=1000")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    rows.into_iter()
        .map(|row| (row["revision"].as_u64().unwrap(), row))
        .collect()
}

/// The revisions of `rows` whose `restorable` is true, newest first.
fn restorable_of(rows: &std::collections::BTreeMap<u64, serde_json::Value>) -> Vec<u64> {
    let restorable = rows.iter().filter(|(_, row)| row["restorable"] == true);
    restorable.map(|(revision, _)| *revision).rev().collect()
}

/// `restorable` follows the disk: after 12 applied revisions, the 10 below the running one read
/// true, and the running one and the older ones, whose directories the prune deleted, read
/// false. A directory deleted by hand reads false at the next read, and a rollback to it
/// answers 422. Control: the row below it, whose directory stays, reads true.
#[tokio::test]
async fn restorable_follows_the_kept_generations() {
    let (dir, router, _) = served();
    for at in 0..12 {
        let (status, body) = call(
            &router,
            patch(&format!(r#"{{"max_retries":{}}}"#, 7 + at % 2)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let rows = history_by_revision(&router).await;
    let running = *rows
        .iter()
        .find(|(_, row)| row["running"] == true)
        .unwrap()
        .0;
    assert!(running >= 13, "12 revisions and the first: {running}");
    assert!(rows.values().all(|row| row["restorable"].is_boolean()));
    let below: Vec<u64> = (running - 10..running).rev().collect();
    assert_eq!(restorable_of(&rows), below);

    let gone = running - 4;
    let directory = dir.path().join("state/generations").join(gone.to_string());
    std::fs::remove_dir_all(directory).unwrap();
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&gone]["restorable"], false);
    assert_eq!(rows[&(gone - 1)]["restorable"], true, "control");
    let rollback = signed()
        .method("POST")
        .uri(format!("/api/revisions/{gone}/rollback"))
        .header("if-match", rows[&running]["tag"].as_str().unwrap())
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, rollback).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains(&format!("generations/{gone}")), "{body}");
}

/// A kept directory replaced by a symbolic link to a copy of itself reads `restorable` false,
/// and a rollback to it answers 422: the rollback opens the directory as the server opens a
/// path, with `O_NOFOLLOW`, and does not read the copy that the link points at. The difference
/// of it answers 404, as for a revision that is not kept, and the revision that ran still runs.
/// Control: the row below it, a directory, reads true.
#[cfg(unix)]
#[tokio::test]
async fn a_kept_generation_that_is_a_link_is_not_restorable() {
    let (dir, router, _) = served();
    for retries in [3, 4, 5] {
        let (status, body) = call(&router, patch(&format!(r#"{{"max_retries":{retries}}}"#))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let rows = history_by_revision(&router).await;
    let running = *rows
        .iter()
        .find(|(_, row)| row["running"] == true)
        .unwrap()
        .0;
    let linked = running - 1;
    assert_eq!(rows[&linked]["restorable"], true, "before the link");
    let store = dir.path().join("state/generations");
    let directory = store.join(linked.to_string());
    let copy = dir.path().join("copy");
    std::fs::rename(&directory, &copy).unwrap();
    std::os::unix::fs::symlink(&copy, &directory).unwrap();

    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&linked]["restorable"], false, "{:?}", rows[&linked]);
    assert_eq!(rows[&(linked - 1)]["restorable"], true, "control");
    let difference = format!("/api/revisions/{linked}/difference");
    let (status, body) = call(&router, get(&difference)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let rollback = signed()
        .method("POST")
        .uri(format!("/api/revisions/{linked}/rollback"))
        .header("if-match", rows[&running]["tag"].as_str().unwrap())
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, rollback).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("symbolic link"),
        "{body}"
    );
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&running]["running"], true, "{:?}", rows[&running]);
    assert_eq!(
        rows.values().filter(|row| row["running"] == true).count(),
        1
    );
}

/// A listing of `generations/` that fails answers 500 `storage`, not a page where every row
/// reads `restorable` false. Control: the same read with the mode back answers 200.
#[cfg(unix)]
#[tokio::test]
async fn a_listing_of_the_kept_generations_that_fails_answers_500() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let store = dir.path().join("state/generations");
    let mode = std::fs::metadata(&store).unwrap().permissions();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&store).is_ok() {
        // Running as root. Nothing here can be asserted.
        std::fs::set_permissions(&store, mode).unwrap();
        return;
    }
    let response = router.clone().oneshot(get("/api/revisions")).await.unwrap();
    std::fs::set_permissions(&store, mode).unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem["type"], "/problems/storage", "{problem}");
    assert_eq!(
        problem["title"],
        "The kept configurations could not be listed"
    );
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
}

/// Each row names what it changed, a refused one too, by file and setting. A row whose ledger
/// holds nothing for it, as a row from before migration 16, has no `changed` key, not `null`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn each_row_names_what_it_changed() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let rows = history_by_revision(&router).await;
    let named = serde_json::json!({"files": [
        {"file": "server.toml", "change": "replaced", "settings": ["max_retries"]}
    ]});
    let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
    assert_eq!(refused["changed"], named, "{refused:?}");
    let running = rows.values().find(|row| row["running"] == true).unwrap();
    assert_eq!(running["changed"], named, "{running:?}");

    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    ledger
        .lock_for_tests()
        .execute("UPDATE commands SET changes = NULL", [])
        .unwrap();
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("changed"), "{body}");
}

/// The state and the record of a row decide too: a kept row that says `failed` reads false,
/// and the same row at `received`, with its record, reads true. A row with a directory and no
/// record reads false, and so does a refused change, which made no generation.
#[cfg(debug_assertions)]
#[tokio::test]
async fn restorable_needs_a_record_and_a_row_that_did_not_fail() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":4}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let rows = history_by_revision(&router).await;
    let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
    assert_eq!(refused["restorable"], false);
    assert_eq!(rows[&2]["restorable"], true, "control: {:?}", rows[&2]);

    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let id = tadoru_core::CommandId::new(rows[&2]["command"].as_str().unwrap().to_owned());
    let id = id.unwrap();
    let set = |state| {
        ledger
            .set_state(&id, state, None, UnixSeconds::new(200))
            .unwrap()
    };
    set(tadoru_core::CommandState::Failed);
    assert_eq!(history_by_revision(&router).await[&2]["restorable"], false);
    set(tadoru_core::CommandState::Received);
    assert_eq!(history_by_revision(&router).await[&2]["restorable"], true);

    // The record decides too: one that does not parse, and the record of revision 3 on the row
    // of revision 2, each read false. Control: its own record back reads true.
    let own = ledger
        .by_revision(Revision::new(2))
        .unwrap()
        .unwrap()
        .generation
        .unwrap();
    let other = ledger
        .by_revision(Revision::new(3))
        .unwrap()
        .unwrap()
        .generation
        .unwrap();
    for (record, restorable) in [
        (b"not a record".to_vec(), false),
        (other, false),
        (own, true),
    ] {
        ledger.stage_again_for_tests(&id, &record);
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&2]["state"], "staged");
        assert_eq!(rows[&2]["restorable"], restorable, "{:?}", rows[&2]);
    }

    let bare = tadoru_core::CommandId::new("no-record".to_owned()).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    ledger
        .record(&bare, &api, "a change", UnixSeconds::new(300))
        .unwrap();
    let rows = history_by_revision(&router).await;
    let newest = *rows.keys().next_back().unwrap();
    std::fs::create_dir(
        dir.path()
            .join("state/generations")
            .join(newest.to_string()),
    )
    .unwrap();
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&newest]["state"], "received");
    assert_eq!(rows[&newest]["restorable"], false);
}

/// A rollback agrees with `restorable`. A change that fails after its stage, with a pointer
/// that cannot be written, leaves a kept row with its record that says `failed`. It reads
/// `restorable` false, and a rollback to it answers 422 with the words "failed, so a rollback
/// cannot reach it". So does a change refused before its stage. Control: the same kept row at
/// `received` reads true, and the rollback to it applies.
#[tokio::test]
async fn a_rollback_to_a_failed_row_is_refused_as_restorable_says() {
    use std::sync::atomic::Ordering;
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let (dir, state, _, _, writer) =
        crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
    drop(writer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let pointer = dir.path().join("state/generations/current");
    hold.pointer_in_the_way.store(true, Ordering::SeqCst);
    let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "the pointer cannot be written: {body}"
    );
    assert!(
        !hold.pointer_in_the_way.load(Ordering::SeqCst),
        "the check ran"
    );
    std::fs::remove_dir_all(&pointer).unwrap();
    std::fs::write(&pointer, "2\n").unwrap();
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let staged = ledger.by_revision(Revision::new(3)).unwrap().unwrap();
    assert_eq!(staged.state, tadoru_core::CommandState::Failed);
    assert!(staged.generation.is_some(), "the stage recorded it");
    assert!(
        dir.path().join("state/generations/3").is_dir(),
        "the stage kept it"
    );
    let id = staged.id;
    let rollback = |revision: u64, tag: &str| {
        signed()
            .method("POST")
            .uri(format!("/api/revisions/{revision}/rollback"))
            .header("if-match", tag)
            .body(Body::empty())
            .unwrap()
    };
    let rows = history_by_revision(&router).await;
    let tag = |rows: &std::collections::BTreeMap<u64, serde_json::Value>| {
        let running = rows.values().find(|row| row["running"] == true).unwrap();
        running["tag"].as_str().unwrap().to_owned()
    };
    let refused = *rows
        .iter()
        .find(|(revision, row)| **revision != 3 && row["state"] == "failed")
        .unwrap()
        .0;
    for revision in [3, refused] {
        assert_eq!(rows[&revision]["state"], "failed", "{:?}", rows[&revision]);
        assert_eq!(
            rows[&revision]["restorable"], false,
            "{:?}",
            rows[&revision]
        );
        let running = tag(&history_by_revision(&router).await);
        let (status, body) = call(&router, rollback(revision, &running)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
        assert_eq!(problem["title"], "The configuration would not be valid");
        assert_eq!(
            problem["detail"],
            format!("revision {revision} failed, so a rollback cannot reach it")
        );
        assert_eq!(problem["setting"], "payload", "{body}");
        assert_eq!(problem["file"], format!("generations/{revision}"), "{body}");
    }

    // Control: the same row at `received` reads true, and the rollback to it applies. A
    // change comes first, so the rollback is not the one that the same tag already refused.
    ledger
        .set_state(
            &id,
            tadoru_core::CommandState::Received,
            None,
            UnixSeconds::new(300),
        )
        .unwrap();
    call(&router, patch(r#"{"max_retries":5}"#)).await;
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
    let (status, body) = call(&router, rollback(3, &tag(&rows))).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
}

/// A change refused past its stage, whose `failed` the ledger did not take, keeps its row at
/// `staged`. Its revision never ran, so the row reads `restorable` false, and the difference
/// and the rollback answer the 422 of a row that failed. Control: a change that ran, whose
/// `activated` the ledger did not take, stays at `staged` too. Once a later change overtakes it,
/// it reads true, and the rollback to it applies, as before.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_row_whose_refusal_was_not_written_is_not_restorable() {
    use std::sync::atomic::Ordering;
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let (dir, state, _, _, writer) =
        crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
    drop(writer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let refuse = |to: &str| {
        let sql = format!(
            "CREATE TRIGGER refuse_{to} BEFORE UPDATE OF state ON commands \
                 WHEN NEW.state = '{to}' \
                 BEGIN SELECT RAISE(ABORT, 'the write of {to} fails, for a test'); END"
        );
        ledger.lock_for_tests().execute(&sql, []).unwrap();
    };
    let allow = |to: &str| {
        let sql = format!("DROP TRIGGER refuse_{to}");
        ledger.lock_for_tests().execute(&sql, []).unwrap();
    };
    let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Revision 3 runs, and its row stays at `staged`.
    refuse("activated");
    call(&router, patch(r#"{"max_retries":4}"#)).await;
    allow("activated");
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
    assert_eq!(rows[&3]["running"], true, "{:?}", rows[&3]);

    // Revision 4 is refused after its stage, and its row stays at `staged`.
    let pointer = dir.path().join("state/generations/current");
    refuse("failed");
    hold.pointer_in_the_way.store(true, Ordering::SeqCst);
    let (status, body) = call(&router, patch(r#"{"max_retries":5}"#)).await;
    allow("failed");
    assert_ne!(
        status,
        StatusCode::OK,
        "the pointer cannot be written: {body}"
    );
    assert!(
        !hold.pointer_in_the_way.load(Ordering::SeqCst),
        "the check ran"
    );
    std::fs::remove_dir_all(&pointer).unwrap();
    std::fs::write(&pointer, "3\n").unwrap();
    let unwritten = ledger.by_revision(Revision::new(4)).unwrap().unwrap();
    assert_eq!(unwritten.state, tadoru_core::CommandState::Staged);
    assert!(unwritten.generation.is_some(), "the stage recorded it");
    assert!(
        !dir.path().join("state/generations/4").exists(),
        "the generation that never ran is deleted"
    );

    // Revision 5 overtakes both.
    let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&5]["running"], true, "{:?}", rows[&5]);
    assert_eq!(rows[&4]["state"], "staged", "{:?}", rows[&4]);
    assert_eq!(rows[&4]["restorable"], false, "{:?}", rows[&4]);
    assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
    assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
    let tag = rows[&5]["tag"].as_str().unwrap().to_owned();

    let refused = |body: &str| {
        let problem: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
        assert_eq!(
            problem["detail"], "revision 4 failed, so a rollback cannot reach it",
            "{body}"
        );
        assert_eq!(problem["file"], "generations/4", "{body}");
        assert_eq!(problem["setting"], "payload", "{body}");
    };
    let (status, body) = call(&router, get("/api/revisions/4/difference")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    refused(&body);
    let rollback = |revision: u64| {
        signed()
            .method("POST")
            .uri(format!("/api/revisions/{revision}/rollback"))
            .header("if-match", tag.as_str())
            .body(Body::empty())
            .unwrap()
    };
    let (status, body) = call(&router, rollback(4)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    refused(&body);

    // Control: the rollback to the revision that ran applies.
    let (status, body) = call(&router, rollback(3)).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
}

/// A `PUT` is the file's text, and it replaces the whole file. So what the
/// body leaves out goes back to the default, comments included. That is the
/// difference from `PATCH`, and it is why a client that means to change one
/// setting uses the other one.
#[tokio::test]
async fn a_put_replaces_the_whole_file() {
    let (_dir, router, manager) = served();
    call(&router, patch(r#"{"max_retries":9}"#)).await;

    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .header("content-type", "text/plain")
        .body(Body::from("latency_alpha = 30\n"))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let revision = manager.generations().current().unwrap().unwrap();
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(text.contains("latency_alpha = 30"), "{text}");
    assert!(
        !text.contains("max_retries"),
        "the replaced setting stayed: {text}"
    );
}

/// Text that is not a config file is refused with the line, which is the part
/// a person needs to fix it.
#[tokio::test]
async fn a_put_of_text_that_is_not_a_config_file_is_refused() {
    let (_dir, router, manager) = served();
    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .body(Body::from("this is not TOML at all"))
        .unwrap();
    let (status, body) = call(&router, request).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(problem["line"].is_number(), "{body}");
    assert_eq!(manager.generations().current().unwrap(), Some(1));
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
    assert_eq!(manager.generations().current().unwrap(), Some(3));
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
    assert_eq!(manager.generations().current().unwrap(), Some(2));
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

    // With a credential, the same body names what is wrong with it.
    let (status, body) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("unreadable-body"), "{body}");
    assert!(
        body.contains("role"),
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
    assert_eq!(manager.generations().current().unwrap(), Some(2));

    // The same value again, under the same key: the first outcome, from the ledger.
    let (second, second_body) = call(&router, keyed()).await;
    assert_eq!(second, StatusCode::OK);
    assert_eq!(first_body, second_body, "the replay got a different answer");
    assert_eq!(manager.generations().current().unwrap(), Some(2));

    // And again after the content moved away. The ledger still answers, because the
    // key is what the command is filed under.
    call(&router, patch(r#"{"max_retries":9}"#)).await;
    assert_eq!(manager.generations().current().unwrap(), Some(3));
    let (third, third_body) = call(&router, keyed()).await;
    assert_eq!(third, StatusCode::OK);
    assert_eq!(
        third_body, first_body,
        "a replay after the content moved applied instead of answering"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(3),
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
    assert_eq!(manager.generations().current().unwrap(), Some(1));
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

/// `name` of `node.toml` has no default in the file, so a read answers null for it, as for
/// `root_hints`. A write through the command path names the node, and a name that breaks the
/// rule is refused with the setting named.
#[tokio::test]
async fn the_name_of_the_node_reads_null_until_a_write_names_it() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    state.info = Some(std::sync::Arc::new(crate::info::Process {
        version: "0.1.0",
        build: None,
        started: crate::info::Started::now(),
        host_name: Some("host-a".to_owned()),
        update: None,
    }));
    let router = crate::testing::router(state, crate::Door::Socket);
    let node = |body: &str| {
        signed()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let (status, body) = call(&router, get("/api/node")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read.get("name"), Some(&serde_json::Value::Null), "{body}");

    let (status, body) = call(&router, node(r#"{"name": "dns 1"}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    let detail = problem["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("is not a name of a node"), "{body}");
    let (_, body) = call(&router, get("/api/info")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["node"], "host-a", "{body}");

    let (status, body) = call(&router, node(r#"{"name": "dns1"}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&router, get("/api/node")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["name"], "dns1", "{body}");
    let (_, body) = call(&router, get("/api/info")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["node"], "dns1", "{body}");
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

/// The row of the running revision in `/api/revisions` carries the tag that a read of the
/// configuration carries, and a change against it applies. A refused change has no tag.
#[tokio::test]
async fn the_running_row_carries_the_tag_of_a_read() {
    let (_dir, router, _manager) = served();
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let response = router.clone().oneshot(get("/api/server")).await.unwrap();
    let read = response.headers()["etag"].to_str().unwrap().to_owned();
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = rows.as_array().unwrap();
    let running = rows.iter().find(|row| row["revision"] == 1).unwrap();
    assert_eq!(running["tag"], read.as_str(), "{body}");
    let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
    assert!(refused.get("tag").is_none(), "{body}");
    let (status, body) = call(&router, patch_against(&read, r#"{"max_retries":4}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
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
    assert_eq!(manager.generations().current().unwrap(), Some(2));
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
    assert_eq!(manager.generations().current().unwrap(), Some(1));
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
        Some(2),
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
    assert_eq!(manager.generations().current().unwrap(), Some(1));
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
        problem["detail"].as_str().unwrap().contains("viewer"),
        "{body}"
    );
    assert_eq!(manager.generations().current().unwrap(), Some(1));
}

/// An operator changes settings and not who exists. That is the whole
/// difference between the two roles.
#[tokio::test]
async fn an_operator_cannot_change_who_exists() {
    let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);

    let (setting, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_eq!(setting, StatusCode::OK, "{body}");

    let request = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"bob","role":"viewer"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // And reading who exists is an administrator's business too: a role is a
    // fact about somebody else.
    assert_eq!(
        call(&router, get("/api/accounts")).await.0,
        StatusCode::FORBIDDEN
    );
    // The setting change was a revision. The refused account change was not one
    // at all, because an account is not configuration.
    assert_eq!(manager.generations().current().unwrap(), Some(2));
}

/// An administrator adds somebody. The new account has no password, and adding
/// it is not a configuration change.
#[tokio::test]
async fn an_administrator_adds_somebody() {
    let (_dir, router, manager) = served();
    let request = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"bob","role":"viewer","display":"Bob"}"#,
        ))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let made: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(made["role"], "viewer");
    assert_eq!(made["can_log_in"], false);
    assert!(!made["id"].as_str().unwrap().is_empty());

    let (_, read) = call(&router, get("/api/accounts")).await;
    let accounts: serde_json::Value = serde_json::from_str(&read).unwrap();
    let bob = accounts
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "bob")
        .expect("bob is listed");
    assert_eq!(bob["display"], "Bob");
    // Nothing a read answers with proves an identity.
    for word in ["password", "argon2", "verifier"] {
        assert!(!read.contains(word), "{word} is in the answer: {read}");
    }

    // And no revision, because an account is not configuration.
    assert_eq!(manager.generations().current().unwrap(), Some(1));

    // The change is in the accounts' own history instead.
    let (_, history) = call(&router, get("/api/accounts/history")).await;
    assert!(history.contains("\"action\":\"create\""), "{history}");
    assert!(history.contains("\"name\":\"bob\""), "{history}");
}

/// A role the server does not know is refused, so a typo cannot decide what
/// somebody may do.
#[tokio::test]
async fn a_role_that_does_not_exist_is_refused() {
    let (_dir, router, manager) = served();
    let request = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"bob","role":"superuser"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("superuser"), "{body}");
    assert!(
        body.contains("admin"),
        "the refusal lists the roles: {body}"
    );
    assert_eq!(manager.generations().current().unwrap(), Some(1));
}

/// A token is shown once, works, and stops working when it is revoked.
#[tokio::test]
async fn a_token_is_shown_once_and_revoked_by_deletion() {
    let (_dir, router, _) = served();

    let request = signed()
        .method("POST")
        .uri("/api/tokens")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"label":"a script"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token = created["token"].as_str().expect("the token").to_string();
    let id = created["id"].as_str().expect("the identifier").to_string();

    // It works.
    let with_new = || {
        Request::builder()
            .uri("/api/server")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(call(&router, with_new()).await.0, StatusCode::OK);

    // The list carries the label and never the token.
    let (_, listed) = call(&router, get("/api/tokens")).await;
    assert!(listed.contains("a script"), "{listed}");
    assert!(
        !listed.contains(&token),
        "the list carried the token itself"
    );

    // And revoking it stops it at once.
    let request = signed()
        .method("DELETE")
        .uri(format!("/api/tokens/{id}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, request).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&router, with_new()).await.0, StatusCode::UNAUTHORIZED);
}

/// The setup token creates the first administrator, once. The second attempt
/// fails, the identity is in `users.toml`, the verifier is not, and the file in
/// the state root is gone.
#[tokio::test]
async fn the_setup_token_works_once() {
    let (dir, state, manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    let redeem = |token: String| {
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token,
                    "user": "alice",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap()
    };

    let (status, body) = call(&router, redeem(token.expose().to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let identity: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(identity["user"], "alice");
    assert_eq!(identity["role"], "admin");

    // Once. A spent token is gone rather than something to retry.
    let (again, body) = call(&router, redeem(token.expose().to_string())).await;
    assert_eq!(again, StatusCode::UNAUTHORIZED, "{body}");

    // The identity and the verifier are one row, and one transaction made both.
    // Nothing about the account is in the configuration.
    let account = auth.account_named("alice").unwrap().expect("the account");
    assert_eq!(account.role, Role::Admin);
    assert!(account.can_log_in());
    let revision = manager.generations().current().unwrap().unwrap();
    let files = manager.files_of(revision).unwrap();
    assert!(
        !files.contains_key(&PathBuf::from("users.toml")),
        "the configuration carries an account file"
    );

    // And the first account's own history says where it came from.
    let history = auth.account_changes(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].actor, state::AccountChange::SETUP);
    assert_eq!(history[0].name, "alice");

    // And the file in the state root goes with the token.
    assert!(
        !crate::setup::path(&dir.path().join("state")).exists(),
        "the setup token file stayed"
    );
}

/// Two requests carrying one valid token make one administrator, not two.
///
/// Both pass the token check, because that check is a read. The identity is
/// written under the write path's lock, and the second one finds the first
/// already there. Without that check the loser answered a refusal and left an
/// administrator in `users.toml` that nobody has a credential for. Found by
/// review.
#[tokio::test]
async fn two_requests_with_one_token_make_one_administrator() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // Both at once, which is the case the lock is for. Sequential requests are
    // refused by the spent token alone and prove nothing about the race.
    let alice = {
        let (router, token) = (router.clone(), token.clone());
        tokio::spawn(async move { call(&router, redeem_as(&token, "alice")).await })
    };
    let bob = {
        let (router, token) = (router.clone(), token.clone());
        tokio::spawn(async move { call(&router, redeem_as(&token, "bob")).await })
    };
    let (alice, bob) = (alice.await.unwrap(), bob.await.unwrap());

    // Exactly one of them wins, whichever got the lock first.
    let winners = [&alice, &bob]
        .iter()
        .filter(|(status, _)| *status == StatusCode::OK)
        .count();
    assert_eq!(winners, 1, "alice: {alice:?}, bob: {bob:?}");

    // And only the winner has an account. The loser answered a refusal, and one
    // transaction is what makes that true rather than a lock alone.
    let made = ["alice", "bob"]
        .iter()
        .filter(|name| auth.account_named(name).unwrap().is_some())
        .count();
    assert_eq!(made, 1, "two accounts were made from one token");
}

/// An administrator who can already log in refuses a setup, even with a usable
/// token. Both halves are the condition: the role and a credential.
#[tokio::test]
async fn setup_is_refused_once_somebody_can_administer() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let store = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // An administrator who can log in: the role, and a verifier a password can
    // really be checked against. Text that is not one was enough while the store
    // asked whether a row existed, and it stands for the opposite now: a row
    // nobody can log in as is what a setup token mends. Found by review.
    let verifier =
        tadoru_core::hash_password(&tadoru_core::Secret::new("a long enough passphrase")).unwrap();
    store
        .create_account(
            "alice",
            Role::Admin,
            None,
            Some(&verifier),
            &state::Actor::nobody("test"),
            UnixSeconds::new(1000),
        )
        .unwrap();

    let (status, body) = call(&router, redeem_as(&token, "bob")).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(
        store.account_named("bob").unwrap().is_none(),
        "bob was made anyway"
    );
}

/// And the recovery path still works: a name holding the role with no credential
/// is a server nobody can administer, which is exactly when a fresh token is
/// written. Refusing on the role alone made that token useless. Found by review,
/// and this test is what would have caught it.
#[tokio::test]
async fn setup_still_works_when_the_administrator_cannot_log_in() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let store = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // The role, and nothing that proves it. This is the demoted-administrator
    // state that `setup::ensure` writes a token for.
    let alice = store
        .create_account(
            "alice",
            Role::Admin,
            None,
            None,
            &state::Actor::nobody("test"),
            UnixSeconds::new(1000),
        )
        .unwrap();
    assert!(!alice.can_log_in());

    let (status, body) = call(&router, redeem_as(&token, "bob")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bob = store.account_named("bob").unwrap().expect("bob");
    assert_eq!(bob.role, Role::Admin);
    assert!(bob.can_log_in());
}

/// `GET /api/setup` on every door, through the real router: a usable token, a missing one,
/// and an administrator. It needs no credential, a wrong one changes nothing and counts no
/// failure, and the answer is not kept by a cache.
#[tokio::test]
async fn the_setup_state_is_open_on_every_door() {
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let (dir, state, _manager, token) = crate::testing::fresh();
        let attempts = std::sync::Arc::clone(&state.attempts);
        let router = crate::testing::router(state, door);
        let read = |credential: Option<(&str, String)>| {
            let mut request = Request::builder().uri("/api/setup");
            if let Some((name, value)) = credential {
                request = request.header(name, value);
            }
            request.body(Body::empty()).unwrap()
        };
        let answer = |request: Request<Body>| {
            let router = router.clone();
            async move {
                let answer = router.oneshot(request).await.unwrap();
                let cache = answer.headers().get(header::CACHE_CONTROL).cloned();
                let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20);
                let body = String::from_utf8(bytes.await.unwrap().to_vec()).unwrap();
                (body, cache)
            }
        };
        let usable = String::from(r#"{"needed":true,"token_usable":true}"#);
        let no_store = Some(axum::http::HeaderValue::from_static("no-store"));
        assert_eq!(answer(read(None)).await, (usable.clone(), no_store.clone()));
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        let wrong = [
            ("authorization", bearer),
            ("cookie", String::from("tadoru_session=gone.not-a-secret")),
        ];
        for credential in wrong {
            let (body, _) = answer(read(Some(credential.clone()))).await;
            assert_eq!(body, usable, "{door:?} {credential:?}");
        }
        assert_eq!(attempts.count("id testtoken"), (0, 0), "{door:?}");
        assert_eq!(attempts.count("cred 192.0.2.9"), (0, 0), "{door:?}");

        // A missing token is not usable, and the answer names no path.
        let file = crate::setup::path(&dir.path().join("state"));
        let kept = std::fs::read(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        let (body, _) = answer(read(None)).await;
        assert_eq!(body, r#"{"needed":true,"token_usable":false}"#, "{door:?}");
        // Back as the store writes it, at mode 0600, so the token is usable again.
        let mut restore = std::fs::OpenOptions::new();
        restore.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut restore, crate::setup::FILE_MODE);
        std::io::Write::write_all(&mut restore.open(&file).unwrap(), &kept).unwrap();
        let (body, _) = answer(read(None)).await;
        assert_eq!(body, usable, "{door:?}");

        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {body}");
        let (body, cache) = answer(read(None)).await;
        assert_eq!((body.as_str(), cache), (r#"{"needed":false}"#, no_store));
    }
}

/// `token_usable` is the question of the next start, not of a redemption. A token whose file
/// somebody widened is one the next start replaces, and until then it still redeems.
#[cfg(unix)]
#[tokio::test]
async fn a_widened_token_is_not_usable_and_still_redeems() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, state, _manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let root = dir.path().join("state");
    let router = crate::testing::router(state, crate::Door::Socket);
    let widened = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(crate::setup::path(&root), widened).unwrap();
    let answer = crate::setup::status(&root, &auth, UnixSeconds::new(now_seconds())).unwrap();
    assert_eq!(
        serde_json::to_value(answer).unwrap(),
        serde_json::json!({"needed": true, "token_usable": false})
    );
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Wrong setup tokens whose identifier reads like the key of a login count under a key of
/// their own, so they cannot lock alice out of the logins from her uid. Found by review.
#[tokio::test]
async fn a_setup_token_cannot_spend_the_logins_of_a_uid() {
    let (_dir, state, _manager, _token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    for _ in 0..10 {
        let forged = tadoru_core::Secret::new(String::from("uid:1000 alice.not-the-secret"));
        let (status, body) = call(&router, redeem_as(&forged, "alice")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    let mut login = Request::builder()
        .method("POST")
        .uri("/api/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"user": "alice", "password": "a wrong passphrase"}).to_string(),
        ))
        .unwrap();
    login.extensions_mut().insert(crate::Peer { uid: 1000 });
    let (status, body) = call(&router, login).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// Every protected row of `ROUTES` answers 401 through the real router with no credential,
/// and no open row does. A change answers it with its body unread, which only the guard does.
#[tokio::test]
async fn every_protected_row_answers_401_with_no_credential() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state, crate::Door::Api);
    for route in crate::guard::ROUTES {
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
        let (status, body) = call(&router, request).await;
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
            == Some("tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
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
            &[basic, ("cookie", "tadoru_session=gone.not-a-secret")],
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
        "tadoru_session=garbage",
        "tadoru_session=",
        "tadoru_session",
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
                &[("cookie", "tadoru_session=spent.not-a-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    }
    let answer = tcp
        .clone()
        .oneshot(health(
            "GET",
            &[("cookie", "tadoru_session=spent.not-a-secret")],
        ))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(kept(&answer), "a 429 proves nothing about the session");

    let head = tcp
        .clone()
        .oneshot(health(
            "HEAD",
            &[("cookie", "tadoru_session=gone.other-secret")],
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
    let dead = "tadoru_session=gone.not-a-secret";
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
        session.starts_with("tadoru_session=") && !session.starts_with("tadoru_session=;"),
        "{session:?}"
    );
}

/// Over TCP only the role counts: every route that takes the socket's word answers 401 on a
/// TCP door with no credential, even with the word of the kernel in the request.
#[tokio::test]
async fn the_socket_word_counts_for_nothing_over_tcp() {
    let (_dir, state, _manager, _) = crate::testing::served();
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        for route in crate::guard::ROUTES.iter().filter(|route| route.socket) {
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
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{door:?} {} {path}: {body}",
                route.method
            );
        }
    }
}

/// A login over a TCP door sets the cookie with `Secure`, and a logout clears it with the same
/// flags and `Max-Age=0`. On the socket the cookie carries no `Secure`. The expected headers are
/// written out, so they do not come from the code that writes them.
#[tokio::test]
async fn the_cookie_is_secure_on_a_tcp_door_alone() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    for (door, secure) in [
        (crate::Door::Api, true),
        (crate::Door::Console, true),
        (crate::Door::Socket, false),
    ] {
        let router = crate::testing::router(state.clone(), door);
        let login = router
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
        assert_eq!(login.status(), StatusCode::OK, "{door:?}");
        let set = login.headers()["set-cookie"].to_str().unwrap().to_string();
        let flags = if secure {
            " Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=28800"
        } else {
            " Path=/api; HttpOnly; SameSite=Strict; Max-Age=28800"
        };
        let (value, rest) = set.split_once(';').unwrap();
        assert_eq!(rest, flags, "{door:?}: {set}");
        let (id, secret) = value
            .strip_prefix("tadoru_session=")
            .unwrap()
            .split_once('.')
            .unwrap();
        assert!(
            id.len() == 12
                && secret.len() == 64
                && (id.bytes().chain(secret.bytes())).all(|byte| byte.is_ascii_hexdigit()),
            "{set}"
        );
        let csrf = serde_json::from_slice::<serde_json::Value>(
            &axum::body::to_bytes(login.into_body(), 1 << 16)
                .await
                .unwrap(),
        )
        .unwrap()["csrf"]
            .as_str()
            .unwrap()
            .to_string();
        let cookie = set.split(';').next().unwrap().to_string();
        let out = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/session")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(out.status(), StatusCode::NO_CONTENT, "{door:?}");
        let cleared = if secure {
            "tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        } else {
            "tadoru_session=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0"
        };
        assert_eq!(out.headers()["set-cookie"], cleared, "{door:?}");
    }
}

/// One request to `router`: its status, the headers named, and the body as JSON, or `null`.
async fn answered(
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

/// A reload reads the session back, on every door: the read with the cookie alone answers what
/// the login answered, its forgery token makes a change, and a logout ends the read. Both
/// answers that carry the token are kept by no cache, and no answer admits another origin.
#[tokio::test]
async fn a_reload_reads_the_session_back() {
    let (_dir, state, _manager, _) = crate::testing::served();
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let evil = ("origin", "https://evil.example");
        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .header(evil.0, evil.1)
            .body(Body::from(
                r#"{"user": "tester", "password": "a long enough passphrase"}"#,
            ))
            .unwrap();
        let (status, logged_in, identity) = answered(&router, login).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {identity}");
        let jar = logged_in["set-cookie"].to_str().unwrap();
        let cookie = jar.split(';').next().unwrap().to_string();
        let read = |cookie: &str| {
            Request::builder()
                .uri("/api/session")
                .header("cookie", cookie)
                .header(evil.0, evil.1)
                .body(Body::empty())
                .unwrap()
        };
        let (status, headers, back) = answered(&router, read(&cookie)).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {back}");
        assert_eq!(back, identity, "{door:?}");
        let lifetime = back["expires_at"].as_i64().unwrap() - now_seconds();
        assert!((auth::SESSION_LIFETIME - 5..=auth::SESSION_LIFETIME).contains(&lifetime));
        // The answer names the account and its session, and no part of the cookie.
        let session_id = cookie.trim_start_matches("tadoru_session=");
        let session_id = session_id.split('.').next().unwrap();
        assert!(!back.to_string().contains(session_id), "{door:?} {back}");
        let (_, settings, _) = answered(
            &router,
            Request::builder()
                .uri("/api/server")
                .header("cookie", &cookie)
                .header(evil.0, evil.1)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        for (what, headers) in [("login", &logged_in), ("read", &headers)] {
            assert_eq!(headers["cache-control"], "no-store", "{door:?} {what}");
            assert_eq!(headers["vary"], "Cookie", "{door:?} {what}");
        }
        for headers in [&logged_in, &headers, &settings] {
            assert!(
                !headers.contains_key("access-control-allow-origin")
                    && !headers.contains_key("access-control-allow-credentials"),
                "{door:?} {headers:?}"
            );
        }

        let change = Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .header("x-csrf-token", back["csrf"].as_str().unwrap())
            .body(Body::from(r#"{"max_retries":6}"#))
            .unwrap();
        let (status, _, body) = answered(&router, change).await;
        assert_eq!(status, StatusCode::OK, "{door:?} {body}");

        let out = Request::builder()
            .method("DELETE")
            .uri("/api/session")
            .header("cookie", &cookie)
            .header("x-csrf-token", back["csrf"].as_str().unwrap())
            .body(Body::empty())
            .unwrap();
        assert_eq!(answered(&router, out).await.0, StatusCode::NO_CONTENT);
        let (status, _, body) = answered(&router, read(&cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
    }
}

/// The read of the session refuses everything that is not a live session cookie: no
/// credential, a cookie the server does not know, a session past its end, and a bearer token,
/// which gets 400. The socket proves nobody for it, though it does for `GET /api/server`.
#[tokio::test]
async fn the_session_read_takes_a_live_session_cookie_alone() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let (presented, ended) = tadoru_core::Presented::generate();
    let now = now_seconds();
    let row = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: tester.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: UnixSeconds::new(now - auth::SESSION_LIFETIME),
        expires_at: UnixSeconds::new(now),
    };
    let verifier = tester.verifier.clone().unwrap();
    assert!(state.auth.start_session(&row, &verifier).unwrap());
    let ended = format!("tadoru_session={}", ended.expose());
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let read = |path: &str, credential: Option<(&str, &str)>| {
            let mut request = Request::builder().uri(path);
            if let Some((name, value)) = credential {
                request = request.header(name, value);
            }
            let mut request = request.body(Body::empty()).unwrap();
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            request
        };
        for (credential, want) in [
            (None, StatusCode::UNAUTHORIZED),
            (
                Some(("cookie", "tadoru_session=gone.not-a-secret")),
                StatusCode::UNAUTHORIZED,
            ),
            (Some(("cookie", ended.as_str())), StatusCode::UNAUTHORIZED),
            (
                Some(("authorization", bearer.as_str())),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, _, body) = answered(&router, read("/api/session", credential)).await;
            assert_eq!(status, want, "{door:?} {credential:?} {body}");
            assert!(body.get("csrf").is_none(), "{door:?} {body}");
        }
        // The control: the same request on the socket reads the settings.
        let (status, _, body) = answered(&router, read("/api/server", None)).await;
        let want = match door {
            crate::Door::Socket => StatusCode::OK,
            crate::Door::Api | crate::Door::Console => StatusCode::UNAUTHORIZED,
        };
        assert_eq!(status, want, "{door:?} {body}");
    }
}

/// The answer of `POST /api/setup` starts no session, so it carries no forgery token and no
/// end.
#[tokio::test]
async fn the_setup_answer_has_no_session() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Api);
    let (status, _, body) = answered(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.get("csrf").is_none() && body.get("expires_at").is_none(),
        "{body}"
    );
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
    let setup = Setup {
        token: String::from("hunter2-token"),
        user: String::from("hunter2-user"),
        password: String::from("hunter2-password"),
    };
    let login = Login {
        user: String::from("hunter2-user"),
        password: String::from("hunter2-password"),
    };
    let change = NewPassword {
        password: String::from("hunter2-new"),
        current: Some(String::from("hunter2-current")),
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

/// A setup with a wrong token is refused in silence, so its log holds no part of the token, of
/// the name or of the password that it sent. Two tokens: one that does not read as a token,
/// `400`, and one with the identifier of the real token and a wrong secret, which goes through
/// the lookup and the check of the secret, `401`. A failed login after them writes its line
/// into the same capture, so the capture is live. Break: the body logged.
#[tokio::test]
async fn a_setup_with_a_wrong_token_logs_no_secret() {
    for json in [false, true] {
        setup_with_a_wrong_token(json).await;
    }
}

/// [`a_setup_with_a_wrong_token_logs_no_secret`] in the text form or the JSON form.
async fn setup_with_a_wrong_token(json: bool) {
    let (kept, _logging) = crate::testing::capture_as(json);
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (id, _) = token.expose().split_once('.').unwrap();
    for (sent, refused) in [
        (
            String::from("hunter2-token-that-is-wrong"),
            StatusCode::BAD_REQUEST,
        ),
        (format!("{id}.hunter2wrongsecret"), StatusCode::UNAUTHORIZED),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": sent,
                    "user": "hunter2user",
                    "password": "hunter2 a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        let (status, body) = call(&socket, request).await;
        assert_eq!(status, refused, "{sent}: {body}");
    }
    let (status, body) = call(
        &socket,
        log_in_through("198.51.100.1", "nobody", "a long enough guess"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let logged = kept.text();
    assert!(logged.contains("a login failed"), "{json}: {logged}");
    assert!(!logged.contains("hunter2"), "{json}: {logged}");
}

/// A store that fails while `POST /api/setup` reads the token answers a 500 with no cause in
/// it, because a stranger reads it. The cause, the table `tokens` here, is in the log, and
/// the token and the password are not.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_500_of_reading_the_setup_token_names_no_store_error() {
    let (kept, _guard) = crate::testing::capture();
    let (dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    state::auth::testing::break_table(&dir.path().join("state"), "tokens").unwrap();

    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_fixed_setup_500(&body, &kept, "the setup token could not be read", "tokens");
    assert_log_holds_no_secret(&kept, &token);
}

/// The same for the write of the account: the token reads, and the table `accounts` fails
/// inside the step that spends it.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_500_of_writing_the_credential_names_no_store_error() {
    let (kept, _guard) = crate::testing::capture();
    let (dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    state::auth::testing::break_table(&dir.path().join("state"), "accounts").unwrap();

    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_fixed_setup_500(
        &body,
        &kept,
        "the credential of the first administrator could not be written",
        "accounts",
    );
    assert_log_holds_no_secret(&kept, &token);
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

/// A verifier this build cannot read answers as a wrong password does, for a name with that
/// account and a name without one, counts as a failed attempt, and reaches the log as an error.
#[tokio::test]
async fn a_damaged_verifier_answers_as_a_wrong_password() {
    let (kept, _guard) = crate::testing::capture();
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let (status, body) = call(&router, redeem_as(&token, "alice")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, healthy) = call(
        &router,
        log_in_through("198.51.100.1", "alice", "a wrong passphrase"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{healthy}");
    let alice = state.auth.account_named("alice").unwrap().unwrap();
    let foreign =
        "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CmdRSCdEBsjjJxD+iCs5E";
    state
        .auth
        .set_password(
            &alice.id,
            foreign,
            alice.verifier.as_deref(),
            &state::Actor::nobody("test"),
            UnixSeconds::new(100),
        )
        .unwrap();

    let mut answers = Vec::new();
    for user in ["alice", "nobody"] {
        let (status, body) = call(
            &router,
            log_in_through("198.51.100.1", user, "a long enough passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        answers.push(body);
    }
    assert_eq!(answers[0], answers[1], "the name changes the answer");
    assert_eq!(answers[0], healthy, "the damage changes the answer");
    let log = kept.text();
    let errors: Vec<&str> = log.lines().filter(|line| line.contains("ERROR")).collect();
    assert_eq!(errors.len(), 1, "only the damaged account logs one: {log}");
    assert!(
        errors[0].contains("not one this build can read") && errors[0].contains("account=alice"),
        "{log}"
    );
    assert!(!log.contains("a long enough passphrase"), "{log}");
    let failed = log.lines().filter(|line| line.contains("a login failed"));
    assert_eq!(failed.count(), 3, "all count as failed attempts: {log}");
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
fn assert_fixed_setup_500(body: &str, kept: &crate::testing::Kept, line: &str, table: &str) {
    assert!(
        body.contains("the server could not finish the setup. The log of the server says why"),
        "{body}"
    );
    for leaked in ["sqlite", table, "no such table", "database"] {
        assert!(!body.contains(leaked), "{leaked} in {body}");
    }
    let log = kept.text();
    assert!(
        log.lines()
            .any(|logged| logged.contains(line) && logged.contains(table)),
        "the line of the error names its cause: {log}"
    );
}

#[cfg(debug_assertions)]
fn assert_log_holds_no_secret(kept: &crate::testing::Kept, token: &tadoru_core::Secret) {
    let log = kept.text();
    assert!(!log.contains(token.expose()), "the token is in the log");
    assert!(
        !log.contains("a long enough passphrase"),
        "the password is in the log"
    );
}

/// Each refusal that is a 500 answers the fixed detail with no cause, and a refusal the
/// caller caused, a name another account has, keeps its 409.
#[test]
fn a_refusal_of_setup_that_is_a_500_names_no_cause() {
    for (refusal, title) in [
        (
            Refusal::Store(state::StoreError::Failed {
                operation: "redeeming a setup token",
                problem: String::from("disk I/O at /var/lib/tadoru/auth.sqlite"),
            }),
            "The credential could not be written",
        ),
        (
            Refusal::Hashing(String::from("out of memory in argon2")),
            "The password could not be hashed",
        ),
        (
            Refusal::Damaged(String::from("bad verifier $argon2id")),
            "The stored password could not be read",
        ),
    ] {
        let problem = unwritten_setup(refusal);
        assert_eq!(problem.status, 500, "{problem:?}");
        assert_eq!(problem.kind, "/problems/storage");
        assert_eq!(problem.title, title);
        assert_eq!(
            problem.detail,
            "the server could not finish the setup. The log of the server says why"
        );
    }
    let taken = unwritten_setup(Refusal::Store(state::StoreError::Refused {
        problem: String::from("name taken"),
    }));
    assert_eq!(taken.status, 409, "{taken:?}");
    assert_eq!(taken.kind, "/problems/refused");
    assert_eq!(taken.detail, "name taken");
}

/// A name this server will not carry is refused before the token is spent, so
/// a typo does not cost the installation its one token.
#[tokio::test]
async fn a_name_that_is_refused_does_not_spend_the_token() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
    let router = crate::testing::router(state, crate::Door::Socket);
    let redeem = |user: &str, password: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": user,
                    "password": password,
                })
                .to_string(),
            ))
            .unwrap()
    };

    let (status, body) = call(&router, redeem("Alice", "a long enough passphrase")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("lower case"), "{body}");

    // A password too short to be one is refused for the same reason.
    let (status, body) = call(&router, redeem("alice", "short")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // And the token still works.
    let (status, body) = call(&router, redeem("alice", "a long enough passphrase")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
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
    assert_eq!(manager.generations().current().unwrap(), Some(1));

    let (allowed, body) = call(&router, change(Some(&csrf))).await;
    assert_eq!(allowed, StatusCode::OK, "{body}");
    assert_eq!(manager.generations().current().unwrap(), Some(2));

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

/// A wrong password and a name that does not exist take about the same time,
/// and neither answer says which half was wrong. A faster answer for one of
/// them tells somebody probing which names are real.
#[tokio::test]
async fn a_wrong_password_costs_what_a_right_one_costs() {
    let (_dir, state, _manager, token) = crate::testing::fresh();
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

    let attempt = |user: &str, password: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": user, "password": password}).to_string(),
            ))
            .unwrap()
    };
    let timed = |request| async {
        let at = std::time::Instant::now();
        let (status, body) = call(&router, request).await;
        (status, body, at.elapsed())
    };

    let (wrong, body, with_a_name) = timed(attempt("alice", "not the passphrase")).await;
    assert_eq!(wrong, StatusCode::UNAUTHORIZED);
    // It names both halves, which is the same as naming neither.
    assert!(body.contains("name or the password"), "{body}");

    let (unknown, other, without_one) = timed(attempt("nobody", "not the passphrase")).await;
    assert_eq!(unknown, StatusCode::UNAUTHORIZED);
    assert_eq!(body, other, "the two answers differ");

    // A wide tolerance on purpose: this is about one costing nothing, not about
    // the two being equal to the microsecond.
    let ratio = with_a_name.as_secs_f64() / without_one.as_secs_f64().max(f64::EPSILON);
    assert!(
        (0.25..=4.0).contains(&ratio),
        "a name that does not exist answered {ratio} times as fast"
    );
}

/// A token nobody issued creates nothing. This is the defect review found: the
/// identity was written before the token was checked, so anybody who could
/// reach the socket could name themselves an administrator and be told 401.
#[tokio::test]
async fn a_token_nobody_issued_writes_nothing() {
    let (_dir, state, manager, _token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    let invented = Request::builder()
        .method("POST")
        .uri("/api/setup")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "token": "abcdef.0011223344556677889900112233445566778899001122334455667788990011",
                "user": "intruder",
                "password": "a long enough passphrase",
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = call(&router, invented).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(1),
        "an invented token became a revision"
    );
    assert!(
        auth.account_named("intruder").unwrap().is_none(),
        "an invented token made an account"
    );
}

/// A spent token cannot make a second administrator, under any name.
#[tokio::test]
async fn a_spent_token_cannot_make_a_second_administrator() {
    let (_dir, state, manager, token) = crate::testing::fresh();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    let redeem = |user: &str| {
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
    };

    assert_eq!(call(&router, redeem("alice")).await.0, StatusCode::OK);

    let (status, body) = call(&router, redeem("mallory")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        auth.account_named("mallory").unwrap().is_none(),
        "a spent token made another account"
    );
    assert_eq!(auth.accounts().unwrap().len(), 1);
    // And nothing about it was a configuration change.
    assert_eq!(manager.generations().current().unwrap(), Some(1));
}

/// An operator can roll back, and a viewer cannot.
///
/// A rollback restores configuration files, and every one of those is a file an operator can
/// change one setting at a time, so it reaches no state an operator could not write. It used to
/// need the role that changes who exists, because `users.toml` was one of the files it
/// restored: rolling back was a way to restore an old role or an old password verifier without
/// the role for either. Accounts left the configuration and that class of escalation went with
/// them.
#[tokio::test]
async fn an_operator_can_roll_back_and_a_viewer_cannot() {
    let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an operator changes a setting: {body}"
    );

    let back = || {
        signed()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .body(Body::empty())
            .unwrap()
    };
    let (allowed, body) = call(&router, back()).await;
    assert_eq!(allowed, StatusCode::OK, "{body}");
    assert_eq!(manager.generations().current().unwrap(), Some(3));

    let (_dir, state, manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let (refused, body) = call(&router, back()).await;
    assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(manager.generations().current().unwrap(), Some(1));
}

/// The last administrator who can log in cannot be demoted or removed, because
/// the way back is a setup token rather than a file to edit.
#[tokio::test]
async fn the_last_administrator_cannot_be_demoted() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    // By identifier: a request names an account by the thing a rename does not move.
    let demote = |name: &str| {
        let id = auth
            .account_named(name)
            .unwrap()
            .unwrap_or_else(|| panic!("{name} has an account"))
            .id;
        signed()
            .method("PATCH")
            .uri(format!("/api/accounts/{id}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"role":"viewer"}"#))
            .unwrap()
    };

    // The harness makes two administrators who can log in, so one can step down.
    let (status, body) = call(&router, demote("keeper")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The last one cannot.
    let (status, body) = call(&router, demote("tester")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("last administrator"), "{body}");
    assert_eq!(
        auth.account_named("tester").unwrap().unwrap().role,
        Role::Admin,
        "the role changed anyway"
    );

    // And neither can they be removed.
    let (status, body) = call(
        &router,
        signed()
            .method("DELETE")
            .uri(format!(
                "/api/accounts/{}",
                auth.account_named("tester").unwrap().unwrap().id
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(auth.account_named("tester").unwrap().is_some());
}

/// The API cannot leave a server with nobody who can administer, and it writes a
/// setup token if something else does.
///
/// The guard is in the store, inside the transaction that would do it, so two
/// requests cannot each see the other administrator and both act. The check after
/// a change is the second line: an account change is now the way a server loses
/// its last administrator, so the way back in is written there rather than at the
/// next restart. Both found by review.
#[tokio::test]
async fn the_api_cannot_leave_nobody_who_can_administer() {
    let (dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);
    let token = crate::setup::path(&dir.path().join("state"));
    assert!(!token.exists(), "a served harness needs no token");

    let demote = |name: &str| {
        let id = auth
            .account_named(name)
            .unwrap()
            .unwrap_or_else(|| panic!("{name} has an account"))
            .id;
        signed()
            .method("PATCH")
            .uri(format!("/api/accounts/{id}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"role":"viewer"}"#))
            .unwrap()
    };

    // One of two steps down.
    let (status, body) = call(&router, demote("keeper")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!token.exists(), "somebody can still administer");

    // The last one cannot, over the API or by removal.
    let (status, body) = call(&router, demote("tester")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = call(
        &router,
        signed()
            .method("DELETE")
            .uri(format!(
                "/api/accounts/{}",
                auth.account_named("tester").unwrap().unwrap().id
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        auth.account_named("tester").unwrap().unwrap().role,
        Role::Admin
    );

    // And the state root has no token, because nothing was lost.
    assert!(!token.exists());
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
    let verifier = tester.verifier.clone().expect("the tester has a password");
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
            &verifier,
        )
        .unwrap()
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
    assert!(auth.forget_session(&presented.id).unwrap());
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
            &verifier,
        )
        .unwrap()
    );
    let (status, body) = call(&router, with(good, Some("the-right-one"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// Somebody removed from `users.toml` loses their password and their tokens, so
/// the same name added again later does not come back with the old password
/// Removing an account takes away what proved it, in one transaction: the
/// verifier, the tokens and the sessions.
///
/// This used to be a rule that a pass applied after every configuration change,
/// because the identity was in a file and the credential was in a database. A
/// failure between the two left a credential that came back to life when the
/// name was reused. There is nothing to chase now.
#[tokio::test]
async fn removing_an_account_takes_away_what_proved_it() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    // A second account with a password and a token of their own.
    let (status, body) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let bob = auth.account_named("bob").unwrap().expect("bob");
    auth.set_password(
        &bob.id,
        "verifier",
        None,
        &state::Actor::nobody("test"),
        UnixSeconds::new(100),
    )
    .unwrap();

    let (presented, whole) = tadoru_core::Presented::generate();
    auth.put_token(
        &state::Token {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(bob.id.clone()),
            created_at: UnixSeconds::new(100),
            expires_at: None,
            spent_at: None,
        },
        None,
        UnixSeconds::new(100),
    )
    .unwrap();
    let as_bob = || {
        Request::builder()
            .uri("/api/server")
            .header("authorization", format!("Bearer {}", whole.expose()))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(call(&router, as_bob()).await.0, StatusCode::OK);

    // Now bob goes.
    let (status, body) = call(
        &router,
        signed()
            .method("DELETE")
            .uri(format!("/api/accounts/{}", bob.id))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
    assert!(auth.account_named("bob").unwrap().is_none());
    assert!(
        auth.token(&presented.id).unwrap().is_none(),
        "the token outlived the account"
    );

    // A name that comes back is a different account, so nothing of bob's works
    // for it. That is what the identifier is for.
    let (status, _) = call(
        &router,
        signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let again = auth.account_named("bob").unwrap().expect("bob again");
    assert_ne!(again.id, bob.id);
    assert!(!again.can_log_in(), "the old password came back");
    assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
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

/// A name another account has is the caller's mistake, so it is a conflict.
#[tokio::test]
async fn a_name_another_account_has_is_a_conflict_and_not_a_failure() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let router = crate::testing::router(state, crate::Door::Socket);

    let add = || {
        signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap()
    };
    assert_eq!(call(&router, add()).await.0, StatusCode::CREATED);

    // 409 and not 500. A name collision reported as a server failure sends an
    // operator looking for a broken database. Found by review.
    let (status, body) = call(&router, add()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("that name"), "{body}");
}

/// An account an administrator added can be given a password and then log in.
/// Changing your own needs the one being replaced.
#[tokio::test]
async fn a_password_makes_an_account_usable() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let accounts = std::sync::Arc::clone(&state.auth);
    let router = crate::testing::router(state, crate::Door::Socket);

    let add = signed()
        .method("POST")
        .uri("/api/accounts")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
        .unwrap();
    assert_eq!(call(&router, add).await.0, StatusCode::CREATED);

    // An administrator sets it, without knowing a current password there is not.
    let set = |user: &str, body: serde_json::Value| {
        let who = accounts
            .account_named(user)
            .unwrap()
            .map_or_else(|| String::from("no-such-account"), |account| account.id);
        signed()
            .method("PUT")
            .uri(format!("/api/accounts/{who}/password"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (status, body) = call(
        &router,
        set(
            "bob",
            serde_json::json!({"password": "bob's long passphrase"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // And bob can log in with it.
    let login = |password: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "bob", "password": password}).to_string(),
            ))
            .unwrap()
    };
    assert_eq!(
        call(&router, login("bob's long passphrase")).await.0,
        StatusCode::OK
    );

    // Nobody without an account gets one.
    let (status, body) = call(
        &router,
        set(
            "nobody",
            serde_json::json!({"password": "a long enough passphrase"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // And a password too short to be one is refused.
    let (status, body) = call(
        &router,
        set("bob", serde_json::json!({"password": "short"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

/// Changing your own password needs the one being replaced, so a borrowed
/// session cannot lock its owner out of their own account.
#[tokio::test]
async fn changing_your_own_password_needs_the_current_one() {
    let (_dir, state, _manager, _) = crate::testing::served();
    let auth = std::sync::Arc::clone(&state.auth);
    let tester = auth.account_named("tester").unwrap().expect("the tester");
    auth.set_password(
        &tester.id,
        &tadoru_core::hash_password(&tadoru_core::Secret::new("the first passphrase")).unwrap(),
        None,
        &state::Actor::nobody("test"),
        UnixSeconds::new(100),
    )
    .unwrap();
    let router = crate::testing::router(state, crate::Door::Socket);

    let tester = auth.account_named("tester").unwrap().expect("the tester");
    let change = |body: serde_json::Value| {
        signed()
            .method("PUT")
            .uri(format!("/api/accounts/{}/password", tester.id))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    let (status, body) = call(
        &router,
        change(serde_json::json!({"password": "the second passphrase"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = call(
        &router,
        change(serde_json::json!({
            "password": "the second passphrase",
            "current": "not the first passphrase",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = call(
        &router,
        change(serde_json::json!({
            "password": "the second passphrase",
            "current": "the first passphrase",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

/// A viewer logs out and manages their own tokens. Neither is a configuration
/// change, and a viewer who could not log out would be one who cannot stop
/// being logged in.
#[tokio::test]
async fn a_viewer_can_log_out_and_keep_their_own_tokens() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let auth = std::sync::Arc::clone(&state.auth);

    // A session for the viewer, which is what logging out ends.
    let now = now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = auth.account_named("tester").unwrap().expect("the tester");
    let verifier = tester.verifier.clone().expect("the tester has a password");
    assert!(
        auth.start_session(
            &state::Session {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                account: tester.id.clone(),
                csrf: String::from("the-forgery-token"),
                created_at: UnixSeconds::new(now),
                expires_at: UnixSeconds::new(now + 600),
            },
            &verifier,
        )
        .unwrap()
    );
    let router = crate::testing::router(state, crate::Door::Socket);

    let out = Request::builder()
        .method("DELETE")
        .uri("/api/session")
        .header("cookie", format!("tadoru_session={}", whole.expose()))
        .header("x-csrf-token", "the-forgery-token")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, out).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "a viewer cannot log out: {body}"
    );
    assert!(auth.session(&presented.id).unwrap().is_none());

    let make = signed()
        .method("POST")
        .uri("/api/tokens")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"label":"a dashboard"}"#))
        .unwrap();
    let (status, body) = call(&router, make).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let revoke = signed()
        .method("DELETE")
        .uri(format!("/api/tokens/{id}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, revoke).await.0, StatusCode::NO_CONTENT);
}

/// The query log answers a range, filters by client, and pages. Every role
/// reads it, which is what `viewer` is for.
#[tokio::test]
async fn the_query_log_answers_a_range() {
    let (_dir, router, _) = served();

    let (status, body) = call(&router, get("/api/queries")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2, "{body}");
    // Newest first, which is the order somebody reading a log wants.
    assert_eq!(rows[0]["at"], 2000);
    assert_eq!(rows[0]["name"], "two.example.");
    assert_eq!(rows[0]["source"], "forwarded");
    assert_eq!(rows[0]["kind"], "query");
    assert_eq!(answered["dropped_in_range"], 0);

    // The blocking columns of the blocked row, which the older of the two is. The origin
    // is the word the column holds rather than the number the enum is, and a row nothing
    // blocked leaves it out rather than carrying a word.
    assert_eq!(rows[1]["source"], "blocked");
    assert_eq!(rows[1]["block_origin"], "group");
    assert_eq!(rows[1]["block_group"], "kids");
    // The group of the client is on every row, the unblocked one too.
    assert_eq!(rows[0]["client_group"], "kids", "{body}");
    assert_eq!(rows[1]["client_group"], "kids", "{body}");
    assert!(rows[0]["block_origin"].is_null(), "{body}");

    // The two columns of a cloaked block. `chain` answers as a list of names rather than the
    // JSON text the column holds, so a caller reads it without a second parse. Found by
    // review, which had this route answering a column nothing asserted.
    assert_eq!(rows[1]["block_name"], "tracker.adtech.test.", "{body}");
    assert_eq!(
        rows[1]["chain"],
        serde_json::json!(["one.example.", "tracker.adtech.test."]),
        "{body}"
    );
    assert!(rows[0]["chain"].is_null(), "{body}");

    // The codes answer as a list of numbers, and a row with none as an empty list. An absent
    // field is a row nobody recorded codes for, which is a different thing.
    assert_eq!(
        rows[1]["extended_errors"],
        serde_json::json!([15]),
        "{body}"
    );
    assert_eq!(rows[0]["extended_errors"], serde_json::json!([]), "{body}");

    // The path answers as an object rather than the JSON text that the column holds, and a
    // step of the forwarding mode has no zone. The blocked row holds a text that does not
    // read, and answers no path rather than an error.
    assert_eq!(
        rows[0]["path"],
        serde_json::json!({
            "steps": [
                {"server": "192.0.2.53:53", "protocol": "udp", "name": "two.example.",
                 "qtype": 1, "answer": "timeout", "queries": 1, "elapsed_us": 2000000,
                 "for": "answer"},
                {"server": "192.0.2.54:853", "protocol": "tls", "zone": "example.",
                 "name": "two.example.", "qtype": 1, "answer": "answer", "queries": 2,
                 "elapsed_us": 9000, "for": "chain"}
            ],
            "left_out": 1
        }),
        "{body}"
    );
    assert!(rows[1].get("path").is_none(), "{body}");

    // The transport as its word and the AA bit, and neither on a row of an older build.
    assert_eq!(rows[0]["transport"], "https", "{body}");
    assert_eq!(rows[0]["authoritative"], false, "{body}");
    assert!(rows[1].get("transport").is_none(), "{body}");
    assert!(rows[1].get("authoritative").is_none(), "{body}");

    // A range that holds one of them.
    let (_, body) = call(&router, get("/api/queries?from=1500&to=2500")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");

    // A client that asked nothing.
    let (_, body) = call(&router, get("/api/queries?client=198.51.100.9")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(answered["rows"].as_array().unwrap().is_empty(), "{body}");

    // And a limit.
    let (_, body) = call(&router, get("/api/queries?limit=1")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");
}

/// A range that holds nothing, and a client that is not an address, are
/// refused rather than answered with an empty list.
#[tokio::test]
async fn a_range_that_cannot_be_read_is_refused() {
    let (_dir, router, _) = served();

    let (status, body) = call(&router, get("/api/queries?from=2000&to=1000")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = call(&router, get("/api/queries?client=not-an-address")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// The answer of one read of the query log, as JSON.
async fn page_of(router: &Router, path: &str) -> serde_json::Value {
    let (status, body) = call(router, get(path)).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

/// The names of the rows of one answer, in its order.
fn names_of(page: &serde_json::Value) -> Vec<String> {
    page["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| row["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// Each parameter of the cursor, on the two rows of the test server: ids 1 and 2, at 1000
/// and 2000. Break: a route that drops the ceiling of
/// `before`, or reads `limit` past the reader's bound, fails here.
#[tokio::test]
async fn the_query_log_answers_each_cursor_parameter() {
    let (_dir, router, _) = served();

    let first = page_of(&router, "/api/queries?limit=1").await;
    assert_eq!(first["rows"][0]["id"], 2, "{first}");
    assert_eq!(first["before"], "v1.2000.2.2", "{first}");
    assert_eq!(first["after"], "v1.2", "{first}");
    assert_eq!(first["caught_up"], true, "{first}");
    assert_eq!(first["limit"], 1, "{first}");
    assert_eq!(first["unreadable"], 0, "{first}");

    // The next older page is the last, so it has no `before`.
    let older = page_of(&router, "/api/queries?limit=1&before=v1.2000.2.2").await;
    assert_eq!(names_of(&older), ["one.example."], "{older}");
    assert_eq!(older["rows"][0]["id"], 1, "{older}");
    assert!(older.get("before").is_none(), "{older}");
    // A full last page leaves `before` out too: the reader takes one row past `limit`.
    let whole = page_of(&router, "/api/queries?limit=2").await;
    assert_eq!(names_of(&whole), ["two.example.", "one.example."]);
    assert!(whole.get("before").is_none(), "{whole}");

    // Nothing is newer than the first read, and from the start both rows are.
    let newer = page_of(&router, "/api/queries?after=v1.2").await;
    assert!(names_of(&newer).is_empty(), "{newer}");
    assert!(newer.get("before").is_none(), "{newer}");
    assert_eq!(newer["after"], "v1.2");
    assert_eq!(newer["caught_up"], true);
    let all = page_of(&router, "/api/queries?after=v1.0&limit=1").await;
    assert_eq!(names_of(&all), ["one.example."], "{all}");
    assert_eq!(all["after"], "v1.1");
    assert_eq!(all["caught_up"], false);

    // A cursor past every id of this log is from another log, so the read starts again.
    let other = page_of(&router, "/api/queries?before=v1.9000.77.77").await;
    assert_eq!(names_of(&other), ["two.example.", "one.example."]);
    let other = page_of(&router, "/api/queries?after=v1.77").await;
    // The rows of a newer read are newest first by `at` too.
    assert_eq!(names_of(&other), ["two.example.", "one.example."]);

    // `limit` reads as 1 to 1000, as the reader reads it, and the answer says which.
    for (asked, used) in [("", 1000), ("&limit=0", 1), ("&limit=5000", 1000)] {
        let page = page_of(&router, &format!("/api/queries?from=0{asked}")).await;
        assert_eq!(page["limit"], used, "{asked}: {page}");
    }
}

/// Both cursors in one request, and a cursor that is not one, are 400s that say which.
#[tokio::test]
async fn a_cursor_that_cannot_be_read_is_refused() {
    let (_dir, router, _) = served();
    for (path, kind, says) in [
        (
            "/api/queries?before=v1.2000.2.2&after=v1.2",
            "/problems/bad-request",
            "before or after, not both",
        ),
        (
            "/api/queries?before=v1.2",
            "/problems/bad-cursor",
            "before: ",
        ),
        (
            "/api/queries?before=2000",
            "/problems/bad-cursor",
            "before: ",
        ),
        (
            "/api/queries?after=v1.2000.2.2",
            "/problems/bad-cursor",
            "after: ",
        ),
        ("/api/queries?after=v1.x", "/problems/bad-cursor", "after: "),
        ("/api/queries?after=", "/problems/bad-cursor", "after: "),
    ] {
        let (status, body) = call(&router, get(path)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], kind, "{path}: {body}");
        assert!(
            problem["detail"]
                .as_str()
                .unwrap_or_default()
                .contains(says),
            "{path}: {body}"
        );
    }
}

/// A walk to older rows and a poll of newer ones, through the route, while the writer adds
/// rows: each row comes once, and a late row with an old `at` comes from the poll. Break: a
/// `before` whose ceiling reads larger than it was starts the walk again.
#[tokio::test]
async fn a_walk_older_and_a_poll_newer_give_each_row_once() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a query log");
    let record = |at: i64, name: &str| {
        log.record(query_log::testing::row(query_log::QueryFacts {
            name: (Some(name.to_string()))
                .as_deref()
                .map(query_log::testing::name),
            ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
        }));
    };
    for (at, name) in [
        (3000, "c.example."),
        (1500, "b.example."),
        (2500, "d.example."),
    ] {
        record(at, name);
    }
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 5).await;

    let mut seen = Vec::new();
    let first = page_of(&router, "/api/queries?limit=2").await;
    seen.extend(names_of(&first));
    let after = first["after"].as_str().expect("after").to_string();

    // Written after the first read: one older than every row, one newer.
    record(500, "late.example.");
    record(4000, "new.example.");
    wait_for_rows(&router, 7).await;

    // A bound on the pages, so a walk that never ends fails rather than hangs.
    // A `before` read answers the `after` of the first page of its walk, though rows came
    // since, and says that more wait past it. The poll keeps its own `after`.
    let second = page_of(
        &router,
        &format!(
            "/api/queries?limit=2&before={}",
            first["before"].as_str().expect("before")
        ),
    )
    .await;
    assert_eq!(second["after"], first["after"], "{second}");
    assert_eq!(second["caught_up"], false, "{second}");

    let mut before = first["before"].as_str().map(String::from);
    let mut pages = 0;
    while let Some(cursor) = before {
        pages += 1;
        assert!(pages <= 10, "the walk does not end: {seen:?}");
        let page = page_of(&router, &format!("/api/queries?limit=2&before={cursor}")).await;
        seen.extend(names_of(&page));
        before = page["before"].as_str().map(String::from);
    }
    assert_eq!(
        seen,
        [
            "c.example.",
            "d.example.",
            "two.example.",
            "b.example.",
            "one.example."
        ]
    );

    let mut after = after;
    let mut polled = Vec::new();
    for _ in 0..10 {
        let page = page_of(&router, &format!("/api/queries?limit=1&after={after}")).await;
        polled.extend(names_of(&page));
        after = page["after"].as_str().expect("after").to_string();
        if page["caught_up"] == true {
            break;
        }
    }
    assert_eq!(polled, ["late.example.", "new.example."]);
    drop(writer);
}

/// The sort through the route: a walk of `before` cursors slowest first gives each row once
/// in that order, ties newest first, and fastest first the other way round. The same `after`
/// gives the same rows under two orders, each in its own. A cursor of another order is
/// refused. Break: a route that reads `filtered` and drops the order, or a `before` that loses
/// its words.
#[tokio::test]
async fn the_sort_walks_each_row_once_in_its_order() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
    let log = state.query_log.clone().expect("a query log");
    let record = |at: i64, elapsed_us: u64, name: &str| {
        log.record(query_log::testing::row(query_log::QueryFacts {
            name: (Some(name.to_string()))
                .as_deref()
                .map(query_log::testing::name),
            elapsed: std::time::Duration::from_micros(elapsed_us),
            ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
        }));
    };
    // The two rows of the test server took 0 µs, at 1000 and 2000.
    for (at, elapsed_us, name) in [(3000, 50, "c."), (1500, 900, "b."), (2500, 50, "d.")] {
        record(at, elapsed_us, name);
    }
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 5).await;

    let walk = |order: &'static str| {
        let router = router.clone();
        async move {
            let base = format!("/api/queries?limit=2&sort=duration&order={order}");
            let mut page = page_of(&router, &base).await;
            assert_eq!(page["sort"], "duration", "{page}");
            assert_eq!(page["order"], order, "{page}");
            let mut seen = names_of(&page);
            for _ in 0..10 {
                let Some(before) = page["before"].as_str().map(String::from) else {
                    return (seen, page["after"].as_str().expect("after").to_string());
                };
                assert!(
                    before.starts_with(&format!("v2.duration.{order}.")),
                    "{before}"
                );
                page = page_of(&router, &format!("{base}&before={before}")).await;
                seen.extend(names_of(&page));
            }
            panic!("the walk does not end: {seen:?}");
        }
    };
    let (slowest, after) = walk("desc").await;
    assert_eq!(slowest, ["b.", "c.", "d.", "two.example.", "one.example."]);
    let (fastest, _) = walk("asc").await;
    assert_eq!(fastest, ["one.example.", "two.example.", "d.", "c.", "b."]);

    // Rows written since come with `after` under any order, each in its own.
    record(500, 10, "late.");
    record(4000, 70, "new.");
    wait_for_rows(&router, 7).await;
    let newer = page_of(
        &router,
        &format!("/api/queries?sort=duration&after={after}"),
    )
    .await;
    assert_eq!(names_of(&newer), ["new.", "late."], "{newer}");
    let newer = page_of(&router, &format!("/api/queries?order=asc&after={after}")).await;
    assert_eq!(names_of(&newer), ["late.", "new."], "{newer}");
    assert_eq!(newer["sort"], "time", "{newer}");
    assert_eq!(newer["order"], "asc", "{newer}");

    // Newest first, the answer names the order of before the sort, and its cursor is `v1`.
    let first = page_of(&router, "/api/queries?limit=1").await;
    assert_eq!(
        (&first["sort"], &first["order"]),
        (&"time".into(), &"desc".into())
    );
    let v1 = first["before"].as_str().expect("before").to_string();
    assert!(v1.starts_with("v1."), "{v1}");
    let sorted = page_of(&router, "/api/queries?limit=1&sort=duration").await;
    let v2 = sorted["before"].as_str().expect("before").to_string();
    for (path, says) in [
        (
            format!("/api/queries?sort=duration&before={v1}"),
            "of another sort",
        ),
        (format!("/api/queries?before={v2}"), "of another sort"),
        (
            format!("/api/queries?sort=duration&order=asc&before={v2}"),
            "of another sort",
        ),
        (String::from("/api/queries?sort=took"), "sort: \"took\""),
        (String::from("/api/queries?order=up"), "order: \"up\""),
    ] {
        let (status, body) = call(&router, get(&path)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(says), "{path}: {body}");
    }
    // The same `v2` reads with its own words: after `b.`, the slowest, comes `new.`.
    let next = page_of(
        &router,
        &format!("/api/queries?limit=1&sort=duration&before={v2}"),
    )
    .await;
    assert_eq!(names_of(&next), ["new."], "{next}");

    // No credential reads no order.
    let bare = Request::builder()
        .uri("/api/queries?sort=duration")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
    drop(writer);
}

/// With `to` left out, a row of the current second comes in the first read and a later one in
/// the poll. A default `to` of the start of this second, or of now, left both out, and the
/// poll moved past them for good. Break: `to` of `now_seconds() * 1000` again.
#[tokio::test]
async fn rows_of_the_current_second_come_with_no_to() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let log = state.query_log.clone().expect("a query log");
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let record = |at: i64, name: &str| {
        log.record(query_log::testing::row(query_log::QueryFacts {
            name: (Some(name.to_string()))
                .as_deref()
                .map(query_log::testing::name),
            ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
        }));
    };
    // Now, and two seconds on: a clock of the read that is a second behind still misses one.
    record(now, "now.example.");
    record(now + 2_000, "soon.example.");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 4).await;

    let first = page_of(&router, "/api/queries").await;
    assert_eq!(
        names_of(&first),
        [
            "soon.example.",
            "now.example.",
            "two.example.",
            "one.example."
        ],
        "{first}"
    );
    record(now + 2_001, "later.example.");
    wait_for_rows(&router, 5).await;
    let after = first["after"].as_str().expect("after");
    let poll = page_of(&router, &format!("/api/queries?after={after}")).await;
    assert_eq!(names_of(&poll), ["later.example."], "{poll}");
    assert_eq!(poll["caught_up"], true, "{poll}");
    drop(writer);
}

/// `transport` of a row is one of the words of `QueryTransport`, and the word of each transport
/// is the label that the rows hold. `From` has no catch-all, so every transport has a word.
/// Break: rename a word of the schema, and it differs from the label.
#[test]
fn the_words_of_a_transport_are_the_labels_the_rows_hold() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let field = &document["components"]["schemas"]["Query"]["properties"]["transport"];
    assert!(
        field
            .to_string()
            .contains("#/components/schemas/QueryTransport"),
        "{field}"
    );
    let transports = [
        tadoru_core::Transport::Udp,
        tadoru_core::Transport::Tcp,
        tadoru_core::Transport::Tls,
        tadoru_core::Transport::Https,
        tadoru_core::Transport::Quic,
        tadoru_core::Transport::Http3,
    ];
    let labels: Vec<&str> = transports.map(tadoru_core::Transport::label).to_vec();
    // The three enums of a transport of the answers: of a row of the query log, of an attempt
    // of the DNS client, and of an entry of the catalog of forwarders. Each writes `h3` for
    // HTTP/3, the word of the rows and the metrics, and not `http3`, which
    // `rename_all` makes of the variant. Break: leave out the `rename` of one.
    for schema in ["QueryTransport", "DnsClientTransport", "ForwarderTransport"] {
        let words = &document["components"]["schemas"][schema]["enum"];
        assert_eq!(*words, serde_json::json!(labels), "{schema}");
    }
    for transport in transports {
        let label = transport.label();
        assert_eq!(
            serde_json::to_value(QueryTransport::from(transport)).unwrap(),
            label
        );
        assert_eq!(
            serde_json::to_value(crate::dns_client::DnsClientTransport::from(transport)).unwrap(),
            label
        );
        assert_eq!(
            serde_json::to_value(crate::forwarder_catalog::ForwarderTransport::from(
                transport
            ))
            .unwrap(),
            label
        );
    }
}

/// The parameters of the query log are optional query parameters in the OpenAPI
/// document. A handler that takes a `Result` of its query lost the `in` of them once, and the
/// document then listed them as required path parameters. Found by review.
#[test]
fn the_parameters_of_the_query_log_are_optional_query_parameters() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .clone();
    let names: Vec<&str> = parameters
        .iter()
        .filter_map(|parameter| parameter["name"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "from",
            "to",
            "client",
            "name",
            "subtree",
            "name_contains",
            "qtype",
            "rcode",
            "failure",
            "source",
            "policy",
            "group",
            "client_name",
            "limit",
            "sort",
            "order",
            "before",
            "after"
        ]
    );
    // `sort` and `order` are closed words, in the parameters and in the answer.
    for (name, schema) in [("sort", "QuerySort"), ("order", "QueryOrder")] {
        let reference = format!("#/components/schemas/{schema}");
        let parameter = parameters
            .iter()
            .find(|parameter| parameter["name"] == name);
        assert_eq!(parameter.unwrap()["schema"]["$ref"], reference.as_str());
        let field = &document["components"]["schemas"]["Queries"]["properties"][name];
        assert_eq!(field["$ref"], reference.as_str(), "{field}");
    }
    for parameter in &parameters {
        assert_eq!(parameter["in"], "query", "{parameter}");
        assert_ne!(parameter["required"], true, "{parameter}");
    }
}

/// Each filter of the query log on the two rows of the test server: a blocked query for
/// `one.example.` at 1000 and a forwarded one for `two.example.` at 2000, both type A, NOERROR,
/// `applied`, from `kids-tablet` of the group `kids`. The matching of each column is the test
/// of `state`; this one holds the wiring.
#[tokio::test]
async fn the_query_log_reads_each_filter() {
    let (_dir, router, _) = served();
    for (query, want) in [
        ("name=TWO.Example", &["two.example."][..]),
        (
            "name=example&subtree=true",
            &["two.example.", "one.example."],
        ),
        ("name=example", &[]),
        ("name_contains=EXAMPLE", &["two.example.", "one.example."]),
        ("name_contains=two", &["two.example."]),
        ("name_contains=e.ex", &["one.example."]),
        ("name_contains=ample.", &["two.example.", "one.example."]),
        ("name_contains=zzz", &[]),
        (
            "name=example&subtree=true&name_contains=on",
            &["one.example."],
        ),
        ("qtype=A,AAAA", &["two.example.", "one.example."]),
        ("qtype=28", &[]),
        ("rcode=NOERROR", &["two.example.", "one.example."]),
        ("rcode=SERVFAIL,REFUSED", &[]),
        ("failure=true", &[]),
        ("failure=false", &["two.example.", "one.example."]),
        ("source=blocked", &["one.example."]),
        ("source=cache,forwarded", &["two.example."]),
        ("policy=applied", &["two.example.", "one.example."]),
        ("policy=bypassed,group-off", &[]),
        ("group=kids", &["two.example.", "one.example."]),
        ("group=adults", &[]),
        (
            "client_name=kids-tablet&source=forwarded",
            &["two.example."],
        ),
        ("client_name=laptop", &[]),
        ("client=192.0.2.7&name=one.example.", &["one.example."]),
    ] {
        let page = page_of(&router, &format!("/api/queries?{query}")).await;
        assert_eq!(names_of(&page), want, "{query}");
    }

    // A value that does not read is a 400 that names the words of the filter.
    for (query, says) in [
        ("source=cached", "cache, stale, synthesized"),
        ("rcode=SERVFAILED", "by number, from 0 to 4095"),
        ("subtree=true", "subtree goes with name"),
        ("name=.&subtree=true", "the root with subtree=true"),
        ("failure=maybe", "true or false"),
        (
            "qtype=1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
            "16 values at most",
        ),
    ] {
        let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert!(body.contains(says), "{query}: {body}");
    }

    // The closed words are enums of the document, written with commas.
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .clone();
    let source = parameters
        .iter()
        .find(|parameter| parameter["name"] == "source")
        .unwrap();
    assert_eq!(source["style"], "form", "{source}");
    assert_eq!(source["explode"], false, "{source}");
    assert_eq!(
        source["schema"]["items"]["$ref"], "#/components/schemas/QuerySource",
        "{source}"
    );
    let subtree = parameters
        .iter()
        .find(|parameter| parameter["name"] == "subtree")
        .unwrap();
    assert_eq!(subtree["schema"]["type"], "boolean", "{subtree}");
    let contains = parameters
        .iter()
        .find(|parameter| parameter["name"] == "name_contains")
        .unwrap();
    assert_eq!(contains["schema"]["type"], "string", "{contains}");
    assert_eq!(contains["schema"]["maxLength"], 255, "{contains}");
    assert_eq!(contains["schema"]["minLength"], 1, "{contains}");
    // The open lists are arrays of text, written with commas too.
    for name in ["qtype", "rcode"] {
        let list = parameters
            .iter()
            .find(|parameter| parameter["name"] == name)
            .unwrap();
        assert_eq!(list["style"], "form", "{list}");
        assert_eq!(list["explode"], false, "{list}");
        assert_eq!(list["schema"]["items"]["type"], "string", "{list}");
    }
}

/// A query that does not read, such as `before` sent twice, is a problem document.
#[tokio::test]
async fn a_query_that_does_not_read_is_a_problem() {
    let (_dir, router, _) = served();
    for path in [
        "/api/queries?before=v1.2000.2.2&before=v1.1000.1.2",
        "/api/queries?limit=many",
    ] {
        let response = router.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json",
            "{path}"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/bad-request", "{path}");
    }
}

/// A viewer reads the log, and a stranger does not.
#[tokio::test]
async fn the_query_log_needs_credentials_and_any_role() {
    let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);

    assert_eq!(call(&router, get("/api/queries")).await.0, StatusCode::OK);

    let bare = Request::builder()
        .uri("/api/queries")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
}

/// With no query log, the endpoint says so rather than answering an empty
/// list. An empty answer and a log that is not running are different things.
#[tokio::test]
async fn no_query_log_is_not_an_empty_log() {
    let (_dir, mut state, _manager, _) = crate::testing::served();
    state.queries = None;
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, get("/api/queries")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

/// How long a test of the query log routes waits for a signal. Only a hung test meets it.
pub(super) const LOG_OUTER: std::time::Duration = std::time::Duration::from_secs(60);

/// A query log started the way the server starts it, in a state root of its own, put in
/// place of the one the test server holds. The writer is the caller's to keep.
pub(super) fn with_started_log(
    state: &mut ApiState,
    state_root: &std::path::Path,
) -> query_log::Telemetry {
    let telemetry = query_log::TelemetryStore::start(state_root, query_log::Retention::default());
    telemetry.store.reload(
        query_log::Retention::default(),
        query_log::Privacy::STORE_ALL,
    );
    state.queries = Some(std::sync::Arc::new(telemetry.store.clone()));
    state.query_log = Some(telemetry.log.clone());
    telemetry
}

/// Wait until the log has left `Opening`, and say where it is.
pub(super) async fn settled(store: &query_log::TelemetryStore) -> query_log::Lifecycle {
    let began = std::time::Instant::now();
    while store.lifecycle() == query_log::Lifecycle::Opening && began.elapsed() < LOG_OUTER {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    store.lifecycle()
}

/// A redaction of the names, as the console sends it.
fn redaction() -> Request<Body> {
    signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"name"}"#))
        .unwrap()
}

/// The status and the `type` of what each route of the query log answers.
async fn log_answers(router: &Router) -> Vec<(StatusCode, String)> {
    let mut answers = Vec::new();
    for request in [
        get("/api/queries"),
        redaction(),
        get("/api/stats/hourly"),
        get("/api/stats/top?kind=domains"),
        get("/api/stats/latency"),
    ] {
        let (status, body) = call(router, request).await;
        let kind = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default()["type"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        answers.push((status, kind));
    }
    answers
}

/// While the query log opens its database, each of its routes answers 503
/// `query-log-starting` and does not wait for the open: the gate still holds it when they
/// answer. Break: a route that answers the error of the
/// store as `storage`, and 500.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_query_log_routes_answer_starting_while_the_log_opens() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let gate =
        query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
    let telemetry = with_started_log(&mut state, root.path());
    assert!(gate.reached(LOG_OUTER));
    let router = crate::testing::router(state, crate::Door::Socket);

    for (status, kind) in log_answers(&router).await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(kind, "/problems/query-log-starting");
    }
    assert_eq!(telemetry.store.lifecycle(), query_log::Lifecycle::Opening);
    gate.release();
    drop((telemetry, writer));
}

/// The refusals of `name_contains` and where they come among the others: the parse of the
/// query first, then a log that is not running (503), then the range, then the filters, and
/// a log that still opens after them (503). Break: check the filters before the store, and
/// the absent log answers 400.
#[cfg(debug_assertions)]
#[tokio::test]
async fn name_contains_is_refused_in_its_place() {
    let (_dir, router, _) = served();
    let long = format!("name_contains={}", "a".repeat(256));
    for (query, says) in [
        ("name_contains=", "name_contains takes part of a name"),
        (long.as_str(), "name_contains takes 255 characters at most"),
        ("name_contains=m%C3%BCnchen", "holds letters outside ASCII"),
        (
            "name_contains=a%20b",
            "holds a space or a control character",
        ),
        ("name_contains=a+b", "holds a space or a control character"),
        (
            "name_contains=a&name_contains=b",
            "each parameter of the query log comes once",
        ),
        ("from=2&to=1&name_contains=", "is after 1"),
    ] {
        let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/bad-request", "{query}: {body}");
        assert!(
            refused["detail"].as_str().unwrap().contains(says),
            "{query}: {body}"
        );
    }

    // No log running: 503 comes before the filter is read.
    let (_dir, mut state, _, _) = crate::testing::served();
    state.queries = None;
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, get("/api/queries?name_contains=")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["type"], "/problems/unavailable", "{body}");

    // A log that still opens: the filter is read first, so its 400 comes, and a good
    // filter gets the 503 of the open.
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let gate =
        query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
    let telemetry = with_started_log(&mut state, root.path());
    assert!(gate.reached(LOG_OUTER));
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    for (query, status, kind) in [
        (
            "name_contains=",
            StatusCode::BAD_REQUEST,
            "/problems/bad-request",
        ),
        (
            "name_contains=ads",
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/query-log-starting",
        ),
    ] {
        let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(answered, status, "{query}: {body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], kind, "{query}: {body}");
    }
    // With both places held, the 429 comes before the 503 of the open, and a filter that
    // does not read still gets its 400.
    let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
        std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap()
    });
    for (query, status, kind) in [
        (
            "name_contains=ads",
            StatusCode::TOO_MANY_REQUESTS,
            "/problems/busy",
        ),
        (
            "name_contains=",
            StatusCode::BAD_REQUEST,
            "/problems/bad-request",
        ),
        (
            "qtype=AAAA",
            StatusCode::TOO_MANY_REQUESTS,
            "/problems/busy",
        ),
        (
            "qtype=AAAAA",
            StatusCode::BAD_REQUEST,
            "/problems/bad-request",
        ),
        // A read that takes no place does not wait for one: no filter. A `name` alone takes
        // one now, since no index holds the name.
        (
            "",
            StatusCode::SERVICE_UNAVAILABLE,
            "/problems/query-log-starting",
        ),
        (
            "name=ads.example",
            StatusCode::TOO_MANY_REQUESTS,
            "/problems/busy",
        ),
    ] {
        let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
        assert_eq!(answered, status, "{query}: {body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], kind, "{query}: {body}");
    }
    drop(held);
    gate.release();
    drop((telemetry, writer));
}

/// Which reads of `GET /api/queries` take a place, by the table of `Filter::scans`. With
/// both places held, each read that scans waits `SCANNING_WAIT` and answers 429 `busy` with
/// `Retry-After: 1`. Each read that takes no place answers 200 meanwhile: nothing frees a
/// place, so it took none and waited for none. No index holds a name or a client, so `name`
/// alone and `client` alone take a place too. Breaks: give `qtype` no place, judge `client`
/// alone by an index that is gone, judge a
/// `before` as the first page or an `after` by its filter alone, read `from`
/// or `to` as no range, or refuse at once, and a row fails.
#[tokio::test]
async fn which_reads_take_a_place() {
    let (_dir, state, _, _) = crate::testing::served();
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
        std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap()
    });
    let scans = [
        "name=two.example",
        "client=192.0.2.10",
        "client=192.0.2.10&order=asc",
        "qtype=AAAA",
        "rcode=SERVFAIL",
        "failure=true",
        "source=blocked",
        "policy=bypassed",
        "group=kids",
        "client_name=laptop",
        "name_contains=two",
        "name=example&subtree=true",
        "name=two.example&client=192.0.2.10",
        "client=192.0.2.10&qtype=A",
        "sort=duration",
        "sort=duration&client=192.0.2.10",
        "sort=duration&order=asc&name=two.example",
        "after=v1.0&qtype=AAAA",
        "after=v1.0&name=absent.example",
        "after=v1.0&client=198.51.100.1",
        "after=v1.0&from=1",
        "after=v1.0&to=5",
        "after=v1.1099511627776&rcode=SERVFAIL",
        // A `before` with a ceiling below every row, made by hand, one far above them, and one
        // as a walk makes it. Each takes a place, whatever its filter.
        "before=v1.9223372036854775807.9223372036854775807.0",
        "before=v1.2000.2.9223372036854775807",
        "before=v1.2000.2.2&client=192.0.2.10",
    ];
    let waiting: Vec<_> = scans
        .iter()
        .map(|query| {
            let router = router.clone();
            let request = get(&format!("/api/queries?{query}"));
            tokio::spawn(async move {
                let started = tokio::time::Instant::now();
                let response = router.oneshot(request).await.unwrap();
                (response, started.elapsed())
            })
        })
        .collect();
    for query in [
        "",
        "from=1500&to=2500",
        "after=v1.0",
        "after=v1.0&from=0",
        "after=v1.1099511627776",
        "after=v1.0&sort=duration&order=asc",
    ] {
        let path = format!("/api/queries?{query}");
        tokio::time::timeout(LOG_OUTER, page_of(&router, &path))
            .await
            .expect("a read with no place answers at once");
    }
    for (query, waiting) in scans.iter().zip(waiting) {
        let (response, waited) = tokio::time::timeout(LOG_OUTER, waiting)
            .await
            .expect("each read answers within its wait")
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{query}");
        assert!(waited >= crate::SCANNING_WAIT, "{query}: {waited:?}");
        assert_eq!(response.headers()[header::RETRY_AFTER], "1", "{query}");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let refused: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(refused["type"], "/problems/busy", "{query}");
        assert_eq!(
            refused["detail"],
            "2 reads of the query log that its indexes do not answer alone run at once, and \
                 this read got no place within 1 second. Try again in a second",
            "{query}"
        );
    }
    drop(held);
    assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
}

/// Counts, on this thread, the lines of the route that say a read waits for a place. A test
/// on the runtime of one thread sees each such line of its handlers, written as the read
/// joins the queue of the places.
fn waits_seen() -> (
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    tracing::subscriber::DefaultGuard,
) {
    use tracing_subscriber::layer::SubscriberExt as _;
    struct Waits(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    struct Message(bool);
    impl tracing::field::Visit for Message {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0 |= field.name() == "message"
                && format!("{value:?}") == "a read of the query log waits for a place";
        }
    }
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Waits {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut message = Message(false);
            event.record(&mut message);
            if message.0 {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
    // The second dispatcher of `capture`, so a callsite met first on another thread is
    // still asked.
    drop(crate::testing::capture());
    let seen = std::sync::Arc::default();
    let subscriber = tracing_subscriber::registry().with(Waits(std::sync::Arc::clone(&seen)));
    (seen, tracing::subscriber::set_default(subscriber))
}

/// Wait until `seen` reaches `count`, up to `LOG_OUTER`.
async fn reached(seen: &std::sync::atomic::AtomicUsize, count: usize) {
    let deadline = tokio::time::Instant::now() + LOG_OUTER;
    while seen.load(std::sync::atomic::Ordering::SeqCst) < count {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{count} reads never waited"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// The reads that wait for a place get one in the order that they came, as places are freed one
/// at a time: an older waiter, then a page, then the count of new rows of the same filter. Each
/// is in the queue before a place is freed, and two places held by the test between them show
/// the order. A read that gave up left the queue and took no place, and every place comes back.
/// Breaks: refuse at once where no place is free, and the older read answers 429. Give `qtype`
/// no place, as an earlier change did, and the first read answers 200.
#[tokio::test]
async fn a_read_waits_its_turn_for_a_place() {
    let (waits, _seen) = waits_seen();
    let (_dir, state, _, _) = crate::testing::served();
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    let one = std::sync::Arc::clone(&scanning)
        .try_acquire_owned()
        .unwrap();
    let two = std::sync::Arc::clone(&scanning)
        .try_acquire_owned()
        .unwrap();

    let gave_up = call(&router, get("/api/queries?qtype=AAAA"));
    let (status, _) = tokio::time::timeout(LOG_OUTER, gave_up)
        .await
        .expect("the read answers within its wait");
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(waits.load(std::sync::atomic::Ordering::SeqCst), 1);

    let read = |path: &'static str| {
        let router = router.clone();
        tokio::spawn(async move { call(&router, get(path)).await.0 })
    };
    // A place of the test, in the queue: polled once, it waits.
    let queued = || Box::pin(std::sync::Arc::clone(&scanning).acquire_owned());
    let zero = std::time::Duration::ZERO;
    let older = read("/api/queries?rcode=SERVFAIL");
    reached(&waits, 2).await;
    let mut between = queued();
    let polled = tokio::time::timeout(zero, between.as_mut()).await;
    assert!(polled.is_err(), "a place was free");
    let page = read("/api/queries?qtype=AAAA&limit=1");
    reached(&waits, 3).await;
    let mut last = queued();
    let polled = tokio::time::timeout(zero, last.as_mut()).await;
    assert!(polled.is_err(), "a place was free");
    let count = read("/api/queries?qtype=AAAA&after=v1.0");
    reached(&waits, 4).await;

    drop(one);
    let between = tokio::time::timeout(LOG_OUTER, between)
        .await
        .expect("the older read ends, and its place comes to the test")
        .unwrap();
    assert_eq!(older.await.unwrap(), StatusCode::OK);
    assert!(
        !page.is_finished(),
        "the page went before the place of the test"
    );
    drop(between);
    let last = tokio::time::timeout(LOG_OUTER, last)
        .await
        .expect("the page ends, and its place comes to the test")
        .unwrap();
    assert_eq!(page.await.unwrap(), StatusCode::OK);
    assert!(
        !count.is_finished(),
        "the count went before the place of the test"
    );
    drop(last);
    let counted = tokio::time::timeout(LOG_OUTER, count).await;
    assert_eq!(counted.expect("the count answers").unwrap(), StatusCode::OK);
    assert_eq!(scanning.available_permits(), 1);
    drop(two);
    assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
}

/// Two reads that scan hold both places while they read, on real readers that wait at the gate
/// of the reader: one with a filter that once took no place, and one with `name_contains`. A
/// third waits and is refused. A caller that goes away keeps its place until its read ends: the
/// blocking read is not stopped. Breaks: drop the place before the read, and a place is free
/// while the gate holds; give `qtype` no place, and the third read answers.
#[cfg(debug_assertions)]
#[tokio::test]
async fn reads_hold_their_places_while_they_read() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let telemetry = with_started_log(&mut state, root.path());
    assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
    let scanning = std::sync::Arc::clone(&state.scanning);
    let router = crate::testing::router(state, crate::Door::Socket);
    let gate = std::sync::Arc::new(
        query_log::gate::Gate::hold(root.path(), query_log::gate::Point::Reader).unwrap(),
    );

    let read = |path: &'static str| {
        let router = router.clone();
        tokio::spawn(async move { call(&router, get(path)).await })
    };
    let typed = read("/api/queries?qtype=AAAA");
    let named = read("/api/queries?name_contains=ads");
    // The wait of the gate blocks, so it runs off the thread that runs the handlers.
    let reached = tokio::task::spawn_blocking({
        let gate = std::sync::Arc::clone(&gate);
        move || gate.reached(LOG_OUTER)
    });
    assert!(reached.await.unwrap(), "no read reached the gate");
    let deadline = tokio::time::Instant::now() + LOG_OUTER;
    while scanning.available_permits() > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a read took no place"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let third = call(&router, get("/api/queries?rcode=SERVFAIL"));
    let (status, body) = tokio::time::timeout(LOG_OUTER, third)
        .await
        .expect("the third read answers within its wait");
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

    typed.abort();
    assert!(typed.await.unwrap_err().is_cancelled());
    assert_eq!(scanning.available_permits(), 0);

    // The last holder of the gate lets both reads go on.
    drop(gate);
    let (status, body) = tokio::time::timeout(LOG_OUTER, named)
        .await
        .expect("the read answers")
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let deadline = tokio::time::Instant::now() + LOG_OUTER;
    while scanning.available_permits() < crate::SCANNING_AT_ONCE {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the place never came back"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop((telemetry, writer));
}

/// A redaction asked while the log opens clears nothing: the rows of the start keep their
/// names once it is open. Break: a route that waits on the queue, which answers after the
/// open and clears the names.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_redaction_while_the_log_opens_clears_nothing() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let gate =
        query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
    let telemetry = with_started_log(&mut state, root.path());
    assert!(gate.reached(LOG_OUTER));
    for at in [1_000, 2_000] {
        telemetry
            .log
            .record(query_log::testing::row(query_log::QueryFacts {
                name: Some(query_log::testing::name("www.example.com.")),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
    }
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, redaction()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["type"], "/problems/query-log-starting", "{body}");
    gate.release();
    assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
    wait_for_rows(&router, 2).await;
    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert!(
        rows.iter().all(|row| row["name"] == "www.example.com."),
        "{body}"
    );
    drop((telemetry, writer));
}

/// A redaction with too little room for what it can write answers 507 `no-room`, with both
/// figures in its detail and no path of a file, and clears nothing. With room, the
/// same redaction clears. Break: answer the refusal through `Problem::query_log`, and the
/// status is 500.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_redaction_without_room_answers_no_room() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let telemetry = with_started_log(&mut state, root.path());
    assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
    telemetry
        .log
        .record(query_log::testing::row(query_log::QueryFacts {
            name: Some(query_log::testing::name("www.example.com.")),
            ..query_log::testing::facts(1_000, 1, 0, query_log::Source::Forwarded)
        }));
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 1).await;
    {
        let _room =
            query_log::gate::Room::report(root.path(), query_log::gate::Reported::Free(1)).unwrap();
        let (status, body) = call(&router, redaction()).await;
        assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/no-room", "{body}");
        let detail = refused["detail"].as_str().unwrap();
        assert!(detail.contains("where 1 are free"), "{detail}");
        assert!(detail.contains("Nothing was cleared"), "{detail}");
        assert!(
            !detail.contains(&root.path().display().to_string()),
            "{detail}"
        );
        assert_eq!(
            telemetry.store.carrying(query_log::Column::Name).unwrap(),
            1
        );
    }
    let (status, body) = call(&router, redaction()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    drop((telemetry, writer));
}

/// A redaction of `client` before the log has read the privacy settings answers 503
/// `privacy-not-read`, and the row of an earlier run keeps its client; after the first reload
/// the same redaction clears that row. The document declares the type on the 503 of the
/// route. Breaks: answer the refusal through `Problem::query_log`, and the status is 500.
/// Leave out both checks of the store, and the first redaction clears the row. Leave the type
/// out of the declaration, and the document does not name it.
#[tokio::test]
async fn a_redaction_of_clients_before_the_privacy_settings_answers_privacy_not_read() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    // A row with a client from an earlier run, which the next run finds waiting.
    {
        let earlier =
            query_log::TelemetryStore::open(root.path(), query_log::Retention::default()).unwrap();
        earlier.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        earlier
            .log
            .record(query_log::testing::row(query_log::QueryFacts {
                client: Some(std::net::IpAddr::from([192, 0, 2, 1])),
                ..query_log::testing::facts(1_000, 1, 0, query_log::Source::Forwarded)
            }));
        let began = std::time::Instant::now();
        while earlier.store.carrying(query_log::Column::Client).unwrap() < 1 {
            assert!(began.elapsed() < LOG_OUTER, "the row was never written");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    let telemetry = query_log::TelemetryStore::start(root.path(), query_log::Retention::default());
    state.queries = Some(std::sync::Arc::new(telemetry.store.clone()));
    state.query_log = Some(telemetry.log.clone());
    assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
    let router = crate::testing::router(state, crate::Door::Socket);
    let clients = || {
        signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"client"}"#))
            .unwrap()
    };

    let (status, body) = call(&router, clients()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["type"], "/problems/privacy-not-read", "{body}");
    let detail = refused["detail"].as_str().unwrap();
    assert!(detail.contains("Nothing was cleared"), "{detail}");
    assert!(detail.contains("report this"), "{detail}");
    assert_eq!(
        telemetry.store.carrying(query_log::Column::Client).unwrap(),
        1
    );

    telemetry.store.reload(
        query_log::Retention::default(),
        query_log::Privacy::STORE_ALL,
    );
    let (status, body) = call(&router, clients()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cleared: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cleared["rows"], 1, "{body}");

    let (_, body) = call(&router, get("/api/openapi.json")).await;
    let document: serde_json::Value = serde_json::from_str(&body).unwrap();
    let declared =
        document["paths"]["/api/queries/redact"]["post"]["responses"]["503"]["description"]
            .as_str()
            .unwrap_or_default();
    assert!(declared.contains("`privacy-not-read`"), "{declared}");
    drop((telemetry, writer));
}

/// After an open that failed, each route of the query log answers the 503 of a log that is
/// not running, and not a 500. The control is the same routes on a log that opened. Break:
/// `Off` answered as `storage`, and 500.
#[tokio::test]
async fn the_query_log_routes_answer_unavailable_after_a_failed_open() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let opened = crate::testing::router(state.clone(), crate::Door::Socket);
    for (status, _) in log_answers(&opened).await {
        assert_eq!(status, StatusCode::OK);
    }

    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join(query_log::FILE),
        b"not a database, not at all",
    )
    .unwrap();
    let telemetry = with_started_log(&mut state, root.path());
    assert_eq!(
        settled(&telemetry.store).await,
        query_log::Lifecycle::Failed
    );
    let router = crate::testing::router(state, crate::Door::Socket);
    for (status, kind) in log_answers(&router).await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(kind, "/problems/unavailable");
    }
    drop((telemetry, writer));
}

/// Turning the names off while the log opens still says that the log may carry them, with
/// no count: the count is not known, which is not zero. Break: `Starting` counted as zero,
/// and the row is missing.
#[cfg(debug_assertions)]
#[tokio::test]
async fn turning_names_off_while_the_log_opens_reports_an_unknown_count() {
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let root = tempfile::tempdir().unwrap();
    let gate =
        query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
    let telemetry = with_started_log(&mut state, root.path());
    assert!(gate.reached(LOG_OUTER));
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let still = applied["still_stored"].as_array().expect("a list");
    assert_eq!(still.len(), 1, "{body}");
    assert_eq!(still[0]["column"], "name");
    assert!(still[0].get("rows").is_none(), "{body}");
    gate.release();
    drop((telemetry, writer));
}

/// Turning a privacy setting off says how many rows still carry the value, and
/// how to clear them. The setting alone does not erase the past.
#[tokio::test]
async fn turning_a_setting_off_says_what_is_still_there() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let still = applied["still_stored"].as_array().expect("a list");
    assert_eq!(still.len(), 1, "{body}");
    assert_eq!(still[0]["column"], "name");
    assert_eq!(still[0]["rows"], 2);
    assert!(
        still[0]["clear_with"]
            .as_str()
            .unwrap_or_default()
            .contains("redact"),
        "{body}"
    );

    // A change that turns nothing off says nothing.
    let (_, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(applied.get("still_stored").is_none(), "{body}");
    drop(writer);
}

/// A redaction clears the column in the rows already written, keeps the rows,
/// and says how many changed.
#[tokio::test]
async fn a_redaction_clears_the_old_rows() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    let ask = |body: &str| {
        signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    let (status, body) = call(&router, ask(r#"{"column":"name"}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let done: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(done["column"], "name");
    assert_eq!(done["rows"], 2);
    assert_eq!(done["still_carried"], 0);

    // The rows are still there, without the name, and the client is untouched:
    // the two are separate decisions.
    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2, "{body}");
    assert!(rows.iter().all(|row| row.get("name").is_none()), "{body}");
    assert!(
        rows.iter().all(|row| row["client"] == "192.0.2.7"),
        "{body}"
    );
    assert!(
        rows.iter().all(|row| row["client_name"] == "kids-tablet"),
        "{body}"
    );
    assert!(rows.iter().all(|row| row["via"] == "10.0.0.5"), "{body}");
    drop(writer);
}

/// An operator clears a column, because the log is theirs to manage. Asking for the
/// client clears the address and the client name, which are one fact in two columns.
#[tokio::test]
async fn an_operator_can_clear_the_client_column() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    let request = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"client"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let done: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(done["column"], "client");
    assert_eq!(done["rows"], 2);

    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.get("client").is_none()), "{body}");
    // Both columns of the one fact, because a row that kept `kids-tablet` still says
    // which machine asked.
    assert!(rows.iter().all(|row| row.get("via").is_none()), "{body}");
    assert!(
        rows.iter().all(|row| row.get("client_name").is_none()),
        "{body}"
    );
    assert!(
        rows.iter().all(|row| row.get("client_group").is_none()),
        "{body}"
    );
    // The name is a separate decision and it is still there.
    assert!(rows.iter().all(|row| row["name"].is_string()), "{body}");
    drop(writer);
}

/// The upstream of a forwarded row comes back in its `Query`, and `name` covers it: turning
/// names off counts a row that holds an upstream alone as still carrying a name, and the
/// redaction of `name` clears it. Breaks: leave the upstream out of `carrying`, and the count
/// is 2. Leave it out of the redaction, and the row keeps it.
#[tokio::test]
async fn the_upstream_comes_back_and_the_name_covers_it() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    // A third row with an upstream and no name, which only the upstream makes a row that
    // carries a name.
    state
        .query_log
        .as_ref()
        .expect("a query log")
        .record(query_log::testing::row(query_log::QueryFacts {
            upstream: Some(query_log::testing::upstream("192.0.2.54:53")),
            ..query_log::testing::facts(3_000, 1, 0, query_log::Source::Forwarded)
        }));
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 3).await;

    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    let upstream_of = |name: &str| {
        rows.iter()
            .find(|row| row["name"] == name)
            .and_then(|row| row.get("upstream").cloned())
    };
    assert_eq!(
        upstream_of("two.example."),
        Some(serde_json::json!("192.0.2.53:53"))
    );
    assert_eq!(upstream_of("one.example."), None, "{body}");

    let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let still = applied["still_stored"].as_array().expect("a list");
    assert_eq!(still[0]["column"], "name");
    assert_eq!(still[0]["rows"], 3, "{body}");

    let redact = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"name"}"#))
        .unwrap();
    let (status, body) = call(&router, redact).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 3, "{body}");
    assert!(
        rows.iter().all(|row| row.get("upstream").is_none()),
        "{body}"
    );
    drop(writer);
}

/// Keeping is the default: turning a setting off says what is still there and
/// changes nothing about the rows.
#[tokio::test]
async fn keeping_is_what_happens_without_a_redaction() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;

    call(&router, patch(r#"{"store_names":false}"#)).await;

    let (_, body) = call(&router, get("/api/queries")).await;
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = answered["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2, "{body}");
    assert!(
        rows.iter().all(|row| row["name"].is_string()),
        "turning the setting off erased the past: {body}"
    );
    drop(writer);
}

/// An hour counted with `store_names` off holds blocks and no names, so the list of the most
/// blocked says `exact: false` and puts those blocks in `other`. The hour comes after
/// `names_since`, so `names_missing` says it too.
#[tokio::test]
async fn top_blocked_is_not_exact_after_an_hour_counted_with_names_off() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let store = state.queries.clone().expect("a query log");
    let log = state.query_log.clone().expect("a writer");
    let router = crate::testing::router(state, crate::Door::Socket);
    wait_for_rows(&router, 2).await;
    // The hour of the fixture is folded with its names, as the writer's own pass does.
    {
        let (store, log) = (store.clone(), log.clone());
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();
    }

    call(&router, patch(r#"{"store_names":false}"#)).await;
    // A new hour, after the hour of the fixture.
    log.record(query_log::testing::row(query_log::testing::facts(
        3_600_000 + 1,
        1,
        0,
        query_log::Source::Blocked,
    )));
    tokio::task::spawn_blocking(move || store.fold_now(&log))
        .await
        .unwrap()
        .unwrap();

    let (status, body) = call(&router, get("/api/stats/top-blocked")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(blocked["exact"], false, "{body}");
    assert_eq!(
        blocked["names"],
        serde_json::json!([
            {"key": "one.example.", "blocked": 1},
            {"key": "other", "blocked": 1}
        ]),
        "{body}"
    );
    assert_eq!(blocked["names_missing"], true, "{body}");
    drop(writer);
}

/// A column this build does not know is refused, and a viewer cannot clear
/// anything.
#[tokio::test]
async fn a_redaction_is_checked_and_needs_a_role_that_writes() {
    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Socket);

    let request = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"qtype"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    drop(writer);

    let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let request = signed()
        .method("POST")
        .uri("/api/queries/redact")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"column":"name"}"#))
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    drop(writer);
}

/// A body that is not an object of settings is refused before anything is
/// submitted.
#[tokio::test]
async fn a_body_that_is_not_settings_is_refused() {
    let (_dir, router, manager) = served();
    for body in [
        "[1,2,3]",
        "{}",
        "not json at all",
        r#"{"forwarders":{"a":1}}"#,
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{body} was accepted: {answer}"
        );
    }
    assert_eq!(manager.generations().current().unwrap(), Some(1));
}

/// The text of `server.toml` in the revision that runs.
fn server_text(manager: &config::ConfigManager) -> String {
    let revision = manager.generations().current().unwrap().unwrap();
    String::from_utf8_lossy(&manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0)
        .into_owned()
}

/// `null` takes a setting out of `server.toml`, a key of `[zones]` too, and puts back the
/// commented line of the default file where the setting was, with the prose above it. The read
/// then gives the default, and the header of `[zones]` stays. A second `null` finds nothing to
/// take out and spends no revision. A setting with no default, `root_hints`, goes, and the
/// read gives `null`: the default file documents it in prose alone, so no line comes back.
#[tokio::test]
async fn a_null_puts_the_default_back_with_its_commented_line() {
    let (_dir, router, manager) = served();
    let shipped = server_text(&manager);
    let set = r#"{"max_retries": 4, "zones.retry": 60, "root_hints": ["192.0.2.53"]}"#;
    let (status, body) = call(&router, patch(set)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let unset = r#"{"max_retries": null, "zones.retry": null, "root_hints": null}"#;
    let (status, body) = call(&router, patch(unset)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let revision = manager.generations().current().unwrap();
    let text = server_text(&manager);
    assert_eq!(text, shipped.replace("\n# [zones]\n", "\n[zones]\n"));
    assert!(
        text.contains("#: Between 0 and 10.\n\n# max_retries = 2\n"),
        "{text}"
    );
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["max_retries"], 2, "{body}");
    assert_eq!(read["zones"]["retry"], 900, "{body}");
    assert!(read["root_hints"].is_null(), "{body}");
    let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(manager.generations().current().unwrap(), revision);
}

/// A `null` beside comments that do not read as TOML once the `#` is off takes the setting
/// out and keeps both comments, and the read gives the default. The comments of a valid file
/// that a `PUT` took, `# max_retries = =` and `# max_retries.a = 1`, panicked the edit of this
/// `PATCH` in `toml_edit` 0.23.10, and the answer was a 500 (`config::toml_text`).
#[tokio::test]
async fn a_null_beside_comments_that_do_not_read_puts_the_default_back() {
    let (_dir, router, manager) = served();
    let comments = "# max_retries = =\n# max_retries.a = 1\n";
    put_server(&router, &format!("max_retries = 3\n{comments}")).await;
    let held = manager.generations().current().unwrap().unwrap();
    let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(server_text(&manager), comments);
    assert_eq!(manager.generations().current().unwrap(), Some(held + 1));
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["max_retries"], 2, "{body}");
}

/// A `null` and a value in one body are one revision, and a refusal of either leaves both
/// undone. A `null` of a key that `server.toml` cannot hold is the 422 of an unknown key, a
/// `null` of `zones` is a 422 whether the file holds it or not, and a `null`
/// inside an array is a 400 that names it.
#[tokio::test]
async fn a_null_and_a_value_are_one_revision() {
    let (_dir, router, manager) = served();
    let (status, body) = call(&router, patch(r#"{"minimum_ttl": 60}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let before = manager.generations().current().unwrap();
    let held = server_text(&manager);
    for (body, refused) in [
        (
            r#"{"max_retries": 99, "minimum_ttl": null}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"max_retries": 4, "nosuch": null}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"forwarders": ["192.0.2.1", null]}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(status, refused, "{body}: {answer}");
    }
    let (_, answer) = call(&router, patch(r#"{"forwarders": ["192.0.2.1", null]}"#)).await;
    assert!(answer.contains("holds null"), "{answer}");
    // A table of the file is refused whole, also where the file does not hold it.
    let (status, answer) = call(&router, patch(r#"{"zones": null}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.contains("is a table"), "{answer}");
    let (_, answer) = call(&router, patch(r#"{"nosuch": null}"#)).await;
    let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["setting"], "nosuch", "{answer}");
    assert!(answer.contains("unknown field"), "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), before);
    let (status, body) = call(&router, patch(r#"{"max_retries": 4, "minimum_ttl": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
    let revision = manager.generations().current().unwrap();
    assert_eq!(applied["revision"].as_u64(), revision, "{body}");
    let text = server_text(&manager);
    // Both changes in the one revision after the one that held `minimum_ttl = 60`.
    assert_eq!(
        text,
        held.replace("\nminimum_ttl = 60\n", "\n# minimum_ttl = 0\n")
            .replace("\n# max_retries = 2\n", "\nmax_retries = 4\n")
    );
}

/// A `PUT` of `server.toml` with this text, which must apply.
async fn put_server(router: &Router, text: &str) {
    let request = signed()
        .method("PUT")
        .uri("/api/server")
        .header("content-type", "text/plain")
        .body(Body::from(text.to_string()))
        .unwrap();
    let (status, body) = call(router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A list of forwards replaces the `[[forward]]` blocks of `server.toml`. The list that the
/// read gave, with each default filled in, keeps the bytes and spends no revision. A new list
/// writes blocks with `suffix` first and no line for a key at its default, keeps the comment
/// above each block by place as the count stays and shrinks, and reads back as sent. With a
/// scalar, it is one revision. An empty list and `null` take every block out.
#[tokio::test]
async fn a_list_of_forwards_replaces_the_blocks() {
    let (_dir, router, manager) = served();
    let text = "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"a.lan\"\n# in a\n\
                    to = [\"192.0.2.1\"]\n\n# second\n[[forward]]\nsuffix = \"b.lan\"\n\
                    to = [\"192.0.2.2\"] # in b\n";
    put_server(&router, text).await;
    let held = server_text(&manager);
    let revision = manager.generations().current().unwrap();
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["forward"][0]["dnssec"], "validate", "{body}");
    let same = serde_json::json!({ "forward": read["forward"] }).to_string();
    let (status, answer) = call(&router, patch(&same)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), revision);

    let two = r#"{"forward": [{"to": ["192.0.2.3"], "dnssec": "validate", "suffix": "c.lan"},
                                  {"suffix": "d.lan", "to": ["192.0.2.4"], "dnssec": "insecure"}]}"#;
    let (status, answer) = call(&router, patch(two)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        server_text(&manager),
        "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.3\"]\n\n\
             # second\n[[forward]]\nsuffix = \"d.lan\"\nto = [\"192.0.2.4\"]\ndnssec = \"insecure\"\n"
    );
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["forward"][0]["suffix"], "c.lan.", "{body}");
    assert_eq!(read["forward"][1]["dnssec"], "insecure", "{body}");

    let one = r#"{"max_retries": 5, "forward": [{"suffix": "e.lan", "to": ["192.0.2.5"]}]}"#;
    let before = manager.generations().current().unwrap().unwrap();
    let (status, answer) = call(&router, patch(one)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
    assert_eq!(
        server_text(&manager),
        "max_retries = 5\n\n# first\n[[forward]]\nsuffix = \"e.lan\"\nto = [\"192.0.2.5\"]\n"
    );
    for empty in [r#"{"forward": []}"#, r#"{"forward": null}"#] {
        let (status, answer) = call(&router, patch(one)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let (status, answer) = call(&router, patch(empty)).await;
        assert_eq!(status, StatusCode::OK, "{empty}: {answer}");
        let text = server_text(&manager);
        assert_eq!(text, "max_retries = 5\n\n# first\n", "{empty}");
    }
}

/// A list of negative trust anchors that the read gave goes back as no change, though the read
/// spells `until` in UTC as a string and the file wrote it as a TOML date. A new `until` more
/// than 7 days ahead is a 422, and the file stays.
#[tokio::test]
async fn a_list_of_anchors_read_back_is_no_change() {
    let (_dir, router, manager) = served();
    let ahead = |days: u64| {
        let at = std::time::SystemTime::now() + std::time::Duration::from_secs(days * 86_400);
        file_io::moment::to_datetime(at).to_string()
    };
    let text = format!(
        "[[negative_trust_anchor]]\nsuffix = \"broken.example\"\nuntil = {}\n",
        ahead(1)
    );
    put_server(&router, &text).await;
    let held = server_text(&manager);
    let revision = manager.generations().current().unwrap();
    let (_, body) = call(&router, get("/api/server")).await;
    let read: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        read["negative_trust_anchor"][0]["suffix"], "broken.example.",
        "{body}"
    );
    let same = serde_json::json!({ "negative_trust_anchor": read["negative_trust_anchor"] });
    let (status, answer) = call(&router, patch(&same.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), revision);
    let far = serde_json::json!({ "negative_trust_anchor":
            [{"suffix": "broken.example", "until": ahead(8)}] });
    let (status, answer) = call(&router, patch(&far.to_string())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.contains("7 days"), "{answer}");
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), revision);
}

/// A list of objects is refused where the file cannot take it, and refused whole: an unknown
/// key of an entry is a 422 that names `forward`, a nested object and a list that mixes objects
/// with values are a 400, 33 forwards are a 422, and a list of objects for `rebind_allow` is a
/// 400. A bad entry beside a scalar leaves both undone, and no revision is spent.
#[tokio::test]
async fn a_bad_list_of_forwards_is_refused_whole() {
    let (_dir, router, manager) = served();
    let held = server_text(&manager);
    let before = manager.generations().current().unwrap();
    let many: Vec<serde_json::Value> = (0..33)
        .map(|at| serde_json::json!({"suffix": format!("s{at}.lan"), "to": ["192.0.2.1"]}))
        .collect();
    let many = serde_json::json!({ "forward": many }).to_string();
    for (body, refused) in [
        (
            r#"{"max_retries": 5, "forward": [{"suffix": "a.lan", "to": ["192.0.2.1"], "nosuch": 1}]}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, 3]}"#,
            StatusCode::BAD_REQUEST,
        ),
        (many.as_str(), StatusCode::UNPROCESSABLE_ENTITY),
        (
            r#"{"rebind_allow": [{"suffix": "a.lan"}]}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(status, refused, "{body}: {answer}");
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            assert!(answer.contains("forward"), "{answer}");
        }
    }
    let (_, answer) = call(&router, patch(r#"{"rebind_allow": [{"a": 1}]}"#)).await;
    assert!(answer.contains("takes no tables"), "{answer}");
    // A key of an entry is named by its place, and a null inside its list says so.
    for (body, said) in [
        (
            r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, {"suffix": "b.lan", "to": ["192.0.2.1", null]}]}"#,
            "forward[1].to holds null in its list",
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
            "forward[0].to was sent as a value this body cannot carry",
        ),
        (
            r#"{"forward": [{"suffix": "a.lan", "to": [18446744073709551615]}]}"#,
            "forward[0].to was sent as a value this body cannot carry",
        ),
    ] {
        let (status, answer) = call(&router, patch(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(answer.contains(said), "{body}: {answer}");
    }
    assert_eq!(server_text(&manager), held);
    assert_eq!(manager.generations().current().unwrap(), before);
}

mod client_keys;
