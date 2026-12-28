//! The tests of `PUT /api/blocking/sources/{id}/list`, through the router of the API door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::Duration;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

use super::hooks;
use crate::list_upload::check::{Step, hooks as check_hooks};
use crate::list_upload::identity::{Asked, ListText, identity_of};
use crate::list_upload::testing::{Server, call, get, other_door, revise, server, server_as};

/// A file where source `b` reads the place of an upload of `a`.
const B_SHARES: &str = "min_rules = 1\n[[source]]\nid = \"b\"\npath = \"blocklists/a.txt\"\n";

const TWO: &str = "ads.example.com\ntracker.example.net\n";

/// A `PUT` of `body` as the list of source `id`, with `query` and the headers `extra`.
fn put(id: &str, query: &str, extra: &[(&str, &str)], body: impl Into<Body>) -> Request<Body> {
    let mut request = Request::builder()
        .method("PUT")
        .uri(format!("/api/blocking/sources/{id}/list{query}"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    request.body(body.into()).unwrap()
}

fn current(server: &Server) -> u64 {
    (server.manager.generations().current().unwrap().unwrap()).value()
}

fn text_at(server: &Server, revision: u64, path: &str) -> Option<String> {
    server
        .manager
        .file_of(Revision::new(revision), Path::new(path))
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

/// The counts of [`TWO`], as the reader makes them.
fn two_names() -> serde_json::Value {
    serde_json::json!({
        "lines": 2, "candidates": 2, "duplicates": 0, "ignored": 0, "unsupported": 0,
        "invalid": 0, "cancelled": 0, "cancels_unmatched": 0,
        "unread": {"modifier": 0, "regex": 0, "wildcard": 0, "leading_dot": 0, "cosmetic": 0,
                   "url": 0, "other": 0}
    })
}

async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), wait)
        .await
        .expect("waited 30 seconds")
}

/// The keyless command id of the upload of `body` to source `id` against `base`.
fn unkeyed_id(id: &str, body: &str, base: u64) -> config::CommandId {
    let asked = Asked {
        source: blocklist::SourceId::new(id).unwrap(),
        action: None,
        accept: None,
    };
    let identity = identity_of(&asked, &ListText::new(String::from(body)));
    config::command_id("api", &identity, Revision::new(base))
}

/// Run the runtime until `ready` holds, by a bounded number of turns.
async fn until(ready: impl Fn() -> bool) {
    for _ in 0..5000 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(ready(), "the state the test waits for never came");
}

/// A new source: one revision with the file and the source, the whole answer, and the pass that
/// follows serves its names.
#[tokio::test]
async fn a_new_source_is_one_revision_and_the_pass_serves_its_names() {
    let server = server("min_rules = 1\n", &[]);
    let base = current(&server);
    let (status, body) = call(&server.router, put("ours", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let command = body["command"].as_str().unwrap().to_owned();
    assert!(command.starts_with("api:"), "{body}");
    assert_eq!(
        body,
        serde_json::json!({
            "revision": base + 1, "command": command, "source": "ours", "created": true,
            "counts": two_names()
        })
    );
    assert_eq!(current(&server), base + 1);
    assert_eq!(
        text_at(&server, base + 1, "blocklists/ours.txt").as_deref(),
        Some(TWO)
    );
    assert_eq!(
        text_at(&server, base + 1, "blocking.toml").as_deref(),
        Some("min_rules = 1\n\n[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n")
    );
    let id = blocklist::SourceId::new("ours").unwrap();
    within(server.refresher.one(&id, None)).await;
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(rows[0]["state"], "ok", "{rows}");
    assert_eq!(rows[0]["serving"]["rules"], 2, "{rows}");
    assert_eq!(rows[0]["uploaded"], true, "{rows}");
}

/// A body that declares 16 MiB, never sends a byte, and says whether anything polled it.
struct Unread(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl hyper::body::Body for Unread {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        std::task::Poll::Pending
    }
}

/// A request of 16 MiB declared whose body is never read, and the flag that says whether it was.
fn unread_upload(
    token: Option<&str>,
) -> (Request<Body>, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let polled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut request = Request::builder()
        .method("PUT")
        .uri("/api/blocking/sources/ours/list")
        .header("content-length", super::UPLOAD_BODY);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request
        .body(Body::new(Unread(std::sync::Arc::clone(&polled))))
        .unwrap();
    (request, polled)
}

/// The role before the body: no credential is `401`, a viewer `403`, and the server's own uid on
/// the socket with no credential `401`, because the route takes no socket. None of them polls the
/// body of 16 MiB that it declares, none takes the place of the large bodies, and none writes.
#[tokio::test]
async fn the_role_is_refused_before_a_byte_of_the_body_is_read() {
    let server = server_as(Role::Viewer, "", &[]);
    let base = current(&server);
    let (anonymous, polled) = unread_upload(None);
    let (status, body) = within(call(&server.router, anonymous)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
    let (viewer, polled) = unread_upload(Some(crate::testing::TOKEN));
    let (status, body) = within(call(&server.router, viewer)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
    let socket = crate::testing::router(server.state.clone(), crate::Door::Socket);
    for uid in [998, 0] {
        let (mut local, polled) = unread_upload(None);
        local
            .extensions_mut()
            .insert(crate::Local { uid, pid: None });
        let (status, body) = within(call(&socket, local)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "uid {uid}: {body}");
        assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
    }
    assert_eq!(current(&server), base);
    assert!(server.state.bodies.large_free());
}

/// A body that sends its parts and ends, with no length declared.
struct Streamed(std::collections::VecDeque<axum::body::Bytes>);

impl hyper::body::Body for Streamed {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(
            self.0
                .pop_front()
                .map(|part| Ok(hyper::body::Frame::data(part))),
        )
    }
}

/// `text` as a body of four parts with no declared length, or as one with its length.
fn body_of(text: &str, streamed: bool) -> (Body, Option<usize>) {
    if !streamed {
        return (Body::from(text.to_owned()), Some(text.len()));
    }
    let quarter = text.len() / 4 + 1;
    let parts = text
        .as_bytes()
        .chunks(quarter)
        .map(|part| axum::body::Bytes::from(part.to_vec()))
        .collect();
    (Body::new(Streamed(parts)), None)
}

/// Two names, then comment lines up to `size` bytes in all.
fn padded(size: usize) -> String {
    let mut padded = String::from(TWO);
    while size - padded.len() >= 200 {
        padded.push_str(&format!("#{}\n", "x".repeat(98)));
    }
    let left = size - padded.len();
    padded.push_str(&format!("#{}\n", "x".repeat(left - 2)));
    assert_eq!(padded.len(), size);
    padded
}

/// The body is up to one list file, exactly: 16 MiB lands, and one byte more is `413`, with a
/// declared length and streamed alike, and the place of the large bodies is free after each.
#[tokio::test]
async fn a_list_of_sixteen_mebibytes_lands_and_one_byte_more_is_413() {
    assert_eq!(super::UPLOAD_BODY, 16 * 1024 * 1024);
    let server = server("min_rules = 1\nmax_source_bytes = 33554432\n", &[]);
    let at = padded(super::UPLOAD_BODY);
    let past = format!("{at}#");
    for streamed in [false, true] {
        let before = current(&server);
        let (body, length) = body_of(&past, streamed);
        let mut request = put("big", "", &[], body);
        if let Some(length) = length {
            request
                .headers_mut()
                .insert("content-length", length.into());
        }
        let (status, answer) = call(&server.router, request).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{answer}");
        assert_eq!(answer["type"], "/problems/body-too-large");
        assert_eq!(current(&server), before);
        assert!(server.state.bodies.large_free());
    }
    for streamed in [false, true] {
        let (body, length) = body_of(&at, streamed);
        let mut request = put(
            "big",
            if streamed { "" } else { "?action=block" },
            &[],
            body,
        );
        if let Some(length) = length {
            request
                .headers_mut()
                .insert("content-length", length.into());
        }
        let (status, answer) = call(&server.router, request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(server.state.bodies.large_free());
    }
    let running = current(&server);
    assert_eq!(
        text_at(&server, running, "blocklists/big.txt").map(|held| held.len()),
        Some(super::UPLOAD_BODY)
    );
}

/// The checks before the identity: an id that is not one is `404`, a query this route does not
/// take is `400`, and a body that is not UTF-8 is `400 unreadable-body`. Nothing is recorded,
/// with a key too, so the same key with a good request lands.
#[tokio::test]
async fn the_checks_before_the_identity_record_nothing() {
    let server = server("min_rules = 1\n", &[]);
    let base = current(&server);
    let key = [("idempotency-key", "early")];
    let (status, body) = call(&server.router, put("Not-An-Id", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = call(&server.router, put("ours", "?accept=00", &key, TWO)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = call(
        &server.router,
        put(
            "ours",
            "",
            &key,
            axum::body::Bytes::from_static(b"a.example\n\xff\n"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["type"], "/problems/unreadable-body");
    assert_eq!(current(&server), base);
    assert!(server.state.bodies.large_free());
    let (status, body) = call(&server.router, put("ours", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["created"], true, "{body}");
}

/// Each refusal of the route is its whole document, and with a key it is recorded, so a retry
/// gets `409 already-refused` with the same words.
#[tokio::test]
async fn each_refusal_is_its_document_and_a_key_keeps_it() {
    let server = server(
        &format!(
            "min_rules = 3\n[[source]]\nid = \"web\"\nurl = \"https://lists.example/web.txt\"\n\n{}",
            B_SHARES.trim_start_matches("min_rules = 1\n")
        ),
        &[],
    );
    let cases: [(&str, &str, StatusCode, &str); 3] = [
        (
            "web",
            TWO,
            StatusCode::CONFLICT,
            "/problems/source-not-uploaded",
        ),
        ("a", TWO, StatusCode::CONFLICT, "/problems/list-shared"),
        (
            "fresh",
            TWO,
            StatusCode::UNPROCESSABLE_ENTITY,
            "/problems/list-unusable",
        ),
    ];
    let base = current(&server);
    for (at, (id, body, status, kind)) in cases.iter().enumerate() {
        let key = format!("refused-{at}");
        let headers = [("idempotency-key", key.as_str())];
        let (got, answer) = call(&server.router, put(id, "", &headers, *body)).await;
        assert_eq!(got, *status, "{id}: {answer}");
        assert_eq!(answer["type"], *kind, "{id}: {answer}");
        let (again, repeat) = call(&server.router, put(id, "", &headers, *body)).await;
        assert_eq!(again, StatusCode::CONFLICT, "{id}: {repeat}");
        assert_eq!(
            repeat["type"], "/problems/already-refused",
            "{id}: {repeat}"
        );
        assert_eq!(repeat["detail"], answer["detail"], "{id}");
        // The repeat keeps the words alone, so it names no other source.
        assert!(repeat.get("source").is_none(), "{id}: {repeat}");
    }
    let (_, shared) = call(&server.router, put("a", "", &[], TWO)).await;
    assert_eq!(
        shared,
        serde_json::json!({
            "type": "/problems/list-shared",
            "title": "Another source reads this list",
            "status": 409,
            "detail": "source b reads blocklists/a.txt too, and an upload never changes the list \
                       of another source. Upload it under another id, or change path of source b \
                       first",
            "file": "blocklists/a.txt",
            "source": "b",
        })
    );
    let (_, unusable) = call(&server.router, put("fresh", "", &[], TWO)).await;
    assert_eq!(unusable["gate"], "too_few", "{unusable}");
    assert_eq!(unusable["rules"], 2, "{unusable}");
    assert_eq!(unusable["floor"], 3, "{unusable}");
    assert_eq!(current(&server), base);
}

/// A 65th source is the `422` of the applier, before the list is read.
#[tokio::test]
async fn a_sixty_fifth_source_is_refused() {
    let text: String = (0..64)
        .map(|at| format!("[[source]]\nid = \"u{at}\"\nurl = \"https://lists.example/{at}\"\n"))
        .collect();
    let server = server(&text, &[]);
    let (status, body) = call(&server.router, put("one-more", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["type"], "/problems/invalid-configuration", "{body}");
    assert_eq!(
        body["detail"],
        "names 65 sources, and this server carries 64"
    );
}

/// The same text with no key changes nothing and answers `unchanged`. With a key it is a revision
/// of its own, with the full answer.
#[tokio::test]
async fn the_same_text_with_no_key_is_unchanged_and_with_a_key_a_revision() {
    let server = server("min_rules = 1\n", &[]);
    let (status, first) = call(&server.router, put("ours", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let running = current(&server);
    let (status, same) = call(&server.router, put("ours", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::OK, "{same}");
    assert_eq!(
        same,
        serde_json::json!({
            "revision": running, "source": "ours", "counts": two_names(), "unchanged": true
        })
    );
    assert_eq!(current(&server), running);
    let key = [("idempotency-key", "again")];
    let (status, keyed) = call(&server.router, put("ours", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::OK, "{keyed}");
    assert_eq!(keyed["revision"], running + 1, "{keyed}");
    assert_eq!(keyed["created"], false, "{keyed}");
    assert!(keyed.get("unchanged").is_none(), "{keyed}");
}

/// A keyed retry gets its first answer after the change landed, after another change, after the
/// source went, after a change of its action, and after the prune of the generation of the
/// upload: `revision` and `command` of the first try, with `repeat: true`.
#[tokio::test]
async fn a_keyed_retry_gets_its_first_answer_whatever_runs_now() {
    let server = server("min_rules = 1\n", &[]);
    let key = [("idempotency-key", "first")];
    let (status, first) = call(&server.router, put("ours", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let repeat = serde_json::json!({
        "revision": first["revision"], "command": first["command"], "source": "ours",
        "repeat": true
    });
    let retry = || put("ours", "", &key, TWO);
    let (_, again) = call(&server.router, retry()).await;
    assert_eq!(again, repeat);
    // Another change, then the source goes, then it comes back as an allow source.
    revise(
        &server.manager,
        "test:other",
        "min_rules = 2\n[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        &[],
    );
    let (_, again) = call(&server.router, retry()).await;
    assert_eq!(again, repeat);
    revise(&server.manager, "test:gone", "min_rules = 1\n", &[]);
    let (_, again) = call(&server.router, retry()).await;
    assert_eq!(again, repeat);
    let (status, allow) = call(&server.router, put("ours", "?action=allow", &[], TWO)).await;
    assert_eq!(status, StatusCode::OK, "{allow}");
    let (_, again) = call(&server.router, retry()).await;
    assert_eq!(again, repeat);
    // Enough revisions that the generation of the upload is pruned.
    for at in 0..12 {
        revise(
            &server.manager,
            &format!("test:prune-{at}"),
            &format!("min_rules = {}\n", at + 3),
            &[],
        );
    }
    let first_revision = first["revision"].as_u64().unwrap();
    assert!(
        !server
            .manager
            .generations()
            .directory(Revision::new(first_revision))
            .exists(),
        "the generation of the upload was pruned"
    );
    let (_, again) = call(&server.router, retry()).await;
    assert_eq!(again, repeat);
}

/// A keyed retry after a restart: a manager opened again over the same roots answers the key with
/// the first `revision` and `command`, from the ledger, which a restart keeps.
#[tokio::test]
async fn the_ledger_of_a_manager_opened_again_answers_the_key() {
    let server = server("min_rules = 1\n", &[]);
    let key = [("idempotency-key", "restart")];
    let (status, first) = call(&server.router, put("ours", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let Server {
        _dir: dir,
        state,
        manager,
        router,
        refresher,
        passing,
    } = server;
    drop((state, manager, router, refresher, passing));
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    let reopened = std::sync::Arc::new(config::ConfigManager::open(&roots).unwrap());
    let id = config::CommandId::new(first["command"].as_str().unwrap()).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    match crate::list_upload::landing::repeat(
        &reopened,
        Some(config::Command {
            id,
            origin: config::ChangeOrigin::Filesystem,
            authority: config::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Adopt,
        }),
        deadline,
        crate::list_upload::landing::Act::Upload,
        crate::Problem::in_full,
    )
    .await
    {
        Some(Ok(crate::list_upload::landing::Landed::Repeat(repeated))) => {
            assert_eq!(
                serde_json::json!(repeated.first().revision),
                first["revision"]
            );
            assert_eq!(
                serde_json::json!(repeated.first().id.to_string()),
                first["command"]
            );
        }
        other => panic!("the repeat of the key, and not {other:?}"),
    }
}

/// A change between the read and the command: the `409` of the upload, and nothing of it lands.
#[tokio::test]
async fn a_change_between_the_read_and_the_command_is_409() {
    let server = server("min_rules = 1\n", &[]);
    let pause = hooks::pause_after_snapshot("moved");
    let router = server.router.clone();
    let upload = tokio::spawn(async move { call(&router, put("moved", "", &[], TWO)).await });
    within(pause.reached.notified()).await;
    revise(&server.manager, "test:between", "min_rules = 2\n", &[]);
    let landed = current(&server);
    pause.resume.notify_one();
    let (status, body) = within(upload).await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/stale-revision", "{body}");
    assert_eq!(current(&server), landed);
}

/// A keyed try of the same upload that lands while this one checks: this one answers the repeat,
/// with the first `revision` and `command`, and lands nothing.
#[tokio::test]
async fn a_keyed_try_that_lands_between_the_look_and_the_submit_is_a_repeat() {
    let server = server("min_rules = 1\n", &[]);
    let key = [("idempotency-key", "race")];
    let pause = hooks::pause_after_snapshot("race");
    let router = server.router.clone();
    let late = tokio::spawn(async move { call(&router, put("race", "", &key, TWO)).await });
    within(pause.reached.notified()).await;
    let (status, first) = call(&other_door(&server), put("race", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let landed = current(&server);
    pause.resume.notify_one();
    let (status, body) = within(late).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!({
            "revision": first["revision"], "command": first["command"], "source": "race",
            "repeat": true
        })
    );
    assert_eq!(current(&server), landed);
}

/// The same race where this try refuses: its snapshot has another source at the place, which a
/// change takes out before the first try lands. The record of the refusal finds the key landed,
/// and the answer is the repeat.
#[tokio::test]
async fn a_keyed_try_that_lands_between_the_look_and_the_refusal_is_a_repeat() {
    let server = server(B_SHARES, &[]);
    let key = [("idempotency-key", "race-refused")];
    let pause = hooks::pause_after_snapshot("a");
    let router = server.router.clone();
    let late = tokio::spawn(async move { call(&router, put("a", "", &key, TWO)).await });
    within(pause.reached.notified()).await;
    revise(&server.manager, "test:unshare", "min_rules = 1\n", &[]);
    let (status, first) = call(&other_door(&server), put("a", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let landed = current(&server);
    pause.resume.notify_one();
    let (status, body) = within(late).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["repeat"], true, "{body}");
    assert_eq!(body["revision"], first["revision"], "{body}");
    assert_eq!(body["command"], first["command"], "{body}");
    assert_eq!(current(&server), landed);
}

/// With no key, an equal upload against the same base that lands first: this one is the `409` of a
/// moved base, never `unchanged`.
#[tokio::test]
async fn an_equal_upload_with_no_key_that_lands_first_is_409() {
    let server = server("min_rules = 1\n", &[]);
    let pause = hooks::pause_after_snapshot("equal");
    let router = server.router.clone();
    let late = tokio::spawn(async move { call(&router, put("equal", "", &[], TWO)).await });
    within(pause.reached.notified()).await;
    let (status, first) = call(&other_door(&server), put("equal", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let landed = current(&server);
    pause.resume.notify_one();
    let (status, body) = within(late).await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/stale-revision", "{body}");
    assert_eq!(current(&server), landed);
}

/// A base that moves while a refusal waits is the `409` of the upload, with a key and without,
/// and not the refusal of the old snapshot.
#[tokio::test]
async fn a_base_that_moves_during_a_refusal_is_409() {
    for key in [None, Some("moving-refusal")] {
        let server = server(B_SHARES, &[]);
        let headers: Vec<(&str, &str)> = key
            .map(|key| ("idempotency-key", key))
            .into_iter()
            .collect();
        let pause = hooks::pause_after_snapshot("a");
        let router = server.router.clone();
        let late = tokio::spawn(async move { call(&router, put("a", "", &headers, TWO)).await });
        within(pause.reached.notified()).await;
        revise(
            &server.manager,
            "test:moving",
            &format!("min_refresh_minutes = 61\n{B_SHARES}"),
            &[],
        );
        let landed = current(&server);
        pause.resume.notify_one();
        let (status, body) = within(late).await.unwrap();
        assert_eq!(status, StatusCode::CONFLICT, "{key:?}: {body}");
        assert_eq!(body["type"], "/problems/stale-revision", "{key:?}: {body}");
        assert_eq!(current(&server), landed);
    }
}

/// One deadline from the head of the request, before the proof of the caller: a proof held and a
/// body that comes late use the time of the upload together, and past it the answer is
/// `503 out-of-time` with nothing submitted. The control: the same body with no hold lands.
#[tokio::test]
async fn the_deadline_counts_from_the_head_before_the_proof() {
    let server = server("min_rules = 1\n", &[]);
    let _shortened = hooks::shorten("slow", Duration::from_millis(1500));
    let pause = hooks::pause_proof("/blocking/sources/slow/list");
    let router = server.router.clone();
    let slow = tokio::spawn(async move { call(&router, put("slow", "", &[], TWO)).await });
    within(pause.reached.notified()).await;
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let base = current(&server);
    pause.resume.notify_one();
    let (status, body) = within(slow).await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/out-of-time", "{body}");
    assert_eq!(current(&server), base);
    assert!(server.state.bodies.large_free());
    // The control, under another id with the deadline of a change: the same proof held as long
    // lands.
    let pause = hooks::pause_proof("/blocking/sources/control/list");
    let router = server.router.clone();
    let control = tokio::spawn(async move { call(&router, put("control", "", &[], TWO)).await });
    within(pause.reached.notified()).await;
    tokio::time::sleep(Duration::from_millis(1600)).await;
    pause.resume.notify_one();
    let (status, body) = within(control).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A second large body while the first holds the one place: an upload and the import of a zone
/// each answer `503 busy`. The first lands once let go.
#[tokio::test]
async fn a_second_large_body_during_an_upload_is_busy() {
    let server = server("min_rules = 1\n", &[]);
    let (heard, release) = check_hooks::hold("first", Some(Step::Entered));
    let router = server.router.clone();
    let first = tokio::spawn(async move { call(&router, put("first", "", &[], TWO)).await });
    let started = tokio::task::spawn_blocking(move || heard.recv_timeout(Duration::from_secs(30)));
    assert_eq!(within(started).await.unwrap().unwrap(), Some(Step::Entered));
    let (status, body) = call(&server.router, put("second", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/busy", "{body}");
    let import = Request::builder()
        .method("PUT")
        .uri("/api/zones/some-zone/import")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::from("$TTL 300\n"))
        .unwrap();
    let (status, body) = call(&server.router, import).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/busy", "{body}");
    release.send(()).unwrap();
    let (status, body) = within(first).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(server.state.bodies.large_free());
}

/// A client that goes away during the check: the thread holds the place until it ends, then it
/// is free, and nothing lands.
#[tokio::test]
async fn a_client_that_goes_away_during_the_check_frees_the_place_when_the_thread_ends() {
    let server = server("min_rules = 1\n", &[]);
    let base = current(&server);
    let (heard, release) = check_hooks::hold("gone", Some(Step::Read));
    let router = server.router.clone();
    let upload = tokio::spawn(async move { call(&router, put("gone", "", &[], TWO)).await });
    let heard = tokio::task::spawn_blocking(move || {
        let mut seen = Vec::new();
        while let Ok(step) = heard.recv_timeout(Duration::from_secs(30)) {
            seen.push(step);
            if step == Some(Step::Read) {
                return (heard, seen);
            }
        }
        (heard, seen)
    });
    let (heard, _) = within(heard).await.unwrap();
    upload.abort();
    let _ = upload.await;
    assert!(
        !server.state.bodies.large_free(),
        "the thread holds the place"
    );
    release.send(()).unwrap();
    let ended = tokio::task::spawn_blocking(move || {
        while let Ok(step) = heard.recv_timeout(Duration::from_secs(30)) {
            if step.is_none() {
                return true;
            }
        }
        false
    });
    assert!(within(ended).await.unwrap());
    until(|| server.state.bodies.large_free()).await;
    assert_eq!(current(&server), base);
}

/// A client that goes away during the write: the write goes on, holds the place until it ends, and
/// lands.
#[tokio::test]
async fn a_client_that_goes_away_during_the_write_frees_the_place_when_it_lands() {
    use crate::list_upload::write::hooks as write_hooks;
    let server = server("min_rules = 1\n", &[]);
    let base = current(&server);
    let (act, started, release) = write_hooks::hold();
    write_hooks::on(
        write_hooks::Kind::Write,
        unkeyed_id("written", TWO, base).to_string(),
        act,
    );
    let router = server.router.clone();
    let upload = tokio::spawn(async move { call(&router, put("written", "", &[], TWO)).await });
    let started =
        tokio::task::spawn_blocking(move || started.recv_timeout(Duration::from_secs(30)));
    within(started).await.unwrap().unwrap();
    upload.abort();
    let _ = upload.await;
    assert!(
        !server.state.bodies.large_free(),
        "the write holds the place"
    );
    release.send(()).unwrap();
    until(|| server.state.bodies.large_free()).await;
    assert_eq!(current(&server), base + 1);
}

/// The place of the large bodies is free after a refusal before the work, after a body cut short,
/// and after a thread of the upload that panics.
#[tokio::test]
async fn the_place_is_free_after_an_early_refusal_a_cut_body_and_a_panic() {
    use crate::list_upload::write::hooks as write_hooks;
    let server = server("min_rules = 1\n", &[]);
    let (status, _) = call(&server.router, put("Bad-Id", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(server.state.bodies.large_free());

    /// A body that fails after its first part.
    struct Cut(bool);
    impl hyper::body::Body for Cut {
        type Data = axum::body::Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if self.0 {
                return std::task::Poll::Ready(Some(Err(std::io::Error::other("cut"))));
            }
            self.0 = true;
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(
                axum::body::Bytes::from_static(b"ads.example.com\n"),
            ))))
        }
    }
    let (status, _) = call(&server.router, put("cut", "", &[], Body::new(Cut(false)))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(server.state.bodies.large_free());

    let body = "panic.example.com\n";
    write_hooks::on(
        write_hooks::Kind::Text,
        body,
        write_hooks::Act::Panic("upload test panic"),
    );
    let (status, answer) = call(&server.router, put("panics", "", &[], body)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{answer}");
    // Nothing was submitted, so no command has an outcome to look for.
    assert!(answer.get("command").is_none(), "{answer}");
    assert!(
        !answer.to_string().contains("upload test panic"),
        "{answer}"
    );
    until(|| server.state.bodies.large_free()).await;
}

/// A body that does not arrive within ten seconds of the head is `408`, and the place is free.
#[tokio::test(start_paused = true)]
async fn a_body_past_its_ten_seconds_is_408_and_frees_the_place() {
    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    let bodies = std::sync::Arc::clone(&state.bodies);
    let router = crate::testing::router(state, crate::Door::Api);
    /// A body that never sends.
    struct Never;
    impl hyper::body::Body for Never {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Pending
        }
    }
    let upload =
        tokio::spawn(async move { call(&router, put("late", "", &[], Body::new(Never))).await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(11)).await;
    let (status, body) = within(upload).await.unwrap();
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{body}");
    assert!(bodies.large_free());
}

/// The schema of the answer: `revision` and `source` required, every other member optional and
/// never null, as the three forms leave them out.
#[test]
fn the_schema_of_the_answer_names_two_required_members() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schema = &document["components"]["schemas"]["ListUploaded"];
    assert_eq!(
        schema["required"],
        serde_json::json!(["revision", "source"]),
        "{schema}"
    );
    for member in [
        "command",
        "created",
        "counts",
        "repeat",
        "unchanged",
        "accepted",
        "pass_running",
    ] {
        assert!(
            schema["properties"].get(member).is_some(),
            "{member}: {schema}"
        );
    }
}

/// The words of a source that reads a URL hold its scheme and its host alone: a token in the path
/// or the query of the URL reaches neither the answer nor the refusal that a key records, nor its
/// retry.
#[tokio::test]
async fn a_url_source_is_refused_without_its_path_or_query() {
    let server = server(
        "[[source]]\nid = \"web\"\nurl = \"https://lists.example/p-marker-path?q=q-marker-query\"\n",
        &[],
    );
    let key = [("idempotency-key", "url-words")];
    let (status, first) = call(&server.router, put("web", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{first}");
    assert_eq!(first["type"], "/problems/source-not-uploaded");
    assert_eq!(
        first["detail"],
        "source web reads a list at https://lists.example, and an upload writes only the list of \
         a source that reads blocklists/web.txt. Upload it under another id, or change the source \
         with PATCH /api/blocking"
    );
    let (status, retry) = call(&server.router, put("web", "", &key, TWO)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{retry}");
    assert_eq!(retry["type"], "/problems/already-refused");
    let rows = format!(
        "{:?}",
        server.manager.audit(UnixSeconds::new(0), 20).unwrap()
    );
    for marker in ["p-marker-path", "q-marker-query"] {
        assert!(!first.to_string().contains(marker), "{first}");
        assert!(!retry.to_string().contains(marker), "{retry}");
        let recorded = rows.matches(marker).count();
        // The configuration names the URL, so the hand edit that wrote it names it once; the
        // refusal of the upload adds no mention.
        assert!(recorded <= 1, "{marker} in {rows}");
    }
}

/// A body that waits `after` from its first poll, then sends `text`.
struct Late {
    after: Duration,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    text: Option<axum::body::Bytes>,
}

impl hyper::body::Body for Late {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future as _;
        let after = self.after;
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(after)));
        if sleep.as_mut().poll(context).is_pending() {
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(
            self.text
                .take()
                .map(|text| Ok(hyper::body::Frame::data(text))),
        )
    }
}

fn late(after: Duration) -> Body {
    Body::new(Late {
        after,
        sleep: None,
        text: Some(axum::body::Bytes::from_static(TWO.as_bytes())),
    })
}

/// The 10 seconds of the body count from the head, before the proof of the caller: a proof of 6
/// seconds and a body of 5 each fit alone, and together they are `408`, with nothing written and
/// the place of the large bodies free.
#[tokio::test(start_paused = true)]
async fn the_body_of_an_upload_counts_its_ten_seconds_from_the_head() {
    let server = server("min_rules = 1\n", &[]);
    let mut state = server.state.clone();
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    let router = crate::testing::router(state, crate::Door::Api);
    let base = current(&server);

    let pause = hooks::pause_proof("/blocking/sources/both/list");
    let asked = router.clone();
    let both = tokio::spawn(async move {
        call(&asked, put("both", "", &[], late(Duration::from_secs(5)))).await
    });
    within(pause.reached.notified()).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    pause.resume.notify_one();
    let (status, body) = within(both).await.unwrap();
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{body}");
    assert_eq!(current(&server), base);
    assert!(server.state.bodies.large_free());

    // Each alone: the body of 5 seconds, and the proof of 6 seconds with a body at once.
    let (status, body) = within(call(
        &router,
        put("body-alone", "", &[], late(Duration::from_secs(5))),
    ))
    .await;
    assert_ne!(status, StatusCode::REQUEST_TIMEOUT, "{body}");
    let pause = hooks::pause_proof("/blocking/sources/proof-alone/list");
    let asked = router.clone();
    let proof = tokio::spawn(async move { call(&asked, put("proof-alone", "", &[], TWO)).await });
    within(pause.reached.notified()).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    pause.resume.notify_one();
    let (status, body) = within(proof).await.unwrap();
    assert_ne!(status, StatusCode::REQUEST_TIMEOUT, "{body}");
}

/// A proof held past the 10 seconds, with a body that is in hand at once: `408`, though the place
/// of the large bodies is free and the body reads at once, because a wait with a timer polls its
/// work first. Nothing is written, and the place is free.
#[tokio::test(start_paused = true)]
async fn a_proof_past_the_ten_seconds_with_a_ready_body_is_408() {
    let server = server("min_rules = 1\n", &[]);
    let mut state = server.state.clone();
    state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
    let router = crate::testing::router(state, crate::Door::Api);
    let base = current(&server);
    let pause = hooks::pause_proof("/blocking/sources/ready/list");
    let asked = router.clone();
    let upload = tokio::spawn(async move { call(&asked, put("ready", "", &[], TWO)).await });
    within(pause.reached.notified()).await;
    tokio::time::advance(Duration::from_secs(11)).await;
    pause.resume.notify_one();
    let (status, body) = within(upload).await.unwrap();
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{body}");
    assert_eq!(current(&server), base);
    assert!(server.state.bodies.large_free());
}

/// A thread of the write that panics: `500`, with the command and the words that its outcome is
/// not known, and never the text of the panic.
#[tokio::test]
async fn a_write_that_panics_names_its_command_and_not_its_text() {
    use crate::list_upload::write::hooks as write_hooks;
    let server = server("min_rules = 1\n", &[]);
    let base = current(&server);
    let id = unkeyed_id("wpanic", TWO, base);
    write_hooks::on(
        write_hooks::Kind::Write,
        id.to_string(),
        write_hooks::Act::Panic("write-marker-7f3a"),
    );
    let (status, body) = call(&server.router, put("wpanic", "", &[], TWO)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains(&id.to_string()), "{detail}");
    assert!(detail.contains("its outcome is not known"), "{detail}");
    assert_eq!(body["command"], id.to_string(), "{body}");
    assert!(!body.to_string().contains("write-marker-7f3a"), "{body}");
    until(|| server.state.bodies.large_free()).await;
}

/// The record of a keyed refusal whose thread panics: `500`, with the command of the key in
/// `command` and in the words, as for a write. Breaks: no `command`; the id of the request in it.
#[tokio::test]
async fn a_record_of_a_keyed_refusal_that_panics_names_its_command() {
    use crate::list_upload::write::hooks as write_hooks;
    let server = server(B_SHARES, &[]);
    let request = put("a", "", &[("idempotency-key", "shared-panic")], TWO);
    let headers = request.headers().clone();
    let caller = crate::auth::writer(
        &server.state,
        &headers,
        crate::guard::Client(None, None, false),
        crate::guard::Needs::modify(tadoru_core::rights::Section::Blocking),
        crate::routes::now_seconds,
    )
    .await
    .unwrap();
    let asked = Asked {
        source: blocklist::SourceId::new("a").unwrap(),
        action: None,
        accept: None,
    };
    let identity = identity_of(&asked, &ListText::new(String::from(TWO)));
    let id = crate::routes::keyed_id(&headers, &identity, &caller)
        .unwrap()
        .unwrap()
        .to_string();
    write_hooks::on(
        write_hooks::Kind::Write,
        id.clone(),
        write_hooks::Act::Panic("refusal-marker-41c9"),
    );
    let (status, body) = call(&server.router, request).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["command"], id, "{body}");
    assert!(body["detail"].as_str().unwrap().contains(&id), "{body}");
    assert!(!body.to_string().contains("refusal-marker-41c9"), "{body}");
}

/// The `422` of the route is a `ListUnusable` or a problem with no `gate`: `anyOf` the two, and the
/// problem requires no `gate`.
#[test]
fn the_unprocessable_answer_admits_a_problem_with_no_gate() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let answer = &document["paths"][super::PATH]["put"]["responses"]["422"]["content"]["application/problem+json"]
        ["schema"];
    assert_eq!(
        answer,
        &serde_json::json!({"anyOf": [
            {"$ref": "#/components/schemas/ListUnusable"},
            {"$ref": "#/components/schemas/Problem"}
        ]}),
        "{answer}"
    );
    let problem = &document["components"]["schemas"]["Problem"];
    let required = problem["required"].as_array().unwrap();
    assert!(!required.contains(&serde_json::json!("gate")), "{problem}");
}

/// `count` names `n0.example.com` and up, one a line.
fn names_up_to(count: u32) -> String {
    (0..count)
        .map(|at| format!("n{at}.example.com\n"))
        .collect()
}

/// The `blocking.toml` of a source `id` that reads `blocklists/<id>.txt` and must keep 75 percent
/// of it, with `extra` lines at its top.
fn keeping_three_quarters(id: &str, extra: &str) -> String {
    format!(
        "{extra}min_rules = 1\n[[source]]\nid = \"{id}\"\npath = \"blocklists/{id}.txt\"\n\
         min_share_percent = 75\n"
    )
}

/// A server whose source `id` serves the 100 names of its file, and must keep 75 percent of them.
/// A test that sets a hook gives its source an id of its own, so tests that run at once do not
/// meet in the hook.
async fn serving_a_hundred(id: &str) -> Server {
    let server = server(
        &keeping_three_quarters(id, ""),
        &[(&format!("blocklists/{id}.txt"), &names_up_to(100))],
    );
    let id = blocklist::SourceId::new(id).unwrap();
    within(server.refresher.one(&id, None)).await;
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(rows[0]["serving"]["rules"], 100, "{rows}");
    server
}

/// A list that keeps 74 of the 100 rules that serve, where the source asks for 75 percent, is
/// `409 list-shrinks` with the numbers of the gate and the checksum of the list, and no revision.
/// The control: 75 of them land.
#[tokio::test]
async fn a_list_that_keeps_less_than_its_share_is_409_list_shrinks() {
    let server = serving_a_hundred("ours").await;
    let base = current(&server);
    let smaller = names_up_to(74);
    let (status, body) = call(&server.router, put("ours", "", &[], smaller.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/list-shrinks", "{body}");
    assert_eq!(body["rules"], 74, "{body}");
    assert_eq!(body["before"], 100, "{body}");
    assert_eq!(body["retained"], 74, "{body}");
    assert_eq!(body["kept"], 74, "{body}");
    assert_eq!(body["share"], 75, "{body}");
    // The blake3 of `names_up_to(74)`, which the blake3 crate gave once.
    assert_eq!(
        body["checksum"], "c778f0fa217349400aef8108aefce5745758efef91de2157d1a6b020c9b3f33a",
        "{body}"
    );
    assert_eq!(current(&server), base);
    let (status, body) = call(&server.router, put("ours", "", &[], names_up_to(75))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The same request with `accept` and the checksum of `list-shrinks` lands the smaller list, and
/// its accept pass publishes it in the same request: `accepted: true`, and the 40 serve.
#[tokio::test]
async fn the_same_request_with_accept_serves_the_smaller_list() {
    let server = serving_a_hundred("ours").await;
    let smaller = names_up_to(40);
    let (status, refused) = call(&server.router, put("ours", "", &[], smaller.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    let checksum = refused["checksum"].as_str().unwrap().to_owned();
    let query = format!("?accept={checksum}");
    let (status, body) = call(&server.router, put("ours", &query, &[], smaller.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["created"], false, "{body}");
    assert_eq!(body["accepted"], true, "{body}");
    assert!(body.get("pass_running").is_none(), "{body}");
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(rows[0]["serving"]["rules"], 40, "{rows}");
    assert!(rows[0]["last_attempt"].get("refused").is_none(), "{rows}");
    // The same request again, with no key: the revision runs this text, and its accept pass runs
    // under it.
    let (status, again) = call(&server.router, put("ours", &query, &[], smaller)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["unchanged"], true, "{again}");
    assert_eq!(again["accepted"], true, "{again}");
}

/// A revision that moves between the submit and the accept pass, with the same source and the same
/// limits: the pass publishes nothing, the answer says `accepted: false`, and the list that served
/// serves on.
#[tokio::test]
async fn a_revision_that_moves_before_the_accept_pass_publishes_nothing() {
    let server = serving_a_hundred("moving").await;
    let smaller = names_up_to(40);
    let checksum = ListText::new(smaller.clone()).checksum().to_string();
    let pause = hooks::pause_before_accept("moving");
    let router = server.router.clone();
    let query = format!("?accept={checksum}");
    let upload =
        tokio::spawn(async move { call(&router, put("moving", &query, &[], smaller)).await });
    within(pause.reached.notified()).await;
    revise(
        &server.manager,
        "test:after-the-upload",
        &keeping_three_quarters("moving", "refresh_hours = 12\n"),
        &[],
    );
    pause.resume.notify_one();
    let (status, body) = within(upload).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], false, "{body}");
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(rows[0]["serving"]["rules"], 100, "{rows}");
}

/// The budget of a test goes as its guard drops, so a test that ends, or fails, leaves none for
/// another.
#[test]
fn a_shortened_budget_goes_with_its_guard() {
    let shortened = hooks::shorten("budget-goes", Duration::from_secs(2));
    assert_eq!(
        hooks::budget_of("budget-goes"),
        Some(Duration::from_secs(2))
    );
    drop(shortened);
    assert_eq!(hooks::budget_of("budget-goes"), None);
}

/// The hold of a pass of the refresher, and what it says.
#[cfg(debug_assertions)]
struct Holding {
    entered: std::sync::Arc<tokio::sync::Semaphore>,
    gate: std::sync::Arc<tokio::sync::Semaphore>,
}

/// An upload of 40 names with `accept` to the source `id` of [`serving_a_hundred`], whose accept
/// pass is held past a deadline of 4 seconds: the answer is `202` with the revision and the command
/// and `pass_running: true`, and the pass waits in the hold.
#[cfg(debug_assertions)]
async fn accepted_late(server: &Server, id: &str) -> Holding {
    let smaller = names_up_to(40);
    let checksum = ListText::new(smaller.clone()).checksum().to_string();
    let holding = Holding {
        entered: std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
        gate: std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
    };
    server.refresher.wait_at(
        blocklist::SourceId::new(id).unwrap(),
        std::sync::Arc::clone(&holding.entered),
        std::sync::Arc::clone(&holding.gate),
    );
    let _shortened = hooks::shorten(id, Duration::from_secs(4));
    let query = format!("?accept={checksum}");
    let (status, body) = within(call(&server.router, put(id, &query, &[], smaller))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["pass_running"], true, "{body}");
    assert!(body.get("accepted").is_none(), "{body}");
    assert!(
        body["command"].as_str().unwrap().starts_with("api:"),
        "{body}"
    );
    assert_eq!(body["revision"], current(server), "{body}");
    within(holding.entered.acquire()).await.unwrap().forget();
    holding
}

/// Wait until no pass holds the guard of the passes, which the accept pass gives back as it ends.
#[cfg(debug_assertions)]
async fn pass_ended(server: &Server) {
    within(async {
        while server.passing.try_hold().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// An accept pass that outlasts the deadline: `202`, and the pass publishes after it, with no
/// other pass.
// The hold of the refresher exists in a build with debug assertions alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_accept_pass_past_the_deadline_is_202_and_publishes_after() {
    let server = serving_a_hundred("late").await;
    let holding = accepted_late(&server, "late").await;
    holding.gate.add_permits(1);
    pass_ended(&server).await;
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(rows[0]["serving"]["rules"], 40, "{rows}");
}

/// The pass of a `202` that a newer revision supersedes after the answer, with the same source and
/// the same limits, publishes nothing: the `202` says that the pass runs, not that it publishes.
// The hold of the refresher exists in a build with debug assertions alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_accept_pass_superseded_after_its_202_publishes_nothing() {
    let server = serving_a_hundred("late-moved").await;
    let holding = accepted_late(&server, "late-moved").await;
    revise(
        &server.manager,
        "test:after-the-202",
        &keeping_three_quarters("late-moved", "refresh_hours = 12\n"),
        &[],
    );
    holding.gate.add_permits(1);
    pass_ended(&server).await;
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(rows[0]["serving"]["rules"], 100, "{rows}");
}

/// A guard that another pass holds past the deadline: the accept pass does not start, the answer
/// is `200` with `accepted: false` and no `pass_running`, the guard is free once the test lets it
/// go, and the list does not serve.
#[tokio::test]
async fn an_accept_with_the_guard_held_past_the_deadline_is_not_started() {
    let server = serving_a_hundred("held").await;
    let smaller = names_up_to(40);
    let checksum = ListText::new(smaller.clone()).checksum().to_string();
    let holding = server.passing.try_hold().expect("the guard is free");
    let _shortened = hooks::shorten("held", Duration::from_secs(3));
    let query = format!("?accept={checksum}");
    let (status, body) = within(call(&server.router, put("held", &query, &[], smaller))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], false, "{body}");
    assert!(body.get("pass_running").is_none(), "{body}");
    // A task that the accept left waiting for the guard runs, and joins the queue, before the
    // guard goes.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    drop(holding);
    assert!(
        server.passing.try_hold().is_some(),
        "an accept that did not start holds no guard"
    );
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(rows[0]["serving"]["rules"], 100, "{rows}");
}

/// A keyed repeat of an upload with `accept` asks for no accept pass and has no `accepted`. The
/// count of the passes asked for is taken as each is asked, before any wait, so a pass whose future
/// is made and dropped counts, and so does a pass sent to a task of its own, at its first poll.
#[tokio::test]
async fn a_keyed_repeat_with_accept_runs_no_pass() {
    let server = serving_a_hundred("repeat").await;
    let smaller = names_up_to(40);
    let checksum = ListText::new(smaller.clone()).checksum().to_string();
    let key = [("idempotency-key", "accept-repeat")];
    let query = format!("?accept={checksum}");
    let (status, first) = call(&server.router, put("repeat", &query, &key, smaller.clone())).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["accepted"], true, "{first}");
    assert_eq!(hooks::dispatches("repeat"), 1);
    let (status, again) = within(call(&server.router, put("repeat", &query, &key, smaller))).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["repeat"], true, "{again}");
    assert!(again.get("accepted").is_none(), "{again}");
    // On the one thread of the runtime of the test, a task that the repeat spawned runs before the
    // test does again.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        hooks::dispatches("repeat"),
        1,
        "the repeat asked for no pass"
    );
}

/// `accept` with the checksum of another list is `422 accept-mismatch`, with both checksums, and
/// no revision. An `accept` that is not a checksum is `400`, before an identity.
#[tokio::test]
async fn an_accept_of_another_checksum_is_422_and_one_that_is_none_400() {
    let server = serving_a_hundred("ours").await;
    let base = current(&server);
    // The blake3 of `names_up_to(3)` and of `names_up_to(40)`, which the blake3 crate gave once.
    let other = "28a0dd6ac4eda70e00cb98ef5baf40c9d6a6cdccd397d5e5cfddeff2c9825af1";
    let own = "4ecb437590b27a62adc11d466fa1bd40fe5b77d9365c7f4d93b44d8dc6733190";
    let smaller = names_up_to(40);
    let query = format!("?accept={other}");
    let (status, body) = call(&server.router, put("ours", &query, &[], smaller.clone())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["type"], "/problems/accept-mismatch", "{body}");
    assert_eq!(
        body["detail"],
        format!(
            "the checksum to accept is {other}, and the checksum of this list is {own}. Send \
             the checksum that list-shrinks gave for this text"
        )
    );
    let (status, body) = call(&server.router, put("ours", "?accept=00", &[], smaller)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(current(&server), base);
    assert!(server.state.bodies.large_free());
}

/// A keyed `list-shrinks` is recorded, so its retry is `409 already-refused` with its words. The
/// same text with a new key and `accept` lands.
#[tokio::test]
async fn a_keyed_shrink_is_recorded_and_accept_with_a_new_key_lands() {
    let server = serving_a_hundred("ours").await;
    let smaller = names_up_to(40);
    let first_key = [("idempotency-key", "shrink-1")];
    let (status, first) = call(&server.router, put("ours", "", &first_key, smaller.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{first}");
    let (status, retry) = call(&server.router, put("ours", "", &first_key, smaller.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{retry}");
    assert_eq!(retry["type"], "/problems/already-refused", "{retry}");
    assert_eq!(retry["detail"], first["detail"]);
    let query = format!("?accept={}", first["checksum"].as_str().unwrap());
    let new_key = [("idempotency-key", "shrink-2")];
    let (status, body) = call(&server.router, put("ours", &query, &new_key, smaller)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// An `accept` of 64 characters that are not all hexadecimal digits, such as `+a` 32 times, which
/// the parse of each pair would take, is `400` before the identity, with a key too, and makes no
/// revision. The control: the hexadecimal checksum of the list lands it.
#[tokio::test]
async fn an_accept_that_is_not_hexadecimal_is_400_with_a_key_too() {
    let server = serving_a_hundred("ours").await;
    let base = current(&server);
    let smaller = names_up_to(40);
    let key = [("idempotency-key", "plus-signs")];
    let plus = format!("?accept={}", "%2Ba".repeat(32));
    for _ in 0..2 {
        let (status, body) = call(&server.router, put("ours", &plus, &key, smaller.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(current(&server), base);
    let own = ListText::new(smaller.clone()).checksum().to_string();
    let query = format!("?accept={own}");
    let (status, body) = call(&server.router, put("ours", &query, &key, smaller)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Where nothing serves the source, as after a start that served no set, the upload compares the
/// list with the copy on disk: `409 list-shrinks` against its 100 rules, while the row shows
/// nothing serving.
#[tokio::test]
async fn with_nothing_serving_the_copy_on_disk_is_the_baseline() {
    let server = serving_a_hundred("ours").await;
    let held = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
    let records = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        blocklist::record::Records::new(),
    ));
    let refresher = std::sync::Arc::new(blocklist_sources::Refresher::new(
        std::sync::Arc::clone(&server.state.live),
        std::sync::Arc::clone(&server.state.config),
        None,
        std::sync::Arc::clone(&held),
        std::sync::Arc::clone(&records),
        std::sync::Arc::new(blocklist_sources::Passing::new()),
        blocklist_sources::Password::default(),
    ));
    let mut state = server.state.clone();
    state.blocking = Some(crate::Blocking {
        held,
        records,
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: Some(refresher),
    });
    let router = crate::testing::router(state, crate::Door::Api);
    let base = current(&server);
    let (status, body) = call(&router, put("ours", "", &[], names_up_to(40))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/list-shrinks", "{body}");
    assert_eq!(body["before"], 100, "{body}");
    assert_eq!(body["retained"], 40, "{body}");
    assert_eq!(current(&server), base);
    let (_, rows) = call(&router, get("/api/blocking/sources")).await;
    assert!(rows[0].get("serving").is_none(), "{rows}");
}

/// `accept` lifts the continuity gate alone: a list under the floor of rules of its source is still
/// `422 list-unusable`, `too_few`, with the right checksum, and makes no revision. The control with
/// a floor of 1 is the test above that lands.
#[tokio::test]
async fn accept_keeps_every_other_gate() {
    let server = server(
        "min_rules = 1\n[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\nmin_share_percent = 75\nmin_rules = 50\n",
        &[("blocklists/ours.txt", &names_up_to(100))],
    );
    let id = blocklist::SourceId::new("ours").unwrap();
    within(server.refresher.one(&id, None)).await;
    let base = current(&server);
    let smaller = names_up_to(40);
    let own = ListText::new(smaller.clone()).checksum().to_string();
    let query = format!("?accept={own}");
    let (status, body) = call(&server.router, put("ours", &query, &[], smaller)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["type"], "/problems/list-unusable", "{body}");
    assert_eq!(body["gate"], "too_few", "{body}");
    assert_eq!(body["rules"], 40, "{body}");
    assert_eq!(body["floor"], 50, "{body}");
    assert_eq!(current(&server), base);
}
