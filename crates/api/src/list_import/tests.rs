//! The tests of `POST /api/blocking/import`, through the router of each door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::hooks::{self, Point};
use crate::list_upload::testing::revise;

/// A server of one test: the API door, the socket, and the manager.
struct Server {
    dir: tempfile::TempDir,
    state: crate::ApiState,
    manager: Arc<config::ConfigManager>,
    api: axum::Router,
    socket: axum::Router,
}

/// A server whose `blocking.toml` is `text`, with a caller of `role` behind the test token.
fn server(role: Role, text: &str) -> Server {
    let (dir, state, manager, _token) = crate::testing::served_as(role);
    revise(&manager, "test:start", text, &[]);
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    Server {
        dir,
        state,
        manager,
        api,
        socket,
    }
}

/// What an answer holds.
struct Answer {
    status: StatusCode,
    body: serde_json::Value,
}

async fn call(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = tokio::time::timeout(Duration::from_secs(30), router.clone().oneshot(request))
        .await
        .expect("an answer within 30 seconds")
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
    Answer { status, body }
}

/// An import of `body` into `into` with the headers `extra` and no credential.
fn bare(into: &str, extra: &[(&str, &str)], body: impl Into<Body>) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/blocking/import?into={into}"));
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    request.body(body.into()).unwrap()
}

/// The same, with the token of the test.
fn import(into: &str, extra: &[(&str, &str)], body: impl Into<Body>) -> Request<Body> {
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let mut headers = vec![("authorization", bearer.as_str())];
    headers.extend_from_slice(extra);
    bare(into, &headers, body)
}

/// `request` as the accept loop of the socket gives it for `uid`.
fn from(uid: u32, mut request: Request<Body>) -> Request<Body> {
    request
        .extensions_mut()
        .insert(crate::Local { uid, pid: None });
    request
}

fn current(server: &Server) -> u64 {
    (server.manager.generations().current().unwrap().unwrap()).value()
}

fn text_at(server: &Server, revision: u64) -> String {
    server
        .manager
        .file_of(Revision::new(revision), Path::new("blocking.toml"))
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .unwrap_or_default()
}

fn rows(server: &Server) -> usize {
    server
        .manager
        .audit(UnixSeconds::new(0), 10_000)
        .unwrap()
        .len()
}

/// Who the newest row of the ledger names.
fn newest_actor(server: &Server) -> String {
    server.manager.audit(UnixSeconds::new(0), 1).unwrap()[0]
        .origin
        .to_string()
}

/// The tag of the revision that runs, as a read gives it.
async fn tag(server: &Server) -> String {
    let request = Request::builder()
        .uri("/api/blocking")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let response = server.api.clone().oneshot(request).await.unwrap();
    response.headers()["etag"].to_str().unwrap().to_owned()
}

fn kind(answer: &Answer) -> &str {
    answer.body["type"].as_str().unwrap_or_default()
}

/// A file of the house: one held block, an address for the blocked answer.
const HOUSE: &str =
    "mode = \"address\"\nblock_v4 = \"0.0.0.0\"\n\n# ours\n[[block]]\nname = \"held.example\"\n";

/// Names into `block` and `allow`: one revision each, with the counts, and the names land in the
/// file of the revision. A name held already, and a name twice in the file, are counted, not added.
#[tokio::test]
async fn names_land_in_each_list_with_their_counts() {
    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    let body = "held.example\nNEW.example.\nnew.example\n0.0.0.0 a.example b.example\n# c\n";
    let answer = call(&server.api, import("block", &[], body)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let command = answer.body["command"].as_str().unwrap().to_owned();
    assert_eq!(
        answer.body,
        serde_json::json!({"revision": base + 1, "command": command, "added": 3, "already": 2})
    );
    let text = text_at(&server, base + 1);
    for name in ["new.example", "a.example", "b.example"] {
        assert!(text.contains(&format!("name = \"{name}\"")), "{text}");
    }
    assert!(text.starts_with("mode = \"address\""), "{text}");
    assert!(text.contains("# ours"), "the comment stays: {text}");

    let answer = call(&server.api, import("allow", &[], "cdn.example\n")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["added"], 1);
    assert_eq!(answer.body["revision"], base + 2);
    assert!(
        text_at(&server, base + 2).ends_with("[[allow]]\nname = \"cdn.example\"\n"),
        "{}",
        text_at(&server, base + 2)
    );
}

/// Patterns into `regex`: the rules land with their keys, and the address of the file answers the
/// `;reply=IP` rule.
#[tokio::test]
async fn patterns_land_with_the_address_of_the_file() {
    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    let body = "# rules\n^ads\\.;reply=IP\n\n^b\\.;querytype=A\n";
    let answer = call(&server.api, import("regex", &[], body)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["added"], 2, "{}", answer.body);
    assert_eq!(answer.body["already"], 0);
    assert_eq!(answer.body["address"], "0.0.0.0");
    let text = text_at(&server, base + 1);
    assert!(
        text.contains(
            "pattern = '^ads\\.'\naction = \"block\"\nmode = \"address\"\nblock_v4 = \"0.0.0.0\"\n"
        ),
        "{text}"
    );
}

/// A line that the reader refuses names its line, at line 5,000 of a file of names and line 3 of
/// a file of patterns, and nothing lands. A file of comments names no line. A line that is not
/// UTF-8 names its line.
#[tokio::test]
async fn a_refused_line_names_its_line_and_nothing_lands() {
    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    let mut body: String = (0..4999).map(|at| format!("n{at}.example\n")).collect();
    body.push_str("||x.example^$badfilter\n");
    let answer = call(&server.api, import("block", &[], body)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/invalid-import");
    assert_eq!(answer.body["title"], crate::zone_import::INVALID_IMPORT);
    assert_eq!(answer.body["line"], 5000);
    assert!(
        answer.body["detail"]
            .as_str()
            .unwrap()
            .starts_with("line 5000 cancels a rule"),
        "{}",
        answer.body
    );

    let answer = call(&server.api, import("regex", &[], "# c\n\n^a\\.;nosuch\n")).await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.body["line"], 3, "{}", answer.body);

    let answer = call(&server.api, import("allow", &[], "# nothing\n\n")).await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(kind(&answer), "/problems/invalid-import");
    assert!(answer.body.get("line").is_none(), "{}", answer.body);
    assert_eq!(
        answer.body["detail"],
        "the file holds no names, so nothing was imported"
    );

    let answer = call(
        &server.api,
        import("block", &[], &b"a.example\n\xc3(\n"[..]),
    )
    .await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.body["line"], 2, "{}", answer.body);
    assert_eq!(current(&server), base);
}

/// A `;reply=IP` rule where `blocking.toml` names no address keeps its own line, after comments and
/// blank lines, with `file` `blocking.toml`, and nothing lands.
#[tokio::test]
async fn a_rule_with_no_address_names_its_line() {
    let server = server(Role::Operator, "mode = \"nxdomain\"\n");
    let base = current(&server);
    let answer = call(
        &server.api,
        import("regex", &[], "# a\n\n^a\\.\n^ads\\.;reply=IP\n"),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/invalid-import");
    assert_eq!(answer.body["line"], 4);
    assert_eq!(answer.body["file"], "blocking.toml");
    assert_eq!(
        answer.body["detail"],
        "line 4 asks for `reply=IP`, and blocking.toml names no address for a blocked answer. \
         Write `block_v4` or `block_v6` in it and run this again. Nothing was imported"
    );
    assert_eq!(current(&server), base);
    assert_eq!(text_at(&server, base), "mode = \"nxdomain\"\n");
}

/// The bound of the names: the 10,000th name lands and one more is `too-many-entries`.
#[tokio::test]
async fn the_bound_of_the_names_is_ten_thousand() {
    let held: String = (0..9999)
        .map(|at| format!("[[block]]\nname = \"n{at}.example\"\n"))
        .collect();
    let server = server(Role::Operator, &held);
    let answer = call(&server.api, import("block", &[], "one.example\n")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["added"], 1);
    let base = current(&server);
    let answer = call(&server.api, import("block", &[], "two.example\n")).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/too-many-entries");
    assert!(answer.body.get("line").is_none());
    assert_eq!(
        answer.body["detail"],
        "this would make at least 10001 entries in the block list, and the file carries 10000. \
         Nothing was imported"
    );
    assert_eq!(current(&server), base);
}

/// The bound of the patterns: the 200th lands and one more is `too-many-entries`. A file of 201 new
/// rules is refused at its rule 201, as a line, which comments and repeats before it move.
#[tokio::test]
async fn the_bound_of_the_patterns_is_two_hundred() {
    let held: String = (0..199)
        .map(|at| format!("[[regex]]\npattern = \"^r{at}\\\\.\"\n"))
        .collect();
    let full = server(Role::Operator, &held);
    let answer = call(&full.api, import("regex", &[], "^a\\.\n")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = call(&full.api, import("regex", &[], "^b\\.\n")).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/too-many-entries");
    assert_eq!(
        answer.body["detail"],
        "this would make 201 pattern rules, and one revision carries 200. Nothing was imported"
    );

    let empty = server(Role::Operator, "");
    let mut body = String::from("# rules\n^s0\\.\n^s0\\.\n");
    for at in 1..=200 {
        body.push_str(&format!("^s{at}\\.\n"));
    }
    let answer = call(&empty.api, import("regex", &[], body)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/invalid-import");
    assert_eq!(answer.body["line"], 203, "{}", answer.body);
}

/// The bound of the body: 4 MiB reaches the reader, and one byte more is `413` from the guard.
#[tokio::test]
async fn the_bound_of_the_body_is_four_mebibytes() {
    let server = server(Role::Operator, HOUSE);
    let bound = settings::MAX_FILE_BYTES as usize;
    let mut body = vec![b'#'; bound - 1];
    body.push(b'\n');
    let answer = call(&server.api, import("block", &[], body.clone())).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/invalid-import");
    body.push(b'\n');
    let answer = call(&server.api, import("block", &[], body)).await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body
    );
}

/// The query: no `into`, a word it does not know, and another key are `400`, and nothing lands.
#[tokio::test]
async fn a_query_it_does_not_take_is_400() {
    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    for query in ["", "?into=names", "?into=block&extra=1", "?list=block"] {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/blocking/import{query}"))
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(Body::from("a.example\n"))
            .unwrap();
        let answer = call(&server.api, request).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{query}: {}",
            answer.body
        );
    }
    assert_eq!(current(&server), base);
}

/// A file that adds nothing, with no key: `unchanged`, no command, no revision and no row.
#[tokio::test]
async fn a_file_that_adds_nothing_with_no_key_changes_nothing() {
    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    let before = rows(&server);
    let answer = call(&server.api, import("block", &[], "HELD.example.\n")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer.body,
        serde_json::json!({"revision": base, "added": 0, "already": 1, "unchanged": true})
    );
    assert_eq!(current(&server), base);
    assert_eq!(rows(&server), before);
}

/// A file that adds nothing, with no key, whose base moves between its plan and its answer: `409`,
/// with no row and no revision, with and without `If-Match`.
#[tokio::test]
async fn a_file_that_adds_nothing_is_held_to_its_base() {
    for (at, with_tag) in [(0, false), (1, true)] {
        let server = server(Role::Operator, HOUSE);
        let base = current(&server);
        let tag = tag(&server).await;
        let body = format!("held.example\n# race {at}\n");
        let pause = hooks::pause(Point::Plan, body.as_bytes());
        let api = server.api.clone();
        let headers: Vec<(&str, String)> = match with_tag {
            true => vec![("if-match", tag.clone())],
            false => Vec::new(),
        };
        let sent = body.clone();
        let running = tokio::spawn(async move {
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect();
            call(&api, import("block", &headers, sent)).await
        });
        tokio::time::timeout(Duration::from_secs(30), pause.reached.notified())
            .await
            .unwrap();
        revise(
            &server.manager,
            "test:removed",
            "mode = \"nxdomain\"\n",
            &[],
        );
        let after = rows(&server);
        pause.resume.notify_one();
        let answer = running.await.unwrap();
        assert_eq!(
            answer.status,
            StatusCode::CONFLICT,
            "{with_tag}: {}",
            answer.body
        );
        assert_eq!(kind(&answer), "/problems/stale-revision");
        assert_eq!(current(&server), base + 1);
        assert_eq!(rows(&server), after);
    }
}

/// A file that adds nothing, with a key: a revision with the same bytes and a command. A retry of
/// the key after the entry is removed, and after a restart, gets that answer and imports nothing.
#[tokio::test]
async fn a_keyed_file_that_adds_nothing_records_its_command() {
    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    let key = [("idempotency-key", "nothing-new")];
    let first = call(&server.api, import("block", &key, "held.example\n")).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let command = first.body["command"].as_str().unwrap().to_owned();
    assert_eq!(
        first.body,
        serde_json::json!({"revision": base + 1, "command": command, "added": 0, "already": 1})
    );
    assert_eq!(text_at(&server, base + 1), text_at(&server, base));

    revise(
        &server.manager,
        "test:removed",
        "mode = \"nxdomain\"\n",
        &[],
    );
    let repeat = serde_json::json!({"revision": base + 1, "command": command, "repeat": true});
    let again = call(&server.api, import("block", &key, "held.example\n")).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.body, repeat);
    assert_eq!(current(&server), base + 2);
    assert!(!text_at(&server, base + 2).contains("held.example"));

    // A restart: the manager opened again over the same roots, behind a new state and router.
    let Server {
        dir,
        mut state,
        manager,
        api,
        socket,
    } = server;
    drop((manager, api, socket));
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    let reopened = config::ConfigManager::open(&roots).unwrap();
    state.config = Arc::new(reopened.with_live(Arc::clone(&state.live)));
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let after = call(&router, import("block", &key, "held.example\n")).await;
    assert_eq!(after.status, StatusCode::OK, "{}", after.body);
    assert_eq!(after.body, repeat);
    assert_eq!(
        state.config.generations().current().unwrap(),
        Some(Revision::new(base + 2))
    );
}

/// A write of a keyed import whose thread panics: `500`, with the command of the key in `command`
/// and in its words, and never the text of the panic. Break: no `command`.
#[tokio::test]
async fn a_write_that_panics_names_its_command() {
    use crate::list_upload::write::hooks as write_hooks;
    let server = server(Role::Operator, HOUSE);
    let body = "panics.example\n";
    let request = import("block", &[("idempotency-key", "import-panic")], body);
    let headers = request.headers().clone();
    let caller = crate::auth::writer(
        &server.state,
        &headers,
        crate::guard::Client(None, None),
        crate::guard::Needs::modify(tadoru_core::rights::Section::Blocking),
        crate::routes::now_seconds,
    )
    .await
    .unwrap();
    let identity = super::identity_of(
        super::ImportInto::Block,
        &config::zone_import::digest(body.as_bytes()),
    );
    let id = crate::routes::keyed_id(&headers, &identity, &caller)
        .unwrap()
        .unwrap()
        .to_string();
    write_hooks::on(
        write_hooks::Kind::Write,
        id.clone(),
        write_hooks::Act::Panic("import-marker-2b7e"),
    );
    let answer = call(&server.api, request).await;
    assert_eq!(
        answer.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        answer.body
    );
    assert_eq!(answer.body["command"], id, "{}", answer.body);
    assert!(
        answer.body["detail"].as_str().unwrap().contains(&id),
        "{}",
        answer.body
    );
    assert!(
        !answer.body.to_string().contains("import-marker-2b7e"),
        "{}",
        answer.body
    );
}

/// What names the command: the same caller, key, file and `into`
/// is one command; another file, another `into` and another caller under the key are each new.
#[tokio::test]
async fn a_key_names_one_file_into_one_list_for_one_caller() {
    let server = server(Role::Operator, HOUSE);
    let key = [("idempotency-key", "one-key")];
    let first = call(&server.api, import("block", &key, "a.example\n")).await;
    assert_eq!(first.body["added"], 1, "{}", first.body);
    let same = call(&server.api, import("block", &key, "a.example\n")).await;
    assert_eq!(same.body["repeat"], true, "{}", same.body);
    assert_eq!(same.body["command"], first.body["command"]);

    let other_file = call(&server.api, import("block", &key, "b.example\n")).await;
    assert_eq!(other_file.body["added"], 1, "{}", other_file.body);
    assert_ne!(other_file.body["command"], first.body["command"]);

    let other_list = call(&server.api, import("allow", &key, "a.example\n")).await;
    assert_eq!(other_list.body["added"], 1, "{}", other_list.body);
    assert_ne!(other_list.body["command"], first.body["command"]);

    let root = call(&server.socket, from(0, bare("block", &key, "c.example\n"))).await;
    assert_eq!(root.body["added"], 1, "{}", root.body);
    let service = call(
        &server.socket,
        from(998, bare("block", &key, "c.example\n")),
    )
    .await;
    assert_eq!(service.status, StatusCode::OK, "{}", service.body);
    assert!(service.body.get("repeat").is_none(), "{}", service.body);
    assert_ne!(service.body["command"], root.body["command"]);
}

/// An earlier try of the key that lands while this one plans: this one answers its repeat, with no
/// counts, and writes nothing.
#[tokio::test]
async fn a_try_of_the_key_that_lands_first_makes_this_one_a_repeat() {
    let server = server(Role::Operator, HOUSE);
    let key = [("idempotency-key", "late")];
    let body = "late.example\n# late\n";
    let pause = hooks::pause(Point::Snapshot, body.as_bytes());
    let api = server.api.clone();
    let late = tokio::spawn(async move { call(&api, import("block", &key, body)).await });
    tokio::time::timeout(Duration::from_secs(30), pause.reached.notified())
        .await
        .unwrap();
    let first = call(&server.api, import("block", &key, body)).await;
    assert_eq!(first.body["added"], 1, "{}", first.body);
    let landed = current(&server);
    pause.resume.notify_one();
    let answer = late.await.unwrap();
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer.body,
        serde_json::json!({"revision": landed, "command": first.body["command"], "repeat": true})
    );
    assert_eq!(current(&server), landed);
}

/// A keyed retry after the import landed and after another change, with its `If-Match` that no
/// longer runs: the first answer, and nothing written.
#[tokio::test]
async fn a_keyed_retry_after_another_change_gets_its_first_answer() {
    let server = server(Role::Operator, HOUSE);
    let tag = tag(&server).await;
    let headers = [("idempotency-key", "retry"), ("if-match", tag.as_str())];
    let first = call(&server.api, import("block", &headers, "r.example\n")).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    revise(&server.manager, "test:other", "mode = \"nodata\"\n", &[]);
    let after = current(&server);
    let again = call(&server.api, import("block", &headers, "r.example\n")).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.body["repeat"], true);
    assert_eq!(again.body["revision"], first.body["revision"]);
    assert_eq!(current(&server), after);
}

/// A change between the read and the submit: `409`, and the file that landed stays.
#[tokio::test]
async fn a_change_between_the_read_and_the_submit_is_409() {
    let server = server(Role::Operator, HOUSE);
    let body = "moved.example\n";
    let pause = hooks::pause(Point::Snapshot, body.as_bytes());
    let api = server.api.clone();
    let running = tokio::spawn(async move { call(&api, import("block", &[], body)).await });
    tokio::time::timeout(Duration::from_secs(30), pause.reached.notified())
        .await
        .unwrap();
    revise(&server.manager, "test:between", "mode = \"nodata\"\n", &[]);
    let landed = current(&server);
    pause.resume.notify_one();
    let answer = running.await.unwrap();
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert_eq!(kind(&answer), "/problems/stale-revision");
    assert_eq!(current(&server), landed);
    assert_eq!(text_at(&server, landed), "mode = \"nodata\"\n");
}

/// A refusal under a key is kept: the retry is `409 already-refused` with its words. Without a key
/// the same file is judged again.
#[tokio::test]
async fn a_keyed_refusal_is_kept() {
    let server = server(Role::Operator, HOUSE);
    let key = [("idempotency-key", "refused")];
    let first = call(
        &server.api,
        import("block", &key, "||x.example^$badfilter\n"),
    )
    .await;
    assert_eq!(
        first.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        first.body
    );
    let again = call(
        &server.api,
        import("block", &key, "||x.example^$badfilter\n"),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(kind(&again), "/problems/already-refused");
    assert!(
        again.body["detail"]
            .as_str()
            .unwrap()
            .contains("line 1 cancels a rule"),
        "{}",
        again.body
    );
    let unkeyed = call(
        &server.api,
        import("block", &[], "||x.example^$badfilter\n"),
    )
    .await;
    assert_eq!(unkeyed.status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// The socket: root and the server's uid import with no credential, and the row names each. A
/// socket request with no `Local`, a uid the accept loop did not admit, is `401`.
#[tokio::test]
async fn the_socket_proves_root_and_the_uid_of_the_server() {
    let server = server(Role::Viewer, HOUSE);
    for (uid, name) in [(998, "s.example"), (0, "root.example")] {
        let answer = call(&server.socket, from(uid, bare("block", &[], name))).await;
        assert_eq!(answer.status, StatusCode::OK, "{uid}: {}", answer.body);
        assert!(newest_actor(&server).contains(&format!("uid:{uid}")));
    }
    let base = current(&server);
    let answer = call(&server.socket, bare("block", &[], "other.example\n")).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    assert_eq!(current(&server), base);
}

/// A body that declares 4 MiB and never sends a byte, and the flag that says whether anything polled
/// it.
struct Unread(Arc<std::sync::atomic::AtomicBool>);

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

/// An import with the headers `headers`, a body never sent, from the server's uid on the socket.
fn unread(headers: &[(&str, &str)]) -> (Request<Body>, Arc<std::sync::atomic::AtomicBool>) {
    let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/blocking/import?into=block")
        .header("content-length", 1024);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request
        .body(Body::new(Unread(Arc::clone(&polled))))
        .unwrap();
    (from(998, request), polled)
}

/// A session of the account `tester` that ends at `ends`, with the forgery token
/// `the-forgery-token`, as the value of the cookie of `door`.
fn session_until(state: &crate::ApiState, ends: i64, door: crate::Door) -> String {
    let now = crate::routes::now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let verifier = tester.verifier.clone().unwrap();
    assert!(
        state
            .auth
            .start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-forgery-token"),
                    created_at: UnixSeconds::new(now.min(ends - 1)),
                    expires_at: UnixSeconds::new(ends),
                },
                &verifier,
                None
            )
            .unwrap()
    );
    format!("{}={}", crate::auth::cookie_name(door), whole.expose())
}

/// The headers of a request.
type Headers<'a> = Vec<(&'a str, &'a str)>;

/// A credential on the socket wins over the kernel's word, also one that proves nobody: a viewer's
/// token, a malformed `Authorization`, an unknown token, an expired session, a bare session cookie,
/// a session in a second `Cookie` header and a session without its forgery token are each refused,
/// before a byte of the body is read, and none falls back to `uid:`.
#[tokio::test]
async fn a_credential_on_the_socket_wins_over_the_kernels_word() {
    let viewer = server(Role::Viewer, HOUSE);
    let bearer = format!("Bearer {}", crate::testing::TOKEN);
    let (request, polled) = unread(&[("authorization", bearer.as_str())]);
    let answer = call(&viewer.socket, request).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));

    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    let now = crate::routes::now_seconds();
    let live = session_until(&server.state, now + 600, crate::Door::Socket);
    let dead = session_until(&server.state, now - 60, crate::Door::Socket);
    let unknown =
        "Bearer testtoken.ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let second = [("cookie", "theme=dark"), ("cookie", live.as_str())];
    let cases: Vec<(&str, Headers, StatusCode)> = vec![
        (
            "malformed",
            vec![("authorization", "Bearer")],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "basic",
            vec![("authorization", "Basic dGVzdDp0ZXN0")],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "unknown token",
            vec![("authorization", unknown)],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "expired session",
            vec![("cookie", dead.as_str())],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "bare cookie",
            vec![("cookie", "tadoru_session")],
            StatusCode::UNAUTHORIZED,
        ),
        ("second cookie", second.to_vec(), StatusCode::FORBIDDEN),
        (
            "no forgery token",
            vec![("cookie", live.as_str())],
            StatusCode::FORBIDDEN,
        ),
    ];
    for (name, headers, status) in cases {
        let (request, polled) = unread(&headers);
        let answer = call(&server.socket, request).await;
        assert_eq!(answer.status, status, "{name}: {}", answer.body);
        assert!(
            !polled.load(std::sync::atomic::Ordering::SeqCst),
            "{name}: the body was read"
        );
    }
    assert_eq!(current(&server), base);

    // A credential that proves an operator acts as the account, not as the uid.
    let answer = call(
        &server.socket,
        from(998, import("block", &[], "token.example\n")),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let actor = newest_actor(&server);
    assert!(
        actor.contains("tester") && !actor.contains("uid:"),
        "{actor}"
    );
    let headers = [
        ("cookie", live.as_str()),
        ("x-csrf-token", "the-forgery-token"),
    ];
    let answer = call(
        &server.socket,
        from(998, bare("block", &headers, "session.example\n")),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let actor = newest_actor(&server);
    assert!(
        actor.contains("tester") && !actor.contains("uid:"),
        "{actor}"
    );
}

/// A TCP door takes no word of the kernel, whatever the extensions hold, and a session there needs
/// its forgery token.
#[tokio::test]
async fn a_tcp_door_takes_no_word_of_the_kernel() {
    let server = server(Role::Operator, HOUSE);
    let base = current(&server);
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(server.state.clone(), door);
        let answer = call(&router, from(998, bare("block", &[], "tcp.example\n"))).await;
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "{door:?}: {}",
            answer.body
        );
    }
    assert_eq!(current(&server), base);
    let live = session_until(
        &server.state,
        crate::routes::now_seconds() + 600,
        crate::Door::Api,
    );
    let answer = call(
        &server.api,
        bare("block", &[("cookie", live.as_str())], "tcp.example\n"),
    )
    .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    let headers = [
        ("cookie", live.as_str()),
        ("x-csrf-token", "the-forgery-token"),
    ];
    let answer = call(&server.api, bare("block", &headers, "tcp.example\n")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// The row of the guard: an operator, the socket, and the bound of `blocking.toml`.
#[test]
fn the_row_of_the_guard_takes_the_socket_and_four_mebibytes() {
    let row = crate::guard::row(&axum::http::Method::POST, super::PATH).unwrap();
    assert_eq!(
        row.needs,
        crate::guard::Needs::modify(tadoru_core::rights::Section::Blocking)
    );
    assert!(row.socket);
    assert_eq!(row.body as u64, settings::MAX_FILE_BYTES);
}

/// The title of `invalid-import` is one, for the zone import, the merge of records and this import.
#[test]
fn invalid_import_has_one_title() {
    let refused = super::unimportable(&settings::list_import::Refused {
        line: Some(1),
        reason: String::from("is not a name"),
    });
    assert_eq!(refused.title, crate::zone_import::INVALID_IMPORT);
    assert_eq!(refused.title, "That file is not one this import can take");
}

/// A body of 4 MiB of distinct names is `too-many-entries`, and the plan ends at the name past the
/// bound rather than at the end of the file.
#[tokio::test]
async fn a_body_of_distinct_names_past_the_bound_is_too_many() {
    let server = server(Role::Operator, HOUSE);
    let bound = settings::MAX_FILE_BYTES as usize;
    let mut body = String::new();
    let mut at = 0;
    while body.len() < bound - 64 {
        body.push_str(&format!("n{at}.example\n"));
        at += 1;
    }
    // A line that the read would refuse, after the bound: it is never read.
    body.push_str("||x.example^$badfilter\n");
    assert!(body.len() <= bound);
    let answer = call(&server.api, import("block", &[], body)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/too-many-entries");
}

/// The bytes of a body stay taken while the import holds it: seven imports of 4 MiB fill the 28 MiB
/// that the bodies of the protected doors share, and an eighth answers `503 busy`. Once they end,
/// the budget is whole again.
#[tokio::test]
async fn imports_that_hold_their_bodies_fill_the_budget() {
    let server = server(Role::Operator, HOUSE);
    let bound = settings::MAX_FILE_BYTES as usize;
    let body_of = |at: usize| {
        let mut body = format!("# import {at}\n").into_bytes();
        body.resize(bound - 1, b'#');
        body.push(b'\n');
        body
    };
    let mut running = Vec::new();
    let mut pauses = Vec::new();
    for at in 0..7 {
        let body = body_of(at);
        let pause = hooks::pause(Point::Snapshot, &body);
        let api = server.api.clone();
        running.push(tokio::spawn(async move {
            call(&api, import("block", &[], body)).await
        }));
        tokio::time::timeout(Duration::from_secs(30), pause.reached.notified())
            .await
            .unwrap();
        pauses.push(pause);
    }
    assert_eq!(
        server.state.bodies.left().1,
        0,
        "seven bodies of 4 MiB fill the budget"
    );
    let eighth = call(&server.api, import("block", &[], body_of(7))).await;
    assert_eq!(
        eighth.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        eighth.body
    );
    assert_eq!(kind(&eighth), "/problems/busy");
    for pause in &pauses {
        pause.resume.notify_one();
    }
    for import in running {
        let answer = import.await.unwrap();
        assert_eq!(
            answer.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            answer.body
        );
    }
    assert_eq!(
        server.state.bodies.left().1,
        crate::guard::PROTECTED_BUDGET,
        "the budget is whole again"
    );
}

/// A blocking task of the import that outlives the answer keeps the bytes of its body: the answer
/// is `503 out-of-time`, the bytes stay taken while the task holds the body, and they come back
/// when it ends.
#[tokio::test]
async fn a_task_past_its_deadline_keeps_the_bytes_of_its_body() {
    let server = server(Role::Operator, HOUSE);
    let body = b"kept.example\n# kept past the answer\n".to_vec();
    let (started, release) = hooks::hold_plan(&body);
    hooks::plan_until(
        &body,
        tokio::time::Instant::now() + Duration::from_millis(300),
    );
    let answer = call(&server.api, import("block", &[], body.clone())).await;
    started
        .recv_timeout(Duration::from_secs(30))
        .expect("the plan started");
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.body
    );
    assert_eq!(kind(&answer), "/problems/out-of-time");
    assert_eq!(
        server.state.bodies.left().1,
        crate::guard::PROTECTED_BUDGET - body.len(),
        "the task holds the bytes of its body"
    );
    drop(release);
    let whole = crate::testing::within(Duration::from_secs(30), || {
        server.state.bodies.left().1 == crate::guard::PROTECTED_BUDGET
    })
    .await;
    assert!(whole, "the bytes come back when the task ends");
}

/// A keyed import whose base moved is `409`, and nothing of it is recorded: the same request with
/// the same key then lands.
#[tokio::test]
async fn a_keyed_import_whose_base_moved_lands_when_sent_again() {
    let server = server(Role::Operator, HOUSE);
    let key = [("idempotency-key", "moved")];
    let body = "moved-keyed.example\n";
    let pause = hooks::pause(Point::Snapshot, body.as_bytes());
    let api = server.api.clone();
    let running = tokio::spawn(async move { call(&api, import("block", &key, body)).await });
    tokio::time::timeout(Duration::from_secs(30), pause.reached.notified())
        .await
        .unwrap();
    revise(&server.manager, "test:between", "mode = \"nodata\"\n", &[]);
    pause.resume.notify_one();
    let answer = running.await.unwrap();
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert_eq!(kind(&answer), "/problems/stale-revision");
    let again = call(&server.api, import("block", &key, body)).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.body["added"], 1, "{}", again.body);
}

/// A refusal under a key names the import in its audit row, not the words of its identity.
#[tokio::test]
async fn a_keyed_refusal_names_the_import_in_its_row() {
    let server = server(Role::Operator, HOUSE);
    let key = [("idempotency-key", "named")];
    let answer = call(
        &server.api,
        import("allow", &key, "||x.example^$badfilter\n"),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    let row = server
        .manager
        .audit(UnixSeconds::new(0), 1)
        .unwrap()
        .remove(0);
    assert_eq!(row.summary, "import into the allow list of blocking.toml");
    assert_eq!(row.problem.as_deref(), answer.body["detail"].as_str());
}
