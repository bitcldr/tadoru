//! `PATCH /api/clients`: who may change the file, the headers of a change, what the file and the
//! other file must be, a rename, the default group, an absent file, two writers, and a read sent
//! back.

use std::path::PathBuf;
use tadoru_core::Revision;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;
use tadoru_core::Role;

use super::patch_blocking_tests::{Answer, actors, call, running, session, submit};

// `put_clients_tests.rs` uses the helpers marked `pub(super)`. They take the method, the headers
// and the body from their caller, so keep them free of anything that only a `PATCH` means.

/// The sources the groups below name. No group names `extra`, so a change of
/// `blocking.toml` can take it out.
pub(super) const BLOCKING: &str = "[[source]]\nid = \"strict\"\nurl = \"https://lists.example.com/a\"\n\
\n\
[[source]]\nid = \"extra\"\nurl = \"https://lists.example.com/b\"\n";

/// The file the tests start from: a comment above the first block of each list, a group on a
/// list of sources and one on `all`, and a client with keys left out.
pub(super) const FILE: &str = "# the groups of the house\n\
[[group]]\n\
name = \"kids\"\n\
sources = [\"strict\"]\n\
block = [\"games.example.net\"]\n\
\n\
[[group]]\n\
name = \"guests\"\n\
sources = \"all\"\n\
blocking = false\n\
\n\
# the devices\n\
[[client]]\n\
name = \"tablet\"\n\
addresses = [\"192.0.2.10\"]\n\
group = \"kids\"\n\
\n\
[[client]]\n\
name = \"desk\"\n\
subnets = [\"198.51.100.0/24\"]\n";

pub(super) const JSON: (&str, &str) = ("content-type", "application/json");

/// A request of `uri`, from the socket's own uid where `local` is set.
pub(super) fn ask(
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
    local: bool,
) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::from(body.to_owned())).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    request
}

/// A `PATCH /api/clients` with a JSON body and these headers.
fn patch(headers: &[(&str, &str)], body: &str, local: bool) -> Request<Body> {
    let mut all = vec![JSON];
    all.extend_from_slice(headers);
    ask("PATCH", "/api/clients", &all, body, local)
}

/// A `PATCH /api/blocking` from the socket.
pub(super) fn patch_blocking(body: &str) -> Request<Body> {
    ask("PATCH", "/api/blocking", &[JSON], body, true)
}

/// A `GET /api/clients` from the socket.
pub(super) fn read() -> Request<Body> {
    ask("GET", "/api/clients", &[], "", true)
}

/// The text of `name` in the running generation, or `None` where it holds none.
pub(super) fn text_of(manager: &config::ConfigManager, name: &str) -> Option<String> {
    manager
        .file_of(Revision::new(running(manager)), &PathBuf::from(name))
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

pub(super) fn text(manager: &config::ConfigManager) -> Option<String> {
    text_of(manager, "clients.toml")
}

pub(super) fn replaced(manager: &config::ConfigManager, name: &str, content: &str) {
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from(name),
        content: content.to_owned(),
    };
    submit(manager, &format!("write-{name}"), payload);
}

/// The two files of the house.
pub(super) fn house(manager: &config::ConfigManager) {
    replaced(manager, "blocking.toml", BLOCKING);
    replaced(manager, "clients.toml", FILE);
}

/// How many generations the store holds. A refused change can take a revision number and adds no
/// generation, so a count of generations says how many changes applied.
pub(super) fn generations(manager: &config::ConfigManager) -> usize {
    manager.generations().revisions().len()
}

/// What a test holds still across a refusal: the text of the file, the revision, and the ledger.
pub(super) fn still(manager: &config::ConfigManager) -> (Option<String>, u64, usize, Vec<String>) {
    (
        text(manager),
        running(manager),
        generations(manager),
        actors(manager),
    )
}

/// A viewer is refused, no credential is refused, and an operator and an admin change the file.
/// A refusal leaves the file as it was.
#[tokio::test]
async fn an_operator_changes_clients_and_a_viewer_does_not() {
    let body = r#"{"client": [{"name": "desk", "addresses": ["192.0.2.11"]}]}"#;
    for (role, wanted) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, manager, token) = crate::testing::served_as(role);
        house(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        let bearer = format!("Bearer {token}");

        let answer = call(&router, patch(&[], body, false)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        assert_eq!(text(&manager).as_deref(), Some(FILE));

        let before = still(&manager);
        let answer = call(&router, patch(&[("authorization", &bearer)], body, false)).await;
        assert_eq!(answer.status, wanted, "{role:?}: {}", answer.body);
        if wanted == StatusCode::OK {
            assert_eq!(answer.json()["revision"], running(&manager));
            let written = text(&manager).unwrap();
            assert!(written.contains("192.0.2.11"), "{written}");
            assert!(!written.contains("tablet"), "{written}");
            let last = actors(&manager).remove(0);
            assert!(last.contains("tester"), "{last}");
            assert!(!last.contains("uid:"), "{last}");
        } else {
            assert_eq!(still(&manager), before);
        }
    }
}

/// The socket's own uid changes the file with no credential, and the row names `uid:998`. A
/// credential that arrives wins over it: a viewer's token or session is 403, an unknown one is
/// 401, an operator's session without its forgery token is 403, and none of them changes the
/// file, the revision or the ledger. An operator's credential on the socket names the account.
#[tokio::test]
async fn the_socket_proves_an_operator_of_clients_and_a_credential_wins() {
    let (_dir, state, manager, viewer) = crate::testing::served_as(Role::Viewer);
    house(&manager);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let viewer_cookie = session(&state);
    let csrf = ("x-csrf-token", "the-forgery-token");
    let body = r#"{"client": null}"#;
    let before = still(&manager);
    for (headers, wanted) in [
        (
            vec![("authorization", viewer.as_str())],
            StatusCode::FORBIDDEN,
        ),
        (
            vec![("cookie", viewer_cookie.as_str()), csrf],
            StatusCode::FORBIDDEN,
        ),
        (
            vec![("authorization", "Bearer guess.wrong")],
            StatusCode::UNAUTHORIZED,
        ),
        (
            vec![("cookie", "tadoru_session=nosuch.secret"), csrf],
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let answer = call(&socket, patch(&headers, body, true)).await;
        assert_eq!(answer.status, wanted, "{headers:?}: {}", answer.body);
        assert_eq!(still(&manager), before, "{headers:?}");
    }
    // No `Local`: the accept loop did not admit the uid.
    let answer = call(&socket, patch(&[], body, false)).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    assert_eq!(still(&manager), before);

    let (_dir, state, manager, operator) = crate::testing::served_as(Role::Operator);
    house(&manager);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let cookie = session(&state);
    let before = still(&manager);
    for headers in [
        vec![("cookie", cookie.as_str())],
        vec![("cookie", cookie.as_str()), ("x-csrf-token", "another")],
    ] {
        let answer = call(&socket, patch(&headers, body, true)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
        assert_eq!(still(&manager), before);
    }

    let answer = call(
        &socket,
        patch(
            &[],
            r#"{"client": [{"name": "desk", "subnets": ["198.51.100.0/24"]}]}"#,
            true,
        ),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(!text(&manager).unwrap().contains("tablet"));
    let last = actors(&manager).remove(0);
    assert!(last.contains("uid:998"), "{last}");

    let bearer = format!("Bearer {operator}");
    for (at, headers) in [
        vec![("authorization", bearer.as_str())],
        vec![("cookie", cookie.as_str()), csrf],
    ]
    .into_iter()
    .enumerate()
    {
        let body =
            format!(r#"{{"client": [{{"name": "desk{at}", "addresses": ["192.0.2.1{at}"]}}]}}"#);
        let answer = call(&socket, patch(&headers, &body, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "{headers:?}: {}",
            answer.body
        );
        let newest = actors(&manager).remove(0);
        assert!(newest.contains("tester"), "{newest}");
        assert!(!newest.contains("uid:"), "{newest}");
    }

    // The kernel's word counts on the socket alone.
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let answer = call(&router, patch(&[], body, true)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{door:?}");
    }
}

/// The tag is of the revision, whichever file moved it: a tag of a read of `clients.toml` that a
/// change of `blocking.toml` outdated is 409, and so is a tag of another record. The tag of the
/// running revision applies.
#[tokio::test]
async fn a_tag_that_another_file_moved_is_refused() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let old = call(&socket, read()).await.tag.unwrap();

    let moved = call(&socket, patch_blocking(r#"{"refresh_hours": 12}"#)).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    let revision = running(&manager);
    let count = generations(&manager);
    let foreign = format!("\"{revision}.{}\"", "0".repeat(32));
    for tag in [old.as_str(), foreign.as_str()] {
        let answer = call(
            &socket,
            patch(&[("if-match", tag)], r#"{"client": []}"#, true),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::CONFLICT,
            "{tag}: {}",
            answer.body
        );
        assert_eq!(text(&manager).as_deref(), Some(FILE));
        assert_eq!(running(&manager), revision);
        assert_eq!(generations(&manager), count);
    }

    let current = call(&socket, read()).await.tag.unwrap();
    let answer = call(
        &socket,
        patch(&[("if-match", &current)], r#"{"client": []}"#, true),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["revision"], running(&manager));
    assert_eq!(generations(&manager), count + 1);
}

/// A key names a change of one caller. The same caller and body again answer the first outcome
/// and spend no second revision. A refused change replays as `already-refused`. The same key from
/// another caller is judged on its own.
#[tokio::test]
async fn an_idempotency_key_of_clients_belongs_to_its_caller() {
    let (_dir, state, manager, token) = crate::testing::served();
    house(&manager);
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bearer = format!("Bearer {token}");
    let key = ("idempotency-key", "form-1");
    let headers = [("authorization", bearer.as_str()), key];
    let body = r#"{"client": [{"name": "desk", "addresses": ["192.0.2.11"]}]}"#;

    let first = call(&api, patch(&headers, body, false)).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let again = call(&api, patch(&headers, body, false)).await;
    assert_eq!(again.json(), first.json());
    assert_eq!(running(&manager), first.json()["revision"]);

    let refused_body = r#"{"client": [{"name": "default", "addresses": ["192.0.2.11"]}]}"#;
    let refused = [
        ("authorization", bearer.as_str()),
        ("idempotency-key", "form-2"),
    ];
    let answer = call(&api, patch(&refused, refused_body, false)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    let answer = call(&api, patch(&refused, refused_body, false)).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert!(answer.body.contains("already-refused"), "{}", answer.body);

    // The socket's uid with the first key is a command of its own.
    let other = r#"{"client": [{"name": "laptop", "addresses": ["192.0.2.12"]}]}"#;
    let answer = call(&socket, patch(&[key], other, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_ne!(answer.json()["command"], first.json()["command"]);
    assert!(text(&manager).unwrap().contains("laptop"));
}

/// What the route refuses before the applier, and what the applier refuses in this file and
/// across the two, each with its status, with the file and the revision left as they were. The
/// 400s of a body name the lists of `clients.toml`.
#[tokio::test]
async fn a_body_that_clients_cannot_take_is_refused() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let revision = running(&manager);
    let plain = call(
        &socket,
        ask(
            "PATCH",
            "/api/clients",
            &[("content-type", "text/plain")],
            r#"{"client": []}"#,
            true,
        ),
    )
    .await;
    assert_eq!(plain.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let group = |extra: &str| {
        format!(
            r#"{{"group": [{{"name": "kids", {extra}}}, {{"name": "guests", "sources": "all"}}]}}"#
        )
    };
    // The body, the status, words of the detail, and the setting that the problem names.
    let bad = StatusCode::BAD_REQUEST;
    let refused = StatusCode::UNPROCESSABLE_ENTITY;
    let cases: Vec<(String, StatusCode, &str, Option<&str>)> = vec![
        ("{}".into(), bad, "names no settings", None),
        (
            r#"{"client": {"name": "tv"}}"#.into(),
            bad,
            "client was sent as a value this body cannot carry. clients.toml holds no table of \
             settings, and its lists of tables, client or group, go as lists of objects",
            None,
        ),
        (
            r#"{"nosuch": [{"at": 1}]}"#.into(),
            bad,
            "Only a list of tables of clients.toml, client or group, takes objects",
            None,
        ),
        (
            r#"{"client": 18446744073709551615}"#.into(),
            bad,
            "client was sent as a number past what TOML holds",
            None,
        ),
        (
            r#"{"client": [{"name": "tv", "addresses": [null]}]}"#.into(),
            bad,
            "client[0].addresses holds null",
            None,
        ),
        // The policy sent back rather than `file`: two keys the file does not take.
        (r#"{"clients": [], "groups": []}"#.into(), refused, "clients", None),
        (r#"{"nosuch": null}"#.into(), refused, "nosuch", Some("nosuch")),
        (
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"], "nosuch": 1}]}"#.into(),
            refused,
            "holds the key \"nosuch\", which is not a key of a [[client]] block",
            Some("client[0]"),
        ),
        (r#"{"client": [1]}"#.into(), refused, "[[client]]", Some("client")),
        (
            r#"{"client": [{"name": "default", "addresses": ["192.0.2.30"]}]}"#.into(),
            refused,
            "default",
            Some("client[0].name"),
        ),
        (
            r#"{"client": [{"name": "Big TV", "addresses": ["192.0.2.30"]}]}"#.into(),
            refused,
            "not a client name",
            Some("client[0].name"),
        ),
        (
            r#"{"client": [{"name": "tv"}]}"#.into(),
            refused,
            "tv",
            Some("client[0]"),
        ),
        (
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"]}, {"name": "box", "addresses": ["192.0.2.30"]}]}"#.into(),
            refused,
            "192.0.2.30",
            Some("client[1].addresses"),
        ),
        (
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"], "group": "nobody"}]}"#.into(),
            refused,
            "no [[group]] in this file declares it",
            Some("client[0].group"),
        ),
        (
            group(r#""sources": "every""#),
            refused,
            "every",
            Some("group.kids.sources"),
        ),
        (
            group(r#""blocking": true"#),
            refused,
            "sources",
            Some("group.kids.sources"),
        ),
        (
            group(r#""sources": ["strict", "strict"]"#),
            refused,
            "strict",
            Some("group.kids.sources"),
        ),
        (
            group(r#""sources": "all", "mode": "loud""#),
            refused,
            "loud",
            Some("group.kids.mode"),
        ),
        (
            r#"{"group": [{"name": "Kids!", "sources": "all"}]}"#.into(),
            refused,
            "not a group name",
            Some("name"),
        ),
        // Across the two files: a source `blocking.toml` does not define.
        (
            group(r#""sources": ["nowhere"]"#),
            refused,
            "names the source nowhere, and no [[source]] in blocking.toml defines it",
            Some("group.kids.sources"),
        ),
    ];
    for (body, wanted, says, setting) in &cases {
        let answer = call(&socket, patch(&[], body, true)).await;
        assert_eq!(answer.status, *wanted, "{body}: {}", answer.body);
        let problem = answer.json();
        assert!(
            problem["detail"].as_str().unwrap().contains(says),
            "{body}: {}",
            answer.body
        );
        assert_eq!(problem["setting"].as_str(), *setting, "{body}");
        if *wanted == refused {
            assert_eq!(
                problem["file"]
                    .as_str()
                    .map(|file| file.ends_with("clients.toml")),
                Some(true),
                "{body}"
            );
        }
        assert_eq!(text(&manager).as_deref(), Some(FILE), "{body}");
        assert_eq!(running(&manager), revision, "{body}");
    }
}

/// The bounds of the file: 64 groups counting `default`, and 64 selectors across the three lists
/// of one client.
#[tokio::test]
async fn the_bounds_of_clients_are_refused_at_the_route() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let groups = |count: usize, default: bool| {
        let mut list: Vec<serde_json::Value> = (0..count)
            .map(|at| json!({"name": format!("g{at}"), "sources": "all"}))
            .collect();
        if default {
            list.push(json!({"name": "default", "sources": "all"}));
        }
        json!({"client": [], "group": list}).to_string()
    };
    let answer = call(&socket, patch(&[], &groups(64, false), true)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert!(
        answer.body.contains("`default` is one of them"),
        "{}",
        answer.body
    );
    assert_eq!(text(&manager).as_deref(), Some(FILE));

    let addresses: Vec<String> = (0..30).map(|at| format!("192.0.2.{at}")).collect();
    let subnets: Vec<String> = (0..30).map(|at| format!("10.{at}.0.0/16")).collect();
    let arrived: Vec<String> = (0..5).map(|at| format!("10.255.0.{at}")).collect();
    let wide = json!({"client": [{"name": "wide", "addresses": addresses, "subnets": subnets, "arrived_on": arrived}]});
    let answer = call(&socket, patch(&[], &wide.to_string(), true)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(text(&manager).as_deref(), Some(FILE));

    let answer = call(&socket, patch(&[], &groups(63, true), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        call(&socket, read()).await.json()["groups"]
            .as_array()
            .unwrap()
            .len(),
        64
    );
}

/// A group renamed in `group` alone, while a client still names it, is refused. With both lists
/// in one body it is one revision, and the comment above each first block stays.
#[tokio::test]
async fn a_group_is_renamed_with_its_clients_in_one_body() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let groups = json!([
        {"name": "children", "sources": ["strict"], "block": ["games.example.net"]},
        {"name": "guests", "sources": "all", "blocking": false},
    ]);
    let alone = json!({"group": groups});
    let answer = call(&socket, patch(&[], &alone.to_string(), true)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert!(
        answer
            .body
            .contains("puts the client tablet in the group kids"),
        "{}",
        answer.body
    );
    assert_eq!(answer.json()["setting"], "client[0].group");
    assert_eq!(text(&manager).as_deref(), Some(FILE));

    let count = generations(&manager);
    let both = json!({
        "group": groups,
        "client": [
            {"name": "tablet", "addresses": ["192.0.2.10"], "group": "children"},
            {"name": "desk", "subnets": ["198.51.100.0/24"]},
        ],
    });
    let answer = call(&socket, patch(&[], &both.to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(generations(&manager), count + 1);
    assert_eq!(
        text(&manager).unwrap(),
        FILE.replace("\"kids\"", "\"children\"")
    );
}

/// A group that a `[[regex]]` of `blocking.toml` names cannot go from `clients.toml`, and the
/// refusal names the rule.
#[tokio::test]
async fn a_group_a_pattern_names_cannot_go() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let rule = call(
        &socket,
        patch_blocking(r#"{"regex": [{"pattern": "^ads\\.", "groups": ["guests"]}]}"#),
    )
    .await;
    assert_eq!(rule.status, StatusCode::OK, "{}", rule.body);
    let revision = running(&manager);
    let answer = call(
        &socket,
        patch(
            &[],
            r#"{"group": [{"name": "kids", "sources": ["strict"]}]}"#,
            true,
        ),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    let problem = answer.json();
    assert_eq!(problem["setting"], "regex[0].groups", "{}", answer.body);
    assert!(
        problem["file"].as_str().unwrap().ends_with("blocking.toml"),
        "{}",
        answer.body
    );
    assert_eq!(text(&manager).as_deref(), Some(FILE));
    assert_eq!(running(&manager), revision);
}

/// `[[group]] name = "default"` replaces the built-in default group. `group: null` takes every
/// group out, refused while a client names one and applied where none does, and then `default`
/// is the built-in group again.
#[tokio::test]
async fn the_default_group_is_written_and_taken_out() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let answer = call(&socket, patch(&[], r#"{"group": null}"#, true)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    assert_eq!(text(&manager).as_deref(), Some(FILE));

    let quiet = json!({
        "client": [{"name": "desk", "subnets": ["198.51.100.0/24"]}],
        "group": [{"name": "default", "sources": "all", "blocking": false}],
    });
    let answer = call(&socket, patch(&[], &quiet.to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let groups = call(&socket, read()).await.json()["groups"].clone();
    assert_eq!(groups.as_array().unwrap().len(), 1, "{groups}");
    assert_eq!(groups[0]["name"], "default");
    assert_eq!(groups[0]["blocking"], false);

    for body in [r#"{"group": []}"#, r#"{"group": null}"#] {
        let answer = call(&socket, patch(&[], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        let groups = call(&socket, read()).await.json()["groups"].clone();
        assert_eq!(groups[0]["name"], "default", "{body}");
        assert_eq!(groups[0]["blocking"], true, "{body}");
        let file = text(&manager).unwrap();
        assert!(!file.contains("[[group]]"), "{body}: {file}");
        assert!(
            file.contains("# the groups of the house\n"),
            "{body}: {file}"
        );
    }
}

/// An empty list and `null` take every client out, and the comment above the first block stays.
/// Both give the same file.
#[tokio::test]
async fn an_empty_list_or_null_takes_every_client_out() {
    let mut written = Vec::new();
    for body in [r#"{"client": []}"#, r#"{"client": null}"#] {
        let (_dir, state, manager, _) = crate::testing::served();
        house(&manager);
        let socket = crate::testing::router(state, crate::Door::Socket);
        let answer = call(&socket, patch(&[], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        let file = text(&manager).unwrap();
        assert!(!file.contains("[[client]]"), "{body}: {file}");
        assert!(file.contains("# the devices\n"), "{body}: {file}");
        assert!(file.contains("name = \"guests\""), "{file}");
        written.push(file);
    }
    assert_eq!(written[0], written[1]);
}

/// A server whose write path the test holds: the two files of the house when `house` is set, else
/// `blocking.toml` alone and no `clients.toml`.
pub(super) fn held(house_too: bool) -> Held {
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let (dir, state, manager, _, writer) =
        crate::testing::served_holding(Role::Admin, std::sync::Arc::clone(&hold));
    drop(writer);
    replaced(&manager, "blocking.toml", BLOCKING);
    if house_too {
        replaced(&manager, "clients.toml", FILE);
    } else if text(&manager).is_some() {
        submit(
            &manager,
            "gone",
            config::Payload::DeleteFile {
                path: PathBuf::from("clients.toml"),
            },
        );
    }
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    Held {
        _dir: dir,
        state,
        manager,
        hold,
        router,
    }
}

pub(super) struct Held {
    _dir: tempfile::TempDir,
    pub(super) state: crate::ApiState,
    pub(super) manager: std::sync::Arc<config::ConfigManager>,
    hold: std::sync::Arc<crate::testing::Hold>,
    router: axum::Router,
}

/// Clears the hold of a held write path when it goes, on a failure too, so a change held in the
/// check of the applier is let go rather than left waiting.
struct Release(std::sync::Arc<crate::testing::Hold>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0
            .held
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Wait until `ready`, about five seconds at most, and fail with `what` after that.
async fn until(what: &str, ready: impl Fn() -> bool) {
    for _ in 0..5000 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(ready(), "{what}");
}

impl Held {
    /// `first` and `second` at once, in that order for certain: `first` holds the lock of the
    /// applier in its check while `second` is sent, and is let go once `second` has taken its
    /// place in the queue of the write path, which it takes just before it waits on that lock.
    /// Each wait is bounded, and a failure lets the held change go.
    pub(super) async fn in_order(
        &self,
        first: Request<Body>,
        second: Request<Body>,
    ) -> (Answer, Answer) {
        use std::sync::atomic::Ordering;
        let entered = self.hold.entered.load(Ordering::SeqCst);
        let free = self.state.writing.available_permits();
        self.hold.held.store(true, Ordering::SeqCst);
        let release = Release(std::sync::Arc::clone(&self.hold));
        let router = self.router.clone();
        let one = tokio::spawn(async move { call(&router, first).await });
        until("the first change never reached the applier", || {
            self.hold.entered.load(Ordering::SeqCst) > entered
        })
        .await;
        let router = self.router.clone();
        let two = tokio::spawn(async move { call(&router, second).await });
        until("the second change never reached the write path", || {
            self.state.writing.available_permits() + 2 <= free
        })
        .await;
        drop(release);
        (one.await.unwrap(), two.await.unwrap())
    }
}

/// A first request that never reaches the applier fails the helper within its bound, rather than
/// waiting for ever.
#[tokio::test]
#[should_panic(expected = "the first change never reached the applier")]
async fn a_held_pair_whose_first_never_applies_fails_in_time() {
    let held = held(true);
    held.in_order(read(), read()).await;
}

/// On a generation without the file, a change adds it. Two changes held to overlap, with no
/// `If-Match`, both apply in either order, as two revisions, and the file holds both: neither
/// hears a conflict or a refusal about a file it did not see.
#[tokio::test]
async fn two_writers_of_an_absent_clients_file_both_apply() {
    let client = r#"{"client": [{"name": "desk", "addresses": ["192.0.2.11"]}]}"#;
    let group = r#"{"group": [{"name": "kids", "sources": "all"}]}"#;
    for (first, second) in [(client, group), (group, client)] {
        let held = held(false);
        assert_eq!(text(&held.manager), None);
        let count = generations(&held.manager);
        let (one, two) = held
            .in_order(patch(&[], first, true), patch(&[], second, true))
            .await;
        for answer in [&one, &two] {
            assert_eq!(answer.status, StatusCode::OK, "{first}: {}", answer.body);
            assert!(
                !answer.body.contains("is not in the configuration"),
                "{}",
                answer.body
            );
        }
        assert!(one.json()["revision"].as_u64() < two.json()["revision"].as_u64());
        assert_eq!(generations(&held.manager), count + 2);
        let file = text(&held.manager).unwrap();
        assert!(file.contains("name = \"desk\""), "{file}");
        assert!(file.contains("name = \"kids\""), "{file}");
    }
}

/// On a generation without the file, a change that leaves it empty adds no file and spends no
/// revision, as on `blocking.toml`.
#[tokio::test]
async fn an_empty_change_of_an_absent_file_adds_nothing() {
    for (uri, name, body) in [
        (
            "/api/clients",
            "clients.toml",
            r#"{"client": [], "group": []}"#,
        ),
        ("/api/clients", "clients.toml", r#"{"client": null}"#),
        ("/api/blocking", "blocking.toml", r#"{"block": []}"#),
    ] {
        let (_dir, state, manager, _) = crate::testing::served();
        if text_of(&manager, name).is_some() {
            submit(
                &manager,
                "gone",
                config::Payload::DeleteFile {
                    path: PathBuf::from(name),
                },
            );
        }
        let revision = running(&manager);
        let count = generations(&manager);
        let socket = crate::testing::router(state, crate::Door::Socket);
        let answer = call(&socket, ask("PATCH", uri, &[JSON], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        assert_eq!(answer.json()["revision"], revision, "{body}");
        assert_eq!(text_of(&manager, name), None, "{body}");
        assert_eq!(generations(&manager), count, "{body}");
    }
}

/// Whether the running revision passes both checks across the two files: each source that a
/// group names is defined, and each group that a pattern names is declared.
pub(super) fn consistent(state: &crate::ApiState) -> bool {
    let snapshot = state.live.snapshot();
    let defined: Vec<&str> = snapshot
        .blocking
        .sources()
        .iter()
        .map(|source| source.id().as_str())
        .collect();
    let declared: Vec<&str> = snapshot
        .clients
        .groups()
        .iter()
        .map(|group| group.name.as_str())
        .collect();
    let sources = snapshot
        .clients
        .groups()
        .iter()
        .all(|group| match &group.sources {
            settings::clients::Selection::AllEnabled => true,
            settings::clients::Selection::Only(ids) => {
                ids.iter().all(|id| defined.contains(&id.as_str()))
            }
        });
    let patterns = snapshot.blocking.patterns().iter().all(|rule| {
        rule.groups
            .iter()
            .flatten()
            .all(|name| declared.contains(&name.as_str()))
    });
    sources && patterns
}

/// A change of each file held to overlap, where either can land but not both, in each order: the
/// first answers 200 and the second 422 with the setting across the files, and the revision that
/// runs passes both checks. Once a group takes a source the other change drops, and once a pattern
/// names a group the other change takes out.
#[tokio::test]
async fn two_files_changed_at_once_never_disagree() {
    let late = r#"{"group": [{"name": "kids", "sources": ["strict"], "block": ["games.example.net"]}, {"name": "guests", "sources": "all", "blocking": false}, {"name": "late", "sources": ["extra"]}]}"#;
    let no_extra = r#"{"source": [{"id": "strict", "url": "https://lists.example.com/a"}]}"#;
    let no_guests =
        r#"{"group": [{"name": "kids", "sources": ["strict"], "block": ["games.example.net"]}]}"#;
    let pattern = r#"{"regex": [{"pattern": "^ads\\.", "groups": ["guests"]}]}"#;
    for (clients, blocking, setting) in [
        (late, no_extra, "group.late.sources"),
        (no_guests, pattern, "regex[0].groups"),
    ] {
        for clients_first in [true, false] {
            let held = held(true);
            let count = generations(&held.manager);
            let (one, two) = if clients_first {
                held.in_order(patch(&[], clients, true), patch_blocking(blocking))
                    .await
            } else {
                held.in_order(patch_blocking(blocking), patch(&[], clients, true))
                    .await
            };
            let case = format!("{setting}, clients first {clients_first}");
            assert_eq!(one.status, StatusCode::OK, "{case}: {}", one.body);
            assert_eq!(
                two.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{case}: {}",
                two.body
            );
            assert_eq!(two.json()["setting"], setting, "{case}: {}", two.body);
            assert_eq!(generations(&held.manager), count + 1, "{case}");
            assert!(consistent(&held.state), "{case}");
        }
    }
}

/// `file` of a read sent back is no change: the two lists compare after the check, so the same
/// revision answers and the text stays byte for byte. With one client added, it is one revision,
/// the comments stay by place, and the read after holds every other entry as it was, `null` keys
/// and all, and the policy that the check gives them.
#[tokio::test]
async fn the_file_of_a_read_sent_back_changes_nothing() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let before = call(&socket, read()).await.json();
    let revision = running(&manager);
    let count = generations(&manager);
    let answer = call(&socket, patch(&[], &before["file"].to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["revision"], revision);
    assert_eq!(running(&manager), revision);
    assert_eq!(generations(&manager), count);
    assert_eq!(text(&manager).as_deref(), Some(FILE));

    let mut file = before["file"].clone();
    file["client"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "phone", "addresses": null, "subnets": null, "arrived_on": ["10.9.9.1"], "group": "guests"}));
    let answer = call(&socket, patch(&[], &file.to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(generations(&manager), count + 1);
    let written = text(&manager).unwrap();
    assert_eq!(
        written,
        format!(
            "{FILE}\n[[client]]\nname = \"phone\"\narrived_on = [\"10.9.9.1\"]\ngroup = \"guests\"\n"
        )
    );

    let after = call(&socket, read()).await.json();
    let null = serde_json::Value::Null;
    assert_eq!(
        after["file"],
        json!({
            "group": [
                {"name": "kids", "sources": ["strict"], "blocking": null, "allow": null, "block": ["games.example.net"], "mode": null, "block_v4": null, "block_v6": null, "cname_blocking": null, "canary": null, "private_relay": null},
                {"name": "guests", "sources": "all", "blocking": false, "allow": null, "block": null, "mode": null, "block_v4": null, "block_v6": null, "cname_blocking": null, "canary": null, "private_relay": null},
            ],
            "client": [
                {"name": "tablet", "addresses": ["192.0.2.10"], "subnets": null, "arrived_on": null, "group": "kids"},
                {"name": "desk", "addresses": null, "subnets": ["198.51.100.0/24"], "arrived_on": null, "group": null},
                {"name": "phone", "addresses": null, "subnets": null, "arrived_on": ["10.9.9.1"], "group": "guests"},
            ],
        })
    );
    assert_ne!(after["file"]["client"][1]["group"], json!("default"));
    assert_eq!(after["file"]["client"][1]["arrived_on"], null);
    // The checked policy: the `null` keys take the defaults of the check.
    assert_eq!(
        after["clients"],
        json!([
            {"name": "default", "group": "default", "addresses": [], "subnets": [], "arrived_on": []},
            {"name": "tablet", "group": "kids", "addresses": ["192.0.2.10"], "subnets": [], "arrived_on": []},
            {"name": "desk", "group": "default", "addresses": [], "subnets": ["198.51.100.0/24"], "arrived_on": []},
            {"name": "phone", "group": "guests", "addresses": [], "subnets": [], "arrived_on": ["10.9.9.1"]},
        ])
    );
    assert_eq!(after["groups"], before["groups"]);
    assert_eq!(
        after["groups"][1]["blocking"], true,
        "kids takes the default of blocking"
    );
}
