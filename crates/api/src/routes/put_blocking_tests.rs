//! `PUT /api/blocking`: who may replace the file, the headers of a change, what the file must be,
//! the bytes as sent, an absent file, and two writers. The helpers of `patch_blocking_tests.rs`
//! take the method and the headers from the test, so they serve a `PUT` as they serve a `PATCH`.

use std::path::PathBuf;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

use super::patch_blocking_tests::{
    Answer, FILE, actors, ask, call, replaced, running, session, submit, text,
};

/// A whole file other than [`FILE`], so a replace shows.
const OTHER: &str =
    "# a quieter house\nmode = \"nodata\"\n\n[[block]]\nname = \"tracker.example\"\n";

/// A `PUT` of `body` with these headers, from the socket's own uid where `local` is set.
fn put(headers: &[(&str, &str)], body: &str, local: bool) -> Request<Body> {
    ask("PUT", headers, body, local)
}

/// The bytes and the scope of `blocking.toml` in the stored file set of the running generation.
fn stored(manager: &config::ConfigManager) -> Option<(Vec<u8>, config::Scope)> {
    manager
        .generations()
        .files(Revision::new(running(manager)))
        .unwrap()
        .remove(&PathBuf::from("blocking.toml"))
}

/// A generation without `blocking.toml`.
fn absent(manager: &config::ConfigManager) {
    if text(manager).is_some() {
        let path = PathBuf::from("blocking.toml");
        submit(manager, "gone", config::Payload::DeleteFile { path });
    }
    assert_eq!(stored(manager), None);
}

/// A viewer is refused, no credential is refused, and an operator and an admin replace the file.
/// A refusal leaves the file as it was.
#[tokio::test]
async fn an_operator_replaces_blocking_and_a_viewer_does_not() {
    for (role, wanted) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, manager, token) = crate::testing::served_as(role);
        replaced(&manager, FILE);
        let before = running(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        let bearer = format!("Bearer {token}");

        let answer = call(&router, put(&[], OTHER, false)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        assert_eq!(text(&manager).as_deref(), Some(FILE));

        let answer = call(&router, put(&[("authorization", &bearer)], OTHER, false)).await;
        assert_eq!(answer.status, wanted, "{role:?}: {}", answer.body);
        if wanted == StatusCode::OK {
            assert_eq!(running(&manager), before + 1);
            assert_eq!(answer.json()["revision"], running(&manager));
            assert_eq!(text(&manager).as_deref(), Some(OTHER));
            let last = actors(&manager).remove(0);
            assert!(last.contains("tester"), "{last}");
            assert!(!last.contains("uid:"), "{last}");
        } else {
            assert_eq!(text(&manager).as_deref(), Some(FILE));
            assert_eq!(running(&manager), before);
        }
    }
}

/// The socket's own uid replaces the file with no credential, and the row names `uid:998`. A
/// credential that arrives wins over it: a viewer's token or session, an unknown token or
/// session, and an operator's session without its forgery token are refused and write nothing.
/// An operator's token or session acts as the account. The kernel's word counts on the socket
/// alone.
#[tokio::test]
async fn the_socket_proves_an_operator_of_blocking_and_a_credential_wins() {
    let (_dir, state, manager, viewer) = crate::testing::served_as(Role::Viewer);
    replaced(&manager, FILE);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let viewer_cookie = session(&state);
    let csrf = ("x-csrf-token", "the-forgery-token");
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
        let answer = call(&socket, put(&headers, OTHER, true)).await;
        assert_eq!(answer.status, wanted, "{headers:?}: {}", answer.body);
    }
    // No `Local`: the accept loop did not admit the uid.
    let answer = call(&socket, put(&[], OTHER, false)).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    assert_eq!(text(&manager).as_deref(), Some(FILE));
    assert!(actors(&manager).iter().all(|actor| !actor.contains("uid:")));

    let (_dir, state, manager, operator) = crate::testing::served_as(Role::Operator);
    replaced(&manager, FILE);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let cookie = session(&state);
    for headers in [
        vec![("cookie", cookie.as_str())],
        vec![("cookie", cookie.as_str()), ("x-csrf-token", "another")],
    ] {
        let answer = call(&socket, put(&headers, OTHER, true)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    }
    assert_eq!(text(&manager).as_deref(), Some(FILE));
    assert!(actors(&manager).iter().all(|actor| !actor.contains("uid:")));

    let answer = call(&socket, put(&[], OTHER, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(text(&manager).as_deref(), Some(OTHER));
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
        let body = format!("refresh_hours = {}\n", 8 + at);
        let answer = call(&socket, put(&headers, &body, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "{headers:?}: {}",
            answer.body
        );
        assert_eq!(text(&manager), Some(body));
        let newest = actors(&manager).remove(0);
        assert!(newest.contains("tester"), "{newest}");
        assert!(!newest.contains("uid:"), "{newest}");
    }

    let held = text(&manager);
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let answer = call(&router, put(&[], FILE, true)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{door:?}");
    }
    assert_eq!(text(&manager), held);
}

/// A tag read before a write to **another** file landed is 409, and so is a tag of another
/// record: the tag names the whole configuration. `blocking.toml` stays as it was. The tag of the
/// running revision applies, and the next read answers the new text with the new tag.
#[tokio::test]
async fn a_stale_tag_after_any_change_is_refused_and_the_file_stays() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let old = call(&socket, ask("GET", &[], "", true)).await.tag.unwrap();

    submit(
        &manager,
        "another-file",
        config::Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: String::from("max_retries"),
            value: String::from("4"),
        },
    );
    let revision = running(&manager);
    let foreign = format!("\"{revision}.{}\"", "0".repeat(32));
    for tag in [old.as_str(), foreign.as_str()] {
        let answer = call(&socket, put(&[("if-match", tag)], OTHER, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::CONFLICT,
            "{tag}: {}",
            answer.body
        );
        assert_eq!(text(&manager).as_deref(), Some(FILE));
        assert_eq!(running(&manager), revision);
    }

    let current = call(&socket, ask("GET", &[], "", true)).await.tag.unwrap();
    let answer = call(&socket, put(&[("if-match", &current)], OTHER, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let read = call(&socket, ask("GET", &[("accept", "text/plain")], "", true)).await;
    assert_eq!(read.body, OTHER);
    assert_eq!(
        read.tag.unwrap(),
        crate::entity_tag::tag_of_for_tests(&manager, running(&manager))
    );
}

/// A key names a change of one caller. The same caller and body again answer the first outcome
/// and spend no second revision. A refused replace replays as `already-refused`. The same key from
/// another caller is a change of its own.
#[tokio::test]
async fn an_idempotency_key_belongs_to_its_caller() {
    let (_dir, state, manager, token) = crate::testing::served();
    replaced(&manager, FILE);
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bearer = format!("Bearer {token}");
    let key = ("idempotency-key", "form-1");
    let headers = [("authorization", bearer.as_str()), key];

    let first = call(&api, put(&headers, OTHER, false)).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    // Another write in between: the replay still answers the first outcome and writes nothing.
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from("blocking.toml"),
        content: FILE.to_owned(),
    };
    submit(&manager, "in-between", payload);
    let after = running(&manager);
    let again = call(&api, put(&headers, OTHER, false)).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.json(), first.json());
    assert_eq!(running(&manager), after);
    assert_eq!(text(&manager).as_deref(), Some(FILE));

    let refused = [
        ("authorization", bearer.as_str()),
        ("idempotency-key", "form-2"),
    ];
    let bad = "refresh_hours = 0\n";
    let answer = call(&api, put(&refused, bad, false)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    let answer = call(&api, put(&refused, bad, false)).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert!(answer.body.contains("already-refused"), "{}", answer.body);

    // The socket's uid with the same keys is judged on its own.
    let answer = call(&socket, put(&[("idempotency-key", "form-2")], bad, true)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    let answer = call(&socket, put(&[key], OTHER, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_ne!(answer.json()["command"], first.json()["command"]);
    assert_eq!(answer.json()["revision"], running(&manager));
    assert_eq!(text(&manager).as_deref(), Some(OTHER));
}

/// The refusal of `answer`: its status, its `type`, and the setting it names, if any.
fn refusal(answer: &Answer) -> (StatusCode, String, Option<String>) {
    let json = answer.json();
    let kind = json["type"].as_str().unwrap_or_default().to_owned();
    (
        answer.status,
        kind,
        json["setting"].as_str().map(str::to_owned),
    )
}

/// What the file must be, each refused with its class, the setting it names, the file byte for
/// byte as it was and no revision spent: TOML that does not read, a key the file does not take at
/// the top and inside each list, a value out of its range, the combinations that only the check
/// of the whole file refuses, a group that only the check across files knows is missing, a JSON
/// body, and a body that is not text.
#[tokio::test]
async fn a_file_that_blocking_cannot_take_is_refused() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let before = running(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let invalid = "/problems/invalid-configuration";
    let source = |rest: &str| format!("[[source]]\nid = \"ours\"\n{rest}");
    let cases: Vec<(String, Option<&str>)> = vec![
        // A parse that fails before there are settings names none, and an unknown key names its table.
        (String::from("mode = \n"), None),
        (String::from("[[block]\nname = \"a.example\"\n"), None),
        (String::from("nosuch = 1\n"), None),
        (
            source("url = \"https://lists.example/o.txt\"\nnosuch = 1\n"),
            Some("source[0]"),
        ),
        (
            String::from("[[block]]\nname = \"a.example\"\nnosuch = 1\n"),
            Some("block[0]"),
        ),
        (
            String::from("[[allow]]\nname = \"a.example\"\nnosuch = 1\n"),
            Some("allow[0]"),
        ),
        (
            String::from("[[regex]]\npattern = \"ads\"\nnosuch = 1\n"),
            Some("regex[0]"),
        ),
        (String::from("{\"mode\": \"nodata\"}"), None),
        (String::from("mode = \"loud\"\n"), Some("mode")),
        (String::from("refresh_hours = 0\n"), Some("refresh_hours")),
        (String::from("mode = \"address\"\n"), Some("mode")),
        (
            source("url = \"https://lists.example/o.txt\"\npath = \"o.txt\"\n"),
            Some("source[0]"),
        ),
        (source(""), Some("source[0]")),
        (
            format!(
                "{}{}",
                source("url = \"https://lists.example/o.txt\"\n"),
                "[[source]]\nid = \"more\"\nurl = \"ftp://lists.example/o.txt\"\n"
            ),
            Some("source[1].url"),
        ),
        (
            String::from("[[regex]]\npattern = \"ads\"\naction = \"allow\"\nmode = \"nodata\"\n"),
            Some("regex[0].mode"),
        ),
        (
            String::from("[[regex]]\npattern = \"ads\"\ngroups = [\"nosuch\"]\n"),
            Some("regex[0].groups"),
        ),
    ];
    for (body, setting) in &cases {
        // The same body again with no key, under another content type, is the same change, and a
        // refused change without a key is judged again, so it is refused for the same reason: the
        // content type is not part of the change.
        for (content, again) in [(None, false), (Some("application/json"), true)] {
            let headers: Vec<(&str, &str)> = content
                .map(|kind| ("content-type", kind))
                .into_iter()
                .collect();
            let answer = call(&socket, put(&headers, body, true)).await;
            if again {
                assert_eq!(refusal(&answer).2.as_deref(), *setting, "{body}");
                assert_ne!(refusal(&answer).1, "/problems/already-refused", "{body}");
                assert_eq!(text(&manager).as_deref(), Some(FILE), "{body}");
                assert_eq!(running(&manager), before, "{body}");
                continue;
            }
            let (status, kind, named) = refusal(&answer);
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {}",
                answer.body
            );
            assert_eq!(kind, invalid, "{body}: {}", answer.body);
            match setting {
                Some(setting) => assert!(
                    named
                        .as_deref()
                        .is_some_and(|named| named.ends_with(setting)),
                    "{body}: {}",
                    answer.body
                ),
                // A file that does not read names its line and no setting.
                None => {
                    assert_eq!(named, None, "{body}: {}", answer.body);
                    assert!(answer.json()["line"].is_u64(), "{body}: {}", answer.body);
                }
            }
            assert_eq!(
                answer.json()["file"]
                    .as_str()
                    .map(|file| file.ends_with("blocking.toml")),
                Some(true)
            );
            assert_eq!(text(&manager).as_deref(), Some(FILE), "{body}");
            assert_eq!(running(&manager), before, "{body}");
        }
    }

    let mut request = Request::builder().method("PUT").uri("/api/blocking");
    request = request.header("content-type", "text/plain");
    let mut request = request.body(Body::from(vec![b'm', 0xff, b'\n'])).unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let answer = call(&socket, request).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(refusal(&answer).1, "/problems/unreadable-body");
    assert_eq!(text(&manager).as_deref(), Some(FILE));
    assert_eq!(running(&manager), before);
}

/// The stored generation holds the bytes of the body, whatever the content type says: line ends
/// of CRLF, no newline at the end, a comment in another script. The read answers the values.
#[tokio::test]
async fn the_file_is_stored_byte_for_byte() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    for (at, content) in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
        Some("application/json"),
    ]
    .into_iter()
    .enumerate()
    {
        let body = format!(
            "# ブロックの一覧 — the lists\r\nmode = \"nodata\"\r\n\r\nrefresh_hours = {}",
            6 + at
        );
        let headers: Vec<(&str, &str)> = content
            .map(|kind| ("content-type", kind))
            .into_iter()
            .collect();
        let answer = call(&socket, put(&headers, &body, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "{content:?}: {}",
            answer.body
        );
        assert_eq!(stored(&manager).unwrap().0, body.as_bytes(), "{content:?}");
        let read = call(&socket, ask("GET", &[], "", true)).await;
        assert_eq!(read.json()["mode"], "nodata");
        assert_eq!(read.json()["refresh_hours"], 6 + at);
    }
}

/// On a generation without the file, the text read answers empty text and a tag, and a `PUT` of
/// the empty body with that tag adds an empty file: one revision, its row, the shared scope.
/// A replace is the text of the file, and an absent file and an empty file are two things on
/// purpose, while an `Unset` there adds nothing and spends no revision. The same text again spends
/// no revision, and an empty body over a file that holds settings puts each back to its default.
#[tokio::test]
async fn an_absent_file_is_added_and_an_empty_body_empties_it() {
    let (_dir, state, manager, _) = crate::testing::served();
    absent(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let before = running(&manager);

    let answer = call(
        &socket,
        ask(
            "PATCH",
            &[("content-type", "application/json")],
            r#"{"mode": null}"#,
            true,
        ),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(running(&manager), before);
    assert_eq!(stored(&manager), None);

    let read = call(&socket, ask("GET", &[("accept", "text/plain")], "", true)).await;
    assert_eq!((read.status, read.body.as_str()), (StatusCode::OK, ""));
    let tag = read.tag.unwrap();
    let answer = call(&socket, put(&[("if-match", &tag)], "", true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(running(&manager), before + 1);
    assert_eq!(stored(&manager), Some((Vec::new(), config::Scope::Shared)));
    let row = manager.audit(UnixSeconds::new(0), 1).unwrap().remove(0);
    assert_eq!(row.revision, Some(Revision::new(before + 1)));
    assert!(row.summary.contains("blocking.toml"), "{}", row.summary);

    let answer = call(&socket, put(&[], "", true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["revision"], before + 1);
    assert_eq!(running(&manager), before + 1);

    let answer = call(&socket, put(&[], FILE, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        stored(&manager),
        Some((FILE.as_bytes().to_vec(), config::Scope::Shared))
    );
    let answer = call(&socket, put(&[], "", true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(text(&manager).as_deref(), Some(""));
    let read = call(&socket, ask("GET", &[], "", true)).await;
    assert_eq!(read.json()["mode"], "zero");
    assert_eq!(read.json()["block"], serde_json::json!([]));
}

/// Two replaces of different text at once, with no `If-Match`, on a generation without the file:
/// both apply as two revisions, and the file holds the text of the later one. Neither is refused
/// about a file it did not see.
#[tokio::test]
async fn two_writers_of_an_absent_file_the_later_wins() {
    let (_dir, state, manager, _) = crate::testing::served();
    absent(&manager);
    let before = running(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (first, second) = tokio::join!(
        call(&socket, put(&[], FILE, true)),
        call(&socket, put(&[], OTHER, true)),
    );
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    assert_eq!(running(&manager), before + 2);
    let later = if first.json()["revision"] == before + 2 {
        FILE
    } else {
        OTHER
    };
    assert_eq!(text(&manager).as_deref(), Some(later));
}

/// A body of the bound of one configuration file is taken, and one byte past it is 413 before the
/// handler reads it, on `PUT` and on `PATCH`. A whole valid `blocking.toml` can fill the bound, so
/// the 1 MiB of `server.toml` would refuse it.
#[tokio::test]
async fn a_file_up_to_the_bound_of_one_file_is_taken() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bound = usize::try_from(settings::MAX_FILE_BYTES).unwrap();
    let tail = "\nmode = \"nodata\"\n";
    let full = format!("#{}{tail}", "x".repeat(bound - 1 - tail.len()));
    assert_eq!(full.len(), bound);
    let answer = call(&socket, put(&[], &full, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(stored(&manager).unwrap().0, full.as_bytes());

    let before = running(&manager);
    let over = format!("#{full}");
    let answer = call(&socket, put(&[], &over, true)).await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body
    );
    assert_eq!(running(&manager), before);

    // A `PATCH` past 1 MiB reaches the handler, and one past the bound does not.
    let note = |length: usize| {
        format!(
            r#"{{"block": [{{"name": "a.example", "note": "{}"}}]}}"#,
            "n".repeat(length)
        )
    };
    let json = ("content-type", "application/json");
    let answer = call(&socket, ask("PATCH", &[json], &note(2 << 20), true)).await;
    assert_ne!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body
    );
    let answer = call(&socket, ask("PATCH", &[json], &note(bound), true)).await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body
    );
    assert_eq!(running(&manager), before);
}
