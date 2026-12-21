//! `PUT /api/clients`: who may replace the file, the headers of a change, what the file and the
//! other file must be, the bytes as sent, an absent file, the bound of a body, and two writers.
//! The helpers of `patch_clients_tests.rs`
//! take the method and the headers from the test, so they serve a `PUT` as they serve a `PATCH`.

use std::path::PathBuf;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

use super::patch_blocking_tests::{Answer, actors, call, running, session, submit};
use super::patch_clients_tests::{
    FILE, JSON, ask, consistent, generations, held, house, patch_blocking, read, still, text,
};

/// A whole file other than [`FILE`], so a replace shows.
const OTHER: &str = "# a smaller house\n[[group]]\nname = \"kids\"\nsources = \"all\"\n\n\
[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.40\"]\ngroup = \"kids\"\n";

/// The `[[group]]` block of [`FILE`] that no client names and a pattern can.
const GUESTS: &str = "[[group]]\nname = \"guests\"\nsources = \"all\"\nblocking = false\n\n";

/// A `PUT /api/clients` of `body` with these headers, from the socket's own uid where `local` is
/// set.
fn put(headers: &[(&str, &str)], body: &str, local: bool) -> Request<Body> {
    ask("PUT", "/api/clients", headers, body, local)
}

/// The bytes and the scope of `clients.toml` in the stored file set of the running generation.
fn stored(manager: &config::ConfigManager) -> Option<(Vec<u8>, config::Scope)> {
    manager
        .generations()
        .files(Revision::new(running(manager)))
        .unwrap()
        .remove(&PathBuf::from("clients.toml"))
}

/// The file, the revision and the count of generations: what a refusal of the applier leaves as
/// it was. Its ledger gains the row of the refusal.
fn unchanged(manager: &config::ConfigManager) -> (Option<String>, u64, usize) {
    let (text, revision, generations, _) = still(manager);
    (text, revision, generations)
}

/// A generation without `clients.toml`.
fn absent(manager: &config::ConfigManager) {
    if text(manager).is_some() {
        let path = PathBuf::from("clients.toml");
        submit(manager, "gone", config::Payload::DeleteFile { path });
    }
    assert_eq!(stored(manager), None);
}

/// A viewer is refused, no credential is refused, and an operator and an admin replace the file.
/// A refusal leaves the file, the revision and the ledger as they were.
#[tokio::test]
async fn an_operator_replaces_clients_and_a_viewer_does_not() {
    for (role, wanted) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, manager, token) = crate::testing::served_as(role);
        house(&manager);
        let before = still(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        let bearer = format!("Bearer {token}");

        let answer = call(&router, put(&[], OTHER, false)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        assert_eq!(still(&manager), before);

        let answer = call(&router, put(&[("authorization", &bearer)], OTHER, false)).await;
        assert_eq!(answer.status, wanted, "{role:?}: {}", answer.body);
        if wanted == StatusCode::OK {
            assert_eq!(running(&manager), before.1 + 1);
            assert_eq!(answer.json()["revision"], running(&manager));
            assert_eq!(text(&manager).as_deref(), Some(OTHER));
            let last = actors(&manager).remove(0);
            assert!(last.contains("tester"), "{last}");
            assert!(!last.contains("uid:"), "{last}");
        } else {
            assert_eq!(still(&manager), before);
        }
    }
}

/// The socket's own uid replaces the file with no credential, and the row names `uid:998`. A
/// credential that arrives wins over it: a viewer's token or session is 403, an unknown one is
/// 401, an operator's session without its forgery token is 403, and none of them changes the
/// file, the revision or the ledger. An operator's credential on the socket names the account.
/// The kernel's word counts on the socket alone.
#[tokio::test]
async fn the_socket_proves_an_operator_of_clients_and_a_credential_wins() {
    let (_dir, state, manager, viewer) = crate::testing::served_as(Role::Viewer);
    house(&manager);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let viewer_cookie = session(&state);
    let csrf = ("x-csrf-token", "the-forgery-token");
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
        let answer = call(&socket, put(&headers, OTHER, true)).await;
        assert_eq!(answer.status, wanted, "{headers:?}: {}", answer.body);
        assert_eq!(still(&manager), before, "{headers:?}");
    }
    // No `Local`: the accept loop did not admit the uid.
    let answer = call(&socket, put(&[], OTHER, false)).await;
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
        let answer = call(&socket, put(&headers, OTHER, true)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
        assert_eq!(still(&manager), before);
    }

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
        let body = format!("[[client]]\nname = \"desk{at}\"\naddresses = [\"192.0.2.1{at}\"]\n");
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

    let before = still(&manager);
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let answer = call(&router, put(&[], FILE, true)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{door:?}");
    }
    assert_eq!(still(&manager), before);
}

/// A tag of a read of `clients.toml` that a change of `blocking.toml` outdated is 409, and so is
/// a tag of another record: the tag names the whole configuration. The file stays as it was. The
/// tag of the running revision applies, and the next read answers the new text with the new tag.
#[tokio::test]
async fn a_tag_that_another_file_moved_is_refused() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let old = call(&socket, read()).await.tag.unwrap();

    let moved = call(&socket, patch_blocking(r#"{"refresh_hours": 12}"#)).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    let before = unchanged(&manager);
    let foreign = format!("\"{}.{}\"", before.1, "0".repeat(32));
    for tag in [old.as_str(), foreign.as_str()] {
        let answer = call(&socket, put(&[("if-match", tag)], OTHER, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::CONFLICT,
            "{tag}: {}",
            answer.body
        );
        assert_eq!(unchanged(&manager), before);
    }

    let current = call(&socket, read()).await.tag.unwrap();
    let answer = call(&socket, put(&[("if-match", &current)], OTHER, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(generations(&manager), before.2 + 1);
    let read = call(
        &socket,
        ask("GET", "/api/clients", &[("accept", "text/plain")], "", true),
    )
    .await;
    assert_eq!(read.body, OTHER);
    assert_eq!(
        read.tag.unwrap(),
        crate::entity_tag::tag_of_for_tests(&manager, running(&manager))
    );
}

/// A key names a change of one caller. The same caller and body again answer the first outcome
/// and spend no second revision, even after another write. A refused replace replays as
/// `already-refused`. The same key from another caller is judged on its own.
#[tokio::test]
async fn an_idempotency_key_of_clients_belongs_to_its_caller() {
    let (_dir, state, manager, token) = crate::testing::served();
    house(&manager);
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bearer = format!("Bearer {token}");
    let key = ("idempotency-key", "form-1");
    let headers = [("authorization", bearer.as_str()), key];

    let first = call(&api, put(&headers, OTHER, false)).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from("clients.toml"),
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
    let bad = "[[client]]\nname = \"default\"\naddresses = [\"192.0.2.11\"]\n";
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

/// The refusal of `answer`: its status, its `type`, the setting it names and the file.
fn refusal(answer: &Answer) -> (StatusCode, String, Option<String>, Option<String>) {
    let json = answer.json();
    let field = |name: &str| json[name].as_str().map(str::to_owned);
    (
        answer.status,
        field("type").unwrap_or_default(),
        field("setting"),
        field("file"),
    )
}

/// What the file must be, each refused with 422, the setting it names and the file it names, with
/// the file byte for byte, the revision and the generations as they were: TOML that
/// does not read, a key the file does not take at the top and in each list, the checks of a
/// client and of a group, the bounds, a JSON body, the two checks across the files, and a body
/// that is not text.
#[tokio::test]
async fn a_file_that_clients_cannot_take_is_refused() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let rule = r#"{"regex": [{"pattern": "^ads\\.", "groups": ["guests"]}]}"#;
    let answer = call(&socket, patch_blocking(rule)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let before = unchanged(&manager);
    let client = |rest: &str| format!("[[client]]\nname = \"tv\"\n{rest}");
    let group = |rest: &str| format!("{GUESTS}[[group]]\nname = \"kids\"\n{rest}");
    let groups = (0..64)
        .map(|at| format!("[[group]]\nname = \"g{at}\"\nsources = \"all\"\n"))
        .collect::<Vec<_>>()
        .join("\n");
    let selectors = (0..65)
        .map(|at| format!("\"10.0.{}.{}\"", at / 250, at % 250))
        .collect::<Vec<_>>()
        .join(", ");
    // The body, the end of the setting it names (none where it does not read; an unknown key names its table), and the file.
    let cases: Vec<(String, Option<&str>, &str)> = vec![
        ("[[client]\nname = \"tv\"\n".into(), None, "clients.toml"),
        ("nosuch = 1\n".into(), None, "clients.toml"),
        (
            client("addresses = [\"192.0.2.30\"]\nnosuch = 1\n"),
            Some("client[0]"),
            "clients.toml",
        ),
        (
            group("sources = \"all\"\nnosuch = 1\n"),
            Some("group[1]"),
            "clients.toml",
        ),
        ("{\"client\": []}".into(), None, "clients.toml"),
        (
            "[[client]]\nname = \"default\"\naddresses = [\"192.0.2.30\"]\n".into(),
            Some("client[0].name"),
            "clients.toml",
        ),
        (
            "[[client]]\nname = \"Big TV\"\naddresses = [\"192.0.2.30\"]\n".into(),
            Some("client[0].name"),
            "clients.toml",
        ),
        (client(""), Some("client[0]"), "clients.toml"),
        (
            format!(
                "{}\n[[client]]\nname = \"box\"\naddresses = [\"192.0.2.30\"]\n",
                client("addresses = [\"192.0.2.30\"]")
            ),
            Some("client[1].addresses"),
            "clients.toml",
        ),
        (
            client("addresses = [\"192.0.2.30\"]\ngroup = \"nobody\"\n"),
            Some("client[0].group"),
            "clients.toml",
        ),
        (
            client(&format!("addresses = [{selectors}]\n")),
            Some("client[0]"),
            "clients.toml",
        ),
        (
            group("sources = \"every\"\n"),
            Some("group.kids.sources"),
            "clients.toml",
        ),
        (
            group("blocking = true\n"),
            Some("group.kids.sources"),
            "clients.toml",
        ),
        (
            group("sources = \"all\"\nmode = \"loud\"\n"),
            Some("group.kids.mode"),
            "clients.toml",
        ),
        (format!("{GUESTS}{groups}"), Some("group"), "clients.toml"),
        // Across the two files: a source `blocking.toml` does not define, and a group gone that
        // a pattern of `blocking.toml` names.
        (
            group("sources = [\"nowhere\"]\n"),
            Some("group.kids.sources"),
            "clients.toml",
        ),
        (OTHER.into(), Some("regex[0].groups"), "blocking.toml"),
    ];
    for (body, setting, file) in &cases {
        let headers = [("content-type", "application/json")];
        let answer = call(&socket, put(&headers, body, true)).await;
        let (status, kind, named, named_file) = refusal(&answer);
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {}",
            answer.body
        );
        assert_eq!(kind, "/problems/invalid-configuration", "{body}");
        match setting {
            Some(setting) => assert!(
                named
                    .as_deref()
                    .is_some_and(|named| named.ends_with(setting)),
                "{body}: {}",
                answer.body
            ),
            None => {
                assert_eq!(named, None, "{body}: {}", answer.body);
                assert!(answer.json()["line"].is_u64(), "{body}: {}", answer.body);
            }
        }
        assert!(
            named_file.is_some_and(|named| named.ends_with(file)),
            "{body}: {}",
            answer.body
        );
        assert_eq!(unchanged(&manager), before, "{body}");
        assert_eq!(stored(&manager).unwrap().0, FILE.as_bytes(), "{body}");
    }

    let mut request = put(&[("content-type", "text/plain")], "", true);
    *request.body_mut() = Body::from(vec![b'#', 0xff, b'\n']);
    let answer = call(&socket, request).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(refusal(&answer).1, "/problems/unreadable-body");
    assert_eq!(unchanged(&manager), before);
}

/// The stored generation holds the bytes of the body, whatever the content type says: line ends
/// of CRLF, no newline at the end, a comment in another script. The read answers the values.
#[tokio::test]
async fn the_clients_file_is_stored_byte_for_byte() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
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
            "# 家の機械 — the devices\r\n[[client]]\r\nname = \"tv\"\r\n\r\naddresses = [\"192.0.2.{at}\"]"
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
        // The first entry is the built-in `default`.
        let clients = call(&socket, read()).await.json()["clients"].clone();
        assert_eq!(clients[1]["name"], "tv", "{clients}");
        assert_eq!(
            clients[1]["addresses"][0],
            format!("192.0.2.{at}"),
            "{clients}"
        );
    }
}

/// On a generation without the file, a `PATCH` that sets an empty list adds nothing, while a `PUT`
/// of the empty body with the tag of the text read adds an empty file: one revision, its row, the
/// shared scope. A replace names the file whole, and the operator wrote that text as the file.
/// The same text again spends no revision, and an empty body over a file that holds clients and
/// groups takes them all out.
#[tokio::test]
async fn an_absent_clients_file_is_added_and_an_empty_body_empties_it() {
    let (_dir, state, manager, _) = crate::testing::served();
    absent(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let before = running(&manager);

    let empty = r#"{"client": []}"#;
    let answer = call(&socket, ask("PATCH", "/api/clients", &[JSON], empty, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(running(&manager), before);
    assert_eq!(stored(&manager), None);

    let text_read = ask("GET", "/api/clients", &[("accept", "text/plain")], "", true);
    let read_back = call(&socket, text_read).await;
    assert_eq!(
        (read_back.status, read_back.body.as_str()),
        (StatusCode::OK, "")
    );
    let tag = read_back.tag.unwrap();
    let answer = call(&socket, put(&[("if-match", &tag)], "", true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(running(&manager), before + 1);
    assert_eq!(stored(&manager), Some((Vec::new(), config::Scope::Shared)));
    let row = manager.audit(UnixSeconds::new(0), 1).unwrap().remove(0);
    assert_eq!(row.revision, Some(Revision::new(before + 1)));
    assert!(row.summary.contains("clients.toml"), "{}", row.summary);

    let answer = call(&socket, put(&[], "", true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["revision"], before + 1);
    assert_eq!(running(&manager), before + 1);

    let answer = call(&socket, put(&[], OTHER, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        stored(&manager),
        Some((OTHER.as_bytes().to_vec(), config::Scope::Shared))
    );
    let answer = call(&socket, put(&[], "", true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(text(&manager).as_deref(), Some(""));
    let policy = call(&socket, read()).await.json();
    assert_eq!(policy["clients"].as_array().unwrap().len(), 1, "{policy}");
    assert_eq!(policy["clients"][0]["name"], "default");
    assert_eq!(policy["groups"].as_array().unwrap().len(), 1, "{policy}");
    assert_eq!(policy["groups"][0]["name"], "default");
}

/// Two replaces of different text held to overlap, with no `If-Match`, on a generation without
/// the file, in each order: both apply as two revisions, and the file holds the text of the one
/// that came second. Neither is refused about a file it did not see.
#[tokio::test]
async fn two_writers_of_an_absent_clients_file_the_later_wins() {
    let one = "[[client]]\nname = \"desk\"\naddresses = [\"192.0.2.11\"]\n";
    for (first, second) in [(one, OTHER), (OTHER, one)] {
        let held = held(false);
        assert_eq!(text(&held.manager), None);
        let count = generations(&held.manager);
        let (early, late) = held
            .in_order(put(&[], first, true), put(&[], second, true))
            .await;
        for answer in [&early, &late] {
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        }
        assert!(early.json()["revision"].as_u64() < late.json()["revision"].as_u64());
        assert_eq!(generations(&held.manager), count + 2);
        assert_eq!(text(&held.manager).as_deref(), Some(second));
    }
}

/// A replace of `clients.toml` and a change of `blocking.toml` held to overlap, where either can
/// land but not both, in each order: the first answers 200, the second 422 with the setting
/// across the files, and the revision that runs passes both checks. Once a group takes a source
/// the other change drops, and once a pattern names a group the replace leaves out.
#[tokio::test]
async fn a_replace_and_a_change_of_blocking_never_disagree() {
    let late = format!("{FILE}\n[[group]]\nname = \"late\"\nsources = [\"extra\"]\n");
    let no_extra = r#"{"source": [{"id": "strict", "url": "https://lists.example.com/a"}]}"#;
    let no_guests = FILE.replace(GUESTS, "");
    assert_ne!(no_guests, FILE);
    let pattern = r#"{"regex": [{"pattern": "^ads\\.", "groups": ["guests"]}]}"#;
    for (clients, blocking, setting) in [
        (late.as_str(), no_extra, "group.late.sources"),
        (no_guests.as_str(), pattern, "regex[0].groups"),
    ] {
        for clients_first in [true, false] {
            let held = held(true);
            let count = generations(&held.manager);
            let (one, two) = if clients_first {
                held.in_order(put(&[], clients, true), patch_blocking(blocking))
                    .await
            } else {
                held.in_order(patch_blocking(blocking), put(&[], clients, true))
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

/// A body of the bound of one configuration file is taken, and one byte past it is 413 before the
/// handler reads it, with the file and the revision as they were.
#[tokio::test]
async fn a_clients_file_up_to_the_bound_of_one_file_is_taken() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bound = usize::try_from(settings::MAX_FILE_BYTES).unwrap();
    let tail = "\n[[group]]\nname = \"kids\"\nsources = \"all\"\n";
    let full = format!("#{}{tail}", "x".repeat(bound - 1 - tail.len()));
    assert_eq!(full.len(), bound);
    let answer = call(&socket, put(&[], &full, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(stored(&manager).unwrap().0, full.as_bytes());

    let before = still(&manager);
    let answer = call(&socket, put(&[], &format!("#{full}"), true)).await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body
    );
    assert_eq!(still(&manager), before);
}
