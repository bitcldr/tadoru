//! `POST /api/clients/check`: the dry run of a change of `clients.toml`. A JSON body is checked as
//! `PATCH /api/clients` applies it, and a `text/plain` body as `PUT /api/clients` applies the same
//! text. So each test sends a check, then its save, and compares the two answers. A check writes no
//! row and leaves the file as it was. The checks that read `blocking.toml` too run in a check as in
//! a save.

use std::path::PathBuf;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use tadoru_core::Role;

use super::patch_blocking_tests::{Answer, actors, call, running, submit};
use super::patch_clients_tests::{FILE, JSON, ask, generations, house, patch_blocking, read, text};

const TEXT: (&str, &str) = ("content-type", "text/plain; charset=utf-8");

/// A check of `body` with these headers, from the socket's own uid where `local` is set.
fn check(headers: &[(&str, &str)], body: &str, local: bool) -> Request<Body> {
    ask("POST", "/api/clients/check", headers, body, local)
}

/// The save that a check of the same headers and body speaks for: `PATCH` for JSON, `PUT` for text.
fn save(headers: &[(&str, &str)], body: &str) -> Request<Body> {
    let method = if headers.contains(&TEXT) {
        "PUT"
    } else {
        "PATCH"
    };
    ask(method, "/api/clients", headers, body, true)
}

/// A request of `uri` from the socket's own uid, with a body of raw bytes.
fn raw(method: &str, uri: &str, kind: (&str, &str), body: &[u8]) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(kind.0, kind.1)
        .body(Body::from(body.to_vec()))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

/// The members of a problem that a check and its save share. The `instance` of a save names its
/// own row, and a check has none.
fn problem(answer: &Answer) -> serde_json::Value {
    let mut problem = answer.json();
    problem.as_object_mut().unwrap().remove("instance");
    problem
}

/// What a check must leave as it was: the rows of the ledger, the revision, the generations and
/// the file.
fn seen(manager: &config::ConfigManager) -> (usize, u64, usize, Option<String>) {
    (
        manager.audit(UnixSeconds::new(0), 10_000).unwrap().len(),
        running(manager),
        generations(manager),
        text(manager),
    )
}

/// The tag of a read of the running revision.
async fn tag(router: &axum::Router) -> String {
    call(router, read()).await.tag.unwrap()
}

/// A refusal to compare: the content type, the body, the setting that it names (none where it names
/// a line), and the file that it names.
type Case = (
    (&'static str, &'static str),
    String,
    Option<&'static str>,
    &'static str,
);

/// A client entry of one address, as JSON.
fn one_client(address: &str) -> String {
    format!(r#"{{"client": [{{"name": "tv", "addresses": ["{address}"]}}]}}"#)
}

/// Who may check: a viewer and no credential are refused, and an operator and an admin get the
/// answer. On the socket the uid needs no credential, and a credential that arrives wins over it:
/// a viewer's token is refused, with no fall back to the socket. The kernel's word counts on the
/// socket alone. No answer writes anything. `patch_clients_tests.rs` holds the other credentials
/// on the socket, through the same `writer_or_socket`.
#[tokio::test]
async fn the_check_has_the_callers_of_the_save() {
    let body = one_client("192.0.2.30");
    for (role, wanted) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, manager, token) = crate::testing::served_as(role);
        house(&manager);
        let before = seen(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        let bearer = format!("Bearer {token}");
        let answer = call(&router, check(&[JSON], &body, false)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        let answer = call(
            &router,
            check(&[JSON, ("authorization", &bearer)], &body, false),
        )
        .await;
        assert_eq!(answer.status, wanted, "{role:?}: {}", answer.body);
        assert_eq!(seen(&manager), before);
    }

    let (_dir, state, manager, viewer) = crate::testing::served_as(Role::Viewer);
    house(&manager);
    let before = seen(&manager);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let answer = call(
        &socket,
        check(&[JSON, ("authorization", viewer.as_str())], &body, true),
    )
    .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    // No `Local`: the accept loop did not admit the uid.
    let answer = call(&socket, check(&[JSON], &body, false)).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let answer = call(&router, check(&[JSON], &body, true)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{door:?}");
    }
    let answer = call(&socket, check(&[JSON], &body, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(seen(&manager), before);
    assert!(actors(&manager).iter().all(|actor| !actor.contains("uid:")));
}

/// The check says what its save says. Each body is checked, which writes nothing, then saved: a
/// JSON body with `PATCH`, a text body with `PUT`. A refusal is the same problem, with the same
/// `file` and `setting`, apart from its `instance`. That holds for the refusals that read
/// `blocking.toml` too: a group naming a source that it does not define, and a group gone that
/// one of its `[[regex]]` rules names, which names the rule in `blocking.toml`. The repeat of a
/// refused save, without a key, is judged again by the check and by the save. A change that
/// passes is checked against the running revision and is not `unchanged`.
#[tokio::test]
async fn the_check_says_what_its_save_says() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let rule = r#"{"regex": [{"pattern": "^ads\\.", "groups": ["guests"]}]}"#;
    let answer = call(&socket, patch_blocking(rule)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let group = |extra: &str| {
        format!(
            r#"{{"group": [{{"name": "kids", {extra}}}, {{"name": "guests", "sources": "all"}}]}}"#
        )
    };
    let guests = "[[group]]\nname = \"guests\"\nsources = \"all\"\n\n";
    let kids = |rest: &str| format!("{guests}[[group]]\nname = \"kids\"\n{rest}");
    let cases: Vec<Case> = vec![
        (
            JSON,
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"], "nosuch": 1}]}"#.into(),
            Some("client[0]"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"client": [{"name": "default", "addresses": ["192.0.2.30"]}]}"#.into(),
            Some("client[0].name"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"client": [{"name": "tv"}]}"#.into(),
            Some("client[0]"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"]}, {"name": "box", "addresses": ["192.0.2.30"]}]}"#.into(),
            Some("client[1].addresses"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"]}, {"name": "box", "addresses": ["192.0.2.31"]}, {"name": "hub", "subnets": ["192.0.2.0/24", "nonsense"]}]}"#.into(),
            Some("client[2].subnets"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"]}, {"name": "box", "subnets": ["192.0.2.30/32"]}]}"#.into(),
            Some("client[1].subnets"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"client": [{"name": "tv", "addresses": ["192.0.2.30"], "group": "nobody"}]}"#.into(),
            Some("client[0].group"),
            "clients.toml",
        ),
        (
            JSON,
            group(r#""sources": "every""#),
            Some("group.kids.sources"),
            "clients.toml",
        ),
        (
            JSON,
            group(r#""sources": "all", "mode": "loud""#),
            Some("group.kids.mode"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"nosuch": null}"#.into(),
            Some("nosuch"),
            "clients.toml",
        ),
        // Across the two files, as JSON.
        (
            JSON,
            group(r#""sources": ["nowhere"]"#),
            Some("group.kids.sources"),
            "clients.toml",
        ),
        (
            JSON,
            r#"{"group": [{"name": "kids", "sources": ["strict"]}]}"#.into(),
            Some("regex[0].groups"),
            "blocking.toml",
        ),
        (
            TEXT,
            "[[client]\nname = \"tv\"\n".into(),
            None,
            "clients.toml",
        ),
        (TEXT, "nosuch = 1\n".into(), None, "clients.toml"),
        (
            TEXT,
            "[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.30\"]\n\n[[client]]\nname = \"box\"\nsubnets = [\"nonsense\"]\n".into(),
            Some("client[1].subnets"),
            "clients.toml",
        ),
        (
            TEXT,
            kids("sources = \"all\"\nmode = \"loud\"\n"),
            Some("group.kids.mode"),
            "clients.toml",
        ),
        // Across the two files, as text.
        (
            TEXT,
            kids("sources = [\"nowhere\"]\n"),
            Some("group.kids.sources"),
            "clients.toml",
        ),
        (
            TEXT,
            "[[group]]\nname = \"kids\"\nsources = \"all\"\n".into(),
            Some("regex[0].groups"),
            "blocking.toml",
        ),
    ];
    for (kind, body, setting, file) in &cases {
        let before = seen(&manager);
        let checked = call(&socket, check(&[*kind], body, true)).await;
        assert_eq!(seen(&manager), before, "{body}");
        let saved = call(&socket, save(&[*kind], body)).await;
        assert_eq!(
            saved.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {}",
            saved.body
        );
        assert_eq!(checked.status, saved.status, "{body}: {}", checked.body);
        assert_eq!(problem(&checked), problem(&saved), "{body}");
        let named = checked.json();
        match setting {
            Some(setting) => assert_eq!(
                named["setting"].as_str(),
                Some(*setting),
                "{body}: {}",
                checked.body
            ),
            None => {
                assert!(named.get("setting").is_none(), "{body}: {}", checked.body);
                assert!(named["line"].is_u64(), "{body}: {}", checked.body);
            }
        }
        assert!(
            named["file"]
                .as_str()
                .is_some_and(|named| named.ends_with(file)),
            "{body}: {}",
            checked.body
        );
        assert_eq!(text(&manager).as_deref(), Some(FILE), "{body}");

        // The same body again, with no key, is judged again, by the check and by the save alike,
        // so both give the refusal of the change rather than `already-refused`.
        let again = call(&socket, check(&[*kind], body, true)).await;
        let saved = call(&socket, save(&[*kind], body)).await;
        assert_eq!(again.status, checked.status, "{body}: {}", again.body);
        assert_eq!(problem(&again), problem(&saved), "{body}");
        assert_eq!(problem(&again), problem(&checked), "{body}");
    }

    let tv = format!("{FILE}\n[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.31\"]\n");
    for (kind, body) in [(JSON, one_client("192.0.2.30")), (TEXT, tv)] {
        let before = seen(&manager);
        let checked = call(&socket, check(&[kind], &body, true)).await;
        assert_eq!(checked.status, StatusCode::OK, "{body}: {}", checked.body);
        assert_eq!(seen(&manager), before, "{body}");
        let answer = checked.json();
        assert_eq!(answer["revision"], before.1, "{body}");
        assert_eq!(answer["unchanged"], false, "{body}");
        assert!(answer.get("command").is_none(), "{body}");
        let saved = call(&socket, save(&[kind], &body)).await;
        assert_eq!(saved.status, StatusCode::OK, "{body}: {}", saved.body);
        assert_eq!(saved.json()["revision"], running(&manager), "{body}");
        assert!(running(&manager) > before.1, "{body}");
    }
}

/// `Idempotency-Key` as the save reads it. A key that is empty, blank or not text is the 400 of the
/// save. A key of an applied change answers `unchanged` with that command and its revision. A key
/// of a refused change answers `already-refused`. A new key on a change that writes what runs is
/// not `unchanged`, as its save makes a revision, while the same change with no key is. No check
/// writes a row, so each key stays free for its save.
#[tokio::test]
async fn a_key_is_read_as_the_save_reads_it() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let body = one_client("192.0.2.30");
    for key in [&b""[..], b"   ", b"caf\xff"] {
        let value = HeaderValue::from_bytes(key).unwrap();
        let mut checked = check(&[JSON], &body, true);
        checked
            .headers_mut()
            .insert("idempotency-key", value.clone());
        let mut saved = save(&[JSON], &body);
        saved.headers_mut().insert("idempotency-key", value);
        let before = seen(&manager);
        let (checked, saved) = (call(&socket, checked).await, call(&socket, saved).await);
        assert_eq!(
            checked.status,
            StatusCode::BAD_REQUEST,
            "{key:?}: {}",
            checked.body
        );
        assert_eq!(problem(&checked), problem(&saved), "{key:?}");
        assert_eq!(seen(&manager), before, "{key:?}");
    }

    let applied = call(&socket, save(&[JSON, ("idempotency-key", "k1")], &body)).await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    let answer = call(
        &socket,
        check(&[JSON, ("idempotency-key", "k1")], &body, true),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["unchanged"], true);
    assert_eq!(answer.json()["command"], applied.json()["command"]);
    assert_eq!(answer.json()["revision"], applied.json()["revision"]);

    let refused = r#"{"client": [{"name": "default", "addresses": ["192.0.2.30"]}]}"#;
    let saved = call(&socket, save(&[JSON, ("idempotency-key", "k2")], refused)).await;
    assert_eq!(
        saved.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        saved.body
    );
    let answer = call(
        &socket,
        check(&[JSON, ("idempotency-key", "k2")], refused, true),
    )
    .await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert_eq!(answer.json()["type"], "/problems/already-refused");

    let before = seen(&manager);
    let keyed = call(
        &socket,
        check(&[JSON, ("idempotency-key", "k3")], &body, true),
    )
    .await;
    assert_eq!(keyed.status, StatusCode::OK, "{}", keyed.body);
    assert_eq!(keyed.json()["unchanged"], false);
    let bare = call(&socket, check(&[JSON], &body, true)).await;
    assert_eq!(bare.json()["unchanged"], true, "{}", bare.body);
    assert_eq!(seen(&manager), before);
    let saved = call(&socket, save(&[JSON, ("idempotency-key", "k3")], &body)).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert!(running(&manager) > before.1);
}

/// `If-Match` as the save reads it: `*`, the tag of the running revision, a list that holds it, a
/// tag from before a write, a tag of another record, a weak tag, a revision alone, an empty list
/// and a field that is no list of tags. For each form, the check and the save of the same change
/// answer alike, and a refusal leaves the file. A check that passed with a tag says nothing of a
/// write of `blocking.toml` that lands after it: the save with that tag is then 409.
#[tokio::test]
async fn if_match_is_read_as_the_save_reads_it() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let old = tag(&socket).await;
    submit(
        &manager,
        "another-file",
        config::Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: String::from("max_retries"),
            value: String::from("4"),
        },
    );
    for at in 0..9u32 {
        let current = tag(&socket).await;
        let revision = running(&manager);
        let form = match at {
            0 => String::from("*"),
            1 => current.clone(),
            2 => format!("{old}, {current}"),
            3 => old.clone(),
            4 => format!("\"{revision}.{}\"", "0".repeat(32)),
            5 => format!("W/{current}"),
            6 => format!("\"{revision}\""),
            7 => String::from(","),
            _ => String::from("not a tag"),
        };
        let body = one_client(&format!("192.0.2.{}", 30 + at));
        let headers = [JSON, ("if-match", form.as_str())];
        let before = seen(&manager);
        let checked = call(&socket, check(&headers, &body, true)).await;
        assert_eq!(seen(&manager), before, "{form}");
        let saved = call(&socket, save(&headers, &body)).await;
        assert_eq!(checked.status, saved.status, "{form}: {}", checked.body);
        if saved.status == StatusCode::OK {
            assert!(at < 3, "{form}");
        } else {
            assert_eq!(problem(&checked), problem(&saved), "{form}");
            assert_eq!(text(&manager), before.3, "{form}");
        }
    }

    let current = tag(&socket).await;
    let headers = [JSON, ("if-match", current.as_str())];
    let body = one_client("192.0.2.50");
    let answer = call(&socket, check(&headers, &body, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let moved = call(&socket, patch_blocking(r#"{"refresh_hours": 6}"#)).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    let saved = call(&socket, save(&headers, &body)).await;
    assert_eq!(saved.status, StatusCode::CONFLICT, "{}", saved.body);
    assert_eq!(saved.json()["type"], "/problems/stale-revision");
}

/// The content type picks the save that a check speaks for. A check takes `application/json` and
/// `text/plain` alone, with any parameter and in any case, and the browser's
/// `text/plain;charset=UTF-8` is text. Any other type, or none, is 415, as `PATCH` answers a JSON
/// body under it, while `PUT` takes the text under it. Under another type, a body that is not
/// UTF-8 is 415 before it is decoded, on the other two check routes too, where `PATCH` decodes it first and answers 400. A JSON
/// object sent as text is read as TOML, as `PUT` reads it. A body that is not UTF-8 and an empty
/// object are the 400 of the save.
#[tokio::test]
async fn the_content_type_picks_the_save() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let json = one_client("192.0.2.30");
    for (at, kind) in [
        None,
        Some("application/x-www-form-urlencoded"),
        Some("application/toml"),
        Some("text/html"),
        Some("application/octet-stream"),
    ]
    .into_iter()
    .enumerate()
    {
        let headers: Vec<(&str, &str)> = kind
            .map(|kind| ("content-type", kind))
            .into_iter()
            .collect();
        let before = seen(&manager);
        let checked = call(&socket, check(&headers, &json, true)).await;
        assert_eq!(
            checked.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{kind:?}"
        );
        assert_eq!(checked.json()["type"], "/problems/wrong-content-type");
        let patched = call(&socket, ask("PATCH", "/api/clients", &headers, &json, true)).await;
        assert_eq!(
            patched.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{kind:?}"
        );
        assert_eq!(seen(&manager), before, "{kind:?}");
        let file = format!(
            "[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.{}\"]\n",
            40 + at
        );
        let put = call(&socket, ask("PUT", "/api/clients", &headers, &file, true)).await;
        assert_eq!(put.status, StatusCode::OK, "{kind:?}: {}", put.body);
    }

    for (kind, body) in [
        ("application/json; charset=utf-8", one_client("192.0.2.60")),
        (
            "text/plain;charset=UTF-8",
            String::from("[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.61\"]\n"),
        ),
        (
            "TEXT/PLAIN",
            String::from("[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.62\"]\n"),
        ),
    ] {
        let answer = call(&socket, check(&[("content-type", kind)], &body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{kind}: {}", answer.body);
        assert_eq!(answer.json()["unchanged"], false, "{kind}");
    }

    let form = ("content-type", "application/x-www-form-urlencoded");
    let checked = call(&socket, raw("POST", "/api/clients/check", form, b"m\xff\n")).await;
    assert_eq!(
        checked.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "{}",
        checked.body
    );
    assert_eq!(checked.json()["type"], "/problems/wrong-content-type");
    // The rule of the shared check, so the other two check routes answer the same.
    for uri in ["/api/server/check", "/api/node/check"] {
        let checked = call(&socket, raw("POST", uri, form, b"m\xff\n")).await;
        assert_eq!(
            checked.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{uri}: {}",
            checked.body
        );
        assert_eq!(
            checked.json()["type"],
            "/problems/wrong-content-type",
            "{uri}"
        );
    }
    let patched = call(&socket, raw("PATCH", "/api/clients", form, b"m\xff\n")).await;
    assert_eq!(patched.status, StatusCode::BAD_REQUEST, "{}", patched.body);

    let sent = r#"{"client": []}"#;
    let checked = call(&socket, check(&[TEXT], sent, true)).await;
    let put = call(&socket, ask("PUT", "/api/clients", &[TEXT], sent, true)).await;
    assert_eq!(
        checked.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        checked.body
    );
    assert_eq!(problem(&checked), problem(&put));

    for (kind, body) in [(TEXT, &b"m\xff\n"[..]), (JSON, b"{}")] {
        let method = if kind == TEXT { "PUT" } else { "PATCH" };
        let checked = call(&socket, raw("POST", "/api/clients/check", kind, body)).await;
        let saved = call(&socket, raw(method, "/api/clients", kind, body)).await;
        assert_eq!(checked.status, StatusCode::BAD_REQUEST, "{}", checked.body);
        assert_eq!(problem(&checked), problem(&saved));
    }
}

/// On a generation without `clients.toml`, a check of a change with an entry and of a text each
/// pass, are not `unchanged`, and leave the generation without the file. A change that leaves it
/// empty is `unchanged`, as its save adds no file and spends no revision. On the file, `file` of a
/// read sent back is `unchanged` too.
#[tokio::test]
async fn an_absent_file_is_checked_as_empty() {
    let (_dir, state, manager, _) = crate::testing::served();
    house(&manager);
    submit(
        &manager,
        "gone",
        config::Payload::DeleteFile {
            path: PathBuf::from("clients.toml"),
        },
    );
    let socket = crate::testing::router(state, crate::Door::Socket);
    let before = seen(&manager);
    assert_eq!(before.3, None);
    let tv = one_client("192.0.2.30");
    for (kind, body, unchanged) in [
        (JSON, tv.as_str(), false),
        (
            TEXT,
            "[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.30\"]\n",
            false,
        ),
        (TEXT, "", false),
        (JSON, r#"{"client": [], "group": []}"#, true),
    ] {
        let answer = call(&socket, check(&[kind], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        assert_eq!(answer.json()["unchanged"], unchanged, "{body}");
        assert_eq!(seen(&manager), before, "{body}");
    }

    submit(
        &manager,
        "back",
        config::Payload::ReplaceFile {
            path: PathBuf::from("clients.toml"),
            content: FILE.to_owned(),
        },
    );
    let policy = call(&socket, read()).await.json();
    let back = serde_json::to_string(&policy["file"]).unwrap();
    let before = seen(&manager);
    let answer = call(&socket, check(&[JSON], &back, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["unchanged"], true, "{}", answer.body);
    assert_eq!(seen(&manager), before);
}
