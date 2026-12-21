//! `POST /api/blocking/check`: the dry run of a change of `blocking.toml`. A JSON body is checked
//! as `PATCH /api/blocking` applies it, and a `text/plain` body as `PUT /api/blocking` applies the
//! same text. So each test sends a check, then its save, and compares the two answers. A check
//! writes no row and leaves the file as it was.

use std::path::{Path, PathBuf};
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use tadoru_core::Role;

use super::patch_blocking_tests::{
    Answer, FILE, actors, ask, call, replaced, running, session, submit, text,
};

const JSON: (&str, &str) = ("content-type", "application/json");
const TEXT: (&str, &str) = ("content-type", "text/plain; charset=utf-8");

/// A check of `body` with these headers, from the socket's own uid where `local` is set.
fn check(headers: &[(&str, &str)], body: &str, local: bool) -> Request<Body> {
    let mut request = ask("POST", headers, body, local);
    *request.uri_mut() = "/api/blocking/check".parse().unwrap();
    request
}

/// The save that a check of the same headers and body speaks for: `PATCH` for JSON, `PUT` for text.
fn save(headers: &[(&str, &str)], body: &str) -> Request<Body> {
    let text = headers.contains(&TEXT);
    ask(if text { "PUT" } else { "PATCH" }, headers, body, true)
}

/// The members of a problem that a check and its save share. The `instance` of a save names its
/// own row, and a check has none.
fn problem(answer: &Answer) -> serde_json::Value {
    let mut problem = answer.json();
    problem.as_object_mut().unwrap().remove("instance");
    problem
}

/// What a check must leave as it was: the rows of the ledger, the revision and the file.
fn seen(manager: &config::ConfigManager) -> (usize, u64, Option<String>) {
    (
        manager.audit(UnixSeconds::new(0), 10_000).unwrap().len(),
        running(manager),
        text(manager),
    )
}

/// A write of the whole file as command `id`. [`replaced`] has one id, so its second write is a
/// repeat that changes nothing.
fn written(manager: &config::ConfigManager, id: &str, content: &str) {
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from("blocking.toml"),
        content: content.to_owned(),
    };
    submit(manager, id, payload);
}

/// The tag of a read of the running revision.
async fn tag(router: &axum::Router) -> String {
    call(router, ask("GET", &[], "", true)).await.tag.unwrap()
}

/// Who may check: a viewer, no credential and a credential the server does not know are refused,
/// and an operator and an admin get the answer. On the socket the uid needs no credential, and a
/// credential that arrives wins over it: a viewer's token or session, an unknown token or session,
/// and an operator's session without its forgery token are refused, with no fall back to the
/// socket. The kernel's word counts on the socket alone. No answer writes anything.
#[tokio::test]
async fn the_check_has_the_callers_of_the_save() {
    let body = r#"{"refresh_hours": 6}"#;
    for (role, wanted) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, manager, token) = crate::testing::served_as(role);
        replaced(&manager, FILE);
        let before = seen(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        let bearer = format!("Bearer {token}");
        let answer = call(&router, check(&[JSON], body, false)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        let answer = call(
            &router,
            check(&[JSON, ("authorization", &bearer)], body, false),
        )
        .await;
        assert_eq!(answer.status, wanted, "{role:?}: {}", answer.body);
        assert_eq!(seen(&manager), before);
    }

    let (_dir, state, manager, viewer) = crate::testing::served_as(Role::Viewer);
    replaced(&manager, FILE);
    let before = seen(&manager);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let cookie = session(&state);
    let csrf = ("x-csrf-token", "the-forgery-token");
    for (headers, wanted) in [
        (
            vec![("authorization", viewer.as_str())],
            StatusCode::FORBIDDEN,
        ),
        (
            vec![("cookie", cookie.as_str()), csrf],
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
        let mut all = vec![JSON];
        all.extend(headers.iter().copied());
        let answer = call(&socket, check(&all, body, true)).await;
        assert_eq!(answer.status, wanted, "{headers:?}: {}", answer.body);
    }
    // No `Local`: the accept loop did not admit the uid.
    let answer = call(&socket, check(&[JSON], body, false)).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        let answer = call(&router, check(&[JSON], body, true)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{door:?}");
    }
    assert_eq!(seen(&manager), before);

    let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
    replaced(&manager, FILE);
    let before = seen(&manager);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let cookie = session(&state);
    for headers in [
        vec![JSON, ("cookie", cookie.as_str())],
        vec![
            JSON,
            ("cookie", cookie.as_str()),
            ("x-csrf-token", "another"),
        ],
    ] {
        let answer = call(&socket, check(&headers, body, true)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    }
    let answer = call(&socket, check(&[JSON], body, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(seen(&manager), before);
    assert!(actors(&manager).iter().all(|actor| !actor.contains("uid:")));
}

/// The check says what its save says. Each body is checked, which writes nothing, then saved: a
/// JSON body with `PATCH`, a text body with `PUT`. A refusal is the same problem, with the same
/// `setting`, apart from its `instance`. A rule of `regex` and an entry of `source` are named by
/// their place. The repeat of a refused save, without a key, is judged again by the check
/// and by the save, which give the refusal of the change. A change that passes is checked against
/// the running revision and is not `unchanged`.
#[tokio::test]
async fn the_check_says_what_its_save_says() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let url = r#""url": "https://lists.example/o.txt""#;
    let cases: Vec<((&str, &str), String, Option<&str>)> = vec![
        (
            JSON,
            String::from(r#"{"regex": [{"pattern": "ads"}, {"pattern": ""}]}"#),
            Some("regex[1].pattern"),
        ),
        (
            JSON,
            String::from(r#"{"regex": [{"pattern": "ads", "action": "allow", "mode": "nodata"}]}"#),
            Some("regex[0].mode"),
        ),
        (
            JSON,
            String::from(r#"{"regex": [{"pattern": "ads", "groups": ["nosuch"]}]}"#),
            Some("regex[0].groups"),
        ),
        (
            JSON,
            format!(r#"{{"source": [{{"id": "ours", {url}, "nosuch": 1}}]}}"#),
            Some("source[0]"),
        ),
        (
            JSON,
            format!(r#"{{"source": [{{"id": "ours", {url}, "path": "o.txt"}}]}}"#),
            Some("source[0]"),
        ),
        (
            JSON,
            format!(
                r#"{{"source": [{{"id": "one", {url}}}, {{"id": "two", {url}}}, {{"id": "three", "url": "ftp://lists.example/o.txt"}}]}}"#
            ),
            Some("source[2].url"),
        ),
        (
            TEXT,
            String::from(
                "[[source]]\nid = \"one\"\nurl = \"https://lists.example/o.txt\"\n[[source]]\nid = \"two\"\nurl = \"ftp://lists.example/o.txt\"\n",
            ),
            Some("source[1].url"),
        ),
        (JSON, String::from(r#"{"mode": "loud"}"#), Some("mode")),
        // A key that the file does not take fails the read of the edited file: a line, no setting.
        (JSON, String::from(r#"{"nosuch": 1}"#), None),
        (TEXT, String::from("mode = \n"), None),
        (
            TEXT,
            String::from("[[regex]]\npattern = \"ads\"\naction = \"maybe\"\n"),
            Some("regex[0].action"),
        ),
        (
            TEXT,
            String::from("refresh_hours = 0\n"),
            Some("refresh_hours"),
        ),
    ];
    for (kind, body, setting) in &cases {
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
        assert_eq!(
            checked.json()["setting"].as_str(),
            *setting,
            "{body}: {}",
            checked.body
        );
        if setting.is_none() {
            assert!(checked.json()["line"].is_u64(), "{body}: {}", checked.body);
        }
        assert_eq!(text(&manager).as_deref(), Some(FILE), "{body}");

        // The same body again, with no key, is judged again, by the check and by the save alike,
        // so both give the refusal of the change rather than `already-refused`.
        let again = call(&socket, check(&[*kind], body, true)).await;
        let saved = call(&socket, save(&[*kind], body)).await;
        assert_eq!(again.status, checked.status, "{body}: {}", again.body);
        assert_eq!(problem(&again), problem(&saved), "{body}");
        assert_eq!(problem(&again), problem(&checked), "{body}");
    }

    for (kind, body) in [
        (JSON, r#"{"refresh_hours": 6}"#),
        (TEXT, "mode = \"nodata\"\n"),
    ] {
        let before = seen(&manager);
        let checked = call(&socket, check(&[kind], body, true)).await;
        assert_eq!(checked.status, StatusCode::OK, "{body}: {}", checked.body);
        assert_eq!(seen(&manager), before, "{body}");
        let answer = checked.json();
        assert_eq!(answer["revision"], before.1, "{body}");
        assert_eq!(answer["unchanged"], false, "{body}");
        assert!(answer.get("command").is_none(), "{body}");
        let saved = call(&socket, save(&[kind], body)).await;
        assert_eq!(saved.status, StatusCode::OK, "{body}: {}", saved.body);
        assert_eq!(saved.json()["revision"], running(&manager), "{body}");
        assert!(running(&manager) > before.1, "{body}");
    }
}

/// The line of a refused `PATCH` is a line of the file that the change makes, which the caller did
/// not send: the body is one line, and the line names the setting in the edited file. The check and
/// the save give the same line.
#[tokio::test]
async fn the_line_of_a_patch_is_a_line_of_the_file_it_makes() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let body = r#"{"refresh_hours": "six"}"#;
    let checked = call(&socket, check(&[JSON], body, true)).await;
    let saved = call(&socket, save(&[JSON], body)).await;
    assert_eq!(
        checked.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        checked.body
    );
    assert_eq!(problem(&checked), problem(&saved));
    let line = usize::try_from(checked.json()["line"].as_u64().expect("a line")).unwrap();
    assert!(line > 1, "{}", checked.body);
    let made = config::edit_text(
        Path::new("blocking.toml"),
        FILE,
        &config::Payload::Set {
            path: PathBuf::from("blocking.toml"),
            setting: String::from("refresh_hours"),
            value: String::from("\"six\""),
        },
    )
    .unwrap();
    let named = made.lines().nth(line - 1).unwrap_or_default();
    assert!(named.starts_with("refresh_hours"), "{line}: {made}");
}

/// `Idempotency-Key` as the save reads it. A key that is empty, blank or not text is the 400 of the
/// save. A key of an applied change answers `unchanged` with that command and its revision. A key
/// of a refused change answers `already-refused`. A new key on a change that writes what runs is
/// not `unchanged`, as its save makes a revision, while the same change with no key is. No check
/// writes a row, so each key stays free for its save.
#[tokio::test]
async fn a_key_is_read_as_the_save_reads_it() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let body = r#"{"refresh_hours": 6}"#;
    for key in [&b""[..], b"   ", b"caf\xff"] {
        let value = HeaderValue::from_bytes(key).unwrap();
        let mut checked = check(&[JSON], body, true);
        checked
            .headers_mut()
            .insert("idempotency-key", value.clone());
        let mut saved = save(&[JSON], body);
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

    let applied = call(&socket, save(&[JSON, ("idempotency-key", "k1")], body)).await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    let answer = call(
        &socket,
        check(&[JSON, ("idempotency-key", "k1")], body, true),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["unchanged"], true);
    assert_eq!(answer.json()["command"], applied.json()["command"]);
    assert_eq!(answer.json()["revision"], applied.json()["revision"]);

    let refused = r#"{"refresh_hours": 0}"#;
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
        check(&[JSON, ("idempotency-key", "k3")], body, true),
    )
    .await;
    assert_eq!(keyed.status, StatusCode::OK, "{}", keyed.body);
    assert_eq!(keyed.json()["unchanged"], false);
    let bare = call(&socket, check(&[JSON], body, true)).await;
    assert_eq!(bare.json()["unchanged"], true, "{}", bare.body);
    assert_eq!(seen(&manager), before);
    let saved = call(&socket, save(&[JSON, ("idempotency-key", "k3")], body)).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    // A refused save took a number of the ledger, so the revision moves past the next number.
    assert!(running(&manager) > before.1);
}

/// `If-Match` as the save reads it: `*`, the tag of the running revision, a list that holds it, a
/// tag from before a write, a tag of another record, a weak tag, a revision alone, an empty list
/// and a field that is no list of tags. For each form, the check and the save of the same change
/// answer alike, and a refusal leaves the file. A check that passed with a tag says nothing of a
/// write that lands after it: the save with that tag is then 409.
#[tokio::test]
async fn if_match_is_read_as_the_save_reads_it() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let old = tag(&socket).await;
    written(&manager, "second-write", "mode = \"nodata\"\n");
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
        let body = format!(r#"{{"refresh_hours": {}}}"#, 2 + at);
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
            assert_eq!(text(&manager), before.2, "{form}");
        }
    }

    let current = tag(&socket).await;
    let headers = [JSON, ("if-match", current.as_str())];
    let answer = call(&socket, check(&headers, r#"{"mode": "nxdomain"}"#, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    submit(
        &manager,
        "another-file",
        config::Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: String::from("max_retries"),
            value: String::from("4"),
        },
    );
    let saved = call(&socket, save(&headers, r#"{"mode": "nxdomain"}"#)).await;
    assert_eq!(saved.status, StatusCode::CONFLICT, "{}", saved.body);
    assert_eq!(saved.json()["type"], "/problems/stale-revision");
}

/// The content type picks the save that a check speaks for. A check takes `application/json` and
/// `text/plain` alone, with any parameter and in any case, and the browser's
/// `text/plain;charset=UTF-8` is text. Any other type, or none, is 415, as `PATCH` answers a JSON
/// body under it, while `PUT` takes the text under it. A JSON object sent as text is read as TOML,
/// as `PUT` reads it. A body that is not UTF-8 and an empty object are the 400 of the save. Under
/// another type, a body that is not UTF-8 is 415 before it is decoded, where `PATCH` decodes it
/// first and answers 400.
#[tokio::test]
async fn the_content_type_picks_the_save() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let json = r#"{"refresh_hours": 6}"#;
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
        let checked = call(&socket, check(&headers, json, true)).await;
        assert_eq!(
            checked.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{kind:?}"
        );
        assert_eq!(checked.json()["type"], "/problems/wrong-content-type");
        let patched = call(&socket, ask("PATCH", &headers, json, true)).await;
        assert_eq!(
            patched.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{kind:?}"
        );
        assert_eq!(seen(&manager), before, "{kind:?}");
        let file = format!("refresh_hours = {}\n", 2 + at);
        let put = call(&socket, ask("PUT", &headers, &file, true)).await;
        assert_eq!(put.status, StatusCode::OK, "{kind:?}: {}", put.body);
    }

    for (kind, body) in [
        ("application/json; charset=utf-8", r#"{"refresh_hours": 9}"#),
        ("text/plain;charset=UTF-8", "refresh_hours = 10\n"),
        ("TEXT/PLAIN", "refresh_hours = 11\n"),
    ] {
        let answer = call(&socket, check(&[("content-type", kind)], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{kind}: {}", answer.body);
        assert_eq!(answer.json()["unchanged"], false, "{kind}");
    }

    let form = ("content-type", "application/x-www-form-urlencoded");
    let undecoded = |method: &str, uri: &str| {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(form.0, form.1);
        let request = request.extension(crate::Local {
            uid: 998,
            pid: None,
        });
        request.body(Body::from(&b"m\xff\n"[..])).unwrap()
    };
    let checked = call(&socket, undecoded("POST", "/api/blocking/check")).await;
    assert_eq!(
        checked.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "{}",
        checked.body
    );
    assert_eq!(checked.json()["type"], "/problems/wrong-content-type");
    let patched = call(&socket, undecoded("PATCH", "/api/blocking")).await;
    assert_eq!(patched.status, StatusCode::BAD_REQUEST, "{}", patched.body);

    let checked = call(&socket, check(&[TEXT], json, true)).await;
    let put = call(&socket, ask("PUT", &[TEXT], json, true)).await;
    assert_eq!(
        checked.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        checked.body
    );
    assert_eq!(problem(&checked), problem(&put));

    for (kind, body) in [(TEXT, &b"m\xff\n"[..]), (JSON, b"{}")] {
        let request = |method: &str, uri: &str| {
            let mut request = Request::builder()
                .method(method)
                .uri(uri)
                .header(kind.0, kind.1);
            request = request.extension(crate::Local {
                uid: 998,
                pid: None,
            });
            request.body(Body::from(body.to_vec())).unwrap()
        };
        let method = if kind == TEXT { "PUT" } else { "PATCH" };
        let checked = call(&socket, request("POST", "/api/blocking/check")).await;
        let saved = call(&socket, request(method, "/api/blocking")).await;
        assert_eq!(checked.status, StatusCode::BAD_REQUEST, "{}", checked.body);
        assert_eq!(problem(&checked), problem(&saved));
    }
}

/// On a generation without `blocking.toml`, a check of a setting and of a text each pass, are not
/// `unchanged`, and leave the generation without the file. An `Unset` there is `unchanged`, as
/// its save spends no revision. On the file, a list sent back equal by its checked value, in
/// another spelling, is `unchanged` too.
#[tokio::test]
async fn an_absent_file_is_checked_as_empty() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    submit(
        &manager,
        "gone",
        config::Payload::DeleteFile {
            path: PathBuf::from("blocking.toml"),
        },
    );
    let socket = crate::testing::router(state, crate::Door::Socket);
    let before = seen(&manager);
    assert_eq!(before.2, None);
    for (kind, body, unchanged) in [
        (JSON, r#"{"mode": "nodata"}"#, false),
        (TEXT, "mode = \"nodata\"\n", false),
        (JSON, r#"{"mode": null}"#, true),
    ] {
        let answer = call(&socket, check(&[kind], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        assert_eq!(answer.json()["unchanged"], unchanged, "{body}");
        assert_eq!(seen(&manager), before, "{body}");
    }

    written(&manager, "back", FILE);
    let back =
        r#"{"block": [{"name": "ads.example.com", "note": "the banner"}, {"name": "B.EXAMPLE"}]}"#;
    let answer = call(&socket, check(&[JSON], back, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["unchanged"], true, "{}", answer.body);
}

/// A text of the bound of one configuration file reaches the check, and one byte past it is 413
/// before the handler reads it, as for its save.
#[tokio::test]
async fn a_check_takes_a_file_up_to_the_bound() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bound = usize::try_from(settings::MAX_FILE_BYTES).unwrap();
    let tail = "\nmode = \"nodata\"\n";
    let full = format!("#{}{tail}", "x".repeat(bound - 1 - tail.len()));
    let before = seen(&manager);
    let answer = call(&socket, check(&[TEXT], &full, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let answer = call(&socket, check(&[TEXT], &format!("#{full}"), true)).await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.body
    );
    assert_eq!(seen(&manager), before);
}
