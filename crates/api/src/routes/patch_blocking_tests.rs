//! `PATCH /api/blocking`: who may change the file, the headers of a change, the lists, an absent
//! file, two writers, and a read sent back.

use std::path::PathBuf;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;
use tadoru_core::Role;
use tower::ServiceExt as _;

// The helpers down to the first test take the method, the headers and the body from their caller,
// so `put_blocking_tests.rs` uses them too. Keep them free of anything that only a `PATCH` means.

/// The file the tests start from, with a comment above the first block and names in a spelling
/// that the check reads one way.
pub(super) const FILE: &str = "# the lists of the house\n\
mode = \"nxdomain\"\n\
\n\
# what this house blocks\n\
[[block]]\n\
name = \"Ads.Example.COM\"\n\
note = \"the banner\"\n\
\n\
[[block]]\n\
name = \"b.example\"\n\
\n\
[[allow]]\n\
name = \"CDN.example\"\n";

const JSON: (&str, &str) = ("content-type", "application/json");

pub(super) struct Answer {
    pub(super) status: StatusCode,
    pub(super) tag: Option<String>,
    pub(super) body: String,
}

impl Answer {
    pub(super) fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

pub(super) async fn call(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = router.clone().oneshot(request).await.unwrap();
    let tag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_owned());
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    Answer {
        status,
        tag,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

/// A request of `/api/blocking`, from the socket's own uid where `local` is set.
pub(super) fn ask(
    method: &str,
    headers: &[(&str, &str)],
    body: &str,
    local: bool,
) -> Request<Body> {
    let mut request = Request::builder().method(method).uri("/api/blocking");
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

/// A `PATCH` with a JSON body and these headers.
fn patch(headers: &[(&str, &str)], body: &str, local: bool) -> Request<Body> {
    let mut all = vec![JSON];
    all.extend_from_slice(headers);
    ask("PATCH", &all, body, local)
}

pub(super) fn running(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// The text of `blocking.toml` in the running generation, or `None` where it holds none.
pub(super) fn text(manager: &config::ConfigManager) -> Option<String> {
    manager
        .file_of(
            Revision::new(running(manager)),
            &PathBuf::from("blocking.toml"),
        )
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

pub(super) fn submit(manager: &config::ConfigManager, id: &str, payload: config::Payload) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(id).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            UnixSeconds::new(200),
        )
        .unwrap();
}

pub(super) fn replaced(manager: &config::ConfigManager, content: &str) {
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from("blocking.toml"),
        content: content.to_owned(),
    };
    submit(manager, "write-blocking", payload);
}

/// Who each row of the ledger names, newest first.
pub(super) fn actors(manager: &config::ConfigManager) -> Vec<String> {
    manager
        .audit(UnixSeconds::new(0), 100)
        .unwrap()
        .into_iter()
        .map(|row| row.origin.to_string())
        .collect()
}

/// A session of the account `tester`, with the forgery token `the-forgery-token`, as a cookie.
pub(super) fn session(state: &crate::ApiState) -> String {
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
                    created_at: UnixSeconds::new(now),
                    expires_at: UnixSeconds::new(now + 600),
                },
                &verifier,
                None
            )
            .unwrap()
    );
    format!("tadoru_session={}", whole.expose())
}

/// A viewer is refused, no credential is refused, and an operator and an admin change the file.
/// A refusal leaves the file as it was.
#[tokio::test]
async fn an_operator_changes_blocking_and_a_viewer_does_not() {
    for (role, wanted) in [
        (Role::Viewer, StatusCode::FORBIDDEN),
        (Role::Operator, StatusCode::OK),
        (Role::Admin, StatusCode::OK),
    ] {
        let (_dir, state, manager, token) = crate::testing::served_as(role);
        replaced(&manager, FILE);
        let router = crate::testing::router(state, crate::Door::Api);
        let bearer = format!("Bearer {token}");
        let body = r#"{"refresh_hours": 6}"#;

        let answer = call(&router, patch(&[], body, false)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        assert_eq!(text(&manager).as_deref(), Some(FILE));

        let answer = call(&router, patch(&[("authorization", &bearer)], body, false)).await;
        assert_eq!(answer.status, wanted, "{role:?}: {}", answer.body);
        let written = text(&manager).unwrap();
        if wanted == StatusCode::OK {
            assert_eq!(answer.json()["revision"], running(&manager));
            assert!(written.contains("refresh_hours = 6"), "{written}");
            // The answer of a change that the API made names the account, and not a uid.
            let last = actors(&manager).remove(0);
            assert!(last.contains("tester"), "{last}");
            assert!(!last.contains("uid:"), "{last}");
        } else {
            assert_eq!(written, FILE);
        }
    }
}

/// The socket's own uid changes the file with no credential, and the row names `uid:998`. A
/// credential that arrives wins over it: a viewer's token or session, an unknown token, an unknown
/// session, and an operator's session without its forgery token are refused, write nothing and
/// record no uid. A connection the socket did not admit needs a credential.
#[tokio::test]
async fn the_socket_proves_an_operator_of_blocking_and_a_credential_wins() {
    let (_dir, state, manager, viewer) = crate::testing::served_as(Role::Viewer);
    replaced(&manager, FILE);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let viewer_cookie = session(&state);
    let csrf = ("x-csrf-token", "the-forgery-token");
    let body = r#"{"refresh_hours": 6}"#;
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
    }
    // No `Local`: the accept loop did not admit the uid.
    let answer = call(&socket, patch(&[], body, false)).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    assert_eq!(text(&manager).as_deref(), Some(FILE));
    assert!(
        actors(&manager).iter().all(|actor| !actor.contains("uid:")),
        "{:?}",
        actors(&manager)
    );

    // An operator's session on the socket needs its forgery token too.
    let (_dir, state, manager, operator) = crate::testing::served_as(Role::Operator);
    replaced(&manager, FILE);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let cookie = session(&state);
    for headers in [
        vec![("cookie", cookie.as_str())],
        vec![("cookie", cookie.as_str()), ("x-csrf-token", "another")],
    ] {
        let answer = call(&socket, patch(&headers, body, true)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    }
    assert_eq!(text(&manager).as_deref(), Some(FILE));
    assert!(actors(&manager).iter().all(|actor| !actor.contains("uid:")));

    let answer = call(&socket, patch(&[], body, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(text(&manager).unwrap().contains("refresh_hours = 6"));
    let last = actors(&manager).remove(0);
    assert!(last.contains("uid:998"), "{last}");

    // An operator's token, and an operator's session with its forgery token, act as the account
    // on the socket too, and the row names it rather than the uid.
    let bearer = format!("Bearer {operator}");
    for (at, headers) in [
        vec![("authorization", bearer.as_str())],
        vec![
            ("cookie", cookie.as_str()),
            ("x-csrf-token", "the-forgery-token"),
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let body = format!(r#"{{"refresh_hours": {}}}"#, 8 + at);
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
        let answer = call(&router, patch(&[], r#"{"refresh_hours": 7}"#, true)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{door:?}");
    }
}

/// A tag read before another write landed is 409, and so is a tag of another record. The file is
/// left as the other write made it. The tag of a read of the running revision applies, and the
/// next read answers the new value with the tag of the new revision.
#[tokio::test]
async fn a_stale_or_foreign_tag_is_refused_and_the_file_stays() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let read = call(&socket, ask("GET", &[], "", true)).await;
    let old = read.tag.unwrap();

    submit(
        &manager,
        "another-writer",
        config::Payload::Set {
            path: PathBuf::from("blocking.toml"),
            setting: String::from("refresh_hours"),
            value: String::from("12"),
        },
    );
    let landed = text(&manager).unwrap();
    let revision = running(&manager);
    let foreign = format!("\"{revision}.{}\"", "0".repeat(32));
    for tag in [old.as_str(), foreign.as_str()] {
        let answer = call(
            &socket,
            patch(&[("if-match", tag)], r#"{"refresh_hours": 6}"#, true),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::CONFLICT,
            "{tag}: {}",
            answer.body
        );
        assert_eq!(text(&manager).as_deref(), Some(landed.as_str()));
        assert_eq!(running(&manager), revision);
    }

    let current = call(&socket, ask("GET", &[], "", true)).await.tag.unwrap();
    let answer = call(
        &socket,
        patch(&[("if-match", &current)], r#"{"mode": "nodata"}"#, true),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let read = call(&socket, ask("GET", &[], "", true)).await;
    assert_eq!(read.json()["mode"], "nodata");
    assert_eq!(read.json()["refresh_hours"], 12);
    assert_ne!(read.tag.as_deref(), Some(current.as_str()));
    assert_eq!(
        read.tag.unwrap(),
        crate::entity_tag::tag_of_for_tests(&manager, running(&manager))
    );
}

/// A key names a change of one caller. The same caller and body again answer the first outcome
/// and spend no second revision. A refused change replays as `already-refused`. The same key from
/// another caller is a change of its own, judged as it comes.
#[tokio::test]
async fn an_idempotency_key_belongs_to_its_caller() {
    let (_dir, state, manager, token) = crate::testing::served();
    replaced(&manager, FILE);
    let api = crate::testing::router(state.clone(), crate::Door::Api);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let bearer = format!("Bearer {token}");
    let key = ("idempotency-key", "form-1");
    let token_headers = [("authorization", bearer.as_str()), key];

    let first = call(
        &api,
        patch(&token_headers, r#"{"refresh_hours": 6}"#, false),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let again = call(
        &api,
        patch(&token_headers, r#"{"refresh_hours": 6}"#, false),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.json(), first.json());
    assert_eq!(running(&manager), first.json()["revision"]);

    // The same key with another body names another command, as on every route of settings.
    let other = call(
        &api,
        patch(&token_headers, r#"{"refresh_hours": 8}"#, false),
    )
    .await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.body);
    assert_ne!(other.json()["command"], first.json()["command"]);
    assert!(text(&manager).unwrap().contains("refresh_hours = 8"));

    // A refused change, with a key, replays as refused, and the file stays.
    let before = text(&manager).unwrap();
    let refused_body = r#"{"refresh_hours": 0}"#;
    let refused = ("idempotency-key", "form-2");
    let token_refused = [("authorization", bearer.as_str()), refused];
    let answer = call(&api, patch(&token_refused, refused_body, false)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    let answer = call(&api, patch(&token_refused, refused_body, false)).await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert!(answer.body.contains("already-refused"), "{}", answer.body);

    // The socket's uid with the same key is judged on its own, and does not hear the refusal of
    // the token's command.
    let answer = call(&socket, patch(&[refused], refused_body, true)).await;
    assert_eq!(
        answer.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        answer.body
    );
    let answer = call(&socket, patch(&[key], r#"{"refresh_hours": 6}"#, true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_ne!(answer.json()["command"], first.json()["command"]);
    assert!(text(&manager).unwrap().contains("refresh_hours = 6"));
    assert_ne!(text(&manager).unwrap(), before);
}

/// What the route refuses before the applier, and what the applier refuses, each with its status
/// and with the file left as it was. The 400s of a body name the lists of `blocking.toml`.
#[tokio::test]
async fn a_body_that_blocking_cannot_take_is_refused() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let plain = call(
        &socket,
        ask(
            "PATCH",
            &[("content-type", "text/plain")],
            r#"{"refresh_hours": 6}"#,
            true,
        ),
    )
    .await;
    assert_eq!(plain.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for (body, wanted, says) in [
        ("{}", StatusCode::BAD_REQUEST, "names no settings"),
        (
            r#"{"source": {"id": "ours"}}"#,
            StatusCode::BAD_REQUEST,
            "source was sent as a value this body cannot carry. blocking.toml holds no table of \
             settings, and its lists of tables, source, block, allow or regex, go as lists of \
             objects",
        ),
        (
            r#"{"bypass": [{"at": 1}]}"#,
            StatusCode::BAD_REQUEST,
            "bypass was sent as a list of objects, and it takes no tables. Only a list of tables \
             of blocking.toml, source, block, allow or regex, takes objects",
        ),
        (
            r#"{"nosuch": 1}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "nosuch",
        ),
        (
            r#"{"nosuch": null}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "nosuch",
        ),
        (
            r#"{"source": [{"id": "ours", "url": "https://lists.example/o.txt", "nosuch": 1}]}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "source[0]",
        ),
        (
            r#"{"mode": "loud"}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "mode",
        ),
        (
            r#"{"enabled": "no"}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "enabled",
        ),
        (
            r#"{"max_source_bytes": 18446744073709551615}"#,
            StatusCode::BAD_REQUEST,
            "max_source_bytes was sent as a number past what TOML holds. A whole number goes \
             from -9223372036854775808 to 9223372036854775807",
        ),
        (
            r#"{"bypass": [18446744073709551615]}"#,
            StatusCode::BAD_REQUEST,
            "bypass was sent as a number past what TOML holds",
        ),
    ] {
        let answer = call(&socket, patch(&[], body, true)).await;
        assert_eq!(answer.status, wanted, "{body}: {}", answer.body);
        assert!(answer.body.contains(says), "{body}: {}", answer.body);
        assert_eq!(text(&manager).as_deref(), Some(FILE), "{body}");
    }
}

/// A `PATCH` of an allow source with `exceptions` is `422` naming the setting and the source,
/// whatever the file held at that place: no source, or a source with or without an `exceptions`
/// line. The file and the revision stay. Break: check the entries only with their defaults left
/// out, so `exceptions = "source"` goes in silence where the file wrote none.
#[tokio::test]
async fn an_allow_source_with_exceptions_is_refused_whatever_the_file_held() {
    let source = "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example/f.txt\"\n";
    for file in [
        String::from(FILE),
        format!("{FILE}\n{source}"),
        format!("{FILE}\n{source}exceptions = \"source\"\n"),
    ] {
        let (_dir, state, manager, _) = crate::testing::served();
        replaced(&manager, &file);
        let socket = crate::testing::router(state, crate::Door::Socket);
        let revision = running(&manager);
        let body = r#"{"source": [{"id": "fixes", "url": "https://lists.example/f.txt", "action": "allow", "exceptions": "source"}]}"#;
        let answer = call(&socket, patch(&[], body, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{file}: {}",
            answer.body
        );
        assert!(answer.body.contains("exceptions"), "{}", answer.body);
        assert!(
            answer.body.contains("fixes is an allow source"),
            "{}",
            answer.body
        );
        assert_eq!(running(&manager), revision, "{file}");
        assert_eq!(text(&manager).as_deref(), Some(file.as_str()));
    }
}

/// The comment above a block stays at its place in the list, not with its entry: with the first
/// entry taken out, the comment above the first block sits above the entry that is first now.
#[tokio::test]
async fn a_comment_stays_at_its_place_when_an_entry_goes() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let answer = call(
        &socket,
        patch(&[], r#"{"block": [{"name": "b.example"}]}"#, true),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        text(&manager).unwrap(),
        "# the lists of the house\n\
mode = \"nxdomain\"\n\
\n\
# what this house blocks\n\
[[block]]\n\
name = \"b.example\"\n\
\n\
[[allow]]\n\
name = \"CDN.example\"\n"
    );
}

/// An empty list and `null` take every block of the list out, and the comment above the first block
/// stays. Both give the same file.
#[tokio::test]
async fn an_empty_list_or_null_takes_every_block_out() {
    let mut written = Vec::new();
    for body in [r#"{"block": []}"#, r#"{"block": null}"#] {
        let (_dir, state, manager, _) = crate::testing::served();
        replaced(&manager, FILE);
        let socket = crate::testing::router(state, crate::Door::Socket);
        let answer = call(&socket, patch(&[], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        let file = text(&manager).unwrap();
        assert!(!file.contains("[[block]]"), "{body}: {file}");
        assert!(
            file.contains("# what this house blocks\n"),
            "{body}: {file}"
        );
        assert!(
            file.contains("[[allow]]\nname = \"CDN.example\"\n"),
            "{file}"
        );
        written.push(file);
    }
    assert_eq!(written[0], written[1]);
}

/// On a generation without the file, a change adds it. Two changes at once, with no `If-Match`,
/// both apply, as two revisions, and the file holds both: the route reads nothing to choose its
/// payload, so it adds no gap to the one judge, the applier.
#[tokio::test]
async fn two_writers_of_an_absent_file_both_apply() {
    let (_dir, state, manager, _) = crate::testing::served();
    let path = PathBuf::from("blocking.toml");
    if text(&manager).is_some() {
        submit(&manager, "gone", config::Payload::DeleteFile { path });
    }
    assert_eq!(text(&manager), None);
    let before = running(&manager);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (first, second) = tokio::join!(
        call(&socket, patch(&[], r#"{"refresh_hours": 6}"#, true)),
        call(&socket, patch(&[], r#"{"mode": "nodata"}"#, true)),
    );
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    assert_ne!(first.json()["revision"], second.json()["revision"]);
    assert_eq!(running(&manager), before + 2);
    let file = text(&manager).unwrap();
    assert!(file.contains("refresh_hours = 6"), "{file}");
    assert!(file.contains("mode = \"nodata\""), "{file}");
}

/// The lists of a read sent back change nothing: they compare after the check, so a name in
/// another spelling keeps its text and no revision is spent. The whole read sent back applies with
/// no refusal and runs the same values, but writes each setting that the file left out, and each
/// value in the spelling of the read: the file that results is pinned here, line for line.
#[tokio::test]
async fn a_read_sent_back_applies_and_writes_its_settings_in() {
    let (_dir, state, manager, _) = crate::testing::served();
    let file = FILE.replace(
        "mode = \"nxdomain\"\n",
        "mode = \"nxdomain\"\nbypass = [\"FD00::/8\"]\n",
    );
    replaced(&manager, &file);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let read = call(&socket, ask("GET", &[], "", true)).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let whole = read.json();
    assert_eq!(whole["block"][0]["name"], "ads.example.com");
    assert_eq!(whole["bypass"], json!(["fd00::/8"]));

    let revision = running(&manager);
    let lists = json!({
        "source": whole["source"],
        "block": whole["block"],
        "allow": whole["allow"],
        "regex": whole["regex"],
    });
    let answer = call(&socket, patch(&[], &lists.to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["revision"], revision);
    assert_eq!(running(&manager), revision);
    assert_eq!(text(&manager).as_deref(), Some(file.as_str()));

    let answer = call(&socket, patch(&[], &whole.to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(running(&manager), revision + 1);
    let again = call(&socket, ask("GET", &[], "", true)).await;
    assert_eq!(again.json(), whole, "the same values run");
    assert_eq!(text(&manager).unwrap(), ROUND_TRIP);
}

/// The file after the whole read went back: the comments and the blocks of `FILE` as they were,
/// `bypass` in the spelling of the read, and each setting that the file left out written in.
const ROUND_TRIP: &str = "# the lists of the house\n\
mode = \"nxdomain\"\n\
bypass = [\"fd00::/8\"]\n\
answer_ttl_seconds = 2\n\
block_report = true\n\
canary = true\n\
cname_blocking = true\n\
enabled = true\n\
min_refresh_minutes = 60\n\
private_relay = \"allow\"\n\
refresh_hours = 24\n\
\n\
# what this house blocks\n\
[[block]]\n\
name = \"Ads.Example.COM\"\n\
note = \"the banner\"\n\
\n\
[[block]]\n\
name = \"b.example\"\n\
\n\
[[allow]]\n\
name = \"CDN.example\"\n";

/// On the file as it ships, every setting a commented line, the whole read sent back brings each
/// commented line of a setting it names to life, in its place, and changes no other line.
#[tokio::test]
async fn a_read_sent_back_to_the_shipped_file_uncomments_its_defaults() {
    let (_dir, state, manager, _) = crate::testing::served();
    let shipped = settings::defaults::ConfigFile::ALL
        .iter()
        .find(|file| file.name() == "blocking.toml")
        .unwrap()
        .default_text();
    replaced(&manager, shipped);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let whole = call(&socket, ask("GET", &[], "", true)).await.json();
    let revision = running(&manager);
    let answer = call(&socket, patch(&[], &whole.to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(running(&manager), revision + 1);
    assert_eq!(call(&socket, ask("GET", &[], "", true)).await.json(), whole);

    let written = text(&manager).unwrap();
    let (before, after): (Vec<&str>, Vec<&str>) =
        (shipped.lines().collect(), written.lines().collect());
    assert_eq!(before.len(), after.len(), "{written}");
    let mut woken = 0;
    for (was, is) in before.iter().zip(&after) {
        if was != is {
            assert_eq!(was.strip_prefix("# "), Some(*is), "{was} became {is}");
            woken += 1;
        }
    }
    assert!(woken >= 5, "{written}");
    // `enabled` is one of them: the read gives it as a bool, so it is written.
    assert!(
        written.lines().any(|line| line == "enabled = true"),
        "{written}"
    );
}

/// The lines of `blocking.toml` that set `enabled`, past the comments.
fn enabled_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.trim_start().starts_with("enabled"))
        .collect()
}

/// `GET /api/blocking` and `GET /api/blocking/state` of the running revision, the second as its
/// field `enabled`.
async fn enabled_of(socket: &axum::Router) -> (serde_json::Value, serde_json::Value) {
    let read = call(socket, ask("GET", &[], "", true)).await.json();
    let mut state = Request::builder()
        .uri("/api/blocking/state")
        .body(Body::empty())
        .unwrap();
    state.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let state = call(socket, state).await.json();
    (read["enabled"].clone(), state["enabled"].clone())
}

/// The setting `enabled` reads as a bool, `true` where the file leaves it out. Over
/// the shipped file: a `PATCH` of `false`, `true` and `null`, each a revision, with the file, the
/// read and the state route after each. `false` and `true` write their line, and `null` takes it
/// out, so the commented line of the shipped file stays. A whole JSON read sent back with `PATCH`
/// writes `enabled = true`, and the text read sent back with `PUT` keeps the file.
///
/// Breaks it: write `None` for true in `From`, or leave a `null` of the body in the file.
#[tokio::test]
async fn the_setting_enabled_reads_as_a_bool_and_a_patch_writes_what_it_sends() {
    let (_dir, state, manager, _) = crate::testing::served();
    let shipped = settings::defaults::ConfigFile::ALL
        .iter()
        .find(|file| file.name() == "blocking.toml")
        .unwrap()
        .default_text();
    replaced(&manager, shipped);
    let socket = crate::testing::router(state, crate::Door::Socket);
    assert_eq!(enabled_of(&socket).await, (json!(true), json!(true)));

    let mut revision = running(&manager);
    for (body, line, read) in [
        (
            r#"{"enabled": false}"#,
            Some("enabled = false"),
            json!(false),
        ),
        (r#"{"enabled": true}"#, Some("enabled = true"), json!(true)),
        (
            r#"{"enabled": false}"#,
            Some("enabled = false"),
            json!(false),
        ),
        (r#"{"enabled": null}"#, None, json!(true)),
    ] {
        let answer = call(&socket, patch(&[], body, true)).await;
        assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        revision += 1;
        assert_eq!(running(&manager), revision, "{body}");
        let file = text(&manager).unwrap();
        assert_eq!(
            enabled_lines(&file),
            line.into_iter().collect::<Vec<_>>(),
            "{body}"
        );
        assert_eq!(enabled_of(&socket).await, (read.clone(), read), "{body}");
    }
    // The `null` put the commented line of the shipped file back.
    assert!(text(&manager).unwrap().contains("# enabled = true"));

    // The whole JSON read, sent back with `PATCH`, writes the setting it holds, as every other.
    let whole = call(&socket, ask("GET", &[], "", true)).await.json();
    assert_eq!(whole["enabled"], json!(true));
    let answer = call(&socket, patch(&[], &whole.to_string(), true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(enabled_lines(&text(&manager).unwrap()), ["enabled = true"]);

    // The text read, sent back with `PUT`, keeps the file as it is.
    let before = text(&manager).unwrap();
    let read = call(&socket, ask("GET", &[("accept", "text/plain")], "", true)).await;
    assert_eq!(read.body, before);
    let put = call(&socket, ask("PUT", &[], &read.body, true)).await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(text(&manager).unwrap(), before);
}

/// The refusals of a body of `server.toml`, `node.toml` and a zone keep the words that name
/// `forward` and `[zones]`, byte for byte. They are not right for `node.toml` or a zone, which hold
/// neither, and this holds them as they are, not as right.
#[test]
fn the_refusals_of_the_other_files_keep_their_words() {
    let headers = {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers
    };
    for file in ["server.toml", "node.toml", "zones/home/zone.toml"] {
        let object = super::settings_payload(&headers, file, r#"{"x": {"y": 1}}"#).unwrap_err();
        assert_eq!(
            object.detail,
            "x was sent as a value this body cannot carry. A list of tables, such as forward, \
             goes as a list of objects. One key of a table such as [zones] goes by its dotted \
             name, such as zones.default_ttl",
            "{file}"
        );
        let list = super::settings_payload(&headers, file, r#"{"x": [{"y": 1}]}"#).unwrap_err();
        assert_eq!(
            list.detail,
            "x was sent as a list of objects, and it takes no tables. Only a list of tables of \
             the file, such as forward, takes objects",
            "{file}"
        );
    }
}
