//! Tests of the shared part of the routes of a file of settings, before the routes of
//! `blocking.toml` and `clients.toml` exist. A router of the tests serves the shared functions
//! at `/{file}` and `/{file}/check`, for a caller who is an administrator.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::{Body, Bytes};
use axum::extract::{Path as Route, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::Response;
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::SettingsFile;
use crate::ApiState;
use crate::testing::Hold;

/// The two files that a generation can lack.
const OPTIONAL: [SettingsFile; 2] = [SettingsFile::Blocking, SettingsFile::Clients];

fn named(name: &str) -> SettingsFile {
    match name {
        "server" => SettingsFile::Server,
        "node" => SettingsFile::Node,
        "blocking" => SettingsFile::Blocking,
        "clients" => SettingsFile::Clients,
        "sign-in" => SettingsFile::SignIn,
        other => panic!("no file {other}"),
    }
}

/// The name of `file` in the URL of the router of the tests.
fn route(file: SettingsFile) -> &'static str {
    match file {
        SettingsFile::Server => "/server",
        SettingsFile::Node => "/node",
        SettingsFile::Blocking => "/blocking",
        SettingsFile::Clients => "/clients",
        SettingsFile::SignIn => "/sign-in",
    }
}

fn caller() -> crate::auth::Caller {
    crate::auth::Caller {
        read: std::time::Instant::now(),
        id: String::from("tester"),
        name: String::from("tester"),
        role: Role::Admin,
        rights: tadoru_core::rights::Rights::of_role(Role::Admin),
        how: crate::auth::How::Token,
        acting: tadoru_core::Acting::server(),
        proved: None,
    }
}

async fn read(State(state): State<ApiState>, Route(name): Route<String>) -> Response {
    crate::routes::file_text(&state, named(&name)).await
}

async fn patch(
    State(state): State<ApiState>,
    Route(name): Route<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = String::from_utf8(body.to_vec()).unwrap();
    crate::routes::patch_file(
        &state,
        &headers,
        named(&name),
        &body,
        &caller(),
        Vec::new(),
        None,
    )
    .await
}

async fn put(
    State(state): State<ApiState>,
    Route(name): Route<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::routes::replace_file(&state, &headers, named(&name), &body, &caller(), None).await
}

async fn check(
    State(state): State<ApiState>,
    Route(name): Route<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::dry_run::check_file(&state, &headers, &caller(), named(&name), &body, None).await
}

struct Fixture {
    _dir: tempfile::TempDir,
    state: ApiState,
    router: axum::Router,
    manager: Arc<config::ConfigManager>,
    hold: Arc<Hold>,
    /// The router of the server, for the routes of `server.toml` and `node.toml`.
    api: axum::Router,
}

fn fixture() -> Fixture {
    let hold = Arc::new(Hold::default());
    let (dir, state, manager, _token, writer) =
        crate::testing::served_holding(Role::Admin, Arc::clone(&hold));
    drop(writer);
    let api = crate::testing::router(state.clone(), crate::Door::Socket);
    let router = axum::Router::new()
        .route("/{name}", axum::routing::get(read).patch(patch).put(put))
        .route("/{name}/check", axum::routing::post(check))
        .with_state(state.clone());
    Fixture {
        _dir: dir,
        state,
        router,
        manager,
        hold,
        api,
    }
}

/// Clears the hold of a held write path when the test ends, on a failure too.
struct Release(Arc<Hold>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.held.store(false, SeqCst);
    }
}

struct Answer {
    status: StatusCode,
    kind: Option<String>,
    tag: Option<String>,
    body: String,
}

impl Answer {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }

    /// The problem, less the identifier of the command that a refusal names.
    fn problem(&self) -> serde_json::Value {
        let mut problem = self.json();
        problem
            .as_object_mut()
            .expect("a problem")
            .remove("instance");
        problem
    }
}

async fn call(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = router.clone().oneshot(request).await.unwrap();
    let (status, kind, tag) = {
        let text = |name| {
            response
                .headers()
                .get(name)
                .map(|value: &axum::http::HeaderValue| value.to_str().unwrap().to_string())
        };
        (
            response.status(),
            text(header::CONTENT_TYPE),
            text(header::ETAG),
        )
    };
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    Answer {
        status,
        kind,
        tag,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

fn request(method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

const JSON: (&str, &str) = ("content-type", "application/json");
const TEXT: (&str, &str) = ("content-type", "text/plain");

fn running(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// The text of `file` in the running generation, or `None` where it does not hold it.
fn text_of(manager: &config::ConfigManager, file: SettingsFile) -> Option<String> {
    manager
        .files_of(Revision::new(running(manager)))
        .unwrap()
        .get(Path::new(file.path()))
        .map(|(bytes, _)| String::from_utf8(bytes.clone()).unwrap())
}

/// What a request that records nothing must leave: the rows of the ledger and the revision.
fn seen(manager: &config::ConfigManager) -> (usize, u64) {
    (
        manager.audit(UnixSeconds::new(0), 10_000).unwrap().len(),
        running(manager),
    )
}

fn submit(manager: &config::ConfigManager, id: &str, payload: config::Payload) -> u64 {
    (manager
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
        .unwrap()
        .revision)
        .value()
}

/// Take `file` out of the running generation.
fn delete(manager: &config::ConfigManager, file: SettingsFile) {
    let path = PathBuf::from(file.path());
    let id = format!("gone-{}", file.path().replace('.', "-"));
    submit(manager, &id, config::Payload::DeleteFile { path });
    assert_eq!(text_of(manager, file), None);
}

/// A value of `null` is a key left out, so a file read back compares with the body sent.
fn without_nulls(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(members) => members
            .iter()
            .filter(|(_, member)| !member.is_null())
            .map(|(key, member)| (key.clone(), without_nulls(member)))
            .collect(),
        serde_json::Value::Array(items) => items.iter().map(without_nulls).collect(),
        other => other.clone(),
    }
}

/// The file as its raw type reads it, as JSON with no `null`.
fn read_back(manager: &config::ConfigManager, file: SettingsFile) -> serde_json::Value {
    let text = text_of(manager, file).expect("the generation holds the file");
    let value = match file {
        SettingsFile::Blocking => {
            serde_json::to_value(toml::from_str::<settings::raw::Blocking>(&text).unwrap())
        }
        SettingsFile::Clients => {
            serde_json::to_value(toml::from_str::<settings::raw::Clients>(&text).unwrap())
        }
        _ => panic!("not a file of this test"),
    };
    without_nulls(&value.unwrap())
}

/// A body of every setting of `file`, with each array of tables, written by hand. An entry key
/// sent as `null` is left out of its block, and each key of an entry is off its default, which the
/// block leaves out.
fn whole_body(file: SettingsFile) -> serde_json::Value {
    match file {
        SettingsFile::Blocking => serde_json::json!({
            "refresh_hours": 12,
            "min_refresh_minutes": 30,
            "mode": "address",
            "block_v4": "192.0.2.1",
            "block_v6": "2001:db8::1",
            "answer_ttl_seconds": 60,
            "block_report": false,
            "cname_blocking": false,
            "canary": false,
            "private_relay": "block",
            "bypass": ["192.0.2.7", "2001:db8::/48"],
            "max_source_bytes": 1_048_576,
            "max_invalid_percent": 20,
            "min_rules": 2,
            "min_share_percent": 10,
            "max_compiled_bytes": 16_777_216,
            "max_count_drift_percent": 50,
            "source": [
                {"id": "ads", "url": "https://lists.example/ads.txt", "exceptions": "global"},
                {"id": "trackers", "url": "https://lists.example/t.txt", "format": "abp", "min_rules": null},
            ],
            "block": [{"name": "tracker.example", "note": "seen in the log"}],
            "allow": [{"name": "cdn.example", "note": null}],
            "regex": [{"pattern": "^ad[0-9]+\\.", "action": "allow", "qtype": ["A", "AAAA"]}],
        }),
        SettingsFile::Clients => serde_json::json!({
            "client": [
                {"name": "tv", "addresses": ["192.168.1.20"], "group": "kids"},
                {"name": "lab", "subnets": ["192.168.20.0/24"], "group": null},
            ],
            "group": [
                {"name": "kids", "sources": "all", "block": ["games.example"], "mode": "nxdomain"},
                {"name": "open", "sources": [], "blocking": false},
            ],
        }),
        _ => panic!("not a file of this test"),
    }
}

/// The JSON of a whole raw file goes through `patch_file` as one revision, on a generation that
/// holds the file and on one that does not. The file that results reads back, as its raw type, as
/// the body sent less its `null` keys. So a body is read as `raw::Blocking` and `raw::Clients`.
#[tokio::test]
async fn a_whole_raw_file_goes_through_a_patch_and_reads_back() {
    for file in OPTIONAL {
        for absent in [false, true] {
            let served = fixture();
            if absent {
                delete(&served.manager, file);
            }
            let before = running(&served.manager);
            let body = whole_body(file);
            let answer = call(
                &served.router,
                request("PATCH", route(file), &[JSON], &body.to_string()),
            )
            .await;
            assert_eq!(answer.status, StatusCode::OK, "{file:?}: {}", answer.body);
            assert_eq!(answer.json()["revision"], before + 1, "{}", answer.body);
            assert_eq!(running(&served.manager), before + 1);
            assert_eq!(
                read_back(&served.manager, file),
                without_nulls(&body),
                "{file:?}, absent {absent}"
            );
        }
    }
}

/// On a generation without the file, for both files. A `null` is no change for the save and
/// `unchanged` for the check. A check of JSON and of text passes. Text that is not TOML, and a key
/// the file does not take, are 422 from a `PUT`. None of them records a revision or adds the file.
/// Then a `Set` writes its one line into the empty file.
#[tokio::test]
async fn an_absent_file_is_the_empty_file_until_a_change_adds_it() {
    for (file, set, line, unset) in [
        (
            SettingsFile::Blocking,
            r#"{"refresh_hours": 6}"#,
            "refresh_hours = 6\n",
            r#"{"mode": null}"#,
        ),
        (
            SettingsFile::Clients,
            r#"{"group": [{"name": "kids", "sources": "all"}]}"#,
            "[[group]]\nname = \"kids\"\nsources = \"all\"\n",
            r#"{"client": null}"#,
        ),
    ] {
        let served = fixture();
        delete(&served.manager, file);
        let revision = running(&served.manager);
        let check = format!("{}/check", route(file));
        for (method, uri, headers, body, status, unchanged) in [
            ("PATCH", route(file), JSON, unset, StatusCode::OK, None),
            (
                "POST",
                check.as_str(),
                JSON,
                unset,
                StatusCode::OK,
                Some(true),
            ),
            (
                "POST",
                check.as_str(),
                JSON,
                set,
                StatusCode::OK,
                Some(false),
            ),
            (
                "POST",
                check.as_str(),
                TEXT,
                line,
                StatusCode::OK,
                Some(false),
            ),
            (
                "PUT",
                route(file),
                TEXT,
                "mode = \n",
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
            ),
            (
                "PUT",
                route(file),
                TEXT,
                "nosuch = 1\n",
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
            ),
        ] {
            let answer = call(&served.router, request(method, uri, &[headers], body)).await;
            assert_eq!(answer.status, status, "{method} {body}: {}", answer.body);
            if let Some(unchanged) = unchanged {
                assert_eq!(
                    answer.json()["unchanged"],
                    unchanged,
                    "{body}: {}",
                    answer.body
                );
            }
            assert_eq!(running(&served.manager), revision, "{method} {body}");
            assert_eq!(text_of(&served.manager, file), None, "{method} {body}");
        }
        let answer = call(&served.router, request("PATCH", route(file), &[JSON], set)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(text_of(&served.manager, file).as_deref(), Some(line));
    }
}

/// The rules of the raw types refuse through the applier, for both files and on a generation
/// that holds the file or not: a key the file does not take, as a value and as `null`, a word
/// that is not one of the closed choices, a value of the wrong type, and an unknown key of an
/// entry. Each is 422, names the setting or the type it expected, and leaves the file and the revision as they were. The
/// control: the same key spelled right applies.
#[tokio::test]
async fn the_rules_of_the_raw_types_refuse_through_the_applier() {
    let cases = [
        (
            SettingsFile::Blocking,
            r#"{"refresh_hour": 6}"#,
            "refresh_hour",
        ),
        (
            SettingsFile::Blocking,
            r#"{"refresh_hour": null}"#,
            "refresh_hour",
        ),
        (SettingsFile::Blocking, r#"{"mode": "loud"}"#, "mode"),
        (
            SettingsFile::Blocking,
            r#"{"refresh_hours": "six"}"#,
            "where it takes a whole number",
        ),
        (
            SettingsFile::Blocking,
            r#"{"source": [{"id": "ads", "urll": "https://lists.example/a"}]}"#,
            "urll",
        ),
        (SettingsFile::Clients, r#"{"clientz": null}"#, "clientz"),
        (
            SettingsFile::Clients,
            r#"{"group": [{"name": "kids", "sources": "all", "mode": "loud"}]}"#,
            "mode",
        ),
        (
            SettingsFile::Clients,
            r#"{"client": [{"name": "tv", "addresss": ["192.0.2.1"]}]}"#,
            "addresss",
        ),
    ];
    for absent in [false, true] {
        let served = fixture();
        for file in OPTIONAL {
            if absent {
                delete(&served.manager, file);
            }
        }
        for (file, body, names) in cases {
            let held = (text_of(&served.manager, file), running(&served.manager));
            let answer = call(&served.router, request("PATCH", route(file), &[JSON], body)).await;
            assert_eq!(
                answer.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {}",
                answer.body
            );
            assert!(answer.body.contains(names), "{body}: {}", answer.body);
            assert_eq!(
                (text_of(&served.manager, file), running(&served.manager)),
                held,
                "{body}"
            );
        }
        for (file, body) in [
            (
                SettingsFile::Blocking,
                r#"{"refresh_hours": 6, "mode": "nxdomain"}"#,
            ),
            (
                SettingsFile::Clients,
                r#"{"client": [{"name": "tv", "addresses": ["192.0.2.1"]}]}"#,
            ),
        ] {
            let answer = call(&served.router, request("PATCH", route(file), &[JSON], body)).await;
            assert_eq!(answer.status, StatusCode::OK, "{body}: {}", answer.body);
        }
    }
}

/// The save and the dry run of both files refuse alike, and the ledger shows which refusals come
/// before the command. For each body, the check answers first and records nothing, then the save
/// gives the same problem. A body this cannot read (400) and a content type that neither takes
/// (415) write no row and spend no revision. A setting or a text that the server cannot use (422)
/// writes one row and spends none. A refused change with an `Idempotency-Key` replays as 409
/// `already-refused`, from the save and from the check, with no new row.
#[tokio::test]
async fn the_save_and_the_check_refuse_alike_and_only_a_command_records() {
    const XML: (&str, &str) = ("content-type", "application/xml");
    for file in OPTIONAL {
        let served = fixture();
        let check = format!("{}/check", route(file));
        for (headers, body, status, rows) in [
            (JSON, "{\"mode\": ", StatusCode::BAD_REQUEST, 0),
            (JSON, "[1, 2]", StatusCode::BAD_REQUEST, 0),
            (JSON, "{}", StatusCode::BAD_REQUEST, 0),
            (
                JSON,
                r#"{"bypass": ["a", null]}"#,
                StatusCode::BAD_REQUEST,
                0,
            ),
            (XML, "{}", StatusCode::UNSUPPORTED_MEDIA_TYPE, 0),
            (
                JSON,
                r#"{"mode": "loud"}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
                1,
            ),
            (TEXT, "mode = \n", StatusCode::UNPROCESSABLE_ENTITY, 1),
            (TEXT, "nosuch = 1\n", StatusCode::UNPROCESSABLE_ENTITY, 1),
        ] {
            let held = seen(&served.manager);
            let checked = call(&served.router, request("POST", &check, &[headers], body)).await;
            assert_eq!(checked.status, status, "{file:?} {body}: {}", checked.body);
            assert_eq!(seen(&served.manager), held, "the check of {body} recorded");
            let method = if headers == TEXT { "PUT" } else { "PATCH" };
            let saved = call(
                &served.router,
                request(method, route(file), &[headers], body),
            )
            .await;
            assert_eq!(saved.status, status, "{file:?} {body}: {}", saved.body);
            if status != StatusCode::UNSUPPORTED_MEDIA_TYPE {
                assert_eq!(checked.problem(), saved.problem(), "{file:?} {body}");
            }
            assert_eq!(seen(&served.manager), (held.0 + rows, held.1), "{body}");
        }
        // A save of `PATCH` with text is 415 too, as the check takes text as a `PUT`.
        let held = seen(&served.manager);
        let saved = call(&served.router, request("PATCH", route(file), &[TEXT], "{}")).await;
        assert_eq!(
            saved.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{}",
            saved.body
        );
        assert_eq!(seen(&served.manager), held);

        let keyed = [JSON, ("idempotency-key", "refused-once")];
        let body = r#"{"nosuch": 1}"#;
        let first = call(&served.router, request("PATCH", route(file), &keyed, body)).await;
        assert_eq!(
            first.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            first.body
        );
        let refused = seen(&served.manager);
        assert_eq!(
            refused,
            (held.0 + 1, held.1),
            "{file:?}: one row, no revision"
        );
        for (method, uri) in [("PATCH", route(file)), ("POST", check.as_str())] {
            let again = call(&served.router, request(method, uri, &keyed, body)).await;
            assert_eq!(
                again.status,
                StatusCode::CONFLICT,
                "{method}: {}",
                again.body
            );
            assert_eq!(
                again.json()["type"],
                "/problems/already-refused",
                "{}",
                again.body
            );
            assert_eq!(seen(&served.manager), refused, "{file:?} {method}");
        }
    }
}

/// The text read of an absent file is 200, empty, as text, with the tag of the revision read. A
/// `PUT` with that tag adds the file, and the same tag again is a stale 409. The control: the read
/// of the file once it is there gives its text and the tag of the new revision.
#[tokio::test]
async fn the_text_read_of_an_absent_file_is_empty_with_its_tag() {
    for file in OPTIONAL {
        let served = fixture();
        delete(&served.manager, file);
        let revision = running(&served.manager);
        let read = call(&served.router, request("GET", route(file), &[], "")).await;
        assert_eq!(read.status, StatusCode::OK, "{}", read.body);
        assert_eq!(read.body, "");
        assert_eq!(read.kind.as_deref(), Some("text/plain; charset=utf-8"));
        let tag = crate::entity_tag::tag_of_for_tests(&served.manager, revision);
        assert_eq!(read.tag.as_deref(), Some(tag.as_str()));

        let text = "# written from an empty read\n";
        let matched = [TEXT, ("if-match", tag.as_str())];
        let answer = call(&served.router, request("PUT", route(file), &matched, text)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        let answer = call(
            &served.router,
            request("PUT", route(file), &matched, "# again\n"),
        )
        .await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        assert_eq!(text_of(&served.manager, file).as_deref(), Some(text));

        let read = call(&served.router, request("GET", route(file), &[], "")).await;
        assert_eq!(read.status, StatusCode::OK);
        assert_eq!(read.body, text);
        let tag = crate::entity_tag::tag_of_for_tests(&served.manager, revision + 1);
        assert_eq!(read.tag.as_deref(), Some(tag.as_str()));
    }
}

/// Damage is not an empty file, for both files: each case is a 500 `storage` of the text read. A
/// file in the generation that its record does not name. A file whose bytes are not the recorded
/// ones. A generation whose directory is gone, where the file is absent: the read before the
/// removal is the control, a 200 of empty text.
#[tokio::test]
async fn a_damaged_file_or_a_gone_generation_is_a_500_and_not_empty() {
    for file in OPTIONAL {
        for damage in ["unrecorded", "changed", "gone"] {
            let served = fixture();
            if damage != "changed" {
                delete(&served.manager, file);
            }
            let directory = served
                .manager
                .generations()
                .directory(Revision::new(running(&served.manager)));
            let copy = directory.join(file.path());
            let read = call(&served.router, request("GET", route(file), &[], "")).await;
            assert_eq!(read.status, StatusCode::OK, "{damage}: {}", read.body);
            match damage {
                "unrecorded" => std::fs::write(&copy, "refresh_hours = 6\n").unwrap(),
                "changed" => {
                    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
                    #[allow(clippy::permissions_set_readonly_false)]
                    permissions.set_readonly(false);
                    std::fs::set_permissions(&copy, permissions).unwrap();
                    std::fs::write(&copy, "# damaged on disk\n").unwrap();
                }
                _ => std::fs::remove_dir_all(&directory).unwrap(),
            }
            let read = call(&served.router, request("GET", route(file), &[], "")).await;
            assert_eq!(
                read.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{file:?} {damage}: {}",
                read.body
            );
            assert_eq!(read.json()["type"], "/problems/storage", "{}", read.body);
        }
    }
}

/// The answer of a file read on a blocking thread is the answer of the same read on the calling
/// thread, for each case: the file there, the file absent, and the file damaged. For the clients
/// file, the parsed file and the 500 of a file that is gone. The control: each answer is the one
/// that the case should give, so two equal wrong answers fail too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_blocking_reads_answer_as_the_direct_ones() {
    for file in OPTIONAL {
        for case in ["there", "filled", "absent", "damaged"] {
            // A file with a client in it, so a read that gives the default for any bytes differs.
            if case == "filled" && file.path() != settings::clients::FILE {
                continue;
            }
            let served = fixture();
            if case == "filled" {
                let content = "[[client]]\nname = \"laptop\"\naddresses = [\"192.0.2.7\"]\n";
                submit(
                    &served.manager,
                    "filled-clients",
                    config::Payload::ReplaceFile {
                        path: PathBuf::from(file.path()),
                        content: String::from(content),
                    },
                );
            } else if !matches!(case, "there") {
                delete(&served.manager, file);
            }
            let revision = running(&served.manager);
            if case == "damaged" {
                std::fs::remove_dir_all(
                    served
                        .manager
                        .generations()
                        .directory(Revision::new(revision)),
                )
                .unwrap();
            }
            let direct = crate::routes::running_bytes_of(&served.manager, file, revision);
            let blocking = crate::routes::running_bytes(&served.state, file, revision).await;
            let status = |read: &Result<Vec<u8>, Response>| match read {
                Ok(_) => StatusCode::OK,
                Err(problem) => problem.status(),
            };
            assert_eq!(status(&direct), status(&blocking), "{file:?} {case}");
            match (case, direct, blocking) {
                ("damaged", Err(direct), Err(blocking)) => {
                    assert_eq!(direct.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    let body = |response: Response| async {
                        axum::body::to_bytes(response.into_body(), 1 << 20)
                            .await
                            .unwrap()
                    };
                    assert_eq!(body(direct).await, body(blocking).await, "{file:?}");
                }
                ("absent", Ok(direct), Ok(blocking)) => {
                    assert_eq!(direct, blocking);
                    assert!(direct.is_empty(), "{file:?}");
                }
                ("there" | "filled", Ok(direct), Ok(blocking)) => {
                    assert_eq!(direct, blocking);
                    assert_eq!(
                        String::from_utf8(direct).ok(),
                        text_of(&served.manager, file),
                        "{file:?}"
                    );
                }
                (case, direct, _) => panic!("{file:?} {case}: {:?}", direct.map(|v| v.len())),
            }
            if file.path() == settings::clients::FILE {
                let direct = crate::routes::clients_file_on(&served.manager, revision);
                let blocking = crate::routes::clients_file_at(&served.state, revision).await;
                match (case, direct, blocking) {
                    ("damaged", Err(direct), Err(blocking)) => {
                        assert_eq!(direct.status(), blocking.status());
                        assert_eq!(blocking.status(), StatusCode::INTERNAL_SERVER_ERROR);
                    }
                    (case, Ok(direct), Ok(blocking)) => {
                        let value = |file: &settings::raw::Clients| serde_json::to_value(file);
                        assert_eq!(value(&direct).unwrap(), value(&blocking).unwrap());
                        // The file as the parse of its text, and the empty file where it is
                        // absent, so a read that gives the default for any bytes fails.
                        let text = text_of(&served.manager, file).unwrap_or_default();
                        let parsed: settings::raw::Clients = toml::from_str(&text).unwrap();
                        assert_eq!(case == "filled", parsed.client.is_some(), "{case}");
                        assert_eq!(value(&blocking).unwrap(), value(&parsed).unwrap(), "{case}");
                    }
                    _ => panic!("the two reads of the clients file differ in {case}"),
                }
            }
        }
    }
}

/// The text and the tag of a read are of the revision it names. With `live` on a newer revision,
/// the read of the older one gives the text and the tag of the older one. The control: the read of
/// the revision that runs gives the newer of both.
#[tokio::test]
async fn the_text_and_the_tag_of_a_read_are_of_the_revision_it_names() {
    let served = fixture();
    let file = SettingsFile::Blocking;
    let older = running(&served.manager);
    let text = text_of(&served.manager, file).unwrap();
    let answer = call(
        &served.router,
        request("PUT", route(file), &[TEXT], "refresh_hours = 6\n"),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(served.state.live.snapshot().revision, older + 1);
    for (read, revision, body) in [
        (
            crate::routes::file_text_at(&served.state, file, older).await,
            older,
            text.as_str(),
        ),
        (
            crate::routes::file_text(&served.state, file).await,
            older + 1,
            "refresh_hours = 6\n",
        ),
    ] {
        let tag = read.headers().get(header::ETAG).cloned();
        let bytes = axum::body::to_bytes(read.into_body(), 1 << 20)
            .await
            .unwrap();
        let expected = crate::entity_tag::tag_of_for_tests(&served.manager, revision);
        assert_eq!(
            tag.unwrap().to_str().unwrap(),
            expected,
            "revision {revision}"
        );
        assert_eq!(&bytes[..], body.as_bytes(), "revision {revision}");
    }
}

/// The payload comes from the body alone, and the applier decides under its lock whether the
/// generation holds the file. A change lands while a request waits for the lock: a `DeleteFile`
/// before a `PATCH` that came while the file was there, and a `ReplaceFile` before a `PUT` of other
/// text, on a generation without the file and, as the control, with it. Each applies, with no
/// refusal about a file the caller never saw, and the file holds the change that applied last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_lands_first_does_not_refuse_the_one_that_waits() {
    let first = |file: &str| config::Payload::ReplaceFile {
        path: PathBuf::from(file),
        content: String::from("# first\n"),
    };
    for (file, absent, landing, method, headers, body, after) in [
        (
            SettingsFile::Blocking,
            false,
            config::Payload::DeleteFile {
                path: PathBuf::from("blocking.toml"),
            },
            "PATCH",
            JSON,
            r#"{"refresh_hours": 6}"#,
            "refresh_hours = 6\n",
        ),
        (
            SettingsFile::Clients,
            true,
            first("clients.toml"),
            "PUT",
            TEXT,
            "# second\n",
            "# second\n",
        ),
        (
            SettingsFile::Clients,
            false,
            first("clients.toml"),
            "PUT",
            TEXT,
            "# second\n",
            "# second\n",
        ),
    ] {
        let served = fixture();
        if absent {
            delete(&served.manager, file);
        }
        let _release = Release(Arc::clone(&served.hold));
        let entered = served.hold.entered.load(SeqCst);
        served.hold.held.store(true, SeqCst);
        let manager = Arc::clone(&served.manager);
        let landing = tokio::task::spawn_blocking(move || submit(&manager, "first", landing));
        while served.hold.entered.load(SeqCst) == entered {
            tokio::task::yield_now().await;
        }
        let router = served.router.clone();
        let waiting = tokio::spawn(async move {
            call(&router, request(method, route(file), &[headers], body)).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        served.hold.held.store(false, SeqCst);
        landing.await.unwrap();
        let answer = waiting.await.unwrap();
        assert_eq!(answer.status, StatusCode::OK, "{file:?}: {}", answer.body);
        assert_eq!(text_of(&served.manager, file).as_deref(), Some(after));
    }
}

/// The payload of each shared function is a function of the file and the body, whatever the
/// generation holds: the path is the one of the file, and the content the one sent. A zone path
/// still goes through `settings_payload` as before, since its route builds its own payload.
#[test]
fn a_payload_is_the_file_and_the_body() {
    for (file, path) in [
        (SettingsFile::Server, "server.toml"),
        (SettingsFile::Node, "node.toml"),
        (SettingsFile::Blocking, "blocking.toml"),
        (SettingsFile::Clients, "clients.toml"),
    ] {
        assert_eq!(
            crate::routes::replace_payload(file, b"# text\n").unwrap(),
            config::Payload::ReplaceFile {
                path: PathBuf::from(path),
                content: String::from("# text\n"),
            }
        );
        let refused = crate::routes::replace_payload(file, b"\xff").unwrap_err();
        assert_eq!(refused.status, 400);
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    assert_eq!(
        crate::routes::settings_payload(
            &headers,
            "zones/home/zone.toml",
            r#"{"default_ttl": 600}"#
        )
        .unwrap(),
        config::Payload::Set {
            path: PathBuf::from("zones/home/zone.toml"),
            setting: String::from("default_ttl"),
            value: String::from("600"),
        }
    );
}

/// The routes of `server.toml` and `node.toml` answer as they did before they took a
/// `SettingsFile`: the read as JSON and as text with the tag of the revision, the `PATCH` and the
/// `PUT` with `Applied`, and the dry run with `CheckedChange`.
#[tokio::test]
async fn the_routes_of_server_and_node_answer_as_before() {
    let served = fixture();
    for (path, file, patch, text, key) in [
        (
            "/api/server",
            SettingsFile::Server,
            r#"{"max_retries": 4}"#,
            "max_retries = 3\n",
            "max_retries",
        ),
        (
            "/api/node",
            SettingsFile::Node,
            r#"{"udp_workers": 2}"#,
            "udp_workers = 3\n",
            "udp_workers",
        ),
    ] {
        let revision = running(&served.manager);
        let tag = crate::entity_tag::tag_of_for_tests(&served.manager, revision);
        let json = call(&served.api, request("GET", path, &[], "")).await;
        assert_eq!(json.status, StatusCode::OK);
        assert_eq!(json.kind.as_deref(), Some("application/json"));
        assert_eq!(json.tag.as_deref(), Some(tag.as_str()));
        assert!(json.json().get(key).is_some(), "{}", json.body);
        let read = call(
            &served.api,
            request("GET", path, &[("accept", "text/plain")], ""),
        )
        .await;
        assert_eq!(read.status, StatusCode::OK);
        assert_eq!(read.kind.as_deref(), Some("text/plain; charset=utf-8"));
        assert_eq!(read.tag.as_deref(), Some(tag.as_str()));
        assert_eq!(Some(read.body), text_of(&served.manager, file));

        let checked = call(
            &served.api,
            request("POST", &format!("{path}/check"), &[JSON], patch),
        )
        .await;
        assert_eq!(checked.status, StatusCode::OK, "{}", checked.body);
        assert_eq!(
            checked.json(),
            serde_json::json!({
                "revision": revision,
                "unchanged": false,
                "waits_for_restart": [],
                "results_owed": false,
                "warnings": [],
            })
        );
        let patched = call(&served.api, request("PATCH", path, &[JSON], patch)).await;
        assert_eq!(patched.status, StatusCode::OK, "{}", patched.body);
        assert_eq!(patched.kind.as_deref(), Some("application/json"));
        let applied = patched.json();
        assert_eq!(applied["revision"], revision + 1, "{}", patched.body);
        assert!(
            applied["command"].as_str().unwrap().starts_with("api:"),
            "{}",
            patched.body
        );
        assert_eq!(
            applied["warnings"],
            serde_json::json!([]),
            "{}",
            patched.body
        );
        assert_eq!(applied.as_object().unwrap().len(), 3, "{}", patched.body);
        let put = call(&served.api, request("PUT", path, &[TEXT], text)).await;
        assert_eq!(put.status, StatusCode::OK, "{}", put.body);
        assert_eq!(put.json()["revision"], revision + 2, "{}", put.body);
        assert_eq!(text_of(&served.manager, file).as_deref(), Some(text));
    }
}
