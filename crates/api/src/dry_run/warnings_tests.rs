//! The warnings of a revision in the answers of a check and of a save: `warnings` of
//! `CheckedChange` and of `Applied`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;
use tower::ServiceExt as _;

/// A served state of an administrator on the socket door, its router and its manager.
fn served() -> (
    tempfile::TempDir,
    crate::ApiState,
    axum::Router,
    Arc<config::ConfigManager>,
) {
    let (dir, state, manager, _token, writer) =
        crate::testing::served_holding(Role::Admin, Arc::default());
    drop(writer);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    (dir, state, router, manager)
}

const JSON: (&str, &str) = ("content-type", "application/json");
const TEXT: (&str, &str) = ("content-type", "text/plain; charset=utf-8");

/// A request of `method` to `uri` with the test token, `headers` and `body`.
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

/// The status and the JSON body of one request.
async fn call(router: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let body = serde_json::from_str(&text).unwrap_or_else(|_| panic!("not JSON: {text}"));
    (status, body)
}

/// Make the zones of `ids` by hand, each a primary that takes the rules of `[zones]`.
fn zones(manager: &config::ConfigManager, name: &str, ids: &[String]) {
    let files: Vec<config::Payload> = ids
        .iter()
        .flat_map(|id| {
            [
                config::Payload::CreateFile {
                    path: format!("zones/{id}/zone.toml").into(),
                    content: format!("name = \"{id}.example\"\n"),
                },
                config::Payload::CreateFile {
                    path: format!("zones/{id}/records.zone").into(),
                    content: format!(
                        "$TTL 300\n@ IN SOA ns.{id}.example. admin.{id}.example. ( 1 3600 600 \
                         604800 300 )\n@ IN NS ns.{id}.example.\nns IN A 192.0.2.2\n"
                    ),
                },
            ]
        })
        .collect();
    manager
        .submit(
            config::Command {
                id: tadoru_core::CommandId::new(name).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(1000),
        )
        .unwrap();
}

/// A `server.toml` whose `[zones]` lets every address ask and every address of IPv4 transfer.
const OPEN: &str = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                    [[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n";

/// The warning of the zone `id` that takes the open rules of `[zones]`.
fn whole_family(id: &str) -> Value {
    json!({
        "file": "server.toml",
        "code": "transfer_whole_family",
        "detail": format!("zone {id} can be transferred by every address of IPv4"),
    })
}

/// The revisions that the server holds.
async fn revisions(router: &axum::Router) -> Value {
    let (status, revisions) = call(router, request("GET", "/api/revisions", &[], "")).await;
    assert_eq!(status, StatusCode::OK, "{revisions}");
    revisions
}

/// A check of a `server.toml` that opens the transfers of `[zones]` to every address of IPv4
/// answers `transfer_whole_family` for the zone that takes them, and makes no revision. The save
/// of the same text answers the same list. Breaks: build the list of a check from the revision
/// that runs, which holds no such warning, or answer an empty list after the save, or the list of
/// the revision before it.
#[tokio::test]
async fn a_check_and_its_save_answer_the_warning_of_the_change() {
    let (_dir, _state, router, manager) = served();
    zones(&manager, "zones", &[String::from("home")]);
    let before = revisions(&router).await;
    let (status, check) = call(&router, request("POST", "/api/server/check", &[TEXT], OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["unchanged"], false);
    assert_eq!(check["warnings"], json!([whole_family("home")]), "{check}");
    assert_eq!(
        revisions(&router).await,
        before,
        "the check made a revision"
    );
    let (status, save) = call(&router, request("PUT", "/api/server", &[TEXT], OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    assert_eq!(save["warnings"], check["warnings"], "{save}");
}

/// A check that takes the transfer rules of `[zones]` away from a catalog zone with no rule of
/// its own answers `catalog_unread` at the `zone.toml` of the catalog zone. Break: leave the
/// catalog zones out of the list of a check.
#[tokio::test]
async fn a_check_answers_the_warning_of_a_catalog_zone() {
    let (_dir, _state, router, manager) = served();
    let rules = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    let (status, save) = call(&router, request("PUT", "/api/server", &[TEXT], rules)).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    manager
        .submit(
            config::Command {
                id: tadoru_core::CommandId::new("catalog").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::CreateFile {
                    path: "zones/catalog/zone.toml".into(),
                    content: String::from("name = \"catalog.invalid\"\nkind = \"catalog\"\n"),
                },
            },
            UnixSeconds::new(1000),
        )
        .unwrap();
    let (status, check) = call(
        &router,
        request("POST", "/api/server/check", &[TEXT], "max_retries = 4\n"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(
        check["warnings"],
        json!([{
            "file": "zones/catalog/zone.toml",
            "code": "catalog_unread",
            "detail": "catalog catalog has no transfer rule, so no consumer can read it",
        }]),
        "{check}"
    );
}

/// A check of what already runs answers `unchanged` with the warnings of the revision that runs,
/// and so does a check whose key names a change already applied, with its `command`. The repeat
/// of that save answers the same list. Breaks: an empty list for an unchanged check, for a check
/// that names a command, or for the repeat of a save.
#[tokio::test]
async fn a_change_that_runs_answers_the_warnings_of_the_revision_that_runs() {
    let (_dir, _state, router, manager) = served();
    zones(&manager, "zones", &[String::from("home")]);
    let keyed = [TEXT, ("idempotency-key", "the-open-rules")];
    let (status, save) = call(&router, request("PUT", "/api/server", &keyed, OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    let warned = json!([whole_family("home")]);
    assert_eq!(save["warnings"], warned, "{save}");

    let (status, unchanged) =
        call(&router, request("POST", "/api/server/check", &[TEXT], OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{unchanged}");
    assert_eq!(unchanged["unchanged"], true, "{unchanged}");
    assert_eq!(unchanged["warnings"], warned, "{unchanged}");

    let (status, named) = call(&router, request("POST", "/api/server/check", &keyed, OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{named}");
    assert_eq!(named["command"], save["command"], "{named}");
    assert_eq!(named["warnings"], warned, "{named}");

    let (status, again) = call(&router, request("PUT", "/api/server", &keyed, OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["command"], save["command"], "{again}");
    assert_eq!(again["warnings"], warned, "{again}");
}

/// A save with no fault answers `"warnings": []`, present though empty, and the schemas of the
/// answers of a save and of a check mark `warnings` as required. The enum of `WarningCode` in the
/// schema is the word of each code of `WarningCode::ALL`, in its order. Breaks: leave an empty list
/// out of the answer, or out of `required`, or a code out of `ALL`.
#[tokio::test]
async fn a_save_with_no_fault_answers_an_empty_list() {
    let (_dir, _state, router, _manager) = served();
    let (status, save) = call(
        &router,
        request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 4}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{save}");
    assert_eq!(save.get("warnings"), Some(&json!([])), "{save}");
    let document =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    for schema in ["Applied", "CheckedChange"] {
        let required = &document["components"]["schemas"][schema]["required"];
        assert!(
            required.as_array().unwrap().contains(&json!("warnings")),
            "{schema}: {required}"
        );
    }
    let codes = &document["components"]["schemas"]["WarningCode"]["enum"];
    let words: Vec<Value> = settings::revision_warnings::WarningCode::ALL
        .iter()
        .map(|code| serde_json::to_value(code).unwrap())
        .collect();
    assert_eq!(codes, &Value::Array(words), "{codes}");
}

/// The ids of 70 zones.
fn seventy() -> Vec<String> {
    (0..70).map(|at| format!("z{at:02}")).collect()
}

/// A save of open rules over 70 zones answers the first 64 warnings, then `more` with the count of
/// the other 6, in the words of an answer. The test first takes the count of the list of the
/// revision, so it holds its own premise. Breaks: no `more`, a cut at 65, or `more` before the 64.
#[tokio::test]
async fn a_save_of_seventy_faults_answers_sixty_four_and_more() {
    let (_dir, state, router, manager) = served();
    zones(&manager, "zones", &seventy());
    let (status, save) = call(&router, request("PUT", "/api/server", &[TEXT], OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    let running = state.live.snapshot();
    assert_eq!(
        settings::revision_warnings::revision_warnings(None, &running, None).len(),
        70,
        "the premise: 70 warnings"
    );
    let list = save["warnings"].as_array().unwrap();
    assert_eq!(list.len(), 65, "{save}");
    assert!(
        list[..64]
            .iter()
            .all(|entry| entry["code"] == "transfer_whole_family"),
        "{save}"
    );
    assert_eq!(
        list[64],
        json!({
            "file": "server.toml",
            "code": "more",
            "detail": "6 more warnings about zone transfers, catalog zones, NOTIFY and forwarded \
                       updates are not listed one by one. Fix the ones above first",
        })
    );
}

/// A check of `node.toml` whose `allow_recursion` holds every public address of IPv4, on a global
/// listener, answers `exposure_open_recursion` at `node.toml`, after the cap where the cap is
/// full: on 70 zones of open rules, it comes after the 64 and `more`. Breaks: put the exposures
/// before the cap, count them in it, or read the node of the revision that runs.
#[tokio::test]
async fn a_check_of_an_open_resolver_answers_its_exposure_after_the_cap() {
    let (_dir, _state, router, manager) = served();
    let open = r#"{"listen": ["1.2.3.4:53"], "allow_recursion": ["0.0.0.0/0"]}"#;
    let exposure = json!({
        "file": "node.toml",
        "code": "exposure_open_recursion",
        "detail": "allow_recursion holds every public IPv4 address, and 1.2.3.4:53 is a global \
                   address, so this server resolves for any machine of the internet there. Name \
                   your own networks in allow_recursion",
    });
    let (status, check) = call(&router, request("POST", "/api/node/check", &[JSON], open)).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["warnings"], json!([exposure]), "{check}");

    zones(&manager, "zones", &seventy());
    let (status, save) = call(&router, request("PUT", "/api/server", &[TEXT], OPEN)).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    let (status, check) = call(&router, request("POST", "/api/node/check", &[JSON], open)).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    let list = check["warnings"].as_array().unwrap();
    assert_eq!(list.len(), 66, "{check}");
    assert_eq!(list[64]["code"], "more", "{check}");
    assert_eq!(list[65], exposure, "{check}");
}
