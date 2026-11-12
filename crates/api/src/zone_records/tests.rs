//! Tests of the handler of the record route on a router of the handler alone, as the route stands
//! before its row in the table of the guard (task 10g).

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

use crate::zones::tests::{call, four_zones_state};

mod behavior;
mod guarded;
mod imports;
mod notes;
// The times of the records need the hooks of `config` that a build with debug assertions holds
// alone (`04-command-write-path.md`), so a release build of the tests leaves them out.
#[cfg(debug_assertions)]
mod times;

/// A router of the record route and of the merge alone, with the read of the records beside it.
pub(crate) fn bare(state: crate::ApiState) -> Router {
    Router::new()
        .route(
            "/api/zones/{id}/records",
            axum::routing::get(crate::zones::records).post(super::change),
        )
        .route(
            "/api/zones/{id}/records/import",
            axum::routing::post(super::import::merge),
        )
        .with_state(state)
}

/// A POST of `body` to the records of `zone`, under `key`, through `door`, with `headers` more, and
/// the test token where `token` says so.
pub(crate) fn post_as(
    zone: &str,
    key: &str,
    body: &str,
    (door, token): (crate::Door, bool),
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/api/zones/{zone}/records"))
        .header("content-type", "application/json")
        .header("idempotency-key", key);
    if token {
        request = request.header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::from(body.to_owned())).unwrap();
    request.extensions_mut().insert(door);
    request
}

/// [`post_as`] on the socket with the test token.
pub(crate) fn post(zone: &str, key: &str, body: &str) -> Request<Body> {
    post_as(zone, key, body, (crate::Door::Socket, true), &[])
}

/// A GET of the first page of the records of `zone`, on the socket.
pub(crate) fn records(zone: &str) -> Request<Body> {
    let mut request = crate::zones::tests::get(&format!("/api/zones/{zone}/records"));
    request.extensions_mut().insert(crate::Door::Socket);
    request
}

/// The commands of changes of records that the audit holds.
pub(crate) fn changes(manager: &config::ConfigManager) -> Vec<tadoru_core::CommandId> {
    manager
        .audit(0, 10_000)
        .unwrap()
        .into_iter()
        .filter(|row| row.id.as_str().starts_with("records:"))
        .map(|row| row.id)
        .collect()
}

pub(crate) const ADD: &str = r#"{"add": ["new.static.test. 300 IN A 192.0.2.50"]}"#;

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// A change lands with the version of the records after it as its `ETag`, which the read of the
/// records then gives, and the record is served. A request again with its key gets the same
/// status, `ETag` and octets, and makes no second command.
#[tokio::test]
async fn a_change_lands_and_a_repeat_gets_the_same_octets() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let (_, before, _) = call(&router, records("static-zone")).await;
    let (status, tag, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let landed = json(&body);
    assert_eq!(landed["result"], "applied");
    assert_eq!(landed["outcomes"]["add"], serde_json::json!(["applied"]));
    let tag = tag.expect("an ETag");
    assert_ne!(Some(&tag), before.as_ref(), "the version moved");
    assert_eq!(tag, format!("\"{}\"", landed["version"].as_str().unwrap()));
    let (status, read, page) = call(&router, records("static-zone")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        read,
        Some(tag.clone()),
        "the read gives the version of the change"
    );
    assert!(
        page.contains("new.static.test. 300 IN A 192.0.2.50"),
        "{page}"
    );
    let (status, again, repeat) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!((status, again, repeat), (StatusCode::OK, Some(tag), body));
    assert_eq!(changes(&manager).len(), 1, "one command");
}

/// Other lines under a key are `422` `key-reused`, which shows the first answer and stores
/// nothing.
#[tokio::test]
async fn other_lines_under_a_key_are_key_reused() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let (status, _, _) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK);
    let other = r#"{"add": ["other.static.test. 300 IN A 192.0.2.51"]}"#;
    let (status, tag, body) = call(&router, post("static-zone", "k1", other)).await;
    assert_eq!(
        (status, tag),
        (StatusCode::UNPROCESSABLE_ENTITY, None),
        "{body}"
    );
    let reused = json(&body);
    assert_eq!(reused["type"], "/problems/key-reused");
    assert_eq!(reused["first"]["status"], 200);
    assert_eq!(changes(&manager).len(), 1, "nothing stored");
}

/// The schema of `name` in the document of the API, with the names of its members.
fn members(document: &serde_json::Value, name: &str) -> Vec<String> {
    document["components"]["schemas"][name]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{name} has members"))
        .keys()
        .cloned()
        .collect()
}

/// The document of the API names the problems of this route, and not the shared problem of the
/// guard, for every answer the handler declares; the `422` names a schema with `first`. A real
/// `key-reused` and a real `400` hold only members of their schemas (review of task 10, R10B-2,
/// R10B-3).
#[tokio::test]
async fn the_document_names_the_problems_of_the_route() {
    use utoipa::OpenApi as _;

    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let answers = &document["paths"]["/api/zones/{id}/records"]["post"]["responses"];
    let schema = |code: &str| {
        answers[code]["content"]["application/problem+json"]["schema"]["$ref"]
            .as_str()
            .unwrap_or_else(|| panic!("{code} names a schema"))
            .to_owned()
    };
    for code in ["400", "404", "409", "413", "415", "429", "500", "503"] {
        assert_eq!(
            schema(code),
            "#/components/schemas/RecordProblem",
            "the {code} of the route"
        );
    }
    assert_eq!(schema("422"), "#/components/schemas/RecordRefusal");
    // The guard still adds the answers that the handler does not declare, with its own problem.
    assert_eq!(schema("401"), "#/components/schemas/Problem");
    let refusal = members(&document, "RecordRefusal");
    assert!(refusal.contains(&String::from("first")), "{refusal:?}");
    // `first` is an answer or the string `pending`, so its schema names no one type: it is one of
    // an object and the string `pending`, and the page says so (review of task 10, R10C-003).
    let first = &document["components"]["schemas"]["RecordRefusal"]["properties"]["first"];
    assert_eq!(first.get("type"), None, "{first}");
    assert_eq!(first["oneOf"][0]["type"], "object", "{first}");
    assert_eq!(
        first["oneOf"][1]["enum"],
        serde_json::json!(["pending"]),
        "{first}"
    );
    assert!(
        crate::reference::page().contains("| `first` | object or string | no | For `key-reused`"),
        "the page names both kinds of `first`"
    );

    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let (status, _, _) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK);
    let other = r#"{"add": ["other.static.test. 300 IN A 192.0.2.51"]}"#;
    let (status, _, body) = call(&router, post("static-zone", "k1", other)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    for member in json(&body).as_object().unwrap().keys() {
        assert!(refusal.contains(member), "{member} of {body}");
    }
    let problem = members(&document, "RecordProblem");
    let (status, _, body) = call(&router, post("static-zone", "k2", r#"{"add": 1}"#)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    for member in json(&body).as_object().unwrap().keys() {
        assert!(problem.contains(member), "{member} of {body}");
    }
}

/// The kernel's word on the socket proves an operator for the route: the change lands, and the
/// audit names the uid. On a TCP door it proves nobody, even on a router with no guard in front,
/// and nothing is written.
#[tokio::test]
async fn the_kernels_word_counts_on_the_socket_alone() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let local = |door: crate::Door| {
        let mut request = post_as("static-zone", "k1", ADD, (door, false), &[]);
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        request.extensions_mut().insert(crate::guard::Remote {
            peer: tadoru_core::PeerAddress::new(std::net::SocketAddr::from((
                [192, 0, 2, 9],
                40000,
            )))
            .unwrap(),
            client: std::net::IpAddr::from([192, 0, 2, 9]),
        });
        request
    };
    for door in [crate::Door::Api, crate::Door::Console] {
        let (status, _, body) = call(&router, local(door)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?}: {body}");
    }
    assert!(changes(&manager).is_empty(), "nothing written");
    let (status, _, body) = call(&router, local(crate::Door::Socket)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = manager
        .audit(0, 10_000)
        .unwrap()
        .into_iter()
        .find(|row| row.id.as_str().starts_with("records:"))
        .unwrap();
    assert_eq!(
        row.origin,
        tadoru_core::ChangeOrigin::Api {
            user: "uid:998".into()
        }
    );
}

/// A change is wanted while its handler waits and its deadline has not come: not once the handler
/// ends, and not at the deadline, though the handler still waits (review of task 10, R10B-1).
#[tokio::test(start_paused = true)]
async fn a_change_is_wanted_until_its_handler_ends_or_its_deadline() {
    use std::sync::atomic::AtomicBool;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let waits = AtomicBool::new(true);
    assert!(super::still_wanted(&waits, deadline));
    let ended = AtomicBool::new(false);
    assert!(!super::still_wanted(&ended, deadline), "the handler ended");
    tokio::time::advance(std::time::Duration::from_secs(20)).await;
    assert!(!super::still_wanted(&waits, deadline), "at the deadline");
}
