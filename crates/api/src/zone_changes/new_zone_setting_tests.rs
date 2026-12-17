//! `POST /api/zones` names the key of the body in `setting` for each refusal of the id, the names
//! and the defaults, so the Add zone dialog puts the words under that field.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;

use super::tests::{files_of, post, with_defaults};
use crate::zones::tests::{call, four_zones_as};

/// The status and the problem of `POST /api/zones` with `body`.
async fn refused(router: &axum::Router, body: &Value) -> (StatusCode, Value) {
    let (status, _, answer) = call(router, post(&body.to_string(), &[])).await;
    let problem = serde_json::from_str(&answer).unwrap_or(Value::String(answer));
    (status, problem)
}

/// Each case of `NewZoneError` names the key of the body that it is about: the name server, the
/// addresses, and the apex for an RNAME that is too long. The `detail` is the one of the
/// defaults. Break: a case left out of the match with its key, or `LongRname` named `responsible`.
#[tokio::test]
async fn each_refusal_of_the_defaults_names_its_key() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let long = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    // No name server in the request, and none in `[zones]` yet.
    let (status, problem) = refused(&router, &json!({"id": "corp", "name": "corp.example"})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["type"], "/problems/new-zone", "{problem}");
    assert_eq!(problem["setting"], "name_server", "{problem}");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("the zone has no name server"),
        "{problem}"
    );
    with_defaults(&manager, "increment");
    let before = manager.generations().current().unwrap();
    let twice = ["192.0.2.1", "192.0.2.1"];
    let cases = [
        (
            json!({"id": "corp", "name": "corp.example", "name_server": "*.example.net"}),
            "name_server",
            "the name server *.example.net.",
        ),
        (
            json!({"id": "corp", "name": "corp.example", "name_server": "ns.corp.example"}),
            "addresses",
            "is inside the zone corp.example., so the zone must hold its address",
        ),
        (
            json!({"id": "corp", "name": "corp.example", "addresses": ["192.0.2.1"]}),
            "addresses",
            "is outside the zone corp.example.",
        ),
        (
            json!({"id": "corp", "name": "corp.example", "name_server": "ns.corp.example",
                   "addresses": twice}),
            "addresses",
            "the address 192.0.2.1 is named twice",
        ),
        (
            json!({"id": "corp", "name": "corp.example",
                   "addresses": (0..17).map(|n| format!("10.0.0.{n}")).collect::<Vec<_>>()}),
            "addresses",
            "the request gives 17 addresses for the name server, and 16 is the most",
        ),
        (
            json!({"id": "corp", "name": long}),
            "name",
            "is longer than the 255 bytes a name holds",
        ),
    ];
    for (body, setting, words) in cases {
        let (status, problem) = refused(&router, &body).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {problem}"
        );
        assert_eq!(problem["type"], "/problems/new-zone", "{body}: {problem}");
        assert_eq!(problem["setting"], setting, "{body}: {problem}");
        assert!(
            problem["detail"].as_str().unwrap().contains(words),
            "{body}: {problem}"
        );
        assert_eq!(files_of(&manager, "corp"), (None, None), "{body}");
    }
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// The id and the names that do not read name their key, and a server of a stub names the place
/// of its entry in the list. Break: a refusal with no key, or an index that is always 0.
#[tokio::test]
async fn an_id_and_a_name_that_do_not_read_name_their_key() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_defaults(&manager, "increment");
    let before = manager.generations().current().unwrap();
    let cases = [
        (json!({"id": "Bad_Id", "name": "corp.example"}), "id"),
        (json!({"id": "corp", "name": "a..example"}), "name"),
        (json!({"id": "corp", "name": "bücher.example"}), "name"),
        (
            json!({"id": "corp", "name": "corp.example", "name_server": "ns..example"}),
            "name_server",
        ),
        (
            json!({"id": "corp", "name": "corp.example", "kind": "stub",
                   "servers": [{"name": "ns1.corp.example"}, {"name": "ns2..corp"}]}),
            "servers[1].name",
        ),
        (
            json!({"id": "corp", "name": "corp.example", "kind": "stub",
                   "servers": [{"name": "ns1.corp.example"}, {"name": "ns2.corp.example"},
                               {"name": "ns3..corp"}]}),
            "servers[2].name",
        ),
    ];
    for (body, setting) in cases {
        let (status, problem) = refused(&router, &body).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {problem}"
        );
        assert_eq!(
            problem["type"], "/problems/invalid-zone",
            "{body}: {problem}"
        );
        assert_eq!(problem["setting"], setting, "{body}: {problem}");
        assert_eq!(files_of(&manager, "corp"), (None, None), "{body}");
    }
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// A second zone with the id of one that exists is a 409 with `setting` `id`, and the words are
/// the ones of before. Break: the conflict with no `setting`.
#[tokio::test]
async fn a_second_zone_with_the_same_id_names_the_id() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_defaults(&manager, "increment");
    let before = manager.generations().current().unwrap();
    let (status, problem) = refused(
        &router,
        &json!({"id": "static-zone", "name": "other.test", "addresses": []}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["type"], "/problems/zone-exists", "{problem}");
    assert_eq!(problem["setting"], "id", "{problem}");
    assert_eq!(
        problem["detail"], "zone static-zone exists. Delete it first, or choose another id",
        "{problem}"
    );
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// A body that does not read, an unknown key or a value of the wrong type, keeps
/// `unreadable-body` with no `setting`: the console builds that body, so it is a fault of the
/// console. Break: a guess of the key from the words of the parser.
#[tokio::test]
async fn an_unreadable_body_names_no_key() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = manager.generations().current().unwrap();
    for body in [
        json!({"id": "corp", "name": "corp.example", "colour": "red"}),
        json!({"id": "corp", "name": 7}),
        json!({"id": "corp", "name": "corp.example", "addresses": "10.0.0.1"}),
    ] {
        let (status, problem) = refused(&router, &body).await;
        assert!(status.is_client_error(), "{body}: {problem}");
        assert_eq!(
            problem["type"], "/problems/unreadable-body",
            "{body}: {problem}"
        );
        assert!(problem.get("setting").is_none(), "{body}: {problem}");
    }
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// The applier decides last. A zone that the running files hold and the view does not is the
/// conflict of the applier, which the route answers in its own words, `zone-exists` with
/// `setting` `id`. Break: the `setting` dropped from the refinement of `create`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_applier_conflict_names_the_id() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_defaults(&manager, "increment");
    let view = manager.zones().zone_view().unwrap();
    let body = json!({"id": "lab", "name": "lab.test", "name_server": "ns.example.net"});
    let (status, answer) = refused(&router, &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    // The old view does not hold `lab`, so the check of the route passes and the applier meets it.
    crate::zone_convert::tests::view_at_running(&manager, &view);
    let (status, problem) = refused(&router, &body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["type"], "/problems/zone-exists", "{problem}");
    assert_eq!(problem["setting"], "id", "{problem}");
}
