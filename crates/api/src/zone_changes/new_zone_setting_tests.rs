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

/// A value that does not read names its place in `setting`: a mistyped address by its entry, of
/// the zone and of a server of a stub, and each other value of a wrong type by its key. The type,
/// the status and the words of the detail stay, and nothing is recorded. The control: with the
/// address corrected, the zone is made. Breaks: the read with no place; an index that is always 0;
/// the place of the outer key alone.
#[tokio::test]
async fn a_value_that_does_not_read_names_its_place() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_defaults(&manager, "increment");
    let before = manager.generations().current().unwrap();
    let with = |extra: Value| {
        let mut body = json!({"id": "corp", "name": "corp.example"});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let inside = |address: &str| {
        with(json!({"name_server": "ns.corp.example", "addresses": ["10.0.0.1", address]}))
    };
    let cases = [
        (inside("10.0.0.300"), "addresses[1]"),
        (with(json!({"addresses": ["10.0.0"]})), "addresses[0]"),
        (with(json!({"addresses": ["10.0.0.1", 7]})), "addresses[1]"),
        (with(json!({"addresses": "10.0.0.1"})), "addresses"),
        (
            with(json!({"kind": "stub", "servers": [
                {"name": "ns1.corp.example", "addresses": ["10.0.0.1"]},
                {"name": "ns2.corp.example", "addresses": ["10.0.0.2", "10.0.0.3", "fe80::g"]}]})),
            "servers[1].addresses[2]",
        ),
        (
            with(json!({"kind": "stub", "servers": [{"name": 7}]})),
            "servers[0].name",
        ),
        (json!({"id": "corp", "name": 7}), "name"),
        (with(json!({"kind": "tertiary"})), "kind"),
        (with(json!({"kind": {"primary": 1}})), "kind"),
        (with(json!({"max_members": -1})), "max_members"),
        (
            with(json!({"member_names": ["a.example", 7]})),
            "member_names[1]",
        ),
        (with(json!({"primaries": ["10.0.0.1", 7]})), "primaries[1]"),
    ];
    for (body, setting) in cases {
        let (status, problem) = refused(&router, &body).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}: {problem}"
        );
        assert_eq!(
            problem["type"], "/problems/unreadable-body",
            "{body}: {problem}"
        );
        assert_eq!(problem["setting"], setting, "{body}: {problem}");
        let detail = problem["detail"].as_str().unwrap();
        assert!(detail.starts_with("a member of the body "), "{problem}");
        assert_eq!(files_of(&manager, "corp"), (None, None), "{body}");
    }
    assert_eq!(manager.generations().current().unwrap(), before);
    let (status, made) = refused(&router, &inside("10.0.0.30")).await;
    assert_eq!(status, StatusCode::OK, "{made}");
}

/// A mistyped entry of `primaries`, a list of text, names its place too, through the checks of the
/// configuration. Break: the place of the list alone.
#[tokio::test]
async fn a_mistyped_primary_names_its_place() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = manager.generations().current().unwrap();
    for kind in ["secondary", "stub"] {
        let body = json!({"id": "corp", "name": "corp.example", "kind": kind,
                          "primaries": ["10.0.0.1", "10.0.0.300"]});
        let (status, problem) = refused(&router, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
        assert_eq!(
            problem["type"], "/problems/invalid-configuration",
            "{problem}"
        );
        assert_eq!(problem["setting"], "primaries[1]", "{problem}");
    }
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// The place holds keys of the route and an index, and never text of the sender. A key that the
/// route does not know, at the top or in a server, a key that is missing, a key sent twice and a
/// body that is no object have no `setting`, and neither has a body that is not JSON, a 400. A
/// value beside a key of transfers over TLS keeps its place, with the fixed words and no part of
/// the value. Breaks: the place of an unknown key; the place of a syntax error, which can hold a
/// key inside a value that the route keeps as JSON; the word of a choice in the place.
#[tokio::test]
async fn the_place_of_a_value_holds_no_text_of_the_sender() {
    const S: &str = "tadoru-sentinel-zr";
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = manager.generations().current().unwrap();
    let start = r#"{"id": "corp", "name": "corp.example""#;
    let (data, syntax) = (StatusCode::UNPROCESSABLE_ENTITY, StatusCode::BAD_REQUEST);
    for (body, status, setting) in [
        (format!(r#"{start}, "{S}": 1}}"#), data, None),
        (
            format!(r#"{start}, "servers": [{{"name": "ns1.corp.example", "{S}": 1}}]}}"#),
            data,
            None,
        ),
        (String::from(r#"{"id": "corp"}"#), data, None),
        (format!(r#"{start}, "id": "corp"}}"#), data, None),
        (String::from("7"), data, None),
        (format!(r#"{start}, "addresses": [,]}}"#), syntax, None),
        (
            format!(r#"{start}, "primary_key": {{"{S}": 1e999}}}}"#),
            syntax,
            None,
        ),
        (format!(r#"{start}}} {{}}"#), syntax, None),
        (
            format!(r#"{start}, "kind": {{"{S}": 1}}}}"#),
            data,
            Some("kind"),
        ),
        (
            format!(r#"{start}, "addresses": ["{S}"]}}"#),
            data,
            Some("addresses[0]"),
        ),
        (
            format!(r#"{start}, "primary_pins": [], "addresses": ["{S}"]}}"#),
            data,
            Some("addresses[0]"),
        ),
        (
            format!(r#"{start}, "primary_pins": [], "{S}": 1}}"#),
            data,
            None,
        ),
    ] {
        let (answered, _, answer) = call(&router, post(&body, &[])).await;
        assert_eq!(answered, status, "{body}: {answer}");
        let problem: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(
            problem["type"], "/problems/unreadable-body",
            "{body}: {answer}"
        );
        assert_eq!(problem["setting"].as_str(), setting, "{body}: {answer}");
        // The words of an unknown key name the key, as they did, but not where the body names a
        // setting of transfers over TLS.
        let names_the_key = problem["detail"]
            .as_str()
            .unwrap()
            .starts_with("unknown field `");
        if !names_the_key || body.contains("primary_pins") {
            assert!(!answer.contains(S), "{body}: {answer}");
        }
    }
    assert_eq!(manager.generations().current().unwrap(), before);
}

/// Six keys of a new zone hold a value kept as JSON, and a key inside such a value is text of the
/// sender. The reader of JSON refuses a wrong value of its reserved key as a fault of the data, so
/// the place ends at the last key of the route, with its index. The control is the place inside
/// `servers`, whose objects have keys of the route. Break: a second key written into the place
/// under every key.
#[tokio::test]
async fn a_key_inside_a_value_kept_as_json_is_not_in_the_place() {
    const S: &str = "tadoru-sentinel-zr";
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = manager.generations().current().unwrap();
    let reserved =
        |value: &str| format!(r#"{{"{S}": {{"$serde_json::private::RawValue": {value}}}}}"#);
    let mut wrong = Vec::new();
    for (key, value, setting) in [
        ("primary_pins", reserved("1"), "primary_pins"),
        (
            "primary_pins",
            format!("[{}]", reserved(r#""x""#)),
            "primary_pins[0]",
        ),
        ("primary_key", reserved("1"), "primary_key"),
        (
            "member_groups",
            format!("[{}]", reserved("1")),
            "member_groups[0]",
        ),
        (
            "servers",
            format!(r#"[{{"name": "ns1.corp.example", "addresses": ["{S}"]}}]"#),
            "servers[0].addresses[0]",
        ),
    ] {
        let body = format!(r#"{{"id": "corp", "name": "corp.example", "{key}": {value}}}"#);
        let (status, _, answer) = call(&router, post(&body, &[])).await;
        let problem: Value = serde_json::from_str(&answer).unwrap();
        if status != StatusCode::UNPROCESSABLE_ENTITY
            || problem["type"] != "/problems/unreadable-body"
            || problem["setting"] != setting
            || answer.contains(S)
        {
            wrong.push(format!("{body}: {status} {answer}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
