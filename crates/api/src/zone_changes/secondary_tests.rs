//! `POST /api/zones` of a secondary zone and `PATCH /api/zones/{id}` of one. The route writes its
//! `zone.toml` alone, and the applier judges each primary, each key and whether this build serves
//! the kind. Each test reads the file that landed, and the read of the API where it says what the
//! server serves.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use super::tests::{patch, post};
use crate::zone_secondary::tests::{PLAIN_META, Served, served_with};
use crate::zones::tests::{call, four_zones_as, get};

/// The status and the body, as JSON where it reads.
async fn json_of(router: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = call(router, request).await;
    let value = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, value)
}

/// A server whose caller is an operator, which takes the kind secondary, with the secondary
/// `copy-test`.
fn operator() -> Served {
    served_with(Role::Operator, &[("copy-test", PLAIN_META)])
}

/// The `zone.toml` of zone `id` of `served`, where it is there.
fn meta_of(served: &Served, id: &str) -> Option<String> {
    let path = served
        .manager
        .roots()
        .config
        .path
        .join("zones")
        .join(id)
        .join("zone.toml");
    std::fs::read_to_string(path).ok()
}

/// A secondary is made with its `zone.toml` alone, its primaries as the request writes them, and
/// the read lists it as a secondary with no copy. Break: the file of a learned stub.
#[tokio::test]
async fn a_secondary_is_made_with_its_primaries() {
    let served = operator();
    let router = served.router();
    let body = json!({
        "id": "made-test",
        "name": "made.test",
        "kind": "secondary",
        "primaries": ["192.0.2.53", "[2001:db8::53]:5300"],
    });
    let (status, answer) = json_of(&router, post(&body.to_string(), &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        meta_of(&served, "made-test").as_deref(),
        Some(
            "name = \"made.test\"\nkind = \"secondary\"\n\
             primaries = [\"192.0.2.53\", \"[2001:db8::53]:5300\"]\n"
        )
    );
    let records = served
        .manager
        .roots()
        .config
        .path
        .join("zones/made-test/records.zone");
    assert!(!records.exists());
    let (status, _, text) = call(&router, get("/api/zones/made-test")).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let row: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(row["kind"], "secondary", "{row}");
    assert_eq!(row["serving"], "unloaded", "{row}");
    assert_eq!(
        row["secondary"]["primaries"],
        json!(["192.0.2.53:53", "[2001:db8::53]:5300"]),
        "{row}"
    );
}

/// Test 34. The server of the tests, whose manager has no hook of the tests, makes a secondary:
/// the answer is a success, and `zone.toml` lands with the primaries of the request. Break: keep
/// the switch of the kind in the judge, and the answer is `422` with the setting `kind`.
#[tokio::test]
async fn a_manager_with_no_hook_makes_a_secondary() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let body = r#"{"id": "made-test", "name": "made.test", "kind": "secondary", "primaries": ["192.0.2.53"]}"#;
    let (status, answer) = json_of(&router, post(body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let meta = manager
        .roots()
        .config
        .path
        .join("zones/made-test/zone.toml");
    assert_eq!(
        std::fs::read_to_string(meta).ok().as_deref(),
        Some("name = \"made.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n")
    );
}

/// The refusal of a body of a secondary, its status, its type, its setting and its words.
async fn refusal(router: &axum::Router, body: &Value) -> (StatusCode, Value) {
    json_of(router, post(&body.to_string(), &[])).await
}

/// A secondary refuses each key of a primary or of a stub, with that key in `setting`, and names
/// the first in the order of the fields where there are two. Nothing is written. Break: the
/// refusal with no `setting`, or the first key in another order.
#[tokio::test]
async fn a_secondary_refuses_each_key_of_another_kind() {
    let served = operator();
    let router = served.router();
    let base = || json!({"id": "made-test", "name": "made.test", "kind": "secondary", "primaries": ["192.0.2.53"]});
    for (key, value) in [
        ("name_server", json!("ns.made.test")),
        ("addresses", json!([])),
        ("servers", json!([{"name": "dc1.made.test"}])),
        ("serial", json!("date")),
    ] {
        let mut body = base();
        body[key] = value;
        let (status, answer) = refusal(&router, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {answer}");
        assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
        assert_eq!(answer["setting"], key, "{answer}");
        assert_eq!(
            answer["detail"],
            format!(
                "{key} is a key of a primary or a stub, and a secondary zone takes id, name, \
                 primaries and zonemd alone. Leave the key out"
            ),
            "{key}"
        );
    }
    let mut both = base();
    both["serial"] = json!("date");
    both["addresses"] = json!(["192.0.2.1"]);
    let (_, answer) = refusal(&router, &both).await;
    assert_eq!(answer["setting"], "addresses", "{answer}");
    assert_eq!(meta_of(&served, "made-test"), None);
}

/// A secondary needs one to eight primaries: none, an empty list and nine are each refused with
/// the words of a secondary and the setting `primaries`, and eight make the zone. Break: the bound
/// off by one, or the words of a stub.
#[tokio::test]
async fn a_secondary_needs_one_to_eight_primaries() {
    let served = operator();
    let router = served.router();
    let body = |primaries: Option<Vec<String>>| {
        let mut body = json!({"id": "made-test", "name": "made.test", "kind": "secondary"});
        if let Some(primaries) = primaries {
            body["primaries"] = json!(primaries);
        }
        body
    };
    let addresses =
        |count: u8| -> Vec<String> { (1..=count).map(|last| format!("192.0.2.{last}")).collect() };
    for (primaries, words) in [
        (
            None,
            "it names no primaries, and a secondary zone needs one to eight: the servers that it \
             copies its records from",
        ),
        (
            Some(Vec::new()),
            "its primaries hold no address, and a secondary zone needs one",
        ),
        (
            Some(addresses(9)),
            "it names 9 primaries, and a secondary zone holds 8",
        ),
    ] {
        let (status, answer) = refusal(&router, &body(primaries)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
        assert_eq!(answer["setting"], "primaries", "{answer}");
        assert_eq!(answer["detail"], words, "{answer}");
    }
    let (status, answer) = refusal(&router, &body(Some(addresses(8)))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The refusals of a primary and of a stub keep their words, and name their key in `setting`.
/// Break: the words of a secondary given to every kind, a refusal with no key, or the words of a
/// secondary on a stub with nine primaries.
#[tokio::test]
async fn the_refusals_of_a_primary_and_a_stub_keep_their_words() {
    let served = operator();
    let router = served.router();
    let nine: Vec<String> = (1..=9).map(|last| format!("192.0.2.{last}")).collect();
    for (body, key, words) in [
        (
            json!({"id": "made-test", "name": "made.test", "primaries": ["192.0.2.53"]}),
            "primaries",
            "it names primaries or servers, the keys of a stub, and the zone is a primary. Set \
             \"kind\": \"stub\", or leave them out",
        ),
        (
            json!({"id": "made-test", "name": "made.test", "kind": "stub", "name_server": "ns.made.test"}),
            "name_server",
            "it names name_server or addresses, the keys of a primary, and the zone is a stub. \
             Write the servers of the stub in servers, or its primaries in primaries",
        ),
        (
            json!({"id": "made-test", "name": "made.test", "kind": "stub", "primaries": nine}),
            "primaries",
            "it names 9 primaries, and a stub holds 8",
        ),
    ] {
        let (status, answer) = refusal(&router, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert_eq!(answer["detail"], words, "{body}");
        assert_eq!(answer["setting"], key, "{answer}");
    }
}

/// A secondary and a learned stub with the same keys are two commands: the identity of a
/// secondary is form 3 with the line `kind secondary`. Break: the line of the kind dropped, so a
/// key of a stub names the secondary too.
#[test]
fn a_secondary_and_a_learned_stub_with_one_key_are_two_commands() {
    let of = |kind: super::NewZoneKind| {
        let identity = super::new_zone_identity(&super::NewZone {
            id: String::from("made-test"),
            name: String::from("made.test"),
            kind,
            name_server: None,
            addresses: None,
            primaries: Some(vec![String::from("192.0.2.53")]),
            servers: None,
            serial: None,
            zonemd: None,
            ..Default::default()
        });
        let config::Payload::CreateFile { content, .. } = identity else {
            panic!("{identity:?}");
        };
        content
    };
    assert_eq!(
        of(super::NewZoneKind::Secondary),
        "tadoru new zone, form 3\nkind secondary\nid 9 made-test\nname 9 made.test\n\
         no name_server\nno addresses\nprimaries 1\nprimary 10 192.0.2.53\nno servers\n"
    );
    assert_ne!(
        of(super::NewZoneKind::Secondary),
        of(super::NewZoneKind::Stub)
    );
}

/// A secondary takes each key of a secondary in `PATCH`, each of which lands in its `zone.toml`:
/// `zonemd` `require` lands, `null` takes it out, and a word that is no value is refused with the
/// words of the applier. A key of a primary and of a stub are refused by the applier, and `kind`
/// is `zone-key`. Break: none in the route, which takes every key of `zone.toml`.
#[tokio::test]
async fn a_secondary_takes_the_keys_of_a_secondary_in_patch() {
    let served = operator();
    let router = served.router();
    for (key, value, line) in [
        (
            "primaries",
            json!(["192.0.2.54"]),
            "primaries = [\"192.0.2.54\"]",
        ),
        (
            "notify_from",
            json!(["198.51.100.0/24"]),
            "notify_from = [\"198.51.100.0/24\"]",
        ),
        ("min_refresh", json!(600), "min_refresh = 600"),
        ("max_refresh", json!(7200), "max_refresh = 7200"),
        ("min_retry", json!(120), "min_retry = 120"),
        ("max_retry", json!(1800), "max_retry = 1800"),
        ("zonemd", json!("require"), "zonemd = \"require\""),
        (
            "query_from",
            json!(["192.0.2.0/24"]),
            "query_from = [\"192.0.2.0/24\"]",
        ),
        ("notify", json!(["192.0.2.60"]), "notify = [\"192.0.2.60\"]"),
        ("enabled", json!(false), "enabled = false"),
    ] {
        let body = json!({ key: value }).to_string();
        let (status, answer) = json_of(&router, patch("copy-test", &body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{key}: {answer}");
        let meta = meta_of(&served, "copy-test").unwrap();
        assert!(meta.contains(line), "{key}: {meta}");
    }
    let (status, answer) = json_of(&router, patch("copy-test", r#"{"zonemd": null}"#, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let meta = meta_of(&served, "copy-test").unwrap();
    assert!(!meta.contains("zonemd"), "{meta}");
    for (body, words) in [
        (r#"{"zonemd": "maybe"}"#, "zonemd"),
        (r#"{"default_ttl": 600}"#, "default_ttl"),
        (r#"{"dnssec": "insecure"}"#, "dnssec"),
    ] {
        let before = meta_of(&served, "copy-test");
        let (status, answer) = json_of(&router, patch("copy-test", body, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(
            answer["type"], "/problems/invalid-configuration",
            "{body}: {answer}"
        );
        assert!(
            answer["detail"].as_str().unwrap().contains(words)
                || answer["setting"]
                    .as_str()
                    .is_some_and(|setting| setting.contains(words)),
            "{body}: {answer}"
        );
        assert_eq!(meta_of(&served, "copy-test"), before, "{body}");
    }
    let (status, answer) =
        json_of(&router, patch("copy-test", r#"{"kind": "primary"}"#, &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-key", "{answer}");
}

/// A viewer is refused a new secondary and a change of the records of one, each a 403. Break: a
/// role check that the secondary skips.
#[tokio::test]
async fn a_viewer_is_refused_the_writes_of_a_secondary() {
    let served = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    let router = served.router();
    let body = r#"{"id": "made-test", "name": "made.test", "kind": "secondary", "primaries": ["192.0.2.53"]}"#;
    let (status, answer) = json_of(&router, post(body, &[])).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    let change = super::tests::send(
        "POST",
        "/api/zones/copy-test/records",
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "viewer"),
        ],
        r#"{"add": ["x.copy.test. 300 IN TXT \"a\""]}"#,
    );
    let (status, answer) = json_of(&router, change).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

/// The server's own uid on the socket makes a secondary with no credential. Break: a socket path
/// that the kind refuses.
#[tokio::test]
async fn the_socket_makes_a_secondary() {
    let served = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/zones")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"id": "made-test", "name": "made.test", "kind": "secondary", "primaries": ["192.0.2.53"]}"#,
        ))
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, answer) = json_of(&served.router(), request).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(meta_of(&served, "made-test").is_some());
}

/// A `PATCH` of `update.allow` on a secondary whose `[update]` holds `[[update.forward]]`: `[]` and
/// `null` leave the file as it is and make no revision, a list is refused with 422 and `setting`
/// `update.allow`, and the forward rules still read. `update` by its own name is a 400 that says a
/// primary zone alone takes `update.allow`. The text stays because the checked policies of the
/// file before and after are the same, none, so the comparator of the rules keeps it. Break: the
/// words of that 400 left out. Control: the forward rules in the read after each step.
#[tokio::test]
async fn the_rules_of_updates_leave_the_forward_of_a_secondary() {
    let meta = format!(
        "{}\n[update]\n\n[[update.forward]]\nfrom = [\"192.0.2.0/24\"]\n",
        crate::zone_secondary::tests::PLAIN_META
    );
    let served = served_with(Role::Operator, &[("copy-test", &meta)]);
    let router = served.router();
    let revision = || served.manager.generations().current().unwrap();
    let before = (revision(), meta_of(&served, "copy-test"));
    for value in ["[]", "null"] {
        let body = format!(r#"{{"update.allow": {value}}}"#);
        let (status, answer) = json_of(&router, patch("copy-test", &body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{value}: {answer}");
        assert_eq!(
            (revision(), meta_of(&served, "copy-test")),
            before,
            "{value}"
        );
    }
    let body =
        r#"{"update.allow": [{"from": ["192.0.2.1"], "names": ["copy.test"], "types": ["A"]}]}"#;
    let (status, answer) = json_of(&router, patch("copy-test", body, &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "update.allow", "{answer}");
    let (status, answer) = json_of(&router, patch("copy-test", r#"{"update": null}"#, &[])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(
        answer.to_string().contains("A primary zone alone takes it"),
        "{answer}"
    );
    assert_eq!((revision(), meta_of(&served, "copy-test")), before);
    let (status, row) = json_of(&router, get("/api/zones/copy-test")).await;
    assert_eq!(status, StatusCode::OK, "{row}");
    assert_eq!(
        row["secondary"]["update_forward"],
        json!([{"from": ["192.0.2.0/24"]}]),
        "{row}"
    );
}
