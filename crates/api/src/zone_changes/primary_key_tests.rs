//! `primary_key` through the routes: `POST /api/zones` of a secondary with its key,
//! `PATCH /api/zones/{id}` of the key at the top level, and `replication.primary_key` of `GET /api/zones/{id}`, for a secondary and for a member of a
//! secondary catalog zone. The denials come first.

use axum::http::StatusCode;
use serde_json::Value;
use tadoru_core::Revision;
use tadoru_core::Role;

use super::tests::{patch, post, send};
use crate::zone_secondary::tests::{PLAIN_META, Served, served_with};
use crate::zones::tests::{call, get};

/// The catalog `catalog`, which names no key, and gives its members none.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

/// A member of `catalog` with no primaries of its own.
const MEMBER: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \
                      \"catalog\"\nmember_label = \"xcagvnti\"\n";

/// The revision that runs.
fn revision(served: &Served) -> u64 {
    (served.manager.generations().current().unwrap().unwrap()).value()
}

/// The `zone.toml` of `id`.
fn meta_of(served: &Served, id: &str) -> String {
    let path = served
        .manager
        .roots()
        .config
        .path
        .join("zones")
        .join(id)
        .join("zone.toml");
    std::fs::read_to_string(path).unwrap()
}

/// `replication.primary_key` of the read of `id`.
async fn read_key(served: &Served, id: &str) -> Value {
    let (status, _, body) = call(&served.router(), get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let read: Value = serde_json::from_str(&body).unwrap();
    read["replication"]["primary_key"].clone()
}

/// The status and the `setting` of a `PATCH` of `body` to `id`.
async fn patched(served: &Served, id: &str, body: &str) -> (StatusCode, Value) {
    let (status, _, answer) = call(&served.router(), patch(id, body, &[])).await;
    let answer: Value = serde_json::from_str(&answer).unwrap_or(Value::String(answer));
    (status, answer)
}

/// The denial first: `primary_key` on a primary, and a name that does not read on a secondary, are
/// 422 at `primary_key`, and spend no revision. Then a key goes into
/// the file of a secondary, and the read answers it in lower case without its last dot. Sent back,
/// the read spends no revision and keeps the text of the file. `null` takes it out, and the read
/// answers `null`, as it does for a primary. Breaks: the row leaves the key out, and `kept` leaves
/// `primary_key` out.
#[tokio::test]
async fn primary_key_goes_into_a_secondary_and_reads_back() {
    let served = served_with(
        Role::Operator,
        &[("copy-test", PLAIN_META), ("catalog", CATALOG)],
    );
    for (id, value) in [("plain-test", "\"xfr.example\""), ("copy-test", "\".\"")] {
        let before = revision(&served);
        let (status, answer) = patched(&served, id, &format!("{{\"primary_key\": {value}}}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {answer}");
        assert_eq!(answer["setting"], "primary_key", "{id}: {answer}");
        assert_eq!(revision(&served), before, "{id}");
    }
    assert_eq!(read_key(&served, "plain-test").await, Value::Null);
    assert_eq!(read_key(&served, "copy-test").await, Value::Null);
    let (status, answer) =
        patched(&served, "copy-test", r#"{"primary_key": "Xfr.Copy.Test."}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(
        meta_of(&served, "copy-test").contains("primary_key = \"Xfr.Copy.Test.\""),
        "{}",
        meta_of(&served, "copy-test")
    );
    let shown = read_key(&served, "copy-test").await;
    assert_eq!(shown, "xfr.copy.test");
    let before = revision(&served);
    let sent = serde_json::json!({ "primary_key": shown });
    let (status, answer) = patched(&served, "copy-test", &sent.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&served),
        before,
        "the read sent back spends no revision"
    );
    assert!(meta_of(&served, "copy-test").contains("primary_key = \"Xfr.Copy.Test.\""));
    let (status, answer) = patched(&served, "copy-test", r#"{"primary_key": null}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(!meta_of(&served, "copy-test").contains("primary_key"));
    assert_eq!(read_key(&served, "copy-test").await, Value::Null);
}

/// A member of a secondary catalog zone takes `primary_key` in its own file and reads it back.
/// `null` takes it out, and the member then has no key: its catalog gives none. Break: the row
/// shows no key of a member, whose notifiers come from its catalog.
#[tokio::test]
async fn a_member_takes_its_own_primary_key() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG), ("shop", MEMBER)]);
    assert_eq!(read_key(&served, "shop").await, Value::Null);
    let (status, answer) = patched(&served, "shop", r#"{"primary_key": "Shop.Key"}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(read_key(&served, "shop").await, "shop.key");
    let (status, answer) = patched(&served, "shop", r#"{"primary_key": null}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(read_key(&served, "shop").await, Value::Null);
}

/// The key of the primaries of the catalog `catalog` in force, from the secondaries of the
/// revision that runs.
fn key_in_force(served: &Served) -> Option<String> {
    let snapshot = served
        .manager
        .snapshot_of(Revision::new(revision(served)))
        .unwrap();
    snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .and_then(|zone| zone.overrides().notifiers())
        .and_then(zone::Notifiers::key)
        .map(settings::transfer::shown_key)
}

/// A secondary catalog zone takes `primary_key` through `PATCH`: an add, a rotate to another key,
/// the same key in another spelling, which keeps the file and spends no revision, and `null`. Each
/// is checked against the file and against the key in force. Break: `kept` that reads the key of a
/// secondary alone, so an add or a rotate of a catalog answers 200 and keeps the old file.
#[tokio::test]
async fn a_secondary_catalog_takes_its_primary_key() {
    let served = served_with(Role::Operator, &[("catalog", CATALOG)]);
    let (status, answer) = patched(&served, "catalog", r#"{"primary_key": "One.Key"}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(meta_of(&served, "catalog").contains("primary_key = \"One.Key\""));
    assert_eq!(key_in_force(&served).as_deref(), Some("one.key"));
    assert_eq!(read_key(&served, "catalog").await, "one.key");

    let (status, answer) = patched(&served, "catalog", r#"{"primary_key": "two.key"}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(meta_of(&served, "catalog").contains("primary_key = \"two.key\""));
    assert_eq!(key_in_force(&served).as_deref(), Some("two.key"));

    let before = revision(&served);
    let (status, answer) = patched(&served, "catalog", r#"{"primary_key": "TWO.key."}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&served), before, "the same key spends no revision");
    assert!(meta_of(&served, "catalog").contains("primary_key = \"two.key\""));

    let (status, answer) = patched(&served, "catalog", r#"{"primary_key": null}"#).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(!meta_of(&served, "catalog").contains("primary_key"));
    assert_eq!(key_in_force(&served), None);
    assert_eq!(read_key(&served, "catalog").await, Value::Null);
}

/// A member that takes the key of `[member]` of its catalog shows no `replication.primary_key`
/// and no `replication.notify_key`: the keys are not in its file, so the row sent back writes
/// none there. Break: the row of a member that shows the keys in force.
#[tokio::test]
async fn a_member_shows_no_key_of_its_catalog() {
    let catalog = format!(
        "{CATALOG}\n[member]\nprimary_key = \"member.key\"\nnotify_key = \"member.notify\"\n"
    );
    let served = served_with(Role::Operator, &[("catalog", &catalog), ("shop", MEMBER)]);
    let (status, _, body) = call(&served.router(), get("/api/zones/shop")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let read: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(read["replication"]["primary_key"], Value::Null, "{read}");
    assert_eq!(read["replication"]["notify_key"], Value::Null, "{read}");
}

/// The body of a new zone `id` of `kind` that sends `key` as its `primary_key`.
fn new_zone(id: &str, kind: &str, key: &Value) -> Value {
    let mut body = serde_json::json!({
        "id": id,
        "name": format!("{id}.example"),
        "kind": kind,
        "primaries": ["192.0.2.53"],
        "primary_key": key,
    });
    if kind == "secondary_catalog" {
        body["member_names"] = serde_json::json!(["partner.example"]);
    }
    body
}

/// The status and the answer of `POST /api/zones` with `body` and `headers`.
async fn made(served: &Served, body: &Value, headers: &[(&str, &str)]) -> (StatusCode, Value) {
    let (status, _, answer) = call(&served.router(), post(&body.to_string(), headers)).await;
    let answer: Value = serde_json::from_str(&answer).unwrap_or(Value::String(answer));
    (status, answer)
}

/// Whether the config root holds a directory of the zone `id`.
fn there(served: &Served, id: &str) -> bool {
    let config = &served.manager.roots().config.path;
    config.join("zones").join(id).exists()
}

/// `POST /api/zones` refuses `primary_key` on each kind that copies nothing from a primary by a
/// key: `422 invalid-zone` at `primary_key`, with no zone and no revision. A stub and a local root
/// name primaries, and take no key either. Control: the test of a new secondary below. Break: no
/// check of the kind, so the key goes unread and the zone is made.
#[tokio::test]
async fn a_new_zone_of_another_kind_refuses_primary_key() {
    let served = served_with(Role::Operator, &[]);
    let before = revision(&served);
    for body in [
        serde_json::json!({"id": "k-primary", "name": "k.example", "name_server": "ns.other.example"}),
        serde_json::json!({"id": "k-stub", "name": "k.example", "kind": "stub", "primaries": ["192.0.2.53"]}),
        serde_json::json!({"id": "k-catalog", "name": "k.example", "kind": "catalog"}),
        serde_json::json!({"id": "k-root", "name": ".", "kind": "local_root"}),
    ] {
        let mut keyed = body.clone();
        keyed["primary_key"] = Value::from("xfr.example");
        let (status, answer) = made(&served, &keyed, &[]).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{keyed}: {answer}"
        );
        assert_eq!(answer["type"], "/problems/invalid-zone", "{answer}");
        assert_eq!(answer["setting"], "primary_key", "{answer}");
        assert_eq!(
            answer["detail"], "primary_key is a key of a secondary zone. Leave the key out",
            "{answer}"
        );
        assert!(!there(&served, body["id"].as_str().unwrap()), "{keyed}");
    }
    assert_eq!(revision(&served), before);
}

/// A name that is no name of a key gets the same status, type, setting and words from
/// `POST /api/zones` as from `PATCH`: the root, an empty label, a name past the bound, and a text
/// that would add a line to the file. A value that is no string is `422 invalid-configuration` at
/// `primary_key` too, with words that repeat no part of it. None makes a zone or spends a
/// revision. Breaks: the key left out of the file, so each name makes a zone; no check of the
/// shape, so each value of another type does.
#[tokio::test]
async fn a_new_secondary_refuses_a_bad_primary_key_as_a_patch_does() {
    let served = served_with(Role::Operator, &[("copy-test", PLAIN_META)]);
    let before = revision(&served);
    let long = ["a".repeat(63).as_str(); 4].join(".");
    for name in [".", "", "a..b", long.as_str(), "a..b\"\nkind = \"primary"] {
        let sent = serde_json::json!({ "primary_key": name });
        let (status, by_patch) = patched(&served, "copy-test", &sent.to_string()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name:?}");
        for kind in ["secondary", "secondary_catalog"] {
            let body = new_zone("k-bad", kind, &Value::from(name));
            let (status, answer) = made(&served, &body, &[]).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{name:?}: {answer}"
            );
            assert_eq!(answer["setting"], "primary_key", "{name:?}: {answer}");
            assert_eq!(answer["type"], "/problems/invalid-configuration");
            for part in ["type", "setting", "detail"] {
                assert_eq!(answer[part], by_patch[part], "{name:?}: {part}");
            }
            assert!(!there(&served, "k-bad"), "{name:?}");
        }
    }
    for value in [
        serde_json::json!(4242),
        serde_json::json!(true),
        serde_json::json!(["tadoru-sentinel"]),
        serde_json::json!({"secret": "tadoru-sentinel"}),
    ] {
        let (status, answer) = made(&served, &new_zone("k-bad", "secondary", &value), &[]).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{value}: {answer}"
        );
        assert_eq!(answer["type"], "/problems/invalid-configuration");
        assert_eq!(answer["setting"], "primary_key", "{value}: {answer}");
        let whole = answer.to_string();
        assert!(!whole.contains("tadoru-sentinel"), "{whole}");
        assert!(!whole.contains("4242"), "{whole}");
        assert!(!there(&served, "k-bad"), "{value}");
    }
    assert_eq!(revision(&served), before);
}

/// `POST /api/zones` writes the key into the file of a new secondary and of a new secondary
/// catalog zone, once and as the body spells it, in the one revision that makes the zone. The read
/// answers it as it answers the key of a `PATCH`. A key left out, and `null`, write no key. Break:
/// the key left out of the file of one of the two kinds.
#[tokio::test]
async fn a_new_secondary_takes_its_primary_key() {
    let served = served_with(Role::Operator, &[]);
    for kind in ["secondary", "secondary_catalog"] {
        let before = revision(&served);
        let body = new_zone("made", kind, &Value::from("Xfr.Made.Test."));
        let (status, answer) = made(&served, &body, &[]).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {answer}");
        assert_eq!(revision(&served), before + 1, "{kind}");
        let meta = meta_of(&served, "made");
        assert!(
            meta.contains(&format!(
                "kind = \"{kind}\"\nprimaries = [\"192.0.2.53\"]\nprimary_key = \"Xfr.Made.Test.\"\n"
            )),
            "{meta}"
        );
        assert_eq!(read_key(&served, "made").await, "xfr.made.test", "{kind}");
        let mut without = new_zone("bare", kind, &Value::Null);
        for left_out in [false, true] {
            if left_out {
                without.as_object_mut().unwrap().remove("primary_key");
            }
            let (status, answer) = made(&served, &without, &[]).await;
            assert_eq!(status, StatusCode::OK, "{kind}: {answer}");
            assert!(!meta_of(&served, "bare").contains("primary_key"));
            assert_eq!(read_key(&served, "bare").await, Value::Null, "{kind}");
            gone(&served, "bare").await;
        }
        gone(&served, "made").await;
    }
}

/// Delete the zone `id`.
async fn gone(served: &Served, id: &str) {
    let delete = send("DELETE", &format!("/api/zones/{id}"), &[], "");
    let (status, _, answer) = call(&served.router(), delete).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// Under one `Idempotency-Key`, a body with a key after one without, and a body with another key,
/// are each another command: a conflict. The same body twice gets its first answer. So no replay
/// answers that a zone is signed where it is not. Break: the key left out of the text of the
/// command.
#[tokio::test]
async fn the_identity_of_a_new_zone_counts_its_primary_key() {
    let served = served_with(Role::Operator, &[]);
    let body = |key: Value| new_zone("keyed", "secondary", &key);
    for (at, (first, second)) in [
        (Value::Null, Value::from("one.key")),
        (Value::from("one.key"), Value::Null),
        (Value::from("one.key"), Value::from("two.key")),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("tadoru-primary-key-{at}");
        let keyed = [("idempotency-key", name.as_str())];
        let (status, answer) = made(&served, &body(first.clone()), &keyed).await;
        assert_eq!(status, StatusCode::OK, "{at}: {answer}");
        let again = made(&served, &body(first), &keyed).await;
        assert_eq!(again, (status, answer), "{at}");
        let (status, refused) = made(&served, &body(second), &keyed).await;
        assert_eq!(status, StatusCode::CONFLICT, "{at}: {refused}");
        gone(&served, "keyed").await;
    }
}

/// The text of the command of a new zone with a key is form 8, each line of form 7 and then the
/// key. A body with no key, or with `null`, keeps the text of before, so a key of a request that was
/// sent before an upgrade names the same command after it. Break: form 8 for a body with
/// no key, or the key left out of the text.
#[test]
fn form_eight_holds_the_primary_key() {
    let text = |body: Value| -> String {
        let asked: super::NewZone = serde_json::from_value(body).unwrap();
        match super::new_zone_identity(&asked) {
            config::Payload::CreateFile { content, .. } => content,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        text(new_zone("corp", "secondary", &Value::from("one.key"))),
        "tadoru new zone, form 8\nkind secondary\nid 4 corp\nname 12 corp.example\nno name_server\n\
         no addresses\nprimaries 1\nprimary 10 192.0.2.53\nno servers\nno serial\nno zonemd\n\
         no member_names\nno max_members\nno member_of\nno member_label\nno member_groups\n\
         no primary_pins\nno primary_client_certificate\nprimary_key 7 one.key\n"
    );
    let before = "tadoru new zone, form 3\nkind secondary\nid 4 corp\nname 12 corp.example\n\
                  no name_server\nno addresses\nprimaries 1\nprimary 10 192.0.2.53\nno servers\n";
    let mut bare = new_zone("corp", "secondary", &Value::Null);
    assert_eq!(text(bare.clone()), before);
    bare.as_object_mut().unwrap().remove("primary_key");
    assert_eq!(text(bare), before);
}

/// The body of a new secondary over TLS with a key, the pin of `fill` and the certificate flag.
fn new_tls_zone(fill: u8) -> Value {
    let mut body = new_zone("tls", "secondary", &Value::from("one.key"));
    body["primaries"] = serde_json::json!(["tls://192.0.2.53"]);
    body["primary_pins"] = serde_json::json!([super::xot_tests::pin(fill)]);
    body["primary_client_certificate"] = Value::from(true);
    body
}

/// A `primary_key` that is no string keeps its own words beside `primary_pins`, whose name in the
/// body gives every other refusal the words of a body of transfers over TLS. The words repeat no
/// part of the value. Break: the sentence left out of the sentences that such a refusal keeps.
#[tokio::test]
async fn a_primary_key_of_another_type_keeps_its_words_beside_pins() {
    let served = served_with(Role::Operator, &[]);
    let mut body = new_tls_zone(1);
    body["primary_key"] = Value::from(42);
    let (status, answer) = made(&served, &body, &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/invalid-configuration");
    assert_eq!(answer["setting"], "primary_key", "{answer}");
    assert_eq!(
        answer["detail"],
        "is the name of a TSIG key, a string, or null. This answer repeats no part of the value"
    );
    assert!(!there(&served, "tls"));
}

/// A new secondary over TLS writes its key, its pin and its flag, each on a line of its own, and
/// the text of its command counts the pin beside the key: two bodies that differ in the pin alone
/// are two commands. Breaks: the pins left out of the file where a key stands, or out of form 8.
#[tokio::test]
async fn a_new_secondary_over_tls_takes_its_key_its_pin_and_its_flag() {
    let served = served_with(Role::Operator, &[]);
    let (status, answer) = made(&served, &new_tls_zone(1), &[]).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let meta = meta_of(&served, "tls");
    let lines = format!(
        "primaries = [\"tls://192.0.2.53\"]\nprimary_key = \"one.key\"\nprimary_pins = [\"{}\"]\n\
         primary_client_certificate = true\n",
        super::xot_tests::pin(1)
    );
    assert!(meta.contains(&lines), "{meta}");
    let text = |fill: u8| -> String {
        let asked: super::NewZone = serde_json::from_value(new_tls_zone(fill)).unwrap();
        match super::new_zone_identity(&asked) {
            config::Payload::CreateFile { content, .. } => content,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(text(1), text(1));
    assert_ne!(text(1), text(2));
}

/// The OpenAPI document gives `primary_key` of `NewZone` as an optional string. Break: the field
/// left a free value, or skipped.
#[test]
fn the_document_names_the_primary_key_of_a_new_zone() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let new = &document["components"]["schemas"]["NewZone"];
    let required = new["required"].as_array().unwrap();
    assert!(!required.contains(&Value::from("primary_key")), "{new}");
    assert_eq!(
        new["properties"]["primary_key"]["type"],
        serde_json::json!(["string", "null"]),
        "{new}"
    );
}
