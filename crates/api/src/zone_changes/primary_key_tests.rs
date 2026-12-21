//! `primary_key` through the routes: `PATCH /api/zones/{id}` of the key at the top level, and
//! `replication.primary_key` of `GET /api/zones/{id}`, for a secondary and for a member of a
//! secondary catalog zone. The denials come first.

use axum::http::StatusCode;
use serde_json::Value;
use tadoru_core::Revision;
use tadoru_core::Role;

use super::tests::patch;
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
