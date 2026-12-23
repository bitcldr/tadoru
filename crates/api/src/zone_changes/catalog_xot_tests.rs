//! A secondary catalog zone whose own copy goes over TLS: `POST /api/zones` with its
//! `primary_pins` and `primary_client_certificate`, the read of both, the identity of the new zone
//! under one `Idempotency-Key`, a `PATCH` of its pins, and the refusals of a plain list with pins
//! and of a catalog over TLS beside a plain one.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;

use super::tests::{patch, post, send};
use super::xot_tests::{answer, mark, pin};
use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::get;

/// A secondary catalog zone over plain DNS.
const PLAIN_CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                             primaries = [\"192.0.2.55\"]\nmember_names = [\"partner.example\"]\n";

/// A secondary over plain DNS, which is no catalog, so a catalog over TLS can stand beside it.
const PLAIN: &str =
    "name = \"plain.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.54\"]\n";

/// The `zone.toml` of the zone `id` in the config root, where it is there.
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

/// The body of a new secondary catalog zone `id` with `primaries`, the pins and the flag.
fn new_catalog(id: &str, primaries: &str, pins: &Value, flag: Option<bool>) -> String {
    let mut body = json!({
        "id": id,
        "name": format!("{id}.example"),
        "kind": "secondary_catalog",
        "primaries": [primaries],
        "member_names": ["partner.example"],
    });
    if !pins.is_null() {
        body["primary_pins"] = pins.clone();
    }
    if let Some(flag) = flag {
        body["primary_client_certificate"] = json!(flag);
    }
    body.to_string()
}

/// `POST /api/zones` makes a secondary catalog zone over TLS with its two pins in the order of the
/// body and its flag, `false` as `false`, and the read shows them. A `PATCH` of other pins writes
/// them. Break: the pins or the flag left out of the file of a catalog, or the keys refused on a
/// catalog.
#[tokio::test]
async fn a_new_catalog_over_tls_takes_the_pins_and_the_flag() {
    let served = served_with(Role::Operator, &[("plain", PLAIN)]);
    let router = served.router();
    for (id, flag) in [("cat-a", true), ("cat-b", false)] {
        let pins = json!([pin(4), pin(3)]);
        let body = new_catalog(id, "tls://192.0.2.53", &pins, Some(flag));
        let (status, made) = answer(&router, post(&body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let meta = meta_of(&served, id).unwrap();
        assert!(meta.contains("kind = \"secondary_catalog\"\n"), "{meta}");
        assert!(
            meta.contains(&format!(
                "primaries = [\"tls://192.0.2.53\"]\nprimary_pins = [\"{}\", \"{}\"]\n\
                 primary_client_certificate = {flag}\nmember_names = [\"partner.example\"]\n",
                pin(4),
                pin(3)
            )),
            "{meta}"
        );
        let (status, read) = answer(&router, get(&format!("/api/zones/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["secondary"]["primary_pins"], pins, "{read}");
        assert_eq!(
            read["secondary"]["primary_client_certificate"],
            json!(flag),
            "{read}"
        );
    }
    let before = mark(&served).0;
    let other = json!({"primary_pins": [pin(5)]}).to_string();
    let (status, body) = answer(&router, patch("cat-a", &other, &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(mark(&served).0, before);
    let meta = meta_of(&served, "cat-a").unwrap();
    assert!(
        meta.contains(&format!("primary_pins = [\"{}\"]\n", pin(5))),
        "{meta}"
    );
}

/// A catalog with pins or the flag on plain primaries is refused `422 invalid-configuration` at the
/// key, and writes no zone. Control: the same body over TLS makes the zone. Break: the check of a
/// plain list left out for a catalog.
#[tokio::test]
async fn a_plain_catalog_with_the_keys_is_refused() {
    let served = served_with(Role::Operator, &[("plain", PLAIN)]);
    let router = served.router();
    for (pins, flag, setting) in [
        (json!([pin(1)]), None, "primary_pins"),
        (Value::Null, Some(true), "primary_client_certificate"),
    ] {
        let body = new_catalog("cat-plain", "192.0.2.53", &pins, flag);
        let (status, refused) = answer(&router, post(&body, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(
            refused["type"],
            json!("/problems/invalid-configuration"),
            "{refused}"
        );
        assert_eq!(refused["setting"], json!(setting), "{refused}");
        assert_eq!(meta_of(&served, "cat-plain"), None);
    }
    let body = new_catalog(
        "cat-plain",
        "tls://192.0.2.53",
        &json!([pin(1)]),
        Some(true),
    );
    let (status, made) = answer(&router, post(&body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{made}");
}

/// A catalog over TLS beside a plain catalog of the node is refused `422 invalid-configuration` at
/// `primaries`: every member of a node takes one transport. No zone is written. Control: the same
/// body on a node with no plain catalog makes it. Break: the catalog's own list left out of the
/// transport that it gives its members.
#[tokio::test]
async fn a_catalog_over_tls_beside_a_plain_one_is_refused() {
    let served = served_with(Role::Operator, &[("catalog", PLAIN_CATALOG)]);
    let router = served.router();
    let body = new_catalog("tls-cat", "tls://192.0.2.53", &json!([pin(1)]), Some(true));
    let (status, refused) = answer(&router, post(&body, &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(
        refused["type"],
        json!("/problems/invalid-configuration"),
        "{refused}"
    );
    assert_eq!(refused["setting"], json!("primaries"), "{refused}");
    assert_eq!(meta_of(&served, "tls-cat"), None);
    let (status, gone) = answer(&router, send("DELETE", "/api/zones/catalog", &[], "")).await;
    assert_eq!(status, StatusCode::OK, "{gone}");
    let (status, made) = answer(&router, post(&body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{made}");
}

/// Under one `Idempotency-Key`, a catalog body with other pins or another flag is another command:
/// a conflict. The same body twice gets its first answer. Break: the pins or the flag of a catalog
/// left out of the identity of the new zone.
#[tokio::test]
async fn the_identity_of_a_new_catalog_counts_the_two_keys() {
    let served = served_with(Role::Operator, &[("plain", PLAIN)]);
    let router = served.router();
    let body =
        |pins: Value, flag: Option<bool>| new_catalog("keyed", "tls://192.0.2.53", &pins, flag);
    let pairs = [
        (body(json!([pin(1)]), None), body(json!([pin(2)]), None)),
        (
            body(json!([pin(1), pin(2)]), None),
            body(json!([pin(2), pin(1)]), None),
        ),
        (
            body(Value::Null, Some(false)),
            body(Value::Null, Some(true)),
        ),
    ];
    for (at, (first, second)) in pairs.iter().enumerate() {
        let key = format!("tadoru-catalog-key-{at}");
        let keyed = [("idempotency-key", key.as_str())];
        let (status, made) = answer(&router, post(first, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let (again_status, again) = answer(&router, post(first, &keyed)).await;
        assert_eq!((again_status, &again), (status, &made));
        let (status, refused) = answer(&router, post(second, &keyed)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{at}: {refused}");
        let (status, gone) = answer(&router, send("DELETE", "/api/zones/keyed", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{gone}");
    }
}

/// A secondary catalog zone over pinned TLS whose own list a `PATCH` moves to plain DNS is `428`
/// `channel-downgrade` with no strong tag, and records nothing. The tag of a read takes it.
/// Break: the catalog's own channel left out of the gate.
#[tokio::test]
async fn a_catalog_moved_to_plain_needs_the_tag_of_a_read() {
    let meta = format!(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"tls://192.0.2.55\"]\nprimary_pins = [\"{}\"]\n\
         member_names = [\"partner.example\"]\n",
        pin(1)
    );
    let served = served_with(Role::Operator, &[("catalog", meta.as_str())]);
    let router = served.router();
    let body = json!({"primaries": ["192.0.2.55"], "primary_pins": null}).to_string();
    let before = mark(&served);
    let (status, problem) = answer(&router, patch("catalog", &body, &[])).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{problem}");
    assert_eq!(
        problem["type"],
        json!("/problems/channel-downgrade"),
        "{problem}"
    );
    assert_eq!(mark(&served), before, "a row or a revision");
    let (status, tag, read) = crate::zones::tests::call(&router, get("/api/zones/catalog")).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let tag = tag.expect("an ETag");
    let (status, applied) = answer(&router, patch("catalog", &body, &[("if-match", &tag)])).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert!(
        meta_of(&served, "catalog")
            .unwrap()
            .contains("primaries = [\"192.0.2.55\"]\n")
    );
}
