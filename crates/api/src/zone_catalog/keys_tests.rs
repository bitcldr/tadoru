//! The member keys of a primary zone, `member_of` of the list and `query_from` of the read of one
//! zone: each key where its `zone.toml` writes it, and absent, never null, where it does not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;

use super::tests::{ask, file, fixture, json_of, primary, read, submit};
use crate::zones::tests::get;

/// The keys that only a primary that names a catalog zone carries, and `query_from`.
const KEYS: [&str; 5] = [
    "member_of",
    "catalog_groups",
    "catalog_leaving",
    "catalog_epoch",
    "query_from",
];

/// A `PATCH` of the zone `id`.
async fn patch(router: &axum::Router, id: &str, body: &str) -> Value {
    let (status, answer) =
        json_of(router, ask("PATCH", &format!("/api/zones/{id}"), &[], body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer
}

/// The row of `id` in the list of zones.
async fn listed(router: &axum::Router, id: &str) -> Value {
    let (status, body) = json_of(router, get("/api/zones")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body.as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("no row {id}: {body}"))
        .clone()
}

/// Each key that the file writes shows, and each key that it leaves out is not in the row at all.
/// `example-com` writes `catalog` and `catalog_groups`, `example-org` writes `catalog` and
/// `catalog_leaving`, and neither writes `catalog_epoch`.
/// Break: `catalog_epoch` as 0 where the file writes none, or `catalog_groups` as `[]`.
#[tokio::test]
async fn each_key_shows_where_the_file_writes_it() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let com = read(&router, "example-com").await;
    assert_eq!(com["catalog"], "catalog", "{com}");
    assert_eq!(com["member_of"], "catalog", "{com}");
    assert_eq!(com["catalog_groups"], json!(["operator-x-foo"]), "{com}");
    for key in ["catalog_leaving", "catalog_epoch"] {
        assert!(com.get(key).is_none(), "{key}: {com}");
    }
    let org = read(&router, "example-org").await;
    assert_eq!(org["catalog"], "catalog", "{org}");
    assert_eq!(org["catalog_leaving"], "catalog2", "{org}");
    for key in ["catalog_groups", "catalog_epoch"] {
        assert!(org.get(key).is_none(), "{key}: {org}");
    }
}

/// A key written as its default stays: `catalog_epoch = 0` and `catalog_groups = []` are values of
/// the file, which a console tells from a key left out.
/// Break: `catalog_epoch` read as `Some` only above 0, or `catalog_groups` only where not empty.
#[tokio::test]
async fn a_key_written_as_its_default_stays() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    patch(
        &router,
        "lone",
        r#"{"catalog": "catalog", "catalog_groups": [], "catalog_epoch": 0}"#,
    )
    .await;
    let lone = read(&router, "lone").await;
    assert_eq!(lone["catalog_epoch"], 0, "{lone}");
    assert_eq!(lone["catalog_groups"], json!([]), "{lone}");
    patch(&router, "lone", r#"{"catalog_epoch": 7}"#).await;
    assert_eq!(read(&router, "lone").await["catalog_epoch"], 7);
    patch(
        &router,
        "lone",
        r#"{"catalog_epoch": null, "catalog_groups": null}"#,
    )
    .await;
    let lone = read(&router, "lone").await;
    for key in ["catalog_epoch", "catalog_groups"] {
        assert!(lone.get(key).is_none(), "{key}: {lone}");
    }
}

/// A zone of no catalog, a catalog zone and the list carry none of the member keys, and no row
/// holds any of the keys as null.
/// Break: `skip_serializing_if` taken off a key, which writes `null`.
#[tokio::test]
async fn a_zone_of_no_catalog_has_none_of_the_keys() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    let lone = read(&router, "lone").await;
    for key in [
        "member_of",
        "catalog_groups",
        "catalog_leaving",
        "catalog_epoch",
        "catalog",
    ] {
        assert!(lone.get(key).is_none(), "{key}: {lone}");
    }
    let (_, rows) = json_of(&router, get("/api/zones")).await;
    for row in rows.as_array().unwrap() {
        for key in KEYS {
            assert_ne!(row.get(key), Some(&Value::Null), "{key}: {row}");
        }
        // The member keys other than `member_of` stay on the read of one zone.
        for key in [
            "catalog_groups",
            "catalog_leaving",
            "catalog_epoch",
            "query_from",
            "catalog",
        ] {
            assert!(row.get(key).is_none(), "the list holds {key}: {row}");
        }
    }
    for id in ["catalog", "catalog2", "empty"] {
        let catalog = read(&router, id).await;
        for key in [
            "member_of",
            "catalog_groups",
            "catalog_leaving",
            "catalog_epoch",
        ] {
            assert!(catalog.get(key).is_none(), "{id} {key}: {catalog}");
        }
    }
}

/// `member_of` of the list, for a zone of no catalog (absent), of one catalog, and of a catalog
/// that is off, which still lists its member. A zone that leaves a catalog names the one it
/// stays in. The list and the read agree.
/// Break: `member_of` from the catalogs that are on, or filled on the read alone.
#[tokio::test]
async fn member_of_follows_the_catalog_that_the_file_names() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    assert!(listed(&router, "lone").await.get("member_of").is_none());
    assert_eq!(listed(&router, "example-com").await["member_of"], "catalog");
    assert_eq!(listed(&router, "example-org").await["member_of"], "catalog");
    for id in ["catalog", "catalog2", "empty"] {
        assert!(listed(&router, id).await.get("member_of").is_none(), "{id}");
    }
    patch(&router, "catalog", r#"{"enabled": false}"#).await;
    let off = listed(&router, "example-com").await;
    assert_eq!(off["member_of"], "catalog", "{off}");
    assert_eq!(read(&router, "example-com").await["member_of"], "catalog");
    // A zone that is off keeps it as well.
    assert_eq!(listed(&router, "example-org").await["enabled"], false);
    assert_eq!(listed(&router, "example-org").await["member_of"], "catalog");
}

/// The key `catalog` is the members object on a catalog zone and the id on a primary.
/// Break: the id on a catalog zone, or the object left out for a primary.
#[tokio::test]
async fn catalog_is_an_object_on_a_catalog_and_an_id_on_a_primary() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    assert!(read(&router, "catalog").await["catalog"]["members"].is_array());
    assert_eq!(read(&router, "m1335177").await["catalog"], "catalog");
    // A change of the key moves the read.
    patch(&router, "lone", r#"{"catalog": "catalog2"}"#).await;
    assert_eq!(read(&router, "lone").await["catalog"], "catalog2");
    assert_eq!(listed(&router, "lone").await["member_of"], "catalog2");
}

/// `query_from` shows where the file writes it, for a primary and for a catalog zone, and is
/// absent for the default of each: `[zones]` for a primary, and loopback for a catalog zone.
/// Break: the default of a catalog zone given as its value, or the value of `[zones]`.
#[tokio::test]
async fn query_from_is_the_value_of_the_file_and_has_no_default() {
    let (_dir, router, manager) = fixture(Role::Operator);
    let catalog = read(&router, "catalog").await;
    assert_eq!(
        catalog["query_from"],
        json!(["192.0.2.0/24", "127.0.0.0/8"]),
        "{catalog}"
    );
    for id in ["catalog2", "lone", "example-com"] {
        let row = read(&router, id).await;
        assert!(row.get("query_from").is_none(), "{id}: {row}");
    }
    submit(
        &manager,
        "with-query",
        primary(
            "lan",
            "lan.test",
            "query_from = [\"10.0.0.0/8\", \"::1/128\"]\n",
        )
        .into(),
    );
    assert_eq!(
        read(&router, "lan").await["query_from"],
        json!(["10.0.0.0/8", "::1"])
    );
    patch(&router, "lan", r#"{"query_from": null}"#).await;
    assert!(read(&router, "lan").await.get("query_from").is_none());
}

/// A stub zone takes no member key and no `query_from`. Control: this build serves no secondary
/// zone, so none can reach a read.
/// Break: the keys of a stub filled from its overrides.
#[tokio::test]
async fn a_stub_zone_has_none_of_the_keys() {
    let (_dir, router, manager) = fixture(Role::Operator);
    submit(
        &manager,
        "a-stub",
        vec![file(
            "stubbed",
            "zone.toml",
            "name = \"stubbed.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
        )],
    );
    let row = read(&router, "stubbed").await;
    for key in KEYS {
        assert!(row.get(key).is_none(), "{key}: {row}");
    }
}

/// The schema makes each key optional and never null, `catalog` takes an object or a string, and
/// the description of the read says that a primary or a catalog zone adds `replication`.
/// Break: a key without `nullable = false`, `catalog` typed as the object alone, or the old words.
#[test]
fn the_schema_gives_each_key_as_absent_never_null() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let row = &document["components"]["schemas"]["ZoneRow"];
    let required = row["required"].to_string();
    for key in [
        "member_of",
        "catalog_groups",
        "catalog_leaving",
        "catalog_epoch",
        "query_from",
        "catalog",
    ] {
        assert!(
            !required.contains(&format!("\"{key}\"")),
            "{key} is required"
        );
        let schema = &row["properties"][key];
        assert!(!schema.is_null(), "{key} is not in the schema");
        assert!(
            !schema.to_string().contains("null"),
            "{key} is nullable: {schema}"
        );
    }
    // `catalog` names the union, which holds the object and the string.
    assert!(
        row["properties"]["catalog"]
            .to_string()
            .contains("CatalogField"),
        "{}",
        row["properties"]["catalog"]
    );
    let kinds = document["components"]["schemas"]["CatalogField"].to_string();
    assert!(kinds.contains("oneOf"), "{kinds}");
    assert!(kinds.contains("CatalogRow"), "{kinds}");
    assert!(kinds.contains("\"string\""), "{kinds}");
    let text = document["paths"]["/api/zones/{id}"]["get"]["responses"]["200"]["description"]
        .as_str()
        .unwrap();
    assert!(
        text.contains("A primary, a catalog or a secondary zone adds `replication`"),
        "{text}"
    );
}
