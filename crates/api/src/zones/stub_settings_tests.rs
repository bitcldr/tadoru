//! The `dnssec` and `rebind_protection` settings of a stub zone in `GET /api/zones/{id}`: each
//! value that `zone.toml` sets, their defaults where it sets none, and the schema.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use serde_json::Value;
use tadoru_core::Role;
use tadoru_core::UnixSeconds;
use utoipa::OpenApi as _;

use super::tests::{call, get};

/// A server with one stub zone for each of `stubs`, a pair of its id and its `zone.toml`. A stub
/// with no `primaries` key is static and gets a `records.zone`.
fn served(stubs: &[(&str, &str)]) -> (tempfile::TempDir, Router) {
    let (dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
    let file = |id: &str, name: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content: content.into(),
    };
    let mut batch = Vec::new();
    for (id, meta) in stubs {
        batch.push(file(id, "zone.toml", meta));
        if !meta.contains("primaries") {
            batch.push(file(
                id,
                "records.zone",
                "corp.example. 300 IN NS ns.corp.example.\n\
                 ns.corp.example. 300 IN A 192.0.2.53\n",
            ));
        }
    }
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stub-settings").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(batch),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    (dir, crate::router(state, crate::Door::Socket))
}

/// The `stub` object that `GET /api/zones/{id}` answers for `id`.
async fn stub_of(router: &Router, id: &str) -> Value {
    let (status, _, body) = call(router, get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let read: Value = serde_json::from_str(&body).unwrap();
    read["stub"].clone()
}

/// A stub whose `zone.toml` sets neither key answers the defaults: `validate` and `true`. This
/// holds for a static stub and for a learned stub.
#[tokio::test]
async fn a_stub_that_sets_neither_key_answers_the_defaults() {
    let (_dir, router) = served(&[
        ("static-stub", "name = \"corp.example\"\nkind = \"stub\"\n"),
        (
            "learned-stub",
            "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
        ),
    ]);
    for id in ["static-stub", "learned-stub"] {
        let stub = stub_of(&router, id).await;
        assert_eq!(stub["dnssec"], "validate", "{id}: {stub}");
        assert_eq!(stub["rebind_protection"], true, "{id}: {stub}");
    }
}

/// A stub that sets both keys answers them as they are: `insecure` and `false`, for a static
/// and for a learned stub, and the written default `validate` with `true` beside them.
#[tokio::test]
async fn a_stub_answers_the_values_that_zone_toml_sets() {
    let (_dir, router) = served(&[
        (
            "static-off",
            "name = \"corp.example\"\nkind = \"stub\"\ndnssec = \"insecure\"\n\
             rebind_protection = false\n",
        ),
        (
            "learned-off",
            "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n\
             dnssec = \"insecure\"\nrebind_protection = false\n",
        ),
        (
            "learned-on",
            "name = \"lan.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n\
             dnssec = \"validate\"\nrebind_protection = true\n",
        ),
        (
            "mixed",
            "name = \"mix.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n\
             rebind_protection = false\n",
        ),
    ]);
    for id in ["static-off", "learned-off"] {
        let stub = stub_of(&router, id).await;
        assert_eq!(stub["dnssec"], "insecure", "{id}: {stub}");
        assert_eq!(stub["rebind_protection"], false, "{id}: {stub}");
    }
    let on = stub_of(&router, "learned-on").await;
    assert_eq!(on["dnssec"], "validate", "{on}");
    assert_eq!(on["rebind_protection"], true, "{on}");
    // One key set leaves the other at its default.
    let mixed = stub_of(&router, "mixed").await;
    assert_eq!(mixed["dnssec"], "validate", "{mixed}");
    assert_eq!(mixed["rebind_protection"], false, "{mixed}");
}

/// A stub that `zone.toml` turns off still answers its settings, and the list leaves them out
/// with the rest of `stub`.
#[tokio::test]
async fn a_stub_that_is_off_answers_its_settings_and_the_list_has_none() {
    let (_dir, router) = served(&[(
        "off-stub",
        "name = \"off.example\"\nkind = \"stub\"\nenabled = false\nprimaries = [\"192.0.2.9\"]\n\
         dnssec = \"insecure\"\nrebind_protection = false\n",
    )]);
    let stub = stub_of(&router, "off-stub").await;
    assert_eq!(stub["dnssec"], "insecure", "{stub}");
    assert_eq!(stub["rebind_protection"], false, "{stub}");
    let (_, _, body) = call(&router, get("/api/zones")).await;
    let list: Value = serde_json::from_str(&body).unwrap();
    assert!(list[0].get("stub").is_none(), "{body}");
}

/// The schema of `StubRow` requires both keys, makes neither nullable, and names the two words of
/// `dnssec`, because the server always sends them and never sends `null`.
#[test]
fn the_schema_requires_both_settings_and_allows_no_null() {
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    let row = &schemas["StubRow"];
    let required: Vec<&str> = row["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect();
    for key in ["dnssec", "rebind_protection"] {
        assert!(required.contains(&key), "{key} is not required: {row}");
        let schema = &row["properties"][key];
        assert!(!schema.is_null(), "{key} has no schema: {row}");
        assert!(
            !schema.to_string().contains("null"),
            "{key} is nullable: {schema}"
        );
    }
    assert_eq!(row["properties"]["rebind_protection"]["type"], "boolean");
    let words = &schemas["StubDnssec"];
    assert_eq!(
        words["enum"],
        serde_json::json!(["validate", "insecure"]),
        "{words}"
    );
}
