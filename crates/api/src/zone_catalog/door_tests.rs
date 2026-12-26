//! The catalog zones on a TCP door, a member that is turned off, a catalog zone that a stop meets,
//! and a deletion that a new member meets after the read of its route.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::StatusCode;
use serde_json::json;
use tadoru_core::Role;

use super::tests::{ask, fixture, fixture_on, json_of, member, read};
use crate::zones::tests::get;

/// On a TCP door, a viewer reads the kind, the object `catalog` and the records of a catalog zone,
/// and gets `403` for a `POST` of one. An operator makes one, and meets `409 zone-kind` and `409
/// catalog-in-use` as on the socket. Break: the new fields or refusals on the socket alone.
#[tokio::test]
async fn a_tcp_door_reads_and_changes_a_catalog() {
    let (_dir, viewer, _manager) = fixture_on(Role::Viewer, crate::Door::Api);
    let catalog = read(&viewer, "catalog").await;
    assert_eq!(catalog["kind"], "catalog", "{catalog}");
    let example = member(&catalog, "example-com").unwrap();
    assert_eq!(example["label"], "xcagvnti", "{example}");
    assert_eq!(member(&catalog, "m161296").unwrap()["salt"], 1);
    let (status, page) = json_of(&viewer, get("/api/zones/catalog/records")).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let made = r#"{"id": "cat", "name": "cat.invalid", "kind": "catalog"}"#;
    let (status, answer) = json_of(&viewer, ask("POST", "/api/zones", &[], made)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");

    let (_dir, operator, _manager) = fixture_on(Role::Operator, crate::Door::Api);
    let (status, answer) = json_of(&operator, ask("POST", "/api/zones", &[], made)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(read(&operator, "cat").await["kind"], "catalog");
    let (status, answer) =
        json_of(&operator, ask("POST", "/api/zones/catalog/freeze", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/zone-kind", "{answer}");
    assert_eq!(answer["setting"], "kind", "{answer}");
    let (status, answer) = json_of(&operator, ask("DELETE", "/api/zones/catalog", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/catalog-in-use", "{answer}");
    assert_eq!(
        answer["zones"],
        json!(["example-com", "example-org", "m1335177", "m161296"])
    );
}

/// A member that is turned off stays in the members of its catalog zones, and in `zones` of the
/// `409 catalog-in-use` of the catalog that it leaves. Break: the members taken from the zones
/// that serve.
#[tokio::test]
async fn a_member_that_is_off_stays_listed() {
    let (_dir, router, _manager) = fixture(Role::Operator);
    assert_eq!(read(&router, "example-org").await["enabled"], false);
    let catalog = read(&router, "catalog").await;
    assert!(member(&catalog, "example-org").is_some(), "{catalog}");
    let leaving = read(&router, "catalog2").await;
    assert!(member(&leaving, "example-org").is_some(), "{leaving}");
    let (status, answer) = json_of(&router, ask("DELETE", "/api/zones/catalog2", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["zones"], json!(["example-org"]), "{answer}");
}

/// Publish for the routes the view `snapshot` beside the zone states of `view`.
#[cfg(debug_assertions)]
fn publish(
    manager: &config::ConfigManager,
    snapshot: settings::Snapshot,
    view: &config::command::view::ZoneView,
) {
    config::publish_view_for_tests(
        manager,
        config::command::view::ZoneView::for_tests(
            std::sync::Arc::new(snapshot),
            view.zones().cloned().map_err(Clone::clone),
            None,
        ),
    );
}

/// A catalog zone that a stop meets keeps its name alone, as the witness or a trace of a journal
/// stops it. Its read still lists its members, and its `DELETE` is still `409 catalog-in-use`.
/// Break: the members read from the zone that serves, which holds no record once stopped, so the
/// read has no object `catalog` and the deletion goes to the configuration.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_stopped_catalog_keeps_its_members() {
    let (_dir, router, manager) = fixture(Role::Operator);
    let view = manager.zones().zone_view().unwrap();
    let mut snapshot = (*view.snapshot).clone();
    let catalog = zone::ZoneId::new("catalog").unwrap();
    snapshot.zones = std::sync::Arc::new(snapshot.zones.with_stopped(&[(
        catalog.clone(),
        std::sync::Arc::from("witness-fenced: the test stops it"),
    )]));
    let stopped = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &catalog)
        .unwrap();
    assert!(
        zone::catalog::Catalog::read(stopped).is_err(),
        "a stopped zone holds no list"
    );
    publish(&manager, snapshot, &view);
    let row = read(&router, "catalog").await;
    assert_eq!(
        row["catalog"]["members"].as_array().map(Vec::len),
        Some(4),
        "{row}"
    );
    let (status, answer) = json_of(&router, ask("DELETE", "/api/zones/catalog", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/catalog-in-use", "{answer}");
    assert_eq!(
        answer["zones"],
        json!(["example-com", "example-org", "m1335177", "m161296"])
    );
}

/// A `DELETE` of a catalog zone that no zone names on the read of its route, while a zone came to
/// name it in the revision that runs: the change goes with the revision that it read, so the
/// applier sends it back, and the route reads the zones again and answers `409 catalog-in-use`
/// with the new member. Break: the change submitted with no base, which the configuration then
/// refuses with `422`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_deletion_that_a_new_member_meets_reads_again() {
    let (_dir, router, manager) = fixture(Role::Operator);
    let before = manager.zones().zone_view().unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("join-empty").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/lone/zone.toml"),
                    content: String::from("name = \"lone.test\"\ncatalog = \"empty\"\n"),
                },
            },
            tadoru_core::UnixSeconds::new(1_791_374_400),
        )
        .unwrap();
    publish(&manager, (*before.snapshot).clone(), &before);
    assert!(
        super::members_of(
            &manager.zones().zone_view().unwrap().snapshot,
            &zone::ZoneId::new("empty").unwrap()
        )
        .is_empty(),
        "the route reads the view from before the member"
    );
    let (status, answer) = json_of(&router, ask("DELETE", "/api/zones/empty", &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["type"], "/problems/catalog-in-use", "{answer}");
    assert_eq!(answer["zones"], json!(["lone"]), "{answer}");
    assert_eq!(read(&router, "empty").await["kind"], "catalog");
}
