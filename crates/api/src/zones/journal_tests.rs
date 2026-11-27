//! `journal` in `GET /api/zones/{id}`: whether the id of the zone holds a trace of a journal, as
//! the look that a convert meets finds it, and `true` where that look fails or finds no place.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::StatusCode;
use tadoru_core::Role;

use super::tests::{call, four_zones_state, get};

/// A server of a viewer with the zones of [`four_zones_state`] and the stubs `lab` and `corp`, its
/// router, its state and its manager.
fn served() -> (
    tempfile::TempDir,
    axum::Router,
    crate::ApiState,
    std::sync::Arc<config::ConfigManager>,
) {
    let (dir, state, manager) = four_zones_state(Role::Viewer);
    crate::zone_convert::tests::add_stubs(&manager);
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    (dir, router, state, manager)
}

/// `journal` of zone `id`, and whether the read holds the key at all.
async fn journal(router: &axum::Router, id: &str) -> Option<bool> {
    let (status, _, body) = call(router, get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{id}: {body}");
    let row: serde_json::Value = serde_json::from_str(&body).unwrap();
    row.get("journal").map(|journal| journal.as_bool().unwrap())
}

/// A primary and a stub with no trace read `false`. A frozen primary, whose freeze is a journal,
/// and a stub over a journal file read `true`. The list holds no `journal`. Break: a read that
/// says `false` for every zone fails the frozen primary and the stub over a journal.
#[tokio::test]
async fn journal_says_whether_the_id_holds_a_trace() {
    let (_dir, router, _state, manager) = served();
    assert_eq!(journal(&router, "static-zone").await, Some(false));
    assert_eq!(journal(&router, "lab").await, Some(false));
    assert_eq!(journal(&router, "frozen-zone").await, Some(true));
    let zones = manager.roots().state.path.join("zones");
    std::fs::create_dir_all(zones.join("lab")).unwrap();
    std::fs::write(zones.join("lab").join("updates.jnl"), b"a journal").unwrap();
    assert_eq!(journal(&router, "lab").await, Some(true));
    let (status, _, list) = call(&router, get("/api/zones")).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let rows: serde_json::Value = serde_json::from_str(&list).unwrap();
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|row| row.get("journal").is_none()),
        "{list}"
    );
}

/// A look that fails reads `true`, as the convert counts it: the directory of the journal of the
/// zone is a file, so the look at its journal cannot be made. Break: a failed look read as no
/// trace.
#[tokio::test]
async fn a_look_that_fails_reads_true() {
    let (_dir, router, _state, manager) = served();
    assert_eq!(journal(&router, "corp").await, Some(false));
    let zones = manager.roots().state.path.join("zones");
    std::fs::create_dir_all(&zones).unwrap();
    std::fs::write(zones.join("corp"), b"a file where the directory goes").unwrap();
    assert_eq!(journal(&router, "corp").await, Some(true));
}

/// With every place of the looks taken, the read does not wait for one and `journal` reads `true`
/// at once. Once a place is back, the same zone reads `false`. Break: no place read as no trace.
#[tokio::test]
async fn a_look_with_no_place_reads_true() {
    let (_dir, router, state, _manager) = served();
    let places = u32::try_from(crate::LOOKING_AT_ONCE).unwrap();
    let taken = std::sync::Arc::clone(&state.looking)
        .acquire_many_owned(places)
        .await
        .unwrap();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        journal(&router, "static-zone"),
    );
    assert_eq!(read.await.unwrap(), Some(true));
    drop(taken);
    assert_eq!(journal(&router, "static-zone").await, Some(false));
}

/// The document gives `journal` as a boolean of the zone row.
#[test]
fn the_document_gives_journal() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let journal = &document["components"]["schemas"]["ZoneRow"]["properties"]["journal"];
    assert_eq!(journal["type"], "boolean", "{journal}");
    let required = document["components"]["schemas"]["ZoneRow"]["required"]
        .as_array()
        .unwrap();
    assert!(
        !required.iter().any(|name| name == "journal"),
        "{required:?}"
    );
}
