//! `notify_key` through the routes: `PATCH` of `notify_key` and of `zones.notify_key`, and the rows
//! of `GET /api/zones/{id}` and `GET /api/server`.

use axum::http::StatusCode;
use tadoru_core::Role;

use super::tests::{files_of, patch, send};
use crate::zones::tests::{call, four_zones_as, get};

/// A `PATCH /api/server` of `body`.
fn server(body: &str) -> axum::http::Request<axum::body::Body> {
    send(
        "PATCH",
        "/api/server",
        &[("content-type", "application/json")],
        body,
    )
}

/// The revision that runs.
fn revision(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// `path` read through `router`, as JSON.
async fn read(router: &axum::Router, path: &str) -> serde_json::Value {
    let (status, _, body) = call(router, get(path)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// The denial first: a name that does not read is 422 at `notify_key` and at `zones.notify_key`,
/// and nothing is written. Then a key goes into the file of a zone and of `[zones]`. The zone row
/// answers it in lower case without its last dot, and `null` before the write and after `null`
/// takes it out. `GET /api/server` answers `zones.notify_key`. Sent back, the read of the zone and
/// of `[zones]` spends no revision and keeps the text of the file. Breaks: a row that leaves
/// `notify_key` out, and a `PATCH` of the read that writes the key again.
#[tokio::test]
async fn notify_key_goes_into_both_files_and_reads_back() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    for (request, setting) in [
        (
            patch("static-zone", r#"{"notify_key": "."}"#, &[]),
            "notify_key",
        ),
        (
            server(r#"{"zones.notify_key": "a..b"}"#),
            "zones.notify_key",
        ),
    ] {
        let before = revision(&manager);
        let (status, _, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["setting"], setting, "{answer}");
        assert_eq!(revision(&manager), before, "{setting}");
    }

    let row = read(&router, "/api/zones/static-zone").await;
    assert_eq!(
        row["replication"]["notify_key"],
        serde_json::Value::Null,
        "{row}"
    );
    let (status, _, answer) = call(
        &router,
        patch(
            "static-zone",
            r#"{"notify_key": "Notify.Example.com."}"#,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (text, _) = files_of(&manager, "static-zone");
    let text = text.unwrap();
    assert!(
        text.contains("notify_key = \"Notify.Example.com.\""),
        "{text}"
    );
    let row = read(&router, "/api/zones/static-zone").await;
    assert_eq!(
        row["replication"]["notify_key"], "notify.example.com",
        "{row}"
    );
    let before = revision(&manager);
    let sent = serde_json::json!({"notify_key": row["replication"]["notify_key"]});
    let (status, _, answer) = call(&router, patch("static-zone", &sent.to_string(), &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "the read sent back spends no revision"
    );
    let (text, _) = files_of(&manager, "static-zone");
    assert!(
        text.unwrap()
            .contains("notify_key = \"Notify.Example.com.\""),
        "the text of the file stays"
    );
    let (status, _, answer) = call(
        &router,
        patch("static-zone", r#"{"notify_key": null}"#, &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let row = read(&router, "/api/zones/static-zone").await;
    assert_eq!(
        row["replication"]["notify_key"],
        serde_json::Value::Null,
        "{row}"
    );

    let (status, _, answer) = call(
        &router,
        server(r#"{"zones.notify_key": "Notify.Example.com."}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let read_server = read(&router, "/api/server").await;
    assert_eq!(
        read_server["zones"]["notify_key"], "notify.example.com",
        "{read_server}"
    );
    let before = revision(&manager);
    let sent = serde_json::json!({"zones.notify_key": read_server["zones"]["notify_key"]});
    let (status, _, answer) = call(&router, server(&sent.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "the read of [zones] sent back spends no revision"
    );
}
