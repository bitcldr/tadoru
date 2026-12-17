//! The two settings of the place of the query log through `PATCH /api/node` and `PATCH
//! /api/server`.

use axum::body::Body;
use axum::http::{Request, StatusCode};

/// The status and the body of `method` on `path` with `body`, signed with the token of the test
/// server.
async fn send(
    router: &axum::Router,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let request = request
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
        .unwrap();
    let (status, _, text) = crate::zones::tests::call(router, request).await;
    let read = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
    (status, read)
}

/// A router on the socket of a served state whose start asked for `served`.
fn router_serving(served: tadoru_core::TelemetryServed) -> (tempfile::TempDir, axum::Router) {
    let (dir, mut state, _manager, _) = crate::testing::served();
    state.info = Some(std::sync::Arc::new(crate::info::Process {
        version: "0.1.0",
        build: None,
        started: crate::info::Started::now(),
        host_name: None,
        update: None,
    }));
    let node = state.live.snapshot().node.clone();
    state.serving = Some(std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        tadoru_core::Serving {
            metrics: node.metrics_listen(),
            udp_workers: std::collections::BTreeMap::new(),
            devices: std::collections::BTreeMap::new(),
            clock_grace: node.clock_grace(),
            telemetry: Some(served),
            retention: None,
        },
    )));
    (dir, crate::testing::router(state, crate::Door::Socket))
}

/// A change of `telemetry_storage` answers it in `waits_for_restart`, and `GET /api/info` names it
/// too, and a change back to the place that the start asked for waits for nothing. The read gives
/// both settings. Break: give `telemetry_storage` the rule of a setting that applies at once.
#[tokio::test]
async fn a_change_of_the_storage_waits_for_a_restart() {
    let (_dir, router) = router_serving(tadoru_core::TelemetryServed::Disk);
    let (status, read) = send(&router, "GET", "/api/node", None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["telemetry_storage"], "disk", "{read}");
    assert_eq!(read["telemetry_memory_mib"], 256, "{read}");

    let memory = r#"{"telemetry_storage": "memory", "telemetry_memory_mib": 571}"#;
    let (status, read) = send(&router, "PATCH", "/api/node", Some(memory)).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        read["waits_for_restart"],
        serde_json::json!(["telemetry_storage"]),
        "{read}"
    );
    let (_, read) = send(&router, "GET", "/api/info", None).await;
    assert_eq!(
        read["waits_for_restart"],
        serde_json::json!(["telemetry_storage"]),
        "{read}"
    );

    let (status, read) = send(
        &router,
        "PATCH",
        "/api/node",
        Some(r#"{"telemetry_storage": "disk"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read.get("waits_for_restart"), None, "{read}");
}

/// A change of the room of a node that runs in memory waits for a restart, and a value outside 16
/// to 4096 is refused by its key. Break: apply the room at once.
#[tokio::test]
async fn a_change_of_the_room_in_memory_waits_for_a_restart() {
    let (_dir, router) = router_serving(tadoru_core::TelemetryServed::Memory { mib: 571 });
    let (status, read) = send(
        &router,
        "PATCH",
        "/api/node",
        Some(r#"{"telemetry_storage": "memory", "telemetry_memory_mib": 571}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        read.get("waits_for_restart"),
        None,
        "the place that runs: {read}"
    );
    let (status, read) = send(
        &router,
        "PATCH",
        "/api/node",
        Some(r#"{"telemetry_memory_mib": 1024}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        read["waits_for_restart"],
        serde_json::json!(["telemetry_memory_mib"]),
        "{read}"
    );
    for room in ["15", "4097"] {
        let body = format!(r#"{{"telemetry_memory_mib": {room}}}"#);
        let (status, read) = send(&router, "PATCH", "/api/node", Some(&body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{room}: {read}");
        assert!(read.to_string().contains("telemetry_memory_mib"), "{read}");
    }
}

/// A change of the room under 128 MiB is refused with 422, named on `telemetry_memory_mib`, on the
/// disk and in memory, each with its words. A change to memory at the default room of 256 MiB is
/// taken. Break: judge the room in memory alone, or leave the check of the least room out of the
/// write path.
#[tokio::test]
async fn a_change_under_the_least_room_is_refused_on_the_disk_and_in_memory() {
    let (_dir, router) = router_serving(tadoru_core::TelemetryServed::Disk);
    for (body, words) in [
        (
            r#"{"telemetry_memory_mib": 64}"#,
            "a change of telemetry_memory_mib takes 128 to 4096 MiB, and this change asks for 64 \
             MiB",
        ),
        (
            r#"{"telemetry_storage": "memory", "telemetry_memory_mib": 64}"#,
            "a query log in memory needs telemetry_memory_mib of 128 MiB or more, and this \
             change asks for 64 MiB",
        ),
    ] {
        let (status, read) = send(&router, "PATCH", "/api/node", Some(body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {read}");
        let text = read.to_string();
        assert!(text.contains("telemetry_memory_mib"), "{read}");
        assert!(text.contains(words), "{body}: {read}");
    }
    let (status, read) = send(
        &router,
        "PATCH",
        "/api/node",
        Some(r#"{"telemetry_storage": "memory"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
}

/// The days of the counts take any room: a change of `stats_retention_days` to ten years is
/// taken for a node in memory at 128 MiB, and so is a change of the room of that node to 129 MiB
/// after it. Break: put back the rule of the counts in the room on the write path.
#[tokio::test]
async fn the_days_of_the_counts_take_any_room_of_the_node() {
    let (_dir, router) = router_serving(tadoru_core::TelemetryServed::Memory { mib: 128 });
    let (status, read) = send(
        &router,
        "PATCH",
        "/api/node",
        Some(r#"{"telemetry_storage": "memory", "telemetry_memory_mib": 128}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, read) = send(
        &router,
        "PATCH",
        "/api/server",
        Some(r#"{"stats_retention_days": 3650}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, read) = send(
        &router,
        "PATCH",
        "/api/node",
        Some(r#"{"telemetry_memory_mib": 129}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
}
