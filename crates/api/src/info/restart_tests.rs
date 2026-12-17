//! The settings of the retention of the query log that wait for a restart, through the answer of
//! `PATCH /api/server`, the dry run `POST /api/server/check` and `GET /api/info`.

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

/// A router on the socket of a served state whose query log started with the retention of the
/// running revision: the defaults, 30 days, 1024 MiB and 1826 days of counts.
fn router() -> (tempfile::TempDir, axum::Router) {
    let (dir, mut state, _manager, _) = crate::testing::served();
    state.info = Some(std::sync::Arc::new(crate::info::Process {
        version: "0.1.0",
        build: None,
        started: crate::info::Started::now(),
        host_name: None,
        update: None,
    }));
    let snapshot = state.live.snapshot();
    state.serving = Some(std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        tadoru_core::Serving {
            metrics: snapshot.node.metrics_listen(),
            udp_workers: std::collections::BTreeMap::new(),
            devices: std::collections::BTreeMap::new(),
            clock_grace: snapshot.node.clock_grace(),
            telemetry: Some(snapshot.node.telemetry_served()),
            retention: Some(snapshot.server.retention_served()),
        },
    )));
    (dir, crate::testing::router(state, crate::Door::Socket))
}

/// The names that wait for a restart in `read`, empty where the field is absent.
fn waiting(read: &serde_json::Value) -> Vec<String> {
    read.get("waits_for_restart")
        .and_then(serde_json::Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// For each of the three settings, a dry run and a save of a new value name it as waiting for a
/// restart, and so does `GET /api/info` after the save. The value that runs is the one of the start,
/// not the one saved, so a second new value waits too. Break: compare with the saved revision in
/// place of what runs.
#[tokio::test]
async fn a_new_retention_waits_for_a_restart_in_each_answer() {
    for (setting, first, second) in [
        ("retention_days", 7, 8),
        ("retention_mib", 2048, 4096),
        ("stats_retention_days", 365, 366),
    ] {
        let (_dir, router) = router();
        let body = format!(r#"{{"{setting}": {first}}}"#);
        let (status, read) = send(&router, "POST", "/api/server/check", Some(&body)).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(waiting(&read), [setting], "the dry run: {read}");
        let (status, read) = send(&router, "PATCH", "/api/server", Some(&body)).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(waiting(&read), [setting], "the save: {read}");
        let (status, read) = send(&router, "GET", "/api/info", None).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(waiting(&read), [setting], "the info: {read}");

        let body = format!(r#"{{"{setting}": {second}}}"#);
        let (status, read) = send(&router, "POST", "/api/server/check", Some(&body)).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(waiting(&read), [setting], "a second dry run: {read}");
        let (status, read) = send(&router, "PATCH", "/api/server", Some(&body)).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(waiting(&read), [setting], "a second save: {read}");
    }
}

/// A value set back to the one that runs drops off the list, after a save of another value between,
/// so the comparison is with what runs and not with the value saved before. A change of another
/// setting of `server.toml` waits for nothing. Each answer is a 200 with the field read, so a
/// problem never reads as an empty list. Breaks: compare with the value saved before; in the dry
/// run, compare with the running revision in place of what the log started with.
#[tokio::test]
async fn a_retention_set_back_to_the_one_that_runs_waits_for_nothing() {
    let (_dir, router) = router();
    for body in [r#"{"retention_days": 7}"#, r#"{"retention_days": 8}"#] {
        let (status, read) = send(&router, "PATCH", "/api/server", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(waiting(&read), ["retention_days"], "{read}");
    }
    let back = r#"{"retention_days": 30}"#;
    let (status, read) = send(&router, "POST", "/api/server/check", Some(back)).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["unchanged"], false, "{read}");
    assert!(waiting(&read).is_empty(), "the dry run: {read}");
    let (status, read) = send(&router, "PATCH", "/api/server", Some(back)).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert!(read["revision"].is_u64(), "{read}");
    assert!(waiting(&read).is_empty(), "the save: {read}");
    let (status, read) = send(&router, "GET", "/api/info", None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert!(read["version"].is_string(), "{read}");
    assert!(waiting(&read).is_empty(), "the info: {read}");
    let (status, read) = send(
        &router,
        "PATCH",
        "/api/server",
        Some(r#"{"keep_one_row_in": 2}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert!(waiting(&read).is_empty(), "another setting: {read}");
}
