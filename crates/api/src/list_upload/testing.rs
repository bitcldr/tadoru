//! A running server for the tests of the upload: a write path in a `tempfile` directory, the
//! blocking of a real `Refresher`, and the router of the API door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt as _;

/// The server of one test.
pub(crate) struct Server {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) router: axum::Router,
}

/// A server whose `blocking.toml` is `text`, with each list file of `files`, in one revision.
pub(crate) fn server(text: &str, files: &[(&str, &str)]) -> Server {
    let (dir, mut state, manager, _token) = crate::testing::served();
    revise(&manager, "test:start", text, files);
    let held = Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
    let records = Arc::new(arc_swap::ArcSwap::from_pointee(
        blocklist::record::Records::new(),
    ));
    let refresher = Arc::new(blocklist_sources::Refresher::new(
        Arc::clone(&state.live),
        Arc::clone(&state.config),
        None,
        Arc::clone(&held),
        Arc::clone(&records),
        Arc::new(blocklist_sources::Passing::new()),
    ));
    state.blocking = Some(crate::Blocking {
        held,
        records,
        refreshing: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: Some(refresher),
    });
    let router = crate::testing::router(state, crate::Door::Api);
    Server { _dir: dir, router }
}

/// One revision with `blocking.toml` as `text` and each list file of `files`, as a hand edit.
fn revise(manager: &config::ConfigManager, id: &str, text: &str, files: &[(&str, &str)]) {
    let running = manager.generations().current().unwrap().unwrap();
    let file = |path: PathBuf, content: String| match manager.file_of(running, &path).unwrap() {
        Some(_) => config::Payload::ReplaceFile { path, content },
        None => config::Payload::CreateFile { path, content },
    };
    let mut payloads = vec![file(PathBuf::from("blocking.toml"), String::from(text))];
    for (path, content) in files {
        payloads.push(file(PathBuf::from(path), String::from(*content)));
    }
    let command = config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        revision: None,
        payload: config::Payload::Batch(payloads),
    };
    manager.submit(command, 200).unwrap();
}

/// The answer of `request`, with its body as JSON, or as a string where it is not JSON.
pub(crate) async fn call(
    router: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, serde_json::Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, body)
}

/// A `GET` of `path` with the token of the test.
pub(crate) fn get(path: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap()
}
