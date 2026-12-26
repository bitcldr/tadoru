//! A running server for the tests of the upload: a write path in a `tempfile` directory, the
//! blocking of a real `Refresher`, and the router of the API door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt as _;

/// The server of one test.
pub(crate) struct Server {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) state: crate::ApiState,
    pub(crate) manager: Arc<config::ConfigManager>,
    pub(crate) router: axum::Router,
    pub(crate) refresher: Arc<blocklist_sources::Refresher>,
    /// The guard of the passes of `refresher`, which a test can hold.
    pub(crate) passing: Arc<blocklist_sources::Passing>,
}

/// A server whose `blocking.toml` is `text`, with each list file of `files`, in one revision.
pub(crate) fn server(text: &str, files: &[(&str, &str)]) -> Server {
    server_as(tadoru_core::Role::Admin, text, files)
}

/// The same, with a caller of `role` behind [`TOKEN`](crate::testing::TOKEN).
pub(crate) fn server_as(role: tadoru_core::Role, text: &str, files: &[(&str, &str)]) -> Server {
    let (dir, state, manager, _token) = crate::testing::served_as(role);
    served(dir, state, manager, text, files)
}

/// The same as [`server`], with a write path whose preflight `hold` can refuse or hold.
pub(crate) fn server_holding(
    hold: Arc<crate::testing::Hold>,
    text: &str,
    files: &[(&str, &str)],
) -> Server {
    server_holding_under(hold, text, files, false)
}

/// [`server_holding`], with roots relative to the current directory where `relative` is set.
pub(crate) fn server_holding_under(
    hold: Arc<crate::testing::Hold>,
    text: &str,
    files: &[(&str, &str)],
    relative: bool,
) -> Server {
    let (dir, state, manager, _token, writer) =
        crate::testing::served_holding_under(tadoru_core::Role::Admin, hold, relative);
    drop(writer);
    served(dir, state, manager, text, files)
}

/// The server of a test over `state` and `manager`, with `text` and `files` in one revision.
fn served(
    dir: tempfile::TempDir,
    mut state: crate::ApiState,
    manager: Arc<config::ConfigManager>,
    text: &str,
    files: &[(&str, &str)],
) -> Server {
    revise(&manager, "test:start", text, files);
    let held = Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
    let records = Arc::new(arc_swap::ArcSwap::from_pointee(
        blocklist::record::Records::new(),
    ));
    let passing = Arc::new(blocklist_sources::Passing::new());
    let refresher = Arc::new(blocklist_sources::Refresher::new(
        Arc::clone(&state.live),
        Arc::clone(&state.config),
        None,
        Arc::clone(&held),
        Arc::clone(&records),
        Arc::clone(&passing),
        blocklist_sources::Password::default(),
    ));
    state.blocking = Some(crate::Blocking {
        held,
        records,
        refreshing: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: Some(Arc::clone(&refresher)),
    });
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    Server {
        _dir: dir,
        state,
        manager,
        router,
        refresher,
        passing,
    }
}

/// One revision with `blocking.toml` as `text` and each list file of `files`, as a hand edit.
pub(crate) fn revise(
    manager: &config::ConfigManager,
    id: &str,
    text: &str,
    files: &[(&str, &str)],
) {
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
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Batch(payloads),
    };
    manager.submit(command, UnixSeconds::new(200)).unwrap();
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

/// A router over the same server with budgets of its own, as another door of another process would
/// be: a request through it races one that holds the place of the large bodies of the first.
pub(crate) fn other_door(server: &Server) -> axum::Router {
    let mut state = server.state.clone();
    state.bodies = Arc::new(crate::guard::Budgets::default());
    crate::testing::router(state, crate::Door::Api)
}
