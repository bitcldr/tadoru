//! The kernel's word on the socket, through the accept loop over a real connection: a request that
//! a browser can have sent gets none, on every route that takes it, and the command line and a
//! session keep working.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::guard::ROUTES;
use crate::{ApiState, Door};

/// The accept loop of the socket on a socket of its own in `dir`, serving `app`. The process made
/// `dir`, so it owns the socket and the loop accepts its uid: the kernel's word is there to take
/// away.
fn serving(
    dir: &Path,
    name: &str,
    app: axum::Router,
) -> (PathBuf, tokio::task::JoinHandle<std::io::Result<()>>) {
    let path = dir.join(name);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let owner = super::owner_of(dir);
    assert!(owner.is_some(), "the owner of the test folder is unknown");
    (
        path,
        tokio::spawn(super::serve_app_on(
            listener,
            app,
            owner,
            super::SocketBounds::SERVER,
        )),
    )
}

/// A request as a client writes it: `target` as given, each header of `headers` as given, and
/// `body` with its length.
fn written(method: &str, target: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut text = format!("{method} {target} HTTP/1.1\r\n");
    for (name, value) in headers {
        write!(text, "{name}: {value}\r\n").unwrap();
    }
    write!(
        text,
        "content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    text
}

/// How long one request of a test may take, from the connect to the end of its answer. A request
/// answers in milliseconds, so a test that passes this is stuck, and it fails rather than waits.
const ASKED_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// The status and the whole answer of `request` on a new connection to the socket at `path`,
/// within [`ASKED_WITHIN`].
async fn asked(path: &Path, request: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let exchange = async {
        let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    };
    let answer = tokio::time::timeout(ASKED_WITHIN, exchange)
        .await
        .expect("the socket did not answer within its deadline");
    let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
    (status, answer)
}

/// The template `path` with each parameter filled in, so it matches its route.
fn filled(path: &str) -> String {
    path.split('/')
        .map(|part| if part.starts_with('{') { "1" } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

/// Each row of the guard that takes the kernel's word, with its path filled in.
fn socket_rows() -> Vec<(&'static str, String)> {
    let rows: Vec<_> = ROUTES
        .iter()
        .filter(|route| route.socket.counts())
        .map(|route| (route.method.as_str(), filled(route.path)))
        .collect();
    assert!(
        rows.len() > 40,
        "the table has {} rows of the socket",
        rows.len()
    );
    rows
}

/// A router of every row that takes the kernel's word, behind the real guard, whose handlers
/// answer `ran`. So an answer of `ran` reached a handler, and nothing else changes.
fn ran_router(state: ApiState) -> axum::Router {
    async fn ran() -> &'static str {
        "ran"
    }
    let mut paths = std::collections::BTreeMap::<&str, axum::routing::MethodRouter>::new();
    for route in ROUTES.iter().filter(|route| route.socket.counts()) {
        let filter = axum::routing::MethodFilter::try_from(route.method.clone()).unwrap();
        let methods = paths.remove(route.path).unwrap_or_default();
        paths.insert(route.path, methods.on(filter, ran));
    }
    paths
        .into_iter()
        .fold(axum::Router::new(), |router, (path, methods)| {
            router.route(path, methods)
        })
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            crate::guard::role,
        ))
        .layer(axum::Extension(Door::Socket))
}

/// A session cookie of the tester, whose forgery token is `the-forgery-token`.
fn session(state: &ApiState) -> String {
    let now = crate::routes::now_seconds();
    let (presented, whole) = tadoru_core::Presented::generate();
    let tester = state.auth.account_named("tester").unwrap().unwrap();
    let row = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: tester.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: tadoru_core::UnixSeconds::new(now),
        expires_at: tadoru_core::UnixSeconds::new(now + 600),
    };
    assert!(
        state
            .auth
            .start_session(
                &row,
                &state.auth.account(&row.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
    format!("{}={}", crate::auth::COOKIE, whole.expose())
}

/// Every row of the guard that takes the kernel's word gives it to a request of the loopback with
/// no header of a browser, and gives none with `Origin`, with `Sec-Fetch-Site`, or with the host
/// of a page that rebinds its name. The handler of a refused request never runs. Break: insert
/// `Local` in the accept loop whatever `kernels_word_counts` says.
#[tokio::test]
async fn no_row_of_the_socket_gives_the_kernels_word_to_a_browser() {
    let (dir, state, _manager, _token) = crate::testing::served();
    let (path, task) = serving(dir.path(), "ran.sock", ran_router(state));
    let local = ("host", "localhost");
    for (method, target) in socket_rows() {
        let (status, answer) = asked(&path, &written(method, &target, &[local], "")).await;
        assert_eq!(status, 200, "{method} {target}: {answer}");
        assert!(answer.ends_with("ran"), "{method} {target}: {answer}");
        for browser in [
            [local, ("origin", "http://evil.example")],
            [local, ("sec-fetch-site", "cross-site")],
            [("host", "evil.example:8080"), ("accept", "*/*")],
        ] {
            let (status, answer) = asked(&path, &written(method, &target, &browser, "")).await;
            assert_eq!(status, 401, "{method} {target} {browser:?}: {answer}");
            assert!(!answer.ends_with("ran"), "{method} {target}: {answer}");
        }
    }
    task.abort();
}

/// Each row of the guard that takes the kernel's word answers 401 to a request with `Origin` and
/// no credential, on the router that the socket serves: no handler, `changer` of the secrets of
/// the node with them, reads the word on its own. Break: insert `Local` whatever
/// `kernels_word_counts` says.
#[tokio::test]
async fn every_route_of_the_socket_refuses_a_request_with_origin() {
    let (dir, state, manager, _token) = crate::testing::served();
    let running = manager.generations().current().unwrap();
    let (path, task) = serving(
        dir.path(),
        "api.sock",
        super::router(state.clone(), Door::Socket),
    );
    let page = [("host", "localhost"), ("origin", "http://evil.example")];
    for (method, target) in socket_rows() {
        let (status, answer) = asked(&path, &written(method, &target, &page, "")).await;
        assert_eq!(status, 401, "{method} {target}: {answer}");
    }
    task.abort();
    assert_eq!(
        manager.generations().current().unwrap(),
        running,
        "a refused request changed the configuration"
    );
}

/// The form POST of a page to the import of a list, with `Origin`, a body of plain text and no
/// credential, is 401, and the same body with no `Origin` is not. Break: drop the check of
/// `Origin` in `kernels_word_counts`.
#[tokio::test]
async fn a_form_post_of_a_page_to_the_import_is_refused() {
    let (dir, state, _manager, _token) = crate::testing::served();
    let (path, task) = serving(dir.path(), "api.sock", super::router(state, Door::Socket));
    let body = "list=0.0.0.0 ads.example\n";
    let form = [
        ("host", "localhost:8080"),
        ("content-type", "text/plain"),
        ("origin", "http://evil.example"),
    ];
    let target = crate::list_import::PATH;
    let (status, answer) = asked(&path, &written("POST", target, &form, body)).await;
    assert_eq!(status, 401, "{answer}");
    let (status, answer) = asked(&path, &written("POST", target, &form[..2], body)).await;
    assert_ne!(status, 401, "{answer}");
    task.abort();
}

/// A read with `Sec-Fetch-Site` and no `Origin`, as a page sends for an image, is 401, and with a
/// host that is not of the loopback, as a page that rebinds its name sends, too. The same read
/// with neither is 200. Break: drop the check of the prefix, or of the host.
#[tokio::test]
async fn a_read_of_a_page_gets_no_kernels_word() {
    let (dir, state, _manager, _token) = crate::testing::served();
    let (path, task) = serving(dir.path(), "api.sock", super::router(state, Door::Socket));
    let read = |headers: &[(&str, &str)]| written("GET", "/api/server", headers, "");
    let image = [
        ("host", "localhost:8080"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", "image"),
    ];
    assert_eq!(asked(&path, &read(&image)).await.0, 401);
    assert_eq!(asked(&path, &read(&image[..1])).await.0, 200);
    let rebound = [("host", "evil.example:8080")];
    assert_eq!(asked(&path, &read(&rebound)).await.0, 401);
    task.abort();
}

/// The request of the command line, `http://localhost/...` with `Host: localhost` and no header
/// of a browser, keeps the operator: a change of the settings with no credential applies, as
/// `tadoru config apply` and `tadoru config edit` need. Break: return false from
/// `kernels_word_counts`, or refuse a target in absolute form.
#[tokio::test]
async fn the_command_line_keeps_the_operator() {
    let (dir, state, manager, _token) = crate::testing::served();
    let before = manager.generations().current().unwrap();
    let (path, task) = serving(dir.path(), "api.sock", super::router(state, Door::Socket));
    let command = [
        ("host", "localhost"),
        ("accept", "text/plain"),
        ("content-type", "application/json"),
    ];
    let target = "http://localhost/api/server";
    let (status, answer) = asked(&path, &written("GET", target, &command[..2], "")).await;
    assert_eq!(status, 200, "{answer}");
    let change = written("PATCH", target, &command, r#"{"max_retries":4}"#);
    let (status, answer) = asked(&path, &change).await;
    assert_eq!(status, 200, "{answer}");
    task.abort();
    assert_ne!(
        manager.generations().current().unwrap(),
        before,
        "the change of the command line did not apply"
    );
}

/// A session cookie with its forgery token still changes the settings with `Origin` and the
/// headers of a fetch, as the console sends through a bridge, and the same without the forgery
/// token is 403. Break: refuse every request with `Origin` on the socket, whatever its credential.
#[tokio::test]
async fn the_console_with_its_session_keeps_working_through_a_bridge() {
    let (dir, state, _manager, _token) = crate::testing::served();
    let cookie = session(&state);
    let (path, task) = serving(dir.path(), "api.sock", super::router(state, Door::Socket));
    let console = [
        ("host", "localhost:5173"),
        ("origin", "http://localhost:5173"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "cors"),
        ("content-type", "application/json"),
        ("cookie", cookie.as_str()),
        ("x-csrf-token", "the-forgery-token"),
    ];
    let change =
        |headers: &[(&str, &str)]| written("PATCH", "/api/server", headers, r#"{"max_retries":5}"#);
    let (status, answer) = asked(&path, &change(&console)).await;
    assert_eq!(status, 200, "{answer}");
    let (status, answer) = asked(&path, &change(&console[..6])).await;
    assert_eq!(status, 403, "{answer}");
    let read = written("GET", "/api/server", &console[..6], "");
    let (status, answer) = asked(&path, &read).await;
    assert_eq!(status, 200, "{answer}");
    task.abort();
}
