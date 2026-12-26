//! The tests of `GET /api/blocking/export`, through the router of each door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;
use tower::ServiceExt as _;

use crate::list_upload::testing::revise;

/// A `blocking.toml` with every kind of entry: the export of each list holds its own names alone.
const HOUSE: &str = "mode = \"nxdomain\"\n\n\
[[source]]\nid = \"far-list\"\nurl = \"https://lists.example/far.txt\"\n\n\
[[block]]\nname = \"zz.example\"\n\n\
[[block]]\nname = \"ads.example\"\nnote = \"the banner\\nof the news site\"\n\n\
[[allow]]\nname = \"cdn.example\"\nnote = \"fonts\"\n\n\
[[allow]]\nname = \"api.example\"\n\n\
[[regex]]\npattern = \"^pattern-only\\\\.\"\n";

struct Answer {
    status: StatusCode,
    kind: Option<String>,
    tag: Option<String>,
    body: String,
}

async fn call(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = tokio::time::timeout(Duration::from_secs(30), router.clone().oneshot(request))
        .await
        .expect("an answer within 30 seconds")
        .unwrap();
    let headers = response.headers().clone();
    let header = |name: &str| {
        headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    };
    let (kind, tag) = (header("content-type"), header("etag"));
    drop(headers);
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    Answer {
        status,
        kind,
        tag,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

/// A `GET` of the export with `query`, with the token of the test where `token` is set.
fn export(query: &str, token: bool) -> Request<Body> {
    let mut request = Request::builder().uri(format!("/api/blocking/export{query}"));
    if token {
        request = request.header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    }
    request.body(Body::empty()).unwrap()
}

fn running(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// Each list exports its own names, sorted, each note as `# ` lines above its name, and nothing
/// else of the file: no name of the other list, no pattern, no source. A viewer reads it, as text,
/// with the tag of the revision. An edit of the config root that waits is not read.
#[tokio::test]
async fn each_list_exports_its_own_names_of_the_running_revision() {
    let (dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
    revise(&manager, "test:house", HOUSE, &[]);
    let revision = running(&manager);
    // A hand edit of the checkout that no revision holds yet.
    std::fs::write(
        dir.path().join("config").join("blocking.toml"),
        "[[block]]\nname = \"pending.example\"\n",
    )
    .unwrap();
    let router = crate::testing::router(state, crate::Door::Api);

    let block = call(&router, export("?list=block", true)).await;
    assert_eq!(block.status, StatusCode::OK, "{}", block.body);
    assert_eq!(
        block.body,
        "# the banner\n# of the news site\nads.example\nzz.example\n"
    );
    assert_eq!(block.kind.as_deref(), Some("text/plain; charset=utf-8"));
    assert!(
        block
            .tag
            .as_deref()
            .unwrap()
            .starts_with(&format!("\"{revision}.")),
        "{:?}",
        block.tag
    );

    let allow = call(&router, export("?list=allow", true)).await;
    assert_eq!(allow.status, StatusCode::OK);
    assert_eq!(allow.body, "api.example\n# fonts\ncdn.example\n");
    for text in [&block.body, &allow.body] {
        for absent in [
            "pattern-only",
            "far-list",
            "lists.example",
            "nxdomain",
            "pending",
        ] {
            assert!(!text.contains(absent), "{absent} in {text}");
        }
    }
}

/// An empty list is empty text, with its tag.
#[tokio::test]
async fn an_empty_list_is_empty_text() {
    let (_dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
    revise(&manager, "test:empty", "mode = \"nxdomain\"\n", &[]);
    let router = crate::testing::router(state, crate::Door::Api);
    let answer = call(&router, export("?list=allow", true)).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "");
    assert!(answer.tag.is_some());
}

/// The query: no `list`, a word it does not know, and another key are `400`. No credential is
/// `401`, and on the socket too: the kernel's word proves nobody for the export.
#[tokio::test]
async fn the_export_refuses_a_query_and_a_caller_it_does_not_take() {
    let (_dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
    revise(&manager, "test:house", HOUSE, &[]);
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    for query in ["", "?list=regex", "?list=block&into=block", "?into=block"] {
        let answer = call(&router, export(query, true)).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{query}: {}",
            answer.body
        );
    }
    let answer = call(&router, export("?list=block", false)).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    let socket = crate::testing::router(state, crate::Door::Socket);
    for uid in [998, 0] {
        let mut request = export("?list=block", false);
        request
            .extensions_mut()
            .insert(crate::Local { uid, pid: None });
        let answer = call(&socket, request).await;
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "{uid}: {}",
            answer.body
        );
    }
    let row = crate::guard::row(&axum::http::Method::GET, super::PATH).unwrap();
    assert!(
        !row.socket.counts(),
        "the row of the export takes no socket"
    );
    assert_eq!(
        row.needs,
        crate::guard::Needs::view(tadoru_core::rights::Section::Blocking)
    );
}

/// A revision that lands between the snapshot and the read of the tag: the text and the tag both
/// name the revision of the snapshot.
#[tokio::test]
async fn the_text_and_the_tag_name_one_revision() {
    let (_dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
    revise(&manager, "test:house", HOUSE, &[]);
    let before = running(&manager);
    let pause = super::hooks::pause(&state.config);
    let router = crate::testing::router(state, crate::Door::Api);
    let reading = tokio::spawn(async move { call(&router, export("?list=allow", true)).await });
    tokio::time::timeout(Duration::from_secs(30), pause.reached.notified())
        .await
        .unwrap();
    revise(
        &manager,
        "test:later",
        "[[allow]]\nname = \"later.example\"\n",
        &[],
    );
    assert_eq!(running(&manager), before + 1);
    pause.resume.notify_one();
    let answer = reading.await.unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "api.example\n# fonts\ncdn.example\n");
    assert!(
        answer
            .tag
            .as_deref()
            .unwrap()
            .starts_with(&format!("\"{before}.")),
        "{:?}",
        answer.tag
    );
}
