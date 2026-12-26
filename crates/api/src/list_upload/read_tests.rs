//! The tests of `GET /api/blocking/sources/{id}/list`, through the router of the API door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::Duration;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tadoru_core::Role;
use tower::ServiceExt as _;

use super::hooks::{self, Step};
use crate::list_upload::testing::{Server, call, get, revise, server, server_as};

/// A source `id` that reads `path`.
fn reading(id: &str, path: &str) -> String {
    format!("min_rules = 1\n[[source]]\nid = \"{id}\"\npath = \"{path}\"\n")
}

/// A server whose source `id` reads `blocklists/<id>.txt`, which holds `text`.
fn serving(id: &str, text: &str) -> Server {
    let place = format!("blocklists/{id}.txt");
    server(&reading(id, &place), &[(&place, text)])
}

fn list(id: &str) -> String {
    format!("/api/blocking/sources/{id}/list")
}

fn current(server: &Server) -> u64 {
    (server.manager.generations().current().unwrap().unwrap()).value()
}

/// The status, the headers and the bytes of the answer of `request`.
async fn fetched(
    server: &Server,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let response = server.router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 32 << 20).await.unwrap();
    (parts.status, parts.headers, bytes.to_vec())
}

async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), wait)
        .await
        .expect("waited 30 seconds")
}

/// Wait on a blocking thread for a hold of the read to be reached, by 10 seconds.
async fn reached(heard: std::sync::mpsc::Receiver<()>) {
    let got = tokio::task::spawn_blocking(move || heard.recv_timeout(Duration::from_secs(10)));
    assert!(
        within(got).await.unwrap().is_ok(),
        "the read reached its hold"
    );
}

/// Run the runtime until `ready` holds, by 30 seconds.
async fn until(ready: impl Fn() -> bool) {
    within(async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// No field of `problem` names the config root or the state root.
fn names_no_root(server: &Server, problem: &serde_json::Value) {
    let text = problem.to_string();
    for root in [
        &server.manager.roots().config.path,
        &server.manager.roots().state.path,
        &server.manager.roots().runtime.path,
    ] {
        assert!(!text.contains(&root.display().to_string()), "{text}");
    }
    assert!(!text.contains("/tmp"), "{text}");
}

/// The list as the revision holds it, byte for byte, as UTF-8 text, with the tag of the revision
/// and `nosniff`. A list shaped like a page is the same bytes, and runs nothing.
#[tokio::test]
async fn an_uploaded_list_reads_byte_for_byte_as_text() {
    let text = "<html><script>alert(1)</script></html>\nads.example.com\r\n\u{e9}t\u{e9}\n";
    let server = serving("read-text", text);
    let (status, headers, bytes) = fetched(&server, get(&list("read-text"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, text.as_bytes());
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        headers[header::ETAG],
        crate::entity_tag::tag_of_for_tests(&server.manager, current(&server)).as_str()
    );
    assert!(headers.get(header::CONTENT_DISPOSITION).is_none());
}

/// A list that came through the upload route reads back as it went in.
#[tokio::test]
async fn the_text_of_an_upload_reads_back() {
    let server = server("min_rules = 1\n", &[]);
    let text = "ads.example.com\ntracker.example.net\n";
    let upload = Request::builder()
        .method("PUT")
        .uri(list("read-upload"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::from(text))
        .unwrap();
    let (status, body) = call(&server.router, upload).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, headers, bytes) = fetched(&server, get(&list("read-upload"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, text.as_bytes());
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
}

/// A file written by hand that is not UTF-8 reads byte for byte as bytes.
#[tokio::test]
async fn a_list_that_is_not_utf8_reads_byte_for_byte_as_bytes() {
    let server = server(&reading("read-bytes", "blocklists/read-bytes.txt"), &[]);
    let bytes: Vec<u8> = vec![0xff, 0xfe, b'a', b'.', b'e', b'x', b'\n', 0x80];
    let command = config::Command {
        id: config::CommandId::new("test:bytes").unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::CreateBytes {
            path: PathBuf::from("blocklists/read-bytes.txt"),
            content: bytes.clone(),
        },
    };
    server
        .manager
        .submit(command, UnixSeconds::new(300))
        .unwrap();
    let (status, headers, read) = fetched(&server, get(&list("read-bytes"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read, bytes);
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
}

/// A source with a URL has no list file: `409 no-list-file`, with the scheme and the host of the URL
/// alone.
#[tokio::test]
async fn a_source_with_a_url_is_409_no_list_file() {
    let server = server(
        "min_rules = 1\n[[source]]\nid = \"far\"\nurl = \"https://lists.example/secret/o.txt?token=abc\"\n",
        &[],
    );
    let (status, body) = call(&server.router, get(&list("far"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/no-list-file", "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("https://lists.example"), "{detail}");
    assert!(!detail.contains("secret"), "{detail}");
    assert!(!detail.contains("token"), "{detail}");
}

/// Each of the four cases with nothing to read is `404 not-found`, and the detail says which: an id
/// that no source can have, an id that the revision does not name, an orphan file that no source
/// reads, and a path that the revision does not hold.
#[tokio::test]
async fn nothing_to_read_is_404_with_the_reason() {
    let server = server(
        &reading("absent", "blocklists/absent.txt"),
        &[("blocklists/orphan.txt", "ads.example.com\n")],
    );
    for (id, says) in [
        ("Not_An_Id", "not an id a source can have"),
        ("nobody", "names no source nobody"),
        ("orphan", "names no source orphan"),
        ("absent", "holds no file at blocklists/absent.txt"),
    ] {
        let (status, body) = call(&server.router, get(&list(id))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{id}: {body}");
        assert_eq!(body["type"], "/problems/not-found", "{body}");
        let detail = body["detail"].as_str().unwrap();
        assert!(detail.contains(says), "{id}: {detail}");
        names_no_root(&server, &body);
    }
}

/// A path with `./` reads the file that the revision holds at the plain path.
#[tokio::test]
async fn a_path_with_a_dot_step_reads_its_file() {
    let server = server(
        &reading("dotted", "./blocklists/dotted.txt"),
        &[("blocklists/dotted.txt", "ads.example.com\n")],
    );
    let (status, _, bytes) = fetched(&server, get(&list("dotted"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"ads.example.com\n");
}

/// A hand edit of the checkout that no revision took yet does not read: the bytes are those of the
/// running revision.
#[tokio::test]
async fn an_edit_of_the_checkout_does_not_read_before_its_revision() {
    let server = serving("checked-out", "ads.example.com\n");
    let checkout = server
        .manager
        .roots()
        .config
        .path
        .join("blocklists/checked-out.txt");
    std::fs::write(&checkout, "edited.example.com\n").unwrap();
    let (status, _, bytes) = fetched(&server, get(&list("checked-out"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"ads.example.com\n");
}

/// A viewer reads the list, and no credential is `401`.
#[tokio::test]
async fn a_viewer_reads_and_no_credential_is_401() {
    let place = "blocklists/viewed.txt";
    let server = server_as(
        Role::Viewer,
        &reading("viewed", place),
        &[(place, "ads.example.com\n")],
    );
    let (status, _, bytes) = fetched(&server, get(&list("viewed"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"ads.example.com\n");
    let bare = Request::builder()
        .method("GET")
        .uri(list("viewed"))
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&server.router, bare).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A list of a little more than 1 MiB, which takes the place of the large bodies.
fn large() -> String {
    let line = "ads.example.com\n";
    line.repeat((1024 * 1024) / line.len() + 2)
}

/// The body of a list larger than 1 MiB holds the place of the large bodies until it is sent: while
/// the answer is not read, and not after its body was read, since the door copied the chunks it
/// took. An answer that is dropped unread gives the place back too.
#[tokio::test]
async fn the_body_of_a_large_list_holds_the_place_until_it_is_sent() {
    let text = large();
    let server = serving("held-bytes", &text);
    assert!(server.state.bodies.large_free());
    let response = server
        .router
        .clone()
        .oneshot(get(&list("held-bytes")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        text.len().to_string().as_str()
    );
    assert!(!server.state.bodies.large_free(), "the answer is not read");
    let bytes = axum::body::to_bytes(response.into_body(), 32 << 20)
        .await
        .unwrap();
    assert_eq!(bytes, text.as_bytes());
    assert!(server.state.bodies.large_free(), "the body was sent");

    let response = server
        .router
        .clone()
        .oneshot(get(&list("held-bytes")))
        .await
        .unwrap();
    assert!(!server.state.bodies.large_free());
    drop(response);
    assert!(server.state.bodies.large_free(), "the answer went unread");
}

/// A list of 1 MiB or less takes no place: it reads while the place of the large bodies is taken,
/// as by an upload.
#[tokio::test]
async fn a_small_list_reads_while_the_place_is_taken() {
    let server = serving("small-read", "ads.example.com\n");
    let taken = crate::guard::Charge::for_test(&server.state.bodies, 1).expect("the place");
    let (status, _, bytes) = within(fetched(&server, get(&list("small-read")))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"ads.example.com\n");
    drop(taken);
}

/// The body of a large list that nobody reads gives its bytes and its place back at its delivery
/// deadline, and a read after it ends with an error rather than with part of the file as a whole.
#[tokio::test]
async fn an_unread_body_gives_the_place_back_at_its_deadline() {
    let server = serving("late-body", &large());
    hooks::shorten_delivery("late-body", Duration::from_millis(300));
    let response = server
        .router
        .clone()
        .oneshot(get(&list("late-body")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!server.state.bodies.large_free(), "before the deadline");
    until(|| server.state.bodies.large_free()).await;
    let read = axum::body::to_bytes(response.into_body(), 32 << 20).await;
    assert!(read.is_err(), "the body ended with an error");
}

/// A read that nobody waits for any more keeps the place until its task ends. Meanwhile an upload,
/// which takes the place too, is `503 busy` after 1 second.
#[tokio::test]
async fn a_read_that_nobody_waits_for_keeps_the_place_until_its_task_ends() {
    let server = serving("left-read", &large());
    let (heard, release) = hooks::hold(Step::File, "left-read");
    let router = server.router.clone();
    let reading = tokio::spawn(async move { router.oneshot(get(&list("left-read"))).await });
    reached(heard).await;
    reading.abort();
    let _ = reading.await;
    assert!(!server.state.bodies.large_free(), "the task still reads");
    let upload = Request::builder()
        .method("PUT")
        .uri(list("left-upload"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::from("ads.example.com\n"))
        .unwrap();
    let (status, body) = within(call(&server.router, upload)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/busy", "{body}");
    release.send(()).unwrap();
    until(|| server.state.bodies.large_free()).await;
}

/// A read past its deadline is the `503 out-of-time` of the read, with its own words. Its task goes
/// on and keeps the place until it ends, which a release of its own lets it do.
#[tokio::test]
async fn a_read_past_its_deadline_is_its_own_503_and_keeps_the_place_until_it_ends() {
    let server = serving("slow-read", &large());
    hooks::shorten_read("slow-read", Duration::from_millis(500));
    let (heard, release) = hooks::hold(Step::Tag, "slow-read");
    let (status, body) = within(call(&server.router, get(&list("slow-read")))).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["type"], "/problems/out-of-time", "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("the read of the list file"), "{detail}");
    assert!(detail.contains("within 10 seconds"), "{detail}");
    reached(heard).await;
    assert!(
        !server.state.bodies.large_free(),
        "the task still holds the place"
    );
    release.send(()).unwrap();
    until(|| server.state.bodies.large_free()).await;
}

/// A revision that stops running, and whose files go, before its file is read: `409
/// stale-revision`. The same damage to the revision that runs is `500 storage`. Neither names a
/// root.
#[tokio::test]
async fn a_file_that_went_is_409_where_its_revision_moved_and_500_where_it_runs() {
    let server = serving("pruned", "ads.example.com\n");
    let named = current(&server);
    let generation = server.manager.generations().directory(Revision::new(named));
    let (heard, release) = hooks::hold(Step::File, "pruned");
    let router = server.router.clone();
    let asked = tokio::spawn(async move { call(&router, get(&list("pruned"))).await });
    reached(heard).await;
    revise(
        &server.manager,
        "test:after-the-snapshot",
        &format!(
            "refresh_hours = 12\n{}",
            reading("pruned", "blocklists/pruned.txt")
        ),
        &[],
    );
    std::fs::remove_file(generation.join("blocklists/pruned.txt")).unwrap();
    release.send(()).unwrap();
    let (status, body) = within(asked).await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/stale-revision", "{body}");
    names_no_root(&server, &body);

    let running = server
        .manager
        .generations()
        .directory(Revision::new(current(&server)));
    std::fs::remove_file(running.join("blocklists/pruned.txt")).unwrap();
    let (status, body) = call(&server.router, get(&list("pruned"))).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["type"], "/problems/storage", "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("blocklists/pruned.txt"),
        "{body}"
    );
    names_no_root(&server, &body);
}

/// A revision that lands between the read of the file and the read of its tag: the answer is the
/// bytes of the revision that the read named, with its tag, so the two agree.
#[tokio::test]
async fn a_revision_between_the_file_and_the_tag_keeps_the_tag_of_the_bytes() {
    let server = serving("between", "ads.example.com\n");
    let named = current(&server);
    let tag = crate::entity_tag::tag_of_for_tests(&server.manager, named);
    let (heard, release) = hooks::hold(Step::Tag, "between");
    let router = server.router.clone();
    let asked = tokio::spawn(async move {
        let response = router.oneshot(get(&list("between"))).await.unwrap();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (headers, bytes)
    });
    reached(heard).await;
    revise(
        &server.manager,
        "test:between",
        &reading("between", "blocklists/between.txt"),
        &[("blocklists/between.txt", "other.example.com\n")],
    );
    release.send(()).unwrap();
    let (headers, bytes) = within(asked).await.unwrap();
    assert_ne!(current(&server), named);
    assert_eq!(&bytes[..], b"ads.example.com\n");
    assert_eq!(headers[header::ETAG], tag.as_str());
}

/// The document names both types of the answer and its tag.
#[test]
fn the_document_names_both_types_and_the_tag() {
    let document =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let answer = &document["paths"]["/api/blocking/sources/{id}/list"]["get"]["responses"]["200"];
    assert!(
        answer["content"].get("text/plain; charset=utf-8").is_some(),
        "{answer}"
    );
    // A string of bytes, not an array of integers.
    assert_eq!(
        answer["content"]["application/octet-stream"]["schema"],
        serde_json::json!({"type": "string", "format": "binary"}),
        "{answer}"
    );
    assert!(answer["headers"].get("etag").is_some(), "{answer}");
}
