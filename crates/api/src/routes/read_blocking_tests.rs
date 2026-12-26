//! `GET /api/blocking`: the file as JSON and as text, an absent and a damaged file, and who may
//! read it.

use std::path::PathBuf;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;
use tadoru_core::Role;
use tower::ServiceExt as _;

/// The file the tests write, with a comment that only the text answer keeps.
const FILE: &str = "# the lists of the house\n\
mode = \"nxdomain\"\n\
\n\
[[source]]\n\
id = \"ours\"\n\
url = \"https://lists.example.net/ours.txt\"\n\
\n\
[[block]]\n\
name = \"ads.example.com\"\n\
note = \"the banner\"\n\
\n\
[[regex]]\n\
pattern = \"^track\\\\.\"\n";

struct Answer {
    status: StatusCode,
    kind: Option<String>,
    tag: Option<String>,
    body: String,
}

impl Answer {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

async fn call(router: &axum::Router, request: Request<Body>) -> Answer {
    let response = router.clone().oneshot(request).await.unwrap();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    };
    let (status, kind, tag) = (response.status(), header("content-type"), header("etag"));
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

/// A read of `/api/blocking`, with these headers, from the socket's own uid where `local` is set.
fn read(method: &str, headers: &[(&str, &str)], local: bool) -> Request<Body> {
    let mut request = Request::builder().method(method).uri("/api/blocking");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::empty()).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    request
}

const TEXT: (&str, &str) = ("accept", "text/plain");

fn running(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

fn submit(manager: &config::ConfigManager, id: &str, payload: config::Payload) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(id).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            UnixSeconds::new(200),
        )
        .unwrap();
}

fn replaced(manager: &config::ConfigManager, text: &str) {
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from("blocking.toml"),
        content: text.to_owned(),
    };
    submit(manager, "write-blocking", payload);
}

/// The JSON is the file as it runs, every setting filled; the text is the file's own bytes with its
/// comment. Both carry the tag of the running revision.
#[tokio::test]
async fn the_blocking_read_answers_what_runs_as_json_and_as_text() {
    let (_dir, state, manager, token) = crate::testing::served();
    replaced(&manager, FILE);
    let router = crate::testing::router(state, crate::Door::Api);
    let bearer = format!("Bearer {token}");
    let tag = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));

    let answer = call(&router, read("GET", &[("authorization", &bearer)], false)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.kind.as_deref(), Some("application/json"));
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
    let read_back = answer.json();
    assert_eq!(read_back["mode"], "nxdomain");
    assert_eq!(
        read_back["refresh_hours"], 24,
        "a key left out reads as what runs"
    );
    assert_eq!(read_back["block_v4"], serde_json::Value::Null);
    assert_eq!(read_back["source"][0]["id"], "ours");
    assert_eq!(
        read_back["source"][0]["url"],
        "https://lists.example.net/ours.txt"
    );
    assert_eq!(
        read_back["block"],
        json!([{"name": "ads.example.com", "note": "the banner"}])
    );
    assert_eq!(read_back["allow"], json!([]));
    assert_eq!(read_back["regex"][0]["pattern"], "^track\\.");

    let answer = call(
        &router,
        read("GET", &[("authorization", &bearer), TEXT], false),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.kind.as_deref(), Some("text/plain; charset=utf-8"));
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
    assert_eq!(answer.body, FILE);

    // A change shows at once, with the tag of its revision.
    submit(
        &manager,
        "set-mode",
        config::Payload::Set {
            path: PathBuf::from("blocking.toml"),
            setting: String::from("mode"),
            value: String::from("\"nodata\""),
        },
    );
    let answer = call(&router, read("GET", &[("authorization", &bearer)], false)).await;
    assert_eq!(answer.json()["mode"], "nodata");
    let tag = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
}

/// A block source reads with `action` `null` and its `exceptions`, and an allow source with
/// `action` `allow` and `exceptions` `null`, as the description of the route says. The read sent
/// back as a `PATCH` of `source` changes nothing and spends no revision. Break: write `block` for a
/// block source, or `exceptions` for an allow source (the read sent back is refused).
#[tokio::test]
async fn the_blocking_read_names_the_action_of_each_source() {
    let (_dir, state, manager, _) = crate::testing::served();
    let file = "[[source]]\nid = \"ads\"\nurl = \"https://lists.example.net/ads.txt\"\n\
                exceptions = \"global\"\n\n\
                [[source]]\nid = \"fixes\"\nurl = \"https://lists.example.net/fixes.txt\"\n\
                action = \"allow\"\n";
    replaced(&manager, file);
    let router = crate::testing::router(state, crate::Door::Socket);

    let answer = call(&router, read("GET", &[], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let sources = answer.json()["source"].clone();
    assert_eq!(sources[0]["id"], "ads");
    assert_eq!(sources[0]["action"], serde_json::Value::Null);
    assert_eq!(sources[0]["exceptions"], "global");
    assert_eq!(sources[1]["id"], "fixes");
    assert_eq!(sources[1]["action"], "allow");
    assert_eq!(sources[1]["exceptions"], serde_json::Value::Null);

    let revision = running(&manager);
    let mut patch = Request::builder()
        .method("PATCH")
        .uri("/api/blocking")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "source": sources }).to_string()))
        .unwrap();
    patch.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let answer = call(&router, patch).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        running(&manager),
        revision,
        "a read sent back spent a revision"
    );
}

/// A generation without the file runs every default: the JSON is the defaults, the text is empty,
/// and both carry the tag.
#[tokio::test]
async fn the_blocking_read_of_an_absent_file_is_every_default() {
    let (_dir, state, manager, _) = crate::testing::served();
    let path = PathBuf::from("blocking.toml");
    if manager
        .file_of(Revision::new(running(&manager)), &path)
        .unwrap()
        .is_some()
    {
        submit(&manager, "gone", config::Payload::DeleteFile { path });
    }
    let router = crate::testing::router(state, crate::Door::Socket);
    let tag = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));

    let answer = call(&router, read("GET", &[], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
    let read_back = answer.json();
    assert_eq!(read_back["mode"], "zero");
    assert_eq!(read_back["private_relay"], "allow");
    assert_eq!(read_back["min_refresh_minutes"], 60);
    for list in ["source", "block", "allow", "regex", "bypass"] {
        assert_eq!(read_back[list], json!([]), "{list}");
    }

    let answer = call(&router, read("GET", &[TEXT], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body, "");
    assert_eq!(answer.tag.as_deref(), Some(tag.as_str()));
}

/// A copy of the file damaged on disk fails the text, which reads the disk, and not the JSON, which
/// is the value that runs. The read before the damage is the control.
#[tokio::test]
async fn a_damaged_blocking_file_fails_the_text_and_not_the_json() {
    let (_dir, state, manager, _) = crate::testing::served();
    replaced(&manager, FILE);
    let router = crate::testing::router(state, crate::Door::Socket);
    assert_eq!(
        call(&router, read("GET", &[TEXT], true)).await.status,
        StatusCode::OK
    );

    let copy = manager
        .generations()
        .directory(Revision::new(running(&manager)))
        .join("blocking.toml");
    let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&copy, permissions).unwrap();
    std::fs::write(&copy, "# damaged on disk\n").unwrap();

    let answer = call(&router, read("GET", &[TEXT], true)).await;
    assert_eq!(
        answer.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        answer.body
    );
    let problem = answer.json();
    assert_eq!(problem["type"], "/problems/storage", "{}", answer.body);
    let detail = problem["detail"].as_str().unwrap();
    assert!(detail.contains("blocking.toml of revision"), "{detail}");
    assert!(!detail.contains(&*copy.to_string_lossy()), "{detail}");

    let answer = call(&router, read("GET", &[], true)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.json()["mode"], "nxdomain");
}

/// The socket's own uid reads with no credential, a credential that arrives wins over it, and a
/// connection the socket did not admit, or another door, needs a credential. `HEAD` follows `GET`.
#[tokio::test]
async fn the_socket_proves_a_reader_of_blocking_and_a_credential_wins() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let socket = crate::testing::router(state.clone(), crate::Door::Socket);
    let viewer = format!("Bearer {viewer}");
    let wrong = ("authorization", "Bearer guess.wrong");

    assert_eq!(
        call(&socket, read("GET", &[], true)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        call(&socket, read("GET", &[TEXT], true)).await.status,
        StatusCode::OK
    );
    let head = call(&socket, read("HEAD", &[], true)).await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.tag.is_some());
    assert_eq!(head.body, "");
    // A credential that arrives is read, and one this server does not know is refused rather than
    // passed over for the kernel's word.
    assert_eq!(
        call(&socket, read("GET", &[wrong], true)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&socket, read("GET", &[("authorization", &viewer)], true))
            .await
            .status,
        StatusCode::OK
    );
    // A connection whose uid the socket did not admit carries no `Local`.
    assert_eq!(
        call(&socket, read("GET", &[], false)).await.status,
        StatusCode::UNAUTHORIZED
    );
    for door in [crate::Door::Api, crate::Door::Console] {
        let router = crate::testing::router(state.clone(), door);
        assert_eq!(
            call(&router, read("GET", &[], true)).await.status,
            StatusCode::UNAUTHORIZED,
            "{door:?}"
        );
        // A viewer reads both answers on every door.
        for headers in [
            &[("authorization", viewer.as_str())][..],
            &[("authorization", viewer.as_str()), TEXT],
        ] {
            assert_eq!(
                call(&router, read("GET", headers, false)).await.status,
                StatusCode::OK,
                "{door:?}"
            );
        }
    }
}
