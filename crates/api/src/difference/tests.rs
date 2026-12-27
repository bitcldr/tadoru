//! The tests of `GET /api/revisions/{revision}/difference`: the difference agrees with what a
//! rollback does, for each kind of row; it reads only the files of settings that differ; and it
//! keeps to its pages and its budget.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;
use tadoru_core::UnixSeconds;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use config::{Command, CommandId, ConfigManager, Payload};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::*;

/// A served state, its router at the socket, and its manager.
fn served() -> (tempfile::TempDir, ApiState, Router, Arc<ConfigManager>) {
    let (dir, state, manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    (dir, state, router, manager)
}

/// Apply `payload` as the command `name`, at a time after every earlier one.
fn submit(manager: &ConfigManager, name: &str, payload: Payload) -> u64 {
    static NOW: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1000);
    let now = NOW.fetch_add(10, std::sync::atomic::Ordering::Relaxed);
    let command = Command {
        id: CommandId::new(name).unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    (manager
        .submit(command, UnixSeconds::new(now))
        .unwrap()
        .revision)
        .value()
}

fn replace(path: &str, content: &str) -> Payload {
    Payload::ReplaceFile {
        path: path.into(),
        content: content.into(),
    }
}

fn create(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: path.into(),
        content: content.into(),
    }
}

fn delete(path: &str) -> Payload {
    Payload::DeleteFile { path: path.into() }
}

/// The `zone.toml` of zone `id`, with `extra` after its keys.
fn meta(id: &str, extra: &str) -> String {
    format!("name = \"{id}.test\"\nkind = \"primary\"\n{extra}")
}

/// The `records.zone` of zone `id`, at `serial`.
fn records(id: &str, serial: u32) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.{id}.test. admin.{id}.test. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns\nns IN A 192.0.2.1\n"
    )
}

/// The two files of a new zone `id`.
fn zone(id: &str) -> Vec<Payload> {
    vec![
        create(&format!("zones/{id}/zone.toml"), &meta(id, "")),
        create(&format!("zones/{id}/records.zone"), &records(id, 1)),
    ]
}

/// The status, the content type and the body of one request.
async fn call(router: &Router, request: Request<Body>) -> (StatusCode, String, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let kind = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_string())
        .unwrap_or_default();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 26)
        .await
        .unwrap();
    (status, kind, String::from_utf8_lossy(&bytes).into_owned())
}

/// A request that carries the token of the test server.
fn signed() -> axum::http::request::Builder {
    Request::builder().header("authorization", format!("Bearer {}", crate::testing::TOKEN))
}

fn get(uri: &str) -> Request<Body> {
    signed().uri(uri).body(Body::empty()).unwrap()
}

/// The difference of `revision`, with `query`, as JSON, where it answers 200.
async fn difference_of(router: &Router, revision: u64, query: &str) -> Value {
    let uri = format!("/api/revisions/{revision}/difference{query}");
    let (status, kind, body) = call(router, get(&uri)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(kind, "application/json");
    // The answer reads as the type of the document too.
    let _: Difference = serde_json::from_str(&body).unwrap();
    serde_json::from_str(&body).unwrap()
}

/// A rollback to `revision`, with `tag` in `If-Match` where there is one.
async fn rollback(router: &Router, revision: u64, tag: Option<&str>) -> (StatusCode, String) {
    let mut request = signed()
        .method("POST")
        .uri(format!("/api/revisions/{revision}/rollback"));
    if let Some(tag) = tag {
        request = request.header("if-match", tag);
    }
    let (status, _, body) = call(router, request.body(Body::empty()).unwrap()).await;
    (status, body)
}

/// The paths of the files of an answer, in its order.
fn paths(answer: &Value) -> Vec<String> {
    answer["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["file"].as_str().unwrap().to_string())
        .collect()
}

/// A manager whose revision 2 sets `max_retries` to 2 and holds zone `a`, and whose revision 3
/// sets it to 4 with `rebind_allow`, deletes zone `a` and holds zone `b`.
fn three_revisions(manager: &ConfigManager) {
    let mut second = vec![replace("server.toml", "max_retries = 2\n")];
    second.extend(zone("a"));
    assert_eq!(submit(manager, "second", Payload::Batch(second)), 2);
    let mut third = vec![
        replace(
            "server.toml",
            "max_retries = 4\nrebind_allow = [\"nas.example.com\"]\n",
        ),
        delete("zones/a/zone.toml"),
        delete("zones/a/records.zone"),
    ];
    third.extend(zone("b"));
    assert_eq!(submit(manager, "third", Payload::Batch(third)), 3);
}

/// The difference names each file, each setting and both values, and a rollback with its `tag`
/// then does what it said: `GET /api/server` gives each `restored` value, and the zone files come
/// and go as `added` and `removed` said. The same tag after that answers 409.
#[tokio::test]
async fn the_difference_is_what_the_rollback_does() {
    let (_dir, _state, router, manager) = served();
    three_revisions(&manager);

    let answer = difference_of(&router, 2, "").await;
    assert_eq!(
        (&answer["revision"], &answer["running"]),
        (&json!(2), &json!(3))
    );
    assert_eq!(answer.get("next"), None, "{answer}");
    assert_eq!(
        answer["files"],
        json!([
            {"file": "server.toml", "change": "replaced", "settings": [
                {"setting": "max_retries", "running": 4, "restored": 2},
                {"setting": "rebind_allow", "running": ["nas.example.com"]},
            ]},
            {"file": "zones/a/records.zone", "change": "added"},
            {"file": "zones/a/zone.toml", "change": "added", "settings": [
                {"setting": "kind", "restored": "primary"},
                {"setting": "name", "restored": "a.test"},
            ]},
            {"file": "zones/b/records.zone", "change": "removed"},
            {"file": "zones/b/zone.toml", "change": "removed", "settings": [
                {"setting": "kind", "running": "primary"},
                {"setting": "name", "running": "b.test"},
            ]},
        ])
    );
    // The tag is the one that a read of the running revision carries.
    let response = router.clone().oneshot(get("/api/server")).await.unwrap();
    let etag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(answer["tag"], json!(etag));

    // A change that lands after the preview makes its tag stale, so the rollback is refused.
    let stale = answer["tag"].as_str().unwrap().to_string();
    let comment = "# a comment\nmax_retries = 4\nrebind_allow = [\"nas.example.com\"]\n";
    submit(&manager, "between", replace("server.toml", comment));
    let (status, body) = rollback(&router, 2, Some(&stale)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let again = difference_of(&router, 2, "").await;
    assert_eq!(
        again["files"], answer["files"],
        "a comment changes no setting"
    );
    let (status, body) = rollback(&router, 2, Some(again["tag"].as_str().unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, _, body) = call(&router, get("/api/server")).await;
    let server: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(server["max_retries"], json!(2));
    assert_ne!(
        server["rebind_allow"],
        json!(["nas.example.com"]),
        "{server}"
    );
    let current = manager.generations().current().unwrap().unwrap();
    let files: BTreeSet<PathBuf> = manager.files_of(current).unwrap().into_keys().collect();
    assert!(files.contains(Path::new("zones/a/zone.toml")), "{files:?}");
    assert!(!files.contains(Path::new("zones/b/zone.toml")), "{files:?}");
}

/// The preview of a rollback shows of `sign-in.toml` what the audit keeps, to an admin too, and nothing of a
/// file that its check refuses. Break: the values of the two texts, as for each other file.
#[tokio::test]
async fn the_difference_shows_no_secret_of_the_sign_in_file() {
    let (_dir, _state, router, manager) = served();
    let file = |name: &str, host: &str| {
        format!(
            "[oidc]\nname = \"hunter2-{name}\"\nissuer = \"https://{host}\"\n\
             client_id = \"hunter2-{name}\"\n"
        )
    };
    let first = file("one", "login.example.com/hunter2");
    let old = submit(&manager, "first", replace("sign-in.toml", &first));
    submit(
        &manager,
        "second",
        replace("sign-in.toml", &file("two", "login.example.net")),
    );
    let answer = difference_of(&router, old, "").await;
    assert!(!answer.to_string().contains("hunter2"), "{answer}");
    let words = "a value that is not shown";
    assert_eq!(
        answer["files"],
        json!([{"file": "sign-in.toml", "change": "replaced", "settings": [
            {"setting": "oidc.client_id", "running": words, "restored": words},
            {
                "setting": "oidc.issuer",
                "running": "https://login.example.net",
                "restored": words,
            },
            {"setting": "oidc.name", "running": words, "restored": words},
        ]}])
    );
}

/// Each row that a rollback refuses, the difference refuses too: a revision whose row says
/// `failed` with the same 422, one with no row and one whose directory is gone with 404. The
/// running revision gives no files, and a path that is not a number is a 400.
#[tokio::test]
async fn each_row_that_a_rollback_refuses_the_difference_refuses() {
    let (dir, _state, router, manager) = served();
    three_revisions(&manager);
    refuse(&manager);
    let failed = manager
        .revisions(None, 1)
        .unwrap()
        .remove(0)
        .revision
        .unwrap();

    let running = difference_of(&router, 3, "").await;
    assert_eq!(running["files"], json!([]), "{running}");
    let (status, _) = rollback(&router, 3, None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let uri = format!("/api/revisions/{failed}/difference");
    let (status, kind, body) = call(&router, get(&uri)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(kind, "application/problem+json");
    let preview: Value = serde_json::from_str(&body).unwrap();
    let (status, body) = rollback(&router, failed.value(), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let refusal: Value = serde_json::from_str(&body).unwrap();
    for field in ["type", "title", "status", "detail", "file", "setting"] {
        assert_eq!(
            preview[field], refusal[field],
            "{field}: {preview} {refusal}"
        );
    }
    assert_eq!(
        preview["detail"],
        json!(format!(
            "revision {failed} failed, so a rollback cannot reach it"
        ))
    );
    // Relative to the state root, so a reader never learns where it is.
    assert_eq!(preview["file"], json!(format!("generations/{failed}")));
    let root = dir.path().to_str().unwrap();
    assert!(!body.contains(root), "{body}");

    let (status, _, body) = call(&router, get("/api/revisions/99/difference")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(
        rollback(&router, 99, None).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Control: revision 1 reads before its directory goes.
    difference_of(&router, 1, "").await;
    std::fs::remove_dir_all(manager.generations().directory(Revision::new(1))).unwrap();
    let (status, _, body) = call(&router, get("/api/revisions/1/difference")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(body.contains("revision 1 is not kept"), "{body}");
    assert_eq!(
        rollback(&router, 1, None).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let (status, kind, _) = call(&router, get("/api/revisions/x/difference")).await;
    assert_eq!(
        (status, kind.as_str()),
        (StatusCode::BAD_REQUEST, "application/problem+json")
    );
}

/// What one revision changed, with `query`, as JSON, where it answers 200.
async fn changes_of(router: &Router, revision: u64, query: &str) -> Value {
    let uri = format!("/api/revisions/{revision}/changes{query}");
    let (status, kind, body) = call(router, get(&uri)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(kind, "application/json");
    let _: changes::MadeChange = serde_json::from_str(&body).unwrap();
    serde_json::from_str(&body).unwrap()
}

/// The changes of a revision have the value before it and the value after it, also for the
/// revision that runs. A refused revision in between never ran, so the revision before the next
/// one is the one that ran, and a page holds the files that it is asked for.
#[tokio::test]
async fn the_changes_of_a_revision_have_the_values_before_and_after() {
    let (_dir, _state, router, manager) = served();
    three_revisions(&manager);

    let third = json!([
        {"file": "server.toml", "change": "replaced", "settings": [
            {"setting": "max_retries", "before": 2, "after": 4},
            {"setting": "rebind_allow", "after": ["nas.example.com"]},
        ]},
        {"file": "zones/a/records.zone", "change": "removed"},
        {"file": "zones/a/zone.toml", "change": "removed", "settings": [
            {"setting": "kind", "before": "primary"},
            {"setting": "name", "before": "a.test"},
        ]},
        {"file": "zones/b/records.zone", "change": "added"},
        {"file": "zones/b/zone.toml", "change": "added", "settings": [
            {"setting": "kind", "after": "primary"},
            {"setting": "name", "after": "b.test"},
        ]},
    ]);
    let running = changes_of(&router, 3, "").await;
    assert_eq!(
        running,
        json!({"revision": 3, "before": 2, "files": third.clone()})
    );

    let page = changes_of(&router, 3, "?limit=1").await;
    assert_eq!(page["files"], json!([third[0]]));
    assert_eq!(page["next"], json!("server.toml"));
    let rest = changes_of(&router, 3, "?after=server.toml").await;
    assert_eq!(rest["files"].as_array().unwrap().len(), 4, "{rest}");
    assert_eq!(rest.get("next"), None);

    refuse(&manager);
    let next = submit(
        &manager,
        "next",
        replace(
            "server.toml",
            "max_retries = 5\nrebind_allow = [\"nas.example.com\"]\n",
        ),
    );
    assert_eq!(next, 5, "the refused change took a number");
    let after = changes_of(&router, 5, "").await;
    assert_eq!(
        after,
        json!({"revision": 5, "before": 3, "files": [
            {"file": "server.toml", "change": "replaced", "settings": [
                {"setting": "max_retries", "before": 4, "after": 5},
            ]},
        ]})
    );
    // The revision that does not run any more reads the same.
    assert_eq!(changes_of(&router, 3, "").await, running);
}

/// Submit a change that the server refuses.
fn refuse(manager: &ConfigManager) {
    let refused = manager.submit(
        Command {
            id: CommandId::new("refused").unwrap(),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: replace("server.toml", "max_retries = 900\n"),
        },
        UnixSeconds::new(5000),
    );
    assert!(refused.is_err(), "{refused:?}");
}

/// A revision with no values to show answers 404: one with no row, one that was refused, the
/// first of all, and one whose configuration, or the one before it, is gone.
#[tokio::test]
async fn a_revision_with_no_kept_pair_has_no_changes() {
    let (_dir, _state, router, manager) = served();
    three_revisions(&manager);
    refuse(&manager);
    let not_kept = async |revision: u64, says: &str| {
        let uri = format!("/api/revisions/{revision}/changes");
        let (status, kind, body) = call(&router, get(&uri)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{revision}: {body}");
        assert_eq!(kind, "application/problem+json");
        assert!(body.contains(says), "{revision}: {body}");
    };
    not_kept(99, "revision 99 is not kept").await;
    not_kept(4, "revision 4 is not kept").await;
    not_kept(1, "no revision before revision 1 is kept").await;
    // Control: revision 2 reads before the revision under it goes.
    changes_of(&router, 2, "").await;
    std::fs::remove_dir_all(manager.generations().directory(Revision::new(1))).unwrap();
    not_kept(2, "no revision before revision 2 is kept").await;
    not_kept(1, "revision 1 is not kept").await;

    let (status, _, _) = call(&router, get("/api/revisions/x/changes")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(&router, get("/api/revisions/3/changes?limit=0")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Each read of one page, as `(revision, path)`, from the real `file_of`.
type Reads = Rc<RefCell<Vec<(u64, PathBuf)>>>;

/// A text that counts the texts held at once, and the most it saw.
struct Held {
    text: Vec<u8>,
    now: Rc<Cell<usize>>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.text
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.now.set(self.now.get() - 1);
    }
}

/// What one page wrote, with what its reader saw.
struct Counted {
    page: Page,
    /// Each file that the page wrote into the body, read back.
    files: Vec<Value>,
    /// Each read, as `(revision, path)`.
    reads: Vec<(u64, PathBuf)>,
    /// The most texts held at once.
    most: usize,
}

/// One page of `target` against `running`, with a reader of `file_of` that counts the reads and
/// the most texts held at once.
fn counted_page(manager: &ConfigManager, running: u64, target: u64, budget: Budget) -> Counted {
    let pair = Pair {
        running,
        target,
        before: manager.recorded_digests(Revision::new(running)).unwrap(),
        after: manager.recorded_digests(Revision::new(target)).unwrap(),
    };
    let reads: Reads = Rc::default();
    let (now, most) = (Rc::new(Cell::new(0)), Cell::new(0));
    let mut body = Vec::new();
    let read = |revision: u64, path: &Path| {
        reads.borrow_mut().push((revision, path.to_path_buf()));
        now.set(now.get() + 1);
        most.set(most.get().max(now.get()));
        Ok(manager
            .file_of(Revision::new(revision), path)?
            .map(|text| Held {
                text,
                now: Rc::clone(&now),
            }))
    };
    let page = page(
        &pair,
        None,
        1000,
        budget,
        &mut body,
        read,
        FileDifference::of,
    )
    .ok()
    .expect("the page reads");
    let files = serde_json::from_slice(&[b"[", body.as_slice(), b"]"].concat()).unwrap();
    let reads = reads.borrow().clone();
    Counted {
        page,
        files,
        reads,
        most: most.get(),
    }
}

/// A revision that changed `server.toml` alone, beside a zone whose files are the same, reads
/// `server.toml` once on each side and nothing else. A `records.zone` that differs is in the page
/// with its change alone, and is not read.
#[test]
fn the_difference_reads_only_what_differs() {
    let (_dir, _state, _router, manager) = served();
    let mut second = vec![replace("server.toml", "max_retries = 2\n")];
    second.extend(zone("a"));
    submit(&manager, "second", Payload::Batch(second));
    submit(
        &manager,
        "third",
        replace("server.toml", "max_retries = 3\n"),
    );

    let Counted { files, reads, .. } = counted_page(&manager, 3, 2, BUDGET);
    assert_eq!(files.len(), 1);
    assert_eq!(
        reads,
        [
            (3, PathBuf::from("server.toml")),
            (2, PathBuf::from("server.toml"))
        ]
    );

    submit(
        &manager,
        "fourth",
        replace("zones/a/records.zone", &records("a", 2)),
    );
    let Counted { files, reads, .. } = counted_page(&manager, 4, 3, BUDGET);
    assert_eq!(reads, []);
    assert_eq!(
        files[0],
        json!({"file": "zones/a/records.zone", "change": "replaced"})
    );
}

/// 250 files that differ come in three pages of 100 by `next`, each file once, in the order of
/// the components of their paths: `zones/a/` before `zones/a-b/`, which text sorts the other way.
#[tokio::test]
async fn the_difference_pages_by_path() {
    let (_dir, _state, router, manager) = served();
    let mut ids: Vec<String> = (0..123).map(|i| format!("z{i:03}")).collect();
    ids.extend(["a-b".to_string(), "a".to_string()]);
    let files: Vec<Payload> = ids.iter().flat_map(|id| zone(id)).collect();
    assert_eq!(files.len(), 250);
    submit(&manager, "zones", Payload::Batch(files));

    let mut seen = Vec::new();
    let mut query = String::from("?limit=100");
    let mut lengths = Vec::new();
    loop {
        let answer = difference_of(&router, 1, &query).await;
        let page = paths(&answer);
        if let Some(last) = seen.last() {
            assert!(page[0] > *last, "a page starts after the one before");
        }
        lengths.push(page.len());
        seen.extend(page.iter().cloned());
        match answer.get("next") {
            Some(next) => {
                assert_eq!(next, &json!(page.last().unwrap()));
                query = format!("?limit=100&after={}", next.as_str().unwrap());
            }
            None => break,
        }
    }
    assert_eq!(lengths, [100, 100, 50]);
    let mut expected: Vec<PathBuf> = ids
        .iter()
        .flat_map(|id| {
            [
                PathBuf::from(format!("zones/{id}/records.zone")),
                PathBuf::from(format!("zones/{id}/zone.toml")),
            ]
        })
        .collect();
    expected.sort();
    let seen: Vec<PathBuf> = seen.iter().map(PathBuf::from).collect();
    assert_eq!(seen, expected);
    assert_eq!(seen[0], Path::new("zones/a/records.zone"));
    assert_eq!(seen[2], Path::new("zones/a-b/records.zone"));
}

/// Five files of settings that differ, each about 4 MiB on each side, come in two pages: the
/// first stops after the third file, past 16 MiB of text, and the second holds the last two. The
/// reader never holds more than the two texts of one file.
#[tokio::test]
async fn the_difference_keeps_to_its_budget() {
    let (_dir, _state, router, manager) = served();
    let size = usize::try_from(settings::MAX_FILE_BYTES).unwrap() - 200;
    let big = |id: &str, fill: char| {
        let head = meta(id, "# ");
        let mut text = head.clone();
        text.extend(std::iter::repeat_n(fill, size - head.len() - 1));
        text.push('\n');
        text
    };
    let ids = ["v", "w", "x", "y", "z"];
    let mut made = Vec::new();
    for id in ids {
        made.push(create(&format!("zones/{id}/zone.toml"), &big(id, 'a')));
        made.push(create(&format!("zones/{id}/records.zone"), &records(id, 1)));
    }
    submit(&manager, "big", Payload::Batch(made));
    let again = ids
        .iter()
        .map(|id| replace(&format!("zones/{id}/zone.toml"), &big(id, 'b')))
        .collect();
    submit(&manager, "bigger", Payload::Batch(again));

    let first = difference_of(&router, 2, "").await;
    assert_eq!(
        paths(&first),
        [
            "zones/v/zone.toml",
            "zones/w/zone.toml",
            "zones/x/zone.toml"
        ]
    );
    assert_eq!(first["files"][0]["settings"], json!([]), "a comment alone");
    assert_eq!(first["next"], json!("zones/x/zone.toml"));
    let second = difference_of(&router, 2, "?after=zones/x/zone.toml").await;
    assert_eq!(paths(&second), ["zones/y/zone.toml", "zones/z/zone.toml"]);
    assert_eq!(second.get("next"), None);

    let counted = counted_page(&manager, 3, 2, BUDGET);
    assert_eq!(
        (counted.files.len(), counted.reads.len(), counted.most),
        (3, 6, 2)
    );
}

/// A page stops after the file that takes its answer past the bound of the answer, though the text
/// that it read stays under its own, and names that file as `next`.
#[test]
fn the_answer_has_a_bound_of_its_own() {
    let (_dir, _state, _router, manager) = served();
    three_revisions(&manager);
    let answer_of_one = Budget {
        read: usize::MAX,
        answer: 1,
    };
    let counted = counted_page(&manager, 3, 2, answer_of_one);
    assert_eq!((counted.page.files, counted.files.len()), (1, 1));
    assert_eq!(counted.page.next.as_deref(), Some(Path::new("server.toml")));
    // Control: the bound of the route holds all five files.
    let counted = counted_page(&manager, 3, 2, BUDGET);
    assert_eq!((counted.files.len(), counted.page.next), (5, None));
}

/// `limit` of 0, past 1000 or not a number, and an `after` that is not a path in the config root,
/// each answer 400 with a problem document.
#[tokio::test]
async fn a_bad_page_is_a_problem() {
    let (_dir, _state, router, manager) = served();
    three_revisions(&manager);
    for query in [
        "?limit=0",
        "?limit=1001",
        "?limit=x",
        "?after=",
        "?after=/etc/passwd",
        "?after=../server.toml",
        "?after=zones/../server.toml",
        "?limit=1&limit=2",
    ] {
        let uri = format!("/api/revisions/2/difference{query}");
        let (status, kind, body) = call(&router, get(&uri)).await;
        assert_eq!(
            (status, kind.as_str()),
            (StatusCode::BAD_REQUEST, "application/problem+json"),
            "{query}: {body}"
        );
    }
    // Control: a good page of one.
    let answer = difference_of(&router, 2, "?limit=1&after=server.toml").await;
    assert_eq!(paths(&answer), ["zones/a/records.zone"]);
}

/// With both permits taken, a request waits the whole 5 seconds and answers 503
/// `busy-comparing`. A permit freed after 4 seconds of a wait gives the waiting request its 200.
#[tokio::test(start_paused = true)]
async fn a_third_comparison_waits_and_answers_busy() {
    let (_dir, state, router, manager) = served();
    three_revisions(&manager);
    let one = Arc::clone(&state.comparing).acquire_owned().await.unwrap();
    let _two = Arc::clone(&state.comparing).acquire_owned().await.unwrap();
    let started = tokio::time::Instant::now();
    let (status, _, body) = call(&router, get("/api/revisions/2/difference")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        started.elapsed() >= COMPARING_WAIT,
        "{:?}",
        started.elapsed()
    );
    let problem: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], json!("/problems/busy-comparing"));

    let started = tokio::time::Instant::now();
    let waiting = tokio::spawn({
        let router = router.clone();
        async move { call(&router, get("/api/revisions/2/difference")).await }
    });
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    drop(one);
    let (status, _, body) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_secs(4) && waited < COMPARING_WAIT,
        "{waited:?}"
    );
}

/// A settings file of the target or of the running revision that does not match its record
/// answers 500, naming the file and the revision and no path of the state root.
#[tokio::test]
async fn a_damaged_file_answers_500_with_its_name() {
    for (damaged, revision) in [("target", 2), ("running", 3)] {
        let (dir, _state, router, manager) = served();
        three_revisions(&manager);
        // Control: the comparison reads before the damage.
        difference_of(&router, 2, "").await;
        let file = manager
            .generations()
            .directory(Revision::new(revision))
            .join("server.toml");
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "max_retries = 9\n").unwrap();
        let (status, kind, body) = call(&router, get("/api/revisions/2/difference")).await;
        assert_eq!(
            (status, kind.as_str()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "application/problem+json"
            ),
            "{damaged}: {body}"
        );
        let problem: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], json!("/problems/storage"), "{body}");
        let detail = problem["detail"].as_str().unwrap();
        assert!(
            detail.starts_with(&format!("server.toml of revision {revision}: ")),
            "{damaged}: {detail}"
        );
        assert!(!body.contains(dir.path().to_str().unwrap()), "{body}");
    }
}

/// A read that fails after a prune deleted the target answers 404, and after a prune deleted the
/// running revision 503 `unavailable`. With both kept, the same failure is the 500 of damage.
#[test]
fn a_prune_between_the_listing_and_the_read_is_not_damage() {
    let (_dir, _state, _router, manager) = served();
    three_revisions(&manager);
    let pair = || Pair {
        running: 3,
        target: 2,
        before: manager.recorded_digests(Revision::new(3)).unwrap(),
        after: manager.recorded_digests(Revision::new(2)).unwrap(),
    };
    let failed = |revision| Unread {
        revision,
        path: PathBuf::from("server.toml"),
        error: CommandError::Invalid(settings::ConfigError::invalid(
            Path::new("server.toml"),
            "generation",
            "does not match what was recorded for it",
        )),
    };
    let status = |problem: Problem| problem.into_response().status();
    assert_eq!(
        status(after_a_failed_read(&manager, &pair(), failed(2))),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let pair_of_kept = pair();
    std::fs::remove_dir_all(manager.generations().directory(Revision::new(3))).unwrap();
    let problem = after_a_failed_read(&manager, &pair_of_kept, failed(3));
    let response = problem.into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    std::fs::remove_dir_all(manager.generations().directory(Revision::new(2))).unwrap();
    assert_eq!(
        status(after_a_failed_read(&manager, &pair_of_kept, failed(2))),
        StatusCode::NOT_FOUND
    );
}

/// A viewer reads the difference over the API door with a token, as any role reads the history.
#[tokio::test]
async fn a_viewer_reads_the_difference() {
    let (_dir, state, manager, token) = crate::testing::served_as(tadoru_core::Role::Viewer);
    three_revisions(&manager);
    let router = crate::testing::router(state, crate::Door::Api);
    let request = Request::builder()
        .uri("/api/revisions/2/difference")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let unsigned = Request::builder()
        .uri("/api/revisions/2/difference")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = call(&router, unsigned).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A revision that an older build recorded with `.notes`, a name that the walk of the config root
/// skips: the list says it is not restorable, the difference answers the rollback's 422, and the
/// rollback refuses it with the same words and the same file, under the state root, also where its
/// directory holds a file that the record does not name. Control: the revision before it stays
/// restorable. The switch of an older build needs debug assertions.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_revision_with_a_skipped_name_is_refused_alike_by_the_list_the_difference_and_the_rollback()
 {
    let (_dir, _state, router, manager) = served();
    let before = submit(&manager, "before", replace("server.toml", "# before\n"));
    config::older_build_for_tests(&manager, true);
    let legacy = submit(&manager, "legacy", create(".notes", "# a note\n"));
    config::older_build_for_tests(&manager, false);
    submit(&manager, "next", replace("server.toml", "# next\n"));

    let (status, _, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Value = serde_json::from_str(&body).unwrap();
    let restorable = |revision: u64| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|row| row["revision"] == revision)
            .map(|row| row["restorable"].clone())
    };
    assert_eq!(restorable(legacy), Some(json!(false)), "{rows}");
    assert_eq!(restorable(before), Some(json!(true)), "control: {rows}");

    let detail = format!(
        "has a name that starts with `.`, and the walk of the config root skips such a name. \
         Revision {legacy} was recorded with the file, so a rollback cannot put back all that it \
         held. Choose another revision"
    );
    let uri = format!("/api/revisions/{legacy}/difference");
    // Then with an ordinary file in its directory that the record does not name, which a rollback
    // refuses for a reason of its own: the reason of the name still comes first, in both.
    for damaged in [false, true] {
        if damaged {
            let extra = manager
                .generations()
                .directory(Revision::new(legacy))
                .join("extra.toml");
            std::fs::write(extra, "# extra\n").unwrap();
            // A change in between, so the rollback is a command of its own rather than a retry
            // that the first refusal answers.
            submit(&manager, "between", replace("server.toml", "# between\n"));
        }
        let (status, _, body) = call(&router, get(&uri)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let difference: Value = serde_json::from_str(&body).unwrap();
        let (status, body) = rollback(&router, legacy, None).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let refused: Value = serde_json::from_str(&body).unwrap();
        for answer in [&difference, &refused] {
            assert_eq!(
                answer["type"], "/problems/invalid-configuration",
                "{answer}"
            );
            assert_eq!(answer["detail"], detail.as_str(), "{damaged}: {answer}");
            assert_eq!(
                answer["file"],
                format!("generations/{legacy}/.notes"),
                "{answer}"
            );
            assert_eq!(answer["setting"], "generation", "{answer}");
        }
    }
}

#[path = "tests/xot.rs"]
mod xot;
