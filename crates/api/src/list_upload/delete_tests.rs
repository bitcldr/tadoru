//! The tests of `DELETE /api/blocking/sources/{id}/list`: [`deletion`] alone, and the route through
//! the router of the API door.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use config::Payload;
use tadoru_core::Role;

use super::deletion;
use crate::list_upload::route::hooks;
use crate::list_upload::testing::{
    Server, call, get, revise, server, server_as, server_holding, server_holding_under,
};

const TWO: &str = "ads.example.com\ntracker.example.net\n";

/// A source `id` that reads `path`.
fn source(id: &str, path: &str) -> String {
    format!("[[source]]\nid = \"{id}\"\npath = \"{path}\"\n")
}

/// A server whose source `id` reads `blocklists/<id>.txt`, which holds [`TWO`], and whose pass
/// of the timer read it.
async fn serving(id: &str) -> Server {
    let place = format!("blocklists/{id}.txt");
    let server = server(
        &format!("min_rules = 1\n{}", source(id, &place)),
        &[(&place, TWO)],
    );
    let named = blocklist::SourceId::new(id).unwrap();
    within(server.refresher.one(&named, None)).await;
    assert_eq!(rules_of(&server, id).await, Some(2));
    server
}

/// A `DELETE` of the list of source `id`, with the headers `extra`.
fn delete(id: &str, extra: &[(&str, &str)]) -> Request<Body> {
    let mut request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/blocking/sources/{id}/list"))
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    request.body(Body::empty()).unwrap()
}

fn current(server: &Server) -> u64 {
    (server.manager.generations().current().unwrap().unwrap()).value()
}

fn bytes_at(server: &Server, revision: u64, path: &str) -> Option<Vec<u8>> {
    server
        .manager
        .file_of(Revision::new(revision), Path::new(path))
        .unwrap()
}

/// The rules that serve for source `id`, as `GET /api/blocking/sources` gives them, or `None`
/// where the revision names no such source.
async fn rules_of(server: &Server, id: &str) -> Option<u64> {
    let (_, rows) = call(&server.router, get("/api/blocking/sources")).await;
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .map(|row| row["serving"]["rules"].as_u64().unwrap_or(0))
}

async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), wait)
        .await
        .expect("waited 30 seconds")
}

/// No field of `problem` names a root of the server.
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

/// The keyed command of the delete of the list of `id` with key `key`, for the caller of the test
/// token, as the route names it.
async fn keyed_command(server: &Server, id: &str, key: &str) -> String {
    let request = delete(id, &[("idempotency-key", key)]);
    let headers = request.headers().clone();
    let caller = crate::auth::writer(
        &server.state,
        &headers,
        crate::guard::Client(None, None, false),
        crate::guard::Needs::modify(tadoru_core::rights::Section::Blocking),
        crate::routes::now_seconds,
    )
    .await
    .unwrap();
    let identity = Payload::DeleteFile {
        path: PathBuf::from(format!("blocklists/{id}.txt")),
    };
    crate::routes::keyed_id(&headers, &identity, &caller)
        .unwrap()
        .unwrap()
        .to_string()
}

/// The plan of each row of the table of [`deletion`], against the snapshot of a running server.
#[tokio::test]
async fn each_case_of_the_table_plans_its_change_or_its_refusal() {
    let text = format!(
        "min_rules = 1\n{}{}{}{}",
        source("own", "blocklists/own.txt"),
        source("dot", "./blocklists/dot.txt"),
        source("missing", "blocklists/missing.txt"),
        source("far", "lists/far.txt"),
    ) + "[[source]]\nid = \"web\"\nurl = \"https://lists.example/w.txt\"\n"
        + &source("taker", "blocklists/shared.txt");
    let server = server(
        &text,
        &[
            ("blocklists/own.txt", TWO),
            ("blocklists/dot.txt", TWO),
            ("lists/far.txt", TWO),
            ("blocklists/shared.txt", TWO),
            ("blocklists/orphan.txt", TWO),
        ],
    );
    let snapshot = server.state.live.snapshot();
    let base = snapshot.revision;
    let held = server.manager.recorded_digests(base).unwrap();
    let plan = |id: &str| {
        deletion(
            &snapshot.blocking,
            &blocklist::SourceId::new(id).unwrap(),
            &held,
            base.value(),
        )
    };
    let file = |id: &str| Payload::DeleteFile {
        path: PathBuf::from(format!("blocklists/{id}.txt")),
    };
    let members = |payload: Payload| match payload {
        Payload::Batch(members) => members,
        other => panic!("a batch, and not {other:?}"),
    };
    let without = |members: &[Payload], id: &str| match members.last() {
        Some(Payload::Set { setting, value, .. }) => {
            assert_eq!(setting, "source");
            assert!(!value.contains(&format!("\"{id}\"")), "{value}");
            assert!(value.contains("\"taker\""), "{value}");
            assert!(value.contains("https://lists.example/w.txt"), "{value}");
        }
        other => panic!("the set of the sources, and not {other:?}"),
    };

    let own = members(plan("own").unwrap());
    assert_eq!(own.len(), 2, "{own:?}");
    assert_eq!(own[0], file("own"));
    without(&own, "own");
    // `./` is the same file.
    let dot = members(plan("dot").unwrap());
    assert_eq!(dot[0], file("dot"));
    without(&dot, "dot");
    // The source of a file that the revision does not hold goes alone.
    let missing = members(plan("missing").unwrap());
    assert_eq!(missing.len(), 1, "{missing:?}");
    without(&missing, "missing");
    // An orphan goes alone.
    assert_eq!(members(plan("orphan").unwrap()), vec![file("orphan")]);

    for (id, kind) in [
        ("far", "/problems/source-not-uploaded"),
        ("web", "/problems/source-not-uploaded"),
        ("shared", "/problems/list-shared"),
        ("nobody", "/problems/not-found"),
    ] {
        let refused = plan(id).unwrap_err();
        assert_eq!(refused.kind, kind, "{id}: {refused:?}");
    }
    let shared = plan("shared").unwrap_err();
    assert!(shared.detail.contains("source taker reads"), "{shared:?}");
    assert!(
        shared.detail.contains("a delete never removes"),
        "{shared:?}"
    );
    let web = plan("web").unwrap_err();
    assert!(web.detail.contains("a delete removes only"), "{web:?}");
    assert!(!web.detail.contains("w.txt"), "{web:?}");
}

/// The last source out is an `Unset` of `source`, and the file that lands keeps its other settings
/// and entries.
#[tokio::test]
async fn the_last_source_out_unsets_the_array_and_keeps_the_rest() {
    let text = "# the lists of the house\nmin_rules = 1\n\n[[block]]\nname = \"kept.example.com\"\n\n\
                [[source]]\nid = \"last\"\npath = \"blocklists/last.txt\"\n";
    let server = server(text, &[("blocklists/last.txt", TWO)]);
    let snapshot = server.state.live.snapshot();
    let held = server.manager.recorded_digests(snapshot.revision).unwrap();
    let planned = deletion(
        &snapshot.blocking,
        &blocklist::SourceId::new("last").unwrap(),
        &held,
        snapshot.revision.value(),
    )
    .unwrap();
    let Payload::Batch(members) = planned else {
        panic!("a batch");
    };
    assert_eq!(
        members[1],
        Payload::Unset {
            path: PathBuf::from("blocking.toml"),
            setting: String::from("source"),
        }
    );
    let (status, body) = call(&server.router, delete("last", &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let written =
        String::from_utf8(bytes_at(&server, current(&server), "blocking.toml").unwrap()).unwrap();
    assert!(!written.contains("[[source]]"), "{written}");
    assert!(!written.contains("source ="), "{written}");
    assert!(written.contains("# the lists of the house"), "{written}");
    assert!(written.contains("min_rules = 1"), "{written}");
    assert!(written.contains("kept.example.com"), "{written}");
}

/// A delete takes the file and the source in one revision, and the names stop serving. A rollback
/// to the revision before brings both back, and the names serve again.
#[tokio::test]
async fn a_delete_takes_both_in_one_revision_and_a_rollback_brings_both_back() {
    let server = serving("both").await;
    let before = current(&server);
    let (status, body) = call(&server.router, delete("both", &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = current(&server);
    assert_eq!(after, before + 1);
    assert_eq!(body["revision"], after, "{body}");
    assert!(
        body["command"].as_str().unwrap().starts_with("api:"),
        "{body}"
    );
    assert_eq!(bytes_at(&server, after, "blocklists/both.txt"), None);
    let text = String::from_utf8(bytes_at(&server, after, "blocking.toml").unwrap()).unwrap();
    assert!(!text.contains("both"), "{text}");
    assert_eq!(
        rules_of(&server, "both").await,
        None,
        "the names stop serving"
    );
    let (status, _) = call(&server.router, get("/api/blocking/sources/both/list")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let rollback = config::Command {
        id: config::CommandId::new("test:rollback").unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Rollback {
            to: Revision::new(before),
        },
    };
    server
        .manager
        .submit(rollback, UnixSeconds::new(400))
        .unwrap();
    assert_eq!(
        bytes_at(&server, current(&server), "blocklists/both.txt"),
        Some(TWO.as_bytes().to_vec())
    );
    let named = blocklist::SourceId::new("both").unwrap();
    within(server.refresher.one(&named, None)).await;
    assert_eq!(
        rules_of(&server, "both").await,
        Some(2),
        "the names serve again"
    );
    let (status, bytes) = call(&server.router, get("/api/blocking/sources/both/list")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, TWO);
}

/// A keyed repeat gets the first answer. After the id is uploaded again, the same key deletes
/// nothing more.
#[tokio::test]
async fn a_keyed_repeat_gets_the_first_answer_and_deletes_nothing_more() {
    let server = serving("again").await;
    let key = [("idempotency-key", "delete-again")];
    let (status, first) = call(&server.router, delete("again", &key)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let upload = Request::builder()
        .method("PUT")
        .uri("/api/blocking/sources/again/list")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::from(TWO))
        .unwrap();
    let (status, body) = call(&server.router, upload).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let uploaded = current(&server);
    let (status, again) = call(&server.router, delete("again", &key)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again, first);
    assert_eq!(current(&server), uploaded, "the repeat made no revision");
    assert!(bytes_at(&server, uploaded, "blocklists/again.txt").is_some());
    // Another `If-Match` does not change the command of the key.
    let tag = crate::entity_tag::tag_of_for_tests(&server.manager, uploaded);
    let mut with_tag = key.to_vec();
    with_tag.push(("if-match", &tag));
    let (status, tagged) = call(&server.router, delete("again", &with_tag)).await;
    assert_eq!(status, StatusCode::OK, "{tagged}");
    assert_eq!(tagged, first);
}

/// A file that a `PATCH` left when it took its source out goes alone: one revision, the file gone,
/// and `blocking.toml` as it was.
#[tokio::test]
async fn the_orphan_of_a_patch_goes_alone() {
    let server = serving("orphan").await;
    revise(&server.manager, "test:the-patch", "min_rules = 1\n", &[]);
    let base = current(&server);
    assert!(bytes_at(&server, base, "blocklists/orphan.txt").is_some());
    let settings = bytes_at(&server, base, "blocking.toml");
    let (status, body) = call(&server.router, delete("orphan", &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = current(&server);
    assert_eq!(after, base + 1);
    assert_eq!(bytes_at(&server, after, "blocklists/orphan.txt"), None);
    assert_eq!(bytes_at(&server, after, "blocking.toml"), settings);
}

/// A file that another source reads is `409 list-shared`, naming it, and nothing changes: the
/// revision, the bytes of the file, the sources. With a key, the retry keeps the refusal.
#[tokio::test]
async fn a_file_that_another_source_reads_is_refused_and_nothing_changes() {
    let server = server(
        &format!(
            "min_rules = 1\n{}",
            source("reader", "blocklists/taken.txt")
        ),
        &[("blocklists/taken.txt", TWO)],
    );
    let base = current(&server);
    let settings = bytes_at(&server, base, "blocking.toml");
    let key = [("idempotency-key", "delete-shared")];
    let (status, body) = call(&server.router, delete("taken", &key)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/list-shared", "{body}");
    assert_eq!(body["source"], "reader", "{body}");
    assert!(
        body["detail"].as_str().unwrap().contains("source reader"),
        "{body}"
    );
    assert_eq!(current(&server), base);
    assert_eq!(
        bytes_at(&server, base, "blocklists/taken.txt"),
        Some(TWO.as_bytes().to_vec())
    );
    assert_eq!(bytes_at(&server, base, "blocking.toml"), settings);
    let (status, again) = call(&server.router, delete("taken", &key)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
    assert!(again.get("source").is_none(), "{again}");
    // Words that the delete built itself, which name no path, stay on the repeat.
    assert!(
        again["detail"]
            .as_str()
            .unwrap()
            .contains("source reader reads"),
        "{again}"
    );
    assert_eq!(current(&server), base);
}

/// A source with a URL is `409 source-not-uploaded`, and an id with neither a source nor a file is
/// `404`, neither naming a root.
#[tokio::test]
async fn a_url_source_is_409_and_nothing_at_all_is_404() {
    let server = server(
        "min_rules = 1\n[[source]]\nid = \"web\"\nurl = \"https://lists.example/w.txt?k=1\"\n",
        &[],
    );
    let base = current(&server);
    let (status, body) = call(&server.router, delete("web", &[])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/source-not-uploaded", "{body}");
    assert!(!body.to_string().contains("k=1"), "{body}");
    let (status, body) = call(&server.router, delete("nobody", &[])).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("holds no file at blocklists/nobody.txt"),
        "{body}"
    );
    names_no_root(&server, &body);
    let (status, body) = call(&server.router, delete("Not_An_Id", &[])).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(current(&server), base);
}

/// A source that a group names: the check of the configuration refuses the delete with `422`
/// naming the group, and nothing changes. The answer names no root.
#[tokio::test]
async fn a_source_that_a_group_names_is_422_and_nothing_changes() {
    let server = server(
        &format!(
            "min_rules = 1\n{}",
            source("grouped", "blocklists/grouped.txt")
        ),
        &[
            ("blocklists/grouped.txt", TWO),
            (
                "clients.toml",
                "[[group]]\nname = \"kids\"\nsources = [\"grouped\"]\n",
            ),
        ],
    );
    let base = current(&server);
    let settings = bytes_at(&server, base, "blocking.toml");
    let (status, body) = call(&server.router, delete("grouped", &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["setting"], "group.kids.sources", "{body}");
    // The words of the check of the configuration are not quoted.
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("The setting of this answer names what refused it"),
        "{body}"
    );
    names_no_root(&server, &body);
    assert_eq!(current(&server), base);
    assert_eq!(
        bytes_at(&server, base, "blocklists/grouped.txt"),
        Some(TWO.as_bytes().to_vec())
    );
    assert_eq!(bytes_at(&server, base, "blocking.toml"), settings);
}

/// A viewer is `403`. A stale `If-Match` is `409`, and the tag that the read of the list gave is
/// taken.
#[tokio::test]
async fn a_viewer_is_403_and_if_match_holds_the_delete_to_its_revision() {
    let place = "blocklists/watched.txt";
    let viewer = server_as(
        Role::Viewer,
        &format!("min_rules = 1\n{}", source("watched", place)),
        &[(place, TWO)],
    );
    let (status, body) = call(&viewer.router, delete("watched", &[])).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let server = serving("tagged").await;
    let old = crate::entity_tag::tag_of_for_tests(&server.manager, current(&server));
    revise(
        &server.manager,
        "test:another",
        &format!(
            "refresh_hours = 12\nmin_rules = 1\n{}",
            source("tagged", "blocklists/tagged.txt")
        ),
        &[],
    );
    let base = current(&server);
    let (status, body) = call(&server.router, delete("tagged", &[("if-match", &old)])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/stale-revision", "{body}");
    assert_eq!(current(&server), base);
    let response = tower::ServiceExt::oneshot(
        server.router.clone(),
        get("/api/blocking/sources/tagged/list"),
    )
    .await
    .unwrap();
    let tag = response.headers()["etag"].to_str().unwrap().to_owned();
    drop(response);
    let (status, body) = call(&server.router, delete("tagged", &[("if-match", &tag)])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(current(&server) > base);
    assert_eq!(body["revision"], current(&server), "{body}");
}

/// A revision that lands between the read of the route and the write: `409` with the words of the
/// delete, and nothing is deleted. The route does not read again to delete against a configuration
/// that it did not check.
#[tokio::test]
async fn a_revision_that_moves_before_the_write_deletes_nothing() {
    let server = serving("moved-delete").await;
    let pause = hooks::pause_after_snapshot("moved-delete");
    let router = server.router.clone();
    let deleting = tokio::spawn(async move { call(&router, delete("moved-delete", &[])).await });
    within(pause.reached.notified()).await;
    revise(
        &server.manager,
        "test:between",
        &format!(
            "refresh_hours = 12\nmin_rules = 1\n{}",
            source("moved-delete", "blocklists/moved-delete.txt")
        ),
        &[],
    );
    let moved = current(&server);
    pause.resume.notify_one();
    let (status, body) = within(deleting).await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["type"], "/problems/stale-revision", "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("which the delete read"),
        "{body}"
    );
    assert_eq!(current(&server), moved);
    assert!(bytes_at(&server, moved, "blocklists/moved-delete.txt").is_some());
}

/// A write of the delete that panics, and a record of its refusal that panics: each answer names
/// the command and says that its outcome is not known, and none holds the text of the panic.
#[tokio::test]
async fn a_task_that_panics_names_the_command_and_not_its_text() {
    use crate::list_upload::write::hooks as write_hooks;
    let server = serving("panics").await;
    let identity = Payload::DeleteFile {
        path: PathBuf::from("blocklists/panics.txt"),
    };
    let unkeyed = config::command_id("api", &identity, Revision::new(current(&server))).to_string();
    write_hooks::on(
        write_hooks::Kind::Write,
        unkeyed.clone(),
        write_hooks::Act::Panic("delete-secret-5b1e"),
    );
    let (status, body) = call(&server.router, delete("panics", &[])).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["title"], "The delete did not finish", "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains(&unkeyed), "{detail}");
    assert!(detail.contains("its outcome is not known"), "{detail}");
    assert_eq!(body["command"], unkeyed, "{body}");
    assert!(!body.to_string().contains("delete-secret-5b1e"), "{body}");

    let refused = keyed_command(&server, "nothing-here", "panic-refusal").await;
    write_hooks::on(
        write_hooks::Kind::Write,
        refused.clone(),
        write_hooks::Act::Panic("refusal-secret-9c2d"),
    );
    let key = [("idempotency-key", "panic-refusal")];
    let (status, body) = call(&server.router, delete("nothing-here", &key)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains(&refused), "{detail}");
    assert_eq!(body["command"], refused, "{body}");
    assert!(!body.to_string().contains("refusal-secret-9c2d"), "{body}");
}

/// The checkout as a projection that failed leaves it after a delete: both files as they were
/// before, and the record of the projection naming both. A reconcile makes no command and no
/// revision, brings back no source, and takes the list file out of the checkout.
#[tokio::test]
async fn a_failed_projection_of_a_delete_brings_nothing_back() {
    let server = serving("projected").await;
    let before = current(&server);
    let old_settings = bytes_at(&server, before, "blocking.toml").unwrap();
    let (status, body) = call(&server.router, delete("projected", &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = current(&server);
    let checkout = server.manager.roots().config.path.clone();
    let list = checkout.join("blocklists/projected.txt");
    std::fs::write(&list, TWO).unwrap();
    std::fs::write(checkout.join("blocking.toml"), &old_settings).unwrap();
    let state = server.manager.roots().state.path.clone();
    let mut record = config::projected::Record::read(&state).usable().unwrap();
    record.set(Path::new("blocklists/projected.txt"), TWO.as_bytes());
    record.set(Path::new("blocking.toml"), &old_settings);
    record.write(&state).unwrap();

    reconciled_to(&server, after, &list).await;
}

/// The checkout as a projection that stopped after `blocking.toml` and before the list leaves it:
/// the new `blocking.toml`, the old list file, and the record naming that file. The same holds.
#[tokio::test]
async fn a_projection_that_stopped_before_the_list_brings_nothing_back() {
    let server = serving("half").await;
    let (status, body) = call(&server.router, delete("half", &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = current(&server);
    let checkout = server.manager.roots().config.path.clone();
    let list = checkout.join("blocklists/half.txt");
    std::fs::write(&list, TWO).unwrap();
    let state = server.manager.roots().state.path.clone();
    let mut record = config::projected::Record::read(&state).usable().unwrap();
    record.set(Path::new("blocklists/half.txt"), TWO.as_bytes());
    record.write(&state).unwrap();

    reconciled_to(&server, after, &list).await;
}

/// A reconcile of `server`: it makes no command and no revision past `after`, the source stays
/// gone, and the stale list file at `list` leaves the checkout.
async fn reconciled_to(server: &Server, after: u64, list: &Path) {
    let reconciler = config::watcher::Reconciler::new(std::sync::Arc::clone(&server.manager));
    let passed = tokio::task::spawn_blocking(move || {
        reconciler.reconcile(UnixSeconds::new(crate::routes::now_seconds()))
    });
    let reconciled = within(passed).await.unwrap().unwrap();
    assert!(reconciled.applied.is_empty(), "{reconciled:?}");
    assert!(reconciled.refused.is_empty(), "{reconciled:?}");
    assert_eq!(current(server), after, "no revision");
    let id = list.file_stem().unwrap().to_str().unwrap();
    assert_eq!(
        bytes_at(server, after, &format!("blocklists/{id}.txt")),
        None
    );
    assert_eq!(rules_of(server, id).await, None, "no source came back");
    assert!(!list.exists(), "the checkout lost the list file");
}

/// A refusal of the check of the server for a certificate file names `node.toml` under the config
/// root as its file, and its words can name any file. The answer, and the answer of its keyed
/// repeat, name neither the root nor the words: the file is `node.toml`, the setting is that of
/// the certificate file, and the words say that the log says why.
#[tokio::test]
async fn a_refusal_of_the_check_names_no_path_first_or_again() {
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let place = "blocklists/checked.txt";
    let server = server_holding(
        std::sync::Arc::clone(&hold),
        &format!("min_rules = 1\n{}", source("checked", place)),
        &[(place, TWO), ("server.toml", "max_retries = 7\n")],
    );
    let base = current(&server);
    hold.refusing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let key = [("idempotency-key", "delete-checked")];
    let (status, first) = call(&server.router, delete("checked", &key)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{first}");
    assert_eq!(first["file"], "node.toml", "{first}");
    assert_eq!(first["setting"], "tls_certificate_file", "{first}");
    assert!(
        first["detail"]
            .as_str()
            .unwrap()
            .contains("GET /api/revisions shows why"),
        "{first}"
    );
    assert!(!first.to_string().contains("does not read"), "{first}");
    names_no_root(&server, &first);
    let (status, again) = call(&server.router, delete("checked", &key)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
    assert!(!again.to_string().contains("does not read"), "{again}");
    names_no_root(&server, &again);
    assert_eq!(current(&server), base);
}

/// A refusal of the check of the server for a rule of the node names the config root as its file,
/// with roots written relative to the current directory, as `--data ./data` writes them. The
/// answer names the file and the setting `configuration`, with the words of a refused check, and
/// the keyed repeat says only that it was refused before. Neither names a root. Break: drop the
/// case of the root itself in `without_roots`, so a relative root stays in the answer.
#[tokio::test]
async fn a_refusal_of_a_rule_of_the_node_names_configuration_first_and_again() {
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let place = "blocklists/ruled.txt";
    let server = server_holding_under(
        std::sync::Arc::clone(&hold),
        &format!("min_rules = 1\n{}", source("ruled", place)),
        &[(place, TWO), ("server.toml", "max_retries = 8\n")],
        true,
    );
    assert!(server.manager.roots().config.path.is_relative());
    let base = current(&server);
    hold.refusing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let key = [("idempotency-key", "delete-ruled")];
    let (status, first) = call(&server.router, delete("ruled", &key)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{first}");
    assert_eq!(first["file"], "configuration", "{first}");
    assert_eq!(first["setting"], "configuration", "{first}");
    assert_eq!(first["detail"], super::CHECK_REFUSED, "{first}");
    names_no_root(&server, &first);
    let (status, again) = call(&server.router, delete("ruled", &key)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["type"], "/problems/already-refused", "{again}");
    assert_eq!(again["detail"], super::REFUSED_BEFORE, "{again}");
    assert!(!again.to_string().contains("points back"), "{again}");
    names_no_root(&server, &again);
    assert_eq!(current(&server), base);
}

/// A malformed `If-Match` is `400`, and nothing is recorded: on a delete that would land, and on one
/// that the route refuses. The same key with no such header goes on as if the first had not been
/// sent.
#[tokio::test]
async fn a_malformed_if_match_is_400_and_records_nothing() {
    let server = serving("malformed").await;
    for id in ["malformed", "nothing-there"] {
        let base = current(&server);
        let key = format!("malformed-{id}");
        let bad = [("idempotency-key", key.as_str()), ("if-match", "not a tag")];
        let (status, body) = call(&server.router, delete(id, &bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{id}: {body}");
        assert_eq!(current(&server), base, "{id}");
        let (status, body) = call(
            &server.router,
            delete(id, &[("idempotency-key", key.as_str())]),
        )
        .await;
        let wanted = match id {
            "malformed" => StatusCode::OK,
            _ => StatusCode::NOT_FOUND,
        };
        assert_eq!(status, wanted, "{id}: {body}");
    }
}

/// A keyed repeat never quotes words of the ledger that the delete did not build itself: rows of an
/// older build, or written under another root, whatever their shape, answer the safe words of a
/// repeat. Seeded rows: a refusal of the check under an old root, an old root that the current
/// config root prefixes and whose path has a space, a refusal with no file whose words name a path,
/// a refusal of a file whose reason names an absolute path, and the words that the ledger keeps
/// today, with the roots taken out and a path outside every root left in. Break: quote the ledger.
#[tokio::test]
async fn a_stored_refusal_of_the_applier_answers_only_safe_words_on_its_repeat() {
    let server = serving("old-row").await;
    let base = current(&server);
    let config = server.manager.roots().config.path.display().to_string();
    let rows = [
        String::from(
            "/srv/old-root/config, setting configuration: the certificate file \
             /etc/tadoru/cert.pem does not read",
        ),
        format!(
            "{config}/old install/config, setting configuration: node.toml: tls_certificate_file \
             names /srv/old install/state/cert.pem, which does not open"
        ),
        String::from(
            "node.toml: tls_certificate_file names /srv/old install/state/cert.pem, which does not open",
        ),
        String::from(
            "/srv/old-root/config/clients.toml, setting group.kids.sources: names /srv/old-root/x",
        ),
        String::from(
            "configuration, setting configuration: the certificate file /etc/tadoru/cert.pem does \
             not read",
        ),
        // Words of a check that hold a piece of the delete's own words.
        String::from(
            "configuration, setting configuration: the certificate file /api/private/cert, and a \
             delete never removes the list of another source.pem does not read",
        ),
    ];
    for (at, recorded) in rows.iter().enumerate() {
        let key = format!("old-row-{at}");
        let id = keyed_command(&server, "old-row", &key).await;
        let command = config::Command {
            id: config::CommandId::new(&id).unwrap(),
            origin: tadoru_core::ChangeOrigin::Api {
                user: String::from("tester"),
            },
            authority: tadoru_core::rights::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::DeleteFile {
                path: PathBuf::from("blocklists/old-row.txt"),
            },
        };
        server
            .manager
            .refuse_on(
                Some(&command),
                None,
                None,
                recorded,
                Revision::new(base),
                UnixSeconds::new(500),
            )
            .unwrap();
        let (status, body) = call(
            &server.router,
            delete("old-row", &[("idempotency-key", key.as_str())]),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["type"], "/problems/already-refused", "{body}");
        assert!(
            body["detail"]
                .as_str()
                .unwrap()
                .starts_with("a delete with this Idempotency-Key was refused before"),
            "{recorded}: {body}"
        );
        for path in ["/srv", "/etc", "/api/private", "certificate", "old install"] {
            assert!(!body.to_string().contains(path), "{recorded}: {body}");
        }
        names_no_root(&server, &body);
    }
    assert_eq!(current(&server), base);
}

/// The words that the delete built itself are known as whole words, with each field what the delete
/// puts there, and nothing else is: the words of `deletion` and of
/// `Unowned::problem` for each refusal pass, and words that hold a piece of them, or a field that
/// the delete never writes, do not. Break: match a piece of the words.
#[tokio::test]
async fn only_whole_words_of_the_delete_are_its_own() {
    let text = format!(
        "min_rules = 1\n{}{}[[source]]\nid = \"web\"\nurl = \"https://lists.example/w.txt\"\n",
        source("far", "lists/far.txt"),
        source("taker", "blocklists/shared.txt"),
    );
    let server = server(
        &text,
        &[("lists/far.txt", TWO), ("blocklists/shared.txt", TWO)],
    );
    let snapshot = server.state.live.snapshot();
    let base = snapshot.revision;
    let held = server.manager.recorded_digests(base).unwrap();
    let id = |name: &str| blocklist::SourceId::new(name).unwrap();
    for name in ["far", "web", "shared", "nobody"] {
        let refused = deletion(&snapshot.blocking, &id(name), &held, base.value()).unwrap_err();
        assert!(
            super::own_words(&refused.detail, &id(name)),
            "{name}: {}",
            refused.detail
        );
        assert!(!super::own_words(&refused.detail, &id("other")), "{name}");
    }
    for words in [
        "configuration, setting configuration: the certificate file /api/private/cert, and a delete \
         never removes the list of another source.pem does not read",
        "revision 4x names no source nobody and holds no file at blocklists/nobody.txt",
        "revision 4 names no source nobody and holds no file at blocklists/nobody.txt.",
        "source far reads /etc/far.txt, and a delete removes only the list of a source that reads \
         blocklists/far.txt. Remove the source with PATCH /api/blocking",
        "source far reads a list at https://h/x, and a delete removes only the list of a source \
         that reads blocklists/far.txt. Remove the source with PATCH /api/blocking",
        "source Not_An_Id reads blocklists/far.txt too, and a delete never removes the list of \
         another source. Change path of source Not_An_Id first",
    ] {
        let named = if words.contains("nobody") {
            "nobody"
        } else {
            "far"
        };
        assert!(!super::own_words(words, &id(named)), "{words}");
    }
}

/// The `200` of a delete names what waits for a restart in the revision that runs then, as the
/// answer of a save does: a save of `retention_days` before it, while the query log runs 30 days,
/// leaves `retention_days` waiting. Break: answer an empty list.
#[tokio::test]
async fn a_delete_names_what_waits_for_a_restart() {
    let server = serving("waits").await;
    let mut state = server.state.clone();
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
    let router = crate::testing::router(state, crate::Door::Api);
    let patch = Request::builder()
        .method("PATCH")
        .uri("/api/server")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"retention_days": 7}"#))
        .unwrap();
    let (status, body) = call(&router, patch).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["waits_for_restart"],
        serde_json::json!(["retention_days"]),
        "{body}"
    );
    let (status, body) = call(&router, delete("waits", &[])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["waits_for_restart"],
        serde_json::json!(["retention_days"]),
        "the delete: {body}"
    );
}
