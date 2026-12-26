#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use crate::routes::*;
use axum::body::Body;
use tadoru_core::{Role, UnixSeconds};
use tower::ServiceExt as _;

use crate::routes::tests::{call, get, patch, patch_against, served, signed};

/// A rollback is a new revision with the old content.
#[tokio::test]
async fn a_rollback_restores_an_older_revision() {
    let (_dir, router, manager) = served();
    call(&router, patch(r#"{"max_retries":7}"#)).await;

    let request = signed()
        .method("POST")
        .uri("/api/revisions/1/rollback")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(revision, 3, "a rollback moved a number backwards");
    let text = String::from_utf8_lossy(
        &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
    )
    .into_owned();
    assert!(!text.contains("max_retries = 7"), "{text}");
}

/// The history says what was applied, what refused, and where each came from.
#[tokio::test]
async fn the_history_shows_what_happened() {
    let (_dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;

    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK);
    let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();

    assert!(
        history
            .iter()
            .any(|row| row["origin"] == "api" && row["state"] == "activated"),
        "{body}"
    );
    assert!(
        history
            .iter()
            .any(|row| row["state"] == "failed" && row["problem"].is_string()),
        "the refusal is not in the history: {body}"
    );
}

/// A first adoption that the build refused, and the next one that it took, are both in the
/// history: the refused one with its reason, and the one that runs as revision 2, with names of
/// their own.
#[tokio::test]
async fn the_history_holds_a_refused_adoption_and_the_one_after_it() {
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    hold.refuse_adoption
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_dir, state, manager, _, _writer) =
        crate::testing::served_holding(tadoru_core::Role::Admin, hold);
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK);
    let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let rows: Vec<(u64, &str, &str)> = history
        .iter()
        .map(|row| {
            (
                row["revision"].as_u64().unwrap(),
                row["state"].as_str().unwrap(),
                row["origin"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![(2, "activated", "filesystem"), (1, "failed", "filesystem")],
        "{body}"
    );
    assert!(
        history[1]["problem"]
            .as_str()
            .is_some_and(|problem| problem.contains("holds no console")),
        "{body}"
    );
    assert_ne!(history[0]["command"], history[1]["command"], "{body}");
}

/// The history lists the revisions however many changes of records came after them, because
/// it takes the rows with a revision before its limit. Review found the route filtering after
/// the limit, which a page of changes of records through the API would have emptied.
#[tokio::test]
async fn the_history_keeps_its_revisions_under_changes_of_records() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    for at in 0..250 {
        let id = tadoru_core::CommandId::new(format!("record-{at}")).unwrap();
        ledger
            .record_without_revision(
                &id,
                &api,
                &tadoru_core::Acting::server(),
                "add a record",
                &["example-test"],
                UnixSeconds::new(i64::MAX / 2 + at),
            )
            .unwrap();
    }
    drop(ledger);

    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(
        history
            .iter()
            .any(|row| row["origin"] == "api" && row["state"] == "activated"),
        "{body}"
    );
    assert!(history.iter().all(|row| row["revision"].is_u64()), "{body}");
}

/// The revisions of one page of the history, newest first, with the status of the answer.
async fn revisions_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
    let (status, body) = call(router, get(&format!("/api/revisions{query}"))).await;
    if status != StatusCode::OK {
        return (status, Vec::new());
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let revisions = rows.iter().map(|row| row["revision"].as_u64().unwrap());
    (status, revisions.collect())
}

/// The pages cover the list once: 450 revisions, refused ones among them, come in pages of
/// 200, 200 and 50 by `before`, each once and newest first, and then an empty page. A revision
/// that lands between two reads moves no row of the next page.
#[tokio::test]
async fn the_pages_cover_the_history_once() {
    let (dir, router, _) = served();
    let (_, first) = revisions_of(&router, "?limit=1000").await;
    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    let record = |name: String| {
        let id = tadoru_core::CommandId::new(name).unwrap();
        ledger
            .record(
                &id,
                &api,
                &tadoru_core::Acting::server(),
                "a change",
                UnixSeconds::new(100),
            )
            .unwrap();
        id
    };
    for at in first.len()..450 {
        let id = record(format!("change-{at}"));
        if at % 7 == 0 {
            let refused = tadoru_core::CommandState::Failed;
            ledger
                .set_state(&id, refused, Some("refused"), UnixSeconds::new(101))
                .unwrap();
        }
    }

    let (status, page) = revisions_of(&router, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.len(), 200, "the default is 200 rows");
    let mut seen = Vec::new();
    let mut before = None;
    let mut lengths = Vec::new();
    // Bounded, so a cursor that does not move fails here rather than looping.
    for _ in 0..10 {
        let query = before.map_or("?limit=200".to_owned(), |before: u64| {
            format!("?limit=200&before={before}")
        });
        let (status, page) = revisions_of(&router, &query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        if page.is_empty() {
            break;
        }
        lengths.push(page.len());
        before = page.last().copied();
        seen.extend(page);
    }
    assert_eq!(lengths, [200, 200, 50]);
    assert_eq!(seen, (1..=450).rev().collect::<Vec<u64>>());

    let (_, top) = revisions_of(&router, "?limit=200").await;
    record("one-more".to_owned());
    let next = format!("?limit=200&before={}", top.last().unwrap());
    let (_, next) = revisions_of(&router, &next).await;
    assert_eq!(
        next,
        (51..=250).rev().collect::<Vec<u64>>(),
        "a new row moved the page"
    );
    let (_, newest) = revisions_of(&router, "?limit=1").await;
    assert_eq!(newest, [451], "control: the new row is on the first page");
}

/// A page that does not read is a problem document, not the plain text 400 of the extractor.
/// Control: the bounds themselves read.
#[tokio::test]
async fn a_bad_page_of_the_history_is_a_problem() {
    let (_dir, router, _) = served();
    for query in [
        "?limit=0",
        "?limit=1001",
        "?limit=x",
        "?before=x",
        "?before=-1",
        "?limit=1&limit=2",
    ] {
        let response = router
            .clone()
            .oneshot(get(&format!("/api/revisions{query}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
        assert_eq!(kind, "application/problem+json", "{query}");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/bad-request", "{query}");
    }
    for query in [
        "?limit=1",
        "?limit=1000",
        "?before=0",
        "?before=18446744073709551615",
    ] {
        let (status, _) = revisions_of(&router, query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
    }
}

/// One row runs: after two applied revisions and a refused change, the newest applied one is
/// the one row with `running` true. A rollback with its tag in `If-Match` applies, and with
/// the tag of the revision before it answers 409.
#[tokio::test]
async fn one_row_of_the_history_runs() {
    let (_dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":4}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    let running: Vec<&serde_json::Value> =
        rows.iter().filter(|row| row["running"] == true).collect();
    assert_eq!(running.len(), 1, "{body}");
    assert_eq!(running[0]["revision"], 3, "{body}");
    let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
    assert_eq!(refused["running"], false, "{body}");
    assert!(rows.iter().all(|row| row["running"].is_boolean()), "{body}");
    let tag = |revision: u64| {
        let row = rows.iter().find(|row| row["revision"] == revision).unwrap();
        row["tag"].as_str().unwrap().to_owned()
    };
    let rollback = |tag: String| {
        signed()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .header("if-match", tag)
            .body(Body::empty())
            .unwrap()
    };
    let (status, body) = call(&router, rollback(tag(2))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = call(&router, rollback(tag(3))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// `running` follows the live revision, not the newest activated row: a newer row that says
/// `activated` while nothing published it, as a crash between the flip and the publish can
/// leave, is not the one that runs.
#[tokio::test]
async fn running_is_the_live_revision_and_not_the_newest_activated_row() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let id = tadoru_core::CommandId::new("unpublished".to_owned()).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    ledger
        .record(
            &id,
            &api,
            &tadoru_core::Acting::server(),
            "a change",
            UnixSeconds::new(100),
        )
        .unwrap();
    let activated = tadoru_core::CommandState::Activated;
    ledger
        .set_state(&id, activated, None, UnixSeconds::new(101))
        .unwrap();
    drop(ledger);
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(rows[0]["revision"], 3, "{body}");
    assert_eq!(rows[0]["state"], "activated", "{body}");
    assert_eq!(rows[0]["running"], false, "{body}");
    let running: Vec<&serde_json::Value> =
        rows.iter().filter(|row| row["running"] == true).collect();
    assert_eq!(running.len(), 1, "{body}");
    assert_eq!(running[0]["revision"], 2, "{body}");
}

/// Where the running row is not on the page, no row of the page says `running`.
#[tokio::test]
async fn a_page_without_the_running_row_has_none_running() {
    let (_dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let (status, body) = call(&router, get("/api/revisions?before=2")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(rows.len(), 1, "{body}");
    assert_eq!(rows[0]["running"], false, "{body}");
    let (_, body) = call(&router, get("/api/revisions?limit=1")).await;
    assert!(body.contains(r#""running":true"#), "control: {body}");
}

/// The rows of the newest page of the history, by revision.
async fn history_by_revision(
    router: &Router,
) -> std::collections::BTreeMap<u64, serde_json::Value> {
    let (status, body) = call(router, get("/api/revisions?limit=1000")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    rows.into_iter()
        .map(|row| (row["revision"].as_u64().unwrap(), row))
        .collect()
}

/// The revisions of `rows` whose `restorable` is true, newest first.
fn restorable_of(rows: &std::collections::BTreeMap<u64, serde_json::Value>) -> Vec<u64> {
    let restorable = rows.iter().filter(|(_, row)| row["restorable"] == true);
    restorable.map(|(revision, _)| *revision).rev().collect()
}

/// `restorable` follows the disk: after 12 applied revisions, the 10 below the running one read
/// true, and the running one and the older ones, whose directories the prune deleted, read
/// false. A directory deleted by hand reads false at the next read, and a rollback to it
/// answers 422. Control: the row below it, whose directory stays, reads true.
#[tokio::test]
async fn restorable_follows_the_kept_generations() {
    let (dir, router, _) = served();
    for at in 0..12 {
        let (status, body) = call(
            &router,
            patch(&format!(r#"{{"max_retries":{}}}"#, 7 + at % 2)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let rows = history_by_revision(&router).await;
    let running = *rows
        .iter()
        .find(|(_, row)| row["running"] == true)
        .unwrap()
        .0;
    assert!(running >= 13, "12 revisions and the first: {running}");
    assert!(rows.values().all(|row| row["restorable"].is_boolean()));
    let below: Vec<u64> = (running - 10..running).rev().collect();
    assert_eq!(restorable_of(&rows), below);

    let gone = running - 4;
    let directory = dir.path().join("state/generations").join(gone.to_string());
    std::fs::remove_dir_all(directory).unwrap();
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&gone]["restorable"], false);
    assert_eq!(rows[&(gone - 1)]["restorable"], true, "control");
    let rollback = signed()
        .method("POST")
        .uri(format!("/api/revisions/{gone}/rollback"))
        .header("if-match", rows[&running]["tag"].as_str().unwrap())
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, rollback).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains(&format!("generations/{gone}")), "{body}");
}

/// A kept directory replaced by a symbolic link to a copy of itself reads `restorable` false,
/// and a rollback to it answers 422: the rollback opens the directory as the server opens a
/// path, with `O_NOFOLLOW`, and does not read the copy that the link points at. The difference
/// of it answers 404, as for a revision that is not kept, and the revision that ran still runs.
/// Control: the row below it, a directory, reads true.
#[cfg(unix)]
#[tokio::test]
async fn a_kept_generation_that_is_a_link_is_not_restorable() {
    let (dir, router, _) = served();
    for retries in [3, 4, 5] {
        let (status, body) = call(&router, patch(&format!(r#"{{"max_retries":{retries}}}"#))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let rows = history_by_revision(&router).await;
    let running = *rows
        .iter()
        .find(|(_, row)| row["running"] == true)
        .unwrap()
        .0;
    let linked = running - 1;
    assert_eq!(rows[&linked]["restorable"], true, "before the link");
    let store = dir.path().join("state/generations");
    let directory = store.join(linked.to_string());
    let copy = dir.path().join("copy");
    std::fs::rename(&directory, &copy).unwrap();
    std::os::unix::fs::symlink(&copy, &directory).unwrap();

    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&linked]["restorable"], false, "{:?}", rows[&linked]);
    assert_eq!(rows[&(linked - 1)]["restorable"], true, "control");
    let difference = format!("/api/revisions/{linked}/difference");
    let (status, body) = call(&router, get(&difference)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let rollback = signed()
        .method("POST")
        .uri(format!("/api/revisions/{linked}/rollback"))
        .header("if-match", rows[&running]["tag"].as_str().unwrap())
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, rollback).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("symbolic link"),
        "{body}"
    );
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&running]["running"], true, "{:?}", rows[&running]);
    assert_eq!(
        rows.values().filter(|row| row["running"] == true).count(),
        1
    );
}

/// A listing of `generations/` that fails answers 500 `storage`, not a page where every row
/// reads `restorable` false. Control: the same read with the mode back answers 200.
#[cfg(unix)]
#[tokio::test]
async fn a_listing_of_the_kept_generations_that_fails_answers_500() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let store = dir.path().join("state/generations");
    let mode = std::fs::metadata(&store).unwrap().permissions();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&store).is_ok() {
        // Running as root. Nothing here can be asserted.
        std::fs::set_permissions(&store, mode).unwrap();
        return;
    }
    let response = router.clone().oneshot(get("/api/revisions")).await.unwrap();
    std::fs::set_permissions(&store, mode).unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem["type"], "/problems/storage", "{problem}");
    assert_eq!(
        problem["title"],
        "The kept configurations could not be listed"
    );
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
}

/// Each row names what it changed, a refused one too, by file and setting. A row whose ledger
/// holds nothing for it, as a row from before migration 16, has no `changed` key, not `null`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn each_row_names_what_it_changed() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let rows = history_by_revision(&router).await;
    let named = serde_json::json!({"files": [
        {"file": "server.toml", "change": "replaced", "settings": ["max_retries"]}
    ]});
    let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
    assert_eq!(refused["changed"], named, "{refused:?}");
    let running = rows.values().find(|row| row["running"] == true).unwrap();
    assert_eq!(running["changed"], named, "{running:?}");

    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    ledger
        .lock_for_tests()
        .execute("UPDATE commands SET changes = NULL", [])
        .unwrap();
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("changed"), "{body}");
}

/// The state and the record of a row decide too: a kept row that says `failed` reads false,
/// and the same row at `received`, with its record, reads true. A row with a directory and no
/// record reads false, and so does a refused change, which made no generation.
#[cfg(debug_assertions)]
#[tokio::test]
async fn restorable_needs_a_record_and_a_row_that_did_not_fail() {
    let (dir, router, _) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    call(&router, patch(r#"{"max_retries":4}"#)).await;
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let rows = history_by_revision(&router).await;
    let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
    assert_eq!(refused["restorable"], false);
    assert_eq!(rows[&2]["restorable"], true, "control: {:?}", rows[&2]);

    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let id = tadoru_core::CommandId::new(rows[&2]["command"].as_str().unwrap().to_owned());
    let id = id.unwrap();
    let set = |state| {
        ledger
            .set_state(&id, state, None, UnixSeconds::new(200))
            .unwrap()
    };
    set(tadoru_core::CommandState::Failed);
    assert_eq!(history_by_revision(&router).await[&2]["restorable"], false);
    set(tadoru_core::CommandState::Received);
    assert_eq!(history_by_revision(&router).await[&2]["restorable"], true);

    // The record decides too: one that does not parse, and the record of revision 3 on the row
    // of revision 2, each read false. Control: its own record back reads true.
    let own = ledger
        .by_revision(Revision::new(2))
        .unwrap()
        .unwrap()
        .generation
        .unwrap();
    let other = ledger
        .by_revision(Revision::new(3))
        .unwrap()
        .unwrap()
        .generation
        .unwrap();
    for (record, restorable) in [
        (b"not a record".to_vec(), false),
        (other, false),
        (own, true),
    ] {
        ledger.stage_again_for_tests(&id, &record);
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&2]["state"], "staged");
        assert_eq!(rows[&2]["restorable"], restorable, "{:?}", rows[&2]);
    }

    let bare = tadoru_core::CommandId::new("no-record".to_owned()).unwrap();
    let api = tadoru_core::ChangeOrigin::Api {
        user: "admin".into(),
    };
    ledger
        .record(
            &bare,
            &api,
            &tadoru_core::Acting::server(),
            "a change",
            UnixSeconds::new(300),
        )
        .unwrap();
    let rows = history_by_revision(&router).await;
    let newest = *rows.keys().next_back().unwrap();
    std::fs::create_dir(
        dir.path()
            .join("state/generations")
            .join(newest.to_string()),
    )
    .unwrap();
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&newest]["state"], "received");
    assert_eq!(rows[&newest]["restorable"], false);
}

/// A rollback agrees with `restorable`. A change that fails after its stage, with a pointer
/// that cannot be written, leaves a kept row with its record that says `failed`. It reads
/// `restorable` false, and a rollback to it answers 422 with the words "failed, so a rollback
/// cannot reach it". So does a change refused before its stage. Control: the same kept row at
/// `received` reads true, and the rollback to it applies.
#[tokio::test]
async fn a_rollback_to_a_failed_row_is_refused_as_restorable_says() {
    use std::sync::atomic::Ordering;
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let (dir, state, _, _, writer) =
        crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
    drop(writer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let pointer = dir.path().join("state/generations/current");
    hold.pointer_in_the_way.store(true, Ordering::SeqCst);
    let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "the pointer cannot be written: {body}"
    );
    assert!(
        !hold.pointer_in_the_way.load(Ordering::SeqCst),
        "the check ran"
    );
    std::fs::remove_dir_all(&pointer).unwrap();
    std::fs::write(&pointer, "2\n").unwrap();
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let staged = ledger.by_revision(Revision::new(3)).unwrap().unwrap();
    assert_eq!(staged.state, tadoru_core::CommandState::Failed);
    assert!(staged.generation.is_some(), "the stage recorded it");
    assert!(
        dir.path().join("state/generations/3").is_dir(),
        "the stage kept it"
    );
    let id = staged.id;
    let rollback = |revision: u64, tag: &str| {
        signed()
            .method("POST")
            .uri(format!("/api/revisions/{revision}/rollback"))
            .header("if-match", tag)
            .body(Body::empty())
            .unwrap()
    };
    let rows = history_by_revision(&router).await;
    let tag = |rows: &std::collections::BTreeMap<u64, serde_json::Value>| {
        let running = rows.values().find(|row| row["running"] == true).unwrap();
        running["tag"].as_str().unwrap().to_owned()
    };
    let refused = *rows
        .iter()
        .find(|(revision, row)| **revision != 3 && row["state"] == "failed")
        .unwrap()
        .0;
    for revision in [3, refused] {
        assert_eq!(rows[&revision]["state"], "failed", "{:?}", rows[&revision]);
        assert_eq!(
            rows[&revision]["restorable"], false,
            "{:?}",
            rows[&revision]
        );
        let running = tag(&history_by_revision(&router).await);
        let (status, body) = call(&router, rollback(revision, &running)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
        assert_eq!(problem["title"], "The configuration would not be valid");
        assert_eq!(
            problem["detail"],
            format!("revision {revision} failed, so a rollback cannot reach it")
        );
        assert_eq!(problem["setting"], "payload", "{body}");
        assert_eq!(problem["file"], format!("generations/{revision}"), "{body}");
    }

    // Control: the same row at `received` reads true, and the rollback to it applies. A
    // change comes first, so the rollback is not the one that the same tag already refused.
    ledger
        .set_state(
            &id,
            tadoru_core::CommandState::Received,
            None,
            UnixSeconds::new(300),
        )
        .unwrap();
    call(&router, patch(r#"{"max_retries":5}"#)).await;
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
    let (status, body) = call(&router, rollback(3, &tag(&rows))).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
}

/// A change refused past its stage, whose `failed` the ledger did not take, keeps its row at
/// `staged`. Its revision never ran, so the row reads `restorable` false, and the difference
/// and the rollback answer the 422 of a row that failed. Control: a change that ran, whose
/// `activated` the ledger did not take, stays at `staged` too. Once a later change overtakes it,
/// it reads true, and the rollback to it applies, as before.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_row_whose_refusal_was_not_written_is_not_restorable() {
    use std::sync::atomic::Ordering;
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let (dir, state, _, _, writer) =
        crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
    drop(writer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let refuse = |to: &str| {
        let sql = format!(
            "CREATE TRIGGER refuse_{to} BEFORE UPDATE OF state ON commands \
                 WHEN NEW.state = '{to}' \
                 BEGIN SELECT RAISE(ABORT, 'the write of {to} fails, for a test'); END"
        );
        ledger.lock_for_tests().execute(&sql, []).unwrap();
    };
    let allow = |to: &str| {
        let sql = format!("DROP TRIGGER refuse_{to}");
        ledger.lock_for_tests().execute(&sql, []).unwrap();
    };
    let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Revision 3 runs, and its row stays at `staged`.
    refuse("activated");
    call(&router, patch(r#"{"max_retries":4}"#)).await;
    allow("activated");
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
    assert_eq!(rows[&3]["running"], true, "{:?}", rows[&3]);

    // Revision 4 is refused after its stage, and its row stays at `staged`.
    let pointer = dir.path().join("state/generations/current");
    refuse("failed");
    hold.pointer_in_the_way.store(true, Ordering::SeqCst);
    let (status, body) = call(&router, patch(r#"{"max_retries":5}"#)).await;
    allow("failed");
    assert_ne!(
        status,
        StatusCode::OK,
        "the pointer cannot be written: {body}"
    );
    assert!(
        !hold.pointer_in_the_way.load(Ordering::SeqCst),
        "the check ran"
    );
    std::fs::remove_dir_all(&pointer).unwrap();
    std::fs::write(&pointer, "3\n").unwrap();
    let unwritten = ledger.by_revision(Revision::new(4)).unwrap().unwrap();
    assert_eq!(unwritten.state, tadoru_core::CommandState::Staged);
    assert!(unwritten.generation.is_some(), "the stage recorded it");
    assert!(
        !dir.path().join("state/generations/4").exists(),
        "the generation that never ran is deleted"
    );

    // Revision 5 overtakes both.
    let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = history_by_revision(&router).await;
    assert_eq!(rows[&5]["running"], true, "{:?}", rows[&5]);
    assert_eq!(rows[&4]["state"], "staged", "{:?}", rows[&4]);
    assert_eq!(rows[&4]["restorable"], false, "{:?}", rows[&4]);
    assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
    assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
    let tag = rows[&5]["tag"].as_str().unwrap().to_owned();

    let refused = |body: &str| {
        let problem: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
        assert_eq!(
            problem["detail"], "revision 4 failed, so a rollback cannot reach it",
            "{body}"
        );
        assert_eq!(problem["file"], "generations/4", "{body}");
        assert_eq!(problem["setting"], "payload", "{body}");
    };
    let (status, body) = call(&router, get("/api/revisions/4/difference")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    refused(&body);
    let rollback = |revision: u64| {
        signed()
            .method("POST")
            .uri(format!("/api/revisions/{revision}/rollback"))
            .header("if-match", tag.as_str())
            .body(Body::empty())
            .unwrap()
    };
    let (status, body) = call(&router, rollback(4)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    refused(&body);

    // Control: the rollback to the revision that ran applies.
    let (status, body) = call(&router, rollback(3)).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
}

/// The row of the running revision in `/api/revisions` carries the tag that a read of the
/// configuration carries, and a change against it applies. A refused change has no tag.
#[tokio::test]
async fn the_running_row_carries_the_tag_of_a_read() {
    let (_dir, router, _manager) = served();
    call(&router, patch(r#"{"max_retries":900}"#)).await;
    let response = router.clone().oneshot(get("/api/server")).await.unwrap();
    let read = response.headers()["etag"].to_str().unwrap().to_owned();
    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = rows.as_array().unwrap();
    let running = rows.iter().find(|row| row["revision"] == 1).unwrap();
    assert_eq!(running["tag"], read.as_str(), "{body}");
    let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
    assert!(refused.get("tag").is_none(), "{body}");
    let (status, body) = call(&router, patch_against(&read, r#"{"max_retries":4}"#)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// An operator can roll back, and a viewer cannot.
///
/// A rollback restores configuration files, and every one of those is a file an operator can
/// change one setting at a time, so it reaches no state an operator could not write. It used to
/// need the role that changes who exists, because `users.toml` was one of the files it
/// restored: rolling back was a way to restore an old role or an old password verifier without
/// the role for either. Accounts left the configuration and that class of escalation went with
/// them.
#[tokio::test]
async fn an_operator_can_roll_back_and_a_viewer_cannot() {
    let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
    let router = crate::testing::router(state, crate::Door::Socket);

    let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an operator changes a setting: {body}"
    );

    let back = || {
        signed()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .body(Body::empty())
            .unwrap()
    };
    let (allowed, body) = call(&router, back()).await;
    assert_eq!(allowed, StatusCode::OK, "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );

    let (_dir, state, manager, _) = crate::testing::served_as(Role::Viewer);
    let router = crate::testing::router(state, crate::Door::Socket);
    let (refused, body) = call(&router, back()).await;
    assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// Each row of the history writes its revision and its time as plain JSON numbers, in the text of
/// the body: `"revision":2`, not `"revision":"2"`. Break: a revision that serde writes as text.
#[tokio::test]
async fn the_history_writes_its_numbers_as_numbers() {
    let (_dir, router, manager) = served();
    call(&router, patch(r#"{"max_retries":3}"#)).await;
    let revision = manager.generations().current().unwrap().unwrap();

    let (status, body) = call(&router, get("/api/revisions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains(&format!("\"revision\":{revision},")),
        "{body}"
    );
    let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(
        history
            .iter()
            .all(|row| row["revision"].is_u64() && row["at"].is_i64()),
        "{body}"
    );
}

/// The strong entity tag of a revision and its record is the number of the revision, a dot and
/// 32 lowercase digits of the record, in quotes. Break: the revision written with a leading zero.
#[test]
fn the_entity_tag_of_a_revision_is_the_same() {
    let identity: [u8; 32] = core::array::from_fn(|at| u8::try_from(at).unwrap());
    assert_eq!(
        crate::entity_tag::header(&config::RecordTag::of(Revision::new(12), &identity)),
        "\"12.000102030405060708090a0b0c0d0e0f\""
    );
}
