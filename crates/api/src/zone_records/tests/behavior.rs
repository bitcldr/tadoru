//! Tests of the handler of the record route: the bound of the readings, the lookups and the
//! admission of writers, a row that does not read, `If-Match`, a pending row of another writer,
//! and the deadline.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use tadoru_core::UnixSeconds;

use axum::http::StatusCode;
use dns_proto::Serial;
use tadoru_core::Role;

use super::{ADD, bare, changes, post, post_as, records};
use crate::zones::tests::{call, four_zones_state};

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// A line that lands in `dynamic-zone`, another zone of the fixture.
const OTHER: &str = r#"{"add": ["new.dynamic.test. 300 IN A 192.0.2.60"]}"#;

/// Every place among the writers of `state`, held until the guard drops.
fn every_place(state: &crate::ApiState) -> tokio::sync::OwnedSemaphorePermit {
    let places = u32::try_from(crate::WRITING_AT_ONCE).unwrap();
    Arc::clone(&state.writing)
        .try_acquire_many_owned(places)
        .unwrap()
}

/// A settled repeat answers before the admission of writers, so it takes no place, and a new key
/// takes one. With every place taken, a settled key still answers its first answer, and a new key
/// is `503` `too-many-changes`, which stores nothing.
#[tokio::test]
async fn a_settled_repeat_takes_no_place_among_the_writers() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state.clone());
    let admitted = || super::super::ADMITTED.with(std::cell::Cell::get);
    let (status, tag, first) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let before = admitted();
    let (status, _, again) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!((status, &again), (StatusCode::OK, &first));
    assert_eq!(admitted(), before, "the repeat took no place");
    let taken = every_place(&state);
    let (status, full_tag, full) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!((status, full_tag, &full), (StatusCode::OK, tag, &first));
    let (status, _, body) = call(&router, post("dynamic-zone", "k2", OTHER)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/too-many-changes");
    assert_eq!(changes(&manager).len(), 1, "nothing stored");
    drop(taken);
    let (status, _, body) = call(&router, post("dynamic-zone", "k2", OTHER)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(admitted(), before + 1);
}

/// The command of the change of `key` in `zone`, kept apart from its zone in the ledger, so its
/// row does not read: a second connection deletes its row of `command_zones`.
#[cfg(debug_assertions)]
pub(super) fn damage(dir: &tempfile::TempDir, manager: &config::ConfigManager) {
    let command = changes(manager).pop().unwrap();
    let store = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    store
        .lock_for_tests()
        .execute_batch(&format!(
            "DROP TRIGGER record_change_zone_stays_on_delete;
             DELETE FROM command_zones WHERE command = '{command}';"
        ))
        .unwrap();
}

/// A row of the key that does not read: with every place among the writers taken, the lookups alone
/// never answer it, and hold nothing, so a change of another zone lands after. With a place, the
/// lookup under the lock answers `500` `row-unread` and holds every zone, so the change of another
/// zone is refused.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_row_that_does_not_read_is_answered_under_the_lock_alone() {
    let (dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state.clone());
    let (status, _, _) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK);
    damage(&dir, &manager);
    let taken = every_place(&state);
    let (status, _, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/too-many-changes");
    drop(taken);
    let (status, _, body) = call(&router, post("dynamic-zone", "k2", OTHER)).await;
    assert_eq!(status, StatusCode::OK, "nothing was held: {body}");
    let (status, _, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(json(&body)["rule"], "row-unread");
    let other = r#"{"add": ["more.dynamic.test. 300 IN A 192.0.2.61"]}"#;
    let (status, _, body) = call(&router, post("dynamic-zone", "k3", other)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["rule"], "unsettled");
    assert!(
        json(&body)["detail"]
            .as_str()
            .unwrap()
            .contains("does not read")
    );
}

/// A stale `If-Match` and an empty list are each the stored `409` `version-moved`, which a repeat
/// with another `If-Match` gets byte for byte. `*` holds for whatever is current, and so does the
/// version of a read.
#[tokio::test]
async fn a_stale_or_empty_if_match_is_a_stored_conflict() {
    let (_dir, state, _manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let (_, before, _) = call(&router, records("static-zone")).await;
    let before = before.unwrap();
    let (status, _, _) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK);
    let line = |at: u8| format!(r#"{{"add": ["n{at}.static.test. 300 IN A 192.0.2.{at}"]}}"#);
    let sent = |key: &str, at: u8, tag: &str| {
        post_as(
            "static-zone",
            key,
            &line(at),
            (crate::Door::Socket, true),
            &[("if-match", tag)],
        )
    };
    for (key, tag) in [("k2", before.as_str()), ("k3", "")] {
        let (status, etag, body) = call(&router, sent(key, 2, tag)).await;
        assert_eq!(
            (status, etag),
            (StatusCode::CONFLICT, None),
            "{key}: {body}"
        );
        assert_eq!(json(&body)["rule"], "version-moved", "{key}");
        let (status, _, again) = call(&router, sent(key, 2, "*")).await;
        assert_eq!((status, again), (StatusCode::CONFLICT, body), "{key}: kept");
    }
    let (status, _, _) = call(&router, sent("k4", 4, "*")).await;
    assert_eq!(status, StatusCode::OK);
    let (_, now, _) = call(&router, records("static-zone")).await;
    let (status, _, body) = call(&router, sent("k5", 5, &now.unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A POST of `body` to the records of static-zone under `key`, with the kernel's word of uid 998.
fn local(key: &str, body: &str) -> axum::http::Request<axum::body::Body> {
    let mut request = post_as("static-zone", key, body, (crate::Door::Socket, false), &[]);
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    request
}

/// A pending row of the change of `body` under the key `k1` of uid 998 in static-zone, which another
/// writer of the ledger started through a second connection, and its command.
fn pending_of_another_writer(
    dir: &tempfile::TempDir,
    manager: &config::ConfigManager,
    body: &str,
) -> tadoru_core::CommandId {
    let caller = crate::auth::Caller {
        read: std::time::Instant::now(),
        id: String::from("uid:998"),
        name: String::from("uid:998"),
        role: Role::Operator,
        rights: tadoru_core::rights::Rights::of_role(Role::Operator),
        how: crate::auth::How::Local,
        acting: tadoru_core::Acting::server(),
        proved: None,
    };
    let zone = zone::ZoneId::new("static-zone").unwrap();
    let headers = local("k1", body).headers().clone();
    let submission = super::super::request::read(zone, &headers, body.as_bytes(), &caller).unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    let request = state::RecordRequest {
        key: submission.key(),
        caller: "uid:998",
        fingerprint: submission.change().fingerprint(),
        precondition: None,
        revision,
        zone: "static-zone",
        user: "uid:998",
        by: &tadoru_core::Acting::server(),
        counts_shared_quotas: false,
        kind: state::RecordKind::Change,
        summary: "another writer",
    };
    let place = state::RecordPlace::new(state::JournalPlace {
        journal: [7; 16],
        sequence: 1,
    })
    .unwrap();
    let acted = state::RecordOutcome {
        list: state::RecordList::Add,
        acted: true,
    };
    let outcomes = state::RecordOutcomes::new(vec![acted], Serial::new(8)).unwrap();
    let store = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let started = store
        .start_record_change(
            &request,
            &config::command::record_submit::RECORD_LIMITS,
            &state::JournalBases::new(revision),
            UnixSeconds::new(config_now()),
            |_| state::RecordStart::Pending { place, outcomes },
        )
        .unwrap();
    let state::RecordStarted::New(command) = started else {
        panic!("{started:?}");
    };
    command
}

/// A pending row of the key that another writer of the ledger started: the request waits for the
/// lookup under the lock, which answers `503` `unsettled` with the command of that row, and holds
/// its zone.
#[tokio::test]
async fn a_pending_row_of_another_writer_is_unsettled_with_its_command() {
    let (dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    let command = pending_of_another_writer(&dir, &manager, ADD);
    let (status, _, body) = call(&router, local("k1", ADD)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let unsettled = json(&body);
    assert_eq!(unsettled["rule"], "unsettled");
    assert_eq!(unsettled["command"], command.as_str());
}

/// Other lines under the key of a pending row of another writer go on to the lock whatever the
/// lookups before it find: with a place among the writers, the lookup under the lock answers `422`
/// `key-reused` with the first answer `pending`, and holds the zone, so a change of it under
/// another key is refused; with every place taken, the answer is `503` `too-many-changes`, and not
/// a `422` that no lock gave.
#[tokio::test]
async fn other_lines_under_a_pending_key_go_on_to_the_lock() {
    let other = r#"{"add": ["other.static.test. 300 IN A 192.0.2.51"]}"#;
    let more = r#"{"add": ["more.static.test. 300 IN A 192.0.2.52"]}"#;
    let (dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state.clone());
    let command = pending_of_another_writer(&dir, &manager, ADD);
    let taken = every_place(&state);
    let (status, _, body) = call(&router, local("k1", other)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/too-many-changes");
    drop(taken);
    let (status, _, body) = call(&router, local("k1", other)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let reused = json(&body);
    assert_eq!(reused["type"], "/problems/key-reused");
    assert_eq!(reused["command"], command.as_str());
    assert_eq!(reused["first"], "pending");
    let (status, _, body) = call(&router, local("k2", more)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        json(&body)["rule"],
        "unsettled",
        "the lock held the zone of the row"
    );
}

/// The wall clock, as the route reads it.
fn config_now() -> i64 {
    crate::routes::now_seconds()
}

/// A change that waits for the lock of the applier past its deadline answers `503`
/// `still-writing`, and once the lock goes, it is no longer wanted and writes no row. A retry with
/// its key then lands.
#[tokio::test(start_paused = true)]
async fn a_change_past_its_deadline_writes_nothing_and_its_key_lands_after() {
    let hold = Arc::new(crate::testing::Hold::default());
    let (_dir, state, manager, _token, _writer) =
        crate::testing::served_holding(Role::Operator, Arc::clone(&hold));
    let file = |name: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/static-zone/{name}")),
        content: content.into(),
    };
    let zone = config::Payload::Batch(vec![
        file("zone.toml", "name = \"static.test\"\nkind = \"primary\"\n"),
        file(
            "records.zone",
            "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        ),
    ]);
    let made = config::Command {
        id: config::CommandId::new("zone").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: zone,
    };
    manager.submit(made, UnixSeconds::new(200)).unwrap();
    let router = bare(state.clone());
    let entered = hold.entered.load(SeqCst);
    hold.held.store(true, SeqCst);
    let held = {
        let manager = Arc::clone(&manager);
        tokio::task::spawn_blocking(move || {
            let note = config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/static-zone/zone.toml"),
                content: String::from("# a note\nname = \"static.test\"\nkind = \"primary\"\n"),
            };
            let command = config::Command {
                id: config::CommandId::new("note").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: note,
            };
            manager.submit(command, UnixSeconds::new(210))
        })
    };
    wait(|| hold.entered.load(SeqCst) == entered + 1).await;
    let first = {
        let router = router.clone();
        tokio::spawn(async move { call(&router, post("static-zone", "k1", ADD)).await })
    };
    wait(|| state.writing.available_permits() < crate::WRITING_AT_ONCE).await;
    tokio::time::advance(crate::WRITE_TIMEOUT).await;
    wait(|| first.is_finished()).await;
    let (status, _, body) = first.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/still-writing");
    hold.held.store(false, SeqCst);
    wait(|| held.is_finished()).await;
    held.await.unwrap().unwrap();
    wait(|| state.writing.available_permits() == crate::WRITING_AT_ONCE).await;
    assert!(
        changes(&manager).is_empty(),
        "the change was not wanted, and wrote nothing"
    );
    let (status, _, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(changes(&manager).len(), 1);
}

/// A repeat lookup that takes the whole deadline leaves the change with no place among the writers
/// and no start: the answer is `503` `out-of-time`, every place stays free, and nothing lands. The
/// same request, sent again, lands.
#[tokio::test(start_paused = true)]
async fn a_lookup_past_the_deadline_takes_no_place_and_starts_nothing() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state.clone());
    super::super::LOOKUP_WAIT.with(|wait| wait.set(Some(crate::WRITE_TIMEOUT)));
    let before = super::super::ADMITTED.with(std::cell::Cell::get);
    let (status, _, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["type"], "/problems/out-of-time");
    assert_eq!(
        super::super::ADMITTED.with(std::cell::Cell::get),
        before,
        "no place taken"
    );
    assert_eq!(state.writing.available_permits(), crate::WRITING_AT_ONCE);
    assert!(changes(&manager).is_empty(), "nothing landed");
    let (status, _, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The status and the problem of `answer`.
async fn problem_of(answer: axum::response::Response) -> (StatusCode, serde_json::Value) {
    let status = answer.status();
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// The bound of the readings is real, on a bound of eight of the test's own: with eight readings
/// that wait, a ninth is `503` `too-many-changes` with the detail of the readings, which says
/// nothing of the write path. Every place comes back after readings that answer, after a reading
/// that ends past its deadline, once it ends, and after a reading that panics.
#[tokio::test]
async fn the_bound_of_the_readings_refuses_the_ninth_and_gets_each_place_back() {
    use super::super::read_on_a_place;

    let reads: &'static tokio::sync::Semaphore = Box::leak(Box::new(tokio::sync::Semaphore::new(
        crate::WRITING_AT_ONCE,
    )));
    let zone = zone::ZoneId::new("static-zone").unwrap();
    let later = || tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut go = Vec::new();
    let mut readings = Vec::new();
    for _ in 0..crate::WRITING_AT_ONCE {
        let (sent, waits) = std::sync::mpsc::channel::<()>();
        go.push(sent);
        let zone = zone.clone();
        readings.push(tokio::spawn(async move {
            read_on_a_place(reads, later(), &zone, move || {
                waits.recv().ok();
                Ok(())
            })
            .await
            .is_ok()
        }));
    }
    wait(|| reads.available_permits() == 0).await;
    let refused = read_on_a_place(reads, later(), &zone, || Ok(())).await;
    let (status, problem) = problem_of(refused.unwrap_err()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        problem,
        serde_json::json!({"type": "/problems/too-many-changes",
            "title": "Too many changes are waiting", "status": 503,
            "detail": "the server reads as many changes of records as it can at once. Send this \
                change again in a moment, with the same Idempotency-Key"})
    );
    for sent in go {
        sent.send(()).unwrap();
    }
    for reading in readings {
        assert!(reading.await.unwrap(), "a reading that answers");
    }
    assert_eq!(reads.available_permits(), crate::WRITING_AT_ONCE);

    // A reading past its deadline keeps its place until it ends.
    let (sent, waits) = std::sync::mpsc::channel::<()>();
    let soon = tokio::time::Instant::now() + std::time::Duration::from_millis(20);
    let late = read_on_a_place(reads, soon, &zone, move || {
        waits.recv().ok();
        Ok(())
    })
    .await;
    let (status, problem) = problem_of(late.unwrap_err()).await;
    assert_eq!(
        (status, &problem["type"]),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!("/problems/out-of-time")
        )
    );
    assert_eq!(
        reads.available_permits(),
        crate::WRITING_AT_ONCE - 1,
        "it still runs"
    );
    sent.send(()).unwrap();
    wait(|| reads.available_permits() == crate::WRITING_AT_ONCE).await;

    let panicked = read_on_a_place(reads, later(), &zone, || -> Result<(), _> {
        panic!("a reading that panics")
    })
    .await;
    let (status, problem) = problem_of(panicked.unwrap_err()).await;
    assert_eq!(
        (status, &problem["type"]),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            &serde_json::json!("/problems/internal")
        )
    );
    assert_eq!(
        reads.available_permits(),
        crate::WRITING_AT_ONCE,
        "after a panic"
    );
}

/// A reading that panics stays on its blocking thread: the request is `500` `internal`, which says
/// that nothing of it is recorded, nothing lands, and the same request lands after.
#[tokio::test]
async fn a_reading_that_panics_answers_500_and_records_nothing() {
    let (_dir, state, manager) = four_zones_state(Role::Operator);
    let router = bare(state);
    super::super::READ_PANICS.with(|panics| panics.set(true));
    let (status, _, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let problem = json(&body);
    assert_eq!(problem["type"], "/problems/internal");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("nothing of it is recorded"),
        "{body}"
    );
    assert!(changes(&manager).is_empty(), "nothing landed");
    let (status, _, body) = call(&router, post("static-zone", "k1", ADD)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Run the runtime until `ready` holds, a bounded number of times.
async fn wait(ready: impl Fn() -> bool) {
    for _ in 0..5000 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(ready(), "the state the test waits for never came");
}
