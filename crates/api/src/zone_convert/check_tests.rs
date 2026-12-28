//! The tests of `POST /api/zones/{id}/convert/check`: it judges what the convert of the same
//! request judges, and records nothing.

use axum::http::StatusCode;
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::tests::{convert, exposed, learned, moved, primary, running, send, with_stubs};
use crate::zones::tests::{call, four_zones_as};

/// The check of the convert of zone `id` with `body` and these headers, its status and its body as
/// JSON.
async fn check(
    router: &axum::Router,
    id: &str,
    body: &serde_json::Value,
    headers: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let path = format!("/api/zones/{id}/convert/check");
    let (status, _, answer) = call(router, send("POST", &path, headers, &body.to_string())).await;
    let answer = serde_json::from_str(&answer).unwrap_or(serde_json::Value::String(answer));
    (status, answer)
}

/// How many rows the ledger holds.
fn rows(manager: &config::ConfigManager) -> usize {
    manager.audit(UnixSeconds::new(0), 1000).unwrap().len()
}

/// The check passes where the convert passes, with the same id and lists, and records nothing: no
/// revision and no row, so the convert with the same key lands after it. Break: a pass that names
/// a command, as the answer of a convert that landed does.
#[tokio::test]
async fn a_check_passes_where_the_convert_passes_and_records_nothing() {
    let (_dir, router, manager) = with_stubs();
    let (revision, ledger) = (running(&manager), rows(&manager));
    let key = [("idempotency-key", "checked-first")];
    let body = moved(learned(), "dynamic-two");
    let (status, checked) = check(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{checked}");
    assert_eq!(checked["unchanged"], false, "{checked}");
    assert!(checked.get("command").is_none(), "{checked}");
    assert_eq!(checked["revision"], revision, "{checked}");
    assert_eq!(checked["results_owed"], false, "{checked}");
    assert_eq!((running(&manager), rows(&manager)), (revision, ledger));
    let (status, saved) = convert(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    for member in ["zone", "carried", "dropped"] {
        assert_eq!(
            checked[member], saved[member],
            "{member}: {checked} {saved}"
        );
    }
    assert_eq!(saved["zone"], "dynamic-two");
}

/// The check gives the refusal that the convert gives, for a refusal of the view and for one of
/// the applier: no zone, a key of another kind, the same kind, a new id that a zone holds, a frozen
/// primary and the trace of a journal, with a key too, which the check spends on nothing. Breaks: a
/// refusal of the view answered without its `setting`, and a keyed check that records its refusal,
/// so the check and the convert answer `already-refused`.
#[tokio::test]
async fn a_check_gives_the_refusal_of_the_convert() {
    let (_dir, router, manager) = with_stubs();
    let zones = manager.roots().state.path.join("zones");
    std::fs::create_dir_all(zones.join("lab")).unwrap();
    std::fs::write(zones.join("lab").join("updates.jnl"), b"a journal").unwrap();
    let before = running(&manager);
    for (id, body) in [
        ("no-such", learned()),
        (
            "static-zone",
            serde_json::json!({"kind": "primary", "primaries": ["10.0.0.1"]}),
        ),
        ("static-zone", primary()),
        ("static-zone", moved(learned(), "dynamic-zone")),
        ("frozen-zone", learned()),
        ("lab", primary()),
    ] {
        let (status, checked) = check(&router, id, &body, &[]).await;
        let (saved_status, saved) = convert(&router, id, &body, &[]).await;
        assert!(!status.is_success(), "{id} {body}: {checked}");
        assert_eq!(status, saved_status, "{id} {body}: {checked} {saved}");
        assert_eq!(checked, saved, "{id} {body}");
    }
    // With a key, the check of a trace and of a frozen primary lands nothing, and the convert with
    // that key gives the same refusal.
    for (id, body, key, kind) in [
        ("frozen-zone", learned(), "keyed-frozen", "zone-frozen"),
        ("lab", primary(), "keyed-journal", "zone-journal"),
    ] {
        let key = [("idempotency-key", key)];
        let (status, checked) = check(&router, id, &body, &key).await;
        assert_eq!(
            checked["type"],
            format!("/problems/{kind}"),
            "{id}: {checked}"
        );
        assert_eq!(running(&manager), before, "{id}");
        let (saved_status, saved) = convert(&router, id, &body, &key).await;
        assert_eq!(status, saved_status, "{id}: {checked} {saved}");
        assert_eq!(checked, saved, "{id}");
    }
    assert_eq!(running(&manager), before);
}

/// The convert and its check name the place of a value that does not read, as `POST /api/zones`
/// does, and a key that they do not know has no place. Break: one of the two routes on the read
/// with no place.
#[tokio::test]
async fn a_value_that_does_not_read_names_its_place_on_both_routes() {
    let (_dir, router, manager) = with_stubs();
    let before = running(&manager);
    for (body, setting) in [
        (
            serde_json::json!({"kind": "primary", "name_server": "ns.lab.test",
                               "addresses": ["10.0.0.1", "10.0.0.300"]}),
            Some("addresses[1]"),
        ),
        (
            serde_json::json!({"kind": "stub",
                               "servers": [{"name": "ns.lab.test", "addresses": ["10.0.0"]}]}),
            Some("servers[0].addresses[0]"),
        ),
        (serde_json::json!({"kind": "stub", "colour": 1}), None),
    ] {
        let (status, checked) = check(&router, "lab", &body, &[]).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{checked}");
        assert_eq!(checked["type"], "/problems/unreadable-body", "{checked}");
        assert_eq!(checked["setting"].as_str(), setting, "{body}: {checked}");
        let (saved_status, saved) = convert(&router, "lab", &body, &[]).await;
        assert_eq!((saved_status, saved), (status, checked), "{body}");
    }
    assert_eq!(running(&manager), before);
}

/// A keyed check before the convert runs every check, and after the convert answers `unchanged`
/// with the command of the convert and the lists of its record, though the convert moved the zone
/// and the old id holds no zone. Break: the ledger read after the check of the view, which answers
/// the 404 of no zone.
#[tokio::test]
async fn a_keyed_check_after_the_convert_answers_its_command() {
    let (_dir, router, _manager) = with_stubs();
    let key = [("idempotency-key", "checked-after")];
    let body = moved(learned(), "dynamic-two");
    let (status, saved) = convert(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (status, checked) = check(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{checked}");
    assert_eq!(checked["unchanged"], true, "{checked}");
    for member in ["revision", "command", "zone", "carried", "dropped"] {
        assert_eq!(
            checked[member], saved[member],
            "{member}: {checked} {saved}"
        );
    }
    let (status, other) = check(&router, "dynamic-zone", &body, &[]).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a check with no key is judged again: {other}"
    );
}

/// A keyed check after a landed convert answers 200 `unchanged` with its command and lists, also
/// where the warnings of the revision that runs pass the 64 KiB that the check reads back of the
/// answer of the write path ([`exposed`]). Break: let the repeat that the check reads list the
/// warnings, which answers 500 "the convert landed, and its answer does not say its revision".
#[tokio::test]
async fn a_keyed_check_after_the_convert_answers_past_a_large_list_of_warnings() {
    let (_dir, router, manager) = with_stubs();
    exposed(&manager);
    let key = [("idempotency-key", "checked-large")];
    let body = moved(learned(), "dynamic-two");
    let (status, saved) = convert(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (status, checked) = check(&router, "dynamic-zone", &body, &key).await;
    assert_eq!(status, StatusCode::OK, "{checked}");
    assert_eq!(checked["unchanged"], true, "{checked}");
    assert_eq!(checked["command"], saved["command"], "{checked}");
}

/// A refusal that the check finds in the view meets `If-Match` first, as the convert does: a tag
/// of a revision that no longer runs is the conflict of a stale revision, for the check and the
/// convert alike. Break: the check that answers the refusal of the view as it is.
#[tokio::test]
async fn a_stale_if_match_is_a_conflict_before_a_refusal_of_the_view() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let old = crate::entity_tag::tag_of_for_tests(&manager, running(&manager));
    super::tests::add_stubs(&manager);
    let stale = [("if-match", old.as_str())];
    let (status, checked) = check(&router, "static-zone", &primary(), &stale).await;
    assert_eq!(status, StatusCode::CONFLICT, "{checked}");
    assert_eq!(checked["type"], "/problems/stale-revision", "{checked}");
    let (status, saved) = convert(&router, "static-zone", &primary(), &stale).await;
    assert_eq!(status, StatusCode::CONFLICT, "{saved}");
    assert_eq!(saved["type"], "/problems/stale-revision", "{saved}");
}

/// A viewer is refused, and checks nothing.
#[tokio::test]
async fn a_check_needs_a_writer() {
    let (_dir, router, _manager) = four_zones_as(Role::Viewer);
    let (status, answer) = check(&router, "static-zone", &learned(), &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

/// A check whose view is a revision behind the one that runs builds its payload from that view,
/// and its dry run judges the revision that runs, so its answer is of another revision: the check
/// checks again on the view that the applier publishes, as the convert does. Here the zone became a
/// learned stub in between, so the answer is `same-kind`. Break: the refusal of the dry run
/// answered as it is, which says that the files of the request are not those of the zone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_check_on_a_view_behind_checks_again() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let view = manager.zones().zone_view().unwrap();
    let path = |name: &str| std::path::PathBuf::from(format!("zones/static-zone/{name}"));
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("static-to-stub").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    config::Payload::ReplaceFile {
                        path: path("zone.toml"),
                        content: "name = \"static.test\"\nkind = \"stub\"\n\
                                  primaries = [\"192.0.2.9\"]\n"
                            .into(),
                    },
                    config::Payload::DeleteFile {
                        path: path("records.zone"),
                    },
                ]),
            },
            UnixSeconds::new(280),
        )
        .unwrap();
    config::publish_view_for_tests(
        &manager,
        config::command::view::ZoneView::for_tests(
            std::sync::Arc::clone(&view.snapshot),
            view.zones().cloned().map_err(Clone::clone),
            None,
        ),
    );
    let (status, answer) = check(&router, "static-zone", &learned(), &[]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["type"], "/problems/same-kind", "{answer}");
}

/// The refusal of a dry run after a read of the running revision that failed goes out as it is:
/// that read says nothing of a revision that moved. A revision that did move is a check again.
/// Break: a failed read taken as a revision that moved, so every refusal is a check again and
/// then `configuration-moving`.
#[tokio::test]
async fn a_failed_read_of_the_revision_keeps_the_refusal() {
    let (_dir, state, _manager) = crate::zones::tests::four_zones_state(Role::Operator);
    let caller = crate::auth::Caller {
        read: std::time::Instant::now(),
        id: String::from("operator"),
        name: String::from("operator"),
        role: Role::Operator,
        rights: tadoru_core::rights::Rights::of_role(Role::Operator),
        how: crate::auth::How::Token,
        acting: tadoru_core::Acting::server(),
        proved: None,
    };
    let refused = || config::DryRun {
        outcome: Err(config::CommandError::Invalid(
            settings::ConfigError::invalid(
                std::path::Path::new("zones/static-zone"),
                "kind",
                "a refusal of the dry run",
            ),
        )),
        results_owed: false,
    };
    for (judged, again) in [
        (Err(String::from("the pointer does not read")), false),
        (Ok(Some(tadoru_core::Revision::new(7))), false),
        (Ok(None), false),
        (Ok(Some(tadoru_core::Revision::new(8))), true),
    ] {
        let judged = super::Judged { base: 7, judged };
        let step =
            super::checked_of(&state, &caller, "static-zone", false, judged, refused()).await;
        match step {
            crate::routes::Step::Again => assert!(again, "a refusal checked again"),
            crate::routes::Step::Answer(answer) => {
                assert!(!again, "a refusal of a moved revision answered");
                assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY);
            }
        }
    }
}

/// Clears the hold of a held write path when the test ends, on a failure too.
struct Release(std::sync::Arc<crate::testing::Hold>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0
            .held
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Run the runtime until `ready` holds, a bounded number of times. The clock is paused and a
/// blocking task stops it from moving by itself, so this waits on the fact and not on time.
async fn until(ready: impl Fn() -> bool) {
    for _ in 0..2000 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(ready(), "the state never came");
}

/// A check whose refusal of the view waits for the lock of the applier holds its places until
/// that wait ends, past its answer too. A held convert keeps the lock. The checks of a zone that
/// is not there fill every place of the checks, wait, and answer `still-checking` at the write
/// timeout. The next check then finds no place, and answers `too-many-changes` at once. Once the
/// hold goes, the places come back. Break: the judge without the places of the check, which give
/// them back with the answer, so the next check waits too.
#[tokio::test(start_paused = true)]
async fn a_check_that_waits_for_the_lock_keeps_its_places() {
    use std::sync::atomic::Ordering::SeqCst;
    let hold = std::sync::Arc::new(crate::testing::Hold::default());
    let (_dir, state, manager, _token, _writer) =
        crate::testing::served_holding(Role::Operator, std::sync::Arc::clone(&hold));
    let checking = std::sync::Arc::clone(&state.checking);
    let router = crate::testing::router(state, crate::Door::Socket);
    let _release = Release(std::sync::Arc::clone(&hold));
    super::tests::add_stubs(&manager);
    let spawned = |id: &'static str, body: serde_json::Value, path: &'static str| {
        let router = router.clone();
        tokio::spawn(async move {
            let path = format!("/api/zones/{id}/{path}");
            let (status, _, answer) =
                call(&router, send("POST", &path, &[], &body.to_string())).await;
            (status, answer)
        })
    };
    let entered = hold.entered.load(SeqCst);
    hold.held.store(true, SeqCst);
    let held = spawned("lab", primary(), "convert");
    until(|| hold.entered.load(SeqCst) > entered).await;
    let waiting: Vec<_> = (0..crate::CHECKING_AT_ONCE)
        .map(|_| spawned("no-such", learned(), "convert/check"))
        .collect();
    until(|| checking.available_permits() == 0).await;
    tokio::time::advance(crate::WRITE_TIMEOUT + std::time::Duration::from_secs(1)).await;
    until(|| waiting.iter().all(tokio::task::JoinHandle::is_finished)).await;
    for check in waiting {
        let (status, answer) = check.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
        assert!(answer.contains("still-checking"), "{answer}");
    }
    assert_eq!(
        checking.available_permits(),
        0,
        "the waiting checks keep their places"
    );
    let next = spawned("no-such", learned(), "convert/check");
    until(|| next.is_finished()).await;
    let (status, answer) = next.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert!(answer.contains("too-many-changes"), "{answer}");
    hold.held.store(false, SeqCst);
    until(|| checking.available_permits() == crate::CHECKING_AT_ONCE).await;
    until(|| held.is_finished()).await;
}
