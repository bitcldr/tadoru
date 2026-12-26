//! The tests of `POST /api/zones/{id}/check`: it answers what `PATCH /api/zones/{id}` of the same
//! body would answer, and writes nothing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use crate::zone_changes::tests::send;
use crate::zones::tests::{call, four_zones_as, get};

thread_local! {
    /// How many times `check_zone` read the view of the zones on this thread, so a test can tell a
    /// check again after the revision moved.
    pub(super) static VIEW_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What `check_zone` runs before the second try and each later one, with the id of the command of
/// the key and the payload: a test lands a change of another writer there, as it can land between
/// two tries.
type BetweenTries = Box<dyn FnOnce(&config::CommandId, &config::Payload)>;

thread_local! {
    static BETWEEN_TRIES: std::cell::RefCell<Option<BetweenTries>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the hook that a test set for the time between two tries, once.
pub(super) fn between_tries(named: &config::CommandId, payload: &config::Payload) {
    if let Some(hook) = BETWEEN_TRIES.with(|hook| hook.borrow_mut().take()) {
        hook(named, payload);
    }
}

const JSON: (&str, &str) = ("content-type", "application/json");

/// The status and the JSON body of `method` on `path` with `headers` and `body`.
async fn ask(
    router: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Value) {
    let (status, _, text) = call(router, send(method, path, headers, body)).await;
    let value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("not JSON: {text}"));
    (status, value)
}

/// The check and the `PATCH` of `body` on zone `id`, each with `headers`.
async fn check_and_patch(
    router: &Router,
    id: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> ((StatusCode, Value), (StatusCode, Value)) {
    let mut sent = vec![JSON];
    sent.extend_from_slice(headers);
    let check = ask(
        router,
        "POST",
        &format!("/api/zones/{id}/check"),
        &sent,
        body,
    )
    .await;
    let patch = ask(router, "PATCH", &format!("/api/zones/{id}"), &sent, body).await;
    (check, patch)
}

/// The members of a refusal that say what was refused and why.
fn refusal(problem: &Value) -> Value {
    json!({
        "status": problem["status"],
        "type": problem["type"],
        "setting": problem["setting"],
        "file": problem["file"],
        "line": problem["line"],
        "detail": problem["detail"],
    })
}

/// A body that `PATCH` takes answers 200 with the revision in force, `unchanged` false and no
/// setting that waits for a restart, and writes nothing: no revision, no audit row, and the read
/// of the zone is as before. The `PATCH` of the same body then lands on the next revision. Break:
/// the check saves the change (`submit_without_key` in place of `check_without_key`).
#[tokio::test]
async fn a_body_that_patch_takes_passes_and_writes_nothing() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let revision = manager.generations().current().unwrap().unwrap();
    let rows = manager.audit(UnixSeconds::new(0), 10_000).unwrap().len();
    let body = r#"{"enabled": false}"#;
    let (status, check) = ask(
        &router,
        "POST",
        "/api/zones/static-zone/check",
        &[JSON],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["revision"], revision.value(), "{check}");
    assert_eq!(check["unchanged"], false, "{check}");
    assert_eq!(check["waits_for_restart"], json!([]), "{check}");
    assert_eq!(manager.generations().current().unwrap(), Some(revision));
    assert_eq!(
        manager.audit(UnixSeconds::new(0), 10_000).unwrap().len(),
        rows
    );
    let (status, _, read) = call(&router, get("/api/zones/static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let read: Value = serde_json::from_str(&read).unwrap();
    assert_eq!(read["enabled"], true, "{read}");

    let (status, save) = ask(&router, "PATCH", "/api/zones/static-zone", &[JSON], body).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    assert_eq!(save["revision"], revision.value() + 1, "{save}");
}

/// A body that `PATCH` refuses gets the same refusal from the check: the same status, type,
/// setting, file, line and words. Breaks: the check builds its payload for another file than the
/// `zone.toml` of the zone, or answers a refusal of the configuration with 400.
#[tokio::test]
async fn a_body_that_patch_refuses_gets_the_same_refusal() {
    let (_dir, router, _manager) = four_zones_as(Role::Operator);
    let ((status, check), (patched, patch)) =
        check_and_patch(&router, "static-zone", &[], r#"{"default_ttl": -5}"#).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{check}");
    assert_eq!(patched, status, "{patch}");
    assert_eq!(refusal(&check), refusal(&patch));
    assert_eq!(check["setting"], "default_ttl", "{check}");
}

/// A body that names a member twice, or one setting by two names, gets the 400 of `PATCH` from the
/// check, with the same words, and the check records nothing. Break: `repeated_member` and
/// `one_setting_twice` that never refuse, so the check passes the last copy. Control: the same
/// key named once passes.
#[tokio::test]
async fn a_member_or_a_setting_named_twice_gets_the_400_of_patch() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let rows = manager.audit(UnixSeconds::new(0), 10_000).unwrap().len();
    for (body, words) in [
        (
            r#"{"default_ttl": 600, "default_ttl": 900}"#,
            "names default_ttl twice",
        ),
        (
            r#"{"default_ttl": 600, "'default_ttl'": 900}"#,
            "name the same setting",
        ),
    ] {
        let ((status, check), (patched, patch)) =
            check_and_patch(&router, "static-zone", &[], body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {check}");
        assert_eq!(patched, status, "{patch}");
        assert_eq!(refusal(&check), refusal(&patch));
        assert!(check["detail"].as_str().unwrap().contains(words), "{check}");
    }
    assert_eq!(
        manager.audit(UnixSeconds::new(0), 10_000).unwrap().len(),
        rows
    );
    let (status, check) = ask(
        &router,
        "POST",
        "/api/zones/static-zone/check",
        &[JSON],
        r#"{"default_ttl": 600}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check}");
}

/// A key that only the sync of a secondary catalog zone writes, `member_of`, is refused by the
/// check as `PATCH` refuses it: 422 `zone-key` with the key in `setting`. Break: the check judges
/// the zone alone and skips the keys that the server owns.
#[tokio::test]
async fn a_key_that_the_server_owns_is_refused_as_patch_refuses_it() {
    let (_dir, router, _manager) = four_zones_as(Role::Operator);
    let ((status, check), (patched, patch)) =
        check_and_patch(&router, "static-zone", &[], r#"{"member_of": "cat"}"#).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{check}");
    assert_eq!(patched, status, "{patch}");
    assert_eq!(check["type"], "/problems/zone-key", "{check}");
    assert_eq!(check["setting"], "member_of", "{check}");
    assert_eq!(refusal(&check), refusal(&patch));
}

/// An unknown zone gives the 404 of `PATCH`. A tag of a revision that no longer runs gives the 409
/// of `PATCH`, on a zone that is there and on one that is not. Breaks: the check answers a refusal
/// of the view without the judge under the lock, so a stale tag on no zone is a 404, or its
/// command names no revision, so a stale tag on a zone that is there passes.
#[tokio::test]
async fn an_unknown_zone_and_a_stale_tag_answer_as_patch_answers() {
    let (_dir, router, _manager) = four_zones_as(Role::Operator);
    let ((status, check), (patched, patch)) =
        check_and_patch(&router, "no-such-zone", &[], r#"{"enabled": false}"#).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{check}");
    assert_eq!(patched, status, "{patch}");
    assert_eq!(refusal(&check), refusal(&patch));

    let (status, tag, read) = call(&router, get("/api/zones/static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let tag = tag.unwrap();
    let (status, moved) = ask(
        &router,
        "PATCH",
        "/api/zones/off-zone",
        &[JSON],
        r#"{"enabled": true}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    for id in ["static-zone", "no-such-zone"] {
        let ((status, check), (patched, patch)) = check_and_patch(
            &router,
            id,
            &[("if-match", tag.as_str())],
            r#"{"enabled": false}"#,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{id}: {check}");
        assert_eq!(patched, status, "{id}: {patch}");
        assert_eq!(check["type"], patch["type"], "{id}: {check} {patch}");
    }
}

/// A viewer gets 403, and the guard table holds the route with the role and the body of `PATCH`,
/// and without the word of the socket. Breaks: no row, or a row of another role or body.
#[tokio::test]
async fn a_viewer_is_refused_and_the_guard_holds_the_route() {
    let (_dir, router, _manager) = four_zones_as(Role::Viewer);
    let (status, refused) = ask(
        &router,
        "POST",
        "/api/zones/static-zone/check",
        &[JSON],
        r#"{"enabled": false}"#,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    let row = |method: &axum::http::Method, path: &str| {
        crate::guard::ROUTES
            .iter()
            .find(|route| route.method == *method && route.path == path)
            .unwrap_or_else(|| panic!("no row of {method} {path}"))
    };
    let check = row(&axum::http::Method::POST, "/api/zones/{id}/check");
    let patch = row(&axum::http::Method::PATCH, "/api/zones/{id}");
    assert_eq!(
        check.needs,
        crate::guard::Needs::OfZone(tadoru_core::rights::Level::Modify)
    );
    assert!(!check.socket.counts());
    assert_eq!(check.body, patch.body);
}

/// A server to notify that no transfer rule of the zone allows answers `notify_refused` at the
/// `zone.toml` of the zone, with no revision made, and the save of the same body answers the same
/// list. Break: the list of the revision that runs, which holds no such warning.
#[tokio::test]
async fn a_server_to_notify_that_no_rule_allows_answers_its_warning() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let revision = manager.generations().current().unwrap();
    let body = r#"{"notify": ["198.51.100.53"]}"#;
    let (status, check) = ask(
        &router,
        "POST",
        "/api/zones/static-zone/check",
        &[JSON],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check}");
    let refused: Vec<&Value> = check["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|warning| warning["code"] == "notify_refused")
        .collect();
    assert_eq!(refused.len(), 1, "{check}");
    assert_eq!(refused[0]["file"], "zones/static-zone/zone.toml", "{check}");
    assert_eq!(
        refused[0]["detail"],
        "zone static-zone notifies 198.51.100.53:53, and its transfer rules or its query_from \
         refuse it",
        "{check}"
    );
    assert_eq!(manager.generations().current().unwrap(), revision);
    let (status, save) = ask(&router, "PATCH", "/api/zones/static-zone", &[JSON], body).await;
    assert_eq!(status, StatusCode::OK, "{save}");
    assert_eq!(save["warnings"], check["warnings"], "{save}");
}

/// With a key, the check reads the ledger first, as `PATCH` does: a key whose `PATCH` was refused
/// for a zone that is not there gets the 409 `already-refused` of the repeat of that `PATCH`.
/// Break: no read of the ledger before the checks of the view, so the check answers 404.
#[tokio::test]
async fn a_key_of_a_refused_patch_answers_as_its_repeat() {
    let (_dir, router, _manager) = four_zones_as(Role::Operator);
    let keyed = [JSON, ("idempotency-key", "no-such-zone")];
    let body = r#"{"enabled": false}"#;
    let (status, first) = ask(&router, "PATCH", "/api/zones/no-such-zone", &keyed, body).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{first}");
    let (status, check) = ask(
        &router,
        "POST",
        "/api/zones/no-such-zone/check",
        &keyed,
        body,
    )
    .await;
    let (repeated, repeat) = ask(&router, "PATCH", "/api/zones/no-such-zone", &keyed, body).await;
    assert_eq!(repeated, StatusCode::CONFLICT, "{repeat}");
    assert_eq!(status, repeated, "{check}");
    assert_eq!(check["type"], "/problems/already-refused", "{check}");
}

/// With a key, the ledger is read again at each try, as `PATCH` reads it. The first try meets a view
/// that holds a zone that the revision in force deleted, so it checks again. Between the two tries,
/// another writer records a refusal under the key. The second try answers that refusal, the 409
/// `already-refused`, and not the 404 of no zone that the checks of the view give with no key.
/// Break: read the ledger once, before the first try.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_keyed_refusal_between_two_tries_answers_at_the_second() {
    use crate::zone_changes::tests::stale_view;
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = manager.zones().zone_view().unwrap();
    let (status, gone) = ask(&router, "DELETE", "/api/zones/static-zone", &[], "").await;
    assert_eq!(status, StatusCode::OK, "{gone}");
    stale_view(&manager, &before);
    let writer = std::sync::Arc::clone(&manager);
    BETWEEN_TRIES.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |named, payload| {
            let command = config::Command {
                id: named.clone(),
                origin: config::ChangeOrigin::Api {
                    user: "another".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: payload.clone(),
            };
            let base = writer.generations().current().unwrap().unwrap();
            writer
                .refuse_on(
                    Some(&command),
                    None,
                    None,
                    "refused by another try",
                    base,
                    UnixSeconds::new(1000),
                )
                .unwrap();
        }));
    });
    VIEW_READS.with(|reads| reads.set(0));
    let keyed = [JSON, ("idempotency-key", "between")];
    let (status, check) = ask(
        &router,
        "POST",
        "/api/zones/static-zone/check",
        &keyed,
        r#"{"enabled": false}"#,
    )
    .await;
    let hook_ran = BETWEEN_TRIES.with(|hook| hook.borrow().is_none());
    assert!(hook_ran, "the premise: a second try");
    assert_eq!(status, StatusCode::CONFLICT, "{check}");
    assert_eq!(check["type"], "/problems/already-refused", "{check}");
    assert_eq!(VIEW_READS.with(std::cell::Cell::get), 1, "{check}");
}

/// A view of the zones that is a revision behind the one that runs is read again. (a) A zone made
/// after the view: its check reads the view twice and passes, on the revision in force. (b) A zone
/// deleted after the view: the dry run refuses a `zone.toml` that is not there with 422, and the
/// check reads the view again, so it answers the 404 of `PATCH` in the same race. Control: a view
/// that runs is read once. Breaks: (a) a refusal of the view answered without the judge under the
/// lock; (b) no check again where the dry run judged another revision than the view.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_view_behind_the_revision_is_read_again() {
    use crate::zone_changes::tests::stale_view;
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let body = r#"{"enabled": false}"#;
    VIEW_READS.with(|reads| reads.set(0));
    let (status, check) = ask(
        &router,
        "POST",
        "/api/zones/static-zone/check",
        &[JSON],
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(VIEW_READS.with(std::cell::Cell::get), 1, "the control");

    // (a) A zone made after the view.
    let before = manager.zones().zone_view().unwrap();
    let (status, made) = ask(
        &router,
        "POST",
        "/api/zones",
        &[JSON],
        r#"{"id": "late-zone", "name": "late.test", "name_server": "ns.example.net"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let revision = manager.generations().current().unwrap().unwrap();
    stale_view(&manager, &before);
    VIEW_READS.with(|reads| reads.set(0));
    let (status, check) = ask(&router, "POST", "/api/zones/late-zone/check", &[JSON], body).await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["revision"], revision.value(), "{check}");
    assert_eq!(VIEW_READS.with(std::cell::Cell::get), 2, "a check again");

    // (b) A zone deleted after the view, for the check and then for the `PATCH`.
    let before = manager.zones().zone_view().unwrap();
    let (status, gone) = ask(&router, "DELETE", "/api/zones/static-zone", &[], "").await;
    assert_eq!(status, StatusCode::OK, "{gone}");
    stale_view(&manager, &before);
    VIEW_READS.with(|reads| reads.set(0));
    let (status, check) = ask(
        &router,
        "POST",
        "/api/zones/static-zone/check",
        &[JSON],
        body,
    )
    .await;
    let reads = VIEW_READS.with(std::cell::Cell::get);
    stale_view(&manager, &before);
    let (patched, patch) = ask(&router, "PATCH", "/api/zones/static-zone", &[JSON], body).await;
    assert_eq!(patched, StatusCode::NOT_FOUND, "{patch}");
    assert_eq!(status, patched, "{check}");
    assert_eq!(refusal(&check), refusal(&patch));
    assert_eq!(reads, 2, "a check again");
}

/// The document gives the route the JSON body of `PATCH` alone, the answer of a dry run, and each
/// refusal that it can give. Break: the `text/plain` form of the checks of a settings file.
#[test]
fn the_document_gives_the_json_body_and_the_answers() {
    let document =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    let post = &document["paths"]["/api/zones/{id}/check"]["post"];
    let content = post["requestBody"]["content"].as_object().unwrap();
    assert_eq!(
        content.keys().collect::<Vec<_>>(),
        ["application/json"],
        "{post}"
    );
    let answer = &post["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(
        answer["$ref"], "#/components/schemas/CheckedChange",
        "{post}"
    );
    for status in [
        "400", "401", "403", "404", "409", "415", "422", "429", "500", "503",
    ] {
        assert!(post["responses"].get(status).is_some(), "{status}");
    }
}
