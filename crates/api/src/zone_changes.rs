//! The routes that change the zones of an operator (`09-authoritative-zones/07-zone-types.md`):
//! the deletion of a zone.
//!
//! Each one is a command of the configuration, through the write path of every other file
//! (`03-config-store-and-api/04-command-write-path.md`): `If-Match` as the revision,
//! `Idempotency-Key` as the identity, and one revision for the whole change. The applier decides
//! under its lock whether the zone is frozen, and a frozen zone is a `409` (`06-freeze-thaw.md`).
//!
//! A request with a key is first looked up in the ledger, and a repeat of a command that the
//! ledger holds gets its first answer, whatever the zones are now. Only then does the route check
//! what it can against the view of the zones: a zone that is not there, a zone that exists, the
//! defaults. It submits, or refuses, on the revision of that view, under the lock of the applier,
//! beside the revision of `If-Match` where the request names one. Where the revision of the view
//! moved, nothing is recorded, and the route checks again, three times at most. A refusal of a
//! request without a key records nothing. A refusal of a request with a key records one failed row
//! under its command, so a retry of the key gets the same refusal.
//!
//! A credential is the one way in, with the role `operator` or `admin`. The socket alone admits no
//! caller here, as for the reads of `zones.rs`.

use std::path::{Path as FilePath, PathBuf};

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;

use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::{ApiState, auth};

/// How many times a route checks the zones and submits, where each time another revision landed
/// between its check and its submit.
const ATTEMPTS: usize = 3;

/// The answer before the applier published its first view of the zones.
fn unpublished() -> axum::response::Response {
    Problem::unavailable("the state of the zones is not published yet").into_response()
}

/// The id of the zone of `file`, a path under `zones/`, as text, or the path where it is none.
fn zone_of(file: &FilePath) -> String {
    let mut parts = file.components().rev().skip(1);
    parts
        .next()
        .and_then(|part| part.as_os_str().to_str())
        .map_or_else(|| file.display().to_string(), str::to_owned)
}

/// The first answer of the command that `identity` names under the key of the request, where the
/// request has a key and the ledger holds that command.
async fn repeated(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &config::Payload,
    caller: &auth::Caller,
) -> Option<axum::response::Response> {
    match crate::routes::keyed_id(headers, identity, caller) {
        Ok(Some(id)) => crate::routes::repeat_answer(state, id).await,
        Ok(None) => None,
        Err(problem) => Some(problem.into_response()),
    }
}

/// Delete a zone: its `zone.toml`, its `records.zone` and every other file of its directory, in
/// one revision. Its journal stays in the state root, as for a zone deleted by hand.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    delete,
    path = "/api/zones/{id}",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The revision you read, as an entity tag. A change written against an older one is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Deleted, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`): thaw it first. Or a revision that moved, or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The configuration without the zone would not be valid"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, reading the credential failed, or the files of the zone could not be listed, in which case nothing was submitted"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, or the server is stopping"),
    ),
)]
pub async fn delete(
    State(state): State<ApiState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let caller = match auth::writer(&state, &headers, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    // The deletion of the zone, whatever files it holds: a retry of its key after the zone was
    // made again under the id answers the first deletion rather than deleting the new zone.
    let directory = FilePath::new(config::zones::DIR).join(id.as_str());
    let identity = config::Payload::DeleteFile {
        path: directory.clone(),
    };
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(&state, &headers, &identity, &caller).await {
            return answer;
        }
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        // Only a zone of an operator: a stub, or a zone of this server, is a 404, and nothing
        // reaches the applier for it but the refusal of a key.
        if !operator_zone(&view.snapshot, &id) {
            let missing = Problem::not_found(format!("no zone {id}"));
            let step =
                crate::routes::refuse_keyed(&state, &headers, &identity, &caller, missing, base)
                    .await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        // The files that the revision of the check holds, which the applier deletes only where
        // that revision still runs.
        let config = std::sync::Arc::clone(&state.config);
        let listed = tokio::task::spawn_blocking(move || config.recorded_files(base)).await;
        let files: Vec<PathBuf> = match listed {
            Ok(Ok(Some(paths))) => paths
                .into_iter()
                .filter(|path| path.parent() == Some(directory.as_path()))
                .collect(),
            Ok(Ok(None)) => {
                return unlisted(&format!("revision {base} has no record that reads"));
            }
            Ok(Err(error)) => return unlisted(&error.to_string()),
            Err(error) => return unlisted(&error.to_string()),
        };
        let payload = config::Payload::Batch(
            files
                .into_iter()
                .map(|path| config::Payload::DeleteFile { path })
                .collect(),
        );
        let change = crate::routes::Change {
            payload,
            identity: Some(&identity),
            caller: &caller,
            turned_off: Vec::new(),
            refine: |error| match error {
                config::CommandError::Missing(inner) => Some(Problem::not_found(format!(
                    "no zone {}",
                    zone_of(&inner.file)
                ))),
                _ => None,
            },
            base: Some(base),
        };
        if let Step::Answer(answer) = crate::routes::change_on(&state, &headers, change).await {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// Whether `snapshot` holds `id` as a zone of an operator.
fn operator_zone(snapshot: &config::Snapshot, id: &zone::ZoneId) -> bool {
    snapshot
        .zones
        .iter()
        .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
}

/// The answer where the files of a zone cannot be listed: a 500, and nothing is submitted. A
/// guess at the files could delete less than the zone.
fn unlisted(why: &str) -> axum::response::Response {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        "The files of the zone could not be listed",
        format!(
            "the record of the running revision does not say which files the zone holds: {why}"
        ),
    )
    .into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Role;

    use crate::zones::tests::{call, four_zones_as, get};

    /// A request with the token of the test server, and these headers.
    fn send(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    }

    async fn ids(router: &Router) -> Vec<String> {
        let (status, _, body) = call(router, get("/api/zones")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        rows.as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// A deletion takes the zone out in one revision, a static zone and one with a journal alike,
    /// and the zone is then a 404.
    #[tokio::test]
    async fn a_deleted_zone_is_gone_in_one_revision() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        for zone in ["static-zone", "dynamic-zone"] {
            let before = manager.generations().current().unwrap().unwrap();
            let path = format!("/api/zones/{zone}");
            let (status, _, body) = call(&router, send("DELETE", &path, &[], "")).await;
            assert_eq!(status, StatusCode::OK, "{zone}: {body}");
            let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(applied["revision"], before + 1, "{zone}");
            assert!(!ids(&router).await.contains(&zone.to_owned()), "{zone}");
            let (status, _, _) = call(&router, get(&path)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{zone}");
        }
    }

    /// A frozen zone is a 409 that names the freeze, decided under the lock of the applier, and
    /// the zone stays.
    #[tokio::test]
    async fn a_frozen_zone_is_a_conflict_and_stays() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/frozen-zone", &[], "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/zone-frozen", "{body}");
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("thaw it first")
        );
        assert!(ids(&router).await.contains(&String::from("frozen-zone")));
    }

    /// A zone that the revision does not hold is a 404. Without a key nothing is recorded. With a
    /// key the refusal is recorded, so the same key again is the 409 `already-refused`. A deletion
    /// sent again with its key answers with its first outcome.
    #[tokio::test]
    async fn a_missing_zone_is_a_404_and_a_repeat_answers_once() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let rows = || manager.audit(0, 1000).unwrap().len();
        let recorded = rows();
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/nothing-here", &[], "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(rows(), recorded);
        let keyed = [("idempotency-key", "nothing-here")];
        let (status, _, body) = call(
            &router,
            send("DELETE", "/api/zones/nothing-here", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(rows(), recorded + 1);
        let (status, _, body) = call(
            &router,
            send("DELETE", "/api/zones/nothing-here", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert_eq!(rows(), recorded + 1);
        assert_eq!(manager.generations().current().unwrap(), Some(before));
        let keyed = [("idempotency-key", "delete-static")];
        let (status, _, first) = call(
            &router,
            send("DELETE", "/api/zones/static-zone", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let (status, _, again) = call(
            &router,
            send("DELETE", "/api/zones/static-zone", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["revision"], again["revision"]);
        assert_eq!(first["command"], again["command"]);
        assert_eq!(
            manager.generations().current().unwrap(),
            first["revision"].as_u64()
        );
    }

    /// A deletion written against a revision that moved is a 409 with the current one, and the
    /// zone stays.
    #[tokio::test]
    async fn a_stale_revision_is_a_conflict() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let current = manager.generations().current().unwrap().unwrap();
        let stale = format!("\"{}\"", current - 1);
        let (status, _, body) = call(
            &router,
            send(
                "DELETE",
                "/api/zones/static-zone",
                &[("if-match", &stale)],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(ids(&router).await.contains(&String::from("static-zone")));
    }

    /// A viewer may not delete, a caller with no credential meets 401 whatever the path, and a
    /// path that is no id is a 400 for a writer.
    #[tokio::test]
    async fn a_deletion_needs_a_writer_before_the_path() {
        let (_dir, viewer, _manager) = four_zones_as(Role::Viewer);
        let (status, _, body) =
            call(&viewer, send("DELETE", "/api/zones/static-zone", &[], "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let anonymous = Request::builder()
            .method("DELETE")
            .uri("/api/zones/%FF")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = call(&viewer, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let (_dir, writer, _manager) = four_zones_as(Role::Operator);
        let (status, _, body) = call(&writer, send("DELETE", "/api/zones/%FF", &[], "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(ids(&writer).await.contains(&String::from("static-zone")));
    }

    /// A static stub `lab` of `lab.example`, which holds `zone.toml` and `records.zone` as a
    /// primary does.
    fn with_stub(manager: &config::ConfigManager) {
        let file = |name: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/lab/{name}")),
            content: content.into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("lab-stub").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        file("zone.toml", "name = \"lab.example\"\nkind = \"stub\"\n"),
                        file(
                            "records.zone",
                            "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
                        ),
                    ]),
                },
                260,
            )
            .unwrap();
    }

    fn holds_stub(manager: &config::ConfigManager) -> bool {
        let snapshot = manager.live().unwrap().snapshot();
        snapshot
            .stubs
            .iter()
            .any(|stub| stub.id().as_str() == "lab")
    }

    /// A stub is no zone of an operator: its deletion is a 404 with a key or without one, no change
    /// reaches the applier, and the stub stays. Review found a keyed deletion that
    /// deleted the stub.
    #[tokio::test]
    async fn a_stub_is_not_deleted() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_stub(&manager);
        assert!(holds_stub(&manager));
        let rows = || manager.audit(0, 1000).unwrap().len();
        let recorded = rows();
        for headers in [&[][..], &[("idempotency-key", "drop-lab")][..]] {
            let (status, _, body) =
                call(&router, send("DELETE", "/api/zones/lab", headers, "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{headers:?}: {body}");
        }
        // The refusal of the key alone is recorded, and no change reaches the applier.
        assert_eq!(rows(), recorded + 1);
        assert!(holds_stub(&manager));
    }

    /// A deletion is one command whatever files its zone holds: a zone with an `$INCLUDE` file is
    /// deleted, a zone is made again under its id, and the old key answers the first deletion and
    /// deletes nothing. Review found the retry deleting the new zone.
    #[tokio::test]
    async fn a_repeat_of_a_deletion_does_not_delete_a_zone_made_again() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let make = |name: &str, files: &[(&str, &str)]| {
            let payload = config::Payload::Batch(
                files
                    .iter()
                    .map(|(file, content)| config::Payload::CreateFile {
                        path: std::path::PathBuf::from(format!("zones/split-zone/{file}")),
                        content: (*content).into(),
                    })
                    .collect(),
            );
            manager
                .submit(
                    config::Command {
                        id: config::CommandId::new(name).unwrap(),
                        origin: tadoru_core::ChangeOrigin::Filesystem,
                        revision: None,
                        payload,
                    },
                    270,
                )
                .unwrap();
        };
        let meta = "name = \"split.test\"\nkind = \"primary\"\n";
        let soa = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n";
        make(
            "split",
            &[
                ("zone.toml", meta),
                ("records.zone", &format!("{soa}$INCLUDE hosts.zone\n")),
                ("hosts.zone", "ns.split.test. IN A 192.0.2.1\n"),
            ],
        );
        let keyed = [("idempotency-key", "drop-split")];
        let (status, _, first) =
            call(&router, send("DELETE", "/api/zones/split-zone", &keyed, "")).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        make(
            "split-again",
            &[
                ("zone.toml", meta),
                ("records.zone", &format!("{soa}ns IN A 192.0.2.1\n")),
            ],
        );
        let made = manager.generations().current().unwrap();
        let (status, _, again) =
            call(&router, send("DELETE", "/api/zones/split-zone", &keyed, "")).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
        assert_eq!(first["revision"], again["revision"]);
        assert_eq!(manager.generations().current().unwrap(), made);
        assert!(ids(&router).await.contains(&String::from("split-zone")));
    }

    /// Put back a view of the zones from before the last change, as a route that read the view
    /// just before another writer landed sees it.
    fn stale_view(manager: &config::ConfigManager, view: &config::command::view::ZoneView) {
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            std::sync::Arc::clone(&view.snapshot),
            view.zones().cloned().map_err(std::sync::Arc::from),
        ));
    }

    /// Replace the primary `static-zone` with a static stub of the same id, as another writer can
    /// between the check of a route and its submit.
    fn turn_into_a_stub(manager: &config::ConfigManager) {
        let file = |name: &str, content: &str| config::Payload::ReplaceFile {
            path: std::path::PathBuf::from(format!("zones/static-zone/{name}")),
            content: content.into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("static-to-stub").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        file("zone.toml", "name = \"static.test\"\nkind = \"stub\"\n"),
                        file(
                            "records.zone",
                            "static.test. 300 IN NS ns.static.test.\nns.static.test. 300 IN A 192.0.2.9\n",
                        ),
                    ]),
                },
                280,
            )
            .unwrap();
    }

    fn stub_of_static(manager: &config::ConfigManager) -> bool {
        let snapshot = manager.live().unwrap().snapshot();
        snapshot
            .stubs
            .iter()
            .any(|stub| stub.id().as_str() == "static-zone")
    }

    /// A route that checked a primary against a revision that another writer moved, so that the
    /// zone is now a stub, checks again rather than submitting what it checked: a deletion and a
    /// change answer 404, and the stub stays as it is. Review found the stub deleted or changed
    /// by a check made before it.
    #[tokio::test]
    async fn a_change_that_lands_after_the_check_is_checked_again() {
        for (method, body) in [("DELETE", "")] {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            let before = manager.zone_view().unwrap();
            turn_into_a_stub(&manager);
            assert!(stub_of_static(&manager));
            let revision = manager.generations().current().unwrap();
            stale_view(&manager, &before);
            let json = [("content-type", "application/json")];
            let (status, _, answer) =
                call(&router, send(method, "/api/zones/static-zone", &json, body)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {answer}");
            assert!(stub_of_static(&manager), "{method}");
            assert_eq!(
                manager.generations().current().unwrap(),
                revision,
                "{method}"
            );
            let stub = manager.live().unwrap().snapshot();
            let stub = stub
                .stubs
                .iter()
                .find(|stub| stub.id().as_str() == "static-zone")
                .unwrap();
            assert!(stub.enabled(), "{method}");
        }
    }

    /// A request that names the newest revision in `If-Match` is still held to the view that its
    /// route checked: with `Live` at the revision that turned the primary into a stub and the view
    /// of the zones a revision behind, a deletion and a change that name the newest revision check
    /// again and answer 404, and the stub stays. Review found `If-Match` dropping the base.
    #[tokio::test]
    async fn if_match_does_not_skip_the_revision_of_the_check() {
        for (method, body) in [("DELETE", "")] {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            let before = manager.zone_view().unwrap();
            turn_into_a_stub(&manager);
            let revision = manager.generations().current().unwrap().unwrap();
            stale_view(&manager, &before);
            let newest = format!("\"{revision}\"");
            let headers = [
                ("content-type", "application/json"),
                ("if-match", newest.as_str()),
            ];
            let (status, _, answer) = call(
                &router,
                send(method, "/api/zones/static-zone", &headers, body),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {answer}");
            assert!(stub_of_static(&manager), "{method}");
            assert_eq!(
                manager.generations().current().unwrap(),
                Some(revision),
                "{method}"
            );
        }
    }

    /// A refusal of a check meets `If-Match` first: a stale one is the 409 of a revision that moved,
    /// and one that does not read is a 400, before the 404 of a zone that is not there.
    #[tokio::test]
    async fn a_refusal_meets_if_match_first() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let current = manager.generations().current().unwrap().unwrap();
        let stale = format!("\"{}\"", current - 1);
        let (status, _, body) = call(
            &router,
            send(
                "DELETE",
                "/api/zones/nothing-here",
                &[("if-match", &stale)],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/stale-revision"), "{body}");
        let (status, _, body) = call(
            &router,
            send(
                "DELETE",
                "/api/zones/nothing-here",
                &[("if-match", "many")],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    /// Where the record of the revision that the route checked does not say which files the zone
    /// holds, the deletion is a 500 and nothing is submitted or recorded.
    #[tokio::test]
    async fn a_deletion_whose_files_cannot_be_listed_submits_nothing() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let view = manager.zone_view().unwrap();
        let mut snapshot = (*view.snapshot).clone();
        snapshot.revision = 999;
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            std::sync::Arc::new(snapshot),
            view.zones().cloned().map_err(std::sync::Arc::from),
        ));
        let rows = manager.audit(0, 1000).unwrap().len();
        let revision = manager.generations().current().unwrap();
        for headers in [&[][..], &[("idempotency-key", "drop-unlisted")][..]] {
            let (status, _, body) = call(
                &router,
                send("DELETE", "/api/zones/static-zone", headers, ""),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{headers:?}: {body}"
            );
        }
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
        assert_eq!(manager.generations().current().unwrap(), revision);
        assert!(ids(&router).await.contains(&String::from("static-zone")));
    }
}
