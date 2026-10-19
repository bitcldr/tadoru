//! The routes of the zones of an operator (`09-authoritative-zones/07-zone-types.md`): the list,
//! and one zone. Both read the revision that the server runs, with the zones that its updates
//! published since, and write nothing.
//!
//! A credential is the one way in. The socket alone admits no caller here, because ADR-025 admits
//! the peer credential only for the routes that it names.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use serde::Serialize;

use crate::problem::Problem;
use crate::routes::{ZoneState, now_seconds, tagged};
use crate::{ApiState, auth};

/// One zone of an operator, as the server runs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneRow {
    /// The id of the zone, the name of its directory under `zones/`.
    pub id: String,
    /// The apex of the zone, with its final dot.
    pub name: String,
    /// What kind of zone it is.
    pub kind: ZoneKind,
    /// Whether `zone.toml` turns the zone on. A zone turned off answers no name.
    pub enabled: bool,
    /// How the records of the zone change.
    pub state: ZoneEdits,
    /// When the freeze was made, in seconds since 1970. Present for a frozen zone alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frozen_since: Option<u64>,
    /// What the zone answers where it is not served as usual: turned off, stopped for its
    /// journal, at its files, or unsettled. Absent where the zone answers from its records and
    /// takes the changes that its state says.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serving: Option<ZoneState>,
    /// Why the zone is not served as usual, in plain words. Present with `serving` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The serial of the SOA record of the zone.
    pub serial: u32,
    /// How many records the zone holds: the records that it serves, or for a zone turned off the
    /// records that it serves once it is turned on. Absent for a zone stopped for its journal,
    /// because the server keeps the name of such a zone alone until a start replays it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub records: Option<usize>,
    /// How many records `;off` lines turn off, counted as `records` is, and absent where it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub records_off: Option<usize>,
}

/// What kind of zone it is. This build serves primary zones alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// The records are in `records.zone` of this server.
    Primary,
}

/// How the records of a zone change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneEdits {
    /// `zone.toml` names an update policy, so dynamic updates change the records, and a hand edit
    /// of its files waits for a freeze.
    Dynamic,
    /// The zone is frozen: it takes no update and no change through the API, and an edit of its
    /// files waits for the thaw.
    Frozen,
    /// No update policy: the records change through the files alone.
    Static,
}

/// The zones of an operator, by id.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/zones",
    tag = "zones",
    responses(
        (
            status = 200,
            body = Vec<ZoneRow>,
            description = "Each zone of an operator that the running revision holds, by id. A zone that the server holds itself, such as `localhost`, is not listed",
            headers(("etag" = String, description = "The revision this answer is from")),
            example = json!([{"id": "example-net", "name": "example.net.", "kind": "primary", "enabled": true, "state": "dynamic", "serial": 2026101801, "records": 12, "records_off": 1}, {"id": "lab-test", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "frozen", "frozen_since": 1789137404, "serial": 7, "records": 3, "records_off": 0}]),
        ),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read of the zones did not finish"),
    ),
)]
pub async fn list(State(state): State<ApiState>, headers: HeaderMap) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }
    match rows(&state, None) {
        Ok((revision, rows)) => tagged(revision, Json(rows)),
        Err(problem) => problem.into_response(),
    }
}

/// One zone of an operator.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/zones/{id}",
    tag = "zones",
    params(("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`")),
    responses(
        (
            status = 200,
            body = ZoneRow,
            description = "The zone, as the list shows it",
            headers(("etag" = String, description = "The revision this answer is from")),
            example = json!({"id": "example-net", "name": "example.net.", "kind": "primary", "enabled": true, "state": "static", "serial": 2026101801, "records": 12, "records_off": 0}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone: lower-case letters, digits and hyphens, 40 at most"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read of the zones did not finish"),
    ),
)]
pub async fn one(
    State(state): State<ApiState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, now_seconds()) {
        return problem.into_response();
    }
    let id = match zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    match rows(&state, Some(&id)) {
        Ok((revision, rows)) => match rows.into_iter().next() {
            Some(row) => tagged(revision, Json(row)),
            None => Problem::not_found(format!("no zone {id}")).into_response(),
        },
        Err(problem) => problem.into_response(),
    }
}

/// The rows of the zones of an operator in the view that the applier last published, by id, or of
/// the one zone `only`, with the revision they come from. The view is one pointer with no lock,
/// and its snapshot and its states belong to one moment. A view whose states do not read, such as
/// one whose revision has no record that reads, is a 503 rather than a zone that reads as healthy.
fn rows(state: &ApiState, only: Option<&zone::ZoneId>) -> Result<(u64, Vec<ZoneRow>), Problem> {
    let view = view_of(state)?;
    let statuses = statuses_of(&view)?;
    let mut rows: Vec<ZoneRow> = view
        .snapshot
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .filter(|zone| only.is_none_or(|only| zone.id() == only))
        .map(|zone| {
            let serving = statuses
                .get(zone.id())
                .and_then(|status| status.serving.as_ref());
            row_of(
                zone,
                serving.map(|(state, reason)| (*state, reason.as_ref())),
            )
        })
        .collect();
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok((view.snapshot.revision, rows))
}

/// The view of the zones that the applier last published, or a 503 before the first.
fn view_of(state: &ApiState) -> Result<Arc<config::command::view::ZoneView>, Problem> {
    state
        .config
        .zone_view()
        .ok_or_else(|| Problem::unavailable("the state of the zones is not published yet"))
}

/// The state of each zone of `view`, or a 503 that says why the states do not read.
fn statuses_of(
    view: &config::command::view::ZoneView,
) -> Result<&std::collections::BTreeMap<zone::ZoneId, config::command::view::ZoneStatus>, Problem> {
    view.zones()
        .map_err(|why| Problem::unavailable(format!("the state of the zones is not known: {why}")))
}

/// The row of `zone`, with the state that the journal or `zone.toml` gives it where it is not
/// served as usual.
fn row_of(zone: &zone::Zone, serving: Option<(config::ZoneState, &str)>) -> ZoneRow {
    let frozen = zone.frozen();
    let state = match (frozen, zone.policy()) {
        (Some(_), _) => ZoneEdits::Frozen,
        (None, Some(_)) => ZoneEdits::Dynamic,
        (None, None) => ZoneEdits::Static,
    };
    ZoneRow {
        id: zone.id().as_str().to_owned(),
        name: zone.apex().to_string(),
        kind: ZoneKind::Primary,
        enabled: zone.enabled(),
        state,
        frozen_since: frozen.map(|frozen| frozen.since),
        serving: serving.map(|(state, _)| match state {
            config::ZoneState::Off => ZoneState::Off,
            config::ZoneState::Stopped => ZoneState::Stopped,
            config::ZoneState::AtFiles => ZoneState::AtFiles,
            config::ZoneState::Unsettled => ZoneState::Unsettled,
        }),
        reason: serving.map(|(_, reason)| reason.to_owned()),
        serial: zone.soa().serial,
        records: zone.stopped().is_none().then(|| zone.records()),
        records_off: zone.stopped().is_none().then(|| zone.turned_off().len()),
    }
}

/// The id of the zone that `path` names, or the problem that says why it names none. The id names
/// a directory, so nothing uses it before this. A caller asks for the credential first, so a path
/// that does not read tells a stranger nothing.
fn zone_id(path: Result<Path<String>, PathRejection>) -> Result<zone::ZoneId, Problem> {
    let Ok(Path(text)) = path else {
        return Err(Problem::bad_request(
            "the path does not read as the id of a zone",
        ));
    };
    zone::ZoneId::new(&text)
        .map_err(|why| Problem::bad_request(format!("{text:?} is not the id of a zone: {why}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    /// The status, the entity tag and the body of one request.
    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Option<String>, String) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let tag = response
            .headers()
            .get(header::ETAG)
            .map(|tag| tag.to_str().unwrap().to_owned());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, tag, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// A read with the token of the test server.
    fn get(path: &str) -> Request<Body> {
        Request::builder()
            .uri(path)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(Body::empty())
            .unwrap()
    }

    /// A server whose caller is a viewer, with four zones: `static-zone` with a record turned off,
    /// `dynamic-zone` with an update policy, `frozen-zone` frozen at 300, and `off-zone` that
    /// `zone.toml` turns off.
    fn four_zones() -> (tempfile::TempDir, Router) {
        let (dir, router, _manager) = four_zones_with_manager();
        (dir, router)
    }

    /// [`four_zones`], with the manager.
    fn four_zones_with_manager() -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
        let (dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
        let records = |extra: &str| {
            format!(
                "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{extra}"
            )
        };
        let meta =
            |apex: &str, extra: &str| format!("name = \"{apex}\"\nkind = \"primary\"\n{extra}");
        let mut files = Vec::new();
        for (id, apex, meta_extra, records_extra) in [
            (
                "static-zone",
                "static.test",
                "",
                ";off www IN A 192.0.2.9\nwww IN A 192.0.2.8\n",
            ),
            (
                "dynamic-zone",
                "dynamic.test",
                "[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"dynamic.test\"]\ntypes = [\"*\"]\n",
                "",
            ),
            ("frozen-zone", "frozen.test", "", ""),
            (
                "off-zone",
                "off.test",
                "enabled = false\n",
                ";off www IN A 192.0.2.7\n",
            ),
        ] {
            files.push(config::Payload::CreateFile {
                path: std::path::PathBuf::from(format!("zones/{id}/zone.toml")),
                content: meta(apex, meta_extra),
            });
            files.push(config::Payload::CreateFile {
                path: std::path::PathBuf::from(format!("zones/{id}/records.zone")),
                content: records(records_extra),
            });
        }
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "tester".into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("four-zones").unwrap(),
                    origin: origin.clone(),
                    revision: None,
                    payload: config::Payload::Batch(files),
                },
                200,
            )
            .unwrap();
        manager
            .freeze(
                &zone::ZoneId::new("frozen-zone").unwrap(),
                config::CommandId::new("freeze").unwrap(),
                origin,
                300,
            )
            .unwrap();
        (dir, crate::router(state), manager)
    }

    /// The list holds each zone of an operator by id, with its kind, its state, its freeze, its
    /// serving state and its counts, and the revision as its entity tag.
    #[tokio::test]
    async fn the_zones_are_listed_with_their_state() {
        let (_dir, router) = four_zones();
        let (status, tag, body) = call(&router, get("/api/zones")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(tag.is_some_and(|tag| tag.starts_with('"')), "no entity tag");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = rows.as_array().unwrap().clone();
        let ids: Vec<&str> = rows.iter().map(|row| row["id"].as_str().unwrap()).collect();
        assert_eq!(
            ids,
            ["dynamic-zone", "frozen-zone", "off-zone", "static-zone"]
        );
        let row = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap().clone();
        assert_eq!(row("dynamic-zone")["state"], "dynamic");
        assert_eq!(row("dynamic-zone")["name"], "dynamic.test.");
        assert_eq!(row("dynamic-zone")["kind"], "primary");
        let frozen = row("frozen-zone");
        assert_eq!(frozen["state"], "frozen", "{frozen}");
        assert_eq!(frozen["frozen_since"], 300);
        let off = row("off-zone");
        assert_eq!(off["enabled"], false);
        assert_eq!(off["serving"], "off", "{off}");
        assert!(
            off["reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty())
        );
        let plain = row("static-zone");
        assert_eq!(plain["state"], "static");
        assert_eq!(plain["serial"], 7);
        assert_eq!(plain["records"], 4, "{plain}");
        assert_eq!(plain["records_off"], 1);
        assert!(plain.get("serving").is_none() && plain.get("frozen_since").is_none());
    }

    /// One zone is read by its id. An id that names no zone is a 404, and a path that is no id
    /// is a 400 before anything reads it.
    #[tokio::test]
    async fn one_zone_is_read_by_its_id() {
        let (_dir, router) = four_zones();
        let (status, tag, body) = call(&router, get("/api/zones/frozen-zone")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(tag.is_some());
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(row["id"], "frozen-zone");
        assert_eq!(row["state"], "frozen");
        let (status, _, body) = call(&router, get("/api/zones/no-zone")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        for path in ["/api/zones/%2e%2e", "/api/zones/a.b", "/api/zones/a%2Fb"] {
            let (status, _, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        }
    }

    /// Both routes need a credential: a request with none, and not from the socket, is a 401.
    #[tokio::test]
    async fn the_zone_routes_need_a_credential() {
        let (_dir, router) = four_zones();
        for path in ["/api/zones", "/api/zones/static-zone"] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            let (status, _, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
        }
    }

    /// The socket alone admits no caller: a request from a peer of the socket with no credential
    /// is a 401 on both routes.
    #[tokio::test]
    async fn a_caller_on_the_socket_needs_a_credential() {
        let (_dir, router) = four_zones();
        for path in ["/api/zones", "/api/zones/static-zone"] {
            let mut request = Request::builder().uri(path).body(Body::empty()).unwrap();
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            let (status, _, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
        }
    }

    /// A path that does not read as text meets the credential first: a 401 without one, and a 400
    /// problem with one.
    #[tokio::test]
    async fn a_path_that_does_not_read_meets_the_credential_first() {
        let (_dir, router) = four_zones();
        for path in ["/api/zones/%FF"] {
            let bare = Request::builder().uri(path).body(Body::empty()).unwrap();
            let (status, _, body) = call(&router, bare).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "{path}"
            );
        }
    }

    /// A zone turned off counts the records that it serves once it is turned on, its record
    /// turned off as well. A zone stopped for its journal counts nothing, because the server
    /// keeps its name alone.
    #[tokio::test]
    async fn the_counts_follow_what_the_zone_holds() {
        let (_dir, router) = four_zones();
        let (_, _, body) = call(&router, get("/api/zones/off-zone")).await;
        let off: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(off["records"], 3, "{off}");
        assert_eq!(off["records_off"], 1, "{off}");

        let text = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\n;off www IN A 192.0.2.7\n";
        let held = zone::Zone::read(
            zone::ZoneId::new("stopped-zone").unwrap(),
            dns_proto::Name::from_text("stopped.test").unwrap(),
            text,
        )
        .unwrap();
        let stopped = held.with_stopped(Arc::from("its journal is lost"));
        let row = super::row_of(
            &stopped,
            Some((config::ZoneState::Stopped, "its journal is lost")),
        );
        assert_eq!((row.records, row.records_off), (None, None), "{row:?}");
        let row = super::row_of(&stopped.clone().with_enabled(true), None);
        assert!(row.records.is_none());
    }

    /// A view whose states do not read, such as one whose revision has no record that reads,
    /// answers a 503 problem on both routes, never a healthy zone.
    #[tokio::test]
    async fn states_that_do_not_read_are_a_503() {
        let (_dir, router, manager) = four_zones_with_manager();
        let snapshot = manager.zone_view().unwrap().snapshot.clone();
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            snapshot,
            Err(Arc::from("revision 3 has no record that reads")),
        ));
        for path in ["/api/zones", "/api/zones/static-zone"] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "{path}"
            );
        }
    }

    /// The schema declares the counts and the serving state of a row as optional and never null.
    #[test]
    fn the_optional_fields_of_a_row_are_never_null() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let row = &document["components"]["schemas"]["ZoneRow"];
        let required: Vec<&str> = row["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap())
            .collect();
        for field in ["records", "records_off", "serving"] {
            assert!(!required.contains(&field), "{field} is required");
            let schema = &row["properties"][field];
            assert!(
                !schema.to_string().contains("null"),
                "{field} is nullable: {schema}"
            );
        }
    }
}
