//! The routes that read the zones of an operator (`09-authoritative-zones/07-zone-types.md`): the
//! list, one zone, the records of a zone in pages, and its export. Each reads the revision that the
//! server runs, with the zones that its updates published since, and writes nothing. The list and
//! one zone hold the stub zones too.
//!
//! A credential of any role reads them. The kernel's word on the socket proves a caller here too,
//! for the server's own uid and root, and a credential that arrives wins over it (ADR-087,
//! extending ADR-025).

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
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
    /// The serial of the SOA record of the zone. Absent for a stub zone, which serves no SOA of
    /// its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serial: Option<u32>,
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

/// What kind of zone it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// The records are in `records.zone` of this server.
    Primary,
    /// A stub zone: no answer of its own, only the servers that the walk starts at for the names
    /// under it (ADR-072). It takes no update and no change of records, so its `state` is
    /// `static`.
    Stub,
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
/// Role: any role, or the server's own uid or root on the socket.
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
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read of the zones did not finish"),
    ),
)]
pub async fn list(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds()) {
        return problem.into_response();
    }
    match rows(&state, None) {
        Ok((revision, rows)) => tagged(revision, Json(rows)),
        Err(problem) => problem.into_response(),
    }
}

/// One zone of an operator.
///
/// Role: any role, or the server's own uid or root on the socket.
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
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read of the zones did not finish"),
    ),
)]
pub async fn one(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds()) {
        return problem.into_response();
    }
    let id = match zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let view = match view_of(&state) {
        Ok(view) => view,
        Err(problem) => return problem.into_response(),
    };
    match rows_in(&view, Some(&id)) {
        Ok(rows) => match rows.into_iter().next() {
            Some(row) => tagged(view.snapshot.revision, Json(row)),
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
    Ok((view.snapshot.revision, rows_in(&view, only)?))
}

/// The rows of [`rows`], from `view`: the zones of an operator, and the stub zones, by id.
fn rows_in(
    view: &config::command::view::ZoneView,
    only: Option<&zone::ZoneId>,
) -> Result<Vec<ZoneRow>, Problem> {
    let statuses = statuses_of(view)?;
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
    rows.extend(
        view.snapshot
            .stubs
            .iter()
            .filter(|stub| only.is_none_or(|only| stub.id() == only))
            .map(stub_row_of),
    );
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rows)
}

/// The row of the stub zone `stub`. A stub takes no update, so its state is `static`, and it has
/// no serial and no records of its own. A stub that `zone.toml` turns off is `off`.
fn stub_row_of(stub: &zone::StubZone) -> ZoneRow {
    ZoneRow {
        id: stub.id().as_str().to_owned(),
        name: stub.apex().to_string(),
        kind: ZoneKind::Stub,
        enabled: stub.enabled(),
        state: ZoneEdits::Static,
        frozen_since: None,
        serving: (!stub.enabled()).then_some(ZoneState::Off),
        reason: (!stub.enabled()).then(|| {
            String::from("`zone.toml` turns the stub zone off, so no walk starts at its servers")
        }),
        serial: None,
        records: None,
        records_off: None,
    }
}

/// The 404 of a route that serves zones with records alone, for zone `id` that `snapshot` does not
/// hold as such a zone. A stub zone, which the list holds, is named as one, so a client does not
/// read it as a zone that is gone.
pub(crate) fn no_zone(snapshot: &config::Snapshot, id: &zone::ZoneId) -> Problem {
    match snapshot.stubs.iter().any(|stub| stub.id() == id) {
        true => Problem::not_found(format!(
            "{id} is a stub zone, which holds no records, and this route serves zones with records \
             alone"
        )),
        false => Problem::not_found(format!("no zone {id}")),
    }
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
        serial: Some(zone.soa().serial),
        records: zone.stopped().is_none().then(|| zone.records()),
        records_off: zone.stopped().is_none().then(|| zone.turned_off().len()),
    }
}

/// The most records one page of `GET /api/zones/{id}/records` carries.
pub const MAX_RECORDS_PAGE: usize = 1000;

/// Which page of the records of a zone. All three are optional query parameters.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RecordsAt {
    /// Where the page starts: `next` of the page before. Left out, the first page. A page after
    /// the first names the `version` of the page before too.
    #[param(example = 1000)]
    pub from: Option<usize>,
    /// How many records at most. A thousand by default, which is also the most one page carries.
    #[param(example = 100)]
    pub limit: Option<usize>,
    /// The version of the page before, so this page comes from the same records. A version that
    /// moved since is a 409, and the reader starts again from the first page. Left out, the page
    /// is of the records as they stand, which only the first page can be.
    #[param(example = "5f0c6a8d21e94b7a8c3f1d2e4b6a9c0d")]
    pub version: Option<String>,
}

/// One page of the records of a zone at its head, with the version they belong to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RecordsPage {
    /// The id of the zone.
    pub zone: String,
    /// The version of the records, opaque to a client. Only the cursor of the pages reads it: a
    /// page after the first names it, so the page comes from the same records. It promises
    /// nothing else, and a new revision moves it though the records stay. The entity tag carries
    /// the same value, and no route takes it as a condition.
    pub version: String,
    /// The records of the page, in the order of the zone: owner, type, then the text.
    pub records: Vec<RecordLine>,
    /// Where the next page starts, as `from`. Absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub next: Option<usize>,
}

/// One record of a zone, as a line of the master file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RecordLine {
    /// The record: owner, lifetime, class, type and data, with every name absolute. The data is in
    /// the text form where the reader of a zone file takes it, and in the generic form of RFC 3597
    /// otherwise, so the line reads back into the same record.
    pub record: String,
    /// Whether an `;off` line turns the record off, so the zone keeps it and serves nothing of it.
    pub off: bool,
}

/// The records of a zone at its head, in pages.
///
/// Role: any role, or the server's own uid or root on the socket.
#[utoipa::path(
    get,
    path = "/api/zones/{id}/records",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        RecordsAt,
    ),
    responses(
        (
            status = 200,
            body = RecordsPage,
            description = "One page of the records the zone serves and the records it turns off, with every update applied",
            headers(("etag" = String, description = "The version of the records, opaque, which only the cursor of the pages reads")),
            example = json!({"zone": "example-net", "version": "5f0c6a8d21e94b7a8c3f1d2e4b6a9c0d", "records": [{"record": "example.net. 3600 IN NS ns.example.net.", "off": false}, {"record": "www.example.net. 300 IN A 192.0.2.9", "off": true}], "next": 2}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, the page asks for no record, or a page after the first names no version"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The page names a version that moved, so it cannot come from the same records as the page before"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The records of the zone are not known: the zone is stopped for its journal, its last update did not settle, or the state of the zones does not read"),
    ),
)]
pub async fn records(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    asked: Result<axum::extract::Query<RecordsAt>, QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds()) {
        return problem.into_response();
    }
    let id = match zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `from` and `limit`, two numbers, and `version`",
        )
        .into_response();
    };
    let limit = asked
        .limit
        .unwrap_or(MAX_RECORDS_PAGE)
        .min(MAX_RECORDS_PAGE);
    if limit == 0 {
        return Problem::bad_request("a page of no record").into_response();
    }
    let from = asked.from.unwrap_or(0);
    // A page after the first must come from the records of the first, which only a version says.
    if from > 0 && asked.version.is_none() {
        return Problem::bad_request("a page after the first names the version of the page before")
            .into_response();
    }
    let view = match view_of(&state) {
        Ok(view) => view,
        Err(problem) => return problem.into_response(),
    };
    let (version, zone) = match at_head(&view, &id) {
        Ok(read) => read,
        Err(problem) => return problem.into_response(),
    };
    if let Some(asked) = asked.version
        && asked != version
    {
        return Problem::new(
            axum::http::StatusCode::CONFLICT,
            "version-moved",
            "The records moved",
            format!(
                "the records are at version {version}, not {asked}. Read again from the first \
                 page"
            ),
        )
        .into_response();
    }
    let lines = lines_of(zone);
    let next = (from.saturating_add(limit) < lines.len()).then(|| from + limit);
    let records: Vec<RecordLine> = lines.into_iter().skip(from).take(limit).collect();
    let page = RecordsPage {
        zone: id.as_str().to_owned(),
        version: version.clone(),
        records,
        next,
    };
    entity(&version, Json(page))
}

/// The zone at its head as a master file.
///
/// The text is the one that BIND and Knot read, with every record turned off as its `;off` line.
/// ANAME lines are the exception: only this server reads them, and another server refuses them.
///
/// Role: any role, or the server's own uid or root on the socket.
#[utoipa::path(
    get,
    path = "/api/zones/{id}/export",
    tag = "zones",
    params(("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`")),
    responses(
        (
            status = 200,
            body = String,
            content_type = "text/dns",
            description = "The zone as master file text, with every update applied. It reads back into the same zone",
            headers(("etag" = String, description = "The version of the records the text holds, opaque, which only the cursor of the pages reads")),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The records of the zone are not known: the zone is stopped for its journal, its last update did not settle, or the state of the zones does not read"),
    ),
)]
pub async fn export(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds()) {
        return problem.into_response();
    }
    let id = match zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let view = match view_of(&state) {
        Ok(view) => view,
        Err(problem) => return problem.into_response(),
    };
    match at_head(&view, &id) {
        Ok((version, zone)) => entity(
            &version,
            (
                [(axum::http::header::CONTENT_TYPE, "text/dns")],
                zone.export(),
            ),
        ),
        Err(problem) => problem.into_response(),
    }
}

/// The id of the zone that `path` names, or the problem that says why it names none. The id names
/// a directory, so nothing uses it before this. A caller asks for the credential first, so a path
/// that does not read tells a stranger nothing.
pub(crate) fn zone_id(path: Result<Path<String>, PathRejection>) -> Result<zone::ZoneId, Problem> {
    let Ok(Path(text)) = path else {
        return Err(Problem::bad_request(
            "the path does not read as the id of a zone",
        ));
    };
    zone::ZoneId::new(&text)
        .map_err(|why| Problem::bad_request(format!("{text:?} is not the id of a zone: {why}")))
}

/// The version of the records of zone `id` in `view`, and the zone at its head, borrowed from the
/// view. A zone that the view does not hold as a zone of an operator is a 404. A zone whose records
/// are not known is a 503: one stopped for its journal holds no record, and one whose last update
/// did not settle serves records that nothing names.
fn at_head<'v>(
    view: &'v config::command::view::ZoneView,
    id: &zone::ZoneId,
) -> Result<(String, &'v zone::Zone), Problem> {
    let statuses = statuses_of(view)?;
    let Some(zone) = view
        .snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
    else {
        return Err(no_zone(&view.snapshot, id));
    };
    if let Some(reason) = zone.stopped() {
        return Err(Problem::unavailable(format!(
            "zone {id} is stopped for its journal, so its records are not known: {reason}"
        )));
    }
    let version = statuses
        .get(id)
        .and_then(|status| status.records_version(view.snapshot.revision))
        .ok_or_else(|| {
            Problem::unavailable(format!(
                "the last update of zone {id} did not settle, so its records are not known \
                 until the next start"
            ))
        })?;
    Ok((version, zone))
}

/// An answer with `version` as its entity tag.
fn entity(version: &str, body: impl axum::response::IntoResponse) -> axum::response::Response {
    ([(axum::http::header::ETAG, format!("\"{version}\""))], body).into_response()
}

/// Every record of `zone`, served and turned off, its ANAME records included, in the order of a
/// page: owner, type, then the text.
fn lines_of(zone: &zone::Zone) -> Vec<RecordLine> {
    let mut keyed: Vec<(String, String, RecordLine)> = Vec::new();
    let line = |owner: &dns_proto::Name<'_>, rtype: String, record: String, off: bool| {
        (
            owner.to_string().to_ascii_lowercase(),
            rtype,
            RecordLine { record, off },
        )
    };
    for record in zone.holds() {
        keyed.push(line(
            &record.name,
            record.rdata.record_type().to_string(),
            zone::Zone::master_line(record),
            false,
        ));
    }
    for record in zone.turned_off() {
        keyed.push(line(
            &record.name,
            record.rdata.record_type().to_string(),
            zone::Zone::master_line(record),
            true,
        ));
    }
    for owner in zone.anames() {
        for target in owner.targets() {
            keyed.push(line(
                owner.name(),
                String::from("ANAME"),
                format!("{} {} IN ANAME {target}", owner.name(), owner.ttl()),
                false,
            ));
        }
    }
    keyed.sort_by(|a, b| (&a.0, &a.1, &a.2.record).cmp(&(&b.0, &b.1, &b.2.record)));
    keyed.into_iter().map(|(_, _, line)| line).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    /// The status, the entity tag and the body of one request.
    pub(crate) async fn call(
        router: &Router,
        request: Request<Body>,
    ) -> (StatusCode, Option<String>, String) {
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
    pub(crate) fn get(path: &str) -> Request<Body> {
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
        four_zones_as(Role::Viewer)
    }

    /// [`four_zones`], with the manager, for a caller of `role`.
    pub(crate) fn four_zones_as(
        role: Role,
    ) -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
        let (dir, state, manager) = four_zones_state(role);
        (
            dir,
            crate::testing::router(state, crate::Door::Socket),
            manager,
        )
    }

    /// [`four_zones_as`], with the state of the API in place of its router, for a test that calls
    /// a part of a route.
    pub(crate) fn four_zones_state(
        role: Role,
    ) -> (
        tempfile::TempDir,
        crate::ApiState,
        Arc<config::ConfigManager>,
    ) {
        let (dir, state, manager, _token) = crate::testing::served_as(role);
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
        (dir, state, manager)
    }

    /// A server whose caller has `role`, with the zone `home-zone` and three stub zones: the
    /// static `corp-stub`, `lab-stub` that learns its servers from 192.0.2.9, and `off-stub` that
    /// `zone.toml` turns off.
    fn with_stubs_as(role: Role) -> (tempfile::TempDir, Router) {
        let (dir, state, manager, _token) = crate::testing::served_as(role);
        let file = |id: &str, name: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
            content: content.into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("stubs").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        file("home-zone", "zone.toml", "name = \"home.test\"\nkind = \"primary\"\n"),
                        file(
                            "home-zone",
                            "records.zone",
                            "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                             ns IN A 192.0.2.1\n",
                        ),
                        file("corp-stub", "zone.toml", "name = \"corp.example\"\nkind = \"stub\"\n"),
                        file(
                            "corp-stub",
                            "records.zone",
                            "corp.example. 300 IN NS ns.corp.example.\n\
                             ns.corp.example. 300 IN A 192.0.2.53\n",
                        ),
                        file(
                            "lab-stub",
                            "zone.toml",
                            "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
                        ),
                        file(
                            "off-stub",
                            "zone.toml",
                            "name = \"off.example\"\nkind = \"stub\"\nenabled = false\n\
                             primaries = [\"192.0.2.9\"]\n",
                        ),
                    ]),
                },
                200,
            )
            .unwrap();
        (dir, crate::router(state, crate::Door::Socket))
    }

    /// [`with_stubs_as`] for a viewer.
    fn with_stubs() -> (tempfile::TempDir, Router) {
        with_stubs_as(Role::Viewer)
    }

    /// The list holds the stub zones beside the zones, with the kind `stub`, the state `static`,
    /// and no serial and no counts. A stub that `zone.toml` turns off is `off`. The list leaves
    /// out where the servers of a stub come from, which one zone gives.
    #[tokio::test]
    async fn the_stub_zones_are_listed() {
        let (_dir, router) = with_stubs();
        let (status, _, body) = call(&router, get("/api/zones")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = rows.as_array().unwrap().clone();
        let ids: Vec<&str> = rows.iter().map(|row| row["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["corp-stub", "home-zone", "lab-stub", "off-stub"]);
        let row = |id: &str| rows.iter().find(|row| row["id"] == id).unwrap().clone();
        let corp = row("corp-stub");
        assert_eq!(corp["kind"], "stub", "{corp}");
        assert_eq!(corp["state"], "static");
        assert_eq!(corp["name"], "corp.example.");
        for field in ["serial", "records", "records_off", "serving", "stub"] {
            assert!(corp.get(field).is_none(), "{field}: {corp}");
        }
        let off = row("off-stub");
        assert_eq!(
            (&off["enabled"], &off["serving"]),
            (&serde_json::json!(false), &serde_json::json!("off"))
        );
        let home = row("home-zone");
        assert_eq!(
            (&home["kind"], &home["serial"]),
            (&serde_json::json!("primary"), &serde_json::json!(7))
        );
        assert!(home.get("stub").is_none(), "{home}");
    }

    /// The records and the export of a stub zone are a 404 that says it is a stub zone, which
    /// holds no records that the routes read.
    #[tokio::test]
    async fn the_records_of_a_stub_zone_are_a_404_that_names_it() {
        let (_dir, router) = with_stubs();
        for path in ["/api/zones/corp-stub/records", "/api/zones/lab-stub/export"] {
            let (status, _, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
            assert!(body.contains("is a stub zone"), "{path}: {body}");
        }
        let (status, _, body) = call(&router, get("/api/zones/no-zone/records")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(!body.contains("stub"), "{body}");
    }

    /// Freeze, thaw, `PATCH` and `DELETE` of a stub zone answer the same 404 that names it as a
    /// stub, so a client that sees the stub in the list does not read it as gone, and the
    /// document of each route says so. Review found "no zone" there.
    #[tokio::test]
    async fn the_changes_of_a_stub_zone_are_a_404_that_names_it() {
        let (_dir, router) = with_stubs_as(Role::Operator);
        let ask = |method: &str, path: &str, body: &'static str| {
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        for (method, path, body) in [
            ("POST", "/api/zones/corp-stub/freeze", ""),
            ("POST", "/api/zones/corp-stub/thaw", ""),
            ("PATCH", "/api/zones/corp-stub", r#"{"enabled": false}"#),
            ("DELETE", "/api/zones/corp-stub", ""),
        ] {
            let (status, _, answer) = call(&router, ask(method, path, body)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
            assert!(
                answer.contains("is a stub zone"),
                "{method} {path}: {answer}"
            );
        }
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        for (path, method) in [
            ("/api/zones/{id}/records", "get"),
            ("/api/zones/{id}/export", "get"),
            ("/api/zones/{id}/freeze", "post"),
            ("/api/zones/{id}/thaw", "post"),
            ("/api/zones/{id}", "patch"),
            ("/api/zones/{id}", "delete"),
        ] {
            let text = document["paths"][path][method]["responses"]["404"]["description"].clone();
            assert!(
                text.as_str().is_some_and(|text| text.contains("stub zone")),
                "{method} {path}: {text}"
            );
        }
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
        for path in [
            "/api/zones/%2e%2e",
            "/api/zones/a.b",
            "/api/zones/a%2Fb",
            "/api/zones/a.b/records",
            "/api/zones/%2e%2e/export",
        ] {
            let (status, _, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        }
    }

    /// Both routes need a credential: a request with none, and not from the socket, is a 401.
    #[tokio::test]
    async fn the_zone_routes_need_a_credential() {
        let (_dir, router) = four_zones();
        for path in [
            "/api/zones",
            "/api/zones/static-zone",
            "/api/zones/static-zone/records",
            "/api/zones/static-zone/export",
        ] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            let (status, _, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
        }
    }

    /// The kernel's word on the socket proves a reader of the four read routes, with no
    /// credential, and `HEAD` of a read follows its `GET` (ADR-087). A caller off the socket with
    /// no credential stays a 401, as the test above says.
    #[tokio::test]
    async fn a_caller_on_the_socket_reads_the_zones() {
        let (_dir, router) = four_zones();
        for (method, path) in [
            ("GET", "/api/zones"),
            ("GET", "/api/zones/static-zone"),
            ("GET", "/api/zones/static-zone/records"),
            ("GET", "/api/zones/static-zone/export"),
            ("HEAD", "/api/zones/static-zone"),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            let (status, _, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::OK, "{method} {path}: {body}");
        }
    }

    /// A path that does not read as text meets the credential first: a 401 without one, and a 400
    /// problem with one.
    #[tokio::test]
    async fn a_path_that_does_not_read_meets_the_credential_first() {
        let (_dir, router) = four_zones();
        for path in [
            "/api/zones/%FF",
            "/api/zones/%FF/records",
            "/api/zones/%FF/export",
            "/api/zones/static-zone/records?limit=many",
        ] {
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

    /// The records of a zone come in pages, each record once across the pages, the record turned
    /// off marked as such, and every page under the one version that its entity tag names. A
    /// page of no record is a 400.
    #[tokio::test]
    async fn the_records_are_read_in_pages() {
        let (_dir, router) = four_zones();
        let mut lines = Vec::new();
        let mut from = Some(0);
        let mut versions = std::collections::BTreeSet::new();
        let mut pages = 0;
        while let Some(at) = from {
            let path = match versions.iter().next() {
                Some(version) => {
                    format!("/api/zones/static-zone/records?limit=2&from={at}&version={version}")
                }
                None => format!("/api/zones/static-zone/records?limit=2&from={at}"),
            };
            let (status, tag, body) = call(&router, get(&path)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let page: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                tag.unwrap(),
                format!("\"{}\"", page["version"].as_str().unwrap())
            );
            versions.insert(page["version"].as_str().unwrap().to_owned());
            for line in page["records"].as_array().unwrap() {
                lines.push((
                    line["record"].as_str().unwrap().to_owned(),
                    line["off"].as_bool().unwrap(),
                ));
            }
            from = page["next"]
                .as_u64()
                .map(|next| usize::try_from(next).unwrap());
            pages += 1;
        }
        assert_eq!(pages, 3, "{lines:?}");
        assert_eq!(versions.len(), 1, "{versions:?}");
        assert_eq!(lines.len(), 5, "{lines:?}");
        let unique: std::collections::BTreeSet<&String> =
            lines.iter().map(|(text, _)| text).collect();
        assert_eq!(unique.len(), 5, "a record twice: {lines:?}");
        let off: Vec<&String> = lines
            .iter()
            .filter(|(_, off)| *off)
            .map(|(text, _)| text)
            .collect();
        assert_eq!(off, ["www.static.test. 300 IN A 192.0.2.9"]);
        let (status, _, body) = call(&router, get("/api/zones/static-zone/records?limit=0")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, _, body) = call(&router, get("/api/zones/static-zone/records?from=2")).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a page after the first, unbound: {body}"
        );
    }

    /// The version of the records follows the journal of the zone: a frozen zone has another
    /// version than a zone that took no transaction, and a record that an ACME challenge adds
    /// moves the version and shows in the records. A page after it with the version before is a
    /// 409.
    #[tokio::test]
    async fn the_version_follows_the_journal() {
        let (_dir, router, manager) = four_zones_with_manager();
        let version = |body: &str| {
            let page: serde_json::Value = serde_json::from_str(body).unwrap();
            page["version"].as_str().unwrap().to_owned()
        };
        let (_, _, frozen) = call(&router, get("/api/zones/frozen-zone/records")).await;
        let (_, _, before) = call(&router, get("/api/zones/static-zone/records")).await;
        assert_ne!(version(&frozen), version(&before));

        let node = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                    acme_challenge = \"dns-01\"\nacme_names = [\"static.test\"]\n";
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("dns-01").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("node.toml"),
                        content: node.into(),
                    },
                },
                400,
            )
            .unwrap();
        let (_, _, moved) = call(&router, get("/api/zones/static-zone/records")).await;
        let value = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
        let snapshot = manager.live().unwrap().snapshot();
        let record =
            config::command::acme::AcmeRecord::add(&snapshot, "static.test", value).unwrap();
        let outcome = manager.submit_acme_record(record, config::command::acme::acme_id(), 500);
        assert_eq!(outcome, config::command::acme::AcmeOutcome::Applied);
        let (status, tag, after) = call(&router, get("/api/zones/static-zone/records")).await;
        assert_eq!(status, StatusCode::OK, "{after}");
        assert_ne!(version(&after), version(&moved), "the version stayed");
        let stale = format!(
            "/api/zones/static-zone/records?limit=2&from=2&version={}",
            version(&moved)
        );
        let (status, _, body) = call(&router, get(&stale)).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "a page joined two versions: {body}"
        );
        let current = format!(
            "/api/zones/static-zone/records?limit=2&from=2&version={}",
            version(&after)
        );
        let (status, _, body) = call(&router, get(&current)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(tag.unwrap(), format!("\"{}\"", version(&after)));
        assert!(
            after.contains(&format!(
                "_acme-challenge.static.test. 60 IN TXT \\\"{value}\\\""
            )),
            "{after}"
        );
    }

    /// The export of a zone is master file text that reads back into the zone, with its record
    /// turned off as an `;off` line, and the version as its entity tag.
    #[tokio::test]
    async fn the_export_reads_back() {
        let (_dir, router) = four_zones();
        let response = router
            .clone()
            .oneshot(get("/api/zones/static-zone/export"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/dns");
        assert!(response.headers().contains_key(header::ETAG));
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains(";off "), "{text}");
        let zone = zone::Zone::read(
            zone::ZoneId::new("static-zone").unwrap(),
            dns_proto::Name::from_text("static.test").unwrap(),
            &text,
        )
        .unwrap();
        assert_eq!(zone.records(), 4);
        assert_eq!(zone.turned_off().len(), 1);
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
        for path in [
            "/api/zones",
            "/api/zones/static-zone",
            "/api/zones/static-zone/records",
            "/api/zones/static-zone/export",
        ] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "{path}"
            );
        }
    }

    /// The records and the export of a zone whose last update did not settle, or of a zone
    /// stopped for its journal, are a 503: the records that such a zone serves are not known.
    #[tokio::test]
    async fn an_unsettled_or_stopped_zone_has_no_records_to_read() {
        let (_dir, router, manager) = four_zones_with_manager();
        let view = manager.zone_view().unwrap();
        let mut statuses = view.zones().unwrap().clone();
        let unsettled = zone::ZoneId::new("dynamic-zone").unwrap();
        statuses.get_mut(&unsettled).unwrap().head = config::command::view::ZoneHead::Unsettled;
        let mut snapshot = (*view.snapshot).clone();
        let stopped = zone::ZoneId::new("static-zone").unwrap();
        snapshot.zones = Arc::new(
            snapshot
                .zones
                .with_stopped(&[(stopped, Arc::from("its journal is lost"))]),
        );
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            Arc::new(snapshot),
            Ok(statuses),
        ));
        for zone in ["dynamic-zone", "static-zone"] {
            for route in ["records", "export"] {
                let path = format!("/api/zones/{zone}/{route}");
                let (status, _, body) = call(&router, get(&path)).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            }
        }
        let (status, _, body) = call(&router, get("/api/zones/off-zone/records")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A record of a type that the reader of a zone file takes in the generic form alone, MB here,
    /// comes out in that form, served or turned off, so each line reads back into its record.
    #[tokio::test]
    async fn a_record_of_a_generic_type_reads_back() {
        let (_dir, router, manager) = four_zones_with_manager();
        let records = "$TTL 300\n@ SOA ns admin ( 7 3600 600 604800 300 )\n@ NS ns\n\
                       ns A 192.0.2.1\nmail TYPE7 \\# 9 026e73047465737400\n\
                       ;off old TYPE7 \\# 9 026e73047465737400\n";
        let file = |name: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/generic-zone/{name}")),
            content: content.into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("generic-zone").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        file("zone.toml", "name = \"generic.test\"\nkind = \"primary\"\n"),
                        file("records.zone", records),
                    ]),
                },
                300,
            )
            .unwrap();
        let (status, _, body) = call(&router, get("/api/zones/generic-zone/records")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        let lines: Vec<(String, bool)> = page["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| {
                (
                    line["record"].as_str().unwrap().to_owned(),
                    line["off"].as_bool().unwrap(),
                )
            })
            .collect();
        let generic: Vec<&(String, bool)> = lines
            .iter()
            .filter(|(line, _)| line.contains("MB"))
            .collect();
        assert_eq!(generic.len(), 2, "{lines:?}");
        // The lines as they come, the records turned off as their `;off` lines, read back as a
        // zone: the same records, the same records turned off.
        let mut text = String::new();
        for (line, off) in &lines {
            if *off {
                text.push_str(";off ");
            }
            text.push_str(line);
            text.push('\n');
        }
        let read = zone::Zone::read(
            zone::ZoneId::new("generic-zone").unwrap(),
            dns_proto::Name::from_text("generic.test").unwrap(),
            &text,
        )
        .unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(read.records(), lines.iter().filter(|(_, off)| !off).count());
        assert_eq!(read.turned_off().len(), 1);
    }

    /// The schema declares the three parameters of a page as optional query parameters.
    #[test]
    fn the_parameters_of_a_page_are_optional_query_parameters() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let parameters = document["paths"]["/api/zones/{id}/records"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .clone();
        for name in ["from", "limit", "version"] {
            let parameter = parameters
                .iter()
                .find(|parameter| parameter["name"] == name)
                .unwrap_or_else(|| panic!("no parameter {name}"));
            assert_eq!(parameter["in"], "query", "{name}");
            assert_ne!(parameter["required"], true, "{name}");
        }
    }

    /// The schema declares the counts, the serving state and the serial of a row as optional and
    /// never null.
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
        for field in ["records", "records_off", "serving", "serial"] {
            assert!(!required.contains(&field), "{field} is required");
            let schema = &row["properties"][field];
            assert!(
                !schema.to_string().contains("null"),
                "{field} is nullable: {schema}"
            );
        }
    }
}
