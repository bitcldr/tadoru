//! The routes that read the zones of an operator: the
//! list, one zone, the records of a zone in pages, and its export. Each reads the revision that the
//! server runs, with the zones that its updates published since, and writes nothing. The list and
//! one zone hold the stub zones too, and one stub zone gives where its servers come from and where
//! its last refresh stands. One zone with ANAME records gives where the set of each owner stands.
//!
//! A credential of any role reads them. The kernel's word on the socket proves a caller here too,
//! for the server's own uid and root, and a credential that arrives wins over it.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use dns_proto::Serial;
use serde::Serialize;
use tadoru_core::UnixSeconds;

use crate::problem::Problem;
use crate::routes::{ZoneState, now_seconds, tagged};
use crate::unsigned::unsigned_seconds;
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
    #[schema(value_type = Option<u64>)]
    pub frozen_since: Option<UnixSeconds>,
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
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "config::serial_number::option"
    )]
    #[schema(nullable = false, value_type = Option<u32>)]
    pub serial: Option<Serial>,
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
    /// Where the servers of a stub zone come from, and where its last refresh stands. Present for
    /// a stub zone on `GET /api/zones/{id}` alone, so the list stays small.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub stub: Option<StubRow>,
    /// Each ANAME owner of the zone, in the canonical order of its names, with where its set
    /// stands. Present for a zone with ANAME records on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub anames: Option<Vec<AnameRow>>,
    /// What `zone.toml` of the zone names for zone transfers and NOTIFY, in place of `[zones]` of
    /// `server.toml`. Present for a primary zone on `GET /api/zones/{id}` alone, so the list stays
    /// small. A stub zone takes none of these keys, so it has none. Where it is absent, it says
    /// nothing of the rules of the zone: it does not mean that the zone takes those of `[zones]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub replication: Option<ReplicationRow>,
    /// The last serial that the apex of the zone served, from its row in the serial witness. A
    /// zone of the apex never serves a serial behind it. The value is the last copy of the rows
    /// that the witness published, so a write in flight can leave it behind the row on the disk
    /// for a moment. It can be ahead of `serial`: the row is written before the zone serves its new
    /// serial, and a zone that the witness stops can hold a serial behind its row until its serial
    /// moves. Present on `GET /api/zones/{id}` alone, for a zone whose apex has a row, fenced or
    /// past the bound too. A row stays after its zone goes, so a zone made again at the apex, under
    /// any id, counts from it.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "config::serial_number::option"
    )]
    #[schema(nullable = false, value_type = Option<u32>)]
    pub served_serial: Option<Serial>,
    /// The first serial of the history of the apex in the serial witness: every serial that the
    /// apex serves lies less than 2^31 past it. From the same copy as `served_serial`, and present
    /// with it alone.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "config::serial_number::option"
    )]
    #[schema(nullable = false, value_type = Option<u32>)]
    pub first_serial: Option<Serial>,
    /// The lifetime of a new NS set, one that the zone does not serve, where an add names none,
    /// with the key of `zone.toml` that sets it. Present for a primary zone on
    /// `GET /api/zones/{id}` alone: the list leaves it out to stay small, and a stub zone takes no
    /// such key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub ns_ttl: Option<NsTtlRow>,
    /// Whether the records of the zone take an expiry time: `record_expiry` of its `zone.toml`,
    /// `false` where the file names none. Only such a zone reads the mark `;expires=` of its
    /// files, and in any other zone that text is a comment. Present for a primary zone on
    /// `GET /api/zones/{id}` alone: the list leaves it out to stay small, and a stub zone takes no
    /// such key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub record_expiry: Option<bool>,
    /// What blocks the removal of the records of the zone at their expiry times: the next due
    /// time, and why a group past its time is still there. Present for a primary zone with
    /// `record_expiry` on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub expiry: Option<crate::expiry::ZoneExpiryRow>,
}

/// The lifetime of an NS set of a primary zone: the key of `zone.toml`, and the value that applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct NsTtlRow {
    /// The `ns_ttl` of `zone.toml`, in seconds. `null` where the file names none, so the zone
    /// inherits. Sent back as `ns_ttl` of `PATCH /api/zones/{id}`, it changes nothing, and `null`
    /// clears it.
    #[schema(required = true)]
    pub set: Option<u32>,
    /// The lifetime of a new NS set, one that the zone does not serve, where an add names none,
    /// in seconds: `set`, else `ns_ttl` of `[zones]`, else the `default_ttl` of the zone, else
    /// `default_ttl` of `[zones]`. An add to a served NS set, the apex included, keeps the
    /// lifetime of that set.
    pub in_force: u32,
}

/// What `zone.toml` of a primary zone names for zone transfers and NOTIFY. Each field replaces the
/// same key of `[zones]` of `server.toml` whole. A field is `null` where `zone.toml` names nothing
/// for it, so the zone takes what `[zones]` names, which `GET /api/server` answers. `null` is not
/// an empty value: a table with no rule, or an empty list, names nobody, whatever `[zones]` names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ReplicationRow {
    /// Who can transfer the zone: the `[transfer]` table of `zone.toml`. `null` where the file
    /// holds no `[transfer]` table, so the zone takes `zones.transfer` of `server.toml`.
    #[schema(required = true)]
    pub transfer: Option<TransferRow>,
    /// The secondaries that the zone notifies when its serial changes: the `notify` list of
    /// `zone.toml`, in the order of the file, each an address with its port, such as
    /// `192.0.2.53:53` or `[2001:db8::53]:5300`. `null` where the file names no `notify`, so the
    /// zone notifies the list of `[zones]`. An empty list where the file names `notify = []`, so
    /// the zone notifies nobody. Sent back as `notify` of `PATCH /api/zones/{id}`, the list
    /// changes nothing.
    #[schema(required = true)]
    pub notify: Option<Vec<String>>,
}

/// The `[transfer]` table of the `zone.toml` of a zone: who can transfer it, in place of the rules
/// of `[zones]` whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TransferRow {
    /// The `[[transfer.allow]]` rules, in the order of the file. An empty list where the table
    /// holds no rule, which closes the zone to every client. One rule that allows a client is
    /// enough. The client also needs to be inside the `query_from` of the zone, and inside the
    /// `query_from` of each zone of this server below it.
    pub allow: Vec<TransferRuleRow>,
}

/// One `[[transfer.allow]]` rule of a zone. A client that matches each condition of the rule can
/// transfer the zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TransferRuleRow {
    /// The networks that a client comes from, in the order of the file: 1 to 64, each an address
    /// alone or an address with its prefix length, such as `192.0.2.53` or `198.51.100.0/28`.
    pub from: Vec<String>,
}

/// One ANAME owner of a zone, and where its set stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct AnameRow {
    /// The owner, with its final dot. A wildcard owner is written as one.
    pub owner: String,
    /// Where its set stood at the last sample of the flattening task, which runs at each revision
    /// and every ten seconds, as `dns_aname_sets` counts it.
    pub state: AnameState,
    /// When a lookup last wrote its set, in seconds since 1970, since the server started or the
    /// ANAME records of the owner changed. Absent before the first.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub succeeded: Option<UnixSeconds>,
    /// When the sample that gives `state` was taken, in seconds since 1970. Absent where no
    /// sample holds the owner yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub checked: Option<UnixSeconds>,
}

/// Where the set of an ANAME owner stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnameState {
    /// Within its lifetime, or past it and waiting for a lookup that has not failed.
    Fresh,
    /// Past its lifetime after a failed lookup, or a wait that ran out, and before its stale
    /// limit of a day. It answers with a lifetime of 30 seconds.
    Stale,
    /// No set: none was read yet, a rule of the zone dropped it, or it passed its stale limit. An
    /// owner that the task looks up answers SERVFAIL then. An owner that it does not look up, as in
    /// a zone turned off or an owner that a narrower zone holds, gets whatever answers its name
    /// instead.
    Missing,
    /// The report of the flattening task comes from another revision than this answer, as for a
    /// moment after a change of the configuration. Read the zone again.
    Pending,
}

/// What kind of zone it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// The records are in `records.zone` of this server.
    Primary,
    /// A stub zone: no answer of its own, only the servers that the walk starts at for the names
    /// under it. It takes no update and no change of records, so its `state` is
    /// `static`.
    Stub,
}

/// The servers of a stub zone, and where its last refresh stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StubRow {
    /// Where the servers come from.
    pub source: StubKind,
    /// The primaries that a learned stub asks, as `zone.toml` names them. Empty for a static
    /// stub.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub primaries: Vec<String>,
    /// The primaries that the servers below were learned from. They differ from `primaries` for a
    /// moment after a revision changes them, until the refresh task forgets the old servers.
    /// Empty where `refreshed` is absent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub learned_from: Vec<String>,
    /// Where the last refresh of the route in force stands now, read from the clock at each
    /// request, or `pending` for a stub whose route is not in force yet. Absent for a static stub
    /// whose route is in force, and for a stub that `zone.toml` turns off, which has no route and
    /// no refresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub state: Option<StubState>,
    /// When the last refresh that worked was, in seconds since 1970. Absent before the first, and
    /// for a static stub.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub refreshed: Option<UnixSeconds>,
    /// The timers of the last refresh, from the SOA of the primary, held to their bounds. Absent
    /// where `refreshed` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub timers: Option<StubTimersRow>,
    /// The servers that the walk starts at: the NS set and the addresses. Empty for a learned
    /// stub before its first refresh, for a stub whose route is not in force, and for a stub that
    /// is off.
    pub servers: Vec<StubServerRow>,
}

/// Where the servers of a stub zone come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StubKind {
    /// The NS set and the addresses that `records.zone` holds.
    Static,
    /// Learned from the primaries of `zone.toml`, and refreshed on the timers of their SOA.
    Learned,
}

/// Where the last refresh of a learned stub stands at one time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StubState {
    /// Within the refresh of its last refresh.
    Fresh,
    /// Past the refresh and within the expire: a refresh is due, and the servers are still used.
    /// A refresh later than the clock, after the clock moved back, is due too.
    Due,
    /// Past the expire: the walk under the stub answers SERVFAIL until a refresh succeeds.
    Expired,
    /// No refresh worked yet, so the walk under the stub answers SERVFAIL.
    Unlearned,
    /// The routes in force come from another revision than this answer, as for a moment after a
    /// change of the configuration. Read the zone again.
    Pending,
}

/// The timers of the last refresh of a learned stub, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StubTimersRow {
    /// How long the servers are good before the server asks a primary again.
    pub refresh: u64,
    /// How long it waits after a refresh that failed.
    pub retry: u64,
    /// How long the servers stay usable without a refresh that works.
    pub expire: u64,
}

/// One server of a stub zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StubServerRow {
    /// The name of the server, with its final dot.
    pub name: String,
    /// Its addresses where the stub holds them. Empty for a server outside the zone, whose
    /// addresses come from the ordinary path.
    pub addresses: Vec<String>,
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
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    match rows(&state, None) {
        Ok((_, rows)) => Json(rows).into_response(),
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
            description = "The zone, as the list shows it. A stub zone adds `stub`: where its servers come from, and where its last refresh stands. A zone with ANAME records adds `anames`: where the set of each owner stands. A primary zone adds `replication`: what its `zone.toml` names for zone transfers and NOTIFY, with `null` for a key that it leaves to `[zones]`. A primary zone also adds `ns_ttl`: the `ns_ttl` of its `zone.toml` or null, and the lifetime of a new NS set. A primary zone also adds `record_expiry`: whether its records take an expiry time. A zone whose apex has a row in the serial witness adds `served_serial` and `first_serial`: the last serial that the apex served, and the first serial of its history",
            headers(
                ("etag" = String, description = "The revision this answer is from, with its record, which `If-Match` of `PATCH` and `DELETE` takes. The stub state and the ANAME states move with no new revision"),
                ("cache-control" = String, description = "`no-store`, because the states move with no new revision"),
            ),
            example = json!({"id": "corp-example", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static", "stub": {"source": "learned", "primaries": ["10.0.0.53:53"], "state": "fresh", "refreshed": 1789137404, "timers": {"refresh": 3600, "retry": 600, "expire": 604800}, "servers": [{"name": "dc1.corp.example.", "addresses": ["10.0.0.53"]}]}}),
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
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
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
            Some(mut row) => {
                let revision = view.snapshot.revision;
                row.stub = view
                    .snapshot
                    .stubs
                    .iter()
                    .find(|stub| stub.id() == &id)
                    .map(|stub| {
                        let in_force = state.stubs_in_force.load();
                        let route = (in_force.revision == revision)
                            .then(|| in_force.stubs.get(&id))
                            .flatten();
                        stub_row(stub, route, std::time::SystemTime::now())
                    });
                let zone = view
                    .snapshot
                    .zones
                    .iter()
                    .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == &id);
                row.anames = zone
                    .map(|zone| aname_rows(zone, &state.anames.load(), revision))
                    .filter(|rows| !rows.is_empty());
                row.replication = zone.map(|zone| replication_row(zone.overrides()));
                row.ns_ttl = zone.map(|zone| NsTtlRow {
                    set: zone.overrides().ns_ttl(),
                    in_force: view
                        .snapshot
                        .server
                        .zone_defaults()
                        .ns_lifetime(zone.overrides()),
                });
                row.record_expiry = zone.map(zone::Zone::record_expiry);
                // From the zone that the route serves, and the report of the scheduler where it
                // read the zone at the same version.
                let report = state.expiry.as_ref().map(crate::Published::load);
                row.expiry = zone.filter(|zone| zone.record_expiry()).map(|zone| {
                    crate::expiry::row_of(
                        zone,
                        view.records_version(&id).as_deref(),
                        report.as_deref().map(std::convert::AsRef::as_ref),
                        UnixSeconds::new(now_seconds()),
                    )
                });
                // The row of the apex, from the copy that the witness stores at each change of
                // its rows, so the read takes no lock that a writer holds through its sync.
                if let Some((first, served)) =
                    zone.and_then(|zone| state.config.witness_serials(zone.apex()))
                {
                    row.first_serial = Some(first);
                    row.served_serial = Some(served);
                }
                // The stub state moves with the clock and the ANAME states with each sample, with
                // no new revision, so no cache keeps the answer. The entity tag is the revision
                // and its record, which `If-Match` of a change takes.
                let answer = tagged(&state, revision, Json(row)).await;
                ([(axum::http::header::CACHE_CONTROL, "no-store")], answer).into_response()
            }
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
        stub: None,
        anames: None,
        replication: None,
        served_serial: None,
        first_serial: None,
        ns_ttl: None,
        record_expiry: None,
        expiry: None,
    }
}

/// What `overrides`, the values of the `zone.toml` of a primary zone, name for zone transfers and
/// NOTIFY. Each is `None` where the file names none, and the value of the file where it names one,
/// a table with no rule and an empty list included: the value of `zone.toml` alone, never what
/// `[zones]` gives the zone.
fn replication_row(overrides: &zone::Overrides) -> ReplicationRow {
    ReplicationRow {
        transfer: overrides.transfer().map(|rules| TransferRow {
            allow: rules
                .rules()
                .iter()
                .map(|rule| TransferRuleRow {
                    from: rule.networks().iter().map(ToString::to_string).collect(),
                })
                .collect(),
        }),
        notify: overrides
            .notify()
            .map(|list| list.targets().iter().map(ToString::to_string).collect()),
    }
}

/// Each ANAME owner of `zone`, in the canonical order of RFC 4034 section 6.1, with where its set
/// stands in `report`, which is of the revision `revision` of the view or is pending. An owner
/// that the report does not hold has no set: the task did not look it up yet, or does not look it
/// up, as for a zone turned off.
fn aname_rows(
    zone: &zone::Zone,
    report: &tadoru_core::AnameReport,
    revision: u64,
) -> Vec<AnameRow> {
    let mut owners = zone.anames();
    owners.sort_by(|left, right| left.name().canonical_cmp(right.name()));
    owners
        .into_iter()
        .map(|owner| {
            // A report of another revision says nothing of the owners of this one: an owner whose
            // targets changed keeps its name, and its old set is gone.
            if report.revision != revision {
                return AnameRow {
                    owner: owner.name().to_string(),
                    state: AnameState::Pending,
                    succeeded: None,
                    checked: None,
                };
            }
            let key = (zone.id().as_str().to_owned(), owner.name().clone());
            let held = report.owners.get(&key);
            AnameRow {
                owner: owner.name().to_string(),
                state: held.map_or(AnameState::Missing, |held| match held.state {
                    tadoru_core::AnameSetState::Fresh => AnameState::Fresh,
                    tadoru_core::AnameSetState::Stale => AnameState::Stale,
                    tadoru_core::AnameSetState::Missing => AnameState::Missing,
                }),
                succeeded: held.and_then(|held| held.succeeded).map(UnixSeconds::of),
                checked: held.and(report.sampled).map(UnixSeconds::of),
            }
        })
        .collect()
}

/// Where the servers of `stub` come from, with `route`, its route in force where the routes
/// come from the revision of the view, read at `now`. The route says what a learned stub starts
/// at, so these are the servers that the walk starts at. A stub that is on with no such route, or
/// one at another apex, static or learned, is `pending`, with no server: the routes in force are
/// of another revision. A stub that is off has no route, so it has no state and no server. Review
/// found a static stub shown with its servers before its route was in force.
fn stub_row(
    stub: &zone::StubZone,
    route: Option<&zone::StubInForce>,
    now: std::time::SystemTime,
) -> StubRow {
    let servers = |servers: &zone::StubServers| {
        servers
            .servers()
            .iter()
            .map(|server| StubServerRow {
                name: server.name().to_string(),
                addresses: server.addresses().iter().map(ToString::to_string).collect(),
            })
            .collect()
    };
    let (source, primaries) = match stub.source() {
        zone::StubSource::Static(_) => (StubKind::Static, Vec::new()),
        zone::StubSource::Learned { primaries } => (
            StubKind::Learned,
            primaries.iter().map(ToString::to_string).collect(),
        ),
    };
    let row = |state: Option<StubState>| StubRow {
        source,
        primaries,
        learned_from: Vec::new(),
        state,
        refreshed: None,
        timers: None,
        servers: Vec::new(),
    };
    if !stub.enabled() {
        return row(None);
    }
    let Some(route) = route.filter(|route| route.apex == *stub.apex()) else {
        return row(Some(StubState::Pending));
    };
    let learned = match stub.source() {
        // The route of the revision of the view, at its apex, starts at the servers of the view.
        zone::StubSource::Static(held) => {
            return StubRow {
                servers: servers(held),
                ..row(None)
            };
        }
        zone::StubSource::Learned { .. } => route.learned.as_deref(),
    };
    let Some(learned) = learned else {
        return row(Some(StubState::Unlearned));
    };
    let timers = learned.timers();
    StubRow {
        learned_from: learned
            .primaries()
            .iter()
            .map(ToString::to_string)
            .collect(),
        refreshed: Some(UnixSeconds::of(learned.refreshed())),
        timers: Some(StubTimersRow {
            refresh: timers.refresh().as_secs(),
            retry: timers.retry().as_secs(),
            expire: timers.expire().as_secs(),
        }),
        servers: servers(learned.servers()),
        ..row(Some(match learned.state(now) {
            zone::StubState::Fresh => StubState::Fresh,
            zone::StubState::Due => StubState::Due,
            zone::StubState::Expired => StubState::Expired,
        }))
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
        frozen_since: frozen.map(|frozen| unsigned_seconds(frozen.since)),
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
        stub: None,
        anames: None,
        replication: None,
        served_serial: None,
        first_serial: None,
        ns_ttl: None,
        record_expiry: None,
        expiry: None,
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
    /// The version of the inputs of the zone, opaque to a client: the files of its directory and
    /// the head of its journal. A page after the first names it, so the page
    /// comes from the same records. Two equal versions of one zone name the same records. A change
    /// of that zone moves it, and so does an edit of its directory that changes no record. A change
    /// of another zone does not. The entity tag carries the same value, and a change of the
    /// records through the API will take it as `If-Match`.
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
    /// When the record last changed on this server, in seconds since 1970: added, given another
    /// lifetime, turned off or turned on. A note for a person, outside the version and the entity
    /// tag. Absent where the time is not known, such as for a record from before this build, after
    /// a restore, or where the server could not keep the time exact. Each machine keeps its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false, example = 1_793_534_400)]
    pub modified_at: Option<UnixSeconds>,
    /// The time of the `;refreshed=` mark of a record that ages, in seconds since 1970.
    /// Absent on a record that does not age, and on a record that is turned off. A refresh moves
    /// it and leaves `modified_at`. The mark is part of the files of the zone, so a refresh moves
    /// the version and the entity tag, and one version gives one `refreshed_at`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false, example = 1_793_534_400)]
    pub refreshed_at: Option<UnixSeconds>,
    /// The comment of the record, served or turned off, as the zone keeps it. Absent where it has
    /// none. It comes from the files and the journal of the zone, so it is inside the version and
    /// the entity tag, unlike `modified_at`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "the web server")]
    pub comment: Option<String>,
    /// The expiry time of the record, in seconds since 1970, after which the server removes it.
    /// Absent where it has none, and in a zone without `record_expiry`. Inside the version and the
    /// entity tag, as `comment` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false, example = 1_796_083_200)]
    pub expires_at: Option<UnixSeconds>,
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
            description = "One page of the records the zone serves and the records it turns off, with every update applied, the comment and the expiry time of each record that has one, the time that each record last changed on this server where it is known, and the time of the last refresh of a record that ages. The comment, the expiry time and the time of a refresh come from the files and the journal. The entity tag is the version of the records, which a change of the records through the API will take as `If-Match`. `modified_at` alone is outside the version and the entity tag, and two reads of one version can give different values of it: a rollback or a hand edit that brings back the same records gives them new times, and a failed write of the times, a failure that stops the times or a restart takes times away. So a client never keeps `modified_at` by the version or the entity tag. `refreshed_at`, `comment` and `expires_at` are inside the version",
            headers(("etag" = String, description = "The version of the records of this zone, opaque. Only a change of this zone moves it, and one version names one set of records. The cursor of the pages takes it, and a change of the records through the API will take it as `If-Match`. It names the records, not the times of their changes")),
            example = json!({"zone": "example-net", "version": "5f0c6a8d21e94b7a8c3f1d2e4b6a9c0d", "records": [{"record": "example.net. 3600 IN NS ns.example.net.", "off": false}, {"record": "www.example.net. 300 IN A 192.0.2.9", "off": true, "modified_at": 1793534400}, {"record": "pc.example.net. 3600 IN A 192.0.2.30", "off": false, "modified_at": 1793534400, "refreshed_at": 1793620800, "comment": "the laptop of the office", "expires_at": 1796083200}], "next": 2}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, the page asks for no record, or a page after the first names no version"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The page names a version that moved, so it cannot come from the same records as the page before"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The records of the zone are not known: the zone is stopped for its journal, its last update did not settle, or the state of the zones does not read or lacks an input of the version of the zone"),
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
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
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
    // The times of the changes come from the view of the version, so a page never takes a time
    // from other records. They are outside the version and the entity tag,
    // unlike the notes and the refresh marks, which the zone of the version holds.
    let times = view.times_of(&id);
    let records: Vec<RecordLine> = lines
        .into_iter()
        .skip(from)
        .take(limit)
        .map(|line| line.timed(zone, times))
        .collect();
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
/// A record with a refresh time ends its line with its `;refreshed=` mark, which another server
/// reads as a comment. ANAME lines are the exception: only this server reads them, and another
/// server refuses them.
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
            description = "The zone as master file text, with every update applied. It reads back into the same zone. The entity tag is the version of the records that the pages of the records give, which a change of the records through the API will take as `If-Match`",
            headers(("etag" = String, description = "The version of the records that the text holds, opaque: the version that the pages of the records give. Only a change of this zone moves it, and a change of the records through the API will take it as `If-Match`")),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The records of the zone are not known: the zone is stopped for its journal, its last update did not settle, or the state of the zones does not read or lacks an input of the version of the zone"),
    ),
)]
pub async fn export(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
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
    statuses_of(view)?;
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
    let version = view.records_version(id).ok_or_else(|| {
        let unsettled = view
            .zones()
            .ok()
            .and_then(|zones| zones.get(id))
            .is_some_and(|status| status.head == config::command::view::ZoneHead::Unsettled);
        Problem::unavailable(match unsettled {
            true => format!(
                "the last update of zone {id} did not settle, so its records are not known \
                 until the next start"
            ),
            false => format!(
                "the version of the records of zone {id} is not known, because the state of the \
                 zones lacks one of its inputs. The next change builds that state again"
            ),
        })
    })?;
    Ok((version, zone))
}

/// An answer with `version` as its entity tag.
fn entity(version: &str, body: impl axum::response::IntoResponse) -> axum::response::Response {
    ([(axum::http::header::ETAG, format!("\"{version}\""))], body).into_response()
}

/// One line of a page before its time: the line, and the record that the line is of.
struct Line<'z> {
    line: RecordLine,
    of: LineOf<'z>,
}

/// The record of a line of a page, which names it among the times of the records.
enum LineOf<'z> {
    Record(&'z dns_proto::Record<'static>),
    /// An ANAME line, by its owner and its target. It has the lifetime of the set of its owner.
    Aname(&'z zone::AnameOwner, &'z dns_proto::Name<'static>),
}

impl Line<'_> {
    /// The line with the time of its record in `times`, where `times` holds a row of the record
    /// with its lifetime and its off flag, and the notes of its record in
    /// the zone: its comment, and its expiry time where the zone has `record_expiry`. A page reads
    /// the notes of its own lines alone.
    fn timed(
        self,
        zone: &zone::Zone,
        times: Option<&config::command::record_times::KnownTimes>,
    ) -> RecordLine {
        // The mark of a record that ages is a time of the zone, so it needs no check of a version.
        let refreshed_at = match self.of {
            // A record turned off is not served, so the zone holds no time for it.
            LineOf::Record(record) => zone.time_of(record).map(zone::Refreshed::get),
            LineOf::Aname(..) => None,
        };
        let modified_at = times.and_then(|times| match self.of {
            LineOf::Record(record) => {
                times.modified_at(zone::RecordIdentity::of(record), record.ttl, self.line.off)
            }
            LineOf::Aname(owner, target) => times.modified_at(
                zone::RecordIdentity::of_aname(owner.name(), target),
                owner.ttl(),
                false,
            ),
        });
        let (comment, expires_at) = match self.of {
            LineOf::Record(record) => (
                zone.comment_of(record)
                    .map(|comment| comment.as_str().to_owned()),
                zone.record_expiry()
                    .then(|| zone.expiry_of(record))
                    .flatten()
                    .map(zone::Expiry::get),
            ),
            // An ANAME is no record of the notes, which name a record by its identity.
            LineOf::Aname(..) => (None, None),
        };
        RecordLine {
            modified_at: modified_at.map(unsigned_seconds),
            refreshed_at: refreshed_at.map(unsigned_seconds),
            comment,
            expires_at: expires_at.map(unsigned_seconds),
            ..self.line
        }
    }
}

/// Every record of `zone`, served and turned off, its ANAME records included, in the order of a
/// page: owner, type, then the text. Each line has no time yet: a page reads the times of its own
/// lines alone ([`Line::timed`]).
fn lines_of(zone: &zone::Zone) -> Vec<Line<'_>> {
    let mut keyed: Vec<(String, String, Line<'_>)> = Vec::new();
    let line = |owner: &dns_proto::Name<'_>, rtype: String, record: String, off: bool, of| {
        let line = RecordLine {
            record,
            off,
            modified_at: None,
            refreshed_at: None,
            comment: None,
            expires_at: None,
        };
        (
            owner.to_string().to_ascii_lowercase(),
            rtype,
            Line { line, of },
        )
    };
    for record in zone.holds() {
        keyed.push(line(
            &record.name,
            record.rdata.record_type().to_string(),
            zone::Zone::master_line(record),
            false,
            LineOf::Record(record),
        ));
    }
    for record in zone.turned_off() {
        keyed.push(line(
            &record.name,
            record.rdata.record_type().to_string(),
            zone::Zone::master_line(record),
            true,
            LineOf::Record(record),
        ));
    }
    for owner in zone.anames() {
        for target in owner.targets() {
            keyed.push(line(
                owner.name(),
                String::from("ANAME"),
                format!("{} {} IN ANAME {target}", owner.name(), owner.ttl()),
                false,
                LineOf::Aname(owner, target),
            ));
        }
    }
    keyed.sort_by(|a, b| (&a.0, &a.1, &a.2.line.record).cmp(&(&b.0, &b.1, &b.2.line.record)));
    keyed.into_iter().map(|(_, _, line)| line).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use dns_proto::Serial;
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
                // Every address may ask it, so its sender at 192.0.2.1 is inside query_from.
                "query_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
                 names = [\"dynamic.test\"]\ntypes = [\"*\"]\n",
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

    /// The stub routes in force, the other end of the handle of the API, which a test fills as the
    /// query path does.
    type InForce = Arc<arc_swap::ArcSwap<zone::StubsInForce>>;

    /// A server whose caller has `role`, with the zone `home-zone` and three stub zones: the
    /// static `corp-stub`, `lab-stub` that learns its servers from 192.0.2.9, and `off-stub` that
    /// `zone.toml` turns off. Gives the stub routes in force, which a test fills, and the revision
    /// of the view.
    fn with_stubs_as(role: Role) -> (tempfile::TempDir, Router, InForce, u64) {
        let (dir, mut state, manager, _token) = crate::testing::served_as(role);
        let in_force = InForce::default();
        state.stubs_in_force = crate::Published::new(Arc::clone(&in_force));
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
        let revision = manager.zone_view().unwrap().snapshot.revision;
        (
            dir,
            crate::router(state, crate::Door::Socket),
            in_force,
            revision,
        )
    }

    /// [`with_stubs_as`] for a viewer.
    fn with_stubs() -> (tempfile::TempDir, Router, InForce, u64) {
        with_stubs_as(Role::Viewer)
    }

    /// The route in force of `lab-stub`, which starts at `learned`.
    fn lab_route(learned: Option<zone::LearnedStub>) -> zone::StubInForce {
        zone::StubInForce {
            apex: dns_proto::Name::from_text("lab.example").unwrap(),
            learned: learned.map(Arc::new),
        }
    }

    /// What `lab.example` learned at `refreshed`: the server `ns.lab.example` at 192.0.2.10, with
    /// a refresh of an hour and an expire of a day.
    fn lab_learned(refreshed: std::time::SystemTime) -> zone::LearnedStub {
        let name = |text: &str| dns_proto::Name::from_text(text).unwrap();
        let servers = zone::StubServers::read(
            &name("lab.example"),
            "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.10\n",
        )
        .unwrap();
        let soa = dns_proto::Soa {
            mname: name("ns.lab.example"),
            rname: name("admin.lab.example"),
            serial: Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        };
        zone::LearnedStub::new(
            servers,
            refreshed,
            zone::StubTimers::of_soa(&soa),
            &["192.0.2.9:53".parse().unwrap()],
        )
    }

    /// The list holds the stub zones beside the zones, with the kind `stub`, the state `static`,
    /// and no serial and no counts. A stub that `zone.toml` turns off is `off`. The list leaves
    /// out where the servers of a stub come from, which one zone gives.
    #[tokio::test]
    async fn the_stub_zones_are_listed() {
        let (_dir, router, _in_force, _) = with_stubs();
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

    /// One stub zone gives where its servers come from: a static stub its NS set and addresses,
    /// and a learned stub its primaries and the state of its last refresh, from the stub routes
    /// that the query path has in force. Routes of another revision are `pending`. Before a
    /// refresh it is `unlearned`, with no server. Servers learned from other primaries say so, and
    /// a stub that is off has no state. The answer is not kept by a cache. Review found the route
    /// reading the map of what the stubs learned, ahead of the routes.
    #[tokio::test]
    async fn one_stub_zone_gives_its_servers_and_its_refresh() {
        let (_dir, router, in_force, revision) = with_stubs();
        let read = |body: &str| -> serde_json::Value { serde_json::from_str(body).unwrap() };
        // The routes in force of another revision, as before the first publish: a static stub
        // and a learned one are pending, with no server.
        for id in ["corp-stub", "lab-stub"] {
            let (status, _, body) = call(&router, get(&format!("/api/zones/{id}"))).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let stub = read(&body)["stub"].clone();
            assert_eq!(stub["state"], "pending", "{id}: {stub}");
            assert_eq!(stub["servers"], serde_json::json!([]), "{id}: {stub}");
        }

        let publish = |route: Option<zone::StubInForce>, at: u64| {
            let corp = zone::StubInForce {
                apex: dns_proto::Name::from_text("corp.example").unwrap(),
                learned: None,
            };
            let mut stubs = std::collections::BTreeMap::new();
            stubs.insert(zone::ZoneId::new("corp-stub").unwrap(), corp);
            if let Some(route) = route {
                stubs.insert(zone::ZoneId::new("lab-stub").unwrap(), route);
            }
            in_force.store(Arc::new(zone::StubsInForce {
                revision: at,
                stubs,
            }));
        };
        publish(Some(lab_route(None)), revision);
        let (_, _, body) = call(&router, get("/api/zones/corp-stub")).await;
        let corp = read(&body)["stub"].clone();
        assert_eq!(corp["source"], "static", "{corp}");
        assert_eq!(
            corp["servers"],
            serde_json::json!([{"name": "ns.corp.example.", "addresses": ["192.0.2.53"]}])
        );
        for field in ["state", "primaries", "learned_from", "refreshed", "timers"] {
            assert!(corp.get(field).is_none(), "{field}: {corp}");
        }
        let (_, _, body) = call(&router, get("/api/zones/lab-stub")).await;
        let lab = read(&body)["stub"].clone();
        assert_eq!(lab["state"], "unlearned", "{lab}");
        assert_eq!(lab["primaries"], serde_json::json!(["192.0.2.9:53"]));
        assert_eq!(lab["servers"], serde_json::json!([]));
        assert!(
            lab.get("refreshed").is_none() && lab.get("learned_from").is_none(),
            "{lab}"
        );

        let now = std::time::SystemTime::now();
        publish(Some(lab_route(Some(lab_learned(now)))), revision);
        let response = router
            .clone()
            .oneshot(get("/api/zones/lab-stub"))
            .await
            .unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        // The tag names the revision and its record.
        let tag = response.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(tag.starts_with(&format!("\"{revision}.")), "{tag}");
        assert_eq!(tag.len(), format!("\"{revision}.\"").len() + 32, "{tag}");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let lab = read(&String::from_utf8_lossy(&bytes))["stub"].clone();
        assert_eq!(lab["state"], "fresh", "{lab}");
        let at = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert_eq!(lab["refreshed"], at);
        assert_eq!(
            lab["timers"],
            serde_json::json!({"refresh": 3600, "retry": 600, "expire": 86400})
        );
        assert_eq!(
            lab["servers"],
            serde_json::json!([{"name": "ns.lab.example.", "addresses": ["192.0.2.10"]}])
        );
        assert_eq!(lab["learned_from"], serde_json::json!(["192.0.2.9:53"]));

        // Servers that other primaries gave, as for a moment after a revision changed them.
        let held = lab_learned(now);
        let other = zone::LearnedStub::new(
            held.servers().clone(),
            held.refreshed(),
            held.timers(),
            &["192.0.2.53:53".parse().unwrap()],
        );
        publish(Some(lab_route(Some(other))), revision);
        let (_, _, body) = call(&router, get("/api/zones/lab-stub")).await;
        let lab = read(&body)["stub"].clone();
        assert_eq!(
            lab["learned_from"],
            serde_json::json!(["192.0.2.53:53"]),
            "{lab}"
        );
        assert_eq!(lab["primaries"], serde_json::json!(["192.0.2.9:53"]));

        // Routes in force of the revision before: pending, not the state of those routes.
        publish(Some(lab_route(Some(lab_learned(now)))), revision - 1);
        let (_, _, body) = call(&router, get("/api/zones/lab-stub")).await;
        let lab = read(&body)["stub"].clone();
        assert_eq!(lab["state"], "pending", "{lab}");
        assert!(lab.get("refreshed").is_none(), "{lab}");

        // A stub that is off has no route and no state.
        let (_, _, body) = call(&router, get("/api/zones/off-stub")).await;
        let off = read(&body)["stub"].clone();
        assert_eq!(off["source"], "learned", "{off}");
        assert!(off.get("state").is_none(), "{off}");
        let (_, _, body) = call(&router, get("/api/zones/home-zone")).await;
        assert!(read(&body).get("stub").is_none(), "{body}");
    }

    /// A stub shows its servers only where its route of the revision of the view is in force at its
    /// apex: a static one with no route, or with a route at another apex, is pending with no
    /// server, as a learned one is, and a static stub that is off shows no server.
    #[test]
    fn a_stub_shows_its_servers_only_where_its_route_is_in_force() {
        let apex = dns_proto::Name::from_text("corp.example").unwrap();
        let servers = zone::StubServers::read(
            &apex,
            "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.53\n",
        )
        .unwrap();
        let stub = |enabled: bool| {
            zone::StubZone::new(
                zone::ZoneId::new("corp-stub").unwrap(),
                apex.clone(),
                enabled,
                zone::StubSource::Static(servers.clone()),
            )
            .unwrap()
        };
        let at = |name: &str| zone::StubInForce {
            apex: dns_proto::Name::from_text(name).unwrap(),
            learned: None,
        };
        let now = std::time::SystemTime::now();
        let routed = super::stub_row(&stub(true), Some(&at("corp.example")), now);
        assert_eq!((routed.state, routed.servers.len()), (None, 1));
        for route in [None, Some(at("other.example"))] {
            let row = super::stub_row(&stub(true), route.as_ref(), now);
            assert_eq!(row.state, Some(super::StubState::Pending), "{route:?}");
            assert!(row.servers.is_empty(), "{route:?}");
        }
        let off = super::stub_row(&stub(false), Some(&at("corp.example")), now);
        assert_eq!((off.state, off.servers.len()), (None, 0));
        let learned = zone::StubZone::new(
            zone::ZoneId::new("lab-stub").unwrap(),
            dns_proto::Name::from_text("lab.example").unwrap(),
            true,
            zone::StubSource::Learned {
                primaries: vec!["192.0.2.9:53".parse().unwrap()],
            },
        )
        .unwrap();
        let elsewhere = zone::StubInForce {
            learned: Some(Arc::new(lab_learned(now))),
            ..at("other.example")
        };
        let row = super::stub_row(&learned, Some(&elsewhere), now);
        assert_eq!(row.state, Some(super::StubState::Pending));
        assert!(row.servers.is_empty() && row.refreshed.is_none());
    }

    /// The state of a learned stub is read from the clock at each request: fresh within the
    /// refresh, due from the refresh, expired from the expire, and due for a refresh later than
    /// the clock.
    #[test]
    fn the_state_of_a_learned_stub_follows_the_clock() {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_789_137_404);
        let route = lab_route(Some(lab_learned(at)));
        let stub = zone::StubZone::new(
            zone::ZoneId::new("lab-stub").unwrap(),
            dns_proto::Name::from_text("lab.example").unwrap(),
            true,
            zone::StubSource::Learned {
                primaries: vec!["192.0.2.9:53".parse().unwrap()],
            },
        )
        .unwrap();
        let state = |seconds: i64| {
            let now = match u64::try_from(seconds) {
                Ok(later) => at + std::time::Duration::from_secs(later),
                Err(_) => at - std::time::Duration::from_secs(seconds.unsigned_abs()),
            };
            super::stub_row(&stub, Some(&route), now).state
        };
        assert_eq!(state(0), Some(super::StubState::Fresh));
        assert_eq!(state(3599), Some(super::StubState::Fresh));
        assert_eq!(state(3600), Some(super::StubState::Due));
        assert_eq!(state(86_399), Some(super::StubState::Due));
        assert_eq!(state(86_400), Some(super::StubState::Expired));
        assert_eq!(state(-60), Some(super::StubState::Due));
        let none = super::stub_row(&stub, Some(&lab_route(None)), at);
        assert_eq!(none.state, Some(super::StubState::Unlearned));
        assert!(none.servers.is_empty() && none.timers.is_none());
    }

    /// One zone with ANAME records gives each owner, in the canonical order, with the state of
    /// its set and the time of its last success from the report of the flattening task. An owner
    /// that the report does not hold is `missing`, an owner of another zone is not shown, and a
    /// zone with no owner, and the list, leave the field out.
    #[tokio::test]
    async fn one_zone_gives_where_each_aname_owner_stands() {
        let (_dir, mut state, manager, _token) = crate::testing::served_as(Role::Viewer);
        let report: Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>> = Arc::default();
        state.anames = crate::Published::new(Arc::clone(&report));
        let file = |id: &str, name: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
            content: content.into(),
        };
        let records = |extra: &str| {
            format!(
                "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{extra}"
            )
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("anames").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        file(
                            "flat-zone",
                            "zone.toml",
                            "name = \"flat.test\"\nkind = \"primary\"\n",
                        ),
                        file(
                            "flat-zone",
                            "records.zone",
                            &records("@ IN ANAME ns\nwww IN ANAME ns\n*.dyn IN ANAME ns\n"),
                        ),
                        file(
                            "plain-zone",
                            "zone.toml",
                            "name = \"plain.test\"\nkind = \"primary\"\n",
                        ),
                        file("plain-zone", "records.zone", &records("")),
                    ]),
                },
                200,
            )
            .unwrap();
        let revision = manager.zone_view().unwrap().snapshot.revision;
        let router = crate::router(state, crate::Door::Socket);
        let name = |text: &str| dns_proto::Name::from_text(text).unwrap();
        let at = |seconds: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
        let mut owners = std::collections::HashMap::new();
        owners.insert(
            (String::from("flat-zone"), name("flat.test")),
            tadoru_core::AnameOwnerReport {
                state: tadoru_core::AnameSetState::Fresh,
                succeeded: Some(at(1_789_137_400)),
            },
        );
        owners.insert(
            (String::from("flat-zone"), name("www.flat.test")),
            tadoru_core::AnameOwnerReport {
                state: tadoru_core::AnameSetState::Stale,
                succeeded: None,
            },
        );
        owners.insert(
            (String::from("plain-zone"), name("plain.test")),
            tadoru_core::AnameOwnerReport {
                state: tadoru_core::AnameSetState::Fresh,
                succeeded: None,
            },
        );
        let fresh = tadoru_core::AnameReport {
            revision: tadoru_core::Revision::new(revision),
            sampled: Some(at(1_789_137_404)),
            owners,
        };
        report.store(Arc::new(fresh.clone()));

        let (status, _, body) = call(&router, get("/api/zones/flat-zone")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            row["anames"],
            serde_json::json!([
                {"owner": "flat.test.", "state": "fresh", "succeeded": 1_789_137_400_u64, "checked": 1_789_137_404_u64},
                {"owner": "*.dyn.flat.test.", "state": "missing"},
                {"owner": "www.flat.test.", "state": "stale", "checked": 1_789_137_404_u64},
            ]),
            "{row}"
        );
        let (_, _, body) = call(&router, get("/api/zones/plain-zone")).await;
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(row.get("anames").is_none(), "{row}");
        // A report of the revision before says nothing of the owners of this one. Review found
        // its states shown under the view of a later revision.
        report.store(Arc::new(tadoru_core::AnameReport {
            revision: tadoru_core::Revision::new(revision - 1),
            ..fresh
        }));
        let (_, _, body) = call(&router, get("/api/zones/flat-zone")).await;
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            row["anames"],
            serde_json::json!([
                {"owner": "flat.test.", "state": "pending"},
                {"owner": "*.dyn.flat.test.", "state": "pending"},
                {"owner": "www.flat.test.", "state": "pending"},
            ]),
            "{row}"
        );
        let (_, _, body) = call(&router, get("/api/zones")).await;
        assert!(!body.contains("anames"), "{body}");
    }

    /// The records and the export of a stub zone are a 404 that says it is a stub zone, which
    /// holds no records that the routes read.
    #[tokio::test]
    async fn the_records_of_a_stub_zone_are_a_404_that_names_it() {
        let (_dir, router, _in_force, _) = with_stubs();
        for path in ["/api/zones/corp-stub/records", "/api/zones/lab-stub/export"] {
            let (status, _, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
            assert!(body.contains("is a stub zone"), "{path}: {body}");
        }
        let (status, _, body) = call(&router, get("/api/zones/no-zone/records")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(!body.contains("stub"), "{body}");
    }

    /// Freeze, thaw and the checkpoint of a stub zone answer the same 404 that names it as a stub,
    /// so a client that sees the stub in the list does not read it as gone, and the document of
    /// each route says so. Review found "no zone" there. `DELETE` deletes a stub and `PATCH`
    /// changes one (`zone_changes.rs`), so the 404 of `PATCH` names a stub zone as an id it takes.
    #[tokio::test]
    async fn the_changes_of_a_stub_zone_are_a_404_that_names_it() {
        let (_dir, router, _in_force, _) = with_stubs_as(Role::Operator);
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
            ("POST", "/api/zones/corp-stub/checkpoint", ""),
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
            ("/api/zones/{id}/checkpoint", "post"),
            ("/api/zones/{id}", "patch"),
        ] {
            let text = document["paths"][path][method]["responses"]["404"]["description"].clone();
            assert!(
                text.as_str().is_some_and(|text| text.contains("stub zone")),
                "{method} {path}: {text}"
            );
        }
    }

    /// The list holds each zone of an operator by id, with its kind, its state, its freeze, its
    /// serving state and its counts. It carries no entity tag, because its states move with no new
    /// revision.
    #[tokio::test]
    async fn the_zones_are_listed_with_their_state() {
        let (_dir, router) = four_zones();
        let (status, tag, body) = call(&router, get("/api/zones")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(tag, None, "an entity tag on the list");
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

    /// One zone gives the first serial and the last served serial of the row of its apex in the
    /// serial witness, once a start seeds the row from the serial that the zone serves. The list
    /// carries neither, and a later serial of the zone moves the served serial and keeps the first.
    /// The controls: before the server holds a witness, and while it holds one with no row for the
    /// apex, one zone carries neither. Break: leave the fields out of the answer, or swap them, and
    /// this fails.
    #[tokio::test]
    async fn one_zone_gives_the_serials_of_its_row_in_the_witness() {
        let (_dir, state, manager) = four_zones_state(Role::Viewer);
        let live = Arc::clone(&state.live);
        let router = crate::testing::router(state, crate::Door::Socket);
        let read = |body: &str| serde_json::from_str::<serde_json::Value>(body).unwrap();
        let absent = |body: &str| {
            let row = read(body);
            assert!(row.get("served_serial").is_none(), "{body}");
            assert!(row.get("first_serial").is_none(), "{body}");
        };
        let (status, _, body) = call(&router, get("/api/zones/static-zone")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        absent(&body);

        // Held, and the seed of the first start not yet written: no row for the apex.
        manager.open_witness(400).unwrap();
        let (status, _, body) = call(&router, get("/api/zones/static-zone")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        absent(&body);

        let snapshot = manager.snapshot_of(live.revision()).unwrap();
        manager
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), config::CommandError>(())
            })
            .unwrap();
        let (status, _, body) = call(&router, get("/api/zones/static-zone")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let row = read(&body);
        assert_eq!(row["serial"], 7, "{body}");
        assert_eq!(row["served_serial"], 7, "{body}");
        assert_eq!(row["first_serial"], 7, "{body}");
        let (_, _, body) = call(&router, get("/api/zones")).await;
        assert!(!body.contains("served_serial"), "{body}");
        assert!(!body.contains("first_serial"), "{body}");

        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("serial-9").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Api {
                        user: "tester".into(),
                    },
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("zones/static-zone/records.zone"),
                        content: String::from(
                            "$TTL 300\n@ IN SOA ns admin ( 9 3600 600 604800 300 )\n\
                             @ IN NS ns\nns IN A 192.0.2.1\n",
                        ),
                    },
                },
                500,
            )
            .unwrap();
        let (_, _, body) = call(&router, get("/api/zones/static-zone")).await;
        let row = read(&body);
        assert_eq!(row["serial"], 9, "{body}");
        assert_eq!(row["served_serial"], 9, "{body}");
        assert_eq!(row["first_serial"], 7, "{body}");
    }

    /// The read of one zone takes no lock of the serial witness. Another thread holds the lock, as
    /// a writer holds it through a slow sync. Three reads at once and one read that is given up all
    /// answer, with the serials, and other blocking work still runs. Break: read the row under the
    /// lock of the witness, and the reads miss their time limit.
    #[cfg(debug_assertions)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn one_zone_reads_its_serials_while_a_writer_holds_the_witness() {
        let (_dir, state, manager) = four_zones_state(Role::Viewer);
        let live = Arc::clone(&state.live);
        let router = crate::testing::router(state, crate::Door::Socket);
        manager.open_witness(400).unwrap();
        let snapshot = manager.snapshot_of(live.revision()).unwrap();
        manager
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), config::CommandError>(())
            })
            .unwrap();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (holding, held) = std::sync::mpsc::channel::<()>();
        let holder = {
            let manager = Arc::clone(&manager);
            std::thread::spawn(move || {
                let guard = manager.hold_witness_for_tests();
                holding.send(()).unwrap();
                let _ = released.recv();
                drop(guard);
            })
        };
        held.recv().unwrap();
        let read = |id: &'static str| {
            let router = router.clone();
            tokio::spawn(async move { call(&router, get(&format!("/api/zones/{id}"))).await })
        };
        read("static-zone").abort();
        let reads = [
            read("static-zone"),
            read("dynamic-zone"),
            read("static-zone"),
        ];
        let limit = std::time::Duration::from_secs(5);
        let answered = tokio::time::timeout(limit, async {
            let mut answers = Vec::new();
            for read in reads {
                answers.push(read.await.unwrap());
            }
            answers
        })
        .await;
        let other = tokio::time::timeout(limit, tokio::task::spawn_blocking(|| 1)).await;
        // Let the lock go before any assertion, so a read that waits for it ends with the test.
        release.send(()).unwrap();
        holder.join().unwrap();
        let answered = answered.expect("the reads answer while the witness is held");
        for (status, _, body) in answered {
            assert_eq!(status, StatusCode::OK, "{body}");
            let row: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(row["served_serial"], 7, "{body}");
        }
        assert_eq!(other.expect("other blocking work runs").unwrap(), 1);
    }

    /// The lowercased wire form of `text`, such as `static.test`.
    #[cfg(debug_assertions)]
    fn apex_wire(text: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in text.split('.').filter(|label| !label.is_empty()) {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }

    /// A fenced row and a row past the bound give their serials as the store holds them, though
    /// the witness stops both zones. A stub zone gives none, though a row stands at its apex: the
    /// witness covers no stub zone. Break: leave out the rows past the bound from the copy, or read
    /// a stub zone, and this fails.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_fenced_row_and_a_row_past_the_bound_give_their_serials_and_a_stub_none() {
        let (dir, state, manager) = four_zones_state(Role::Viewer);
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("stub").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        config::Payload::CreateFile {
                            path: std::path::PathBuf::from("zones/corp-stub/zone.toml"),
                            content: "name = \"corp.example\"\nkind = \"stub\"\n".into(),
                        },
                        config::Payload::CreateFile {
                            path: std::path::PathBuf::from("zones/corp-stub/records.zone"),
                            content: "corp.example. 300 IN NS ns.corp.example.\n\
                                      ns.corp.example. 300 IN A 192.0.2.53\n"
                                .into(),
                        },
                    ]),
                },
                300,
            )
            .unwrap();
        let row = |apex: &str, first: u32, serial: u32, state| state::WitnessRow {
            apex: apex_wire(apex),
            first: Serial::new(first),
            serial: Serial::new(serial),
            digest: Some([1; 32]),
            digest_version: 1,
            state,
            zone_id: None,
            served_at: 300,
            max_expire: Some(604_800),
            spent_at: None,
        };
        let (store, _) = state::SerialWitness::open(&dir.path().join("state")).unwrap();
        for written in [
            row("static.test", 3, 5, state::WitnessState::Fenced),
            row("dynamic.test", 0, 1 << 31, state::WitnessState::Served),
            row("corp.example", 2, 4, state::WitnessState::Served),
        ] {
            store.write_row_as_is(&written).unwrap();
        }
        drop(store);
        manager.open_witness(400).unwrap();
        let router = crate::testing::router(state, crate::Door::Socket);
        for (id, serials) in [
            ("static-zone", Some((3, 5))),
            ("dynamic-zone", Some((0, 1_u32 << 31))),
            ("corp-stub", None),
        ] {
            let (status, _, body) = call(&router, get(&format!("/api/zones/{id}"))).await;
            assert_eq!(status, StatusCode::OK, "{id}: {body}");
            let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
            match serials {
                Some((first, served)) => {
                    assert_eq!(answer["first_serial"], first, "{id}: {body}");
                    assert_eq!(answer["served_serial"], served, "{id}: {body}");
                }
                None => {
                    assert!(answer.get("first_serial").is_none(), "{id}: {body}");
                    assert!(answer.get("served_serial").is_none(), "{id}: {body}");
                }
            }
        }
    }

    /// A server whose caller is a viewer, with a rule of transfers and a notify list in `[zones]`
    /// of `server.toml`, and three primary zones: `own-zone` names two rules of transfers of its
    /// own, `default-zone` names none and takes those of `[zones]`, and `closed-zone` holds a
    /// `[transfer]` table with no rule, which closes it. The notify lists cross the three:
    /// `own-zone` notifies nobody, `default-zone` names two targets of its own, and `closed-zone`
    /// takes the list of `[zones]`.
    fn replication_zones() -> (tempfile::TempDir, Router, Arc<config::ConfigManager>) {
        let (dir, state, manager, _token) = crate::testing::served_as(Role::Viewer);
        let file = |path: &str, content: &str| (path.to_owned(), content.to_owned());
        let records = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";
        let server = file(
            "server.toml",
            "[zones]\nnotify = [\"203.0.113.53\"]\n\n\
             [[zones.transfer.allow]]\nfrom = [\"203.0.113.0/24\"]\n",
        );
        let zones = [
            file(
                "zones/own-zone/zone.toml",
                "name = \"own.test\"\nnotify = []\n\n\
                 [[transfer.allow]]\nfrom = [\"198.51.100.0/28\"]\n\n\
                 [[transfer.allow]]\nfrom = [\"192.0.2.53\", \"2001:db8::53\"]\n",
            ),
            file("zones/own-zone/records.zone", records),
            file(
                "zones/default-zone/zone.toml",
                "name = \"default.test\"\nnotify = [\"192.0.2.53\", \"[2001:db8::53]:5300\"]\n",
            ),
            file("zones/default-zone/records.zone", records),
            file(
                "zones/closed-zone/zone.toml",
                "name = \"closed.test\"\n\n[transfer]\n",
            ),
            file("zones/closed-zone/records.zone", records),
        ];
        let mut payloads = vec![config::Payload::ReplaceFile {
            path: std::path::PathBuf::from(server.0),
            content: server.1,
        }];
        payloads.extend(
            zones
                .into_iter()
                .map(|(path, content)| config::Payload::CreateFile {
                    path: std::path::PathBuf::from(path),
                    content,
                }),
        );
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("replication-zones").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(payloads),
                },
                200,
            )
            .unwrap();
        (
            dir,
            crate::testing::router(state, crate::Door::Socket),
            manager,
        )
    }

    /// The `replication` of `GET /api/zones/{id}` of the zone `id`, read back as JSON.
    async fn replication_of(router: &Router, id: &str) -> serde_json::Value {
        let (status, _, body) = call(router, get(&format!("/api/zones/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{id}: {body}");
        let row: serde_json::Value = serde_json::from_str(&body).unwrap();
        row.get("replication")
            .unwrap_or_else(|| panic!("{id} has no replication: {row}"))
            .clone()
    }

    /// One zone answers the rules of transfers that its `zone.toml` names, and never those that
    /// `[zones]` gives it: its own rules in the order of the file, `null` with no `[transfer]`
    /// table, and an empty `allow` for a `[transfer]` table with no rule. `[zones]` names a rule,
    /// so an answer of the rules that the zone takes fails the second case, and one that reads no
    /// rule as no table fails the third. Breaks: `transfer: None`, a filter that drops a
    /// `[transfer]` table with no rule, and an empty table for no table.
    #[tokio::test]
    async fn one_zone_gives_the_rules_of_transfers_of_its_own_file() {
        let (_dir, router, _manager) = replication_zones();
        let own = replication_of(&router, "own-zone").await;
        assert_eq!(
            own["transfer"],
            serde_json::json!({"allow": [
                {"from": ["198.51.100.0/28"]},
                {"from": ["192.0.2.53", "2001:db8::53"]},
            ]}),
            "{own}"
        );
        let default = replication_of(&router, "default-zone").await;
        assert!(
            default
                .get("transfer")
                .is_some_and(serde_json::Value::is_null),
            "{default}"
        );
        let closed = replication_of(&router, "closed-zone").await;
        assert_eq!(
            closed["transfer"],
            serde_json::json!({"allow": []}),
            "{closed}"
        );
    }

    /// One zone answers the notify list that its `zone.toml` names, and never the list that
    /// `[zones]` gives it: its own list in the order of the file, each target with its port, an
    /// empty list for `notify = []`, and `null` with no `notify`. `[zones]` names a target, so an
    /// answer of the list that the zone notifies fails the third case. Each zone holds another
    /// state of its rules of transfers, so an answer of one field for the other fails too.
    /// Breaks: `notify: None`, a filter that drops an empty list, `Some` of `[]` for no key, and
    /// the targets in reverse.
    #[tokio::test]
    async fn one_zone_gives_the_notify_list_of_its_own_file() {
        let (_dir, router, _manager) = replication_zones();
        let named = replication_of(&router, "default-zone").await;
        assert_eq!(
            named["notify"],
            serde_json::json!(["192.0.2.53:53", "[2001:db8::53]:5300"]),
            "{named}"
        );
        let nobody = replication_of(&router, "own-zone").await;
        assert_eq!(nobody["notify"], serde_json::json!([]), "{nobody}");
        let default = replication_of(&router, "closed-zone").await;
        assert!(
            default
                .get("notify")
                .is_some_and(serde_json::Value::is_null),
            "{default}"
        );
    }

    /// The list carries no `replication`, so it stays small, and neither does one stub zone,
    /// which takes no key of a transfer. A primary zone of the same server is the control.
    #[tokio::test]
    async fn the_list_and_a_stub_zone_carry_no_replication() {
        let (_dir, router, _manager) = replication_zones();
        let (status, _, body) = call(&router, get("/api/zones")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 3, "{body}");
        for row in rows {
            assert!(row.get("replication").is_none(), "{row}");
        }
        let (_dir, router, _, _) = with_stubs();
        let (status, _, body) = call(&router, get("/api/zones/corp-stub")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let stub: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(stub.get("replication").is_none(), "{stub}");
        let primary = replication_of(&router, "home-zone").await;
        assert!(primary["transfer"].is_null(), "{primary}");
        assert!(primary["notify"].is_null(), "{primary}");
    }

    /// A read of one zone writes nothing: the revision that runs and `zone.toml` stay as they
    /// were, byte for byte.
    #[tokio::test]
    async fn a_read_of_one_zone_writes_nothing() {
        let (_dir, router, manager) = replication_zones();
        let file = manager
            .roots()
            .config
            .path
            .join("zones/closed-zone/zone.toml");
        let before = (
            manager.generations().current().unwrap(),
            std::fs::read(&file).unwrap(),
        );
        for id in ["own-zone", "default-zone", "closed-zone"] {
            replication_of(&router, id).await;
        }
        let after = (
            manager.generations().current().unwrap(),
            std::fs::read(&file).unwrap(),
        );
        assert_eq!(before, after);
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
    /// credential, and `HEAD` of a read follows its `GET`. A caller off the socket with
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

    /// Two zones of one revision that both serve their files have two versions, so the version of
    /// one zone passes no precondition of another.
    #[tokio::test]
    async fn two_zones_of_one_revision_have_two_versions() {
        let (_dir, router) = four_zones();
        let version = |body: &str| {
            let page: serde_json::Value = serde_json::from_str(body).unwrap();
            page["version"].as_str().unwrap().to_owned()
        };
        let (_, _, one) = call(&router, get("/api/zones/static-zone/records")).await;
        let (_, _, other) = call(&router, get("/api/zones/off-zone/records")).await;
        assert_ne!(version(&one), version(&other));
        let stale = format!(
            "/api/zones/off-zone/records?limit=1&from=1&version={}",
            version(&one)
        );
        let (status, _, body) = call(&router, get(&stale)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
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
                    // The zone of the record answers every address, as the authority asks from
                    // the internet and the default of query_from holds the private ranges alone.
                    payload: config::Payload::Batch(vec![
                        config::Payload::ReplaceFile {
                            path: std::path::PathBuf::from("node.toml"),
                            content: node.into(),
                        },
                        config::Payload::ReplaceFile {
                            path: std::path::PathBuf::from("server.toml"),
                            content: "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n".into(),
                        },
                    ]),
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

    /// A walk through the pages of one zone goes on where another zone changes: a revision that
    /// turns another zone off moves no version of this one, so its next page is no 409. Review
    /// found the version moving at every revision.
    #[tokio::test]
    async fn a_change_of_another_zone_moves_no_version() {
        let (_dir, router, manager) = four_zones_with_manager();
        let version = |body: &str| {
            let page: serde_json::Value = serde_json::from_str(body).unwrap();
            page["version"].as_str().unwrap().to_owned()
        };
        let (_, _, first) = call(&router, get("/api/zones/static-zone/records?limit=1")).await;
        let revision = manager.generations().current().unwrap();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("other-off").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("zones/dynamic-zone/zone.toml"),
                        content: "name = \"dynamic.test\"\nkind = \"primary\"\nenabled = false\n"
                            .into(),
                    },
                },
                400,
            )
            .unwrap();
        assert_ne!(manager.generations().current().unwrap(), revision);
        let next = format!(
            "/api/zones/static-zone/records?limit=1&from=1&version={}",
            version(&first)
        );
        let (status, _, body) = call(&router, get(&next)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(version(&body), version(&first));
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

    /// A settled zone whose view lacks an input of its version answers a 503 on the records and
    /// the export that says so, and not that an update did not settle.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_zone_with_no_inputs_of_its_version_is_a_503_that_says_so() {
        let (_dir, router, manager) = four_zones_with_manager();
        let view = manager.zone_view().unwrap();
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            Arc::clone(&view.snapshot),
            Ok(view.zones().unwrap().clone()),
            None,
        ));
        for route in ["records", "export"] {
            let path = format!("/api/zones/static-zone/{route}");
            let (status, _, body) = call(&router, get(&path)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            assert!(body.contains("lacks one of its inputs"), "{path}: {body}");
            assert!(!body.contains("did not settle"), "{path}: {body}");
        }
    }

    /// A view whose states do not read, such as one whose revision has no record that reads,
    /// answers a 503 problem on both routes, never a healthy zone.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn states_that_do_not_read_are_a_503() {
        let (_dir, router, manager) = four_zones_with_manager();
        let snapshot = manager.zone_view().unwrap().snapshot.clone();
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            snapshot,
            Err(config::command::view::ZonesUnread::NoRecord { revision: 3 }),
            None,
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
        // The detail is the words of the cause behind the words of the answer, and nothing else.
        let (_, _, body) = call(&router, get("/api/zones")).await;
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            problem["detail"],
            "the state of the zones is not known: revision 3 has no record that reads, so the \
             state of its zones is not known"
        );
    }

    /// The records and the export of a zone whose last update did not settle, or of a zone
    /// stopped for its journal, are a 503: the records that such a zone serves are not known.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_unsettled_or_stopped_zone_has_no_records_to_read() {
        let (_dir, router, manager) = four_zones_with_manager();
        let view = manager.zone_view().unwrap();
        let mut statuses = view.zones().unwrap().clone();
        let unsettled = zone::ZoneId::new("dynamic-zone").unwrap();
        statuses.get_mut(&unsettled).unwrap().head = config::command::view::ZoneHead::Unsettled;
        let mut snapshot = (*view.snapshot).clone();
        let stopped = zone::ZoneId::new("static-zone").unwrap();
        // The status of a zone that the snapshot holds stopped, as the view builds it.
        let status = statuses.get_mut(&stopped).unwrap();
        status.stopped = true;
        status.serving = Some((config::ZoneState::Stopped, Arc::from("its journal is lost")));
        snapshot.zones = Arc::new(
            snapshot
                .zones
                .with_stopped(&[(stopped, Arc::from("its journal is lost"))]),
        );
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            Arc::new(snapshot),
            Ok(statuses),
            Some(&view),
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

    /// The schema declares the counts, the serving state, the serial, the stub, the ANAME owners
    /// and the replication of a row as optional and never null.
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
        for field in [
            "records",
            "records_off",
            "serving",
            "serial",
            "stub",
            "anames",
            "replication",
            "ns_ttl",
        ] {
            assert!(!required.contains(&field), "{field} is required");
            let schema = &row["properties"][field];
            assert!(
                !schema.to_string().contains("null"),
                "{field} is nullable: {schema}"
            );
        }
    }

    /// Each field of `replication` is required and nullable in the structure of the schema, so a
    /// client generated from it tells `null`, which takes what `[zones]` names, from a value. The
    /// table holds `allow`, never null, and a rule holds `from`. Control: `#[schema(nullable =
    /// false)]` on a field fails it.
    #[test]
    fn the_fields_of_replication_are_required_and_nullable() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let schemas = &document["components"]["schemas"];
        let row = &schemas["ReplicationRow"];
        let required = |schema: &serde_json::Value| -> Vec<String> {
            schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|field| field.as_str().unwrap().to_owned())
                .collect()
        };
        for field in ["transfer", "notify"] {
            assert!(required(row).iter().any(|name| name == field), "{row}");
            let schema = &row["properties"][field];
            assert!(crate::reference::nullable(schema), "{field}: {schema}");
        }
        let table = &schemas["TransferRow"];
        assert_eq!(required(table), ["allow"]);
        assert!(!crate::reference::nullable(&table["properties"]["allow"]));
        assert_eq!(required(&schemas["TransferRuleRow"]), ["from"]);
    }

    /// `set` of `ns_ttl` is required and nullable in the schema, so a client tells an inherited
    /// zone (`null`) from an override, and `in_force` is a required number. Break:
    /// `#[schema(nullable = false)]` on `set`, or `in_force` as an `Option`.
    #[test]
    fn the_fields_of_ns_ttl_are_required_and_set_is_nullable() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let row = &document["components"]["schemas"]["NsTtlRow"];
        let required: Vec<&str> = row["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap())
            .collect();
        assert_eq!(required, ["set", "in_force"], "{row}");
        assert!(crate::reference::nullable(&row["properties"]["set"]));
        assert!(!crate::reference::nullable(&row["properties"]["in_force"]));
    }

    /// A zone without `record_expiry` can hold an expiry time all the same: the replay of a journal
    /// frame keeps the time of its note whatever the key. The page then gives the comment of the
    /// record and no `expires_at`. Break: the expiry time read with no check of the key.
    #[test]
    fn a_time_of_the_journal_in_a_zone_without_the_key_is_no_expires_at() {
        let zone = zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            dns_proto::Name::from_text("example.test.").unwrap(),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80\n",
        )
        .unwrap();
        assert!(!zone.record_expiry());
        let www = dns_proto::Record::new(
            dns_proto::Name::from_text("www.example.test.").unwrap(),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(60).unwrap(),
            dns_proto::RData::A([192, 0, 2, 80].into()),
        );
        let notes = zone::Notes::new(
            zone::RecordComment::new("the web"),
            zone::Expiry::new(1_900_000_000),
        );
        let change = zone::Change::default()
            .with_notes(vec![zone::journal::Noted {
                record: www.clone(),
                notes,
            }])
            .unwrap();
        let frame = zone::journal::Transaction::change(
            1,
            (Serial::new(1), Serial::new(1)),
            220,
            [1; 16],
            &change,
        )
        .unwrap();
        let replayed = zone.replay(&frame).unwrap();
        assert_eq!(
            replayed.expiry_of(&www).map(zone::Expiry::get),
            Some(1_900_000_000),
            "the zone holds the time of the journal"
        );
        let lines: Vec<super::RecordLine> = super::lines_of(&replayed)
            .into_iter()
            .map(|line| line.timed(&replayed, None))
            .collect();
        let line = lines
            .iter()
            .find(|line| line.record.starts_with("www.example.test."))
            .unwrap();
        assert_eq!(line.comment.as_deref(), Some("the web"));
        assert_eq!(line.expires_at, None);
    }
}
