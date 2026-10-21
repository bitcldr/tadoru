//! The routes that change the zones of an operator (`09-authoritative-zones/07-zone-types.md`):
//! the creation of a primary zone from the defaults, a change of its `zone.toml`, and the
//! deletion of a zone.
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
//! The caller needs the role `operator` or `admin`. The kernel's word on the socket proves an
//! operator here too, for the server's own uid and root, and a credential that arrives wins over
//! it (ADR-087, extending ADR-025).

use std::path::{Path as FilePath, PathBuf};

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;

use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::{ApiState, auth};

// The defaults are those of `09-authoritative-zones/08-zone-defaults.md`.
/// A new primary zone, whose `records.zone` comes from `[zones]` of `server.toml`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewZone {
    /// The id of the zone, the name of its directory under `zones/`: lower-case letters, digits
    /// and hyphens, 40 at most.
    #[schema(example = "home-arpa")]
    pub id: String,
    /// The apex of the zone.
    #[schema(example = "home.arpa")]
    pub name: String,
    /// The name server of the NS set. Left out, `zones.name_server` of `server.toml`.
    #[serde(default)]
    #[schema(example = "ns.home.arpa")]
    pub name_server: Option<String>,
    /// The addresses of the name server, where it is inside the zone, and only then. Sixteen at
    /// most.
    #[serde(default)]
    #[schema(value_type = Vec<String>, example = json!(["192.168.1.2"]))]
    pub addresses: Vec<std::net::IpAddr>,
}

/// Make a primary zone: its `zone.toml` and a `records.zone` of the defaults, with the SOA, the
/// NS set of one name server and the addresses of that server where it is inside the zone, in one
/// revision.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones",
    tag = "zones",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = NewZone,
        description = "The zone to make. A key this route does not know is refused",
        example = json!({"id": "home-arpa", "name": "home.arpa", "name_server": "ns.home.arpa", "addresses": ["192.168.1.2"]}),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Made, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A zone of this id exists (`zone-exists`), a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, or a weak tag), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body names no zone this server can make (`invalid-zone`), the defaults write no zone for it (`new-zone`), or the configuration with the zone would not be valid"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn create(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let asked: NewZone = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let identity = new_zone_identity(&asked);
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(&state, &headers, &identity, &caller, deadline).await {
            return answer;
        }
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        let step = match new_zone(&asked, &view.snapshot) {
            Err(problem) => {
                crate::routes::refuse_keyed(
                    &state, &headers, &identity, &caller, problem, base, deadline,
                )
                .await
            }
            Ok(payload) => {
                let change = crate::routes::Change {
                    payload,
                    identity: Some(&identity),
                    caller: &caller,
                    turned_off: Vec::new(),
                    refine: |error| match error {
                        config::CommandError::Exists(inner) => {
                            Some(zone_exists(&zone_of(&inner.file)))
                        }
                        _ => None,
                    },
                    base: Some(base),
                    deadline: Some(deadline),
                    keep: None,
                };
                crate::routes::change_on(&state, &headers, change).await
            }
        };
        if let Step::Answer(answer) = step {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// How many times a route checks the zones and submits, where each time another revision landed
/// between its check and its submit.
pub(crate) const ATTEMPTS: usize = 3;

/// The answer before the applier published its first view of the zones.
pub(crate) fn unpublished() -> axum::response::Response {
    Problem::unavailable("the state of the zones is not published yet").into_response()
}

/// The payload of the zone that `asked` makes, checked against `snapshot`, the revision that it
/// will be applied on, or the refusal: the bound of the addresses, an id, a name or a name server
/// that does not read, an id that a zone or a stub holds, and a refusal of the defaults of that
/// revision.
fn new_zone(asked: &NewZone, snapshot: &config::Snapshot) -> Result<config::Payload, Problem> {
    // The bound of the list, before anything reads it.
    if asked.addresses.len() > config::zone_defaults::MAX_ADDRESSES {
        return Err(new_zone_refused(
            &config::zone_defaults::NewZoneError::TooManyAddresses {
                count: asked.addresses.len(),
            },
        ));
    }
    let unusable = |detail: String| {
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-zone",
            "That is not a zone this server can make",
            detail,
        )
    };
    let id = zone::ZoneId::new(&asked.id)
        .map_err(|why| unusable(format!("{:?} is not the id of a zone: {why}", asked.id)))?;
    let apex = dns_proto::Name::from_text(&asked.name)
        .ok_or_else(|| unusable(format!("{:?} is not a domain name", asked.name)))?;
    let name_server =
        match asked.name_server.as_deref() {
            None => None,
            Some(text) => Some(dns_proto::Name::from_text(text).ok_or_else(|| {
                unusable(format!("the name server {text:?} is not a domain name"))
            })?),
        };
    // A zone of this id, a primary or a stub. A race with another writer is decided under the
    // lock, where the file exists.
    let held = snapshot
        .zones
        .iter()
        .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == &id)
        || snapshot.stubs.iter().any(|stub| stub.id() == &id);
    if held {
        return Err(zone_exists(id.as_str()));
    }
    let records = snapshot
        .server
        .zone_defaults()
        .new_zone_text(
            &apex,
            name_server.as_ref(),
            &asked.addresses,
            std::time::SystemTime::now(),
        )
        .map_err(|error| new_zone_refused(&error))?;
    let directory = FilePath::new(config::zones::DIR).join(id.as_str());
    Ok(config::Payload::Batch(vec![
        config::Payload::CreateFile {
            path: directory.join(config::zones::META),
            content: meta_text(&asked.name),
        },
        config::Payload::CreateFile {
            path: directory.join(config::zones::RECORDS),
            content: records,
        },
    ]))
}

/// The `zone.toml` of a new primary at `name`, the text of the request as one TOML string, so no
/// text of the request becomes a key of the file.
fn meta_text(name: &str) -> String {
    format!(
        "name = {}\nkind = \"primary\"\n",
        toml_edit::Value::from(name)
    )
}

/// What names the command of a new zone: the request in a canonical text with a form number,
/// each field on its own line with its length first, rather than the text of the defaults. The
/// serial of the defaults can come from the clock, and the same request with its key must be the
/// same command. Each text is the text of the request, so a request that does not read has a
/// command too, under which its refusal is recorded. Each address is in its standard form.
fn new_zone_identity(asked: &NewZone) -> config::Payload {
    fn field(text: &mut String, key: &str, value: &str) {
        text.push_str(&format!("{key} {} {value}\n", value.len()));
    }
    let mut text = String::from("tadoru new zone, form 2\n");
    field(&mut text, "id", &asked.id);
    field(&mut text, "name", &asked.name);
    match asked.name_server.as_deref() {
        Some(server) => field(&mut text, "name_server", server),
        None => text.push_str("no name_server\n"),
    }
    for address in &asked.addresses {
        field(&mut text, "address", &address.to_string());
    }
    config::Payload::CreateFile {
        path: PathBuf::from(config::zones::DIR),
        content: text,
    }
}

/// The answer to a refusal of the defaults.
fn new_zone_refused(error: &config::zone_defaults::NewZoneError) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "new-zone",
        "The defaults write no zone for this",
        error.to_string(),
    )
}

/// The answer to a zone of id `id` that exists.
pub(crate) fn zone_exists(id: &str) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "zone-exists",
        "A zone of this id exists",
        format!("zone {id} exists. Delete it first, or choose another id"),
    )
}

/// The id of the zone of `file`, a path under `zones/`, as text, or the path where it is none.
pub(crate) fn zone_of(file: &FilePath) -> String {
    let mut parts = file.components().rev().skip(1);
    parts
        .next()
        .and_then(|part| part.as_os_str().to_str())
        .map_or_else(|| file.display().to_string(), str::to_owned)
}

/// The first answer of the command that `identity` names under the key of the request, where the
/// request has a key and the ledger holds that command.
pub(crate) async fn repeated(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &config::Payload,
    caller: &auth::Caller,
    deadline: tokio::time::Instant,
) -> Option<axum::response::Response> {
    match crate::routes::keyed_id(headers, identity, caller) {
        // The read of the ledger waits for its connection, so it waits until the deadline of the
        // route at most, as the tries do.
        Ok(Some(id)) => tokio::time::timeout_at(deadline, crate::routes::repeat_answer(state, id))
            .await
            .unwrap_or_else(|_| Some(crate::routes::ledger_unread().into_response())),
        Ok(None) => None,
        Err(problem) => Some(problem.into_response()),
    }
}

/// Delete a zone: its `zone.toml`, its `records.zone` and every other file of its directory, in
/// one revision. Its journal stays in the state root, as for a zone deleted by hand.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    delete,
    path = "/api/zones/{id}",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Deleted, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`): thaw it first. Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, or a weak tag), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The configuration without the zone would not be valid"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, reading the credential failed, or the files of the zone could not be listed, in which case nothing was submitted"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn delete(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds()) {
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
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(&state, &headers, &identity, &caller, deadline).await {
            return answer;
        }
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        // Only a zone of an operator: a stub, or a zone of this server, is a 404, and nothing
        // reaches the applier for it but the refusal of a key.
        if !operator_zone(&view.snapshot, &id) {
            let missing = crate::zones::no_zone(&view.snapshot, &id);
            let step = crate::routes::refuse_keyed(
                &state, &headers, &identity, &caller, missing, base, deadline,
            )
            .await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        // The files that the revision of the check holds, which the applier deletes only where
        // that revision still runs.
        let config = std::sync::Arc::clone(&state.config);
        let listing = tokio::task::spawn_blocking(move || config.recorded_files(base));
        let Ok(listed) = tokio::time::timeout_at(deadline, listing).await else {
            return crate::routes::out_of_time().into_response();
        };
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
            deadline: Some(deadline),
            keep: None,
        };
        if let Step::Answer(answer) = crate::routes::change_on(&state, &headers, change).await {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// Whether `snapshot` holds `id` as a zone of an operator.
pub(crate) fn operator_zone(snapshot: &config::Snapshot, id: &zone::ZoneId) -> bool {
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

/// Change settings of the `zone.toml` of a zone, one at a time. Anything left out is left alone.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    patch,
    path = "/api/zones/{id}",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Object,
        description = "The settings of `zone.toml` to change, such as `enabled` and `default_ttl`. A key of a table goes by its dotted name. `name` and `kind`, however the key spells them, are refused: a zone with another apex or kind is another zone, so delete it and make it again",
        example = json!({"enabled": false, "default_ttl": 600}),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Applied, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not a JSON object of settings, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`): edit the files in the configuration root, then thaw it. Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, or a weak tag), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`name` or `kind` (`zone-key`), a key that does not read as a key of TOML (`unreadable-key`), or a setting the server cannot use"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn patch(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds()) {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let text = match crate::problem::text_of(&body) {
        Ok(text) => text,
        Err(problem) => return problem.into_response(),
    };
    let file = format!(
        "{}/{}/{}",
        config::zones::DIR,
        id.as_str(),
        config::zones::META
    );
    let payload = match crate::routes::settings_payload(&headers, &file, &text) {
        Ok(payload) => payload,
        Err(problem) => return problem.into_response(),
    };
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(&state, &headers, &payload, &caller, deadline).await {
            return answer;
        }
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        let refusal = match keep_name_and_kind(&id, &payload) {
            Err(problem) => Some(problem),
            Ok(()) if !operator_zone(&view.snapshot, &id) => {
                Some(crate::zones::no_zone(&view.snapshot, &id))
            }
            Ok(()) => None,
        };
        let step = match refusal {
            Some(problem) => {
                crate::routes::refuse_keyed(
                    &state, &headers, &payload, &caller, problem, base, deadline,
                )
                .await
            }
            None => {
                let change = crate::routes::Change {
                    payload: payload.clone(),
                    identity: None,
                    caller: &caller,
                    turned_off: Vec::new(),
                    refine: |_| None,
                    base: Some(base),
                    deadline: Some(deadline),
                    keep: None,
                };
                crate::routes::change_on(&state, &headers, change).await
            }
        };
        if let Step::Answer(answer) = step {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// Refuse each `Set` of `payload` whose key, read as the applier reads it, is `name` or `kind`, or
/// a table under either, and each key that does not read. The applier reads a key as a TOML key
/// path, so `"name"`, `'name'` and ` name` are all `name`. Review found the quoted spellings past
/// a check of the text.
fn keep_name_and_kind(id: &zone::ZoneId, payload: &config::Payload) -> Result<(), Problem> {
    let settings: Vec<&str> = match payload {
        config::Payload::Set { setting, .. } => vec![setting.as_str()],
        config::Payload::Batch(members) => members
            .iter()
            .filter_map(|member| match member {
                config::Payload::Set { setting, .. } => Some(setting.as_str()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    for setting in settings {
        let path = toml_edit::Key::parse(setting).map_err(|error| {
            Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unreadable-key",
                "That key does not read",
                format!("{setting:?} does not read as a key of zone.toml: {error}"),
            )
        })?;
        if let Some(first) = path.first()
            && matches!(first.get(), "name" | "kind")
        {
            return Err(Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "zone-key",
                "That setting makes another zone",
                format!(
                    "{} decides what zone {id} is, so it does not change here. Delete the zone \
                     and make it again",
                    first.get()
                ),
            ));
        }
    }
    Ok(())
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
        let stale = crate::entity_tag::tag_of_for_tests(&manager, current - 1);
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

    /// A manager whose `[zones]` names `ns1.example.net` and moves serials by `scheme`.
    fn with_defaults(manager: &config::ConfigManager, scheme: &str) {
        let path = manager.roots().config.path.join("server.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("zone-defaults").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("server.toml"),
                        content: format!(
                            "{text}\n[zones]\nname_server = \"ns1.example.net\"\nserial = \"{scheme}\"\n"
                        ),
                    },
                },
                250,
            )
            .unwrap();
    }

    fn post(body: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut all = vec![("content-type", "application/json")];
        all.extend_from_slice(headers);
        send("POST", "/api/zones", &all, body)
    }

    use crate::testing::Hold;
    use std::sync::atomic::Ordering::SeqCst;

    /// Clears the hold of a held write path when the test ends, on a failure too, so no blocking
    /// task waits on it for ever.
    struct Release(std::sync::Arc<Hold>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.held.store(false, SeqCst);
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
        assert!(ready(), "the state the test waits for never came");
    }

    /// A served router whose write path a test can hold, with the zone defaults set, and how many
    /// times a change entered the held check so far.
    fn holding() -> (
        tempfile::TempDir,
        Router,
        std::sync::Arc<config::ConfigManager>,
        std::sync::Arc<tokio::sync::Semaphore>,
        std::sync::Arc<Hold>,
        usize,
        state::telemetry::Writer,
    ) {
        let hold = std::sync::Arc::new(Hold::default());
        let (dir, state, manager, _token, writer) =
            crate::testing::served_holding(Role::Operator, std::sync::Arc::clone(&hold));
        with_defaults(&manager, "increment");
        let writing = std::sync::Arc::clone(&state.writing);
        let entered = hold.entered.load(SeqCst);
        (
            dir,
            crate::testing::router(state, crate::Door::Socket),
            manager,
            writing,
            hold,
            entered,
            writer,
        )
    }

    fn spawned(
        router: &Router,
        request: Request<Body>,
    ) -> tokio::task::JoinHandle<(StatusCode, Option<String>, String)> {
        let router = router.clone();
        tokio::spawn(async move { call(&router, request).await })
    }

    /// The tries of a zone change share one deadline. A held change keeps the lock, so the first
    /// try of a second change waits behind it, and meets `Moved` when the held change lands. Its
    /// second try then meets a held write path again, and the change answers `still-writing` at
    /// `WRITE_TIMEOUT` after it began, not `WRITE_TIMEOUT` after its second try. Found by review.
    #[tokio::test(start_paused = true)]
    async fn the_tries_of_a_change_share_one_deadline() {
        let (_dir, router, manager, writing, hold, entered, _writer) = holding();
        let _release = Release(std::sync::Arc::clone(&hold));
        let before = manager.generations().current().unwrap();
        hold.held.store(true, SeqCst);

        let first = spawned(
            &router,
            post(r#"{"id": "first", "name": "first.test"}"#, &[]),
        );
        // The first change holds the lock of the applier, in the held check.
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        let start = tokio::time::Instant::now();
        let second = spawned(
            &router,
            post(r#"{"id": "second", "name": "second.test"}"#, &[]),
        );
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE - 2).await;

        // 15 seconds into the second change, the first lands, and the second meets `Moved`. The
        // wait sleeps without yielding, so the second change does not start its next try before
        // the hold is back.
        tokio::time::advance(std::time::Duration::from_secs(15)).await;
        hold.held.store(false, SeqCst);
        let landed = || {
            manager.generations().current().unwrap() != before
                && writing.available_permits() == crate::WRITING_AT_ONCE
        };
        for _ in 0..2000 {
            if landed() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(landed(), "the first change never landed");
        hold.held.store(true, SeqCst);
        // The second try of the second change enters the held check.
        until(|| hold.entered.load(SeqCst) == entered + 2).await;

        tokio::time::advance(crate::WRITE_TIMEOUT - std::time::Duration::from_secs(15)).await;
        until(|| second.is_finished()).await;
        let (status, _, body) = second.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("still-writing"), "{body}");
        assert_eq!(start.elapsed(), crate::WRITE_TIMEOUT);
        until(|| first.is_finished()).await;
        let (status, _, body) = first.await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "the first change landed inside its own deadline: {body}"
        );
        hold.held.store(false, SeqCst);
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE).await;
    }

    /// A keyed refusal waits for the lock of the applier, so it takes a place among the changes
    /// that wait, and it answers by its deadline. While a held change keeps the lock, seven keyed
    /// refusals fill the places, the next one is refused at once, and the seven answer that they
    /// have not settled. Once the hold goes, the held change still lands, and the refusals, whose
    /// revision it moved, record nothing: a retry of their keys is decided again. Found by review.
    #[tokio::test(start_paused = true)]
    async fn a_keyed_refusal_takes_a_place_and_answers_by_its_deadline() {
        let (_dir, router, manager, writing, hold, entered, _writer) = holding();
        let _release = Release(std::sync::Arc::clone(&hold));
        let before = manager.generations().current().unwrap();
        let rows = manager.audit(0, 1000).unwrap().len();
        hold.held.store(true, SeqCst);
        let held = spawned(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        );
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        let refusal = |n: usize| {
            let key = format!("refusal-{n}");
            send(
                "DELETE",
                &format!("/api/zones/missing-{n}"),
                &[("idempotency-key", &key)],
                "",
            )
        };
        let waiting: Vec<_> = (0..(crate::WRITING_AT_ONCE - 1))
            .map(|n| spawned(&router, refusal(n)))
            .collect();
        until(|| writing.available_permits() == 0).await;
        let one_more = spawned(&router, refusal(99));
        until(|| one_more.is_finished()).await;
        let (status, _, body) = one_more.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("too-many-changes"), "{body}");

        tokio::time::advance(crate::WRITE_TIMEOUT).await;
        until(|| waiting.iter().all(tokio::task::JoinHandle::is_finished)).await;
        for one in waiting {
            let (status, _, body) = one.await.unwrap();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert!(body.contains("still-writing"), "{body}");
        }
        until(|| held.is_finished()).await;
        let (status, _, body) = held.await.unwrap();
        assert!(body.contains("still-writing"), "{status}: {body}");

        // The work that the answers gave up on still runs once the hold goes: the change lands,
        // and the refusals meet the revision that it made, so they record nothing.
        hold.held.store(false, SeqCst);
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE).await;
        assert_ne!(manager.generations().current().unwrap(), before);
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows + 1);
    }

    /// A refusal with no key is answered once the applier decided it: with the lock held, a stale
    /// `If-Match` on a zone that is not there is not answered 404 at the deadline, but `out-of-time`,
    /// which is safe to send again. Found by review.
    #[tokio::test(start_paused = true)]
    async fn an_undecided_refusal_is_not_answered_as_one() {
        let (_dir, router, _manager, writing, hold, entered, _writer) = holding();
        let _release = Release(std::sync::Arc::clone(&hold));
        hold.held.store(true, SeqCst);
        let held = spawned(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        );
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        let stale = spawned(
            &router,
            send("DELETE", "/api/zones/missing", &[("if-match", "\"1\"")], ""),
        );
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE - 2).await;
        tokio::time::advance(crate::WRITE_TIMEOUT).await;
        until(|| stale.is_finished()).await;
        let (status, _, body) = stale.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("out-of-time"), "{body}");
        hold.held.store(false, SeqCst);
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE && held.is_finished()).await;
    }

    /// A try that starts with its deadline gone is not started: it answers `out-of-time`, and
    /// records nothing, neither a revision nor a row of the ledger. Found by review.
    #[tokio::test]
    async fn a_try_with_no_time_left_records_nothing() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        let rows = manager.audit(0, 1000).unwrap().len();
        let caller = crate::auth::Caller {
            id: String::from("test"),
            name: String::from("test"),
            role: Role::Operator,
            how: crate::auth::How::Token,
        };
        let payload = config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("server.toml"),
            content: String::from("max_retries = 3\n"),
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("idempotency-key", "late".parse().unwrap());
        let change = crate::routes::Change {
            payload,
            identity: None,
            caller: &caller,
            turned_off: Vec::new(),
            refine: |_| None,
            base: None,
            deadline: Some(tokio::time::Instant::now()),
            keep: None,
        };
        let crate::routes::Step::Answer(answer) =
            crate::routes::change_on(&state, &headers, change).await
        else {
            panic!("a try with no time left went again");
        };
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("out-of-time"));
        assert_eq!(manager.generations().current().unwrap(), before);
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
    }

    /// A zone made from a name alone gets the SOA and the NS set of the defaults, in one revision
    /// with both of its files, and it is listed and served.
    #[tokio::test]
    async fn a_created_zone_gets_the_defaults_in_one_revision() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) = call(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(applied["revision"], before + 1);
        assert!(ids(&router).await.contains(&String::from("home-arpa")));
        let (status, _, text) = call(&router, get("/api/zones/home-arpa/export")).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.contains("ns1.example.net."), "{text}");
        assert!(
            text.contains(" NS ") || text.contains("\tNS\t") || text.contains("IN NS"),
            "{text}"
        );
        let served = manager.live().unwrap().snapshot();
        assert!(
            served
                .zones
                .iter()
                .any(|zone| zone.id().as_str() == "home-arpa")
        );
    }

    /// The refusals of the defaults are a 422 that says why: no name server in the request or in
    /// `server.toml`, and a name server inside the zone without its address. With the address, the
    /// zone holds it beside the NS set.
    #[tokio::test]
    async fn the_refusals_of_the_defaults_say_why() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let (status, _, body) = call(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(
            body.contains("/problems/new-zone") && body.contains("zones.name_server"),
            "{body}"
        );
        let inside = r#"{"id": "home-arpa", "name": "home.arpa", "name_server": "ns.home.arpa"}"#;
        let (status, _, body) = call(&router, post(inside, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("inside the zone"), "{body}");
        let with = r#"{"id": "home-arpa", "name": "home.arpa", "name_server": "ns.home.arpa",
                       "addresses": ["192.168.1.2"]}"#;
        let (status, _, body) = call(&router, post(with, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, _, text) = call(&router, get("/api/zones/home-arpa/export")).await;
        assert!(text.contains("192.168.1.2"), "{text}");
        assert!(manager.generations().current().unwrap().is_some());
    }

    /// An id that a zone holds is a 409, with a key or without one, and nothing changes. A body
    /// that names no zone this server can make is a 422, and a key the body does not know too.
    #[tokio::test]
    async fn an_existing_id_is_a_conflict_and_a_bad_body_is_refused() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let before = manager.generations().current().unwrap();
        let body = r#"{"id": "static-zone", "name": "other.test"}"#;
        let rows = || manager.audit(0, 1000).unwrap().len();
        let recorded = rows();
        for (headers, more) in [(&[][..], 0), (&[("idempotency-key", "again")][..], 1)] {
            let (status, _, answer) = call(&router, post(body, headers)).await;
            assert_eq!(status, StatusCode::CONFLICT, "{headers:?}: {answer}");
            assert!(answer.contains("/problems/zone-exists"), "{answer}");
            // A key keeps its refusal; without one nothing is recorded.
            assert_eq!(rows(), recorded + more, "{headers:?}");
        }
        assert_eq!(manager.generations().current().unwrap(), before);
        for body in [
            r#"{"id": "Home_Arpa", "name": "home.arpa"}"#,
            r#"{"id": "home-arpa", "name": "home..arpa"}"#,
            r#"{"id": "home-arpa", "name": "home.arpa", "kind": "stub"}"#,
        ] {
            let (status, _, answer) = call(&router, post(body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        }
        let text = send(
            "POST",
            "/api/zones",
            &[],
            r#"{"id": "a", "name": "a.test"}"#,
        );
        let (status, _, answer) = call(&router, text).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// The name of the request goes into `zone.toml` as one TOML string, whatever it holds: a name
    /// with a quote, a backslash or a line break in a label either is refused, or reads back as the
    /// apex it names, and the zone stays a primary. No text of the request becomes a key of the
    /// file.
    #[tokio::test]
    async fn a_name_cannot_write_a_key_of_zone_toml() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        for (at, name) in [
            r#"a\".test"#,
            r#"a\\.test"#,
            "a\\010kind.test",
            "a\"\nkind = \"stub\"\nx = \".test",
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("odd-{at}");
            let body = serde_json::json!({"id": id, "name": name}).to_string();
            let (status, _, answer) = call(&router, post(&body, &[])).await;
            let meta = manager
                .roots()
                .config
                .path
                .join("zones")
                .join(&id)
                .join("zone.toml");
            match status {
                StatusCode::OK => {
                    let text = std::fs::read_to_string(&meta).unwrap();
                    let table: toml_edit::DocumentMut = text.parse().unwrap();
                    assert_eq!(table["name"].as_str(), Some(name), "{text}");
                    assert_eq!(table["kind"].as_str(), Some("primary"), "{text}");
                    assert_eq!(table.len(), 2, "{text}");
                }
                StatusCode::UNPROCESSABLE_ENTITY => assert!(!meta.exists(), "{answer}"),
                other => panic!("{name:?}: {other}: {answer}"),
            }
        }
    }

    /// A creation sent again with its key answers with its first outcome, though the serial of the
    /// defaults moved with the clock in between: the command is named by the request.
    #[tokio::test]
    async fn a_repeat_of_a_creation_answers_once_though_the_clock_moved() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "unixtime");
        let body = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
        let keyed = [("idempotency-key", "make-home")];
        let (status, _, first) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (status, _, again) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
        assert_eq!(
            manager.generations().current().unwrap(),
            first["revision"].as_u64()
        );
    }

    /// A viewer may not make a zone, and a caller with no credential meets 401 before the body.
    #[tokio::test]
    async fn a_creation_needs_a_writer_before_the_body() {
        let (_dir, viewer, manager) = four_zones_as(Role::Viewer);
        with_defaults(&manager, "increment");
        let (status, _, body) = call(
            &viewer,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let anonymous = Request::builder()
            .method("POST")
            .uri("/api/zones")
            .body(Body::from("not json"))
            .unwrap();
        let (status, _, body) = call(&viewer, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(!ids(&viewer).await.contains(&String::from("home-arpa")));
    }

    fn patch(zone: &str, body: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut all = vec![("content-type", "application/json")];
        all.extend_from_slice(headers);
        send("PATCH", &format!("/api/zones/{zone}"), &all, body)
    }

    async fn row(router: &Router, zone: &str) -> serde_json::Value {
        let (status, _, body) = call(router, get(&format!("/api/zones/{zone}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// A change of `zone.toml` lands as one revision: a static zone turned off, and a zone with an
    /// update policy whose lifetime moves, which takes the change because its apex stays.
    #[tokio::test]
    async fn a_change_of_zone_toml_lands_in_one_revision() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) =
            call(&router, patch("static-zone", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(applied["revision"], before + 1);
        assert_eq!(row(&router, "static-zone").await["enabled"], false);
        let (status, _, body) = call(
            &router,
            patch("dynamic-zone", r#"{"default_ttl": 600}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(row(&router, "dynamic-zone").await["state"], "dynamic");
    }

    /// A frozen zone is a 409 that names the freeze, a zone that is not held is a 404, `name` and
    /// `kind` are a 422, and a stale revision is a 409. None of them changes anything.
    #[tokio::test]
    async fn a_change_of_zone_toml_is_refused_where_it_cannot_land() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) =
            call(&router, patch("frozen-zone", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-frozen"), "{body}");
        let (status, _, body) =
            call(&router, patch("nothing-here", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        for body in [r#"{"name": "other.test"}"#, r#"{"kind": "stub"}"#] {
            let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert!(answer.contains("/problems/zone-key"), "{answer}");
        }
        let (status, _, body) =
            call(&router, patch("static-zone", r#"{"no_such_key": 1}"#, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let stale = crate::entity_tag::tag_of_for_tests(&manager, before - 1);
        let (status, _, body) = call(
            &router,
            patch(
                "static-zone",
                r#"{"enabled": false}"#,
                &[("if-match", &stale)],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(row(&router, "static-zone").await["enabled"], true);
        assert_eq!(row(&router, "frozen-zone").await["enabled"], true);
    }

    /// A viewer may not change a zone, and a caller with no credential meets 401 whatever the path.
    #[tokio::test]
    async fn a_change_of_zone_toml_needs_a_writer_before_the_path() {
        let (_dir, viewer, _manager) = four_zones_as(Role::Viewer);
        let (status, _, body) =
            call(&viewer, patch("static-zone", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let anonymous = Request::builder()
            .method("PATCH")
            .uri("/api/zones/%FF")
            .body(Body::from("{}"))
            .unwrap();
        let (status, _, body) = call(&viewer, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// A request from the socket with no credential, with these headers.
    fn from_socket(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Request<Body> {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request.body(Body::from(body.to_owned())).unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        request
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

    /// A creation for the id of a stub is a 409 `zone-exists`, not the 422 of a file that exists.
    #[tokio::test]
    async fn a_creation_for_the_id_of_a_stub_is_a_conflict() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_stub(&manager);
        with_defaults(&manager, "increment");
        let (status, _, body) =
            call(&router, post(r#"{"id": "lab", "name": "other.test"}"#, &[])).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-exists"), "{body}");
        assert!(holds_stub(&manager));
    }

    /// A change of `zone.toml` sent again with its key after its zone was deleted gets its first
    /// answer. Review found it refused by the check of the zone before the ledger.
    #[tokio::test]
    async fn a_repeat_of_a_change_gets_its_first_answer_after_the_zone_is_gone() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let keyed = [("idempotency-key", "turn-off")];
        let (status, _, first) = call(
            &router,
            patch("static-zone", r#"{"enabled": false}"#, &keyed),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/static-zone", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, again) = call(
            &router,
            patch("static-zone", r#"{"enabled": false}"#, &keyed),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
    }

    /// A creation sent again with its key after the defaults lost their name server gets its
    /// first answer. Review found it refused by the defaults before the ledger.
    #[tokio::test]
    async fn a_repeat_of_a_creation_gets_its_first_answer_after_the_defaults_moved() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let keyed = [("idempotency-key", "make-home")];
        let body = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
        let (status, _, first) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let path = manager.roots().config.path.join("server.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("no-name-server").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("server.toml"),
                        content: text.replace("name_server = \"ns1.example.net\"\n", ""),
                    },
                },
                400,
            )
            .unwrap();
        let (status, _, again) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
    }

    /// A key of `name` or `kind` in any spelling that TOML reads as that key is a 422 `zone-key`,
    /// a key that does not read is a 422 `unreadable-key`, and the revision stays. Review found the
    /// quoted spellings written as `name`.
    #[tokio::test]
    async fn a_key_of_name_or_kind_in_any_spelling_is_refused() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        for body in [
            r#"{"\"name\"": "other.test"}"#,
            r#"{"'kind'": "stub"}"#,
            r#"{" name": "other.test"}"#,
            r#"{"name.inner": 1}"#,
        ] {
            let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert!(answer.contains("/problems/zone-key"), "{body}: {answer}");
        }
        let (status, _, answer) = call(&router, patch("static-zone", r#"{"a b": 1}"#, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(answer.contains("/problems/unreadable-key"), "{answer}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// A change of a frozen zone with a key that `zone.toml` cannot hold meets the freeze first: a
    /// 409 `zone-frozen` rather than the 422 of the file.
    #[tokio::test]
    async fn a_frozen_zone_answers_the_freeze_before_the_file() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let (status, _, body) =
            call(&router, patch("frozen-zone", r#"{"nosuch.key": 1}"#, &[])).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-frozen"), "{body}");
    }

    /// The identifier of a creation with a key is a digest of the canonical form of the request,
    /// which does not move with the build: this one stays this one.
    #[test]
    fn the_identity_of_a_creation_is_stable() {
        let identity = super::new_zone_identity(&super::NewZone {
            id: String::from("home-arpa"),
            name: String::from("home.arpa"),
            name_server: Some(String::from("ns.home.arpa")),
            addresses: vec![
                "192.168.1.2".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
            ],
        });
        let config::Payload::CreateFile { content, .. } = &identity else {
            panic!("{identity:?}");
        };
        assert_eq!(
            content,
            "tadoru new zone, form 2\nid 9 home-arpa\nname 9 home.arpa\n\
             name_server 12 ns.home.arpa\naddress 11 192.168.1.2\naddress 11 2001:db8::2\n"
        );
        let id = config::command_id_for_key("api", "account-1:make-home", &identity);
        assert_eq!(id.as_str(), GOLDEN);
    }

    const GOLDEN: &str = "api:e70c088e16c7f5f9ef31c24f";

    /// The kernel's word on the socket proves an operator on the three write routes: each writes
    /// with no credential, and the audit records the actor as the uid of the peer (ADR-087). The
    /// reads are in `zones.rs`.
    #[tokio::test]
    async fn the_socket_proves_an_operator_on_the_zone_writes() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        with_defaults(&manager, "increment");
        let json = [("content-type", "application/json")];
        for (method, path, body) in [
            (
                "POST",
                "/api/zones",
                r#"{"id": "home-arpa", "name": "home.arpa"}"#,
            ),
            ("PATCH", "/api/zones/home-arpa", r#"{"enabled": false}"#),
            ("DELETE", "/api/zones/static-zone", ""),
        ] {
            let (status, _, answer) = call(&router, from_socket(method, path, &json, body)).await;
            assert_eq!(status, StatusCode::OK, "{method} {path}: {answer}");
        }
        let actors: Vec<String> = manager
            .audit(0, 3)
            .unwrap()
            .into_iter()
            .map(|row| row.origin.to_string())
            .collect();
        assert!(
            actors.iter().all(|actor| actor.contains("uid:998")),
            "{actors:?}"
        );
    }

    /// A credential that arrives wins over the kernel's word: a viewer's token on the socket is a
    /// viewer, so a write is a 403. A session in a second `Cookie` header counts as the session.
    /// Off the socket, no credential is a 401.
    #[tokio::test]
    async fn a_credential_wins_over_the_socket() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        let json = ("content-type", "application/json");
        let request = from_socket(
            "PATCH",
            "/api/zones/static-zone",
            &[json, ("authorization", &bearer)],
            r#"{"enabled": false}"#,
        );
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                    .to_string(),
            ))
            .unwrap();
        let response = tower::ServiceExt::oneshot(router.clone(), login)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let jar = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let csrf = identity["csrf"].as_str().unwrap().to_owned();
        let request = from_socket(
            "PATCH",
            "/api/zones/static-zone",
            &[
                json,
                ("cookie", "theme=dark"),
                ("cookie", &jar),
                ("x-csrf-token", &csrf),
            ],
            r#"{"enabled": false}"#,
        );
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        let off = Request::builder()
            .method("DELETE")
            .uri("/api/zones/static-zone")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = call(&router, off).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(ids(&router).await.contains(&String::from("static-zone")));
        assert_eq!(row(&router, "static-zone").await["enabled"], true);
        drop(manager);
    }

    /// A key keeps the refusal of what its route checked, so the same key after the state changed
    /// is the 409 `already-refused` and never applies: a deletion of a missing zone after the zone
    /// is made, a change of a missing zone after it is made, and a creation over an existing id
    /// after the zone is deleted. Review found the retry deleting the new zone.
    #[tokio::test]
    async fn a_key_keeps_the_refusal_of_its_check() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let make = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
        let delete = [("idempotency-key", "drop-home")];
        let off = [("idempotency-key", "turn-home-off")];
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/home-arpa", &delete, "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, _, body) =
            call(&router, patch("home-arpa", r#"{"enabled": false}"#, &off)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, _, body) = call(&router, post(make, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/home-arpa", &delete, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        let (status, _, body) =
            call(&router, patch("home-arpa", r#"{"enabled": false}"#, &off)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert_eq!(row(&router, "home-arpa").await["enabled"], true);

        let over = [("idempotency-key", "make-over")];
        let (status, _, body) = call(&router, post(make, &over)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-exists"), "{body}");
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/home-arpa", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = call(&router, post(make, &over)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert!(!ids(&router).await.contains(&String::from("home-arpa")));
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
        for (method, body) in [("DELETE", ""), ("PATCH", r#"{"enabled": false}"#)] {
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
        for (method, body) in [("DELETE", ""), ("PATCH", r#"{"enabled": false}"#)] {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            let before = manager.zone_view().unwrap();
            turn_into_a_stub(&manager);
            let revision = manager.generations().current().unwrap().unwrap();
            stale_view(&manager, &before);
            let newest = crate::entity_tag::tag_of_for_tests(&manager, revision);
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
        let stale = crate::entity_tag::tag_of_for_tests(&manager, current - 1);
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

        // A bare revision, and the running revision with another record, meet the applier under
        // its lock on this path too, with a key and without one. A keyed refusal is recorded, so a
        // retry of its key gets the same answer (ADR-099, ETN1-09).
        let running = crate::entity_tag::tag_of_for_tests(&manager, current);
        let mut other = running.clone().into_bytes();
        let last = other.len() - 2;
        other[last] = if other[last] == b'0' { b'1' } else { b'0' };
        let other = String::from_utf8(other).unwrap();
        let bare = format!("\"{current}\"");
        for (sent, key) in [
            (bare.as_str(), None),
            (other.as_str(), None),
            (bare.as_str(), Some("bare-refusal")),
            (other.as_str(), Some("other-refusal")),
        ] {
            let mut headers = vec![("if-match", sent)];
            if let Some(key) = key {
                headers.push(("idempotency-key", key));
            }
            for _ in 0..2 {
                let (status, _, body) = call(
                    &router,
                    send("DELETE", "/api/zones/nothing-here", &headers, ""),
                )
                .await;
                assert_eq!(status, StatusCode::CONFLICT, "{sent} {key:?}: {body}");
            }
        }
        assert_eq!(manager.generations().current().unwrap(), Some(current));
    }

    /// Two requests with one key that race both get the first answer, whatever the order in which
    /// they meet the ledger and the applier: two creations and two deletions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_requests_with_one_key_that_race_get_one_answer() {
        for round in 0..4 {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            with_defaults(&manager, "increment");
            let key = format!("race-{round}");
            let keyed = [("idempotency-key", key.as_str())];
            let make = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
            let (one, two) = tokio::join!(
                call(&router, post(make, &keyed)),
                call(&router, post(make, &keyed))
            );
            for (status, _, body) in [&one, &two] {
                assert_eq!(*status, StatusCode::OK, "{round}: {body}");
            }
            let first: serde_json::Value = serde_json::from_str(&one.2).unwrap();
            let again: serde_json::Value = serde_json::from_str(&two.2).unwrap();
            assert_eq!(first["command"], again["command"], "{round}");
            let (one, two) = tokio::join!(
                call(&router, send("DELETE", "/api/zones/home-arpa", &keyed, "")),
                call(&router, send("DELETE", "/api/zones/home-arpa", &keyed, ""))
            );
            for (status, _, body) in [&one, &two] {
                assert_eq!(*status, StatusCode::OK, "{round}: {body}");
            }
            let first: serde_json::Value = serde_json::from_str(&one.2).unwrap();
            let again: serde_json::Value = serde_json::from_str(&two.2).unwrap();
            assert_eq!(first["command"], again["command"], "{round}");
        }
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

    /// A session cookie with no value is a credential that arrived, so a peer of the socket that
    /// sends it is refused with 401 rather than taken for the local operator, and nothing changes.
    #[tokio::test]
    async fn a_bare_session_cookie_is_a_credential_on_the_socket() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        let rows = manager.audit(0, 1000).unwrap().len();
        let revision = manager.generations().current().unwrap();
        let request = from_socket(
            "PATCH",
            "/api/zones/static-zone",
            &[
                ("content-type", "application/json"),
                ("cookie", "tadoru_session"),
            ],
            r#"{"enabled": false}"#,
        );
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
        assert_eq!(manager.generations().current().unwrap(), revision);
    }
}
