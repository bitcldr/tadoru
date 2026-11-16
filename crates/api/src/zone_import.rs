//! The import of a master file as the records of a zone: `PUT /api/zones/{id}/import`
//! (`09-authoritative-zones/04-zone-files.md`, ADR-150).
//!
//! The route sends the change that `tadoru zone import` sends with the server stopped
//! (`config::zone_import`), through the command write path. With `name` it makes the zone, and
//! with none it replaces the records of a zone that exists. The guard of the role checks the
//! credential before it reads the body, which is up to one master file. The body is large, so the
//! guard reads one such body at a time, and its place and its bytes stay taken until the last
//! blocking task that holds the text ends ([`crate::guard::Charge`]).
//!
//! The text is parsed once, on a blocking thread, and only after the cheap checks: the headers,
//! the name, whether the zone is there, and an `If-Match` that does not name the revision of the
//! view. The body is read whole before any of them, as the guard reads every body.
//! Its digest names it in the command, and tells it from the `records.zone` of the revision, so
//! the route holds the text once and reads no file of a generation. Review found the text read on
//! a worker of the runtime, up to three times, and a stale `If-Match` refused only after that.

use std::path::Path as FilePath;
use std::sync::Arc;

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use config::zone_import::{Import, ImportRefused};

use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::zone_changes::{ATTEMPTS, operator_zone, repeated, unpublished, zone_exists};
use crate::{ApiState, auth};

/// The query of an import.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ImportQuery {
    /// The apex of a new zone. With it, the import makes the zone. Without it, the zone exists and
    /// its records are replaced.
    #[param(example = "home.arpa")]
    pub name: Option<String>,
    /// How the server moves the serial of the new zone, as `serial` of its `zone.toml`. Only with
    /// `name`: a replace keeps the `zone.toml` of the zone. The SOA of the text keeps its serial,
    /// and the scheme moves it at the next change. Left out, `zones.serial` of `server.toml`.
    #[param(example = "date")]
    pub serial: Option<crate::zone_changes::SerialScheme>,
}

/// Make a primary zone from the text of a master file, or replace the records of a zone that
/// exists, in one revision.
///
/// With `name`, it makes zone `id` at that apex: its `zone.toml`, of the kind `primary` and with
/// `serial` where the query names one, and its `records.zone` with the text. With no `name`,
/// `records.zone` takes the text, and every other master file of the zone goes, because the file
/// holds every record. Without an
/// `Idempotency-Key`, the same text again is no change. With a key, every request is recorded, so
/// the same text again is a revision of its own, with the same files. The text must hold all the
/// records of the zone: an `$INCLUDE` line is refused, because the file it names is on the machine
/// that the zone came from. The body is read as UTF-8 text, whatever its `Content-Type` says.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    put,
    path = "/api/zones/{id}/import",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ImportQuery,
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409, before the master file is parsed"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The text of the master file, up to 16 MiB, with every record of the zone. It is read as UTF-8 text, whatever the `Content-Type` says. The body has to arrive within 10 seconds of the head, on every door: 16 MiB takes about 13.4 Mbit/s, which a TCP door over a slow link does not reach",
        example = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Imported, with the revision it became. Without a key, the same text again changes nothing, and answers with the revision that runs. With a key, every request is recorded, so the same text again is a revision of its own, with the same files. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a query this route does not take, a `serial` that is no scheme or that comes without `name`, a body that is not UTF-8, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "With no `name`: the running revision holds no zone of an operator with this id, or the id is that of a stub zone, which an import does not change"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "With `name`: a zone or a stub zone of this id exists (`zone-exists`). The zone is frozen (`zone-frozen`): its records are then edited in the configuration root, and `tadoru zone thaw` reads them. Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The text is no zone of this apex (`invalid-import`), such as a line that does not read or an `$INCLUDE` line, the name is not a domain name (`invalid-zone`), or the configuration with the zone would not be valid, such as a hand edit of a zone that takes updates, which no state of the zone lets an import make. A replace of a zone with `record_expiry` whose text leaves no NS record of the apex without an expiry time is `apex-ns-expiry`, with `setting` `zones`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, reading the credential failed, or the record of the running revision does not say which files the zone holds, in which case nothing was submitted"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout (`still-writing`), the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
// axum takes each part of the request that the handler reads as one argument.
#[allow(clippy::too_many_arguments)]
pub async fn import(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ImportQuery>, QueryRejection>,
    charge: Option<axum::Extension<Arc<crate::guard::Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let charge = charge.map(|axum::Extension(charge)| charge);
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let Ok(Query(asked)) = query else {
        return Problem::bad_request(
            "the query takes `name`, the apex of a new zone, and with it `serial`: increment, \
             unixtime or date",
        )
        .into_response();
    };
    if asked.serial.is_some() && asked.name.is_none() {
        return Problem::bad_request(
            "`serial` goes with `name`: a replace keeps the zone.toml of the zone, and PATCH \
             /api/zones/{id} changes its serial scheme",
        )
        .into_response();
    }
    // The cheap checks, before the body is decoded or parsed: the headers and the name.
    let against = match crate::entity_tag::against(&headers) {
        Ok(against) => against,
        Err(problem) => return problem.into_response(),
    };
    let unnamed = config::Payload::Batch(Vec::new());
    if let Err(problem) = crate::routes::keyed_id(&headers, &unnamed, &caller) {
        return problem.into_response();
    }
    let (import, named) = match asked.name {
        Some(name) => match apex_of(&name) {
            Ok(apex) => (
                Import::Make {
                    name,
                    serial: asked.serial.map(Into::into),
                },
                Some(apex),
            ),
            Err(problem) => return problem.into_response(),
        },
        None => (Import::Replace, None),
    };
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    let (text, digest) = match read_text(body, charge.clone(), deadline).await {
        Ok(read) => read,
        Err(problem) => return problem.into_response(),
    };
    let identity = identity_of(&id, &import, &digest);
    // The verdict on the text, with the apex it was read at. A revision that moved keeps the apex,
    // mostly, so the text is read again only where the apex changed.
    let mut verdict: Option<(dns_proto::Name<'static>, Result<(), ImportRefused>)> = None;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(&state, &headers, &identity, &caller, deadline).await {
            return answer;
        }
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        #[cfg(test)]
        paused(&id).await;
        let checked = match &named {
            Some(apex) => made(&view.snapshot, &id).map(|()| apex.clone()),
            None => replaced(&view.snapshot, &id),
        };
        let refusal = match checked {
            Err(problem) => Some(problem),
            Ok(apex) => match stale(&state, against.as_ref(), base).await {
                Some(problem) => Some(problem),
                None => {
                    let seen = match verdict.take() {
                        Some((read, seen)) if read == apex => seen,
                        _ => match zone_check(&id, &apex, &text, charge.clone(), deadline).await {
                            Ok(seen) => seen,
                            Err(problem) => return problem.into_response(),
                        },
                    };
                    let refused = seen.as_ref().err().map(unimportable);
                    verdict = Some((apex, seen));
                    refused
                }
            },
        };
        if let Some(problem) = refusal {
            let step = crate::routes::refuse_keyed(
                &state, &headers, &identity, &caller, problem, base, deadline,
            )
            .await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        let held = match listed(&state, base, deadline).await {
            Listed::Held(held) => held,
            Listed::Moved => continue,
            Listed::Broken(answer) => return answer,
        };
        // The same text and no other file: the same change again, which the applier answers as
        // no change, with no row, where the request has no key.
        let payload =
            match config::zone_import::payload(&id, &import, (*text).clone(), &digest, &held) {
                Some(payload) => payload,
                None => {
                    let same = config::Payload::ReplaceFile {
                        path: FilePath::new(config::zones::DIR)
                            .join(id.as_str())
                            .join(config::zones::RECORDS),
                        content: (*text).clone(),
                    };
                    // The answer of no change comes before the rules of a frozen zone and of a hand
                    // edit in the applier, so a request with no key meets those rules here first. A
                    // request with a key is applied, and meets them in the applier.
                    if headers.contains_key("idempotency-key") {
                        same
                    } else {
                        match zone_rules(&state, same, charge.clone(), base, deadline).await {
                            Ok(same) => same,
                            Err(Step::Again) => continue,
                            Err(Step::Answer(answer)) => return answer,
                        }
                    }
                }
            };
        let change = crate::routes::Change {
            payload,
            identity: Some(&identity),
            caller: &caller,
            turned_off: Vec::new(),
            refine: |error| match error {
                config::CommandError::Exists(inner) => {
                    Some(zone_exists(&crate::zone_changes::zone_of(&inner.file)))
                }
                _ => None,
            },
            base: Some(base),
            deadline: Some(deadline),
            keep: charge.clone(),
        };
        if let Step::Answer(answer) = crate::routes::change_on(&state, &headers, change).await {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// The apex of a new zone, or the 422 of a name that is not a domain name.
fn apex_of(name: &str) -> Result<dns_proto::Name<'static>, Problem> {
    dns_proto::Name::from_text(name).ok_or_else(|| {
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-zone",
            "That is not a zone this server can make",
            format!("{name:?} is not a domain name"),
        )
    })
}

/// The body as text, with its digest, read on a blocking thread by `deadline`: a body that is not
/// UTF-8 is a 400. The bytes become the text without a copy. The task holds `charge` until it
/// ends.
async fn read_text(
    body: axum::body::Bytes,
    charge: Option<Arc<crate::guard::Charge>>,
    deadline: tokio::time::Instant,
) -> Result<(Arc<String>, [u8; 32]), Problem> {
    let reading = tokio::task::spawn_blocking(move || {
        let _charge = charge;
        let text = String::from_utf8(Vec::from(body)).map_err(|error| {
            Problem::new(
                StatusCode::BAD_REQUEST,
                "unreadable-body",
                "The body is not text",
                format!(
                    "a master file is UTF-8, and this is not: {}",
                    error.utf8_error()
                ),
            )
        })?;
        let digest = config::zone_import::digest(text.as_bytes());
        Ok((Arc::new(text), digest))
    });
    match tokio::time::timeout_at(deadline, reading).await {
        Ok(Ok(read)) => read,
        Ok(Err(error)) => Err(internal(&error)),
        Err(_) => Err(crate::routes::out_of_time()),
    }
}

/// What names the command of an import of the text with `digest` as zone `id`: the files that it
/// makes, with the digest of the text in place of the text, whatever files the zone holds when it
/// lands. The identifier of a key is a hash of this, so one key with another text, or with another
/// `serial`, is another command, and the route holds the text once rather than twice. A make with
/// no `serial` names the `zone.toml` of the build before `serial`, so its key keeps its command.
fn identity_of(id: &zone::ZoneId, import: &Import, digest: &[u8; 32]) -> config::Payload {
    let directory = FilePath::new(config::zones::DIR).join(id.as_str());
    let records = config::Payload::ReplaceFile {
        path: directory.join(config::zones::RECORDS),
        content: format!("sha256:{}", hex(digest)),
    };
    match import {
        Import::Make { name, serial } => config::Payload::Batch(vec![
            config::Payload::CreateFile {
                path: directory.join(config::zones::META),
                content: config::zone_import::meta_text(name, *serial),
            },
            records,
        ]),
        Import::Replace => records,
    }
}

/// `bytes` as lowercase hexadecimal digits.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The 409 of an `If-Match` that does not name the tag of `base`, the revision of the view, so the
/// route parses no master file for it. The applier decides it under its lock: as a stale tag where `base`
/// still runs, and as a revision that moved where it does not. `None` where the request sends no
/// `If-Match` or names the tag of `base`. `None` too where the tag of `base` does not read, and the
/// applier then checks it. A list with no tag that names a record matches no revision. An empty
/// list, a weak tag and a bare revision are such lists, so the route reads no tag for them.
async fn stale(state: &ApiState, against: Option<&config::Against>, base: u64) -> Option<Problem> {
    let against = against?;
    if !against.tags.is_empty() {
        let tag = crate::entity_tag::tag_of(state, base).await?;
        if against.tags.contains(&tag) {
            return None;
        }
    }
    Some(Problem::from(&config::CommandError::Stale {
        submitted: against.said.clone(),
        current: base.to_string(),
    }))
}

/// Read `text` as the records of zone `id` at `apex`, on a blocking thread, by `deadline`. The
/// task holds `charge` until it ends, as it holds the text.
async fn zone_check(
    id: &zone::ZoneId,
    apex: &dns_proto::Name<'static>,
    text: &Arc<String>,
    charge: Option<Arc<crate::guard::Charge>>,
    deadline: tokio::time::Instant,
) -> Result<Result<(), ImportRefused>, Problem> {
    #[cfg(test)]
    if let Ok(mut checks) = CHECKS.lock() {
        checks.push(id.to_string());
    }
    let (id, apex, text) = (id.clone(), apex.clone(), Arc::clone(text));
    let reading = tokio::task::spawn_blocking(move || {
        let _charge = charge;
        config::zone_import::checked(&id, apex, &text)
    });
    match tokio::time::timeout_at(deadline, reading).await {
        Ok(Ok(verdict)) => Ok(verdict),
        Ok(Err(error)) => Err(internal(&error)),
        Err(_) => Err(crate::routes::out_of_time()),
    }
}

/// The zones whose text the route read, one entry for each read, for a test that counts them.
#[cfg(test)]
static CHECKS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// A place where a test stops an import after it took its base, until the test lets it go.
#[cfg(test)]
pub(crate) struct Pause {
    /// Told once the import of the zone took its base.
    pub(crate) reached: tokio::sync::Notify,
    /// What the import waits for.
    pub(crate) resume: tokio::sync::Notify,
}

/// The pauses that tests set, by zone, each taken once.
#[cfg(test)]
pub(crate) static PAUSES: std::sync::Mutex<Vec<(String, Arc<Pause>)>> =
    std::sync::Mutex::new(Vec::new());

/// Wait where a test set a pause for zone `id`, once.
#[cfg(test)]
async fn paused(id: &zone::ZoneId) {
    let pause = PAUSES.lock().ok().and_then(|mut pauses| {
        let at = pauses.iter().position(|(zone, _)| zone == id.as_str())?;
        Some(pauses.remove(at).1)
    });
    if let Some(pause) = pause {
        pause.reached.notify_one();
        pause.resume.notified().await;
    }
}

/// What the record of a revision says about its files.
#[derive(Debug)]
enum Listed {
    /// Each file of the revision, with its digest.
    Held(config::generation::Digests),
    /// The record did not read, and the revision no longer runs: the route checks again.
    Moved,
    /// The record of the running revision did not read: a 500, and nothing is submitted.
    Broken(axum::response::Response),
}

/// The files of revision `base`, from its record, by `deadline`. A record that does not read is a
/// revision that moved where `base` no longer runs. The record, and not the generation, so the
/// prune of the generation of `base` between the view and this read fails nothing. Review found
/// such a prune answered as a 500.
async fn listed(state: &ApiState, base: u64, deadline: tokio::time::Instant) -> Listed {
    let config = Arc::clone(&state.config);
    let listing = tokio::task::spawn_blocking(move || match config.recorded_digests(base) {
        Ok(held) => Ok(Some(held)),
        Err(error) => match config.generations().current() {
            Ok(current) if current != Some(base) => Ok(None),
            _ => Err(error),
        },
    });
    match tokio::time::timeout_at(deadline, listing).await {
        Err(_) => Listed::Broken(crate::routes::out_of_time().into_response()),
        Ok(Ok(Ok(Some(held)))) => Listed::Held(held),
        Ok(Ok(Ok(None))) => Listed::Moved,
        Ok(Ok(Err(error))) => Listed::Broken(unlisted(&error.to_string())),
        Ok(Err(error)) => Listed::Broken(unlisted(&crate::problem::ended(&error).to_string())),
    }
}

/// Check `same`, the same text again, against the rules of a frozen zone and of a hand edit of a
/// zone that takes updates, under the lock of the applier where `base` still runs, by
/// `deadline` ([`config::ConfigManager::check_zone_edit_on`]). It gives the payload back where
/// the rules let it through. The task holds `charge` until it ends, as it holds the text. Review found the same text again answered 200 for a frozen zone
/// and for a zone that takes updates, which the import of any other text is refused for.
async fn zone_rules(
    state: &ApiState,
    same: config::Payload,
    charge: Option<Arc<crate::guard::Charge>>,
    base: u64,
    deadline: tokio::time::Instant,
) -> Result<config::Payload, Step> {
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Err(Step::Answer(
            crate::routes::too_many_changes().into_response(),
        ));
    };
    let config = Arc::clone(&state.config);
    let checking = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _charge = charge;
        let checked = config.check_zone_edit_on(&same, base);
        (checked, same)
    });
    match tokio::time::timeout_at(deadline, checking).await {
        Err(_) => Err(Step::Answer(crate::routes::out_of_time().into_response())),
        Ok(Ok((Ok(()), same))) => Ok(same),
        Ok(Ok((Err(config::CommandError::Moved { .. }), _))) => Err(Step::Again),
        Ok(Ok((Err(error), _))) => Err(Step::Answer(Problem::from(&error).into_response())),
        Ok(Err(error)) => Err(Step::Answer(internal(&error).into_response())),
    }
}

/// Refuse the make of zone `id` against `snapshot`: an id that a zone or a stub holds.
fn made(snapshot: &config::Snapshot, id: &zone::ZoneId) -> Result<(), Problem> {
    if operator_zone(snapshot, id) || snapshot.stubs.iter().any(|stub| stub.id() == id) {
        return Err(zone_exists(id.as_str()));
    }
    Ok(())
}

/// The apex of zone `id`, whose records a replace changes, or the refusal of a zone that the
/// revision of `snapshot` does not hold as a zone of an operator, a stub included.
fn replaced(
    snapshot: &config::Snapshot,
    id: &zone::ZoneId,
) -> Result<dns_proto::Name<'static>, Problem> {
    snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        .map(|zone| zone.apex().clone())
        .ok_or_else(|| crate::zones::no_zone(snapshot, id))
}

/// The title of `invalid-import`, which the merge of a file and the import of the entries of
/// `blocking.toml` share, so one type has one title (review IR-A-001).
pub(crate) const INVALID_IMPORT: &str = "That file is not one this import can take";

/// The answer to a text that is no zone.
fn unimportable(refused: &ImportRefused) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid-import",
        INVALID_IMPORT,
        refused.to_string(),
    )
}

/// The answer to a blocking task of the route that did not finish.
fn internal(error: &tokio::task::JoinError) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The text could not be read",
        crate::problem::ended(error).to_string(),
    )
}

/// The answer where the files of a zone cannot be listed: a 500, and nothing is submitted.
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

    use crate::zones::tests::{call, four_zones_as};

    /// The records of a zone at `apex`, at serial `serial`, with `extra` lines after them.
    fn text(apex: &str, serial: u32, extra: &str) -> String {
        format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( {serial} 3600 600 604800 300 )\n\
             @ IN NS ns\nns IN A 192.0.2.1\n{extra}"
        )
    }

    /// A `PUT` of `body` to the import of `id`, with `query` and the token of the test server.
    fn put(
        id: &str,
        query: &str,
        headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Request<Body> {
        let mut request = Request::builder()
            .method("PUT")
            .uri(format!("/api/zones/{id}/import{query}"))
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(body.into()).unwrap()
    }

    /// The text of the file `name` of zone `id` in the running revision of `manager`.
    fn file_of(manager: &config::ConfigManager, id: &str, name: &str) -> Option<String> {
        let revision = manager.generations().current().unwrap().unwrap();
        let path = std::path::PathBuf::from(format!("zones/{id}/{name}"));
        manager
            .files_of(revision)
            .unwrap()
            .get(&path)
            .map(|(bytes, _)| String::from_utf8(bytes.clone()).unwrap())
    }

    fn problem_type(body: &str) -> String {
        let problem: serde_json::Value = serde_json::from_str(body).unwrap();
        problem["type"].as_str().unwrap_or_default().to_owned()
    }

    /// With `name`, the import makes the zone, both files in one revision. A zone of that id that
    /// exists is a 409, and a name that is no domain name a 422.
    #[tokio::test]
    async fn an_import_with_a_name_makes_the_zone() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let records = text("new.test", 1, "www IN A 192.0.2.80\n");
        let (status, _, body) = call(
            &router,
            put("new-zone", "?name=new.test", &[], records.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(applied["revision"], before + 1);
        assert_eq!(
            file_of(&manager, "new-zone", "zone.toml").as_deref(),
            Some("name = \"new.test\"\nkind = \"primary\"\n")
        );
        assert_eq!(
            file_of(&manager, "new-zone", "records.zone"),
            Some(records.clone())
        );

        let (status, _, body) = call(
            &router,
            put("static-zone", "?name=static.test", &[], records),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(problem_type(&body), "/problems/zone-exists");
        let (status, _, body) = call(
            &router,
            put("other-zone", "?name=a..b", &[], text("x.test", 1, "")),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }

    /// `[zones]` of `server.toml` with the scheme `scheme`, as a person who writes the file.
    fn with_scheme(manager: &config::ConfigManager, scheme: &str) {
        let path = manager.roots().config.path.join("server.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let command = config::Command {
            id: config::CommandId::new("zone-scheme").unwrap(),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("server.toml"),
                content: format!("{text}\n[zones]\nserial = \"{scheme}\"\n"),
            },
        };
        manager.submit(command, 250).unwrap();
    }

    /// The seconds since 1970 now.
    fn seconds() -> u32 {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        u32::try_from(since.as_secs()).unwrap()
    }

    /// What the change after an import gives as its serial.
    #[derive(Debug, Clone, Copy)]
    enum Next {
        /// This serial.
        Exact(u32),
        /// The time of the change, in seconds since 1970.
        Clock,
        /// `YYYYMMDD00` of the day of the change in UTC, at either end of the request.
        Day,
    }

    /// With `name` and `serial`, the import writes the scheme into `zone.toml`, and the SOA of
    /// the text keeps its serial. The scheme moves it at the next change, and the table of
    /// `server.toml` names another scheme each time, so the table alone gives another serial:
    /// `increment` gives 2 where `unixtime` gives the time, `unixtime` and `date` give the clock
    /// where `increment` gives 2. A serial ahead of the clock moves by 1 under `date`, and the
    /// last serial wraps to 0 under `increment`. The control: with no `serial`, `zone.toml` names
    /// none, and the change takes the time of the table.
    #[tokio::test]
    async fn an_import_with_a_serial_writes_its_key() {
        for (scheme, table, soa, next) in [
            (Some("increment"), "unixtime", 1, Next::Exact(2)),
            (Some("unixtime"), "increment", 1, Next::Clock),
            (Some("date"), "increment", 1, Next::Day),
            (
                Some("date"),
                "unixtime",
                2_100_010_100,
                Next::Exact(2_100_010_101),
            ),
            (Some("increment"), "unixtime", u32::MAX, Next::Exact(0)),
            (None, "unixtime", 1, Next::Clock),
        ] {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            with_scheme(&manager, table);
            let query = match scheme {
                Some(scheme) => format!("?name=new.test&serial={scheme}"),
                None => String::from("?name=new.test"),
            };
            let records = text("new.test", soa, "");
            let (status, _, body) =
                call(&router, put("new-zone", &query, &[], records.clone())).await;
            assert_eq!(status, StatusCode::OK, "{scheme:?}: {body}");
            let key = scheme.map_or(String::new(), |scheme| format!("serial = \"{scheme}\"\n"));
            assert_eq!(
                file_of(&manager, "new-zone", "zone.toml"),
                Some(format!("name = \"new.test\"\nkind = \"primary\"\n{key}")),
                "{scheme:?}"
            );
            assert_eq!(file_of(&manager, "new-zone", "records.zone"), Some(records));
            let change = Request::builder()
                .method("POST")
                .uri("/api/zones/new-zone/records")
                .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
                .header("content-type", "application/json")
                .header("idempotency-key", "add-www")
                .body(Body::from(
                    r#"{"add": ["www.new.test. 300 IN A 192.0.2.80"]}"#,
                ))
                .unwrap();
            let (before, at) = (seconds(), std::time::SystemTime::now());
            let (status, _, body) = call(&router, change).await;
            let (after, until) = (seconds(), std::time::SystemTime::now());
            assert_eq!(status, StatusCode::OK, "{scheme:?}: {body}");
            let changed: serde_json::Value = serde_json::from_str(&body).unwrap();
            let moved = u32::try_from(changed["serial"].as_u64().unwrap()).unwrap();
            // The scheme of `zone` gives the day, and the route tests of `zone_changes` hold it
            // to literal days.
            let day = |when| zone::SerialScheme::Date.next(0, when);
            let expected = match next {
                Next::Exact(serial) => moved == serial,
                Next::Clock => (before..=after).contains(&moved),
                Next::Day => moved == day(at) || moved == day(until),
            };
            assert!(
                expected,
                "{scheme:?} over {table} from {soa}: {next:?}, {body}"
            );
        }
    }

    /// `serial` without `name` is a `400`, because a replace keeps the `zone.toml` of the zone,
    /// and so is a `serial` that is no scheme. Nothing changes. The control: the same replace with
    /// no `serial` lands.
    #[tokio::test]
    async fn a_serial_without_a_name_is_a_bad_request() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        let records = text("static.test", 9, "");
        for (id, query) in [
            ("static-zone", "?serial=date"),
            ("new-zone", "?name=new.test&serial=weekly"),
        ] {
            let (status, _, body) = call(&router, put(id, query, &[], records.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
            assert_eq!(manager.generations().current().unwrap(), before, "{query}");
        }
        assert_eq!(file_of(&manager, "new-zone", "zone.toml"), None);
        let (status, _, body) = call(&router, put("static-zone", "", &[], records.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            file_of(&manager, "static-zone", "records.zone"),
            Some(records)
        );
    }

    /// One key with another `serial` is another command, so it is no repeat: the zone that the
    /// first made is there, and each other `serial`, or none, is a `409`. The control: the same
    /// query under the key gets the answer of its first try.
    #[tokio::test]
    async fn one_key_with_another_serial_is_no_repeat() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let key = [("idempotency-key", "run-1")];
        let made = text("new.test", 1, "");
        let dated = "?name=new.test&serial=date";
        let (status, _, first) = call(&router, put("new-zone", dated, &key, made.clone())).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        for other in [
            "?name=new.test&serial=unixtime",
            "?name=new.test&serial=increment",
            "?name=new.test",
        ] {
            let (status, _, body) = call(&router, put("new-zone", other, &key, made.clone())).await;
            assert_eq!(status, StatusCode::CONFLICT, "{other}: {body}");
            assert_eq!(problem_type(&body), "/problems/zone-exists");
        }
        let (status, _, again) = call(&router, put("new-zone", dated, &key, made)).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(applied(&again), applied(&first));
    }

    /// A make with no `serial` keeps the identity of the build before `serial`: its command is
    /// the literal that the build before gave under the same key and caller. A make with
    /// `serial` names the key in its `zone.toml`, and is another command.
    #[test]
    fn a_make_with_no_serial_keeps_the_identity_of_today() {
        let id = zone::ZoneId::new("new-zone").unwrap();
        let command = |serial| {
            let import = config::zone_import::Import::Make {
                name: String::from("new.test"),
                serial,
            };
            let identity = super::identity_of(&id, &import, &[7; 32]);
            config::command_id_for_key("api", "1:run-1", &identity).to_string()
        };
        assert_eq!(command(None), "api:85d8b6eaf9e668669e271c59");
        let dated = command(Some(zone::SerialScheme::Date));
        assert_ne!(dated, command(None));
        assert_ne!(dated, command(Some(zone::SerialScheme::UnixTime)));
    }

    /// With no `name`, the import replaces the records of the zone and deletes its other master
    /// files, in one revision. The same text again is no change and records no row. A zone that
    /// is not there is a 404.
    #[tokio::test]
    async fn an_import_with_no_name_replaces_the_records() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        // A zone whose records an `$INCLUDE` line splits.
        let split = config::Payload::Batch(vec![
            config::Payload::CreateFile {
                path: "zones/split-zone/zone.toml".into(),
                content: "name = \"split.test\"\nkind = \"primary\"\n".into(),
            },
            config::Payload::CreateFile {
                path: "zones/split-zone/records.zone".into(),
                content: text("split.test", 7, "$INCLUDE hosts.zone\n"),
            },
            config::Payload::CreateFile {
                path: "zones/split-zone/hosts.zone".into(),
                content: "host IN A 192.0.2.9\n".into(),
            },
        ]);
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("split").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: split,
                },
                400,
            )
            .unwrap();
        let before = manager.generations().current().unwrap().unwrap();
        let whole = text("split.test", 8, "host IN A 192.0.2.9\n");
        let (status, _, body) = call(&router, put("split-zone", "", &[], whole.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
        assert_eq!(
            file_of(&manager, "split-zone", "records.zone"),
            Some(whole.clone())
        );
        assert_eq!(file_of(&manager, "split-zone", "hosts.zone"), None);

        let rows = manager.audit(0, 1000).unwrap().len();
        let (status, _, body) = call(&router, put("split-zone", "", &[], whole)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows, "no row");

        let (status, _, body) =
            call(&router, put("nothing-here", "", &[], text("x.test", 1, ""))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    /// A text that is no zone is a 422 that says why: an `$INCLUDE` line, and a line that does not
    /// read, with its number. A body that is not UTF-8 is a 400, and so is a query this route does
    /// not take. Nothing changes.
    #[tokio::test]
    async fn a_text_that_is_no_zone_is_refused() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        let cases = [
            (
                text("static.test", 8, "$INCLUDE hosts.zone\n"),
                "an $INCLUDE names a file",
            ),
            (text("static.test", 8, "printer IN A 300.1.1.1\n"), "line 5"),
            // A backslash at the very end that escapes nothing, which a zone that runs loads with
            // a warning, and which a new text never holds (ADR-173).
            (
                text("static.test", 8, "note IN TXT a\\"),
                "line 5: the file ends in a backslash that escapes nothing",
            ),
        ];
        for (records, words) in cases {
            let (status, _, body) = call(&router, put("static-zone", "", &[], records)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert_eq!(problem_type(&body), "/problems/invalid-import");
            assert!(body.contains(words), "{words}: {body}");
        }
        let (status, _, body) = call(&router, put("static-zone", "", &[], vec![0xff, 0xfe])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, _, body) = call(
            &router,
            put("static-zone", "?apex=x", &[], text("static.test", 8, "")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// The rules of a revision apply: a frozen zone is a 409 that names the freeze, a zone that
    /// takes updates refuses the hand edit, and a revision that moved under `If-Match` is a 409.
    #[tokio::test]
    async fn an_import_keeps_the_rules_of_a_revision() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) = call(
            &router,
            put("frozen-zone", "", &[], text("frozen.test", 8, "")),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(problem_type(&body), "/problems/zone-frozen");
        let (status, _, body) = call(
            &router,
            put("dynamic-zone", "", &[], text("dynamic.test", 8, "")),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("freeze the zone first"), "{body}");
        let stale = format!("\"{}\"", before - 1);
        let (status, _, body) = call(
            &router,
            put(
                "static-zone",
                "",
                &[("if-match", &stale)],
                text("static.test", 8, ""),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(before));
    }

    /// The reference names each problem that the route can answer: the 401 of the guard with no
    /// reason of the handler beside it, the 413 at one master file, and every 503. Review found
    /// the 401 doubled and three 503s missing.
    #[test]
    fn the_reference_names_every_answer_of_the_import() {
        let document: serde_json::Value =
            serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
        let said = |status: &str| {
            document["paths"]["/api/zones/{id}/import"]["put"]["responses"][status]["description"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        assert!(!said("401").contains("Any other reason"), "{}", said("401"));
        assert!(said("413").contains("16 MiB"), "{}", said("413"));
        for kind in [
            "configuration-moving",
            "still-writing",
            "too-many-changes",
            "out-of-time",
            "ledger-unread",
            "busy",
            "Another large body",
        ] {
            assert!(said("503").contains(kind), "{kind}: {}", said("503"));
        }
        for kind in ["zone-exists", "zone-frozen", "If-Match"] {
            assert!(said("409").contains(kind), "{kind}: {}", said("409"));
        }
        assert!(said("422").contains("invalid-import"), "{}", said("422"));
    }

    /// A body that sends its parts and ends, with no length declared.
    struct Streamed(std::collections::VecDeque<axum::body::Bytes>);

    impl hyper::body::Body for Streamed {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(
                self.0
                    .pop_front()
                    .map(|part| Ok(hyper::body::Frame::data(part))),
            )
        }
    }

    /// The records of a zone at `apex`, with comments after them, `size` bytes in all.
    fn padded(apex: &str, serial: u32, size: usize) -> String {
        let mut padded = text(apex, serial, "");
        while size - padded.len() >= 200 {
            padded.push_str(&format!(";{}\n", "x".repeat(98)));
        }
        let left = size - padded.len();
        padded.push_str(&format!(";{}\n", "x".repeat(left - 2)));
        assert_eq!(padded.len(), size);
        padded
    }

    /// `text` as a body of four parts with no declared length, or as one with its length.
    fn body_of(text: &str, streamed: bool) -> (Body, Option<usize>) {
        if !streamed {
            return (Body::from(text.to_owned()), Some(text.len()));
        }
        let quarter = text.len() / 4 + 1;
        let parts = text
            .as_bytes()
            .chunks(quarter)
            .map(|part| axum::body::Bytes::from(part.to_vec()))
            .collect();
        (Body::new(Streamed(parts)), None)
    }

    /// The body is up to one master file, exactly: a zone padded to 16 MiB lands, and one byte
    /// more is a 413, with a declared length and streamed alike. A caller with no credential gets
    /// 401 before any byte is read, however large the body says it is, and a viewer 403
    /// (ADR-150). Review found a body that the guard let through and the applier refused.
    #[tokio::test]
    async fn the_body_is_read_after_the_credential_and_up_to_one_master_file() {
        assert_eq!(
            u64::try_from(crate::IMPORT_BODY).unwrap(),
            config::zone_import::MAX_IMPORT_BYTES
        );
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let at = padded("static.test", 8, crate::IMPORT_BODY);
        let past = format!("{at};");
        for streamed in [false, true] {
            let before = manager.generations().current().unwrap();
            let (body, length) = body_of(&past, streamed);
            let mut request = put("static-zone", "", &[], body);
            if let Some(length) = length {
                request
                    .headers_mut()
                    .insert("content-length", length.into());
            }
            let (status, _, answer) = call(&router, request).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{answer}");
            assert_eq!(problem_type(&answer), "/problems/body-too-large");
            assert_eq!(manager.generations().current().unwrap(), before);

            let (body, length) = body_of(&at, streamed);
            let mut request = put("static-zone", "", &[], body);
            if let Some(length) = length {
                request
                    .headers_mut()
                    .insert("content-length", length.into());
            }
            let (status, _, answer) = call(&router, request).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(
                file_of(&manager, "static-zone", "records.zone").map(|held| held.len()),
                Some(crate::IMPORT_BODY)
            );
        }
        let anonymous = Request::builder()
            .method("PUT")
            .uri("/api/zones/static-zone/import")
            .header("content-length", past.len())
            .body(Body::from(past))
            .unwrap();
        let (status, _, body) = call(&router, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let (_dir, viewer, _manager): (_, Router, _) = four_zones_as(Role::Viewer);
        let (status, _, body) = call(
            &viewer,
            put("static-zone", "", &[], text("static.test", 8, "")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    use crate::testing::Hold;
    use std::sync::atomic::Ordering::SeqCst;

    /// Clears the hold of a held write path when the test ends, on a failure too.
    struct Release(std::sync::Arc<Hold>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.held.store(false, SeqCst);
        }
    }

    /// Run the runtime until `ready` holds, a bounded number of times.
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

    /// One import at a time. While the write path holds one, a second answers 503 `busy` after a
    /// second and reads nothing, so it never waits in the budget of protected bodies ahead of the
    /// small ones. The first answers `still-writing` at its deadline, and its place and its bytes
    /// stay taken until the write path lets it land. Review found a second import waiting in the
    /// budget ahead of every small body, and a change that had answered holding its text outside
    /// every budget.
    #[tokio::test(start_paused = true)]
    async fn a_large_body_waits_for_the_one_before_it_outside_the_budget() {
        use crate::guard::{OPEN_BUDGET, PROTECTED_BUDGET};
        let hold = std::sync::Arc::new(Hold::default());
        let (_dir, mut state, manager, _token, _writer) =
            crate::testing::served_holding(Role::Operator, std::sync::Arc::clone(&hold));
        // The clock is paused, and tokio moves it to the next timer while a read of the accounts
        // runs on a thread of its own, so the reads of this test run on the thread of the request.
        state.auth_reads = std::sync::Arc::new(crate::auth::Reads::inline());
        let _release = Release(std::sync::Arc::clone(&hold));
        let bodies = std::sync::Arc::clone(&state.bodies);
        let router = crate::testing::router(state, crate::Door::Socket);
        let before = manager.generations().current().unwrap();
        let entered = hold.entered.load(SeqCst);
        hold.held.store(true, SeqCst);
        let first = {
            let router = router.clone();
            let request = put(
                "held-zone",
                "?name=held.test",
                &[],
                text("held.test", 1, ""),
            );
            tokio::spawn(async move { call(&router, request).await })
        };
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        assert!(!bodies.large_free());
        let charged = PROTECTED_BUDGET - bodies.left().1;
        assert!(charged > 0);

        let start = tokio::time::Instant::now();
        let second = {
            let router = router.clone();
            let request = put(
                "other-zone",
                "?name=other.test",
                &[],
                text("other.test", 1, ""),
            );
            tokio::spawn(async move { call(&router, request).await })
        };
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        until(|| second.is_finished()).await;
        let (status, _, body) = second.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(problem_type(&body), "/problems/busy");
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(1));
        assert_eq!(
            PROTECTED_BUDGET - bodies.left().1,
            charged,
            "the second read nothing"
        );

        tokio::time::advance(crate::WRITE_TIMEOUT).await;
        until(|| first.is_finished()).await;
        let (status, _, body) = first.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(problem_type(&body), "/problems/still-writing");
        assert!(!bodies.large_free(), "the held change still holds the text");
        assert_eq!(PROTECTED_BUDGET - bodies.left().1, charged);

        hold.held.store(false, SeqCst);
        until(|| bodies.large_free() && bodies.left() == (OPEN_BUDGET, PROTECTED_BUDGET)).await;
        assert_ne!(manager.generations().current().unwrap(), before);
    }

    /// The server's own uid on the socket proves an operator, with no credential, and so does
    /// root. The change records the uid as its actor (ADR-150).
    #[tokio::test]
    async fn the_socket_proves_an_operator() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        for (uid, serial) in [(998, 8), (0, 9)] {
            let mut local = Request::builder()
                .method("PUT")
                .uri("/api/zones/static-zone/import")
                .body(Body::from(text("static.test", serial, "")))
                .unwrap();
            local
                .extensions_mut()
                .insert(crate::Local { uid, pid: None });
            let (status, _, body) = call(&router, local).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let actor = manager.audit(0, 1).unwrap()[0].origin.to_string();
            assert!(actor.contains(&format!("uid:{uid}")), "{actor}");
        }
    }

    /// The tag of the running revision of `manager`, as a read gives it.
    fn tag(manager: &config::ConfigManager) -> String {
        let revision = manager.generations().current().unwrap().unwrap();
        crate::entity_tag::tag_of_for_tests(manager, revision)
    }

    /// How many times the route read a text as the records of zone `id`, in this test binary.
    fn checks_of(id: &str) -> usize {
        super::CHECKS
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| *seen == id)
            .count()
    }

    fn applied(body: &str) -> (u64, String) {
        let applied: serde_json::Value = serde_json::from_str(body).unwrap();
        (
            applied["revision"].as_u64().unwrap(),
            applied["command"].as_str().unwrap().to_owned(),
        )
    }

    /// An import A with a key lands, and its answer is lost. Another change B lands. A is sent
    /// again, with its key, its body and its `If-Match`, and gets the answer of its first try:
    /// B stays. Review found a retry that read the zone again and wrote A over B.
    #[tokio::test]
    async fn a_keyed_import_sent_again_keeps_a_change_after_it() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let read = tag(&manager);
        let first = text("static.test", 8, "a IN A 192.0.2.10\n");
        let headers = [("idempotency-key", "run-1"), ("if-match", read.as_str())];
        let (status, _, body) =
            call(&router, put("static-zone", "", &headers, first.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let landed = applied(&body);
        let other = text("static.test", 9, "b IN A 192.0.2.11\n");
        let (status, _, body) = call(&router, put("static-zone", "", &[], other.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let after = manager.generations().current().unwrap();

        let (status, _, body) = call(&router, put("static-zone", "", &headers, first)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(applied(&body), landed);
        assert_eq!(manager.generations().current().unwrap(), after);
        assert_eq!(
            file_of(&manager, "static-zone", "records.zone"),
            Some(other)
        );
    }

    /// A make with a key that landed gets the answer of its first try when it is sent again,
    /// though the zone now exists. A make with a key that meets a zone that another request made
    /// is a 409, and that zone stays as it was made.
    #[tokio::test]
    async fn a_keyed_make_tells_its_own_zone_from_another() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let key = [("idempotency-key", "run-1")];
        let made = text("new.test", 1, "");
        let (status, _, body) = call(
            &router,
            put("new-zone", "?name=new.test", &key, made.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let landed = applied(&body);
        let (status, _, body) = call(&router, put("new-zone", "?name=new.test", &key, made)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(applied(&body), landed);

        let theirs = text("lab.test", 1, "b IN A 192.0.2.11\n");
        let (status, _, body) = call(
            &router,
            put("lab-zone", "?name=lab.test", &[], theirs.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mine = [("idempotency-key", "run-2")];
        let (status, _, body) = call(
            &router,
            put("lab-zone", "?name=lab.test", &mine, text("lab.test", 1, "")),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(problem_type(&body), "/problems/zone-exists");
        assert_eq!(file_of(&manager, "lab-zone", "records.zone"), Some(theirs));
    }

    /// Without a key, the same text again is no change. With a key, every request is recorded, so
    /// the same text again is a revision of its own, with the same files, and the key answers it
    /// later (ADR-150).
    #[tokio::test]
    async fn the_same_text_with_a_key_is_a_revision_of_its_own() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let same = text("static.test", 8, "");
        let (status, _, body) = call(&router, put("static-zone", "", &[], same.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) = call(&router, put("static-zone", "", &[], same.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(before));

        let key = [("idempotency-key", "run-1")];
        let (status, _, body) = call(&router, put("static-zone", "", &key, same.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let landed = applied(&body);
        assert_eq!(landed.0, before + 1);
        assert_eq!(
            file_of(&manager, "static-zone", "records.zone"),
            Some(same.clone())
        );
        let (status, _, body) = call(&router, put("static-zone", "", &key, same)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(applied(&body), landed);
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
    }

    /// The id of a stub zone: a make is a 409 and a replace a 404 that names the stub.
    #[tokio::test]
    async fn an_import_does_not_touch_a_stub() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("stub").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::CreateFile {
                        path: "zones/lab-stub/zone.toml".into(),
                        content: "name = \"lab.example\"\nkind = \"stub\"\nprimaries = \
                                  [\"192.0.2.9\"]\n"
                            .into(),
                    },
                },
                400,
            )
            .unwrap();
        let before = manager.generations().current().unwrap();
        let records = text("lab.example", 1, "");
        let (status, _, body) = call(
            &router,
            put("lab-stub", "?name=lab.example", &[], records.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(problem_type(&body), "/problems/zone-exists");
        let (status, _, body) = call(&router, put("lab-stub", "", &[], records)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("stub"), "{body}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// A malformed `If-Match` is a 400, and a tag of an older revision a 409, before the text is
    /// read: a text that does not read meets neither check of its own. A stale tag with the same
    /// text again is a 409 too, not the answer of no change. An empty list is the same 409, and
    /// the route reads no text for it. A tag that runs reads the text once.
    #[tokio::test]
    async fn an_if_match_is_checked_before_the_text() {
        // A zone of its own, so no other test reads a text of it.
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let made = text("checked.test", 1, "");
        let (status, _, body) = call(
            &router,
            put("checked-zone", "?name=checked.test", &[], made.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let old = tag(&manager);
        let same = text("checked.test", 2, "");
        let (status, _, body) = call(&router, put("checked-zone", "", &[], same.clone())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = manager.generations().current().unwrap();
        let read = checks_of("checked-zone");
        assert_eq!(read, 2, "one read of each text");

        let broken = text("checked.test", 3, "printer IN A 300.1.1.1\n");
        let (status, _, body) = call(
            &router,
            put(
                "checked-zone",
                "",
                &[("if-match", "no tag")],
                broken.clone(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        for sent in [broken.clone(), same.clone()] {
            let (status, _, body) = call(
                &router,
                put("checked-zone", "", &[("if-match", &old)], sent),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(problem_type(&body), "/problems/stale-revision");
        }
        for lines in [vec![""], vec![","], vec!["", ", ,"]] {
            let headers: Vec<(&str, &str)> = lines.iter().map(|line| ("if-match", *line)).collect();
            let (status, _, body) =
                call(&router, put("checked-zone", "", &headers, broken.clone())).await;
            assert_eq!(status, StatusCode::CONFLICT, "{lines:?}: {body}");
            assert_eq!(problem_type(&body), "/problems/stale-revision", "{lines:?}");
        }
        assert_eq!(checks_of("checked-zone"), read, "no text was read");
        assert_eq!(manager.generations().current().unwrap(), before);

        let now = tag(&manager);
        let (status, _, body) = call(
            &router,
            put("checked-zone", "", &[("if-match", &now)], same),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(checks_of("checked-zone"), read + 1);
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// A list with no tag that names a record is the 409 of a stale tag, and the route reads no
    /// tag of the view for it. So the answer comes before the text also where that tag does not
    /// read. Here no record names the revision. A tag that names a record waits for that read.
    /// With no tag read, it goes on to the applier, as a request with no `If-Match` does.
    #[tokio::test]
    async fn a_list_of_no_tag_needs_no_tag_of_the_view() {
        let (_dir, state, _manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let missing = 999_999;
        let against_of = |line: &str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("if-match", line.parse().unwrap());
            crate::entity_tag::against(&headers).unwrap()
        };
        for line in [
            "",
            ",",
            "W/\"1.0123456789abcdef0123456789abcdef\"",
            "\"12\"",
        ] {
            let against = against_of(line);
            let problem = super::stale(&state, against.as_ref(), missing)
                .await
                .expect("the 409 of a stale tag");
            assert_eq!(problem.status, 409, "{line}");
            assert_eq!(problem.kind, "/problems/stale-revision", "{line}");
            assert_eq!(problem.current_revision, Some(missing), "{line}");
        }
        let tagged = against_of(&format!("\"{missing}.0123456789abcdef0123456789abcdef\""));
        assert!(
            super::stale(&state, tagged.as_ref(), missing)
                .await
                .is_none()
        );
        assert!(super::stale(&state, None, missing).await.is_none());
    }

    /// The files of a revision come from its record, so an import whose revision stopped running,
    /// and whose generation was pruned, while it read its text, checks again rather than failing
    /// with a 500. Review found the read of the pruned `records.zone` answered as a 500.
    #[tokio::test]
    async fn a_pruned_generation_is_a_revision_that_moved() {
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let base = manager.generations().current().unwrap().unwrap();
        for serial in 0..=config::generation::KEEP {
            let records = text("static.test", 100 + u32::try_from(serial).unwrap(), "");
            manager
                .submit(
                    config::Command {
                        id: config::CommandId::new(format!("move-{serial}")).unwrap(),
                        origin: tadoru_core::ChangeOrigin::Filesystem,
                        revision: None,
                        payload: config::Payload::ReplaceFile {
                            path: "zones/static-zone/records.zone".into(),
                            content: records,
                        },
                    },
                    400,
                )
                .unwrap();
        }
        assert!(!manager.generations().directory(base).exists(), "pruned");
        let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
        let listed = super::listed(&state, base, deadline).await;
        assert!(
            matches!(listed, super::Listed::Held(_) | super::Listed::Moved),
            "{listed:?}"
        );
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, _, body) = call(
            &router,
            put("static-zone", "", &[], text("static.test", 200, "")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// The same text again, with no key, meets the rules of a frozen zone and of a zone that takes
    /// updates, as any other text does: a 409 and a 422, and no revision. Review found both
    /// answered 200 by the answer of no change, which comes before those rules in the applier.
    #[tokio::test]
    async fn the_same_text_again_meets_the_rules_of_the_zone() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        let frozen = file_of(&manager, "frozen-zone", "records.zone").unwrap();
        let (status, _, body) = call(&router, put("frozen-zone", "", &[], frozen)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(problem_type(&body), "/problems/zone-frozen");
        let dynamic = file_of(&manager, "dynamic-zone", "records.zone").unwrap();
        let (status, _, body) = call(&router, put("dynamic-zone", "", &[], dynamic)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("freeze the zone first"), "{body}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// An import that took its base, and whose base then stopped running and had its generation
    /// pruned, checks again and lands, with no 500. Review found the test of the prune pruning
    /// before the request began, which this race does not need.
    #[tokio::test]
    async fn a_base_pruned_after_the_import_took_it_checks_again() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let (status, _, body) = call(
            &router,
            put(
                "race-zone",
                "?name=race.test",
                &[],
                text("race.test", 1, ""),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let base = manager.generations().current().unwrap().unwrap();
        let pause = std::sync::Arc::new(super::Pause {
            reached: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        super::PAUSES
            .lock()
            .unwrap()
            .push((String::from("race-zone"), std::sync::Arc::clone(&pause)));
        let request = put(
            "race-zone",
            "",
            &[],
            text("race.test", 2, "b IN A 192.0.2.2\n"),
        );
        let racing = {
            let router = router.clone();
            tokio::spawn(async move { call(&router, request).await })
        };
        pause.reached.notified().await;
        for serial in 0..=config::generation::KEEP {
            manager
                .submit(
                    config::Command {
                        id: config::CommandId::new(format!("race-{serial}")).unwrap(),
                        origin: tadoru_core::ChangeOrigin::Filesystem,
                        revision: None,
                        payload: config::Payload::ReplaceFile {
                            path: "zones/static-zone/records.zone".into(),
                            content: text("static.test", 100 + u32::try_from(serial).unwrap(), ""),
                        },
                    },
                    400,
                )
                .unwrap();
        }
        assert!(!manager.generations().directory(base).exists(), "pruned");
        pause.resume.notify_one();
        let (status, _, body) = racing.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            file_of(&manager, "race-zone", "records.zone")
                .unwrap()
                .contains("192.0.2.2")
        );
    }

    /// On a TCP door of phase 10, an account alone proves a caller: a request with no credential
    /// is a 401, whatever kernel's word it carries, and the token of an operator passes (ADR-150).
    #[tokio::test]
    async fn a_tcp_door_takes_an_account_alone() {
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Api);
        let remote = crate::guard::Remote {
            peer: tadoru_core::PeerAddress::new("192.0.2.50:40000".parse().unwrap()).unwrap(),
            client: "192.0.2.50".parse().unwrap(),
        };
        let mut forged = Request::builder()
            .method("PUT")
            .uri("/api/zones/static-zone/import")
            .body(Body::from(text("static.test", 8, "")))
            .unwrap();
        forged.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        forged.extensions_mut().insert(remote);
        let (status, _, body) = call(&router, forged).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let mut account = put("static-zone", "", &[], text("static.test", 8, ""));
        account.extensions_mut().insert(remote);
        let (status, _, body) = call(&router, account).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let actor = manager.audit(0, 1).unwrap()[0].origin.to_string();
        assert!(!actor.contains("uid:"), "{actor}");
    }
}
