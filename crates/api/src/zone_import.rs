//! The import of a master file as the records of a zone: `PUT /api/zones/{id}/import`.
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

use crate::guard::Needs;
use std::path::Path as FilePath;
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::rights::{Level, Section};

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use config::zone_import::{Import, ImportRefused};

use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::zone_changes::{ATTEMPTS, repeated, unpublished, zone_exists};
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

/// Whether a request for the route `template` with `query` is an import that makes a zone.
pub(crate) fn makes(template: &str, query: Option<&str>) -> bool {
    template == "/api/zones/{id}/import"
        && query.is_some_and(|query| {
            query
                .split('&')
                .any(|part| part.split('=').next() == Some("name"))
        })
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
/// Role: `operator` or `admin`, or the right `modify` on `zones` or on this zone, or the server's own uid or root on the socket.
/// An import with `name` makes a zone, which needs the right on `zones`.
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
        (status = 200, body = crate::routes::Applied, description = "Imported, with the revision it became. Without a key, the same text again changes nothing, and answers with the revision that runs. With a key, every request is recorded, so the same text again is a revision of its own, with the same files. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a query this route does not take, a `serial` that is no scheme or that comes without `name`, a body that is not UTF-8, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "With no `name`: the running revision holds no zone of an operator with this id, or the id is that of a stub zone, which an import does not change. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "With `name`: a zone or a stub zone of this id exists (`zone-exists`). The zone is frozen (`zone-frozen`): its records are then edited in the configuration root, and `tadoru zone thaw` reads them. Or the zone is a catalog zone, whose records the server builds, or a secondary zone, whose records come from its primaries, or the local root, a copy of the root zone (`zone-kind`, with `setting` `kind`). Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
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
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::Zone(Level::Modify),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // An import with `name` makes a zone, which a right on one zone never covers. So it is refused
    // before the id says whether a zone is there.
    let making = matches!(&query, Ok(Query(asked)) if asked.name.is_some());
    let need = match making {
        true => Needs::Right(Section::Zones, Level::Modify),
        false => Needs::Zone(Level::Modify),
    };
    let id = match crate::zones::zone_for(&state, &caller, path, need) {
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
        if let Some(answer) = repeated(
            &state,
            &headers,
            &identity,
            &caller,
            deadline,
            crate::routes::Warned::Listed,
        )
        .await
        {
            return answer;
        }
        let Some(view) = state.config.zones().zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        #[cfg(test)]
        paused(&id).await;
        // Again, for the view that the answers below come from. An import with a name needed the right
        // on every zone.
        if let Err(problem) = caller.zone_in(&state, &view.snapshot, &id, (Level::Modify, true)) {
            return problem.into_response();
        }
        let checked = match &named {
            Some(apex) => made(&view.snapshot, &id).map(|()| apex.clone()),
            None => replaced(&view.snapshot, &id),
        };
        let refusal = match checked {
            Err(problem) => Some(problem),
            Ok(apex) => match stale(&state, against.as_ref(), base.value()).await {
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
                &state,
                &headers,
                &identity,
                &caller,
                problem,
                base.value(),
                deadline,
            )
            .await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        let held = match listed(&state, base.value(), deadline, |error| caller.reason(error)).await
        {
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
                        path: FilePath::new(zone_store::zones::DIR)
                            .join(id.as_str())
                            .join(settings::zones::RECORDS),
                        content: (*text).clone(),
                    };
                    // The answer of no change comes before the rules of a frozen zone and of a hand
                    // edit in the applier, so a request with no key meets those rules here first. A
                    // request with a key is applied, and meets them in the applier.
                    if headers.contains_key("idempotency-key") {
                        same
                    } else {
                        match zone_rules(
                            &state,
                            &caller,
                            same,
                            charge.clone(),
                            base.value(),
                            deadline,
                        )
                        .await
                        {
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
            base: Some(base.value()),
            deadline: Some(deadline),
            keep: charge.clone(),
            warned: crate::routes::Warned::Listed,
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
    let directory = FilePath::new(zone_store::zones::DIR).join(id.as_str());
    let records = config::Payload::ReplaceFile {
        path: directory.join(settings::zones::RECORDS),
        content: format!("sha256:{}", hex(digest)),
    };
    match import {
        Import::Make { name, serial } => config::Payload::Batch(vec![
            config::Payload::CreateFile {
                path: directory.join(settings::zones::META),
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
    Some(Problem::withheld(&config::CommandError::Stale {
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
async fn listed(
    state: &ApiState,
    base: u64,
    deadline: tokio::time::Instant,
    reason: impl Fn(&dyn std::fmt::Display) -> String,
) -> Listed {
    let config = Arc::clone(&state.config);
    let listing =
        tokio::task::spawn_blocking(move || match config.recorded_digests(Revision::new(base)) {
            Ok(held) => Ok(Some(held)),
            Err(error) => match config.generations().current() {
                Ok(current) if current != Some(Revision::new(base)) => Ok(None),
                _ => Err(error),
            },
        });
    match tokio::time::timeout_at(deadline, listing).await {
        Err(_) => Listed::Broken(crate::routes::out_of_time().into_response()),
        Ok(Ok(Ok(Some(held)))) => Listed::Held(held),
        Ok(Ok(Ok(None))) => Listed::Moved,
        Ok(Ok(Err(error))) => Listed::Broken(unlisted(&reason(&error))),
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
    caller: &auth::Caller,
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
        let checked = config.check_zone_edit_on(&same, Revision::new(base));
        (checked, same)
    });
    match tokio::time::timeout_at(deadline, checking).await {
        Err(_) => Err(Step::Answer(crate::routes::out_of_time().into_response())),
        Ok(Ok((Ok(()), same))) => Ok(same),
        Ok(Ok((Err(config::CommandError::Moved { .. }), _))) => Err(Step::Again),
        Ok(Ok((Err(error), _))) => Err(Step::Answer(caller.told(state, &error).into_response())),
        Ok(Err(error)) => Err(Step::Answer(internal(&error).into_response())),
    }
}

/// Refuse the make of zone `id` against `snapshot`: an id that a zone, a stub or the local root
/// holds.
fn made(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> Result<(), Problem> {
    if crate::zone_changes::held_id(snapshot, id) {
        return Err(zone_exists(id.as_str()));
    }
    Ok(())
}

/// The apex of zone `id`, whose records a replace changes, or the refusal of a zone that the
/// revision of `snapshot` does not hold as a zone of an operator, a stub included, of a catalog
/// zone, whose records the server builds, and of a secondary zone, whose records come from its
/// primaries.
fn replaced(
    snapshot: &settings::Snapshot,
    id: &zone::ZoneId,
) -> Result<dns_proto::Name<'static>, Problem> {
    if let Some(problem) = crate::zone_kind::refused(snapshot, id) {
        return Err(problem);
    }
    snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        .map(|zone| zone.apex().clone())
        .ok_or_else(|| crate::zones::no_zone(snapshot, id))
}

/// The title of `invalid-import`, which the merge of a file and the import of the entries of
/// `blocking.toml` share, so one type has one title.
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
mod tests;
