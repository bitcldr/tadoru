//! `DELETE /api/blocking/sources/{id}/list`: the delete of an uploaded list and of its source.
//!
//! One command of the write path, named by the id alone, against the revision that the route read:
//! the `DeleteFile` of `blocklists/<id>.txt` and the `[[source]]` array without the source, in one
//! revision. [`deletion`] builds the change from the snapshot and touches no file, and the applier
//! checks the configuration that it makes, the groups of `clients.toml` among it.
//! Every refusal of the route goes through the keyed refusal of the write path, so a retry of its
//! key gets the same words. The route answers from [`Landed`] alone, as the upload does, and no
//! answer names the config root or the state root.

use crate::guard::Needs;
use std::path::PathBuf;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use blocklist::SourceId;
use config::Payload;
use config::generation::Digests;
use settings::blocking::Blocking;

use super::identity::place_of;
use super::landing::{self, Act, Landed, Refusal};
use super::owner::{Owner, owner_of};
use super::write::{self, Request};
use crate::ApiState;
use crate::problem::Problem;
use crate::routes::now_seconds;

/// The change that deletes the list of source `id` from `blocking`, the file of revision `base`
/// whose files are `held`, or the refusal of the route.
///
/// | The revision                                              | The change or the refusal       |
/// | --------------------------------------------------------- | ------------------------------- |
/// | Source `id` reads a URL or another path                   | `409 source-not-uploaded`       |
/// | Another source reads `blocklists/<id>.txt`                | `409 list-shared`               |
/// | Source `id` reads the place, and the revision holds it    | the file and the source go      |
/// | Source `id` reads the place, and the revision holds none  | the source goes alone           |
/// | No source `id`, and the revision holds the file           | the file goes alone, an orphan  |
/// | No source `id`, and no file                               | `404 not-found`                 |
///
/// The `[[source]]` array without the source is written as the upload writes it, and the last
/// source taken out is an `Unset` of `source`, so the file keeps no empty array.
pub fn deletion(
    blocking: &Blocking,
    id: &SourceId,
    held: &Digests,
    base: u64,
) -> Result<Payload, Problem> {
    let place = place_of(id);
    let file = held.contains_key(&place).then(|| Payload::DeleteFile {
        path: place.clone(),
    });
    match owner_of(blocking, id) {
        Err(unowned) => Err(unowned.problem(id, super::owner::Act::Delete)),
        Ok(Owner::Uploaded(_)) => {
            let mut parts: Vec<Payload> = file.into_iter().collect();
            parts.push(without(blocking, id)?);
            Ok(Payload::Batch(parts))
        }
        Ok(Owner::New) => match file {
            Some(file) => Ok(Payload::Batch(vec![file])),
            None => Err(Problem::not_found(format!(
                "revision {base} names no source {id} and holds no file at {}",
                place.display()
            ))),
        },
    }
}

/// The `source` array of `blocking` without source `id`.
fn without(blocking: &Blocking, id: &SourceId) -> Result<Payload, Problem> {
    let path = PathBuf::from(settings::blocking::FILE);
    let mut sources = settings::raw::Blocking::from(blocking)
        .source
        .unwrap_or_default();
    sources.retain(|source| source.id.as_deref() != Some(id.as_str()));
    if sources.is_empty() {
        return Ok(Payload::Unset {
            path,
            setting: String::from("source"),
        });
    }
    let value = toml::Value::try_from(&sources)
        .map_err(|error| {
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The delete could not be planned",
                format!("the sources did not write as TOML: {error}"),
            )
        })?
        .to_string();
    Ok(Payload::Set {
        path,
        setting: String::from("source"),
        value,
    })
}

/// Delete the list file of source `id`, and the source where it reads it, in one revision.
///
/// The source must read `blocklists/<id>.txt`, the place of an upload, and no other source may read
/// it. A file at that place that no source reads, which a `PATCH` that removed its source left, goes
/// alone. A source whose file the revision does not hold goes alone. A group of `clients.toml` that
/// names the source refuses the delete with the words of the check of the configuration. The
/// command is named by the id alone, so a repeat of its key gets the first answer, whatever the
/// revision holds by then. A revision that moved between the read of the route and the write is
/// `409`, and nothing is deleted.
///
/// Role: `operator` or `admin`. No socket.
#[utoipa::path(
    delete,
    path = "/api/blocking/sources/{id}/list",
    tag = "blocking",
    params(
        ("id" = String, Path, description = "The id of the source: lower case letters, digits and hyphens, 40 bytes at most"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration or of the list, as the read gave it, or a list of such tags. It names the revision and its record. A delete written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this delete, so sending it again answers with the first outcome rather than deleting twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Deleted, with the revision it became. A repeat of a request with its key gets the answer of its first try", example = json!({"revision": 14, "command": "api:6c2f80d1a94e37b5f0e2c8a1", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "An `If-Match` or an `Idempotency-Key` that this cannot read. Nothing is recorded"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The id is not an id a source can have, or the revision names no source with it and holds no file at `blocklists/<id>.txt` (`not-found`)"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The source reads a URL or another path (`source-not-uploaded`), another source reads the file (`list-shared`, with that source in `source`), the revision that the delete read no longer runs or an If-Match that does not match (`stale-revision`), or a delete already refused by its key (`already-refused`, with the words of the first refusal alone). A request with a key keeps its first refusal, so it goes again with a new key, or with none"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The configuration without the source would not be valid, such as a group of `clients.toml` that names it in `sources`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, the files of the revision could not be listed, or a task of the delete did not end. Where the answer names the command in `command`, its outcome is not known: send it again with the same key, or look for the command in `GET /api/revisions`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The delete did not settle inside the write timeout (`still-writing`), with its command in `command`, the server is stopping, too many changes wait (`too-many-changes`), the delete ran out of time with nothing of it recorded (`out-of-time`), or the ledger did not answer for its key in time (`ledger-unread`)"),
    ),
)]
pub async fn delete_list_file(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    // The id, for the words that the delete built itself on a keyed repeat.
    let id = path
        .as_ref()
        .ok()
        .and_then(|Path(id)| SourceId::new(id).ok());
    let caller = match crate::auth::writer(
        &state,
        &headers,
        client,
        Needs::modify(Section::Blocking),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return without_roots(problem, &state, id.as_ref()).into_response(),
    };
    match deleted(&state, &headers, &caller, path).await {
        Ok(Landed::Applied(applied)) => applied_answer(&state, &caller, &applied),
        Ok(Landed::Repeat(repeated)) => applied_answer(&state, &caller, repeated.first()),
        // A delete always changes the revision, so the applier never finds that it writes what
        // runs. Answered rather than assumed away.
        Ok(Landed::Unchanged(unchanged)) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The delete changed nothing",
            format!(
                "the applier found that the delete writes what revision {} holds, a defect of this \
                 build",
                unchanged.revision()
            ),
        )
        .into_response(),
        Err(problem) => without_roots(problem, &state, id.as_ref()).into_response(),
    }
}

/// The steps of the delete, up to how its command stands.
async fn deleted(
    state: &ApiState,
    headers: &HeaderMap,
    caller: &crate::auth::Caller,
    path: Result<Path<String>, PathRejection>,
) -> Result<Landed, Problem> {
    let Ok(Path(id)) = path else {
        return Err(Problem::bad_request("the path names no source"));
    };
    let Ok(id) = SourceId::new(&id) else {
        return Err(Problem::not_found(format!(
            "{id} is not an id a source can have"
        )));
    };
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    // The delete of the list of the id, whatever the revision holds: a retry of its key after the
    // id was uploaded again answers the first delete, and deletes nothing more.
    let identity = Payload::DeleteFile {
        path: place_of(&id),
    };
    let keyed = crate::routes::keyed_id(headers, &identity, caller)?;
    if let Some(first) = landing::repeat(
        &state.config,
        keyed.map(|id| caller.command(id, None, identity.clone())),
        deadline,
        Act::Delete,
        |error| caller.heard_and_told(state, error),
    )
    .await
    {
        return first;
    }
    let snapshot = state.live.snapshot();
    let base = snapshot.revision;
    #[cfg(test)]
    super::route::hooks::after_snapshot(id.as_str()).await;
    let held = write::held_at(&state.config, base.value(), deadline, Act::Delete).await?;
    let request = Request {
        state,
        headers,
        identity: &identity,
        caller,
        base: base.value(),
        deadline,
        act: Act::Delete,
        summary: None,
    };
    match deletion(&snapshot.blocking, &id, &held, base.value()) {
        Ok(batch) => write::submit(&request, batch, None).await,
        Err(refusal) => {
            let detail = refusal.detail.clone();
            match write::refuse(&request, refusal, &detail).await {
                Ok(landed) => Ok(landed),
                Err(Refusal::Stands(problem)) => Err(problem),
                Err(Refusal::Problem(problem)) => Err(*problem),
            }
        }
    }
}

/// The `200` of a delete that landed, or of the first try of its key, with what waits for a restart
/// in the revision that runs then, as the answer of a save gives it.
fn applied_answer(
    state: &ApiState,
    caller: &crate::auth::Caller,
    applied: &config::Applied,
) -> Response {
    (
        StatusCode::OK,
        Json(crate::routes::Applied {
            revision: applied.revision,
            command: applied.id.to_string(),
            still_stored: Vec::new(),
            waits_for_restart: crate::routes::running_waits(state),
            warnings: caller.warned(state, state.live.warnings()),
            dropped_freeze: None,
        }),
    )
        .into_response()
}

/// The words of a refusal of the check of the configuration or of the binary, first time: they can
/// name any file of the machine, such as a certificate under `/etc`. The history of the revisions
/// keeps them with no root, and no log line quotes them. The `setting` of the answer still says
/// which setting refused it.
const CHECK_REFUSED: &str = "the check of the configuration refused the configuration without \
                             this list. The setting of this answer names what refused it, and \
                             GET /api/revisions shows why";

/// The words of a keyed repeat of a refusal that the delete did not word itself.
const REFUSED_BEFORE: &str = "a delete with this Idempotency-Key was refused before. \
                              GET /api/revisions shows why. Send it again with a new key, or with \
                              none, to read the refusal again";

/// `problem` with no words of the ledger and none of a check.
///
/// - A refusal of the check of the configuration or of the binary, the `422` of the applier, keeps
///   its type and its `setting`, and gets [`CHECK_REFUSED`]. Its `file` is inside the config root,
///   and `configuration` for the config root itself.
/// - A keyed repeat (`409 already-refused`) quotes the ledger, which can hold anything that a check
///   or a build before said. It keeps the words of a refusal that the delete built itself, such as
///   a list that another source reads, whole and with each field checked ([`own_words`]), and gets
///   [`REFUSED_BEFORE`] for every other.
/// - Every other answer is the route's own, with any path under a root made relative.
fn without_roots(mut problem: Problem, state: &ApiState, id: Option<&SourceId>) -> Problem {
    let roots = state.config.roots();
    // A refusal with no setting has fixed words already: its caller cannot view what refused it.
    if problem.status == StatusCode::UNPROCESSABLE_ENTITY.as_u16() && problem.setting.is_some() {
        problem.detail = String::from(CHECK_REFUSED);
    }
    if problem.kind == "/problems/already-refused"
        && !id.is_some_and(|id| own_words(&problem.detail, id))
    {
        problem.detail = String::from(REFUSED_BEFORE);
    }
    for root in [&roots.config.path, &roots.state.path, &roots.runtime.path] {
        let root = root.display().to_string();
        let prefix = format!("{root}/");
        if let Some(file) = problem.file.as_mut() {
            *file = match *file == root {
                true => String::from("configuration"),
                false => file.replace(&prefix, ""),
            };
        }
    }
    if problem
        .file
        .as_deref()
        .is_some_and(|file| file.starts_with('/'))
    {
        problem.file = Some(String::from("configuration"));
    }
    problem
}

/// Whether `words`, of a refusal that the ledger kept, are whole words that the delete built itself
/// for source `id`, with each field what the delete puts there. Three forms, those
/// of [`deletion`] and of `owner::Unowned::problem` for a delete:
///
/// - `revision <digits> names no source <id> and holds no file at blocklists/<id>.txt`
/// - `source <id> reads <origin>, and a delete removes only the list of a source that reads
///   blocklists/<id>.txt. Remove the source with PATCH /api/blocking`, where the origin is `a list
///   at https://<host>` or a path inside the config root
/// - `source <by> reads blocklists/<id>.txt too, and a delete never removes the list of another
///   source. Change path of source <by> first`, where `<by>` is an id that a source can have
fn own_words(words: &str, id: &SourceId) -> bool {
    let place = format!("blocklists/{}.txt", id.as_str());
    let absent = words
        .strip_prefix("revision ")
        .and_then(|rest| {
            rest.strip_suffix(&format!(
                " names no source {id} and holds no file at {place}"
            ))
        })
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    let elsewhere = words
        .strip_prefix(&format!("source {id} reads "))
        .and_then(|rest| {
            rest.strip_suffix(&format!(
                ", and a delete removes only the list of a source that reads {place}. Remove the \
                 source with PATCH /api/blocking"
            ))
        })
        .is_some_and(plain_origin);
    let shared = words
        .strip_prefix("source ")
        .and_then(|rest| {
            rest.split_once(&format!(" reads {place} too, and a delete never removes "))
        })
        .is_some_and(|(by, rest)| {
            SourceId::new(by).is_ok()
                && rest == format!("the list of another source. Change path of source {by} first")
        });
    absent || elsewhere || shared
}

/// Whether `origin` is what the words of a source that reads elsewhere say: `a list at` the scheme
/// and the host of a URL, or a path inside the config root, of plain names.
fn plain_origin(origin: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    if let Some(host) = origin.strip_prefix("a list at https://") {
        let host = host
            .strip_prefix('[')
            .and_then(|inside| inside.strip_suffix(']'))
            .map_or(host, |inside| inside);
        return !host.is_empty() && host.chars().all(|c| plain(c) || c == ':');
    }
    !origin.is_empty()
        && !origin.starts_with('/')
        && origin
            .split('/')
            .all(|step| !step.is_empty() && step != ".." && step.chars().all(plain))
}

#[cfg(test)]
#[path = "delete_tests.rs"]
mod tests;
