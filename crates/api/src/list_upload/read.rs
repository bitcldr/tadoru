//! `GET /api/blocking/sources/{id}/list`: the list file of a source, as the running revision holds
//! it.
//!
//! The bytes are those of the generation, never converted, so a file that a person wrote by hand
//! downloads as it is. A file can be 16 MiB, so the read of a file larger than 1 MiB takes the one
//! place of the large bodies first, and the body of the answer keeps it until it is sent, or until
//! its delivery deadline, whichever comes first. The file and the tag of its revision are read by
//! one task, by one deadline. No answer carries a path of the state root or of the config root, or
//! the words of a `ConfigError`, which name them.

use crate::guard::Needs;
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::rights::Section;

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use blocklist::SourceId;
use settings::blocking::Origin;

use crate::ApiState;
use crate::guard::Charge;
use crate::problem::Problem;
use crate::routes::now_seconds;

/// How long a read may take, the wait for the place of the large bodies included.
pub const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The size past which a list file takes the one place of the large bodies. A file
/// of this size or less is in flight beside an upload.
pub const LARGE: u64 = 1024 * 1024;

/// How long the body of an answer has to reach the client, from the moment it is ready, in place of
/// the 30 seconds of a page of the log. Past it, the watch drops the bytes and the place, and the
/// body ends with an error: 16 MiB in 120 seconds is a rate of about 140 KiB a second, which
/// `docs/server/blocking.md` states.
pub const DELIVERY: std::time::Duration = std::time::Duration::from_secs(120);

/// The type of a list file that is UTF-8.
pub const TEXT: &str = "text/plain; charset=utf-8";

/// The type of a list file that is not.
pub const BYTES: &str = "application/octet-stream";

/// The bytes of a list file with the place of the large bodies, where the file holds one. The watch
/// of the connection holds them for the delivery of the answer, so both go together: when the last
/// chunk is out, when the body drops, and at the delivery deadline (`logs::Watch`).
struct Held {
    bytes: Vec<u8>,
    _charge: Option<Arc<Charge>>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// What the task of the read found.
enum Found {
    /// The bytes, their type, and the identity of the record of the revision where it reads.
    File(Held, &'static str, Option<[u8; 32]>),
    /// The revision holds no file at the path.
    Absent,
    /// The file did not read as its record says.
    Unread,
}

/// The body of `application/octet-stream` of the read is a string of bytes, `format: binary`, which
/// the derive cannot say: it gives `Vec<u8>` as an array of integers.
pub struct ListFileIsBinary;

impl utoipa::Modify for ListFileIsBinary {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::{KnownFormat, ObjectBuilder, Schema, SchemaFormat, Type};
        let Some(RefOr::T(answer)) = openapi
            .paths
            .paths
            .get_mut(super::route::PATH)
            .and_then(|item| item.get.as_mut())
            .and_then(|operation| operation.responses.responses.get_mut("200"))
        else {
            return;
        };
        if let Some(RefOr::T(content)) = answer.content.get_mut(BYTES) {
            content.schema = Some(RefOr::T(Schema::Object(
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .format(Some(SchemaFormat::KnownFormat(KnownFormat::Binary)))
                    .build(),
            )));
        }
    }
}

/// Give the list file of source `id`, as the running revision holds it.
///
/// A source with a `path` gives the bytes of its file in the generation of the running revision,
/// at its path with each `./` step taken out. They are `text/plain; charset=utf-8` where they are
/// UTF-8 and `application/octet-stream` where they are not, and never converted. The `ETag` names
/// the revision, so the answer can go back as the `If-Match` of the delete. A file larger than 1 MiB
/// takes the one place of the large bodies while its bytes are in flight. The body has 120 seconds
/// to reach the client from the moment it is ready, and ends with an error after them.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `blocking`. No socket.
#[utoipa::path(
    get,
    path = "/api/blocking/sources/{id}/list",
    tag = "blocking",
    params(
        ("id" = String, Path, description = "The id of the source: lower case letters, digits and hyphens, 40 bytes at most"),
    ),
    responses(
        (
            status = 200,
            description = "The list file, byte for byte as the running revision holds it: `text/plain; charset=utf-8` where it is UTF-8, and `application/octet-stream` where it is not",
            content(
                (String = "text/plain; charset=utf-8", example = "ads.example.com\ntracker.example.net\n"),
                (String = "application/octet-stream"),
            ),
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to delete against it")),
        ),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The id is not an id a source can have, the running revision names no source with it, or the revision holds no file at the path of the source (`not-found`). The detail says which"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The source reads a URL, so it has no list file (`no-list-file`). Or the revision that the read named stopped running and its files went before they were read (`stale-revision`): read again"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The file of the running revision does not read as its record says (`storage`), or the read did not end (`internal`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Another large body or answer held the one place of the large bodies for 1 second (`busy`), which a file larger than 1 MiB takes, or the read did not end within 10 seconds (`out-of-time`). Send it again"),
    ),
)]
pub(crate) async fn read_list_file(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    watch: Option<axum::Extension<crate::logs::Watch>>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let watch = watch.map(|axum::Extension(watch)| watch);
    if let Err(problem) = crate::auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Blocking),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
    let Ok(Path(id)) = path else {
        return Problem::bad_request("the path names no source").into_response();
    };
    let Ok(id) = SourceId::new(&id) else {
        return Problem::not_found(format!("{id} is not an id a source can have")).into_response();
    };
    let snapshot = state.live.snapshot();
    let revision = snapshot.revision;
    let Some(source) = snapshot
        .blocking
        .sources()
        .iter()
        .find(|source| source.id() == &id)
    else {
        return Problem::not_found(format!("revision {revision} names no source {id}"))
            .into_response();
    };
    let place = match source.origin() {
        Origin::Path(_) => source.list_path().unwrap_or_default(),
        Origin::Url(url) => return no_list_file(&id, url).into_response(),
    };
    drop(snapshot);
    #[cfg(test)]
    let deadline = hooks::read_deadline(id.as_str()).unwrap_or(deadline);
    let charge = match size_of(&state, revision.value(), &place, deadline).await {
        Err(problem) => return problem.into_response(),
        Ok(size) if size.is_some_and(|size| size <= LARGE) => None,
        // A file larger than 1 MiB, or one whose size does not read: the read that follows then
        // says what is wrong with it, holding the place.
        Ok(_) => match state.bodies.large_answer(deadline).await {
            Ok(charge) => Some(charge),
            Err(problem) => return problem.into_response(),
        },
    };
    let manager = Arc::clone(&state.config);
    #[cfg(test)]
    let key = String::from(id.as_str());
    let reading_place = place.clone();
    // The charge moves into the task, so a read that the deadline left behind holds the place until
    // it ends, and then into the body of the answer.
    let reading = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        hooks::reach(hooks::Step::File, &key);
        let found = match manager.file_of(revision, &reading_place) {
            Ok(Some(mut bytes)) => {
                bytes.shrink_to_fit();
                #[cfg(test)]
                hooks::reach(hooks::Step::Tag, &key);
                let identity = manager.record_identity(revision).ok().flatten();
                // On this thread too: the check of 16 MiB is work for no thread of the runtime.
                let kind = match std::str::from_utf8(&bytes) {
                    Ok(_) => TEXT,
                    Err(_) => BYTES,
                };
                Found::File(
                    Held {
                        bytes,
                        _charge: charge,
                    },
                    kind,
                    identity,
                )
            }
            Ok(None) => Found::Absent,
            Err(error) => {
                // The words of the error name the state root, so they go to the log alone.
                tracing::warn!(
                    revision = revision.value(),
                    reason = %error,
                    "a list file of the configuration did not read as its record says"
                );
                Found::Unread
            }
        };
        let running = manager.generations().current().ok().flatten();
        (found, running)
    });
    let (found, running) = match tokio::time::timeout_at(deadline, reading).await {
        Err(_) => return out_of_time().into_response(),
        Ok(Ok(read)) => read,
        Ok(Err(error)) => {
            return Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The list file could not be read",
                format!(
                    "the read of the list file did not end: {}",
                    crate::problem::ended(&error)
                ),
            )
            .into_response();
        }
    };
    let moved = running != Some(revision);
    match found {
        Found::File(held, kind, identity) => {
            #[cfg(test)]
            let delivery = hooks::delivery(id.as_str()).unwrap_or(DELIVERY);
            #[cfg(not(test))]
            let delivery = DELIVERY;
            let body = delivered(watch, held, tokio::time::Instant::now() + delivery);
            answer(body, kind, revision.value(), identity, moved)
        }
        Found::Absent => Problem::not_found(format!(
            "revision {revision} holds no file at {}, which source {id} reads",
            place.display()
        ))
        .into_response(),
        Found::Unread if moved => stale(revision.value()).into_response(),
        Found::Unread => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "The list file could not be read",
            format!(
                "the file {} of revision {revision}, which runs, does not read as its record \
                 says. Restore the configuration from a backup, or roll back to a revision that \
                 reads",
                place.display()
            ),
        )
        .into_response(),
    }
}

/// The answer of the bytes of revision `revision`, with the tag of `identity`. A record that does
/// not read where the revision still runs leaves the answer untagged, as every tagged read does.
/// Where the revision stopped running, the tag cannot be checked, so it is a `409`.
fn answer(
    body: axum::body::Body,
    kind: &'static str,
    revision: u64,
    identity: Option<[u8; 32]>,
    moved: bool,
) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    match identity {
        Some(identity) => {
            let tag = config::RecordTag::of(Revision::new(revision), &identity);
            if let Ok(value) = HeaderValue::from_str(&crate::entity_tag::header(&tag)) {
                response.headers_mut().insert(header::ETAG, value);
            }
            response
        }
        None if moved => stale(revision).into_response(),
        None => {
            tracing::warn!(
                revision,
                "the record of the running revision does not read, so the read of a list file \
                 carries no tag"
            );
            response
        }
    }
}

/// The body of `held`, which the watch of the connection holds until `at`. A request
/// with no watch, as from a router that a test calls, gets a watch of its own, which a task empties
/// at `at`, so the bytes and the place go at the deadline there too.
fn delivered(
    watch: Option<crate::logs::Watch>,
    held: Held,
    at: tokio::time::Instant,
) -> axum::body::Body {
    if let Some(watch) = watch {
        return axum::body::Body::new(watch.register_by(held, at));
    }
    let own = crate::logs::Watch::new();
    let body = own.register_by(held, at);
    tokio::spawn(async move {
        tokio::time::sleep_until(at).await;
        own.drop_overdue(tokio::time::Instant::now());
    });
    axum::body::Body::new(body)
}

/// The size of the file at `path` of revision `revision`, as its generation holds it, by
/// `deadline`, or `None` where it does not read. A look at its metadata, on a blocking thread, so a
/// small file is read with no place of the large bodies.
async fn size_of(
    state: &ApiState,
    revision: u64,
    path: &std::path::Path,
    deadline: tokio::time::Instant,
) -> Result<Option<u64>, Problem> {
    let at = state
        .config
        .generations()
        .directory(Revision::new(revision))
        .join(path);
    let looking = tokio::task::spawn_blocking(move || {
        std::fs::symlink_metadata(&at)
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map(|metadata| metadata.len())
    });
    match tokio::time::timeout_at(deadline, looking).await {
        Err(_) => Err(out_of_time()),
        Ok(Ok(size)) => Ok(size),
        Ok(Err(error)) => Err(Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The list file could not be read",
            format!(
                "the look at the list file did not end: {}",
                crate::problem::ended(&error)
            ),
        )),
    }
}

/// The `503` of a read that did not end within [`READ_TIMEOUT`]. Nothing was
/// written, so the read can be sent again at once.
fn out_of_time() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "out-of-time",
        "The request ran out of time",
        format!(
            "the read of the list file did not end within {} seconds. Send it again in a moment",
            READ_TIMEOUT.as_secs()
        ),
    )
}

/// The `409` of a read whose revision stopped running before its file was read.
fn stale(revision: u64) -> Problem {
    Problem::conflict(
        None,
        format!(
            "revision {revision}, which the read named, no longer runs, and its files went before \
             they were read. Read the list again"
        ),
    )
}

/// The `409` of a source with no list file: one that reads a URL. The words give the scheme and the
/// host of the URL alone, never its path or its query, which can hold a token.
fn no_list_file(id: &SourceId, url: &str) -> Problem {
    let reads = super::owner::scheme_and_host(url);
    Problem::new(
        StatusCode::CONFLICT,
        "no-list-file",
        "The source has no list file",
        format!(
            "source {id} reads a list at {reads}, and only a source with a path has a list file \
             in the configuration"
        ),
    )
}

/// The places where a test holds the task of a read, by the id of its source.
#[cfg(test)]
pub(crate) mod hooks {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender};

    /// Where in the task.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        /// Before the read of the file.
        File,
        /// After the file, before the record of its revision.
        Tag,
    }

    /// A hold: who hears that it was reached, and what lets it go.
    type Hold = (Step, String, Sender<()>, Receiver<()>);

    static HOLDS: Mutex<Vec<Hold>> = Mutex::new(Vec::new());

    /// Hold the next read of source `id` at `step`. The receiver hears that it got there, and the
    /// sender lets it go. A hold not let go within 30 seconds goes on by itself.
    pub(crate) fn hold(step: Step, id: &str) -> (Receiver<()>, Sender<()>) {
        let (reached, heard) = std::sync::mpsc::channel();
        let (release, waits) = std::sync::mpsc::channel();
        if let Ok(mut holds) = HOLDS.lock() {
            holds.push((step, String::from(id), reached, waits));
        }
        (heard, release)
    }

    pub(super) fn reach(step: Step, id: &str) {
        let taken = HOLDS.lock().ok().and_then(|mut holds| {
            let at = holds
                .iter()
                .position(|(held, named, _, _)| *held == step && named == id)?;
            Some(holds.remove(at))
        });
        if let Some((_, _, reached, waits)) = taken {
            let _ = reached.send(());
            let _ = waits.recv_timeout(std::time::Duration::from_secs(30));
        }
    }

    static DEADLINES: Mutex<Vec<(String, std::time::Duration)>> = Mutex::new(Vec::new());
    static DELIVERIES: Mutex<Vec<(String, std::time::Duration)>> = Mutex::new(Vec::new());

    /// Give each read of source `id` `budget` in place of [`super::READ_TIMEOUT`].
    pub(crate) fn shorten_read(id: &str, budget: std::time::Duration) {
        if let Ok(mut budgets) = DEADLINES.lock() {
            budgets.push((String::from(id), budget));
        }
    }

    /// Give each answer of source `id` `budget` in place of [`super::DELIVERY`].
    pub(crate) fn shorten_delivery(id: &str, budget: std::time::Duration) {
        if let Ok(mut budgets) = DELIVERIES.lock() {
            budgets.push((String::from(id), budget));
        }
    }

    fn budget_in(
        budgets: &Mutex<Vec<(String, std::time::Duration)>>,
        id: &str,
    ) -> Option<std::time::Duration> {
        let budgets = budgets.lock().ok()?;
        budgets
            .iter()
            .find(|(named, _)| named == id)
            .map(|(_, budget)| *budget)
    }

    pub(super) fn read_deadline(id: &str) -> Option<tokio::time::Instant> {
        budget_in(&DEADLINES, id).map(|budget| tokio::time::Instant::now() + budget)
    }

    pub(super) fn delivery(id: &str) -> Option<std::time::Duration> {
        budget_in(&DELIVERIES, id)
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
