//! The change of records through the API, `POST /api/zones/{id}/records`.
//!
//! A change states the records that the operator wants, in seven lists, and the journal path of
//! the zone applies it, under a key that names it ([`config::ZonesHandle::submit_record_change`]).
//! This module reads the request alone ([`request`]), before any lock, and gives each answer that
//! no row of the key keeps as a [`RecordProblem`]. A stored answer goes out as the row keeps it.

pub mod answer;
pub mod import;
pub mod request;

use crate::guard::Needs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tadoru_core::UnixSeconds;
use tadoru_core::rights::Level;

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use config::command::record_change::RecordSubmission;
use config::command::record_submit::{
    PANICKED, RecordChangeAnswer, RecordChangeOutcome, RecordRepeat,
};
use dns_proto::Serial;
use serde::Serialize;

use crate::guard::Charge;
use crate::routes::now_seconds;
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// How many repeat lookups of the route run at once, each on a blocking thread, as many as the
/// changes that may wait for the write path. A lookup is one read of the ledger. Where every place
/// is taken, a request goes on to the admission of writers, and `submit_record_change` looks again
/// before the lock, so no answer is lost.
static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(crate::WRITING_AT_ONCE);

/// How many requests of the route are read at once, each on a blocking thread, so a long body of
/// lines never holds a worker of the runtime. Past it, a request is `503` `too-many-changes`, as a
/// change past the places among the writers is.
static READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(crate::WRITING_AT_ONCE);

#[cfg(test)]
thread_local! {
    /// How many requests of this thread took a place among the writers, so a test sees that a
    /// settled repeat takes none.
    pub(crate) static ADMITTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// A wait of the next repeat lookup of this thread, so a test makes a lookup take the whole
    /// deadline.
    pub(crate) static LOOKUP_WAIT: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
    /// Whether the next reading of this thread panics on its blocking thread, so a test sees that
    /// the panic stays there and the request answers `500`.
    pub(crate) static READ_PANICS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether every place among the repeat lookups is taken for the requests of this thread, so a
    /// test sees what a request does when no lookup runs before the lock.
    pub(crate) static LOOKUPS_FULL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A stall of the next blocking task of this thread at one stage, so a test holds a read or a
    /// lookup inside its task past the deadline of its handler.
    pub(crate) static STALL: std::cell::Cell<Option<(Stage, Stall)>> =
        const { std::cell::Cell::new(None) };
}

/// The blocking tasks of the route that a test can stall.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// The read of the request.
    Read,
    /// The repeat lookup before the writers.
    Lookup,
    /// The read of the file of a merge against the apex.
    Parse,
}

/// A stall of a blocking task: it says that it started, then waits until the test lets it go or
/// drops its sender.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Stall {
    pub(crate) started: std::sync::mpsc::Sender<()>,
    pub(crate) release: std::sync::mpsc::Receiver<()>,
}

#[cfg(test)]
impl Stall {
    /// The stall of `stage` that the test set on this thread, taken, or `None`.
    pub(crate) fn of(stage: Stage) -> Option<Self> {
        let set = STALL.with(std::cell::Cell::take);
        match set {
            Some((at, stall)) if at == stage => Some(stall),
            other => {
                STALL.with(|cell| cell.set(other));
                None
            }
        }
    }

    /// Say that the task started, and wait for the test.
    pub(crate) fn wait(self) {
        let _ = self.started.send(());
        let _ = self.release.recv();
    }
}

/// What a change of records answers where it lands, or where every line is in effect already: the
/// octets that the row of its key keeps, which a repeat of the key gets again.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RecordsChanged {
    /// The command of the change: `records:`, the hex of the key and the hex of a draw.
    pub command: String,
    /// `applied` where at least one line acted, and `unchanged` where every line was in effect.
    pub result: ChangeResult,
    /// The version of the records after the change, which the `ETag` carries. Absent only where
    /// the server settled the change at a start and could not read the configuration it ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The serial of the SOA of the zone after the change.
    #[serde(with = "settings::serial_number")]
    #[schema(value_type = u32)]
    pub serial: Serial,
    /// One outcome for each line, in the order sent, list by list.
    pub outcomes: RecordOutcomes,
}

/// The `422` of this route. A rule refuses the change, and `rule` names it. Or the key names a
/// request with other lines (`key-reused`), and `first` holds the first answer of the key.
// A schema for the reference alone: config writes the stored answers, and `RecordProblem` the rest.
// It names `first`, which a `key-reused` body holds.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RecordRefusal {
    /// A stable identifier for the kind of failure, as a relative reference.
    #[serde(rename = "type")]
    pub kind: String,
    /// The same sentence for every failure of this kind.
    pub title: String,
    /// The HTTP status, 422.
    pub status: u16,
    /// What went wrong with this request.
    pub detail: String,
    /// The rule that refuses the change. Absent for `key-reused`, where the key, and not the
    /// request, is at fault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The command of a refusal that the key keeps, and of the first request under the key for
    /// `key-reused`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The list of the line that caused the refusal, or `file` for a line of the zone file of a
    /// merge.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub list: Option<RecordList>,
    /// The index of that line in its list, in the order sent. Absent for `file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// For `file`: the line of the file, from 1, where the record that caused the refusal starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The line, cut at the last character boundary at or before octet 200.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// For `key-reused`: the first answer of the key, as `{"status": <status>, "body": <its
    /// body>}`, or the string `pending` where it has not settled.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(schema_with = first_answer)]
    pub first: Option<serde_json::Value>,
}

/// The schema of `first`: the first answer as an object, or the string `pending`. A schema of its
/// own carries no doc comment, so it holds the description.
fn first_answer() -> utoipa::openapi::schema::OneOfBuilder {
    use utoipa::openapi::schema::{ObjectBuilder, OneOfBuilder, Type};
    OneOfBuilder::new()
        .description(Some(
            "For `key-reused`: the first answer of the key, as `{\"status\": <status>, \"body\": \
             <its body>}`, or the string `pending` where it has not settled.",
        ))
        .item(
            ObjectBuilder::new()
                .schema_type(Type::Object)
                .property("status", ObjectBuilder::new().schema_type(Type::Integer))
                .property("body", ObjectBuilder::new())
                .required("status")
                .required("body"),
        )
        .item(
            ObjectBuilder::new()
                .schema_type(Type::String)
                .enum_values(Some(["pending"])),
        )
}

/// The result of a change of records.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeResult {
    Applied,
    Unchanged,
}

/// What one line did: `applied` where it acted, `in_effect` where the zone was as it says.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LineOutcome {
    Applied,
    InEffect,
}

/// The list of a change of records that holds a line, by the name of its member in the body, or
/// `file` for a line of the zone file of a merge, which `line` names.
// Built from `zone::EditList`, whose label is the same word, so a problem names its list as the
// body that caused it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecordList {
    Add,
    Remove,
    TurnOff,
    TurnOn,
    SetTtl,
    Replace,
    Notes,
    File,
}

impl RecordList {
    /// The list of the body of `list`, each of the seven.
    pub fn of(list: zone::EditList) -> Self {
        match list {
            zone::EditList::Add => Self::Add,
            zone::EditList::Remove => Self::Remove,
            zone::EditList::TurnOff => Self::TurnOff,
            zone::EditList::TurnOn => Self::TurnOn,
            zone::EditList::SetTtl => Self::SetTtl,
            zone::EditList::Replace => Self::Replace,
            zone::EditList::Notes => Self::Notes,
        }
    }
}

/// The outcome of each line of each list, in the order sent.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RecordOutcomes {
    pub add: Vec<LineOutcome>,
    pub remove: Vec<LineOutcome>,
    pub turn_off: Vec<LineOutcome>,
    pub turn_on: Vec<LineOutcome>,
    pub set_ttl: Vec<LineOutcome>,
    /// One outcome for each replace item, absent where the request holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replace: Option<Vec<LineOutcome>>,
    /// One outcome for each note, absent where the request holds none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<LineOutcome>>,
}

/// Clears the flag that a change is still wanted when the handler ends: at its answer, at its
/// deadline, or where the client closes the connection and the server drops the handler. A change
/// that has not passed the second check of whether it is wanted then writes nothing.
struct Wanted(Arc<AtomicBool>);

impl Drop for Wanted {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Whether a change is still wanted: its handler waits for it, and its `deadline` has not come. So
/// a change that the lock lets in past the deadline writes nothing, whether or not the handler has
/// answered yet.
fn still_wanted(wanted: &AtomicBool, deadline: tokio::time::Instant) -> bool {
    wanted.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline
}

/// The repeat lookup of `submission` alone, on a blocking thread under the bound of the lookups,
/// by `deadline`: the answer of a settled row of the key, or `None` to go on. The thread keeps
/// `keep`, the charge of the body that the submission is made of, until it ends.
async fn settled(
    state: &ApiState,
    submission: &Arc<RecordSubmission>,
    keep: Option<Arc<Charge>>,
    deadline: tokio::time::Instant,
) -> Option<RecordChangeAnswer> {
    #[cfg(test)]
    if let Some(wait) = LOOKUP_WAIT.with(std::cell::Cell::take) {
        tokio::time::sleep(wait).await;
    }
    #[cfg(test)]
    if LOOKUPS_FULL.with(std::cell::Cell::get) {
        return None;
    }
    let place = LOOKUPS.try_acquire().ok()?;
    let config = Arc::clone(&state.config);
    let sent = Arc::clone(submission);
    #[cfg(test)]
    let stall = Stall::of(Stage::Lookup);
    let looking = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        #[cfg(test)]
        if let Some(stall) = stall {
            stall.wait();
        }
        config
            .zones()
            .record_repeat(&sent, UnixSeconds::new(now_seconds()))
    });
    match tokio::time::timeout_at(deadline, looking).await {
        Ok(Ok(RecordRepeat::Settled(answer))) => Some(answer),
        _ => None,
    }
}

/// The answer of a change that has not settled by its deadline. Its command is drawn under the
/// lock, so the answer names the key instead, which a retry sends again.
fn still_writing() -> RecordProblem {
    RecordProblem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-writing",
        "The change has not settled",
        format!(
            "the write path has held this change for {} seconds, and it can still land. Send it \
             again with the same Idempotency-Key, which answers what it did",
            WRITE_TIMEOUT.as_secs()
        ),
    )
}

/// The answer where every place among the readings is taken: the token and the title of a change
/// that cannot go in now, which a client already handles, with a detail of its own, because nothing
/// waits for the write path here.
fn too_many_readings() -> RecordProblem {
    RecordProblem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "too-many-changes",
        "Too many changes are waiting",
        "the server reads as many changes of records as it can at once. Send this change again in \
         a moment, with the same Idempotency-Key",
    )
}

/// Run `read` on a blocking thread under a place of `reads`, by `deadline`, so a long body never
/// holds a worker of the runtime. The place goes back when `read` ends: where it answers, where it
/// panics, and where it ends after the deadline. A full bound is `503` `too-many-changes`, a panic
/// `500` `internal`, and the deadline `503` `out-of-time`. The bound comes in as an argument, so a
/// test holds a bound of its own.
async fn read_on_a_place<T: Send + 'static>(
    reads: &'static tokio::sync::Semaphore,
    deadline: tokio::time::Instant,
    zone: &zone::ZoneId,
    read: impl FnOnce() -> Result<T, RecordProblem> + Send + 'static,
) -> Result<T, Response> {
    let Ok(place) = reads.try_acquire() else {
        return Err(too_many_readings().into_response());
    };
    let reading = tokio::task::spawn_blocking(move || {
        let _place = place;
        read()
    });
    match tokio::time::timeout_at(deadline, reading).await {
        Ok(Ok(Ok(read))) => Ok(read),
        Ok(Ok(Err(problem))) => Err(problem.into_response()),
        Ok(Err(error)) => {
            tracing::error!(zone = %zone, error = %crate::problem::ended(&error), "the reading of a change of records stopped inside the server");
            Err(RecordProblem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The change could not be applied",
                "the request could not be read, and nothing of it is recorded",
            )
            .with_rule()
            .into_response())
        }
        Err(_) => Err(crate::routes::out_of_time().into_response()),
    }
}

/// Change the records of a zone: records to add, remove, turn off and turn on, the lifetime of a
/// whole set, the sets to replace, and the notes of records.
///
/// The request states the records that you want. Each line acts where the zone is not yet as it
/// says, and is in effect where it is, so the same request again changes nothing. A line is one
/// record in the form that `GET /api/zones/{id}/records` gives in `record`, with every name
/// absolute: an add with no lifetime takes the lifetime of its set, and an add with one must have
/// it where `replace` does not name its set. For a set that the zone serves and `replace` does not
/// name, `set_ttl` is the one way to change its lifetime. A removal and a turn off or on take a
/// line with or without its lifetime. The change goes into the journal of the zone as one
/// transaction, and moves its serial once. It is not an RFC 2136 update: a line that an update
/// would pass over is a `422` that names the line, and nothing changes.
///
/// `replace` names a set by its owner and its type. A record that the zone serves in the set leaves
/// it where no line of `add`, `remove`, `turn_off` or `turn_on` names it, so `add` and `replace` of
/// one set replace its records. Its records turned off stay off. A replaced set takes the lifetime
/// of its `set_ttl` item, else the lifetime of its adds that state one, else the lifetime that the
/// zone served it with. `notes` sets the comment and the expiry time of a record that the change
/// leaves in the zone: an absent field keeps, `null` clears, and a value sets. An expiry time needs
/// a zone with `record_expiry`. A change whose only lines that act are notes keeps the serial.
///
/// Every request needs an `Idempotency-Key` that names the change. A request again with the key
/// gets the first answer, its status, its body and its `ETag`, for 24 hours after it settled,
/// whatever `If-Match` it sends. A request with other lines under the key is `422` `key-reused`,
/// which shows the first answer. A `429` or a `503` keeps nothing, so the same key can still land.
/// After a restore, every key is new. A large correction of the clock can end the window of a key
/// early, and a request again after that is a new change, which only a concrete `If-Match` guards.
///
/// `If-Match` is optional. It takes the `ETag` of `GET /api/zones/{id}/records`, the version of the
/// records of the zone, which only a change of that zone moves. A console sends it, because a
/// removal with a typo in its data reads as `in_effect`, and only the version says that the
/// console read the zone that it changes. A version that moved is a `409` `version-moved`, and so
/// is an `If-Match` that is an empty list, which matches no version. `*` means whatever is current.
/// The quiet checkpoint of a zone moves its version too, so a console that edits again after it
/// gets one `409` and reads again.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/records",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = String, Header, example = "add-www-1", description = "Names this change: 1 to 255 octets of visible ASCII, sent the same way each time. A request again with it gets the first answer"),
        ("if-match" = Option<String>, Header, description = "The ETag of `GET /api/zones/{id}/records`, or a list of such tags. The change goes on only where one of them is the version of the records now"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = request::RecordChange,
        content_type = "application/json",
        example = json!({"add": ["www.example.com. IN A 192.0.2.10"], "remove": ["old.example.com. 300 IN A 192.0.2.9"], "replace": [{"owner": "www.example.com.", "type": "A"}], "notes": [{"record": "www.example.com. IN A 192.0.2.10", "comment": "the web server", "expires_at": 1796083200}]}),
    ),
    responses(
        (status = 200, body = RecordsChanged, description = "The change landed, or every line was in effect already. The ETag is the version of the records after it", headers(("etag" = String, description = "The version of the records after the change, as `GET /api/zones/{id}/records` gives it")), example = json!({"command": "records:5f0c6a8d21e94b7a8c3f1d2e4b6a9c0d:0b1c2d3e4f5061728394a5b6c7d8e9f0", "result": "applied", "version": "9a1b2c3d4e5f60718293a4b5c6d7e8f9", "serial": 2026102001, "outcomes": {"add": ["applied", "in_effect"], "remove": ["applied"], "turn_off": ["applied"], "turn_on": [], "set_ttl": ["applied"]}})),
        (status = 400, body = RecordProblem, content_type = "application/problem+json", description = "The id is not the id of a zone, or the key or `If-Match` does not read (`bad-request`). Or the body is not one this route can use (`unreadable-body`): JSON that does not read, an unknown field, no line, a line that is not one record with every name absolute, or an item of `set_ttl`, `replace` or `notes` of another form, such as a key sent twice, which `list`, `index` and `excerpt` name"),
        (status = 403, body = RecordProblem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = RecordProblem, content_type = "application/problem+json", description = "This server holds no zone with this id (`not-held`), kept under the key. An account with rights on some zones alone gets `not-found` for every other id, and no key keeps it"),
        (status = 409, body = RecordProblem, content_type = "application/problem+json", description = "The records moved since the version of `If-Match` (`version-moved`), or the zone is off (`zone-off`), frozen (`zone-frozen`), at its files with nothing that marks its updates (`zone-listed`), or without its journal (`journal-lost`). Each is kept under the key. Or the zone is a catalog zone, whose records the server builds, or a secondary zone, whose records come from its primaries, or the local root, a copy of the root zone (`zone-kind`, with the `rule` `kind`), which no key keeps"),
        (status = 413, body = RecordProblem, content_type = "application/problem+json", description = "More than 1,000 lines and items of all seven lists (`too-many-lines`)"),
        (status = 415, body = RecordProblem, content_type = "application/problem+json", description = "The body is not sent as `application/json` (`wrong-content-type`)"),
        (status = 422, body = RecordRefusal, content_type = "application/problem+json", description = "A rule refuses the change, which `rule` names, with the line where one caused it: of the request alone (`named-twice`, `two-lifetimes`, `soa`, `aname`, `signer-type`, `replaces-itself`, `comment-form`, `expiry-time`), kept nowhere, or of the zone (`kind`, `outside-zone`, `turned-off`, `absent`, `two-lifetimes`, `lifetime-differs`, `replaces-record`, `cname-beside-data`, `data-at-cname`, `last-apex-ns`, `apex-ns-expiry`, `expiry-off`, `expiry-time`, `broken`, `change-too-large`, `too-large`, `cross-file`), kept under the key. Or the key names other lines (`key-reused`), with the first answer in `first`"),
        (status = 429, body = RecordProblem, content_type = "application/problem+json", description = "A quota of changes in 24 hours is full (`over-quota`). `Retry-After` says when its oldest change leaves the window", headers(("retry-after" = u64, description = "The seconds until the quota has room"))),
        (status = 500, body = RecordProblem, content_type = "application/problem+json", description = "The change did not land, or its outcome is not known: `not-in-journal`, `unknown`, `append-refused` and `unreplayable`, kept under the key. Or a defect of this server, kept nowhere: `row-unread`, `key-collision`, `start-refused` or `internal`"),
        (status = 503, body = RecordProblem, content_type = "application/problem+json", description = "The change cannot go in now, and nothing is kept: an earlier change has not settled (`unsettled`, with its `command`), a change under this key waits for a start (`recovery-owed`), the audit is full (`audit-full`), too many changes wait or are being read (`too-many-changes`), the change waited 20 seconds for its turn (`out-of-time`), the change did not settle in the write timeout (`still-writing`), no command id was free (`ids-taken`), the server is stopping (`stopping`), or the zone or the server cannot take it now (`unavailable`). Send it again with the same key", headers(("retry-after" = u64, description = "The seconds to wait, where the server knows them"))),
    ),
)]
pub async fn change(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> Response {
    // Each task that holds the body, or the submission made of it, keeps its charge until it ends,
    // also past the answer.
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
    let id = match crate::zones::zone_for(&state, &caller, path, Needs::Zone(Level::Modify)) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    #[cfg(test)]
    let panics = READ_PANICS.with(std::cell::Cell::take);
    #[cfg(test)]
    let stall = Stall::of(Stage::Read);
    let read = {
        let (id, headers, caller) = (id.clone(), headers.clone(), caller.clone());
        let keep = charge.clone();
        move || {
            let _keep = keep;
            #[cfg(test)]
            assert!(!panics, "a reading that panics");
            #[cfg(test)]
            if let Some(stall) = stall {
                stall.wait();
            }
            request::read(id, &headers, &body, &caller)
        }
    };
    let submission = match read_on_a_place(&READS, deadline, &id, read).await {
        Ok(submission) => Arc::new(submission),
        Err(answer) => return answer,
    };
    // A settled repeat answers before it takes a place among the writers.
    if let Some(answer) = settled(&state, &submission, charge.clone(), deadline).await {
        return answered(&state, &caller, answer, &id);
    }
    if let Err(answer) = crate::zone_kind::record_refused(&state, &caller, &id) {
        return answer;
    }
    submitted(&state, &caller, &id, submission, charge, deadline).await
}

/// The response of `answer`, with a line in the log where `caller` lacked a right.
fn answered(
    state: &ApiState,
    caller: &auth::Caller,
    answer: RecordChangeAnswer,
    id: &zone::ZoneId,
) -> Response {
    if let RecordChangeAnswer::NotAllowed { missing } = &answer {
        caller.lacked(state, missing);
        // The zone can have another name since the first question.
        if let Err(refused) = caller.zone(state, id, Needs::Zone(Level::Modify)) {
            return refused.into_response();
        }
    }
    answer::response_of(answer, id, caller.views_every_file())
}

/// The steps of a change of records after its reading and its settled lookup, which the merge of a
/// file shares: the place among the writers, and `submit_record_change` on a blocking thread by
/// `deadline`. The thread keeps `keep`, the charge of the body, until it ends, also past a `503
/// still-writing`.
async fn submitted(
    state: &ApiState,
    caller: &auth::Caller,
    id: &zone::ZoneId,
    submission: Arc<RecordSubmission>,
    keep: Option<Arc<Charge>>,
    deadline: tokio::time::Instant,
) -> Response {
    // Where the reading and the lookup took the whole deadline, the change takes no place and
    // starts nothing, so nothing of it is recorded, and it is safe to send again.
    if tokio::time::Instant::now() >= deadline {
        return crate::routes::out_of_time().into_response();
    }
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        // Every place is taken: the second lookup, and then 503.
        return match settled(state, &submission, keep, deadline).await {
            Some(answer) => answered(state, caller, answer, id),
            None => crate::routes::too_many_changes().into_response(),
        };
    };
    #[cfg(test)]
    ADMITTED.with(|admitted| admitted.set(admitted.get() + 1));
    let wanted = Arc::new(AtomicBool::new(true));
    let _wanted = Wanted(Arc::clone(&wanted));
    let config = Arc::clone(&state.config);
    let sent = Arc::clone(&submission);
    let working = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        let still = || still_wanted(&wanted, deadline);
        let seconds_now = || tadoru_core::UnixSeconds::new(now_seconds());
        config
            .zones()
            .submit_record_change(&sent, &seconds_now, &still, &seconds_now)
    });
    match tokio::time::timeout_at(deadline, working).await {
        Ok(Ok(RecordChangeOutcome::Answered(answer))) => answered(state, caller, answer, id),
        Ok(Ok(RecordChangeOutcome::Abandoned)) => crate::routes::out_of_time().into_response(),
        Ok(Err(error)) => {
            tracing::error!(zone = %id, error = %crate::problem::ended(&error), "a change of records stopped inside the server");
            RecordProblem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The change could not be applied",
                PANICKED,
            )
            .with_rule()
            .into_response()
        }
        Err(_) => still_writing().into_response(),
    }
}

/// A problem of the record route that no row keeps (RFC 9457): a refusal of the request alone,
/// and an answer that says "send it again". It has the members of a problem that a row keeps, so
/// a client reads one shape for every refusal of the route: the rule where the problem is a rule of
/// the route, the command where the answer names one, and the line where one line caused it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RecordProblem {
    /// A stable identifier for the kind of failure, as a relative reference.
    #[serde(rename = "type")]
    pub kind: String,
    /// The same sentence for every failure of this kind.
    pub title: String,
    /// The HTTP status.
    pub status: u16,
    /// What went wrong with this request, cut at the last character boundary at or before octet
    /// 1,024.
    pub detail: String,
    /// The rule that the request breaks, where the problem is a rule of the route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The command that the answer names, such as the change that a zone owes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The list of the line that caused the problem: `add`, `remove`, `turn_off`, `turn_on`,
    /// `set_ttl`, `replace` or `notes`, or `file` for a line of the zone file of a merge.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub list: Option<RecordList>,
    /// The index of that line in its list, in the order sent. Absent for `file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// For `file`: the line of the file, from 1, where the record that caused the problem starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The line, cut at the last character boundary at or before octet 200.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// The seconds of `Retry-After`, a header and no member.
    #[serde(skip)]
    pub retry_after: Option<u64>,
}

/// The most octets of the `detail` of a [`RecordProblem`]. A detail can quote the request, as the
/// error of the JSON reader quotes a string of the wrong type, and an answer stays small whatever
/// the body held.
const DETAIL_OCTETS: usize = 1024;

impl RecordProblem {
    /// The `403` `not-permitted` of a change that the caller has no right to make, in the words of the
    /// write path, which name no zone. No key keeps it.
    pub(crate) fn not_permitted(refused: &config::CommandError) -> Self {
        let problem = crate::problem::Problem::withheld(refused);
        let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::FORBIDDEN);
        let kind = problem.kind.trim_start_matches("/problems/").to_owned();
        Self::new(status, &kind, &problem.title, problem.detail)
    }

    /// A problem of `status`, with the type of `token`, its `title` and the `detail` of this one,
    /// cut at the last character boundary at or before octet [`DETAIL_OCTETS`].
    pub fn new(status: StatusCode, token: &str, title: &str, detail: impl Into<String>) -> Self {
        let mut detail = detail.into();
        detail.truncate(detail.floor_char_boundary(DETAIL_OCTETS));
        Self {
            kind: format!("/problems/{token}"),
            title: title.to_owned(),
            status: status.as_u16(),
            detail,
            rule: None,
            command: None,
            list: None,
            index: None,
            line: None,
            excerpt: None,
            retry_after: None,
        }
    }

    /// A path or a header that the route cannot read: `400` `bad-request`.
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "The request cannot be read",
            detail,
        )
    }

    /// A body that the route cannot use: `400` `unreadable-body`.
    pub fn unreadable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "unreadable-body",
            "The body is not one this route can use",
            detail,
        )
    }

    /// This problem, with its type token as its rule.
    pub fn with_rule(self) -> Self {
        let rule = self.kind.trim_start_matches("/problems/").to_owned();
        Self {
            rule: Some(rule),
            ..self
        }
    }

    /// This problem, caused by line `index` of `list`, whose text was `excerpt`.
    pub fn with_line(self, list: zone::EditList, index: usize, excerpt: String) -> Self {
        Self {
            list: Some(RecordList::of(list)),
            index: Some(index),
            excerpt: Some(excerpt),
            ..self
        }
    }

    /// This problem, caused by line `line` of the zone file of a merge, from 1, whose text was
    /// `excerpt`.
    pub fn in_file(self, line: usize, excerpt: String) -> Self {
        Self {
            list: Some(RecordList::File),
            line: Some(line),
            excerpt: Some(excerpt),
            ..self
        }
    }
}

impl IntoResponse for RecordProblem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let retry_after = self.retry_after;
        let body = serde_json::to_string(&self).unwrap_or_else(|_| {
            // Strings and numbers alone, so this does not fail; `expect` is denied outside tests.
            String::from(r#"{"type":"/problems/internal","title":"Internal error","status":500}"#)
        });
        let mut answer = (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response();
        if let Some(seconds) = retry_after {
            answer
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        answer
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
