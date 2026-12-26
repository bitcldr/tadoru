//! The merge of a zone file into a zone that exists, `POST /api/zones/{id}/records/import`.
//!
//! A merge is a change of records: the steps of [`super::change`] after the reading, the key and
//! its stored answer, the place among the writers and the journal path of the zone. The reading
//! comes in two parts, each on a blocking thread under the bound of the readings. First the request
//! alone, which names the merge by the text as sent, so a settled row of the key answers whatever
//! the zone is now. Then the file, read against the apex of the zone that the snapshot holds. Under
//! the lock, an apex that moved is a `503`, so the parse stays outside the lock.

use crate::guard::Needs;
use std::sync::Arc;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::Level;

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use config::command::record_answer::title;
use config::command::record_change::{ImportRefused, RecordSubmission};
use config::command::record_submit::RecordChangeAnswer;
use dns_proto::Serial;
use serde::Serialize;

use super::request::{caller_of, key_of, precondition_of, scope_of};
use super::{
    ChangeResult, READS, RecordProblem, RecordRefusal, read_on_a_place, settled, submitted,
};
use crate::guard::Charge;
use crate::routes::now_seconds;
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The query of a merge.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct MergeQuery {
    /// Whether each set that the file names takes the records of the file, so the records that
    /// the zone serves in it and the file does not name leave it: `true` or `false`. Left out, it
    /// is `false`.
    pub replace: Option<bool>,
}

/// What a merge answers where it lands, or where every record of the file was in effect already:
/// the octets that the row of its key keeps, which a repeat of the key gets again.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RecordsImported {
    /// The command of the merge: `records:`, the hex of the key and the hex of a draw.
    pub command: String,
    /// `applied` where the merge changed the zone, and `unchanged` where it was in effect.
    pub result: ChangeResult,
    /// The version of the records after the merge, which the `ETag` carries. Absent only where
    /// the server settled the merge at a start and could not read the configuration it ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The serial of the SOA of the zone after the merge.
    #[serde(with = "settings::serial_number")]
    #[schema(value_type = u32)]
    pub serial: Serial,
    /// The records of the file that the zone did not serve, which the merge added.
    pub added: u32,
    /// The records that the zone served in a set that `replace` names, and that the file does not
    /// hold, which the merge took away.
    pub removed: u32,
    /// The records of the file that the zone served already.
    pub in_effect: u32,
    /// The records of the file that the merge skips: each SOA, because the zone keeps its own,
    /// and each record turned off.
    pub skipped: u32,
}

/// Merge a zone file into the records of a zone that exists.
///
/// The body is the text of a zone file, read as UTF-8 whatever its `Content-Type` says, with the
/// apex of the zone as its origin. Each record of the file is an add, with the lifetime that the
/// file gives it: its own, that of `$TTL`, or the last one stated. A record with no lifetime, no
/// `$TTL` before it and no earlier record that states one is refused. The SOA records of the file and its records turned off are skipped
/// and counted, because the zone keeps its own SOA. The file holds 10,000 records at most, and the
/// change that the merge makes stays within one transaction of the journal. An `$INCLUDE` line is
/// refused, because the file that it names is on the machine that the file came from.
///
/// A record that the zone does not serve takes the comment and the expiry time that the file gives
/// it. Without `replace`, a record that the zone serves keeps its own. With `replace`, each set that
/// the file names ends as the file states it: its records that the file does not hold leave, and
/// each record takes the notes of the file, an absent one cleared.
///
/// The merge goes into the journal of the zone as one transaction, as a change of records does,
/// with its key and its stored answer. Every request needs an `Idempotency-Key`, and the same key
/// with the same file and the same `replace` gets the first answer for 24 hours after it settled.
/// Another file under the key, or a key that a change of records used, is `422` `key-reused`.
/// `If-Match` takes the version of the records, as for a change of records.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/records/import",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        MergeQuery,
        ("idempotency-key" = String, Header, example = "merge-home-1", description = "Names this merge: 1 to 255 octets of visible ASCII, sent the same way each time. A request again with it gets the first answer"),
        ("if-match" = Option<String>, Header, description = "The ETag of `GET /api/zones/{id}/records`, or a list of such tags. The merge goes on only where one of them is the version of the records now"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The text of the zone file, up to 1 MiB, with the apex of the zone as its origin. It is read as UTF-8 text, whatever the `Content-Type` says",
        example = "$TTL 300\nwww IN A 192.0.2.10 ; the web server\nmail IN MX 10 mx.example.com.\n",
    ),
    responses(
        (status = 200, body = RecordsImported, description = "The merge landed, or every record of the file was in effect already. The ETag is the version of the records after it", headers(("etag" = String, description = "The version of the records after the merge, as `GET /api/zones/{id}/records` gives it")), example = json!({"command": "records:5f0c6a8d21e94b7a8c3f1d2e4b6a9c0d:0b1c2d3e4f5061728394a5b6c7d8e9f0", "result": "applied", "version": "9a1b2c3d4e5f60718293a4b5c6d7e8f9", "serial": 2026102002, "added": 2, "removed": 0, "in_effect": 5, "skipped": 1})),
        (status = 400, body = RecordProblem, content_type = "application/problem+json", description = "The id is not the id of a zone, the key, `If-Match` or the query does not read, or `replace` is not `true` or `false` (`bad-request`). Or the body is not UTF-8 (`unreadable-body`)"),
        (status = 403, body = RecordProblem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = RecordProblem, content_type = "application/problem+json", description = "This server holds no zone with this id (`not-held`), kept under the key. An account with rights on some zones alone gets `not-found` for every other id, and no key keeps it"),
        (status = 409, body = RecordProblem, content_type = "application/problem+json", description = "The records moved since the version of `If-Match` (`version-moved`), or the zone is off (`zone-off`), frozen (`zone-frozen`), at its files with nothing that marks its updates (`zone-listed`), or without its journal (`journal-lost`). Each is kept under the key. Or the zone is a catalog zone, whose records the server builds, or a secondary zone, whose records come from its primaries, or the local root, a copy of the root zone (`zone-kind`, with the `rule` `kind`), which no key keeps"),
        (status = 413, body = RecordProblem, content_type = "application/problem+json", description = "The file passes 10,000 records, the skipped ones counted (`too-many-records`), at the line of the record past it. A body past 1 MiB is refused before it is read"),
        (status = 422, body = RecordRefusal, content_type = "application/problem+json", description = "The file is no zone file that a merge takes (`invalid-import`): an `$INCLUDE` line, a line that does not read, a record with no lifetime, or no record at all. Or a rule refuses the merge, which `rule` names, with `list` `file` and the `line` of the record where one caused it: of the file alone (`aname`, `named-twice`, `two-lifetimes`, `replaces-itself`, `comment-form`, `expiry-time`), kept nowhere, or of the zone (`kind`, `outside-zone`, `turned-off`, `lifetime-differs`, `replaces-record`, `cname-beside-data`, `data-at-cname`, `apex-ns-expiry`, `expiry-off`, `expiry-time`, `broken`, `change-too-large`, `too-large`, `cross-file`), kept under the key. Or the key names another request (`key-reused`), with the first answer in `first`"),
        (status = 429, body = RecordProblem, content_type = "application/problem+json", description = "A quota of changes in 24 hours is full (`over-quota`). `Retry-After` says when its oldest change leaves the window", headers(("retry-after" = u64, description = "The seconds until the quota has room"))),
        (status = 500, body = RecordProblem, content_type = "application/problem+json", description = "The merge did not land, or its outcome is not known: `not-in-journal`, `unknown`, `append-refused` and `unreplayable`, kept under the key. Or a defect of this server, kept nowhere: `row-unread`, `key-collision`, `start-refused` or `internal`"),
        (status = 503, body = RecordProblem, content_type = "application/problem+json", description = "The merge cannot go in now, and nothing is kept, as for a change of records. The zone also came, or its apex moved, while the file was read (`unavailable`). Send it again with the same key", headers(("retry-after" = u64, description = "The seconds to wait, where the server knows them"))),
    ),
)]
// axum takes each part of the request that the handler reads as one argument.
#[allow(clippy::too_many_arguments)]
pub async fn merge(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<MergeQuery>, QueryRejection>,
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
    let Ok(Query(asked)) = query else {
        return RecordProblem::bad_request("the query takes `replace`, true or false, once")
            .into_response();
    };
    let replace = asked.replace.unwrap_or(false);
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    #[cfg(test)]
    let stall = super::Stall::of(super::Stage::Read);
    let read = {
        let (id, headers, caller) = (id.clone(), headers.clone(), caller.clone());
        let keep = charge.clone();
        move || {
            let _keep = keep;
            #[cfg(test)]
            if let Some(stall) = stall {
                stall.wait();
            }
            read(id, &headers, body, &caller, replace)
        }
    };
    let unread = match read_on_a_place(&READS, deadline, &id, read).await {
        Ok(submission) => Arc::new(submission),
        Err(answer) => return answer,
    };
    if let Some(answer) = settled(&state, &unread, charge.clone(), deadline).await {
        return super::answered(&state, &caller, answer, &id);
    }
    let view = match crate::zone_kind::record_refused(&state, &caller, &id) {
        Ok(view) => view,
        Err(answer) => return answer,
    };
    // The file, against the apex of the zone in the view that the caller was asked for. A zone that it does not
    // hold leaves the file unread, and the gates answer it under the lock.
    let apex = view.and_then(|view| {
        view.snapshot
            .zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == &id)
            .map(|zone| zone.apex().clone())
    });
    let submission = match apex {
        None => unread,
        Some(apex) => {
            #[cfg(test)]
            PARSES.with(|parses| parses.set(parses.get() + 1));
            let (sent, config, zone) = (Arc::clone(&unread), Arc::clone(&state.config), id.clone());
            let keep = charge.clone();
            #[cfg(test)]
            let stall = super::Stall::of(super::Stage::Parse);
            let parse = move || {
                let _keep = keep;
                #[cfg(test)]
                if let Some(stall) = stall {
                    stall.wait();
                }
                match RecordSubmission::clone(&sent).read_import(apex) {
                    Ok(read) => Ok(Parsed::Read(Box::new(read))),
                    // A refusal of the file depends on the apex now, so the row of the key answers
                    // first: a settled exact retry gets its stored answer, though the lookup before
                    // the parse did not run, as where every place among the lookups is taken. A
                    // ledger that does not answer says to send it again.
                    Err(refused) => match config
                        .zones()
                        .record_answer_now(&sent, UnixSeconds::new(now_seconds()))
                    {
                        Some(answer) => Ok(Parsed::Answered(answer)),
                        None => Err(refusal_of(&zone, refused)),
                    },
                }
            };
            match read_on_a_place(&READS, deadline, &id, parse).await {
                Ok(Parsed::Read(read)) => Arc::from(read),
                Ok(Parsed::Answered(answer)) => {
                    return super::answered(&state, &caller, answer, &id);
                }
                Err(answer) => return answer,
            }
        }
    };
    submitted(&state, &caller, &id, submission, charge, deadline).await
}

/// What the read of the file against the apex gives: the submission with its file read, or the
/// answer of the row of the key where the file is refused.
enum Parsed {
    Read(Box<RecordSubmission>),
    Answered(RecordChangeAnswer),
}

#[cfg(test)]
thread_local! {
    /// How many requests of this thread read their file against an apex, so a test sees that a
    /// settled repeat answers before any parse.
    pub(crate) static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The request of a merge into zone `zone` by `caller`, read alone, in the order of the checks: the
/// key, `If-Match`, and the body as UTF-8. Each refusal records nothing.
fn read(
    zone: zone::ZoneId,
    headers: &HeaderMap,
    body: axum::body::Bytes,
    caller: &auth::Caller,
    replace: bool,
) -> Result<RecordSubmission, RecordProblem> {
    let key = key_of(headers)?;
    let precondition = precondition_of(headers)?;
    let text = String::from_utf8(Vec::from(body)).map_err(|error| {
        RecordProblem::unreadable(format!(
            "a zone file is UTF-8 text, and this is not: {}",
            error.utf8_error()
        ))
    })?;
    let id = caller_of(caller)?;
    Ok(RecordSubmission::import(
        zone,
        id,
        &key,
        (Arc::from(text), replace),
        precondition,
        (
            caller.name.clone(),
            caller.authority(),
            caller.acting.clone(),
        ),
        scope_of(caller),
    ))
}

/// The answer of a refusal of the file alone, which no row keeps: `413` `too-many-records`, `422`
/// `invalid-import`, `aname` or the rule of the change of records, each with the line of the file
/// where it names one. A rule of the change with no token is a defect of this build: a `500` that
/// the log names with zone `zone`.
fn refusal_of(zone: &zone::ZoneId, refused: ImportRefused) -> RecordProblem {
    let error = &refused.error;
    let problem = match error {
        zone::ImportRefusal::TooManyRecords { .. } => RecordProblem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too-many-records",
            "The file holds too many records",
            error.to_string(),
        )
        .with_rule(),
        _ => match error.rule() {
            // The title of `invalid-import` of `PUT /api/zones/{id}/import`, so one type has one
            // title.
            Some("invalid-import") => RecordProblem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-import",
                crate::zone_import::INVALID_IMPORT,
                error.to_string(),
            )
            .with_rule(),
            Some(rule) => RecordProblem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                rule,
                title(rule).unwrap_or("The merge is refused"),
                error.to_string(),
            )
            .with_rule(),
            None => {
                tracing::error!(zone = %zone, %error, "a merge of a file met a rule with no token");
                return RecordProblem::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "The merge could not be read",
                    error.to_string(),
                )
                .with_rule();
            }
        },
    };
    match (error.line(), refused.excerpt) {
        (Some(line), Some(excerpt)) => problem.in_file(line, excerpt),
        _ => problem,
    }
}
