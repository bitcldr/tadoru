//! The routes of `/api/blocking/sources`: what each source of the blocklists is doing, a read now,
//! and the accept of a body that a gate refused.

use std::sync::Arc;

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::Section;

use super::{AttemptState, SourceAction, SourceReportState, now_seconds};
use crate::problem::Problem;
use crate::{ApiState, auth};

/// One blocklist source, as an operator reads it.
///
/// Three groups, because the fields answer three different questions and a flat row made them look
/// like one. What is serving, what the last pass did, and when the next one is. A row that mixed
/// them said "224,572 rules" beside "the publisher declares 480 minutes" for two different bodies.
//
// The line above this one used to end "Found by review", and `docs/server/api.md` printed it. A page
// for whoever runs the server carries the reason and not where the reason came from.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SourceReport {
    /// The id the configuration gave it, which is the `block_list` column of a blocked query's row.
    pub id: String,
    /// Where it reads from now: the URL, or the path inside the config root.
    pub origin: String,
    /// What its rules do: `block` blocks their names, and `allow` answers them normally whatever
    /// a block rule says. `serving.rules` counts the rules of this action.
    pub action: SourceAction,
    /// Whether it reads `blocklists/<id>.txt`, the place where an upload writes the list of the
    /// source `<id>`. So it is true for a source written by hand at that place too, and the upload
    /// of a new version and the delete of the list are for such a source alone.
    pub uploaded: bool,
    /// What this source is serving: `ok`, `refused` or `empty`.
    ///
    /// `ok` means a set of its rules is answering queries. `refused` means it is serving nothing and
    /// a gate refused the body it read, which is the case an operator can decide about. `empty` is
    /// every other way of serving nothing: a source nothing has read yet, one whose host did not
    /// answer, and one whose body this build could not read. `last_attempt` says which.
    pub state: SourceReportState,
    /// What is answering queries for this source, where anything is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serving: Option<Serving>,
    /// What the last pass over it did, where one has run under the settings it names now.
    ///
    /// Absent for a source somebody just added and for one whose settings just changed: the pass
    /// this server remembers was about the list as it used to be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<LastAttempt>,
    /// How often this source is read, in minutes.
    ///
    /// The interval the last pass decided on, which is the source's own number, or the file's
    /// shortened by what the publisher declares. Not the time left before the next read, which
    /// `next_at` gives, and not the half minute a source that did not answer is tried again on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_minutes: Option<u32>,
    /// When the timer reads this source next, in seconds since the epoch. An estimate.
    ///
    /// The interval, a tenth longer at most by the jitter, or the half minute after a host that did
    /// not answer. Absent until the timer first reads the source after a start, while the source is
    /// due now, and at once after a change of its address, its list file, its compile settings or
    /// the limits of its gate. A change of `refresh_hours` or `min_refresh_minutes` leaves it, and
    /// the new interval counts from the read after it. A refresh that somebody asks for does not
    /// move it. It is the clock of this server when the answer is made, plus the time left before
    /// the read, so it follows a step of the clock and is never in the past while the read is
    /// ahead.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub next_at: Option<UnixSeconds>,
}

/// The set of one source that is answering queries.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Serving {
    /// Rules of the action of the source in it: block rules for a block source, and allow rules
    /// for an allow source.
    pub rules: u32,
    /// What it costs to hold, in bytes.
    ///
    /// The sum over the sources is what an operator on a small machine reads before adding another
    /// list.
    pub bytes: usize,
    /// When the body it was compiled from arrived, in seconds since the epoch.
    ///
    /// The body's own age. An origin that answers "your copy is current" for a year is checked every
    /// hour and its body is a year old, so this and `last_attempt.succeeded_at` are two numbers.
    ///
    /// Absent where this server cannot say which body is serving, which is a restart after a pass
    /// whose write to disk failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub fetched_at: Option<UnixSeconds>,
    /// What the reader made of that body.
    pub counts: SourceCounts,
}

/// What the last pass over one source did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LastAttempt {
    /// What it ended as: `read`, `unchanged`, `recompiled`, `refused`, `unreachable` or `failed`.
    pub state: AttemptState,
    /// When that pass ran, in seconds since the epoch. A recompile of the stored body is a pass, and
    /// nothing was asked of the source in it.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// When the source itself last answered, in seconds since the epoch.
    ///
    /// A 304 counts, because the origin answered. A recompile of the stored body does not: nothing
    /// was asked of the source, and counting it would report a host that has been down for a week as
    /// fresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub succeeded_at: Option<UnixSeconds>,
    /// Why that pass kept nothing, where it kept nothing. A gate's own numbers, or what could not be
    /// reached. What could not be reached is the text, with addresses and ports, for an admin and for
    /// the server's own uid or root on the socket with no credential. Every other role reads the
    /// words of `unreached`, which name no address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Why that pass reached no body, by kind, for a viewer too: `inside` (an address inside this
    /// network, which a source reaches only with `private = true`), `redirected_inside`, `forbidden`
    /// (an address no source reaches), `unresolved`, `unconnected`, `proxy`, `status`, `redirects`,
    /// `answer`, `file` or `defect`. Absent where the pass kept a body, where a gate refused it, and
    /// for a record of a build before the kinds. The set of words is closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreached: Option<UnreachedKind>,
    /// The body that pass refused, hashed, where this server read the whole of it.
    ///
    /// What `POST /api/blocking/sources/{id}/accept` names. A read that stopped at the size limit has
    /// none, because half a body has no checksum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// Another source that held the same body in that pass.
    ///
    /// One list under two names counts its names twice in every report. It is what that pass saw
    /// rather than a statement about now: two sources read in different passes are not compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_body_as: Option<String>,
    /// The expiry the publisher declared in the body that pass read, in minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_expiry: Option<u32>,
    /// Whether the content that pass made current also reached the disk.
    ///
    /// False is a full disk or a permission: the set is serving and a restart will not have it.
    #[serde(skip_serializing_if = "is_true")]
    pub stored: bool,
}

/// Whether to leave the ordinary case out of the answer.
fn is_true(value: &bool) -> bool {
    *value
}

/// What the reader made of one body.
///
/// The same six numbers the log line for that source carries, so a report and a log line say the
/// same thing. `rules` is beside them in `serving`, because it is the count after the repeats are
/// dropped rather than something the reader counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SourceCounts {
    /// Lines in the body, which is what `wc -l` says.
    pub lines: u32,
    /// Lines the reader was meant to make a rule of.
    pub candidates: u32,
    /// Lines whose name was already there.
    pub duplicates: u32,
    /// Comments, blank lines and real hosts mappings.
    pub ignored: u32,
    /// Lines in a syntax this build does not read.
    pub unsupported: u32,
    /// Lines that look like a rule and hold no usable name.
    pub invalid: u32,
    /// Rules a `$badfilter` line in the same list took out.
    pub cancelled: u32,
    /// Cancellations that matched no rule in this list.
    pub cancels_unmatched: u32,
    /// Which shapes the unsupported lines were.
    pub unread: UnreadCounts,
}

/// How many lines of each shape a body held that this build does not read.
///
/// One number called `unsupported` cannot answer "nine modifier rules and 22 regular expressions",
/// and those are two different lists: the first is a DNS list with a few rules this build skips, and
/// the second wants patterns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UnreadCounts {
    /// Rules carrying a modifier this build does not read, such as `$important` or `$dnstype`.
    pub modifier: u32,
    /// Regular expressions.
    pub regex: u32,
    /// Patterns with a wildcard in them.
    pub wildcard: u32,
    /// Patterns that start with a dot, which mean the names under a name and not the name.
    pub leading_dot: u32,
    /// Rules about an element on a page, which a name lookup cannot honor.
    pub cosmetic: u32,
    /// Rules about a URL: a path, a scheme or a port. The same.
    pub url: u32,
    /// Shapes this build has no name for, which includes the dnsmasq form.
    pub other: u32,
}

impl SourceCounts {
    /// What the reader counted in a published body, as the report of a source gives it.
    pub(crate) fn of(counts: &blocklist::Counts) -> Self {
        Self {
            lines: counts.lines,
            candidates: counts.candidates,
            duplicates: counts.duplicates,
            ignored: counts.ignored,
            unsupported: counts.unsupported,
            invalid: counts.invalid,
            cancelled: counts.cancelled,
            cancels_unmatched: counts.cancels_unmatched,
            unread: UnreadCounts::of(&counts.unread),
        }
    }
}

impl UnreadCounts {
    /// The shapes that the reader did not read, as an answer gives them: the report of a source and
    /// the refusal of an upload.
    pub(crate) fn of(unread: &blocklist::UnreadCounts) -> Self {
        Self {
            modifier: unread.modifier,
            regex: unread.regex,
            wildcard: unread.wildcard,
            leading_dot: unread.leading_dot,
            cosmetic: unread.cosmetic,
            url: unread.url,
            other: unread.other,
        }
    }
}

/// What every blocklist source is doing.
///
/// The answer to "why is this list not blocking", in one read. It comes from the two pointers the
/// refresh task publishes and the running configuration, so the report itself reads no file: the
/// credential a caller sends is read from the accounts the same as on every other route.
#[utoipa::path(
    get,
    path = "/api/blocking/sources",
    tag = "blocking",
    responses(
        (status = 200, body = Vec<SourceReport>, description = "Every source the configuration names", example = json!([{"id": "hagezi-pro", "origin": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "action": "block", "uploaded": false, "state": "ok", "interval_minutes": 480, "next_at": 1789166216, "serving": {"rules": 224572, "bytes": 5187248, "fetched_at": 1789137416, "counts": {"lines": 224585, "candidates": 224572, "duplicates": 0, "ignored": 13, "unsupported": 0, "invalid": 0}}, "last_attempt": {"state": "read", "at": 1789137416, "succeeded_at": 1789137416, "declared_expiry": 480}}])),
        (status = 401, body = Problem, description = "No credentials, or credentials this server does not accept"),
        (status = 503, body = Problem, description = "Nothing keeps the lists current, so there is nothing to report"),
    ),
)]
pub(super) async fn blocking_sources(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    let sees = match auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::view(Section::Blocking),
        now_seconds,
    )
    .await
    {
        Ok(caller) => Sees::of(&caller),
        Err(problem) => return problem.into_response(),
    };
    let running = match state.blocking.as_ref() {
        // A task that ended is not a task that was never wired. Both leave this answer with nothing
        // true to say, and a 200 with numbers nobody is keeping current is the worse of the two.
        // Found by review.
        Some(blocking) if blocking.refreshing() => blocking,
        _ => {
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "blocking-not-running",
                "nothing keeps the blocklists current",
                "no task is fetching the sources, so what this would report is not being kept up to \
                 date",
            )
            .into_response();
        }
    };

    let snapshot = state.live.snapshot();
    let held = running.held.load();
    let records = running.records.load();
    let next = running.next_reads();
    let reports: Vec<SourceReport> = snapshot
        .blocking
        .sources()
        .iter()
        .map(|source| {
            let next_at = next.next_at(source, &snapshot.blocking);
            report_of(source, &held, &records, next_at, sees)
        })
        .collect();
    drop(records);
    drop(held);
    drop(snapshot);

    // No entity tag: the reports move with each pass and with no new revision, and a strong tag
    // says that the bytes stay the same. A tag carried the revision here before.
    Json(reports).into_response()
}

/// One source's row, from what is serving, what the last pass did, and `next_at`, the next read
/// that the caller took from `NextReads::next_at` under the same snapshot as `source`.
///
/// Every route that answers a row uses this, so a refresh and the list cannot drift about what a
/// field means.
pub(crate) fn report_of(
    source: &settings::blocking::Source,
    held: &blocklist::Sources,
    records: &blocklist::record::Records,
    next_at: Option<tadoru_core::UnixSeconds>,
    sees: Sees,
) -> SourceReport {
    let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
    let serving = held.get(&key);
    // A record about this source as it is configured now. The fingerprint covers the settings the
    // compiled bytes depend on, and the origin covers the address, which the fingerprint leaves out
    // on purpose. A record from before either changed is a record about another list. Found by review.
    let origin = match source.origin() {
        settings::blocking::Origin::Url(url) => url.clone(),
        settings::blocking::Origin::Path(path) => path.display().to_string(),
    };
    let last = records.get(source.id()).filter(|attempt| {
        attempt.inputs == Some(source.inputs()) && attempt.origin.as_ref() == Some(&origin)
    });
    let state = match (serving.is_some(), last.map(|attempt| attempt.state)) {
        (true, _) => SourceReportState::Ok,
        // A gate refused the body, which is the one an operator can look at and accept. A host that
        // did not answer is not a refusal: nothing was read to refuse.
        (false, Some(blocklist::record::State::Refused)) => SourceReportState::Refused,
        (false, _) => SourceReportState::Empty,
    };
    SourceReport {
        id: String::from(source.id().as_str()),
        origin,
        action: SourceAction::from(source.action()),
        uploaded: source.list_path() == Some(crate::list_upload::identity::place_of(source.id())),
        state,
        serving: serving.map(|compiled| Serving {
            rules: u32::try_from(compiled.rules.rules_of(source.action())).unwrap_or(u32::MAX),
            bytes: compiled.rules.bytes(),
            fetched_at: last
                .and_then(|attempt| attempt.content_at)
                .map(UnixSeconds::new),
            counts: SourceCounts::of(&compiled.counts),
        }),
        last_attempt: last.map(|attempt| last_attempt_of(attempt, sees)),
        interval_minutes: last.and_then(|attempt| attempt.interval_minutes),
        next_at,
    }
}

/// The row of one record, for the list of the sources and for the answer of a refresh of every
/// source, so the two cannot drift about what a field means.
pub(crate) fn last_attempt_of(attempt: &blocklist::record::Attempt, sees: Sees) -> LastAttempt {
    LastAttempt {
        state: AttemptState::from(attempt.state),
        at: UnixSeconds::new(attempt.checked_at),
        succeeded_at: attempt.succeeded_at.map(UnixSeconds::new),
        problem: problem_of(attempt, sees),
        unreached: attempt.unreached.map(UnreachedKind::from),
        refused: attempt.refused.map(|body| body.to_string()),
        same_body_as: attempt
            .duplicate_of
            .as_ref()
            .map(|id| String::from(id.as_str())),
        declared_expiry: attempt.declared_expiry,
        stored: attempt.stored,
    }
}

/// What a caller reads of why a pass kept nothing.
///
/// The text of a failure can name addresses, hosts and ports of the house, so a role below admin
/// reads the words of its kind instead ([`blocklist::record::Unreached::coarse`]). The view comes
/// from the caller that the request proved: an admin by a token or a session, or a caller on the
/// socket who sent no credential and whom the kernel names as the server's own uid or root. A
/// credential sent on the socket is judged by its own role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sees {
    /// The text, with its addresses.
    Full,
    /// The words of the kind alone.
    Coarse,
}

impl Sees {
    /// The view of `caller`.
    pub(crate) fn of(caller: &auth::Caller) -> Self {
        match caller.administers() || caller.how == auth::How::Local {
            true => Self::Full,
            false => Self::Coarse,
        }
    }
}

/// Why `attempt` kept nothing, as `sees` reads it: the numbers of a gate for every caller, and the
/// text of a failure to reach the source for a full view alone, else the words of its kind, or the
/// words of a record that names none.
pub(super) fn problem_of(attempt: &blocklist::record::Attempt, sees: Sees) -> Option<String> {
    if let Some(refusal) = &attempt.problem {
        return Some(refusal.to_string());
    }
    let text = attempt.unreachable.as_ref()?;
    Some(match sees {
        Sees::Full => text.clone(),
        Sees::Coarse => String::from(
            attempt
                .unreached
                .map_or(blocklist::record::Unreached::FALLBACK, |kind| kind.coarse()),
        ),
    })
}

/// Why a pass reached no body, by kind, as `LastAttempt.unreached` gives it.
///
/// The set is closed: these 11 words and no other. A record of a build before the kinds gives no
/// `unreached` at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnreachedKind {
    Inside,
    RedirectedInside,
    Forbidden,
    Unresolved,
    Unconnected,
    Proxy,
    Status,
    Redirects,
    Answer,
    File,
    Defect,
}

impl From<blocklist::record::Unreached> for UnreachedKind {
    fn from(kind: blocklist::record::Unreached) -> Self {
        use blocklist::record::Unreached;
        match kind {
            Unreached::Inside => Self::Inside,
            Unreached::RedirectedInside => Self::RedirectedInside,
            Unreached::Forbidden => Self::Forbidden,
            Unreached::Unresolved => Self::Unresolved,
            Unreached::Unconnected => Self::Unconnected,
            Unreached::Proxy => Self::Proxy,
            Unreached::Status => Self::Status,
            Unreached::Redirects => Self::Redirects,
            Unreached::Answer => Self::Answer,
            Unreached::File => Self::File,
            Unreached::Defect => Self::Defect,
        }
    }
}

/// Read one source now, whatever its interval says.
///
/// One pass at a time, so a refresh asked for while a sweep runs is refused rather than queued: a
/// caller who waited would hold this request open for as long as a sweep takes, and the pass that is
/// running is doing what they asked.
///
/// The answer is the row this source has afterwards, which is the same shape `GET
/// /api/blocking/sources` gives. A caller that asked for a refresh wants to know what it did.
#[utoipa::path(
    post,
    path = "/api/blocking/sources/{id}/refresh",
    tag = "blocking",
    params(("id" = String, Path, description = "The id the configuration gave the source")),
    responses(
        (status = 200, body = SourceReport, description = "The pass ran, and this is the source afterwards"),
        (status = 202, body = Problem, description = "The pass is taking longer than this request waits, and carries on"),
        (status = 401, body = Problem, description = "No credentials, or credentials this server does not accept"),
        (status = 403, body = Problem, description = "An account that is not allowed to do this"),
        (status = 404, body = Problem, description = "The running configuration names no such source"),
        (status = 409, body = Problem, description = "A pass is already running, or the configuration moved while it ran"),
        (status = 500, body = Problem, description = "The pass ended without an answer"),
        (status = 503, body = Problem, description = "Nothing keeps the lists current, so there is nothing to refresh"),
    ),
)]
pub(super) async fn refresh_blocklist_source(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    pass_over_one(state, id, headers, local, client, Asked::Refresh).await
}

/// The body an operator accepted, named by its checksum.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Accepting {
    /// The checksum the record shows for the refused body, as 64 hexadecimal characters.
    ///
    /// Required rather than convenient. It names one body rather than "whatever arrives next", so an
    /// accept cannot become a habit that turns the gate off, and a sweep that refused a different
    /// body in the meantime is a refusal rather than a body nobody looked at.
    pub checksum: String,
}

/// Serve the body a gate refused, because an operator looked at it and decided.
///
/// The body is the one the record named, by its checksum. A publisher who changed their file between
/// the operator reading that number and this fetch gets the ordinary gates instead: what was accepted
/// was that body and not that address (`blocklist::gate::Refusal::Changed`).
///
/// The four gates about content are not asked again, because the operator answered them. The two
/// about bytes stay: they are what this machine can hold and read back.
#[utoipa::path(
    post,
    path = "/api/blocking/sources/{id}/accept",
    tag = "blocking",
    params(("id" = String, Path, description = "The id the configuration gave the source")),
    request_body(content = Accepting, description = "The checksum of the body to accept"),
    responses(
        (status = 200, body = SourceReport, description = "The pass ran, and this is the source afterwards"),
        (status = 202, body = Problem, description = "The pass is taking longer than this request waits, and carries on"),
        (status = 400, body = Problem, description = "No checksum, or text that is not one"),
        (status = 401, body = Problem, description = "No credentials, or credentials this server does not accept"),
        (status = 403, body = Problem, description = "An account that is not allowed to do this"),
        (status = 404, body = Problem, description = "The running configuration names no such source"),
        (status = 409, body = Problem, description = "A pass is running, nothing was refused, the refused body is another one, or the configuration moved"),
        (status = 500, body = Problem, description = "The pass ended without an answer"),
        (status = 503, body = Problem, description = "Nothing keeps the lists current, so there is nothing to accept"),
    ),
)]
pub(super) async fn accept_blocklist_source(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    pass_over_one(
        state,
        id,
        headers.clone(),
        local,
        client,
        Asked::Accept(headers, body),
    )
    .await
}

/// Which of the two routes is asking, and what it carries.
///
/// The body travels unread, because the credential is what decides first: a caller with no rights
/// gets one answer about their rights rather than one about their JSON. Found by review of a version
/// that read the body first.
enum Asked {
    /// Read the source now.
    Refresh,
    /// Accept the body the bytes name, once the caller is allowed to.
    ///
    /// The bytes rather than a parsed body, because the framework's own refusal for a body it cannot
    /// read arrives before any handler and says nothing about credentials. A route that needs one
    /// answers about that first (`crate::problem::json_of`). Found by review.
    Accept(HeaderMap, axum::body::Bytes),
}

/// One pass over one source, for either of the two routes above.
///
/// They differ in one argument, so they are one function with a flag rather than two copies of the
/// same refusals.
async fn pass_over_one(
    state: ApiState,
    id: String,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    asked: Asked,
) -> axum::response::Response {
    // A change rather than a read: it fetches, it publishes, and it writes a record. So the role has
    // to be one that may write, and the kernel's word on the socket counts for that here.
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Blocking),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(named) = blocklist::SourceId::new(&id) else {
        return Problem::not_found(format!("{id} is not an id a source can have")).into_response();
    };
    // And then the body, for an accept. It names one body by the checksum the record shows.
    let accept = match asked {
        Asked::Refresh => None,
        Asked::Accept(headers, body) => {
            if body.is_empty() {
                return Problem::new(
                    StatusCode::BAD_REQUEST,
                    "checksum-needed",
                    "an accept names the body it accepts",
                    "send {\"checksum\": \"...\"} with the checksum the record shows for the \
                     refused body",
                )
                .into_response();
            }
            let accepting: Accepting = match crate::problem::json_of(&headers, &body) {
                Ok(accepting) => accepting,
                Err(problem) => return problem.into_response(),
            };
            let Some(checksum) = blocklist::Checksum::parse(&accepting.checksum) else {
                return Problem::new(
                    StatusCode::BAD_REQUEST,
                    "checksum-needed",
                    "that is not a checksum this server wrote",
                    "a checksum is 64 hexadecimal characters, as the record shows it",
                )
                .into_response();
            };
            Some(checksum)
        }
    };
    let running = match (
        state.blocking.as_ref(),
        state
            .blocking
            .as_ref()
            .and_then(|blocking| blocking.refresher.as_ref()),
    ) {
        (Some(blocking), Some(refresher)) if blocking.refreshing() => (blocking, refresher),
        _ => {
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "blocking-not-running",
                "nothing keeps the blocklists current",
                "no task is fetching the sources, so a refresh here would be the only one that ever \
                 ran",
            )
            .into_response();
        }
    };
    let (blocking, refresher) = running;
    // Before the row, so a caller cannot fill the audit with names that no list has.
    let unknown = || {
        Problem::not_found(format!(
            "the running configuration names no source called {id}"
        ))
        .into_response()
    };
    if !state
        .live
        .snapshot()
        .blocking
        .sources()
        .iter()
        .any(|source| *source.id() == named)
    {
        return unknown();
    }
    let what = accept.map_or_else(
        || What::RefreshList(named.clone()),
        |checksum| {
            // Only a checksum that the record of the source shows goes into the row.
            let records = blocking.records.load();
            let shown = records
                .get(&named)
                .and_then(|attempt| attempt.refused)
                .filter(|refused| *refused == checksum);
            What::AcceptList(named.clone(), shown)
        },
    );
    let begun = match acts::begin(&state, &caller.acting, what).await {
        Ok(begun) => begun,
        Err(problem) => return problem.into_response(),
    };

    // Who asked, in the log. An accept publishes a body no gate approved, so the line that says it
    // happened says who wanted it, as its row in the audit does.
    match &accept {
        Some(body) => tracing::info!(
            target: "api::routes",
            actor = caller.id.as_str(),
            source = named.as_str(),
            checksum = %body,
            "an operator accepted a blocklist body a gate refused"
        ),
        None => tracing::info!(
            target: "api::routes",
            actor = caller.id.as_str(),
            source = named.as_str(),
            "an operator asked for a blocklist source to be read now"
        ),
    }

    // Bounded, because a fetch may take a minute and this request may not: the layer above answers
    // its own 503 with an empty body at thirty seconds, and an operator reading that learns nothing.
    // Past the bound the pass carries on in its own task and the answer says so. Found by review.
    // The task of the act ends its row, also after the bound.
    let judge = match accept {
        Some(_) => accept_ended,
        None => refresh_ended,
    };
    let pass = begun.run(
        {
            let refresher = Arc::clone(refresher);
            let named = named.clone();
            async move { refresher.one(&named, accept).await }
        },
        judge,
    );
    let Ok(ran) = tokio::time::timeout(crate::WRITE_TIMEOUT, pass).await else {
        return Problem::new(
            StatusCode::ACCEPTED,
            "pass-running",
            "the pass is still running",
            format!(
                "the pass over {id} is taking longer than this request waits. It carries on, and \
                 GET /api/blocking/sources says what it did."
            ),
        )
        .into_response();
    };
    match ran.unwrap_or(blocklist_sources::Refreshed::Failed) {
        blocklist_sources::Refreshed::Ran(_) => {}
        blocklist_sources::Refreshed::Unknown => return unknown(),
        blocklist_sources::Refreshed::Busy => {
            return Problem::new(
                StatusCode::CONFLICT,
                "pass-running",
                "a pass over the sources is running",
                "one pass runs at a time. The one running may not be reading this source, so ask \
                 again when it is done.",
            )
            .into_response();
        }
        blocklist_sources::Refreshed::NothingRefused => {
            // The source is there and its state is wrong for this, which is a conflict rather than a
            // missing thing. Found by review.
            return Problem::new(
                StatusCode::CONFLICT,
                "nothing-refused",
                "nothing was refused for that source",
                format!("{id} is serving what it read, so there is no refused body to accept"),
            )
            .into_response();
        }
        blocklist_sources::Refreshed::NotThatBody { refused } => {
            return Problem::new(
                StatusCode::CONFLICT,
                "another-body",
                "that is not the body this source has refused",
                format!(
                    "the body refused for {id} now is {refused}. Read the source again and accept \
                     that one if it is what you meant."
                ),
            )
            .into_response();
        }
        blocklist_sources::Refreshed::Superseded => {
            return Problem::new(
                StatusCode::CONFLICT,
                "revision-moved",
                "the configuration changed while that pass ran",
                format!(
                    "{id} finished under a revision that is over, so nothing was kept for it. The \
                     pass on the timer will read it under the configuration that is running."
                ),
            )
            .into_response();
        }
        blocklist_sources::Refreshed::Failed => {
            return Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "pass-failed",
                "the pass over that source ended without an answer",
                "something inside it panicked, and the log says what. Whether it published the list is \
                 not known. GET /api/blocking/sources shows what the source serves now.",
            )
            .into_response();
        }
    }

    // The row this source has now, which is what the caller asked about. Built from the same reads as
    // the list, so the two answers agree about what a field means.
    let snapshot = state.live.snapshot();
    let Some(source) = snapshot
        .blocking
        .sources()
        .iter()
        .find(|source| source.id() == &named)
    else {
        // The configuration moved while the pass ran. The pass published nothing for that reason, and
        // there is no row to give.
        return Problem::not_found(format!(
            "the running configuration names no source called {id}"
        ))
        .into_response();
    };
    let next_at = blocking.next_reads().next_at(source, &snapshot.blocking);
    let report = report_of(
        source,
        &blocking.held.load(),
        &blocking.records.load(),
        next_at,
        Sees::of(&caller),
    );
    drop(snapshot);
    // No entity tag, as for the list of the sources.
    Json(report).into_response()
}

#[cfg(test)]
#[path = "blocking_sources_tests.rs"]
mod tests;

/// How a refresh of one source ended for the audit. A pass that read the source and kept nothing of
/// it is a pass that ran: the source says what came of it.
fn refresh_ended(ran: &blocklist_sources::Refreshed) -> Ended {
    use blocklist_sources::Refreshed;
    match ran {
        Refreshed::Ran(_) => Ended::Done,
        Refreshed::Unknown => Ended::Failed("unknown-source"),
        Refreshed::Busy => Ended::Failed("pass-running"),
        Refreshed::NothingRefused => Ended::Failed("nothing-refused"),
        Refreshed::NotThatBody { .. } => Ended::Failed("another-body"),
        Refreshed::Superseded => Ended::Failed("revision-moved"),
        // It panicked, and it can have published before that.
        Refreshed::Failed => Ended::Unknown,
    }
}

/// How an accept ended for the audit. It is done where the body is published.
pub(crate) fn accept_ended(ran: &blocklist_sources::Refreshed) -> Ended {
    match ran {
        blocklist_sources::Refreshed::Ran(attempt)
            if attempt.state != blocklist::record::State::Read =>
        {
            Ended::Failed("not-published")
        }
        ran => refresh_ended(ran),
    }
}
