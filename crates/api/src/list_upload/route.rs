//! `PUT /api/blocking/sources/{id}/list`: the upload of a list file.
//!
//! The route takes the text of a list, checks it as the pass reads it, and writes it into the
//! config root as `blocklists/<id>.txt`, with its `[[source]]`, in one revision. It runs the parts
//! of the upload by one deadline that counts from the head of the request, and answers from
//! [`Landed`] alone. A list that holds less of the list before than its source asks for is
//! `409 list-shrinks`, and the same request with `accept` and its checksum lands the file and runs
//! the pass that takes it, pinned to the revision (`Refresher::accept_after`).

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use std::sync::Arc;
use tadoru_core::rights::Section;

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use axum::{Extension, Json};
use blocklist::{Action, SourceId};
use serde::Serialize;
use tadoru_core::Revision;

use super::batch::{Planned, planned};
use super::check::{Continuity, Verdict, check};
use super::identity::{Asked, identity_of};
use super::landing::{Landed, Refusal};
use super::owner::owner_of;
use super::problem::ListProblem;
use super::write::{self, Request};
use crate::guard::{Arrived, Charge};
use crate::problem::Problem;
use crate::routes::{SourceCounts, now_seconds};
use crate::{ApiState, auth};

/// The path of the route, as its row in the guard names it.
pub const PATH: &str = "/api/blocking/sources/{id}/list";

/// The largest body of an upload: the bound of a list file under `blocklists/`.
/// Its row in the guard bounds it, so a body one byte longer is a `413` before the handler.
#[allow(clippy::cast_possible_truncation)]
pub const UPLOAD_BODY: usize = settings::MAX_LIST_FILE_BYTES as usize;

/// What the rules of the list do, as the query names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UploadAction {
    Block,
    Allow,
}

/// The query of an upload.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct UploadQuery {
    /// `block` or `allow`. Left out, a new source blocks its names, and a source that exists keeps
    /// its action.
    pub action: Option<UploadAction>,
    /// The checksum of this list as `list-shrinks` gave it, 64 hexadecimal digits, to land a list
    /// that holds less of the list before than the source asks for, and to run the pass that takes
    /// it. Another checksum is `422 accept-mismatch`.
    pub accept: Option<String>,
}

/// The answer of an upload.
///
/// Three forms. A revision that this request made gives `revision`, `command`, `source`, `created`
/// and `counts`. A keyed repeat gives `revision`, `command` and `source` of the first try, with
/// `repeat: true`. The same text and the same source as they run, sent with no key, give the
/// revision that runs, `source`, `counts` and `unchanged: true`, and no `command`. The pass that
/// the revision wakes reads the list next, and `GET /api/blocking/sources` says what it did. With
/// `accept`, the applied and the unchanged forms also say `accepted`, whether the pass that takes
/// the list published it, or `pass_running: true` with the status `202`, where it still runs: it
/// ends after the answer, and `GET /api/blocking/sources` says whether it published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListUploaded {
    /// The revision that the upload made, or the one that runs where nothing changed.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The command of the change. Absent where nothing changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub command: Option<String>,
    /// The id of the source.
    pub source: String,
    /// Whether the upload added the `[[source]]`. Absent on a repeat and where nothing changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub created: Option<bool>,
    /// What the reader made of the list, as the check read it. Absent on a repeat, because the
    /// first answer is not kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub counts: Option<SourceCounts>,
    /// True for the answer of a keyed repeat. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub repeat: Option<bool>,
    /// True where the request had no key and the revision that runs holds this text for this
    /// source. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub unchanged: Option<bool>,
    /// With `accept`, whether the pass that takes the list published it within the request: false
    /// where the pass did not publish it, where it did not start because another pass held the
    /// lists, and where nothing keeps the lists current. Absent without `accept`, on a
    /// repeat, and while the pass still runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub accepted: Option<bool>,
    /// True, with the status `202`, where the pass that takes the list still runs at the answer. It
    /// ends after the answer, and `GET /api/blocking/sources` says whether it published. Absent
    /// otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub pass_running: Option<bool>,
}

/// Upload the text of a list as the list file of source `id`, `blocklists/<id>.txt`, in one
/// revision with its `[[source]]`.
///
/// Where the configuration names no source `id`, the upload adds one at the end of the `source`
/// array, reading the file. Where it names one that reads the file, the upload writes the new
/// version, and with `action` it changes the action of the source too. The text is checked as the
/// pass reads it first, so a list that the pass refuses is refused here, before a revision. A list
/// that holds less than the source asks for, of the list that serves or else of the copy on disk,
/// is `409 list-shrinks`, with its checksum. The same request with `accept=<checksum>` lands the
/// file, with every other gate, and runs the pass that takes it, held to the revision of the
/// upload: `accepted` says whether it published the list, and `202` with `pass_running` says that
/// it still runs. Where another pass held the lists until the deadline, or nothing keeps the lists
/// current, no pass starts, and `accepted` is false: the pass that the revision wakes refuses the
/// list as smaller, and `POST /api/blocking/sources/{id}/accept` with the checksum of
/// `last_attempt.refused` takes it. The same text and source as they run, with no key, change
/// nothing, and with `accept` they run the pass that takes it. A change of the `source` array
/// writes each `[[source]]` block again, as a `PATCH` of `source` does, so the comment lines inside
/// the blocks go. The body is read as UTF-8 text, whatever its `Content-Type` says.
///
/// Role: `operator` or `admin`. No socket.
#[utoipa::path(
    put,
    path = "/api/blocking/sources/{id}/list",
    tag = "blocking",
    params(
        ("id" = String, Path, description = "The id of the source: lower case letters, digits and hyphens, 40 bytes at most"),
        UploadQuery,
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. A change written against a tag that does not run is refused with 409, before the list is checked"),
        ("idempotency-key" = Option<String>, Header, description = "Names this upload, by the id, the text and the query, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The text of the list, up to 16 MiB: names, hosts lines or Adblock rules, one a line. It is read as UTF-8 text, whatever the `Content-Type` says, so `curl --data-binary @list.txt` works. The body has to arrive within 10 seconds of the head, and the whole upload answers within 20 seconds of it",
        example = "ads.example.com\ntracker.example.net\n",
    ),
    responses(
        (status = 200, body = ListUploaded, description = "Uploaded, with the revision it became. A keyed repeat gets `revision`, `command` and `source` of its first try and `repeat: true`. The same text and the same source as they run, sent with no key, change nothing and answer `unchanged: true`, with `accept` too. A 200 confirms the revision: the pass that it wakes reads the list, and `GET /api/blocking/sources` says what it did. With `accept`, `accepted` says whether the pass that takes the list published it", example = json!({"revision": 12, "command": "api:4be1c0a7de54b18e2b7ac641", "source": "ours", "created": true, "counts": {"lines": 2, "candidates": 2, "duplicates": 0, "ignored": 0, "unsupported": 0, "invalid": 0, "cancelled": 0, "cancels_unmatched": 0, "unread": {"modifier": 0, "regex": 0, "wildcard": 0, "leading_dot": 0, "cosmetic": 0, "url": 0, "other": 0}}})),
        (status = 202, body = ListUploaded, description = "With `accept`: the revision landed, or runs this text already (`unchanged: true`), and the pass that takes the list still runs at the answer (`pass_running: true`). It ends after the answer, and `GET /api/blocking/sources` says whether it published"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not UTF-8 (`unreadable-body`), a query this route does not take, an `accept` that is not a checksum, or a header this cannot read. Nothing is recorded, with a key too"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The id is not one a source can have"),
        (status = 409, body = super::problem::ListShrinks, content_type = "application/problem+json", description = "The list holds less of the list that serves than the source asks for (`list-shrinks`), with the numbers of the gate and `checksum`: the same request with `accept=<checksum>` lands it and runs the pass that takes it. The source of the id reads its list from somewhere else (`source-not-uploaded`), another source reads `blocklists/<id>.txt` (`list-shared`, with that source in `source`), or a revision that moved or an If-Match that does not match (`stale-revision`). A request with a key keeps its first refusal, the 409 and 422 of the checks of this route included, and a retry answers `already-refused` with its words alone, with no `source`, so send it again with a new key, or with none, to read its numbers"),
        (status = 422, body = super::problem::ListUnusable, content_type = "application/problem+json", description = "A gate refuses the list (`list-unusable`), with the gate and its numbers. Or the configuration with the upload would not be valid, such as a 65th source (`invalid-configuration`), a problem with no `gate`. Or `accept` names another checksum than the one of the list (`accept-mismatch`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The files of the revision could not be listed, or a thread of the upload before the write did not end, and nothing was submitted. Or the thread of the write or of the record of a refusal did not end: the answer names the command in `command`, whose outcome is not known, so send it again with the same key, or look for the command in `GET /api/revisions`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The upload ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again. The change did not settle in time (`still-writing`), with its command in `command`, so send it again with the same key. The ledger did not answer for the key in time (`ledger-unread`). Or too many changes wait (`too-many-changes`)"),
    ),
)]
// axum takes each part of the request that the handler reads as one argument.
#[allow(clippy::too_many_arguments)]
pub async fn upload(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<UploadQuery>, QueryRejection>,
    arrived: Option<Extension<Arrived>>,
    charge: Option<Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> Response {
    let charge = charge.map(|Extension(charge)| charge);
    let caller = match auth::writer(
        &state,
        &headers,
        client,
        Needs::modify(Section::Blocking),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(Extension(Arrived(head))) = arrived else {
        return Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The upload could not start",
            "the guard of this route did not mark the head of the request, a defect of this build",
        )
        .into_response();
    };
    let Ok(Path(id)) = path else {
        return Problem::bad_request("the path names no source").into_response();
    };
    let Ok(source) = SourceId::new(&id) else {
        return Problem::not_found(format!("{id} is not an id a source can have")).into_response();
    };
    let Ok(Query(asked)) = query else {
        return Problem::bad_request(
            "the query takes `action`, block or allow, and `accept`, the checksum of a list",
        )
        .into_response();
    };
    // 64 ASCII hexadecimal digits before the parse, which reads each pair as a number and so takes
    // `+a` too.
    let parsed = |text: &str| {
        (text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| blocklist::Checksum::parse(text))
            .flatten()
    };
    let accept = match asked.accept.as_deref().map(parsed) {
        None => None,
        Some(Some(checksum)) => Some(checksum),
        Some(None) => {
            return Problem::bad_request(
                "`accept` is the checksum of the list, 64 hexadecimal digits, as list-shrinks \
                 gives it",
            )
            .into_response();
        }
    };
    let deadline = head + budget(&source);
    let against = match crate::entity_tag::against(&headers) {
        Ok(against) => against,
        Err(problem) => return problem.into_response(),
    };
    let text = match write::read_text(body, charge.clone(), deadline).await {
        Ok(text) => text,
        Err(problem) => return problem.into_response(),
    };
    let asked = Asked {
        source,
        action: asked.action.map(|action| match action {
            UploadAction::Block => Action::Block,
            UploadAction::Allow => Action::Allow,
        }),
        accept,
    };
    let identity = identity_of(&asked, &text);
    let keyed = match crate::routes::keyed_id(&headers, &identity, &caller) {
        Ok(keyed) => keyed,
        Err(problem) => return problem.into_response(),
    };
    if let Some(first) = super::landing::repeat(
        &state.config,
        keyed.map(|id| caller.command(id, None, identity.clone())),
        deadline,
        super::landing::Act::Upload,
        |error| caller.heard_and_told(&state, error),
    )
    .await
    {
        return match first {
            Ok(landed) => answer(landed, &asked.source, None, None),
            Err(problem) => problem.into_response(),
        };
    }
    let snapshot = state.live.snapshot();
    let base = snapshot.revision;
    #[cfg(test)]
    hooks::after_snapshot(asked.source.as_str()).await;
    let request = Request {
        state: &state,
        headers: &headers,
        identity: &identity,
        caller: &caller,
        base: base.value(),
        deadline,
        act: super::landing::Act::Upload,
        summary: None,
    };
    match write::stale(&state.config, against.as_ref(), base.value(), deadline).await {
        Ok(None) => {}
        Ok(Some(stale)) => return refused(&request, &asked.source, stale).await,
        Err(problem) => return problem.into_response(),
    }
    if let Err(unowned) = owner_of(&snapshot.blocking, &asked.source) {
        return refused(
            &request,
            &asked.source,
            unowned.problem(&asked.source, super::owner::Act::Upload),
        )
        .await;
    }
    let root = state.config.roots().config.path.clone();
    let planned = match plan(Arc::clone(&snapshot), asked.clone(), root, deadline).await {
        Ok(Ok(planned)) => planned,
        Ok(Err(invalid)) => return refused(&request, &asked.source, invalid).await,
        Err(problem) => return problem.into_response(),
    };
    drop(snapshot);
    // With `accept`, the list is the one that `list-shrinks` named, and the continuity gate is not
    // asked again. Every other gate still is. Without it, the list is held to the set that serves
    // the source now, as the pass holds it.
    let continuity = match &asked.accept {
        Some(accepted) if accepted != text.checksum() => {
            return refused(&request, &asked.source, mismatch(accepted, text.checksum())).await;
        }
        Some(_) => Continuity::Skipped,
        None => Continuity::Against {
            held: state.blocking.as_ref().map_or_else(
                || Arc::new(blocklist::Sources::empty()),
                |blocking| blocking.held.load_full(),
            ),
            state_root: state.config.roots().state.path.clone(),
        },
    };
    let verdict = check(
        planned.source(),
        planned.limits(),
        continuity,
        Arc::clone(text.text()),
        charge.clone(),
        deadline,
    )
    .await;
    let counts = match verdict {
        Ok(Verdict::Fit(checked)) => SourceCounts::of(&checked.counts),
        Ok(Verdict::Unfit(unfit)) => {
            return refused(&request, &asked.source, ListProblem::of(&unfit)).await;
        }
        Err(problem) => return problem.into_response(),
    };
    let held = match write::held_at(
        &state.config,
        base.value(),
        deadline,
        super::landing::Act::Upload,
    )
    .await
    {
        Ok(held) => held,
        Err(problem) => return problem.into_response(),
    };
    let built = match write::built(planned, text, held, charge.clone(), deadline).await {
        Ok(built) => built,
        Err(problem) => return problem.into_response(),
    };
    let created = built.created;
    let landed = match write::submit(&request, built.batch, charge).await {
        Ok(landed) => landed,
        Err(problem) => return problem.into_response(),
    };
    // With `accept`, the pass of the source that takes the list, pinned to the revision that runs
    // it: the one that the upload made, or the one that already ran this text. A repeat runs none.
    let accepted = match (&landed, asked.accept) {
        (Landed::Applied(applied), Some(checksum)) => Some(
            accept_pass(
                &state,
                &caller.acting,
                &asked.source,
                applied.revision.value(),
                checksum,
                deadline,
            )
            .await,
        ),
        (Landed::Unchanged(unchanged), Some(checksum)) => Some(
            accept_pass(
                &state,
                &caller.acting,
                &asked.source,
                unchanged.revision().value(),
                checksum,
                deadline,
            )
            .await,
        ),
        _ => None,
    };
    answer(landed, &asked.source, Some((created, counts)), accepted)
}

/// What the accept pass of an upload came to by the deadline of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accept {
    /// It ended, and published the list or not.
    Ended { published: bool },
    /// It started and still runs, in a task of its own that ends after the answer.
    Running,
}

/// Run the accept pass of `source` for `checksum`, pinned to `revision`, by `deadline`. A server
/// with no refresher that runs, or a guard that is not free by the deadline, starts nothing, and
/// the answer is that nothing was published: the pass of the timer then reads the list as
/// for any revision, and `POST /api/blocking/sources/{id}/accept` takes it after a refusal. The same
/// holds where the audit cannot take the row of the pass: the upload stays, and no pass runs.
///
/// A function that gives the future, so a test counts each call as it is made, a call whose future
/// runs in a task of its own among them.
fn accept_pass<'a>(
    state: &'a ApiState,
    by: &'a tadoru_core::Acting,
    source: &'a SourceId,
    revision: u64,
    checksum: blocklist::Checksum,
    deadline: tokio::time::Instant,
) -> impl std::future::Future<Output = Accept> + 'a {
    #[cfg(test)]
    hooks::dispatched(source.as_str());
    running_accept(state, by, source, revision, checksum, deadline)
}

/// The body of [`accept_pass`].
async fn running_accept(
    state: &ApiState,
    by: &tadoru_core::Acting,
    source: &SourceId,
    revision: u64,
    checksum: blocklist::Checksum,
    deadline: tokio::time::Instant,
) -> Accept {
    let Some(refresher) = state
        .blocking
        .as_ref()
        .filter(|blocking| blocking.refreshing())
        .and_then(|blocking| blocking.refresher.clone())
    else {
        return Accept::Ended { published: false };
    };
    #[cfg(test)]
    hooks::before_accept(source.as_str()).await;
    let what = What::AcceptList(source.clone(), Some(checksum));
    let Ok(begun) = acts::begin(state, by, what).await else {
        return Accept::Ended { published: false };
    };
    let pass = match refresher
        .accept_after(
            source,
            tadoru_core::Revision::new(revision),
            checksum,
            deadline,
        )
        .await
    {
        blocklist_sources::Accepting::NotStarted => {
            begun.end(Ended::Failed("pass-running")).await;
            return Accept::Ended { published: false };
        }
        blocklist_sources::Accepting::Started(pass) => pass,
    };
    let pass = begun.run(pass.finished(), crate::routes::accept_ended);
    match tokio::time::timeout_at(deadline, pass).await {
        Err(_) => Accept::Running,
        Ok(Ok(blocklist_sources::Refreshed::Ran(attempt))) => Accept::Ended {
            published: attempt.state == blocklist::record::State::Read,
        },
        Ok(_) => Accept::Ended { published: false },
    }
}

/// The `422` of the upload is a `ListUnusable`, or a problem with no `gate` from the check of the
/// configuration or of `accept`, and the `409` is a `ListShrinks` or another conflict, which the
/// derive cannot say. `anyOf`, not `oneOf`: each of the two is a problem too, so
/// it matches both, and `oneOf` would refuse it.
pub struct RefusalsAreEither;

impl utoipa::Modify for RefusalsAreEither {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::schema::{AnyOfBuilder, Schema};
        use utoipa::openapi::{Ref, RefOr};
        let Some(operation) = openapi
            .paths
            .paths
            .get_mut(PATH)
            .and_then(|item| item.put.as_mut())
        else {
            return;
        };
        for (status, list) in [("422", "ListUnusable"), ("409", "ListShrinks")] {
            let Some(RefOr::T(answer)) = operation.responses.responses.get_mut(status) else {
                continue;
            };
            if let Some(RefOr::T(content)) = answer.content.get_mut("application/problem+json") {
                content.schema = Some(RefOr::T(Schema::AnyOf(
                    AnyOfBuilder::new()
                        .item(Ref::from_schema_name(list))
                        .item(Ref::from_schema_name("Problem"))
                        .build(),
                )));
            }
        }
    }
}

/// The `422` of an `accept` that names another checksum than the one of the list.
fn mismatch(accepted: &blocklist::Checksum, checksum: &blocklist::Checksum) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "accept-mismatch",
        "The checksum to accept is not the checksum of this list",
        format!(
            "the checksum to accept is {accepted}, and the checksum of this list is {checksum}. \
             Send the checksum that list-shrinks gave for this text"
        ),
    )
}

/// How long an upload may take from its head: the deadline of a change.
fn budget(_source: &SourceId) -> std::time::Duration {
    #[cfg(test)]
    if let Some(shorter) = hooks::budget_of(_source.as_str()) {
        return shorter;
    }
    crate::WRITE_TIMEOUT
}

/// The plan of the upload, on a blocking thread that holds the snapshot and no text: the check of
/// the new file looks at each step of each `path` source under the config root. `Ok(Err)` is the
/// refusal of the new file, which a key records.
async fn plan(
    snapshot: Arc<settings::Snapshot>,
    asked: Asked,
    root: std::path::PathBuf,
    deadline: tokio::time::Instant,
) -> Result<Result<Planned, Problem>, Problem> {
    let planning = tokio::task::spawn_blocking(move || {
        let owner = owner_of(&snapshot.blocking, &asked.source).map_err(|_| {
            // The route asked the same snapshot already, so this is a defect of this build. The
            // refusal is not named, because its origin can be a URL.
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The upload could not be planned",
                "the owner of the list changed in one snapshot, a defect of this build",
            )
        });
        owner.map(|owner| planned(&snapshot.blocking, owner, &asked, &root, deadline))
    });
    match tokio::time::timeout_at(deadline, planning).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(Ok(Ok(Ok(planned)))) => Ok(Ok(planned)),
        // A deadline that the plan met is no refusal of the upload, so a key records nothing.
        Ok(Ok(Ok(Err(problem)))) if problem.status == 503 => Err(problem),
        Ok(Ok(Ok(Err(problem)))) if problem.status == 500 => Err(problem),
        Ok(Ok(Ok(Err(invalid)))) => Ok(Err(invalid)),
        Ok(Ok(Err(defect))) => Err(defect),
        Ok(Err(error)) => Err(super::landing::unjoined(
            &error,
            "the plan of the upload",
            super::landing::Act::Upload,
        )),
    }
}

/// Answer `refusal` of the upload of `source`, recorded under the key where the request has one.
async fn refused<R>(request: &Request<'_>, source: &SourceId, refusal: R) -> Response
where
    R: axum::response::IntoResponse + Words,
{
    let detail = refusal.words().to_owned();
    match write::refuse(request, refusal, &detail).await {
        Ok(landed) => answer(landed, source, None, None),
        Err(Refusal::Stands(refusal)) => refusal.into_response(),
        Err(Refusal::Problem(problem)) => (*problem).into_response(),
    }
}

/// The words of a refusal that the record of a keyed refusal keeps.
trait Words {
    fn words(&self) -> &str;
}

impl Words for Problem {
    fn words(&self) -> &str {
        &self.detail
    }
}

impl Words for ListProblem {
    fn words(&self) -> &str {
        self.detail()
    }
}

/// The answer of `landed` for `source`, with `ran`, whether the upload added the source and what
/// the check counted, where this request ran its check.
fn answer(
    landed: Landed,
    source: &SourceId,
    ran: Option<(bool, SourceCounts)>,
    accept: Option<Accept>,
) -> Response {
    let source = String::from(source.as_str());
    let (accepted, pass_running) = match accept {
        None => (None, None),
        Some(Accept::Ended { published }) => (Some(published), None),
        Some(Accept::Running) => (None, Some(true)),
    };
    let (created, counts) = match ran {
        Some((created, counts)) => (Some(created), Some(counts)),
        None => (None, None),
    };
    let uploaded = match landed {
        Landed::Applied(applied) => ListUploaded {
            revision: applied.revision,
            command: Some(applied.id.to_string()),
            source,
            created,
            counts,
            repeat: None,
            unchanged: None,
            accepted,
            pass_running,
        },
        Landed::Repeat(repeated) => ListUploaded {
            revision: repeated.first().revision,
            command: Some(repeated.first().id.to_string()),
            source,
            created: None,
            counts: None,
            repeat: Some(true),
            unchanged: None,
            accepted: None,
            pass_running: None,
        },
        Landed::Unchanged(unchanged) => ListUploaded {
            revision: unchanged.revision(),
            command: None,
            source,
            created: None,
            counts,
            repeat: None,
            unchanged: Some(true),
            accepted,
            pass_running,
        },
    };
    // A pass that still runs is work that goes on after the answer.
    let status = match uploaded.pass_running {
        Some(true) => StatusCode::ACCEPTED,
        _ => StatusCode::OK,
    };
    (status, Json(uploaded)).into_response()
}

/// The places where a test holds the route, or gives it a shorter deadline, each by the id of its
/// source or the path of its request, so tests that run at once do not meet.
#[cfg(test)]
pub(crate) mod hooks {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::sync::Notify;

    /// A pause: told once the route reached it, and waiting for the test.
    #[derive(Debug, Default)]
    pub(crate) struct Pause {
        pub(crate) reached: Notify,
        pub(crate) resume: Notify,
    }

    static SNAPSHOTS: Mutex<Vec<(String, Arc<Pause>)>> = Mutex::new(Vec::new());
    static PROOFS: Mutex<Vec<(String, Arc<Pause>)>> = Mutex::new(Vec::new());
    static BUDGETS: Mutex<Vec<(String, Duration)>> = Mutex::new(Vec::new());

    fn taken(pauses: &Mutex<Vec<(String, Arc<Pause>)>>, key: &str) -> Option<Arc<Pause>> {
        let mut pauses = pauses.lock().ok()?;
        let at = pauses.iter().position(|(held, _)| held == key)?;
        Some(pauses.remove(at).1)
    }

    /// Pause the next upload of source `id` after it read its snapshot.
    pub(crate) fn pause_after_snapshot(id: &str) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        if let Ok(mut pauses) = SNAPSHOTS.lock() {
            pauses.push((String::from(id), Arc::clone(&pause)));
        }
        pause
    }

    /// Pause the proof of the caller of the next request to `path`.
    pub(crate) fn pause_proof(path: &str) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        if let Ok(mut pauses) = PROOFS.lock() {
            pauses.push((String::from(path), Arc::clone(&pause)));
        }
        pause
    }

    /// Give each upload of source `id` `budget` from its head, in place of the deadline of a change,
    /// while the answer lives.
    pub(crate) fn shorten(id: &str, budget: Duration) -> Shortened {
        if let Ok(mut budgets) = BUDGETS.lock() {
            budgets.push((String::from(id), budget));
        }
        Shortened(String::from(id))
    }

    /// The budget of [`shorten`], which goes as this drops, so a test that ends, or fails, leaves
    /// no budget behind for a later one.
    #[must_use = "the budget goes as this drops"]
    #[derive(Debug)]
    pub(crate) struct Shortened(String);

    impl Drop for Shortened {
        fn drop(&mut self) {
            if let Ok(mut budgets) = BUDGETS.lock() {
                budgets.retain(|(named, _)| named != &self.0);
            }
        }
    }

    static DISPATCHES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub(super) fn dispatched(id: &str) {
        if let Ok(mut dispatches) = DISPATCHES.lock() {
            dispatches.push(String::from(id));
        }
    }

    /// How many accept passes the uploads of source `id` asked for, counted as each was asked.
    pub(crate) fn dispatches(id: &str) -> usize {
        DISPATCHES
            .lock()
            .map(|dispatches| dispatches.iter().filter(|named| *named == id).count())
            .unwrap_or(0)
    }

    pub(super) fn budget_of(id: &str) -> Option<Duration> {
        let budgets = BUDGETS.lock().ok()?;
        budgets
            .iter()
            .find(|(named, _)| named == id)
            .map(|(_, budget)| *budget)
    }

    static ACCEPTS: Mutex<Vec<(String, Arc<Pause>)>> = Mutex::new(Vec::new());

    /// Pause the next upload of source `id` after its submit and before its accept pass.
    pub(crate) fn pause_before_accept(id: &str) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        if let Ok(mut pauses) = ACCEPTS.lock() {
            pauses.push((String::from(id), Arc::clone(&pause)));
        }
        pause
    }

    pub(super) async fn before_accept(id: &str) {
        if let Some(pause) = taken(&ACCEPTS, id) {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }

    pub(crate) async fn after_snapshot(id: &str) {
        if let Some(pause) = taken(&SNAPSHOTS, id) {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }

    /// Wait where a test paused the proof of the caller of a request to `path`, which the paths of
    /// a nested router may name without `/api`.
    pub(crate) async fn proving(path: &str) {
        let key = path.strip_prefix("/api").unwrap_or(path);
        if let Some(pause) = taken(&PROOFS, key) {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;
