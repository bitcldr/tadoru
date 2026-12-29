//! The override of the signing of a name: `POST /api/zone-signing/override/check` shows what stands
//! and what each way risks, and `POST /api/zone-signing/override` takes one way.
//!
//! Both are for an admin. On the socket, the kernel's word stands for the caller too, where no
//! credential arrived: root and the uid of the server can write the keys and the state on the disk
//! already. That holds for these two routes alone and gives no role of an admin. One rule says it,
//! [`override_caller`], and the guard and both handlers ask it. A credential that arrives decides
//! alone, on each door.
//!
//! They sit outside `/api/zones/{id}`, because a name can be held with no zone in the configuration.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse as _;
use axum::{Extension, Json};
use config::{AskId, OfferedWay, OverrideError, Preview};
use dns_proto::Name;
use serde::{Deserialize, Serialize};
use state::OverrideWay;

use crate::guard::{Client, Needs};
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, Door, Local, WRITE_TIMEOUT, auth};

/// The path of the request that takes a way.
pub const PATH: &str = "/api/zone-signing/override";
/// The path of the request that shows the ways.
pub const CHECK_PATH: &str = "/api/zone-signing/override/check";

/// The name to look at.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OverrideCheckAsked {
    /// The apex, such as `example.org.`.
    pub apex: String,
}

/// The way that a person takes, after they saw the preview.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OverrideAsked {
    /// The apex, as in the preview.
    pub apex: String,
    pub action: OverrideAction,
    /// The apex again, as the person typed it.
    pub confirm: String,
    /// The `ask` that the preview gave for this way. It holds for one request of the same caller, for
    /// 30 minutes.
    pub ask: String,
}

/// A way of an override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OverrideAction {
    /// End the hold and serve the zone signed.
    Serve,
    /// End the signing of the name. Its zone then serves with no signature.
    Leave,
    /// Delete the zone, whose files do not read, and end its signing.
    Delete,
}

impl OverrideAction {
    /// The action of `way`, or `None` for one that no preview offers.
    pub(crate) const fn of(way: OverrideWay) -> Option<Self> {
        match way {
            OverrideWay::Serve => Some(Self::Serve),
            OverrideWay::Leave => Some(Self::Leave),
            OverrideWay::Delete => Some(Self::Delete),
            OverrideWay::Resume
            | OverrideWay::Finish
            | OverrideWay::CancelRollover
            | OverrideWay::StateServer
            | OverrideWay::StateParent
            | OverrideWay::StateList => None,
        }
    }

    /// The word of the action in the routes and in the log.
    const fn word(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Leave => "leave",
            Self::Delete => "delete",
        }
    }
}

/// What stands at a name, and each way out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OverrideShown {
    pub apex: String,
    /// What stands now, one fact in each line. Text for a person, to show as it is.
    pub lines: Vec<String>,
    pub ways: Vec<OverrideWayShown>,
}

/// One way out. It is open where it has `ask` and `words`, and closed where it has `reason`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OverrideWayShown {
    pub action: OverrideAction,
    /// What to send back to take this way.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub ask: Option<String>,
    /// The risk of this way, to show before the person confirms.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub words: Option<String>,
    /// Why this way is closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub reason: Option<String>,
}

impl OverrideShown {
    fn of(preview: Preview) -> Self {
        let ways = preview.ways.into_iter().filter_map(|(way, offered)| {
            let action = OverrideAction::of(way)?;
            let closed = |reason| OverrideWayShown {
                action,
                ask: None,
                words: None,
                reason: Some(reason),
            };
            Some(match offered {
                OfferedWay::Closed { reason } => closed(reason),
                OfferedWay::Open { ask, words } => OverrideWayShown {
                    action,
                    ask: Some(ask.to_string()),
                    words: Some(words),
                    reason: None,
                },
            })
        });
        Self {
            apex: preview.apex.to_string(),
            lines: preview.lines,
            ways: ways.collect(),
        }
    }
}

/// What an override did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OverrideDone {
    pub apex: String,
    pub action: OverrideAction,
    /// The command, which the audit names too.
    pub command: String,
    /// What was done, as the audit keeps it.
    pub answer: String,
}

/// The caller of the two routes that the kernel's word on the socket gives, or `None` where a
/// credential has to prove one. `local` is there for root and for the user that the server runs as
/// alone. The caller has no role of an admin, so no other check takes it for one.
pub(crate) fn override_caller(
    door: Option<Door>,
    local: Option<Local>,
    headers: &HeaderMap,
) -> Option<auth::Caller> {
    let local = local.filter(|_| door == Some(Door::Socket))?;
    (!auth::presented(Door::Socket, headers)).then(|| auth::Caller::local(local))
}

/// Who asks, or the refusal. The guard asks the same first, and this holds the handler to it on its
/// own.
async fn caller_of(
    state: &ApiState,
    headers: &HeaderMap,
    (door, local): (Option<Extension<Door>>, Option<Extension<Local>>),
    client: Client,
) -> Result<auth::Caller, Problem> {
    let (door, local) = (door.map(|door| door.0), local.map(|local| local.0));
    if let Some(caller) = override_caller(door, local, headers) {
        auth::kernel_for_admin(client)?;
        return Ok(caller);
    }
    auth::writer(state, headers, client, Needs::Admin, now_seconds).await
}

fn name_of(text: &str) -> Result<Name<'static>, Problem> {
    Name::from_text(text)
        .map(Name::into_owned)
        .ok_or_else(|| Problem::bad_request("`apex` is no name"))
}

/// Show what stands at the apex of a held or signed zone, and which ways a person has to go on
/// without a proof of the parent zone, with the risk of each.
///
/// It changes nothing. The server keeps what it showed for 30 minutes or until its next start, and
/// `POST /api/zone-signing/override` takes the `ask` of one way back.
///
/// A program can rely on `action`, on whether a way has `ask` or `reason`, and on the `ask` itself.
/// `lines`, `words` and `reason` are text for a person, which another version can write in another way.
/// `delete` is open only for a signed zone whose records do not read, and `leave` is closed for such a one.
///
/// Role: `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zone-signing/override/check",
    operation_id = "check_signing_override",
    tag = "zones",
    request_body = OverrideCheckAsked,
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated request and ignored for a bearer token"),
    ),
    responses(
        (
            status = 200,
            body = OverrideShown,
            description = "What stands, and each way. A key that does not apply is absent, never null",
            headers(("cache-control" = String, description = "`no-store`, because the answer holds for this caller and this moment")),
            example = json!({"apex": "example.org.", "lines": ["the name is held"], "ways": [{"action": "serve", "ask": "000102030405060708090a0b0c0d0e0f", "words": "This key file is the one that this node signed with last."}, {"action": "delete", "reason": "this way is only for a signed zone whose records do not read"}]}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or `apex` is no name"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not an admin, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The name is not held and was not served signed (`nothing-held`)"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A change of the name is not at its end (`not-settled`), or nothing can be judged now (`signing-refused`), and the detail says why"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is JSON and not one that this route can use (`unreadable-body`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The read ended with no answer, or reading the credential failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Other reads of the signing keep every place, or this one took too long (`signing-busy`), with `Retry-After: 1`, or the server is stopping"),
    ),
)]
pub async fn check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    door: Option<Extension<Door>>,
    local: Option<Extension<Local>>,
    client: Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match caller_of(&state, &headers, (door, local), client).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let asked = crate::problem::json_of::<OverrideCheckAsked>(&headers, &body);
    let apex = match asked.and_then(|asked| name_of(&asked.apex)) {
        Ok(apex) => apex,
        Err(problem) => return problem.into_response(),
    };
    let until = tokio::time::Instant::now() + WRITE_TIMEOUT;
    // The read keeps its place until it ends, past its time too.
    let place = Arc::clone(&state.signing_reads).acquire_owned();
    let Ok(Ok(place)) = tokio::time::timeout_at(until, place).await else {
        return crate::zone_signing::busy();
    };
    let config = Arc::clone(&state.config);
    let read = tokio::task::spawn_blocking(move || {
        let _place = place;
        config.zones().signing().preview_override(&caller.id, &apex)
    });
    match tokio::time::timeout_at(until, read).await {
        Ok(Ok(Ok(preview))) => no_store(OverrideShown::of(preview)),
        Ok(Ok(Err(error))) => refusal(&error).into_response(),
        Ok(Err(error)) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The signing was not read",
            crate::problem::ended(&error).to_string(),
        )
        .into_response(),
        Err(_) => crate::zone_signing::busy(),
    }
}

/// Take one way that the preview showed. The server judges again what stands, and refuses where that
/// is not what the preview showed.
///
/// The audit keeps what the person saw. A request sent again as it was gets `not-settled` while the
/// first one runs, and the first outcome after it, also after a restart. With no `Idempotency-Key` the
/// `ask` names the command. An `ask` that no request used is gone after a restart, and the request is
/// refused. An override that a restore ended with no proof of its outcome answers `signing-unknown`, also
/// each later time. Ask for the preview again, because it says what stands now.
///
/// `leave` ends the signing of a zone as a new revision that turns its `[signing]` table off, under the
/// same command. Where no zone at the held name asks for a signature, it ends the hold and makes no
/// revision, and the name then answers with what stands there. If no zone that is turned on stands there,
/// a wider zone of this server answers for the name. `delete` takes a signed zone whose records do not
/// read out of the configuration, as a new revision under the same command, with each file of the zone. A
/// way that is closed answers `signing-refused`. `answer` is text for a person.
///
/// Role: `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zone-signing/override",
    operation_id = "decide_signing_override",
    tag = "zones",
    request_body = OverrideAsked,
    params(
        ("idempotency-key" = Option<String>, Header, description = "Names this override. Without it, the `ask` names it"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (
            status = 200,
            body = OverrideDone,
            description = "Done, and in the audit",
            headers(("cache-control" = String, description = "`no-store`")),
            example = json!({"apex": "example.org.", "action": "serve", "command": "api:override:000102030405060708090a0b0c0d0e0f", "answer": "the hold ended with the signed version of the serial 2026122501"}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, `apex` is no name, `confirm` is not the apex, or the key does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not an admin, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The name is not held and was not served signed (`nothing-held`)"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The `ask` is unknown, used, too old, or of another caller, name or action, or something moved since the preview (`signing-changed`). A change of the name is not at its end (`not-settled`). A restore ended this override, and nothing says if it was carried out (`signing-unknown`). Or the way cannot be taken (`signing-refused`), and the detail says why. That is also the answer to an account that made 200 choices about the hold and the end of the signing of this name in 24 hours: the detail says when the next one is possible"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is JSON and not one that this route can use (`unreadable-body`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The store of the state failed before the server kept anything (`storage`), the change ended with no answer, or reading the credential failed. Or the store failed and the server cannot say if it kept the override (`outcome-unread`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many changes wait, the override did not settle inside the write timeout and goes on (`still-writing`), or the server is stopping"),
    ),
)]
pub async fn decide(
    State(state): State<ApiState>,
    headers: HeaderMap,
    door: Option<Extension<Door>>,
    local: Option<Extension<Local>>,
    client: Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    let caller = match caller_of(&state, &headers, (door, local), client).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let (action, apex, ask) = match read(&headers, &body) {
        Ok(read) => read,
        Err(problem) => return problem.into_response(),
    };
    let command = match command_of(&headers, &caller, (action, &apex, &ask)) {
        Ok(command) => command,
        Err(problem) => return problem.into_response(),
    };
    let done = {
        let (own, apex) = (command.clone(), apex.clone());
        let (actor, by) = (caller.id.clone(), caller.by());
        let named = Some((&command, crate::zone_freeze::SentAgain::AsItWas));
        crate::zone_freeze::run_as(&state, deadline, named, move |config| {
            let signing = config.zones().signing();
            match action {
                OverrideAction::Serve => signing.release_hold(&own, (&actor, &by), &apex, &ask),
                OverrideAction::Leave => signing.end_signing(&own, (&actor, &by), &apex, &ask),
                OverrideAction::Delete => signing.delete_signed(&own, (&actor, &by), &apex, &ask),
            }
        })
        .await
    };
    match done {
        Ok(Ok(answer)) => {
            tracing::info!(
                caller = %caller.name,
                zone = %apex,
                command = %command,
                action = action.word(),
                "a person took a way of the override of a signed zone"
            );
            no_store(OverrideDone {
                apex: apex.to_string(),
                action,
                command: command.to_string(),
                answer,
            })
        }
        Ok(Err(error)) => refusal(&error).into_response(),
        Err(answer) => answer,
    }
}

/// What the body of [`decide`] asks for, once the person confirmed the apex.
fn read(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(OverrideAction, Name<'static>, AskId), Problem> {
    let asked: OverrideAsked = crate::problem::json_of(headers, body)?;
    let apex = name_of(&asked.apex)?;
    if Name::from_text(&asked.confirm).is_some_and(|typed| typed == apex) {
        let ask = AskId::from_text(&asked.ask).ok_or_else(|| refusal(&OverrideError::Changed))?;
        return Ok((asked.action, apex, ask));
    }
    Err(Problem::bad_request(format!(
        "`confirm` has to be the apex, {apex}"
    )))
}

/// The command of an override: the one that the key of the request names, else the one of its `ask`,
/// which the server gave once. So a request sent again never acts twice.
fn command_of(
    headers: &HeaderMap,
    caller: &auth::Caller,
    (action, apex, ask): (OverrideAction, &Name<'_>, &AskId),
) -> Result<config::CommandId, Problem> {
    let identity = config::Payload::CreateFile {
        path: std::path::PathBuf::from("zone-signing/override"),
        content: format!("form 1\naction {action:?}\napex {apex}\nask {ask}\n"),
    };
    if let Some(command) = crate::routes::keyed_id(headers, &identity, caller)? {
        return Ok(command);
    }
    config::CommandId::new(format!("api:override:{ask}"))
        .ok_or_else(|| Problem::bad_request("the `ask` names no command"))
}

fn no_store(answer: impl Serialize) -> axum::response::Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response()
}

fn refused(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "signing-refused",
        "The override was refused",
        detail,
    )
}

fn refusal(error: &OverrideError) -> Problem {
    match error {
        OverrideError::Stopping => Problem::unavailable(error.to_string()),
        OverrideError::NothingToEnd { .. } => Problem::new(
            StatusCode::NOT_FOUND,
            "nothing-held",
            "Nothing is held at this name",
            error.to_string(),
        ),
        OverrideError::NotSettled(_) => Problem::not_settled(error.to_string()),
        OverrideError::Changed => Problem::new(
            StatusCode::CONFLICT,
            "signing-changed",
            "This is not what stands now",
            error.to_string(),
        ),
        OverrideError::NotKnown(_) => Problem::new(
            StatusCode::CONFLICT,
            "signing-unknown",
            "It is not known how this override ended",
            error.to_string(),
        ),
        OverrideError::OutcomeUnread(_) => Problem::outcome_unread(
            error,
            "POST /api/zone-signing/override/check",
            "The same request, sent again,",
        ),
        OverrideError::NotRecorded(_) => Problem::storage("The override was not recorded", error),
        OverrideError::Lost
        | OverrideError::NoKeyFiles
        | OverrideError::Unknown(_)
        | OverrideError::Refused(_)
        | OverrideError::TooMany { .. }
        | OverrideError::Failed { .. }
        | OverrideError::OtherCommand(_) => refused(error.to_string()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
