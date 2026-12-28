//! The freeze and the thaw of a zone through the API:
//! `POST /api/zones/{id}/freeze` and `POST /api/zones/{id}/thaw`.
//!
//! Each submits the freeze or the thaw to the config manager, which does the work under the lock
//! of the applier. The freeze first closes the queue of updates of the zone and waits, outside
//! that lock, until the updates that it holds have applied, at most for the deadline of an update.
//!
//! A request with an `Idempotency-Key` is one command under that key: a repeat gets the answer of
//! its first try from the ledger, a refusal included, which the route or the manager records under
//! the key. A request
//! without a key is a command of its own each time. A freeze makes no revision, so an identifier
//! derived from the change and the running revision would bind every later freeze of the zone at
//! that revision to the answer of the first, such as a freeze refused for a stopped zone that a cut
//! has since brought back. So a bare retry meets the refusal that answers it instead: a freeze
//! refuses a frozen zone, and a thaw a zone that is not frozen. Neither route
//! takes `If-Match`: a freeze changes the journal and not the configuration, and the frozen state
//! decides a retry better than a revision does.
//!
//! The caller needs the role `operator` or `admin`. The kernel's word on the socket proves an
//! operator here too, for the server's own uid and root, and a credential that arrives wins over
//! it.

use crate::guard::Needs;
use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use dns_proto::Serial;
use serde::Serialize;
use tadoru_core::rights::Level;
use tadoru_core::{Revision, UnixSeconds};

use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::unsigned::{clamped_seconds, unsigned_seconds};
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// What a freeze answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Frozen {
    /// The id of the zone.
    pub zone: String,
    /// The serial of the zone at the freeze, which the edited file must pass where its records
    /// change.
    #[serde(with = "settings::serial_number")]
    #[schema(value_type = u32)]
    pub serial: Serial,
    /// When the freeze was made, in seconds since 1970.
    #[schema(value_type = u64)]
    pub since: UnixSeconds,
}

/// What a thaw answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Thawed {
    /// The id of the zone.
    pub zone: String,
    /// The revision that the thaw made, with the files of the zone in it.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The command of the thaw.
    pub command: String,
}

/// What a thaw asks. The body is optional: no body is a thaw at the serial of the files.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ThawAsked {
    /// Move the serial of the edited file by the scheme of the zone first, where the records
    /// changed and the serial did not pass the serial of the freeze.
    #[serde(default)]
    pub serial_bump: bool,
}

/// Freeze a zone: write the updates of its journal into `records.zone`, and take no change that
/// does not come from its files until the thaw. Edit the files in the configuration root, then
/// thaw.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/freeze",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this freeze, so sending it again answers with the first outcome, a refusal included, rather than freezing again"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = Frozen, description = "Frozen. The zone answers queries as before and takes no update until its thaw. A repeat with the key of the first try gets this again", example = json!({"zone": "home-arpa", "serial": 2026101901, "since": 1789137404})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, the request sends `If-Match`, which this route does not take, or a key that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen already (`zone-frozen`): a retry without a key of a freeze whose answer was lost gets this, so the freeze can have landed. Or the zone is a catalog zone, whose records the server builds, or a secondary zone, whose records come from its primaries, or the local root, a copy of the root zone (`zone-kind`, with `setting` `kind`). Or a key whose first try was refused (`already-refused`) or has not settled (`unfinished`). Or the disk did not take what the thaw reads, the files of the zone in the configuration root or the pointer of the running revision (`zone-state`): no key keeps this refusal, so freeze it again once the disk works. Or an earlier change of signed zones, or an earlier command of this signed zone, has not settled (`not-settled`), and the problem names it where the account can view it: nothing was recorded, so send the freeze again with the same key, and if it stays, restart the server"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The zone takes no freeze now, and the problem says why: it is stopped, its last update did not settle, a command waits for the next start"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the freeze failed, the last change of a signed or held zone is not at its end (`storage`), or reading the credential failed. The server tries that end again each minute, or a restart ends it where the zone is stopped, or a start ends it after the hold of the zone. The problem says which, and no key keeps this answer"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet or do not read, other changes landed each time this one was checked, too many changes wait, the freeze did not settle inside the write timeout, or the server is stopping. Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn freeze(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let (caller, id) = match entered(&state, &headers, local, client, path).await {
        Ok(entered) => entered,
        Err(problem) => return problem.into_response(),
    };
    let identity = identity_of(Verb::Freeze, &id, false);
    let asked = match first_check(&state, &headers, &identity, &caller, Verb::Freeze, &id).await {
        Ok(asked) => asked,
        Err(answer) => return answer,
    };
    froze(&state, &id, asked, &caller).await
}

/// The freeze of zone `id` as command `asked`, once the first checks let it go on, and its answer.
/// A keyed freeze that the manager does not make answers as the ledger holds its key where
/// another try of the key landed first.
async fn froze(
    state: &ApiState,
    id: &zone::ZoneId,
    asked: Asked,
    caller: &auth::Caller,
) -> axum::response::Response {
    let zone = id.clone();
    let command = asked.command.clone();
    let deadline = asked.deadline;
    let by = caller.by();
    let done = run(state, deadline, move |config| {
        if asked.keyed {
            config
                .zones()
                .freeze_keyed(&zone, command, by, UnixSeconds::new(now_seconds()))
        } else {
            config
                .zones()
                .freeze(&zone, command, by, UnixSeconds::new(now_seconds()))
        }
    })
    .await;
    let answer = match done {
        Ok(Ok(config::Freeze::Made(frozen))) => {
            return Json(Frozen {
                zone: id.to_string(),
                serial: frozen.serial,
                since: unsigned_seconds(frozen.since),
            })
            .into_response();
        }
        Ok(Ok(config::Freeze::Already(frozen))) => {
            already_frozen(id, frozen.serial).into_response()
        }
        // Refused before anything else was asked, so no other try of the key is looked for.
        Ok(Err(error @ config::CommandError::NotAllowed { .. })) => {
            return caller.refusal(state, id, &error).into_response();
        }
        // Whatever the ledger says of the first try of the key is truer than that nothing changed.
        Ok(Err(error @ config::CommandError::TooLate)) => {
            let first = first_answer(state, caller, &asked, Verb::Freeze, id).await;
            return first.map_or_else(
                || caller.told(state, &error).into_response(),
                |(_, answer)| answer,
            );
        }
        Ok(Err(error)) => caller.told(state, &error).into_response(),
        Err(answer) => return answer,
    };
    landed_first(state, caller, &asked, Verb::Freeze, id)
        .await
        .unwrap_or(answer)
}

/// Thaw a zone: read its files from the configuration root, check them, and serve them as a new
/// revision. Where the records changed, the serial of the file must pass the serial of the freeze,
/// or the body asks for `serial_bump`.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/thaw",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this thaw, so sending it again answers with the first outcome, a refusal included, rather than thawing again"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Option<ThawAsked>,
        description = "Optional. `serial_bump` moves the serial of the edited file by the scheme of the zone first",
        example = json!({"serial_bump": true}),
    ),
    responses(
        (status = 200, body = Thawed, description = "Thawed, as the revision of the answer. A held zone still answers SERVFAIL. A repeat with the key of the first try gets this again", example = json!({"zone": "home-arpa", "revision": 12, "command": "api:thaw:home-arpa:1789137404.000000001"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, the request sends `If-Match`, which this route does not take, or a key that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is not frozen (`zone-not-frozen`): a retry without a key of a thaw whose answer was lost gets this, so the thaw can have landed. Or the zone is a catalog zone, whose records the server builds, or a secondary zone, whose records come from its primaries, or the local root, a copy of the root zone (`zone-kind`, with `setting` `kind`). Or a key whose first try was refused (`already-refused`) or has not settled (`unfinished`). Or a file of the zone in the configuration root holds an older text of the server itself (`zone-state`): no key keeps this refusal, so do what the problem says, which is to copy a file there or to remove it, and thaw the zone again. Or an earlier change of signed zones, or an earlier command of this signed zone, has not settled (`not-settled`), and the problem names it where the account can view it: nothing was recorded, so send the thaw again with the same key, and if it stays, restart the server"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A body that is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A body with a key this route does not take (`unreadable-body`), files of the zone that do not make a zone that can serve, or a serial that did not pass the serial of the freeze. The zone stays frozen, and the problem names the file and the line. Files of a zone with `record_expiry` that leave no NS record of the apex without an expiry time are `apex-ns-expiry`, with `setting` `zones` and no line"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the thaw failed, reading the credential failed, or the last change of a signed or held zone, such as a freeze whose write failed, is not at its end (`storage`): the problem says what ends it, and no key keeps this answer. Or the revision of the thaw runs and its journal did not take the thaw (`thaw-unfinished`): the zone does not serve until the next start writes it"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet or do not read, other changes landed each time this one was checked, too many changes wait, the thaw did not settle inside the write timeout, or the server is stopping. Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn thaw(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let (caller, id) = match entered(&state, &headers, local, client, path).await {
        Ok(entered) => entered,
        Err(problem) => return problem.into_response(),
    };
    let asked: ThawAsked = if body.is_empty() {
        ThawAsked::default()
    } else {
        match crate::problem::json_of(&headers, &body) {
            Ok(asked) => asked,
            Err(problem) => return problem.into_response(),
        }
    };
    let serial = if asked.serial_bump {
        config::ThawSerial::Bump
    } else {
        config::ThawSerial::AsWritten
    };
    let identity = identity_of(Verb::Thaw, &id, asked.serial_bump);
    let asked = match first_check(&state, &headers, &identity, &caller, Verb::Thaw, &id).await {
        Ok(asked) => asked,
        Err(answer) => return answer,
    };
    thawed(&state, &id, asked, &caller, serial).await
}

/// The thaw of zone `id` as command `asked`, once the first checks let it go on, and its answer.
/// A keyed thaw that the manager does not make answers as the ledger holds its key where another
/// try of the key landed first.
async fn thawed(
    state: &ApiState,
    id: &zone::ZoneId,
    asked: Asked,
    caller: &auth::Caller,
    serial: config::ThawSerial,
) -> axum::response::Response {
    let zone = id.clone();
    let command = asked.command.clone();
    let deadline = asked.deadline;
    let by = caller.by();
    let done = run(state, deadline, move |config| {
        if asked.keyed {
            config
                .zones()
                .thaw_keyed(&zone, command, by, UnixSeconds::new(now_seconds()), serial)
        } else {
            config
                .zones()
                .thaw(&zone, command, by, UnixSeconds::new(now_seconds()), serial)
        }
    })
    .await;
    let answer = match done {
        Ok(Ok(config::Thaw::Made(applied))) => {
            return Json(Thawed {
                zone: id.to_string(),
                revision: applied.revision,
                command: applied.id.to_string(),
            })
            .into_response();
        }
        Ok(Ok(config::Thaw::Unfinished { applied, why })) => {
            let config = std::sync::Arc::clone(&state.config);
            let next = next_start(id, deadline, move || config.zones().thaw_waits()).await;
            return thaw_unfinished(caller, id, applied.revision.value(), (&why, next))
                .into_response();
        }
        Ok(Ok(config::Thaw::NotFrozen)) => not_frozen(id).into_response(),
        // Refused before anything else was asked, so no other try of the key is looked for.
        Ok(Err(error @ config::CommandError::NotAllowed { .. })) => {
            return caller.refusal(state, id, &error).into_response();
        }
        // Whatever the ledger says of the first try of the key is truer than that nothing changed.
        Ok(Err(error @ config::CommandError::TooLate)) => {
            let first = first_answer(state, caller, &asked, Verb::Thaw, id).await;
            return first.map_or_else(
                || caller.told(state, &error).into_response(),
                |(_, answer)| answer,
            );
        }
        Ok(Err(error)) => caller.told(state, &error).into_response(),
        Err(answer) => return answer,
    };
    landed_first(state, caller, &asked, Verb::Thaw, id)
        .await
        .unwrap_or(answer)
}

/// What the next start does with a thaw that waits for it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NextStart {
    Writes,
    /// It leaves the thaw too, for these words. They can name a file of any zone.
    Leaves(String),
    /// Nothing said it before the deadline of the request.
    Unknown,
}

impl NextStart {
    fn of(waits: config::ThawWaits) -> Self {
        waits.left.map_or(Self::Writes, Self::Leaves)
    }
}

/// The result of `made`, or `None` where it is not there before `deadline`. A result that is ready wins
/// over a timer that ended, so the clock is asked again. After the deadline, `made` does not begin.
async fn before<T>(deadline: tokio::time::Instant, made: impl Future<Output = T>) -> Option<T> {
    let is_late = || tokio::time::Instant::now() >= deadline;
    if is_late() {
        return None;
    }
    let made = tokio::time::timeout_at(deadline, made).await.ok()?;
    (!is_late()).then_some(made)
}

/// What the next start does with the thaw of zone `id`, by `read`, which gets the time up to
/// `deadline`. A thaw that no longer waits needs a start all the same, because the zone does not serve.
async fn next_start(
    id: &zone::ZoneId,
    deadline: tokio::time::Instant,
    read: impl FnOnce() -> Result<Option<config::ThawWaits>, config::CommandError> + Send + 'static,
) -> NextStart {
    let read = async { tokio::task::spawn_blocking(read).await };
    let why = match before(deadline, read).await {
        Some(Ok(Ok(None))) => return NextStart::Writes,
        Some(Ok(Ok(Some(waits)))) if waits.zone == *id => return NextStart::of(waits),
        Some(Ok(Ok(Some(_)))) => String::from("a thaw of another zone waits too"),
        Some(Ok(Err(error))) => error.logged().to_string(),
        Some(Err(error)) => crate::problem::ended(&error).to_string(),
        None => String::from("the read did not end in the time of the request"),
    };
    tracing::warn!(
        zone = id.as_str(),
        why,
        "it is not known whether the next start writes a thaw that did not reach its journal"
    );
    NextStart::Unknown
}

/// The answer of a thaw of zone `id` whose revision `revision` runs and whose journal did not
/// take it, for the reason `why`. The words of [`NextStart::Leaves`] go only to a caller who can view
/// every zone.
fn thaw_unfinished(
    caller: &auth::Caller,
    id: &zone::ZoneId,
    revision: u64,
    (why, next): (&str, NextStart),
) -> Problem {
    let way = match next {
        NextStart::Unknown => String::from(
            "no other change of the configuration comes before a start writes the thaw. This server \
             could not read whether the next start writes it, and its log says why. Read the log \
             before you restart the server",
        ),
        NextStart::Writes => String::from(
            "no other change of the configuration comes before the next start, which writes the thaw. \
             Restart the server",
        ),
        NextStart::Leaves(left) if caller.views_every_zone() => format!(
            "no other change of the configuration comes before a start writes the thaw. The next start \
             leaves it too: {left}"
        ),
        NextStart::Leaves(_) => String::from(
            "no other change of the configuration comes before a start writes the thaw. The next start \
             leaves it too, because this server lost what it knew of the signing of its zones. An \
             account that can view every zone gets the way on in this answer",
        ),
    };
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "thaw-unfinished",
        "The thaw did not reach the journal",
        format!(
            "revision {revision} thaws zone {id}, and the thaw could not be written to its journal \
             ({why}). The zone does not serve, and {way}"
        ),
    )
}

/// The command of a freeze or a thaw that the first checks let go on, and whether a key names it.
#[derive(Debug, Clone)]
struct Asked {
    command: config::CommandId,
    keyed: bool,
    /// When the request has to have settled: one instant for its first checks, its tries and its
    /// write, so they wait `WRITE_TIMEOUT` together. Found by review.
    deadline: tokio::time::Instant,
}

/// The answer of another try of the key of `asked` that landed before this one, where the manager
/// refused this one: two tries of one key sent at once both find no row before either is decided,
/// and the second then meets the first in the manager, which holds the lock while it decides, so
/// its row is settled. `None` where `asked` has no key, or where the row of the key did not land,
/// such as a refusal, which this try answered or recorded itself.
async fn landed_first(
    state: &ApiState,
    caller: &auth::Caller,
    asked: &Asked,
    verb: Verb,
    id: &zone::ZoneId,
) -> Option<axum::response::Response> {
    let (landed, answer) = first_answer(state, caller, asked, verb, id).await?;
    landed.then_some(answer)
}

/// What the ledger says of the key of `asked`, and whether it is an answer to give in place of the
/// refusal of this try: a try that landed, or a read that did not finish. `None` where `asked` has no
/// key, or the ledger holds no row of it.
async fn first_answer(
    state: &ApiState,
    caller: &auth::Caller,
    asked: &Asked,
    verb: Verb,
    id: &zone::ZoneId,
) -> Option<(bool, axum::response::Response)> {
    if !asked.keyed {
        return None;
    }
    // A read that did not finish says nothing about the key, so it is not the fallback refusal of
    // the caller: another try of the key may have landed. Found by review.
    let Ok(replay) = tokio::time::timeout_at(
        asked.deadline,
        replayed(state, caller, &asked.command, verb, id),
    )
    .await
    else {
        return Some((true, crate::routes::ledger_unread().into_response()));
    };
    let (row_state, answer) = replay?;
    let landed = row_state == Some(tadoru_core::CommandState::Activated);
    Some((landed, answer))
}

/// The two changes of these routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Freeze,
    Thaw,
}

impl Verb {
    fn word(self) -> &'static str {
        match self {
            Self::Freeze => "freeze",
            Self::Thaw => "thaw",
        }
    }
}

/// The caller and the zone of a freeze or a thaw, or the refusal that records nothing: no
/// credential, an id that does not read, and `If-Match`, which the routes do not take.
async fn entered(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> Result<(auth::Caller, zone::ZoneId), Problem> {
    let caller = auth::writer_or_socket(
        state,
        headers,
        local,
        client,
        Needs::Zone(Level::Modify),
        now_seconds,
    )
    .await?;
    let id = crate::zones::zone_for(state, &caller, path, Needs::Zone(Level::Modify))?;
    if headers.contains_key(axum::http::header::IF_MATCH) {
        return Err(Problem::bad_request(
            "the freeze and the thaw take no If-Match: a freeze changes the journal and not the \
             configuration, so a revision says nothing about it. A freeze refuses a frozen zone \
             and a thaw a zone that is not frozen, so a retry gets that refusal. Send the request \
             without it",
        ));
    }
    Ok((caller, id))
}

/// What names a freeze or a thaw of zone `id` under a key: the change in a canonical text with a
/// form number. It is hashed, never applied.
fn identity_of(verb: Verb, id: &zone::ZoneId, serial_bump: bool) -> config::Payload {
    config::Payload::CreateFile {
        path: std::path::Path::new(zone_store::zones::DIR).join(id.as_str()),
        content: format!(
            "tadoru zone {}, form 1\nserial_bump {serial_bump}\n",
            verb.word()
        ),
    }
}

/// The command of the request, once its key has no answer in the ledger and the view of the zones
/// lets it go on, or the answer: the first answer of a key that the ledger holds, a zone that is
/// not there or of a kind that takes no freeze, or a freeze of a frozen zone. A refusal with a key
/// is recorded under its command on the revision of the view, so a retry of the key gets it again;
/// without a key it records nothing.
async fn first_check(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &config::Payload,
    caller: &auth::Caller,
    verb: Verb,
    id: &zone::ZoneId,
) -> Result<Asked, axum::response::Response> {
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    let keyed = crate::routes::keyed_id(headers, identity, caller)
        .map_err(axum::response::IntoResponse::into_response)?;
    if let Some(command) = &keyed {
        match tokio::time::timeout_at(deadline, replayed(state, caller, command, verb, id)).await {
            Err(_) => return Err(crate::routes::ledger_unread().into_response()),
            Ok(Some((_, answer))) => return Err(answer),
            Ok(None) => {}
        }
    }
    for _ in 0..ATTEMPTS {
        let Some(view) = state.config.zones().zone_view() else {
            return Err(
                Problem::unavailable("the state of the zones is not published yet").into_response(),
            );
        };
        if let Err(refused) = caller.may_change(state, &view.snapshot, id) {
            return Err(caller.refusal(state, id, &refused).into_response());
        }
        let statuses = view.zones().map_err(|why| {
            Problem::unavailable(format!("the state of the zones is not known: {why}"))
                .into_response()
        })?;
        let Some(refusal) = refused_by_view(&view.snapshot, statuses, verb, id) else {
            return match keyed {
                Some(command) => Ok(Asked {
                    command,
                    keyed: true,
                    deadline,
                }),
                None => command_id(verb, id)
                    .map(|command| Asked {
                        command,
                        keyed: false,
                        deadline,
                    })
                    .map_err(axum::response::IntoResponse::into_response),
            };
        };
        let summary = format!("zone {} {id}, refused", verb.word());
        let step = crate::routes::refuse_keyed_as(
            state,
            headers,
            crate::routes::Refused {
                reason: None,
                identity,
                summary: Some(summary),
                caller,
                problem: refusal,
                base: view.snapshot.revision.value(),
                deadline,
                keep: None,
                warned: crate::routes::Warned::Listed,
            },
        )
        .await;
        if let Step::Answer(answer) = step {
            return Err(answer);
        }
    }
    Err(crate::routes::moving().into_response())
}

/// How many times a route reads the view again where another revision landed while it recorded a
/// refusal.
const ATTEMPTS: usize = 3;

/// The refusal that the view of the zones gives a freeze or a thaw of zone `id`, or `None` where the
/// config manager decides: the kind of the zone, a zone of an operator that is not there, and a
/// freeze of a frozen zone. Only a thaw ends a freeze, and it makes a revision, so a refusal on the
/// revision of the view then says that it moved. A freeze leaves the revision, so the view does not
/// say that a zone is not frozen: the manager asks that under its lock. A stopped zone and a zone
/// whose last change did not settle go to the manager too, which says what stops them.
fn refused_by_view(
    snapshot: &settings::Snapshot,
    statuses: &std::collections::BTreeMap<zone::ZoneId, config::command::view::ZoneStatus>,
    verb: Verb,
    id: &zone::ZoneId,
) -> Option<Problem> {
    // The kind first: the local root holds no zone of the set, and takes no freeze or thaw.
    if let Some(problem) = crate::zone_kind::refused(snapshot, id) {
        return Some(problem);
    }
    let Some(zone) = snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
    else {
        return Some(crate::zones::no_zone(snapshot, id));
    };
    // The state names a freeze of a signed zone that is not at its end, which moves no head.
    let unsettled = statuses.get(id).is_some_and(|status| {
        status.head == config::command::view::ZoneHead::Unsettled
            || matches!(status.serving, Some((config::ZoneState::Unsettled, _)))
    });
    if zone.stopped().is_some() || unsettled {
        return None;
    }
    match (verb, zone.frozen()) {
        (Verb::Freeze, Some(frozen)) => Some(already_frozen(id, frozen.serial)),
        _ => None,
    }
}

/// The first answer of command `command`, where the ledger holds it, with the state of its row: a
/// freeze that landed, from its row, a thaw that landed, from its revision, a thaw whose revision
/// runs and whose journal did not take it as it answered the first time, and a refusal or a
/// command that has not settled as every other repeat answers them. `None` where the ledger holds
/// no such command. A ledger that does not read answers with no state.
async fn replayed(
    state: &ApiState,
    caller: &auth::Caller,
    command: &config::CommandId,
    verb: Verb,
    id: &zone::ZoneId,
) -> Option<(Option<tadoru_core::CommandState>, axum::response::Response)> {
    let config = std::sync::Arc::clone(&state.config);
    let asked = command.clone();
    let (zone, by) = (id.clone(), caller.by());
    let read = tokio::task::spawn_blocking(move || {
        let row = config.zones().command_of(&asked, &zone, &by)?;
        let waiting = match &row {
            Some(row) if row.state == tadoru_core::CommandState::Activated => {
                config.zones().thaw_waits()?
            }
            _ => None,
        };
        Ok::<_, config::CommandError>((row, waiting))
    })
    .await;
    let (row, waiting) = match read {
        Ok(Ok((row, waiting))) => (row?, waiting),
        Ok(Err(error)) => {
            return Some((None, caller.refusal(state, id, &error).into_response()));
        }
        Err(error) => {
            return Some((
                None,
                Problem::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "The change could not be read",
                    crate::problem::ended(&error).to_string(),
                )
                .into_response(),
            ));
        }
    };
    let row_state = row.state;
    Some((
        Some(row_state),
        replay_of(row, waiting, (verb, id), caller, |error| {
            caller.told(state, error)
        }),
    ))
}

/// The answer that row `row` of the ledger gives a repeat of a freeze or a thaw of zone `id`, with
/// the thaw that waits for the start, `waiting`, where one does.
fn replay_of(
    row: state::Recorded,
    waiting: Option<config::ThawWaits>,
    (verb, id): (Verb, &zone::ZoneId),
    caller: &auth::Caller,
    tell: impl Fn(&config::CommandError) -> Problem,
) -> axum::response::Response {
    let repeat = |error: config::CommandError| tell(&error).into_response();
    match (row.state, verb, row.revision) {
        (tadoru_core::CommandState::Failed, ..) => repeat(config::CommandError::AlreadyFailed {
            id: row.id,
            problem: row
                .problem
                .unwrap_or_else(|| String::from("no reason was recorded")),
        }),
        (tadoru_core::CommandState::Activated, Verb::Freeze, None) => {
            let serial = row
                .summary
                .rsplit_once(" at serial ")
                .and_then(|(_, serial)| serial.parse::<u32>().ok())
                .map(Serial::new);
            match serial {
                Some(serial) => Json(Frozen {
                    zone: id.to_string(),
                    serial,
                    since: clamped_seconds(row.received_at.value()),
                })
                .into_response(),
                None => Problem::storage(
                    "The freeze could not be read",
                    format!(
                        "command {} froze zone {id}, and its row does not say at which serial: {}",
                        row.id, row.summary
                    ),
                )
                .into_response(),
            }
        }
        (tadoru_core::CommandState::Activated, Verb::Thaw, Some(revision)) => match waiting {
            Some(waits) if waits.zone == *id => {
                let why = waits.why.clone();
                let next = NextStart::of(waits);
                thaw_unfinished(caller, id, revision.value(), (&why, next)).into_response()
            }
            _ => Json(Thawed {
                zone: id.to_string(),
                revision,
                command: row.id.to_string(),
            })
            .into_response(),
        },
        (state, ..) => repeat(config::CommandError::Unfinished { id: row.id, state }),
    }
}

/// The refusal of a freeze of zone `id`, frozen at `serial`.
fn already_frozen(id: &zone::ZoneId, serial: Serial) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "zone-frozen",
        "The zone is frozen already",
        format!(
            "zone {id} is frozen already, at serial {serial}. A freeze sent again after a lost \
             answer gets this, so the freeze can have landed. Edit its files, then thaw it"
        ),
    )
}

/// The refusal of a thaw of zone `id`, which is not frozen.
fn not_frozen(id: &zone::ZoneId) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "zone-not-frozen",
        "The zone is not frozen",
        format!(
            "zone {id} is not frozen, so there is nothing to thaw. A thaw sent again after a lost \
             answer gets this, so the thaw can have landed"
        ),
    )
}

/// The id of one freeze or thaw of zone `id` sent without a key, so each request is a command of
/// its own, as each run of the command line is.
fn command_id(verb: Verb, id: &zone::ZoneId) -> Result<config::CommandId, Problem> {
    own_command(verb.word(), id)
}

/// The id of one change of zone `id` sent without a key, which `word` names.
pub(crate) fn own_command(word: &str, id: &zone::ZoneId) -> Result<config::CommandId, Problem> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    command_id_at(word, id, since)
}

/// [`own_command`] at the time `since`, with a number that each id of this process takes once: a
/// clock can give two requests the same nanosecond. Review found that.
fn command_id_at(
    word: &str,
    id: &zone::ZoneId,
    since: std::time::Duration,
) -> Result<config::CommandId, Problem> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    config::CommandId::new(format!(
        "api:{word}:{id}:{}.{:09}.{number}",
        since.as_secs(),
        since.subsec_nanos()
    ))
    .ok_or_else(|| Problem::bad_request(format!("zone {id} has an id too long to name a {word}")))
}

/// Run `work` on the config manager on a blocking thread, with a place among the changes that wait
/// and the deadline of the request, as every other change of the API runs. A request with no time
/// left starts nothing.
async fn run<T: Send + 'static>(
    state: &ApiState,
    deadline: tokio::time::Instant,
    work: impl FnOnce(&config::ConfigManager) -> T + Send + 'static,
) -> Result<T, axum::response::Response> {
    run_as(state, deadline, None, work).await
}

/// What a request sent again does, for the answer of one that ran out of time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SentAgain {
    /// It asks for the same command where it has the same key.
    ByKey,
    /// It is a command of its own.
    IsNew,
    /// It asks for the same command, with a key or without one.
    AsItWas,
}

/// [`run`] of the work of command `command`, which the answer of a request that ran out of time
/// names, with what a request sent again does.
pub(crate) async fn run_as<T: Send + 'static>(
    state: &ApiState,
    deadline: tokio::time::Instant,
    command: Option<(&config::CommandId, SentAgain)>,
    work: impl FnOnce(&config::ConfigManager) -> T + Send + 'static,
) -> Result<T, axum::response::Response> {
    if tokio::time::Instant::now() >= deadline {
        return Err(crate::routes::out_of_time().into_response());
    }
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Err(crate::routes::too_many_changes().into_response());
    };
    let config = std::sync::Arc::clone(&state.config);
    let working = tokio::task::spawn_blocking(move || {
        let _place = place;
        work(&config)
    });
    match tokio::time::timeout_at(deadline, working).await {
        Ok(Ok(done)) => Ok(done),
        Ok(Err(error)) => Err(Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The change could not be applied",
            crate::problem::ended(&error).to_string(),
        )
        .into_response()),
        Err(_) => Err(Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "still-writing",
            "The change has not settled",
            match command {
                None => format!(
                    "the write path has held this for {} seconds, so it is neither applied nor \
                     refused yet. Read the zone again to see where it stands",
                    WRITE_TIMEOUT.as_secs()
                ),
                Some((command, SentAgain::ByKey)) => format!(
                    "the write path has held this for {} seconds, so it is neither applied nor \
                     refused yet. It runs as command {command}. Send the request again with the \
                     same Idempotency-Key, which answers what that command did",
                    WRITE_TIMEOUT.as_secs()
                ),
                Some((command, SentAgain::AsItWas)) => format!(
                    "the write path has held this for {} seconds, so it is neither applied nor \
                     refused yet. It runs as command {command}. Send the same request again, which \
                     answers what that command did",
                    WRITE_TIMEOUT.as_secs()
                ),
                Some((command, SentAgain::IsNew)) => format!(
                    "the write path has held this for {} seconds, so it is neither applied nor \
                     refused yet. It runs as command {command}. The revisions and the audit say \
                     whether it landed. A request sent again with no key is a command of its \
                     own",
                    WRITE_TIMEOUT.as_secs()
                ),
            },
        )
        .into_response()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Role;
    use tadoru_core::UnixSeconds;

    use crate::zones::tests::{call, four_zones_as, get};

    /// A POST with the token of the test server, these headers and this body.
    fn post(path: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    }

    /// The repeat of a freeze answers with `since` from the row of the ledger. The field was a
    /// `u64`, so a row from before 1970 answers 0, as it did before the time had a type.
    #[tokio::test]
    async fn the_repeat_of_a_freeze_from_before_1970_answers_since_0() {
        let row = state::Recorded {
            id: tadoru_core::CommandId::new("api:0a1b").unwrap(),
            revision: None,
            origin: tadoru_core::ChangeOrigin::Filesystem,
            summary: String::from("froze zone home-arpa at serial 7"),
            state: tadoru_core::CommandState::Activated,
            problem: None,
            generation: None,
            received_at: UnixSeconds::new(-5),
            finished_at: None,
            changes: None,
        };
        let id = zone::ZoneId::new("home-arpa").unwrap();
        let response = super::replay_of(
            row,
            None,
            (super::Verb::Freeze, &id),
            &kernel(),
            crate::Problem::in_full,
        );
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["since"], serde_json::json!(0), "{body}");
        assert_eq!(body["serial"], serde_json::json!(7), "{body}");
    }

    /// The serial of each answer that carries one is a JSON number, as it was before serials had
    /// a type: at 0 and at 4294967295, in the body of a freeze, of a change of records and of a
    /// merge.
    #[test]
    fn a_serial_is_a_json_number_in_each_answer() {
        use crate::zone_records::import::RecordsImported;
        use crate::zone_records::{ChangeResult, RecordOutcomes, RecordsChanged};
        for raw in [0, 4_294_967_295_u32] {
            let serial = dns_proto::Serial::new(raw);
            let frozen = serde_json::to_value(super::Frozen {
                zone: "home-arpa".into(),
                serial,
                since: tadoru_core::UnixSeconds::new(1),
            })
            .unwrap();
            assert_eq!(frozen["serial"], serde_json::json!(raw), "{frozen}");
            let changed = serde_json::to_value(RecordsChanged {
                command: "records:a".into(),
                result: ChangeResult::Applied,
                version: None,
                serial,
                outcomes: RecordOutcomes {
                    add: Vec::new(),
                    remove: Vec::new(),
                    turn_off: Vec::new(),
                    turn_on: Vec::new(),
                    set_ttl: Vec::new(),
                    replace: None,
                    notes: None,
                },
            })
            .unwrap();
            assert_eq!(changed["serial"], serde_json::json!(raw), "{changed}");
            let imported = serde_json::to_value(RecordsImported {
                command: "records:a".into(),
                result: ChangeResult::Applied,
                version: None,
                serial,
                added: 0,
                removed: 0,
                in_effect: 0,
                skipped: 0,
            })
            .unwrap();
            assert_eq!(imported["serial"], serde_json::json!(raw), "{imported}");
        }
    }

    async fn row(router: &Router, zone: &str) -> serde_json::Value {
        let (status, _, body) = call(router, get(&format!("/api/zones/{zone}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// A freeze freezes the zone, and the list shows it frozen with the time of the freeze. A
    /// second freeze is a 409 `zone-frozen`. A thaw thaws it in a revision of its own, and a second
    /// thaw is a 409 `zone-not-frozen`. Neither refusal records a command.
    #[tokio::test]
    async fn a_freeze_and_a_thaw_of_a_zone() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let (status, _, body) = call(&router, post("/api/zones/static-zone/freeze", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let frozen: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(frozen["zone"], "static-zone");
        let listed = row(&router, "static-zone").await;
        assert_eq!(listed["state"], "frozen", "{listed}");
        assert_eq!(listed["frozen_since"], frozen["since"]);
        let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let (status, _, body) = call(&router, post("/api/zones/static-zone/freeze", &[], "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-frozen"), "{body}");
        assert_eq!(
            manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
            rows
        );
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) = call(&router, post("/api/zones/static-zone/thaw", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let thawed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(thawed["revision"], before.value() + 1, "{body}");
        assert_eq!(row(&router, "static-zone").await["state"], "static");
        let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let (status, _, body) = call(&router, post("/api/zones/static-zone/thaw", &[], "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-not-frozen"), "{body}");
        assert_eq!(
            manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
            rows
        );
    }

    /// An edit in the configuration root that keeps the serial is refused by a thaw, and the zone
    /// stays frozen. A thaw that asks for `serial_bump` moves the serial and thaws. A body this route
    /// does not know is refused.
    #[tokio::test]
    async fn a_thaw_can_move_the_serial() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let serial = row(&router, "frozen-zone").await["serial"]
            .as_u64()
            .unwrap();
        let records = manager
            .roots()
            .config
            .path
            .join("zones/frozen-zone/records.zone");
        let text = std::fs::read_to_string(&records).unwrap();
        std::fs::write(&records, format!("{text}www IN A 192.0.2.80\n")).unwrap();
        let json = [("content-type", "application/json")];
        for body in [r#"{"serial": 9}"#, ""] {
            let headers: &[(&str, &str)] = if body.is_empty() { &[] } else { &json };
            let (status, _, answer) =
                call(&router, post("/api/zones/frozen-zone/thaw", headers, body)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            // The body with a key this route does not take is refused as a body, before the thaw.
            if !body.is_empty() {
                assert!(answer.contains("/problems/unreadable-body"), "{answer}");
            }
            assert_eq!(row(&router, "frozen-zone").await["state"], "frozen");
        }
        let (status, _, body) = call(
            &router,
            post(
                "/api/zones/frozen-zone/thaw",
                &json,
                r#"{"serial_bump": true}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let after = row(&router, "frozen-zone").await;
        assert_eq!(after["state"], "static", "{after}");
        assert!(after["serial"].as_u64().unwrap() > serial, "{after}");
        assert_eq!(after["records"], 4, "{after}");
    }

    /// Without a key, a zone that the revision does not hold is a 404, and `If-Match` is a 400,
    /// before anything is recorded.
    #[tokio::test]
    async fn the_refusals_before_the_manager_record_nothing() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        for verb in ["freeze", "thaw"] {
            let path = format!("/api/zones/nothing-here/{verb}");
            let (status, _, body) = call(&router, post(&path, &[], "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{verb}: {body}");
            let path = format!("/api/zones/static-zone/{verb}");
            let (status, _, body) = call(&router, post(&path, &[("if-match", "\"3\"")], "")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{verb}: {body}");
        }
        assert_eq!(
            manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
            rows
        );
        assert_eq!(row(&router, "static-zone").await["state"], "static");
    }

    /// The socket proves an operator on both routes, and the audit names the uid of the peer. A
    /// viewer's token is a viewer, and no credential off the socket is a 401.
    #[tokio::test]
    async fn the_socket_proves_an_operator_on_both_routes() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        for verb in ["freeze", "thaw"] {
            let path = format!("/api/zones/static-zone/{verb}");
            let (status, _, body) = call(&router, post(&path, &[], "")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{verb}: {body}");
            let bare = Request::builder()
                .method("POST")
                .uri(&path)
                .body(Body::empty())
                .unwrap();
            let (status, _, body) = call(&router, bare).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{verb}: {body}");
            let mut local = Request::builder()
                .method("POST")
                .uri(&path)
                .body(Body::empty())
                .unwrap();
            local.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            let (status, _, body) = call(&router, local).await;
            assert_eq!(status, StatusCode::OK, "{verb}: {body}");
        }
        let actor = manager.audit(UnixSeconds::new(0), 1).unwrap()[0]
            .origin
            .to_string();
        assert!(actor.contains("uid:998"), "{actor}");
    }

    /// A freeze and a thaw sent again with the key of a first try that landed get its answer
    /// again, though the zone moved on: the same serial and time of the freeze, the same revision
    /// of the thaw. Nothing is applied twice. Review found the key refused.
    #[tokio::test]
    async fn a_keyed_retry_gets_the_first_answer() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let freeze = [("idempotency-key", "freeze-once")];
        let (status, _, first) =
            call(&router, post("/api/zones/static-zone/freeze", &freeze, "")).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let (status, _, again) =
            call(&router, post("/api/zones/static-zone/freeze", &freeze, "")).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(first, again);
        let thaw = [("idempotency-key", "thaw-once")];
        let (status, _, first) =
            call(&router, post("/api/zones/static-zone/thaw", &thaw, "")).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let revision = manager.generations().current().unwrap();
        let (status, _, again) =
            call(&router, post("/api/zones/static-zone/thaw", &thaw, "")).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(first, again);
        assert_eq!(manager.generations().current().unwrap(), revision);
        // The freeze is the first answer of its key though the zone is thawed now.
        let (status, _, after) =
            call(&router, post("/api/zones/static-zone/freeze", &freeze, "")).await;
        assert_eq!(status, StatusCode::OK, "{after}");
        assert_eq!(row(&router, "static-zone").await["state"], "static");
    }

    /// A refusal of a request with a key is recorded under it: the same key after the state
    /// changed is the 409 `already-refused`, and nothing applies. A thaw of a zone that is not
    /// frozen, then a freeze, then the thaw again with its key.
    #[tokio::test]
    async fn a_keyed_refusal_keeps_its_answer() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let thaw = [("idempotency-key", "thaw-early")];
        let (status, _, body) = call(&router, post("/api/zones/static-zone/thaw", &thaw, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-not-frozen"), "{body}");
        let (status, _, body) = call(&router, post("/api/zones/static-zone/freeze", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = call(&router, post("/api/zones/static-zone/thaw", &thaw, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert_eq!(row(&router, "static-zone").await["state"], "frozen");
    }

    /// A thaw that passed the check of the view after another thaw landed meets the zone thawed
    /// in the manager, and answers the same 409 `zone-not-frozen` rather than a 422.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_thaw_that_loses_a_race_is_not_frozen() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.zones().zone_view().unwrap();
        let (status, _, body) = call(&router, post("/api/zones/frozen-zone/thaw", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        config::publish_view_for_tests(
            &manager,
            config::command::view::ZoneView::for_tests(
                std::sync::Arc::clone(&before.snapshot),
                before.zones().cloned().map_err(Clone::clone),
                None,
            ),
        );
        let (status, _, body) = call(&router, post("/api/zones/frozen-zone/thaw", &[], "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-not-frozen"), "{body}");
    }

    /// A view whose states do not read is a 503, and a stopped zone, which the view never shows
    /// frozen, goes to the manager rather than to the 409 of a zone that is not frozen.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_manager_decides_where_the_view_cannot() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let view = manager.zones().zone_view().unwrap();
        config::publish_view_for_tests(
            &manager,
            config::command::view::ZoneView::for_tests(
                std::sync::Arc::clone(&view.snapshot),
                Err(config::command::view::ZonesUnread::Lost),
                None,
            ),
        );
        let (status, _, body) = call(&router, post("/api/zones/frozen-zone/thaw", &[], "")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let mut snapshot = (*view.snapshot).clone();
        let frozen = zone::ZoneId::new("frozen-zone").unwrap();
        snapshot.zones = std::sync::Arc::new(
            snapshot
                .zones
                .with_stopped(&[(frozen, std::sync::Arc::from("a damaged tail"))]),
        );
        config::publish_view_for_tests(
            &manager,
            config::command::view::ZoneView::for_tests(
                std::sync::Arc::new(snapshot),
                view.zones().cloned().map_err(Clone::clone),
                None,
            ),
        );
        let (status, _, body) = call(&router, post("/api/zones/frozen-zone/thaw", &[], "")).await;
        assert_ne!(status, StatusCode::CONFLICT, "{body}");
        assert!(!body.contains("zone-not-frozen"), "{body}");
    }

    /// A keyed thaw that the manager refuses keeps that refusal under its key: a thaw that lost a
    /// race to another, and then a freeze, and a thaw refused for its serial, and then an edit that
    /// moves the serial. The retry of each key is the 409 `already-refused`, and the zone stays
    /// frozen. Review found the key thawing on the retry.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_keyed_refusal_of_the_manager_keeps_its_answer() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.zones().zone_view().unwrap();
        let (status, _, body) = call(&router, post("/api/zones/frozen-zone/thaw", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        config::publish_view_for_tests(
            &manager,
            config::command::view::ZoneView::for_tests(
                std::sync::Arc::clone(&before.snapshot),
                before.zones().cloned().map_err(Clone::clone),
                None,
            ),
        );
        let raced = [("idempotency-key", "thaw-raced")];
        let (status, _, body) =
            call(&router, post("/api/zones/frozen-zone/thaw", &raced, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-not-frozen"), "{body}");
        let (status, _, body) = call(&router, post("/api/zones/frozen-zone/freeze", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) =
            call(&router, post("/api/zones/frozen-zone/thaw", &raced, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert_eq!(row(&router, "frozen-zone").await["state"], "frozen");

        let records = manager
            .roots()
            .config
            .path
            .join("zones/frozen-zone/records.zone");
        let text = std::fs::read_to_string(&records).unwrap();
        std::fs::write(&records, format!("{text}www IN A 192.0.2.80\n")).unwrap();
        let serial = [("idempotency-key", "thaw-serial")];
        let (status, _, body) =
            call(&router, post("/api/zones/frozen-zone/thaw", &serial, "")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let moved = std::fs::read_to_string(&records)
            .unwrap()
            .replace("( 7 3600", "( 99 3600");
        std::fs::write(&records, moved).unwrap();
        let (status, _, body) =
            call(&router, post("/api/zones/frozen-zone/thaw", &serial, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert_eq!(row(&router, "frozen-zone").await["state"], "frozen");
        // The same edit thaws under a new key.
        let (status, _, body) = call(&router, post("/api/zones/frozen-zone/thaw", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// The word of the kernel, as a caller of a route.
    fn kernel() -> crate::auth::Caller {
        crate::auth::Caller::local(crate::Local {
            uid: 998,
            pid: None,
        })
    }

    /// The freeze and the thaw ask the caller for the zone in each view, before they say its kind or its
    /// state: with a right on another zone alone, a zone that is frozen and one that is not answer as
    /// one that is not there, and nothing is kept. The twin with the right hears the state. Break: read
    /// the state of the view first.
    #[tokio::test]
    async fn a_state_goes_to_a_caller_with_the_right_alone() {
        use tadoru_core::rights::{Level, Rights};
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let caller = |zone: &str| {
            let apex = dns_proto::Name::from_text(zone).unwrap();
            crate::auth::Caller {
                rights: Rights::on_zone(apex, Level::Modify),
                how: crate::auth::How::Token,
                acting: tadoru_core::Acting::server(),
                role: Role::Limited,
                ..kernel()
            }
        };
        let before = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("idempotency-key", "k1".parse().unwrap());
        for keyed in [&axum::http::HeaderMap::new(), &headers] {
            for verb in [super::Verb::Freeze, super::Verb::Thaw] {
                let check = async |id: &str, caller: &crate::auth::Caller| {
                    let id = zone::ZoneId::new(id).unwrap();
                    let identity = super::identity_of(verb, &id, false);
                    let answer =
                        match super::first_check(&state, keyed, &identity, caller, verb, &id).await
                        {
                            Ok(_) => return (StatusCode::OK, String::new()),
                            Err(answer) => answer,
                        };
                    let status = answer.status();
                    let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
                    (status, String::from_utf8(body.unwrap().to_vec()).unwrap())
                };
                let absent = check("no-zone", &caller("dynamic.test")).await;
                assert_eq!(absent.0, StatusCode::NOT_FOUND, "{}", absent.1);
                for id in ["frozen-zone", "static-zone"] {
                    let (status, body) = check(id, &caller("dynamic.test")).await;
                    assert_eq!((status, body.replace(id, "no-zone")), absent, "{id}");
                }
                assert_eq!(
                    manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
                    before
                );
            }
        }
        let none = axum::http::HeaderMap::new();
        for (id, zone, verb, status) in [
            ("frozen-zone", "frozen.test", super::Verb::Freeze, 409),
            ("static-zone", "static.test", super::Verb::Thaw, 409),
        ] {
            let id = zone::ZoneId::new(id).unwrap();
            let identity = super::identity_of(verb, &id, false);
            let caller = caller(zone);
            let asked = super::first_check(&state, &none, &identity, &caller, verb, &id);
            let serial = config::ThawSerial::AsWritten;
            let answer = match asked.await {
                Err(answer) => answer,
                Ok(asked) => super::thawed(&state, &id, asked, &caller, serial).await,
            };
            assert_eq!(answer.status().as_u16(), status);
        }
    }

    /// A freeze and a thaw that waited too long for the write path answer `503` `out-of-time` and keep
    /// nothing. The twin with the rights of now freezes. Break: answer it as a storage error, or lose
    /// the moment of the read on the way to the applier.
    #[tokio::test]
    async fn a_freeze_that_waited_too_long_is_out_of_time() {
        use tadoru_core::rights::{Level, Rights};
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let zone = zone::ZoneId::new("static-zone").unwrap();
        let caller = |age| crate::auth::Caller {
            rights: Rights::on_zone(
                dns_proto::Name::from_text("static.test").unwrap(),
                Level::Modify,
            ),
            read: std::time::Instant::now().checked_sub(age).unwrap(),
            how: crate::auth::How::Token,
            acting: tadoru_core::Acting::server(),
            role: Role::Limited,
            ..kernel()
        };
        let asked = || super::Asked {
            command: config::CommandId::new("k-late").unwrap(),
            keyed: true,
            deadline: tokio::time::Instant::now() + crate::WRITE_TIMEOUT,
        };
        let rows = || manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let (before, old) = (rows(), caller(crate::WRITE_TIMEOUT));
        for answer in [
            super::froze(&state, &zone, asked(), &old).await,
            super::thawed(&state, &zone, asked(), &old, config::ThawSerial::AsWritten).await,
        ] {
            assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
            let body = String::from_utf8(body.unwrap().to_vec()).unwrap();
            assert!(body.contains("/problems/out-of-time"), "{body}");
            assert!(body.contains("Nothing changed"), "{body}");
        }
        assert_eq!(rows(), before);
        let now = caller(std::time::Duration::ZERO);
        let answer = super::froze(&state, &zone, asked(), &now).await;
        assert_eq!(answer.status(), StatusCode::OK);
        // The repeat gets the first answer, however old its rights are.
        let answer = super::froze(&state, &zone, asked(), &old).await;
        assert_eq!(answer.status(), StatusCode::OK);
        // So does the repeat of a refused one: this zone is frozen, which the key keeps.
        let again = || super::Asked {
            command: config::CommandId::new("k-again").unwrap(),
            ..asked()
        };
        let first = super::froze(&state, &zone, again(), &now).await;
        assert_eq!(first.status(), StatusCode::CONFLICT);
        let repeat = super::froze(&state, &zone, again(), &old).await;
        assert_eq!(repeat.status(), StatusCode::CONFLICT);
    }

    /// Two tries of one key sent at once both find no row: the first lands, and the second meets
    /// it in the manager. The second answers as the first did, a freeze with its serial and a thaw
    /// with its revision, rather than with the 409 of a frozen zone or the 422 of an id recorded
    /// before. Review found that.
    #[tokio::test]
    async fn the_second_of_two_tries_of_a_key_answers_as_the_first() {
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let zone = zone::ZoneId::new("static-zone").unwrap();
        let origin = || config::ChangeOrigin::Api {
            user: "tester".into(),
        };
        let asked = |id: &str| super::Asked {
            command: config::CommandId::new(id).unwrap(),
            keyed: true,
            deadline: tokio::time::Instant::now() + crate::WRITE_TIMEOUT,
        };
        let config::Freeze::Made(frozen) = manager
            .zones()
            .freeze_keyed(
                &zone,
                asked("k-freeze").command,
                (
                    origin(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(400),
            )
            .unwrap()
        else {
            panic!("the first try freezes");
        };
        let answer = super::froze(&state, &zone, asked("k-freeze"), &kernel()).await;
        assert_eq!(answer.status(), StatusCode::OK);
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["serial"], frozen.serial.value(), "{body}");

        let config::Thaw::Made(applied) = manager
            .zones()
            .thaw_keyed(
                &zone,
                asked("k-thaw").command,
                (
                    origin(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(410),
                config::ThawSerial::AsWritten,
            )
            .unwrap()
        else {
            panic!("the first try thaws");
        };
        let answer = super::thawed(
            &state,
            &zone,
            asked("k-thaw"),
            &kernel(),
            config::ThawSerial::AsWritten,
        )
        .await;
        assert_eq!(answer.status(), StatusCode::OK);
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["revision"], applied.revision.value(), "{body}");
    }

    /// While the facts of the signing are lost, the answer of an unfinished thaw does not send anyone to
    /// a restart, which leaves the thaw. A caller who can view every zone gets the words of what keeps
    /// it, with the place to correct. A caller with a right on this zone alone gets no path of a key
    /// file and no name of another zone. The control: with the facts known, both are sent to a restart.
    /// Breaks: the restart stays in the text. Each caller gets the words.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_unfinished_thaw_that_a_start_leaves_names_no_restart() {
        use tadoru_core::rights::{Level, Rights};
        let (_dir, _state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let zone = zone::ZoneId::new("frozen-zone").unwrap();
        let command = config::CommandId::new("k-left").unwrap();
        config::fail_next_thaw_append_for_tests();
        let by = config::ChangeOrigin::Api {
            user: "tester".into(),
        };
        let first = manager.zones().thaw_keyed(
            &zone,
            command.clone(),
            (
                by,
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            config::ThawSerial::AsWritten,
        );
        assert!(matches!(first, Ok(config::Thaw::Unfinished { .. })));
        let apex = dns_proto::Name::from_text("frozen.test").unwrap();
        let of_the_zone = crate::auth::Caller {
            rights: Rights::on_zone(apex, Level::Modify),
            how: crate::auth::How::Token,
            role: Role::Limited,
            ..kernel()
        };
        let row = manager.zones().command_of(&command, &zone, &kernel().by());
        let row = row.unwrap().expect("the row of the key");
        let why = manager.zones().thaw_waits().unwrap().unwrap();
        assert_eq!(why.left, None);
        let said = async |caller: &crate::auth::Caller, left: Option<&str>| {
            let waits = config::ThawWaits {
                left: left.map(String::from),
                ..why.clone()
            };
            let verb = (super::Verb::Thaw, &zone);
            let tell = crate::Problem::in_full;
            let answer = super::replay_of(row.clone(), Some(waits), verb, caller, tell);
            assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
            String::from_utf8(body.unwrap().to_vec()).unwrap()
        };
        for caller in [&kernel(), &of_the_zone] {
            let body = said(caller, None).await;
            assert!(body.contains("Restart the server"), "{body}");
        }
        let left = "no start appends it: secrets/dnssec/static-zone/keys.toml is damaged";
        let body = said(&kernel(), Some(left)).await;
        assert!(!body.contains("Restart the server"), "{body}");
        assert!(body.contains(left), "{body}");
        let body = said(&of_the_zone, Some(left)).await;
        assert!(!body.contains("Restart the server"), "{body}");
        assert!(body.contains("The next start leaves it too"), "{body}");
        assert!(!body.contains("secrets"), "{body}");
        assert!(!body.contains("static"), "{body}");

        // The first answer of the same thaw says the same to each caller.
        let named = String::from(left);
        for (caller, next) in [
            (&kernel(), super::NextStart::Leaves(named.clone())),
            (&of_the_zone, super::NextStart::Leaves(named)),
            (&of_the_zone, super::NextStart::Writes),
        ] {
            let waits = match &next {
                super::NextStart::Leaves(left) => Some(left.as_str()),
                _ => None,
            };
            let revision = row.revision.unwrap().value();
            let first = super::thaw_unfinished(caller, &zone, revision, (&why.why, next.clone()));
            let first = axum::body::to_bytes(
                axum::response::IntoResponse::into_response(first).into_body(),
                usize::MAX,
            )
            .await;
            let first = String::from_utf8(first.unwrap().to_vec()).unwrap();
            assert_eq!(first, said(caller, waits).await, "{next:?}");
        }
    }

    /// While a thaw waits, a freeze of the zone is refused, and why the thaw waits can name a file of any
    /// zone. A caller who can view everything gets these words. A caller with a right on this zone alone
    /// gets fixed words of the same status, for the first try of a key and for its repeat.
    /// Break: the refusal says that its words are about the file of the zone alone.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_freeze_before_a_waiting_thaw_says_why_to_who_views_everything() {
        use tadoru_core::rights::{Level, Rights};
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let zone = zone::ZoneId::new("frozen-zone").unwrap();
        config::fail_next_thaw_append_for_tests();
        let asked = |key: &str| super::Asked {
            command: config::CommandId::new(key).unwrap(),
            keyed: true,
            deadline: tokio::time::Instant::now() + crate::WRITE_TIMEOUT,
        };
        // On this thread, because the fault of the append is one of a thread.
        let thawed = manager.zones().thaw_keyed(
            &zone,
            config::CommandId::new("k-thaw").unwrap(),
            kernel().by(),
            UnixSeconds::new(400),
            config::ThawSerial::AsWritten,
        );
        assert!(matches!(thawed, Ok(config::Thaw::Unfinished { .. })));
        assert!(manager.zones().thaw_waits().unwrap().is_some());
        let apex = dns_proto::Name::from_text("frozen.test").unwrap();
        let of_the_zone = crate::auth::Caller {
            rights: Rights::on_zone(apex, Level::Modify),
            how: crate::auth::How::Token,
            role: Role::Limited,
            ..kernel()
        };
        for (caller, key, hears) in [(&kernel(), "k-all", true), (&of_the_zone, "k-own", false)] {
            for status in [StatusCode::UNPROCESSABLE_ENTITY, StatusCode::CONFLICT] {
                let answer = match status {
                    StatusCode::UNPROCESSABLE_ENTITY => {
                        super::froze(&state, &zone, asked(key), caller).await
                    }
                    _ => {
                        let command = config::CommandId::new(key).unwrap();
                        let verb = super::Verb::Freeze;
                        let repeat = super::replayed(&state, caller, &command, verb, &zone);
                        repeat.await.expect("the row of the refusal").1
                    }
                };
                assert_eq!(answer.status(), status, "{key}");
                let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
                let body = String::from_utf8(body.unwrap().to_vec()).unwrap();
                assert_eq!(body.contains("a thaw of the zone waits"), hears, "{body}");
            }
        }
    }

    /// The read of what the next start does has the time that the request has left. Where it is late,
    /// fails or ends in a panic, the answer says that this is not known, and it sends nobody to a restart
    /// that helps. A thaw of another zone says nothing of this one.
    /// Breaks: the read has no deadline. A read that failed counts as a thaw that the next start writes.
    /// A result that is ready after the deadline counts. The read begins after the deadline.
    #[tokio::test(start_paused = true)]
    async fn a_read_that_does_not_say_what_a_start_does_promises_nothing() {
        use super::NextStart;
        let zone = zone::ZoneId::new("frozen-zone").unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let waits = |zone: &str, left: Option<&str>| config::ThawWaits {
            zone: zone::ZoneId::new(zone).unwrap(),
            why: String::from("it waits"),
            left: left.map(String::from),
        };
        let (own, left) = (waits("frozen-zone", None), waits("frozen-zone", Some("no")));
        let other = waits("static-zone", None);
        for (found, next) in [
            (None, NextStart::Writes),
            (Some(own), NextStart::Writes),
            (Some(left), NextStart::Leaves(String::from("no"))),
            (Some(other), NextStart::Unknown),
        ] {
            let read = super::next_start(&zone, deadline, move || Ok(found)).await;
            assert_eq!(read, next);
        }
        let failed = || Err(config::CommandError::TooLate);
        let read = super::next_start(&zone, deadline, failed).await;
        assert_eq!(read, NextStart::Unknown);
        let read = super::next_start(&zone, deadline, || panic!("the read of the test")).await;
        assert_eq!(read, NextStart::Unknown);

        let (ends, stalled) = std::sync::mpsc::channel::<()>();
        let late = super::next_start(&zone, deadline, move || {
            let _ended = stalled.recv();
            Ok(None)
        });
        // The clock of the test does not move on by itself while a blocking thread runs.
        let (read, ()) = tokio::join!(
            late,
            tokio::time::advance(std::time::Duration::from_secs(6))
        );
        assert_eq!(read, NextStart::Unknown);
        drop(ends);
        // The deadline is over now, so no read begins.
        let begun = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let begins = std::sync::Arc::clone(&begun);
        let over = super::next_start(&zone, deadline, move || {
            begins.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        });
        assert_eq!(over.await, NextStart::Unknown);
        assert!(!begun.load(std::sync::atomic::Ordering::SeqCst));
        // It is ready at its first look, and the clock moved past the deadline in that look.
        let step = std::time::Duration::from_secs(2);
        for (deadline, made) in [(step, None), (2 * step, Some(1))] {
            let mut moves = Box::pin(tokio::time::advance(step));
            let ready = std::future::poll_fn(|context| {
                let _moved = moves.as_mut().poll(context);
                std::task::Poll::Ready(1)
            });
            let deadline = tokio::time::Instant::now() + deadline;
            assert_eq!(super::before(deadline, ready).await, made);
        }

        let caller = kernel();
        let answer = super::thaw_unfinished(&caller, &zone, 7, ("the disk is full", read));
        let answer = axum::response::IntoResponse::into_response(answer);
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
        let body = String::from_utf8(body.unwrap().to_vec()).unwrap();
        assert!(body.contains("could not read whether"), "{body}");
        assert!(!body.contains("Restart the server"), "{body}");
    }

    /// A thaw whose revision runs and whose journal did not take it answers a 500
    /// `thaw-unfinished`, and a retry of its key gets the same while the thaw waits for the start,
    /// not the 200 of a thaw that serves: from the ledger, and where the retry meets the first try
    /// in the manager. Review found the 200.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_keyed_retry_of_an_unfinished_thaw_is_unfinished() {
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let zone = zone::ZoneId::new("frozen-zone").unwrap();
        let origin = || config::ChangeOrigin::Api {
            user: "tester".into(),
        };
        let command = config::CommandId::new("k-unfinished").unwrap();
        // The hook fails the next append on this thread, so the first try runs here.
        config::fail_next_thaw_append_for_tests();
        let first = manager
            .zones()
            .thaw_keyed(
                &zone,
                command.clone(),
                (
                    origin(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(400),
                config::ThawSerial::AsWritten,
            )
            .unwrap();
        assert!(
            matches!(first, config::Thaw::Unfinished { .. }),
            "{first:?}"
        );
        let unfinished = |answer: axum::response::Response| async move {
            let status = answer.status();
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert!(body.contains("/problems/thaw-unfinished"), "{body}");
        };
        let (_, answer) = super::replayed(&state, &kernel(), &command, super::Verb::Thaw, &zone)
            .await
            .expect("the row of the key");
        unfinished(answer).await;
        let asked = super::Asked {
            command,
            keyed: true,
            deadline: tokio::time::Instant::now() + crate::WRITE_TIMEOUT,
        };
        unfinished(
            super::thawed(
                &state,
                &zone,
                asked,
                &kernel(),
                config::ThawSerial::AsWritten,
            )
            .await,
        )
        .await;
    }

    /// A freeze lands after the thaw read the view, and leaves the revision. The view then says that the
    /// zone is not frozen, and the thaw thaws it all the same, so its key keeps no refusal.
    /// Break: the view refuses a thaw of a zone that it does not show as frozen.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_freeze_behind_the_view_costs_a_thaw_no_key() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.zones().zone_view().unwrap();
        let path = "/api/zones/static-zone/freeze";
        let (status, _, body) = call(&router, post(path, &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(before.snapshot.revision, revision);
        config::publish_view_for_tests(
            &manager,
            config::command::view::ZoneView::for_tests(
                std::sync::Arc::clone(&before.snapshot),
                before.zones().cloned().map_err(Clone::clone),
                None,
            ),
        );
        let key = [("idempotency-key", "thaw-late")];
        let thaw = || post("/api/zones/static-zone/thaw", &key, "");
        let (status, _, body) = call(&router, thaw()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, again) = call(&router, thaw()).await;
        assert_eq!((status, again), (StatusCode::OK, body));
    }

    /// The ledger did not finish the row of a freeze that landed. Another freeze of the zone still hears
    /// that the zone is frozen, with no key and with a new one.
    /// Break: the view lets a freeze of a frozen zone go on.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_freeze_of_a_frozen_zone_is_refused_while_the_row_of_the_first_waits() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let ledger = state::state_file::testing::control(&manager.roots().state.path).unwrap();
        ledger
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_places BEFORE INSERT ON journal_places
                 BEGIN SELECT RAISE(ABORT, 'no places'); END;",
            )
            .unwrap();
        let freeze = |key: &'static str| {
            let key = [("idempotency-key", key)];
            let headers = if key[0].1.is_empty() {
                &[][..]
            } else {
                &key[..]
            };
            call(&router, post("/api/zones/static-zone/freeze", headers, ""))
        };
        let (status, _, body) = freeze("freeze-first").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let row = manager.audit(UnixSeconds::new(0), 1).unwrap().remove(0);
        assert_eq!(row.state, tadoru_core::CommandState::Received);
        for key in ["", "freeze-second"] {
            let (status, _, body) = freeze(key).await;
            assert_eq!(status, StatusCode::CONFLICT, "{key}: {body}");
            assert!(body.contains("/problems/zone-frozen"), "{key}: {body}");
        }
    }

    /// Two thaws with one key, of a zone that is not frozen, that both find no row of the key: the first
    /// keeps its refusal, and the second meets it under the lock and answers as every later try.
    /// Break: the second hears that its command was recorded before.
    #[tokio::test]
    async fn the_second_of_two_refused_thaws_of_a_key_hears_the_kept_refusal() {
        let (_dir, state, _manager) = crate::zones::tests::four_zones_state(Role::Operator);
        let zone = zone::ZoneId::new("static-zone").unwrap();
        let identity = super::identity_of(super::Verb::Thaw, &zone, false);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("idempotency-key", "thaw-twice".parse().unwrap());
        let caller = kernel();
        let look = || {
            super::first_check(
                &state,
                &headers,
                &identity,
                &caller,
                super::Verb::Thaw,
                &zone,
            )
        };
        let (first, second) = (look().await.ok().unwrap(), look().await.ok().unwrap());
        for (asked, problem) in [(first, "zone-not-frozen"), (second, "already-refused")] {
            let serial = config::ThawSerial::AsWritten;
            let answer = super::thawed(&state, &zone, asked, &caller, serial).await;
            let status = answer.status();
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
            let body = String::from_utf8(body.unwrap().to_vec()).unwrap();
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert!(body.contains(&format!("/problems/{problem}")), "{body}");
        }
    }

    /// Two requests without a key in the same nanosecond are two commands. Review found them one.
    #[test]
    fn two_ids_at_one_time_differ() {
        let zone = zone::ZoneId::new("static-zone").unwrap();
        let at = std::time::Duration::from_nanos(1_792_456_126_000_000_007);
        let first = super::command_id_at("thaw", &zone, at).unwrap();
        let second = super::command_id_at("thaw", &zone, at).unwrap();
        assert_ne!(first, second);
    }
}
