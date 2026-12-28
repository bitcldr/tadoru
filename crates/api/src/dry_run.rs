//! The dry run of a change of `server.toml`, `node.toml`, `blocking.toml` or `clients.toml`:
//! `POST /api/server/check`,
//! `POST /api/node/check`, `POST /api/blocking/check` and `POST /api/clients/check`. And the dry
//! run of a change of the `zone.toml` of one zone, `POST /api/zones/{id}/check`, which takes the
//! body of `PATCH /api/zones/{id}` and runs its checks of the zones first ([`check_zone`]).
//!
//! A dry run checks a change the way the save of the same request checks it, and records nothing
//! ([`config::ConfigManager::check`]). The body is the body of the `PATCH` as JSON, or the whole
//! file as `text/plain`, as the `PUT` takes it. The caller, `If-Match` and the answers of a refusal
//! are those of the save.
//!
//! The dry run reads `Idempotency-Key` as a save reads it, so it answers as the save of the same
//! request would. A key that the save refuses is refused. A key that names a command answers with
//! that command's outcome. Any other key runs every check, though the change writes what already
//! runs, as a save with a key makes a revision then. Without a key, a change that writes what runs
//! is `unchanged`, and a repeat of a change that a save refused, the same body against the same
//! revision, gets that refusal again, as its save does. The dry run records nothing, so the key
//! stays free for the save.
//!
//! A check waits for the lock of the write path as a save does, so it takes a place among the
//! changes that wait. It takes a place of the checks first ([`admit`]), so the checks hold half of
//! the places at most, and the saves keep the rest.

use crate::guard::Needs;
use std::sync::Arc;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::{Level, Section};

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse as _;
use config::{CommandError, Payload};
use serde::Serialize;
use tadoru_core::Revision;

use crate::guard::Charge;
use crate::problem::Problem;
use crate::routes::{
    Step, keyed_id, now_seconds, replace_payload, settings_payload, too_many_changes,
};
use crate::settings_file::SettingsFile;
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// What a dry run of a change answers: what the save of the same request would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CheckedChange {
    /// The revision that ran where the change was checked. For an `unchanged` change, the revision
    /// that holds what it writes. Where `command` is present, the revision that command became.
    /// Absent where no revision runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>)]
    pub revision: Option<Revision>,
    /// Whether the save would make no new revision. Without an `Idempotency-Key`, that is a change
    /// that writes what already runs. With a key, that is a key that names a change already
    /// applied, and a save with a key makes a revision even where the change writes what runs.
    pub unchanged: bool,
    /// The command that the request names, where the ledger holds it as applied: the change of the
    /// `Idempotency-Key`, or without a key the same body against the same revision. The save
    /// answers with that command and its revision again. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The settings whose change would wait for a restart, against what the process serves now:
    /// those of `node.toml` in the order of its rules, then `retention_days`, `retention_mib` and
    /// `stats_retention_days` where the value differs from the one that the start handed the query
    /// log, also where the log did not open. Empty where none would.
    pub waits_for_restart: Vec<String>,
    /// Whether a zone owes a result of a change of records that the save tries to settle first.
    /// The try can change the answer both ways, so this answer is provisional while it is true. A
    /// refusal of the checks carries the same member, `"results_owed": true`, where it holds.
    pub results_owed: bool,
    /// What the configuration of the change holds that an operator wants to know, though it passes,
    /// such as a rule of transfers that holds every address of IPv4. Each has its file, its `code`
    /// and the words of its line in the log, in the order of the log: the warnings of transfers, of
    /// catalog zones, of NOTIFY and of the keys of forwarded updates, at most 64. An entry `more`
    /// counts the rest. Then come the zones that take the default of `query_from`: one
    /// `zone_reach_default` where more of them take it than in the revision that runs, and one
    /// `zone_reach_uncovered` for each network of the recursion lists that the default leaves out.
    /// Then the exposures of `node.toml`. The cap counts neither of the last two kinds. For a
    /// change that passed, the list is of the configuration that it makes, against the revision
    /// that runs. For an `unchanged` change, and where `command` is present, it is the list of the
    /// revision that runs. Empty where none holds.
    pub warnings: Vec<settings::revision_warnings::RevisionWarning>,
    /// Each zone that the save signs again, by its id. The check made sure that the key file of the
    /// zone is there and that the signed zones fit. It made no signature and asked no clock, so the
    /// save can still be refused for the clock. Absent where the save signs no zone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub signs: Vec<String>,
}

/// The places that one check holds until it ends: one of the checks, and one among the changes
/// that wait.
pub(crate) struct Admitted {
    _checking: tokio::sync::OwnedSemaphorePermit,
    _writing: tokio::sync::OwnedSemaphorePermit,
}

/// The places of a check: a place of the checks first, then a place among the changes that wait.
/// None of either is 503 `too-many-changes` at once. A check never takes a place among the changes
/// and gives it back, so it holds one of the [`crate::CHECKING_AT_ONCE`] places or none, and the
/// saves keep the others. Review found the earlier rule, which took the place and then counted
/// what stayed free, holding the last place for a moment.
pub(crate) fn admit(state: &ApiState) -> Result<Admitted, Problem> {
    let checking = state
        .checking
        .clone()
        .try_acquire_owned()
        .map_err(|_| too_many_checks())?;
    let writing = state
        .writing
        .clone()
        .try_acquire_owned()
        .map_err(|_| too_many_checks())?;
    Ok(Admitted {
        _checking: checking,
        _writing: writing,
    })
}

/// The 503 of a check that is not admitted: the `too-many-changes` of a save, in the words of a
/// check.
fn too_many_checks() -> Problem {
    Problem {
        detail: format!(
            "too many checks or changes wait for the write path. At most {} checks wait at once, \
             so a save keeps {} of the {} places. A check writes nothing. Send it again in a moment",
            crate::CHECKING_AT_ONCE,
            crate::WRITING_AT_ONCE - crate::CHECKING_AT_ONCE,
            crate::WRITING_AT_ONCE
        ),
        ..too_many_changes()
    }
}

/// The 503 of a dry run that did not finish in time.
pub(crate) fn still_checking() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-checking",
        "The check did not finish",
        format!(
            "the write path held this check for {} seconds, so it has no answer yet. A check \
             writes nothing, so nothing of it is recorded. Send it again in a moment",
            WRITE_TIMEOUT.as_secs()
        ),
    )
}

/// Whether the content type of `headers` is `text/plain`, with any parameter.
fn says_text(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/plain"))
}

/// The payload of `body` for `file`: the whole file as `text/plain`, as the `PUT` makes it, or the
/// settings of a JSON object, as the `PATCH` makes it. The content type picks one, so another type
/// is refused with 415.
///
/// From the body and the file alone, as the save makes it: the applier decides, under its lock,
/// whether the generation holds the file.
///
/// The type comes first, so a body of another type is 415 before it is decoded, a body that is not
/// UTF-8 too. Review found it answering 400 there, against the words of the route.
fn payload_of(headers: &HeaderMap, file: SettingsFile, body: &[u8]) -> Result<Payload, Problem> {
    if says_text(headers) {
        return replace_payload(file, body);
    }
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return Err(Problem::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "wrong-content-type",
            "This route takes application/json or text/plain",
            "send the settings to change as `content-type: application/json`, or the whole file \
             as `content-type: text/plain`",
        ));
    }
    let text = crate::problem::text_of(body)?;
    settings_payload(headers, file.path(), &text)
}

/// Check the change of `file` in `body` as its save would check it.
pub(crate) async fn check_file(
    state: &ApiState,
    headers: &HeaderMap,
    caller: &auth::Caller,
    file: SettingsFile,
    body: &[u8],
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    let payload = match payload_of(headers, file, body) {
        Ok(payload) => payload,
        Err(problem) => return problem.into_response(),
    };
    let against = match crate::entity_tag::against(headers) {
        Ok(against) => against,
        Err(problem) => return problem.into_response(),
    };
    // The identifier of the save of this request, as `routes::change_on` derives it.
    let keyed = headers.contains_key("idempotency-key");
    let id = match keyed_id(headers, &payload, caller) {
        Ok(Some(id)) => id,
        Ok(None) => match &against {
            Some(against) => config::command_id_against("api", &payload, against),
            None => config::command_id("api", &payload, state.live.revision()),
        },
        Err(problem) => return problem.into_response(),
    };
    let command = caller.command(id, against, payload);
    // A place among the changes that wait, as a save takes one: a check waits for the same lock.
    // Both places go back when the check ends on its blocking thread.
    let place = match admit(state) {
        Ok(place) => place,
        Err(problem) => return problem.into_response(),
    };
    let config = std::sync::Arc::clone(&state.config);
    let now = now_seconds();
    // The command copies the body, so the check keeps its charge until it ends, also past a `503
    // still-checking`.
    let checking = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        // Without a key, as the save: a repeat of a refused change is checked again.
        match keyed {
            true => config.check(&command, false, UnixSeconds::new(now)),
            false => config.check_without_key(&command, UnixSeconds::new(now)),
        }
    });
    // The check goes on to its end on its blocking thread, and writes nothing.
    let Ok(checked) = tokio::time::timeout(WRITE_TIMEOUT, checking).await else {
        return still_checking().into_response();
    };
    match checked {
        Ok(dry) => answer(state, caller, dry),
        Err(error) => task_ended(&error),
    }
}

/// The answer of a dry run that ended.
fn answer(
    state: &ApiState,
    caller: &auth::Caller,
    dry: config::DryRun,
) -> axum::response::Response {
    let config::DryRun {
        outcome,
        results_owed,
    } = dry;
    let running = || {
        let snapshot = state.live.snapshot();
        crate::info::waits_for_restart(state, &snapshot.node, &snapshot.server)
    };
    let answer = match outcome {
        // A change that gives what an admin alone gives is refused as its save refuses it, judged
        // under the lock of the check.
        Ok(config::CheckedChange::Passed { grants, .. })
            if !grants.is_empty()
                && crate::routes::Sees::of(caller) == crate::routes::Sees::Coarse =>
        {
            return crate::routes::needs_admin(state, caller, &grants).into_response();
        }
        Ok(config::CheckedChange::Passed {
            revision,
            node,
            server,
            warnings,
            signs,
            ..
        }) => CheckedChange {
            revision,
            unchanged: false,
            command: None,
            waits_for_restart: crate::info::waits_for_restart(state, &node, &server),
            results_owed,
            warnings: caller.warned(state, warnings),
            signs: signs.iter().map(ToString::to_string).collect(),
        },
        // What waits for a restart, of the revision that the check found, and not of one that a
        // save made since.
        Ok(config::CheckedChange::Unchanged {
            revision,
            settings,
            warnings,
        }) => CheckedChange {
            revision: Some(revision),
            unchanged: true,
            command: None,
            waits_for_restart: match settings.as_deref() {
                Some((node, server)) => crate::info::waits_for_restart(state, node, server),
                None => running(),
            },
            results_owed: false,
            warnings: caller.warned(state, warnings),
            signs: Vec::new(),
        },
        // The answer of the repeat of a command that the ledger holds, as the save gives it again.
        Err(CommandError::AlreadyApplied(applied)) => CheckedChange {
            revision: Some(applied.revision),
            unchanged: true,
            command: Some(applied.id.to_string()),
            waits_for_restart: running(),
            results_owed: false,
            warnings: caller.warned(state, state.live.warnings()),
            signs: Vec::new(),
        },
        // A refusal of the checks that the try of the save can change carries the flag. A stale
        // revision, a repeat, a stop and a failure of the ledger do not depend on the try.
        Err(
            error @ (CommandError::Invalid(_)
            | CommandError::Frozen(_)
            | CommandError::ZoneState(_)
            | CommandError::Exists(_)
            | CommandError::Missing(_)),
        ) if results_owed => return owing(caller.told(state, &error)),
        Err(error) => {
            caller.heard(state, &error);
            return caller.told(state, &error).into_response();
        }
    };
    (StatusCode::OK, Json(answer)).into_response()
}

/// `problem` with the member `"results_owed": true`, the extension of a refusal that the try of
/// the save can change (RFC 9457 section 3.2).
pub(crate) fn owing(problem: Problem) -> axum::response::Response {
    // Fixed words before it is serialized, as every `Problem` has them, where the body of the
    // request names a setting of transfers over TLS: a long refusal keeps its type, its title and
    // this member.
    let problem = crate::pin_shape::fixed_now(problem);
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut document = serde_json::to_value(&problem).unwrap_or_default();
    if let Some(members) = document.as_object_mut() {
        members.insert("results_owed".into(), serde_json::Value::Bool(true));
    }
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        document.to_string(),
    )
        .into_response()
}

/// What the judge of a refusal of the view takes: `If-Match`, the revision of the view, the
/// deadline of the check, and what its blocking task holds until it ends.
pub(crate) struct Judging {
    pub(crate) against: Option<config::Against>,
    pub(crate) base: u64,
    pub(crate) deadline: tokio::time::Instant,
    /// The places of the check, which go back when the task ends, also past a `still-checking`.
    pub(crate) held: Arc<Admitted>,
    /// The charge of the body, whose words the refusal carries.
    pub(crate) keep: Option<Arc<Charge>>,
}

/// Answer `problem`, a refusal that the check found against the view, as the save answers it before
/// it records anything: a malformed or stale `If-Match` first, and a revision of the view that no
/// longer runs is a check again. The check records nothing, so no command goes with it. The task
/// waits for the lock of the applier, so it holds the places of the check and the charge of the
/// body until it ends.
pub(crate) async fn judged_in_view(
    state: &ApiState,
    caller: &auth::Caller,
    judging: Judging,
    problem: Problem,
) -> Step {
    let Judging {
        against,
        base,
        deadline,
        held,
        keep,
    } = judging;
    let config = Arc::clone(&state.config);
    let detail = problem.detail.clone();
    let now = now_seconds();
    let judging = tokio::task::spawn_blocking(move || {
        let _held = held;
        let _keep = keep;
        config.refuse_on(
            None,
            None,
            against.as_ref(),
            &detail,
            Revision::new(base),
            UnixSeconds::new(now),
        )
    });
    match tokio::time::timeout_at(deadline, judging).await {
        Ok(Ok(Ok(()))) => Step::Answer(problem.into_response()),
        Ok(Ok(Err(config::CommandError::Moved { .. }))) => Step::Again,
        Ok(Ok(Err(error))) => Step::Answer(caller.told(state, &error).into_response()),
        Ok(Err(error)) => Step::Answer(task_ended(&error)),
        Err(_) => Step::Answer(still_checking().into_response()),
    }
}

/// Check a change of `server.toml` as its save would check it, and change nothing.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/server/check",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the save takes it. A check against a tag that does not run is refused with 409, as its save is"),
        ("idempotency-key" = Option<String>, Header, description = "The key of the save that this check speaks for. A key that names a change answers with its outcome, as the save would. Any other key runs every check, though the change writes what runs, as a save with a key makes a revision then. Without a key, the repeat of a refused change is checked again, as the save judges it again, and the repeat of a change that landed answers that. The check records nothing, so the key stays free for the save"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated check and ignored for a bearer token"),
    ),
    request_body(
        description = "The change, as its save takes it: the settings to change as JSON, as `PATCH /api/server` takes them, or the whole file as text, as `PUT /api/server` takes it. The content type picks one. A JSON body is refused as its `PATCH` refuses it, with the same fixed words where its text names a setting of transfers over TLS",
        content(
            (crate::routes::ServerPatch = "application/json", example = json!({"max_retries": 4})),
            (String = "text/plain", example = "forwarders = [\"1.1.1.1\"]\nmax_retries = 3\n"),
        ),
    ),
    responses(
        (status = 200, body = CheckedChange, description = "The change passed every check of its save that binds nothing, or its save would make no new revision (`unchanged`). The bind of a listener is not checked", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": [], "results_owed": false, "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match, a change that was refused before (`already-refused`) by its key, a change that has not settled, or a key that names a change of the records of a zone. The save answers the same"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use, with its file, setting and line, as the save refuses it. Where a zone owes a result of a change of records that the save tries first, this and a 409 of the state of a zone carry `\"results_owed\": true`, because the save can answer otherwise"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The check did not finish inside the write timeout (`still-checking`), and it wrote nothing. Or too many changes or checks wait (`too-many-changes`): at most four checks wait at once, and past that a check answers this at once, so a save keeps at least four places. Or the server is stopping (`stopping`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the ledger failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(crate) async fn check_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Resolver),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    check_file(&state, &headers, &caller, SettingsFile::Server, &body, keep).await
}

/// Check a change of `node.toml` as its save would check it, and change nothing.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/node/check",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the save takes it. A check against a tag that does not run is refused with 409, as its save is"),
        ("idempotency-key" = Option<String>, Header, description = "The key of the save that this check speaks for. A key that names a change answers with its outcome, as the save would. Any other key runs every check, though the change writes what runs, as a save with a key makes a revision then. Without a key, the repeat of a refused change is checked again, as the save judges it again, and the repeat of a change that landed answers that. The check records nothing, so the key stays free for the save"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated check and ignored for a bearer token"),
    ),
    request_body(
        description = "The change, as its save takes it: the settings to change as JSON, as `PATCH /api/node` takes them, or the whole file as text, as `PUT /api/node` takes it. The content type picks one",
        content(
            (crate::setting_rules::NodePatch = "application/json", example = json!({"udp_workers": 4})),
            (String = "text/plain", example = "listen = [\"127.0.0.1:5300\"]\nudp_workers = 4\n"),
        ),
    ),
    responses(
        (status = 200, body = CheckedChange, description = "The change passed every check of its save that binds nothing, or its save would make no new revision (`unchanged`). The bind of a listener is not checked, so a port in use passes here and the save refuses it", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": ["udp_workers"], "results_owed": false, "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is no admin, whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match, a change that was refused before (`already-refused`) by its key, a change that has not settled, or a key that names a change of the records of a zone. The save answers the same"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use, with its file, setting and line, as the save refuses it. Where a zone owes a result of a change of records that the save tries first, this and a 409 of the state of a zone carry `\"results_owed\": true`, because the save can answer otherwise"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The check did not finish inside the write timeout (`still-checking`), and it wrote nothing. Or too many changes or checks wait (`too-many-changes`): at most four checks wait at once, and past that a check answers this at once, so a save keeps at least four places. Or the server is stopping (`stopping`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the ledger failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(crate) async fn check_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Node),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    check_file(&state, &headers, &caller, SettingsFile::Node, &body, keep).await
}

/// Check a change of `blocking.toml` as its save would check it, and change nothing.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    post,
    path = "/api/blocking/check",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the save takes it. A check against a tag that does not run is refused with 409, as its save is"),
        ("idempotency-key" = Option<String>, Header, description = "The key of the save that this check speaks for. A key that names a change answers with its outcome, as the save would. Any other key runs every check, though the change writes what runs, as a save with a key makes a revision then. Without a key, the repeat of a refused change is checked again, as the save judges it again, and the repeat of a change that landed answers that. The check records nothing, so the key stays free for the save"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated check and ignored for a bearer token"),
    ),
    request_body(
        description = "The change, as its save takes it. A JSON object is checked as `PATCH /api/blocking` applies it, and it can hold `gate_defaults` as the read gives it: the server drops it, whatever its value. A `text/plain` body is checked as `PUT /api/blocking` applies the same text. The content type picks one, so a check takes these two types alone, where `PUT` takes text in any type. Up to 4 MiB",
        content(
            (crate::setting_rules::BlockingPatch = "application/json", example = json!({"regex": [{"pattern": "^ads\\."}]})),
            (String = "text/plain", example = "mode = \"nxdomain\"\n\n[[block]]\nname = \"ads.example.com\"\n"),
        ),
    ),
    responses(
        (status = 200, body = CheckedChange, description = "The change passed every check of its save, or its save would make no new revision (`unchanged`). Whether a source answers is not checked: the refresh after the save reads it", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": [], "results_owed": false, "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is no admin, whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match, a change that was refused before (`already-refused`) by its key, a change that has not settled, or a key that names a change of the records of a zone. The save answers the same"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting or a list the server cannot use, with its file, setting and line, as the save refuses it. A rule of `regex` and an entry of `source` are named by their place, such as `regex[1].pattern` and `source[2].url`, and an entry of `block` or `allow` by its list. The line of a JSON change is a line of the file that the change makes. Where a zone owes a result of a change of records that the save tries first, a refusal carries `\"results_owed\": true`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The check did not finish inside the write timeout (`still-checking`), and it wrote nothing. Or too many changes or checks wait (`too-many-changes`): at most four checks wait at once, and past that a check answers this at once, so a save keeps at least four places. Or the server is stopping (`stopping`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the ledger failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(crate) async fn check_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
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
    let keep = charge.map(|axum::Extension(charge)| charge);
    // As `PATCH /api/blocking` does: `gate_defaults` of a read sent back is no key of the file.
    let body = crate::setting_rules::without_gate_defaults(&headers, &body);
    check_file(
        &state,
        &headers,
        &caller,
        SettingsFile::Blocking,
        &body,
        keep,
    )
    .await
}

/// Check a change of `clients.toml` as its save would check it, and change nothing.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    post,
    path = "/api/clients/check",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the save takes it. A check against a tag that does not run is refused with 409, as its save is"),
        ("idempotency-key" = Option<String>, Header, description = "The key of the save that this check speaks for. A key that names a change answers with its outcome, as the save would. Any other key runs every check, though the change writes what runs, as a save with a key makes a revision then. Without a key, the repeat of a refused change is checked again, as the save judges it again, and the repeat of a change that landed answers that. The check records nothing, so the key stays free for the save"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated check and ignored for a bearer token"),
    ),
    request_body(
        description = "The change, as its save takes it. A JSON object is checked as `PATCH /api/clients` applies it. A `text/plain` body is checked as `PUT /api/clients` applies the same text. The content type picks one, so a check takes these two types alone, where `PUT` takes text in any type. The file is checked with `blocking.toml`, as the save checks it. Up to 4 MiB",
        content(
            (crate::setting_rules::ClientsPatch = "application/json", example = json!({"client": [{"name": "kids-tablet", "addresses": ["192.168.1.20"], "group": "kids"}]})),
            (String = "text/plain", example = "[[group]]\nname = \"kids\"\nsources = \"all\"\n\n[[client]]\nname = \"kids-tablet\"\naddresses = [\"192.168.1.20\"]\ngroup = \"kids\"\n"),
        ),
    ),
    responses(
        (status = 200, body = CheckedChange, description = "The change passed every check of its save, or its save would make no new revision (`unchanged`)", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": [], "results_owed": false, "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match, a change that was refused before (`already-refused`) by its key, a change that has not settled, or a key that names a change of the records of a zone. The save answers the same"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A client, a group or a list the server cannot use, a key that `clients.toml` does not take, or a file that disagrees with `blocking.toml`, with its file, setting and line, as the save refuses it. A group naming a source that `blocking.toml` does not define names the group, such as `group.kids.sources`. A group gone that a `[[regex]]` rule names names the rule in `blocking.toml`, such as `regex[0].groups`. The line of a JSON change is a line of the file that the change makes. Where a zone owes a result of a change of records that the save tries first, a refusal carries `\"results_owed\": true`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The check did not finish inside the write timeout (`still-checking`), and it wrote nothing. Or too many changes or checks wait (`too-many-changes`): at most four checks wait at once, and past that a check answers this at once, so a save keeps at least four places. Or the server is stopping (`stopping`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the ledger failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(crate) async fn check_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Clients),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    check_file(
        &state,
        &headers,
        &caller,
        SettingsFile::Clients,
        &body,
        keep,
    )
    .await
}

/// Check a change of the `zone.toml` of zone `id`, with the body of `PATCH /api/zones/{id}`, as
/// that `PATCH` would check it, and change nothing.
///
/// The order is that of the `PATCH`: with a key, the ledger first at each try, then the checks of
/// the zones that the `PATCH` runs, then the dry run. A refusal of those checks is judged under the
/// lock of the applier, so a stale `If-Match` is the 409 of the save. The dry run judges the
/// revision that runs, and pins nothing. The checks of the zones read the revision that the server
/// published last. So where the two differ, the check reads the zones again and checks again, as
/// the `PATCH` does where its revision moved.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`. The word of the socket does not count: no command of the command
/// line sends it.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/check",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the save takes it. A check against a tag that does not run is refused with 409, as its save is. A change that weakens how a secondary asks its primaries needs a strong tag here, and with no header, `*` or weak tags alone it is refused with 428 before the check of the tag, as its save is"),
        ("idempotency-key" = Option<String>, Header, description = "The key of the save that this check speaks for. A key that names a change answers with its outcome, as the save would. Any other key runs every check, though the change writes what runs, as a save with a key makes a revision then. Without a key, the repeat of a refused change is checked again, as the save judges it again, and the repeat of a change that landed answers that. The check records nothing, so the key stays free for the save"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated check and ignored for a bearer token"),
    ),
    request_body(
        content = Object,
        description = "The change, as `PATCH /api/zones/{id}` takes it: the settings of `zone.toml` to change, as a JSON object. The check takes JSON alone, as the `PATCH` does, and refuses a body as the `PATCH` does, with the same fixed words where its text names a setting of transfers over TLS",
        example = json!({"notify": ["198.51.100.53"]}),
    ),
    responses(
        (status = 200, body = CheckedChange, description = "The change passed every check of its `PATCH`, or its `PATCH` would make no new revision (`unchanged`). A change of `zone.toml` waits for no restart, so `waits_for_restart` holds only what an earlier change of `node.toml` or `server.toml` left waiting", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": [], "results_owed": false, "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not a JSON object of settings, a member or a setting that the body names twice, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator, no stub zone and no local root with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`), a revision that moved or an If-Match that does not match, a change that was refused before (`already-refused`) by its key, a change that has not settled, or a key that names a change of the records of a zone. The `PATCH` answers the same"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 428, body = Problem, content_type = "application/problem+json", description = "The change weakens how a secondary asks its primaries, or how a later member of a secondary catalog zone would ask them by the tables of its catalog, a catalog with no member or one that is off included, from TLS or QUIC to plain DNS, or from pins to the chain of a certificate, and the request names no strong entity tag (`channel-downgrade`), as its `PATCH` is. Send it again with `If-Match` of a read of the configuration"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A key that the `PATCH` refuses, such as `name`, `kind` or a key that only the sync of a secondary catalog zone writes (`zone-key`), a key that does not read (`unreadable-key`), or a setting the server cannot use, with its file, setting and line, as the `PATCH` refuses it. Where a zone owes a result of a change of records that the save tries first, this and a 409 of the state of a zone carry `\"results_owed\": true`, because the save can answer otherwise"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this check read the zones (`configuration-moving`), the check did not finish inside the write timeout (`still-checking`) and it wrote nothing, or the ledger did not answer for its key in time (`ledger-unread`). Or too many changes or checks wait (`too-many-changes`): at most four checks wait at once, and past that a check answers this at once, so a save keeps at least four places. Or the server is stopping (`stopping`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the ledger failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(crate) async fn check_zone(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The payload is made of the body, so each task that holds it keeps its charge until it ends.
    let keep = charge.map(|axum::Extension(charge)| charge);
    let caller = match auth::writer(
        &state,
        &headers,
        client,
        Needs::OfZone(Level::Modify),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_for(&state, &caller, path, Needs::OfZone(Level::Modify)) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let text = match crate::problem::text_of(&body) {
        Ok(text) => text,
        Err(problem) => return problem.into_response(),
    };
    let payload = match settings_payload(&headers, &crate::zone_changes::meta_path(&id), &text) {
        Ok(payload) => payload,
        Err(problem) => return problem.into_response(),
    };
    let against = match crate::entity_tag::against(&headers) {
        Ok(against) => against,
        Err(problem) => return problem.into_response(),
    };
    let keyed = match keyed_id(&headers, &payload, &caller) {
        Ok(keyed) => keyed,
        Err(problem) => return problem.into_response(),
    };
    // A place of the checks, and one among the changes that wait, held until the last task ends.
    let place = match admit(&state) {
        Ok(place) => Arc::new(place),
        Err(problem) => return problem.into_response(),
    };
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    for _try in 0..crate::zone_changes::ATTEMPTS {
        #[cfg(test)]
        if _try > 0
            && let Some(named) = &keyed
        {
            zone_tests::between_tries(named, &payload);
        }
        // With a key, the ledger first at each try, as the `PATCH` reads it: a change that landed
        // or was refused under the key answers so, whatever the zones are now.
        if let Some(named) = &keyed
            && let Some(answer) = ledger_answer(&state, &caller, (named, &payload), deadline).await
        {
            return answer;
        }
        #[cfg(test)]
        zone_tests::VIEW_READS.with(|reads| reads.set(reads.get() + 1));
        let Some(view) = state.config.zones().zone_view() else {
            return crate::zone_changes::unpublished();
        };
        let base = view.snapshot.revision;
        if let Some(problem) = crate::zone_changes::refused_in_view(&view.snapshot, &id, &payload) {
            let judging = Judging {
                against: against.clone(),
                base: base.value(),
                deadline,
                held: Arc::clone(&place),
                keep: keep.clone(),
            };
            match judged_in_view(&state, &caller, judging, problem).await {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        // The identifier of the save of this request, as `routes::change_on` derives it for the
        // `PATCH`, with the revision of its view.
        let id = match (&keyed, &against) {
            (Some(named), _) => named.clone(),
            (None, Some(against)) => config::command_id_against("api", &payload, against),
            (None, None) => config::command_id("api", &payload, base),
        };
        let command = caller.command(id, against.clone(), payload.clone());
        let config = Arc::clone(&state.config);
        let now = now_seconds();
        let held = Arc::clone(&place);
        let held_keep = keep.clone();
        let is_keyed = keyed.is_some();
        let checking = tokio::task::spawn_blocking(move || {
            let _held = held;
            let _keep = held_keep;
            let dry = match is_keyed {
                true => config.check(&command, false, UnixSeconds::new(now)),
                false => config.check_without_key(&command, UnixSeconds::new(now)),
            };
            // The revision that runs after the dry run, for a refusal, which names none.
            let after = config.generations().current().ok().flatten();
            (dry, after)
        });
        let Ok(checked) = tokio::time::timeout_at(deadline, checking).await else {
            return still_checking().into_response();
        };
        let (dry, after) = match checked {
            Ok(checked) => checked,
            Err(error) => return task_ended(&error),
        };
        if judged_elsewhere(&dry.outcome, after.map(Revision::value), base.value()) {
            continue;
        }
        return answer(&state, &caller, dry);
    }
    crate::routes::moving().into_response()
}

/// Whether the dry run judged another revision than `base`, the revision of the view whose checks
/// passed: a pass or an unchanged change by the revision that it names, and a refusal by `after`,
/// the revision that ran after it. The repeat of a command that the ledger holds depends on no
/// revision. A read of `after` that failed says nothing, so the answer goes out as it is.
fn judged_elsewhere(
    outcome: &Result<config::CheckedChange, CommandError>,
    after: Option<u64>,
    base: u64,
) -> bool {
    match outcome {
        Ok(config::CheckedChange::Passed { revision, .. }) => {
            *revision != Some(Revision::new(base))
        }
        Ok(config::CheckedChange::Unchanged { revision, .. }) => *revision != base,
        Err(CommandError::AlreadyApplied(_)) => false,
        Err(_) => after.is_some_and(|after| after != base),
    }
}

/// The answer of the ledger for command `named`, read on a blocking thread until `deadline`: the
/// answer of its repeat where the ledger holds it, as the save gives it, and `None` where it holds
/// none or the command has not settled, which the dry run decides under the lock.
async fn ledger_answer(
    state: &ApiState,
    caller: &auth::Caller,
    (named, payload): (&config::CommandId, &Payload),
    deadline: tokio::time::Instant,
) -> Option<axum::response::Response> {
    let config = Arc::clone(&state.config);
    let command = caller.command(named.clone(), None, payload.clone());
    let reading = tokio::task::spawn_blocking(move || config.early().repeat_of(&command));
    match tokio::time::timeout_at(deadline, reading).await {
        Ok(Ok(Ok(None) | Ok(Some(CommandError::Unfinished { .. })))) => None,
        Ok(Ok(Ok(Some(error)))) => {
            let dry = config::DryRun {
                outcome: Err(error),
                results_owed: false,
            };
            Some(answer(state, caller, dry))
        }
        Ok(Ok(Err(error))) => {
            caller.heard(state, &error);
            Some(caller.told(state, &error).into_response())
        }
        Ok(Err(error)) => Some(task_ended(&error)),
        Err(_) => Some(crate::routes::ledger_unread().into_response()),
    }
}

/// The 500 of a task of a check that ended with no answer.
fn task_ended(error: &tokio::task::JoinError) -> axum::response::Response {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The change could not be checked",
        crate::problem::ended(error).to_string(),
    )
    .into_response()
}

#[cfg(test)]
mod reach_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod warnings_tests;
#[cfg(test)]
mod zone_tests;
