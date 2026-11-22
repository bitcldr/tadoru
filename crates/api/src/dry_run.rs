//! The dry run of a change of `server.toml`, `node.toml`, `blocking.toml` or `clients.toml`:
//! `POST /api/server/check`,
//! `POST /api/node/check`, `POST /api/blocking/check` and `POST /api/clients/check`.
//!
//! A dry run checks a change the way the save of the same request checks it, and records nothing
//! ([`config::ConfigManager::check`]). The body is the body of the `PATCH` as JSON, or the whole
//! file as `text/plain`, as the `PUT` takes it. The caller, `If-Match` and the answers of a refusal
//! are those of the save.
//!
//! The dry run reads `Idempotency-Key` as a save reads it, so it answers as the save of the same
//! request would (DRY-001, 2026-10-24). A key that the save refuses is refused. A key that names a
//! command answers with that command's outcome. Any other key runs every check, though the change
//! writes what already runs, as a save with a key makes a revision then. Without a key, a change
//! that writes what runs is `unchanged`, and a repeat of a change that a save refused, the same
//! body against the same revision, gets that refusal again, as its save does. The dry run records
//! nothing, so the key stays free for the save.
//!
//! A check waits for the lock of the write path as a save does, so it takes a place among the
//! changes that wait. It takes a place of the checks first ([`admit`]), so the checks hold half of
//! the places at most, and the saves keep the rest.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse as _;
use config::{Command, CommandError, Payload};
use serde::Serialize;

use crate::guard::Charge;
use crate::problem::Problem;
use crate::routes::{
    keyed_id, now_seconds, replace_payload, settings_payload, too_many_changes, waits_for_restart,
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
    pub revision: Option<u64>,
    /// Whether the save would make no new revision. Without an `Idempotency-Key`, that is a change
    /// that writes what already runs. With a key, that is a key that names a change already
    /// applied, and a save with a key makes a revision even where the change writes what runs.
    pub unchanged: bool,
    /// The command that the request names, where the ledger holds it as applied: the change of the
    /// `Idempotency-Key`, or without a key the same body against the same revision. The save
    /// answers with that command and its revision again. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The settings of `node.toml` whose change would wait for a restart, against what the process
    /// serves now, in the order of its rules. Empty where none would.
    pub waits_for_restart: Vec<String>,
    /// Whether a zone owes a result of a change of records that the save tries to settle first.
    /// The try can change the answer both ways, so this answer is provisional while it is true. A
    /// refusal of the checks carries the same member, `"results_owed": true`, where it holds.
    pub results_owed: bool,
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
fn still_checking() -> Problem {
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
    let command = Command {
        id,
        origin: config::ChangeOrigin::Api {
            user: caller.name.clone(),
        },
        revision: against,
        payload,
    };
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
            true => config.check(&command, false, now),
            false => config.check_without_key(&command, now),
        }
    });
    // The check goes on to its end on its blocking thread, and writes nothing.
    let Ok(checked) = tokio::time::timeout(WRITE_TIMEOUT, checking).await else {
        return still_checking().into_response();
    };
    match checked {
        Ok(dry) => answer(state, caller, dry),
        Err(error) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The change could not be checked",
            crate::problem::ended(&error).to_string(),
        )
        .into_response(),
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
    let running = || waits_for_restart(state, &state.live.snapshot().node);
    let answer = match outcome {
        // A change that gives what an admin alone gives is refused as its save refuses it, judged
        // under the lock of the check.
        Ok(config::CheckedChange::Passed { grants, .. })
            if !grants.is_empty()
                && crate::routes::Sees::of(caller) == crate::routes::Sees::Coarse =>
        {
            return crate::routes::needs_admin(caller, &grants).into_response();
        }
        Ok(config::CheckedChange::Passed { revision, node, .. }) => CheckedChange {
            revision,
            unchanged: false,
            command: None,
            waits_for_restart: waits_for_restart(state, &node),
            results_owed,
        },
        Ok(config::CheckedChange::Unchanged { revision }) => CheckedChange {
            revision: Some(revision),
            unchanged: true,
            command: None,
            waits_for_restart: running(),
            results_owed: false,
        },
        // The answer of the repeat of a command that the ledger holds, as the save gives it again.
        Err(CommandError::AlreadyApplied(applied)) => CheckedChange {
            revision: Some(applied.revision),
            unchanged: true,
            command: Some(applied.id.to_string()),
            waits_for_restart: running(),
            results_owed: false,
        },
        // A refusal of the checks that the try of the save can change carries the flag. A stale
        // revision, a repeat, a stop and a failure of the ledger do not depend on the try.
        Err(
            error @ (CommandError::Invalid(_)
            | CommandError::Frozen(_)
            | CommandError::ZoneState(_)
            | CommandError::Exists(_)
            | CommandError::Missing(_)),
        ) if results_owed => return owing(Problem::from(&error)),
        Err(error) => return Problem::from(&error).into_response(),
    };
    (StatusCode::OK, Json(answer)).into_response()
}

/// `problem` with the member `"results_owed": true`, the extension of a refusal that the try of
/// the save can change (RFC 9457 section 3.2).
fn owing(problem: Problem) -> axum::response::Response {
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
        description = "The change, as its save takes it: the settings to change as JSON, as `PATCH /api/server` takes them, or the whole file as text, as `PUT /api/server` takes it. The content type picks one",
        content(
            (crate::routes::ServerPatch = "application/json", example = json!({"max_retries": 4})),
            (String = "text/plain", example = "forwarders = [\"1.1.1.1\"]\nmax_retries = 3\n"),
        ),
    ),
    responses(
        (status = 200, body = CheckedChange, description = "The change passed every check of its save that binds nothing, or its save would make no new revision (`unchanged`). The bind of a listener is not checked", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": [], "results_owed": false})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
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
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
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
        (status = 200, body = CheckedChange, description = "The change passed every check of its save that binds nothing, or its save would make no new revision (`unchanged`). The bind of a listener is not checked, so a port in use passes here and the save refuses it", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": ["udp_workers"], "results_owed": false})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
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
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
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
        description = "The change, as its save takes it. A JSON object is checked as `PATCH /api/blocking` applies it. A `text/plain` body is checked as `PUT /api/blocking` applies the same text. The content type picks one, so a check takes these two types alone, where `PUT` takes text in any type. Up to 4 MiB",
        content(
            (crate::setting_rules::BlockingPatch = "application/json", example = json!({"regex": [{"pattern": "^ads\\."}]})),
            (String = "text/plain", example = "mode = \"nxdomain\"\n\n[[block]]\nname = \"ads.example.com\"\n"),
        ),
    ),
    responses(
        (status = 200, body = CheckedChange, description = "The change passed every check of its save, or its save would make no new revision (`unchanged`). Whether a source answers is not checked: the refresh after the save reads it", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": [], "results_owed": false})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match, a change that was refused before (`already-refused`) by its key, a change that has not settled, or a key that names a change of the records of a zone. The save answers the same"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting or a list the server cannot use, with its file, setting and line, as the save refuses it. A rule of `regex` is named by its place, such as `regex[1].pattern`, and an entry of `source`, `block` or `allow` by its list. The line of a JSON change is a line of the file that the change makes. Where a zone owes a result of a change of records that the save tries first, a refusal carries `\"results_owed\": true`"),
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
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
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
        (status = 200, body = CheckedChange, description = "The change passed every check of its save, or its save would make no new revision (`unchanged`)", example = json!({"revision": 41, "unchanged": false, "waits_for_restart": [], "results_owed": false})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A content type other than `application/json` and `text/plain`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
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
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    use crate::testing::Hold;

    /// Clears the hold of a held write path when the test ends, on a failure too.
    struct Release(Arc<Hold>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.held.store(false, SeqCst);
        }
    }

    /// A served state whose preflight refuses `max_retries = 7` in both halves, on the socket door.
    fn refusing() -> (
        tempfile::TempDir,
        crate::ApiState,
        axum::Router,
        Arc<config::ConfigManager>,
        Arc<Hold>,
    ) {
        let hold = Arc::new(Hold::default());
        hold.refusing.store(true, SeqCst);
        let (dir, state, manager, _token, writer) =
            crate::testing::served_holding(Role::Operator, Arc::clone(&hold));
        drop(writer);
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        (dir, state, router, manager, hold)
    }

    /// A request of `method` to `uri` with the test token, `headers` and `body`.
    fn request(method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    }

    const JSON: (&str, &str) = ("content-type", "application/json");
    const TEXT: (&str, &str) = ("content-type", "text/plain; charset=utf-8");

    /// The status and the body of one request.
    async fn call(router: &axum::Router, request: Request<Body>) -> (StatusCode, String) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn json(body: &str) -> serde_json::Value {
        serde_json::from_str(body).unwrap_or_else(|_| panic!("not JSON: {body}"))
    }

    /// The members of a problem that a dry run and a save share: the identifier of the command
    /// that a refusal names differs, as a save's row names its own number.
    fn problem(body: &str) -> serde_json::Value {
        let mut problem = json(body);
        let object = problem.as_object_mut().expect("a problem object");
        object.remove("instance");
        problem
    }

    /// What the ledger and the files of the running revision show, which a check must leave.
    async fn seen(
        router: &axum::Router,
        manager: &config::ConfigManager,
    ) -> (String, usize, Option<u64>) {
        let (status, revisions) = call(router, request("GET", "/api/revisions", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{revisions}");
        (
            revisions,
            manager.audit(0, 10_000).unwrap().len(),
            manager.generations().current().unwrap(),
        )
    }

    /// A check whose hook panics answers `500` with the id of its task, and no part of the answer
    /// holds the message of the panic, which the panic hook writes to standard error (task 8s,
    /// kind K6). The answer is the one of a task that ended, so the branch is the one of the join.
    /// Break: the `JoinError` formatted into the detail.
    #[tokio::test]
    async fn a_check_that_panics_answers_with_its_task_alone() {
        let (_dir, _state, router, _manager, hold) = refusing();
        hold.panicking.store(true, SeqCst);
        let (status, body) = call(
            &router,
            request(
                "POST",
                "/api/server/check",
                &[JSON],
                r#"{"max_retries": 9}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(
            body.contains("panicked; its message is on standard error"),
            "{body}"
        );
        assert!(!body.contains("hunter2"), "{body}");
    }

    /// The dry run says what the save says, for the cases of the Testing table that the routes
    /// reach: a value out of its range, a refusal of the check half of the preflight (the stand-in
    /// of a certificate file that does not read, or of `console_listen`), a stale `If-Match`, and
    /// a good change. Each is checked, then saved. After the check of the good change,
    /// `/api/revisions` has no new row and the file is the same. The text of the whole file gets
    /// the answers of the `PUT`.
    #[tokio::test]
    async fn the_dry_run_says_what_the_save_says() {
        let (_dir, _state, router, manager, _hold) = refusing();
        let stale = {
            let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
            let last = tag.len() - 2;
            let mut other = tag.into_bytes();
            other[last] = if other[last] == b'0' { b'1' } else { b'0' };
            String::from_utf8(other).unwrap()
        };
        for (body, headers, status, says) in [
            (
                r#"{"max_retries": 11}"#,
                vec![JSON],
                StatusCode::UNPROCESSABLE_ENTITY,
                "max_retries",
            ),
            (
                r#"{"max_retries": 7}"#,
                vec![JSON],
                StatusCode::UNPROCESSABLE_ENTITY,
                "the certificate file does not read",
            ),
            (
                r#"{"max_retries": 5}"#,
                vec![JSON, ("if-match", stale.as_str())],
                StatusCode::CONFLICT,
                "stale-revision",
            ),
            (
                "max_retries = 11\n",
                vec![TEXT],
                StatusCode::UNPROCESSABLE_ENTITY,
                "max_retries",
            ),
            (
                "max_retries = 7\n",
                vec![TEXT],
                StatusCode::UNPROCESSABLE_ENTITY,
                "the certificate file does not read",
            ),
        ] {
            let before = seen(&router, &manager).await;
            let (checked, check) = call(
                &router,
                request("POST", "/api/server/check", &headers, body),
            )
            .await;
            assert_eq!(checked, status, "{body}: {check}");
            assert!(check.contains(says), "{check}");
            assert!(
                seen(&router, &manager).await == before,
                "the check of {body} recorded something"
            );
            let method = if headers.contains(&TEXT) {
                "PUT"
            } else {
                "PATCH"
            };
            let (saved, save) = call(&router, request(method, "/api/server", &headers, body)).await;
            assert_eq!(saved, status, "{body}: {save}");
            assert_eq!(problem(&check), problem(&save), "{body}");
        }

        for (headers, body) in [
            (vec![JSON], r#"{"max_retries": 4}"#),
            (vec![TEXT], "max_retries = 6\n"),
        ] {
            let before = seen(&router, &manager).await;
            let text = manager.files_of(before.2.unwrap()).unwrap();
            let (status, check) = call(
                &router,
                request("POST", "/api/server/check", &headers, body),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{check}");
            let answer = json(&check);
            assert_eq!(answer["revision"], before.2.unwrap(), "{check}");
            assert_eq!(answer["unchanged"], false, "{check}");
            assert_eq!(answer["results_owed"], false, "{check}");
            assert!(answer.get("command").is_none(), "{check}");
            assert!(
                seen(&router, &manager).await == before,
                "the check of {body} recorded a row"
            );
            assert!(
                manager.files_of(before.2.unwrap()).unwrap() == text,
                "the file moved"
            );
            let method = if headers.contains(&TEXT) {
                "PUT"
            } else {
                "PATCH"
            };
            let (saved, save) = call(&router, request(method, "/api/server", &headers, body)).await;
            assert_eq!(saved, StatusCode::OK, "{save}");
            assert!(json(&save)["revision"].as_u64().unwrap() > before.2.unwrap());
        }

        // `node.toml` takes its own route, and the change of the same text spends no revision.
        let (status, check) = call(
            &router,
            request("POST", "/api/node/check", &[JSON], r#"{"udp_workers": 3}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check}");
        assert_eq!(json(&check)["unchanged"], false, "{check}");
        let (status, save) = call(
            &router,
            request("PATCH", "/api/node", &[JSON], r#"{"udp_workers": 3}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{save}");
        let (status, again) = call(
            &router,
            request("POST", "/api/node/check", &[JSON], r#"{"udp_workers": 3}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let again = json(&again);
        assert_eq!(again["unchanged"], true);
        assert_eq!(again["revision"], json(&save)["revision"]);
    }

    /// A viewer gets 403, a session without its forgery token gets 403, the socket with no
    /// credential gets 200, and a TCP door with no credential gets 401. Another content type is
    /// 415, and a key that does not read is 400, as for the save.
    #[tokio::test]
    async fn the_dry_run_has_the_callers_of_the_save() {
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, body) = call(
            &router,
            request(
                "POST",
                "/api/server/check",
                &[JSON],
                r#"{"max_retries": 4}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // An operator's session, without the forgery token it echoes, and with it.
        let (_dir, operator_state, _manager, _token) = crate::testing::served_as(Role::Operator);
        let operators = crate::testing::router(operator_state, crate::Door::Socket);
        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                    .to_string(),
            ))
            .unwrap();
        let response = operators.clone().oneshot(login).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let jar = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(identity["role"], "operator");
        let csrf = identity["csrf"].as_str().unwrap().to_owned();
        let session = |csrf: Option<&str>| {
            let mut request = Request::builder()
                .method("POST")
                .uri("/api/node/check")
                .header("content-type", "application/json")
                .header("cookie", &jar);
            if let Some(csrf) = csrf {
                request = request.header("x-csrf-token", csrf);
            }
            request.body(Body::from(r#"{"udp_workers": 4}"#)).unwrap()
        };
        let (status, body) = call(&operators, session(None)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("forgery-token"), "{body}");
        let (status, body) = call(&operators, session(Some(&csrf))).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // The kernel's word on the socket, with no credential.
        for path in ["/api/server/check", "/api/node/check"] {
            let body = if path.starts_with("/api/server") {
                r#"{"max_retries": 4}"#
            } else {
                r#"{"udp_workers": 4}"#
            };
            let mut local = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            local.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            let (status, answer) = call(&router, local).await;
            assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        }

        // A TCP door never carries the kernel's word.
        let tcp = crate::testing::router(state, crate::Door::Api);
        let bare = Request::builder()
            .method("POST")
            .uri("/api/server/check")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"max_retries": 4}"#))
            .unwrap();
        let (status, body) = call(&tcp, bare).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (_dir, _state, router, _manager, _hold) = refusing();
        let (status, body) = call(
            &router,
            request(
                "POST",
                "/api/server/check",
                &[("content-type", "application/x-www-form-urlencoded")],
                "max_retries = 4\n",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
        assert!(body.contains("text/plain"), "{body}");
        let empty = [JSON, ("idempotency-key", "  ")];
        let (checked, check) = call(
            &router,
            request("POST", "/api/server/check", &empty, r#"{"max_retries": 4}"#),
        )
        .await;
        let (saved, save) = call(
            &router,
            request("PATCH", "/api/server", &empty, r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(checked, StatusCode::BAD_REQUEST, "{check}");
        assert_eq!((checked, problem(&check)), (saved, problem(&save)));
    }

    /// A dry run with a key answers as the save with that key (DRY-001). A key that names no
    /// command runs every check, though the change writes what runs, and the save of it makes a
    /// revision. A key that names an applied change answers with that change, and one that names
    /// a refused change with that refusal, as the repeat of the save does. A keyed check records
    /// nothing, so the key stays free for the save.
    #[tokio::test]
    async fn a_keyed_dry_run_answers_as_the_keyed_save() {
        let (_dir, _state, router, manager, _hold) = refusing();
        let (status, first) = call(
            &router,
            request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let running = json(&first)["revision"].as_u64().unwrap();

        // Without a key, the same change is unchanged.
        let (status, keyless) = call(
            &router,
            request(
                "POST",
                "/api/server/check",
                &[JSON],
                r#"{"max_retries": 4}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{keyless}");
        let keyless = json(&keyless);
        assert_eq!(keyless["unchanged"], true);
        assert_eq!(keyless["revision"], running);

        // With a key that names nothing, every check runs, and the key stays free.
        let keyed = [JSON, ("idempotency-key", "the-form")];
        let before = seen(&router, &manager).await;
        let (status, check) = call(
            &router,
            request("POST", "/api/server/check", &keyed, r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check}");
        let check = json(&check);
        assert_eq!(check["unchanged"], false);
        assert_eq!(check["revision"], running);
        assert!(
            seen(&router, &manager).await == before,
            "a keyed check recorded something"
        );
        let (status, save) = call(
            &router,
            request("PATCH", "/api/server", &keyed, r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{save}");
        let save = json(&save);
        assert_eq!(
            save["revision"],
            running + 1,
            "the save of the key made no revision"
        );

        // The key now names the change: the check and the save answer with it.
        let (status, check) = call(
            &router,
            request("POST", "/api/server/check", &keyed, r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check}");
        let (status, again) = call(
            &router,
            request("PATCH", "/api/server", &keyed, r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let (check, again) = (json(&check), json(&again));
        assert_eq!(again, save, "the repeat of the save answered otherwise");
        assert_eq!(check["unchanged"], true);
        assert_eq!(check["revision"], save["revision"]);
        assert_eq!(check["command"], save["command"]);
        assert_eq!(check["waits_for_restart"], serde_json::json!([]));

        // A key whose save was refused: the check before it says what the save says, and the
        // check after it gets the repeat of the refusal, as the save does.
        let refused = [JSON, ("idempotency-key", "the-bad-one")];
        let (checked, check) = call(
            &router,
            request(
                "POST",
                "/api/server/check",
                &refused,
                r#"{"max_retries": 11}"#,
            ),
        )
        .await;
        let (saved, save) = call(
            &router,
            request("PATCH", "/api/server", &refused, r#"{"max_retries": 11}"#),
        )
        .await;
        assert_eq!(checked, StatusCode::UNPROCESSABLE_ENTITY, "{check}");
        assert_eq!((checked, problem(&check)), (saved, problem(&save)));
        let (checked, check) = call(
            &router,
            request(
                "POST",
                "/api/server/check",
                &refused,
                r#"{"max_retries": 11}"#,
            ),
        )
        .await;
        let (saved, save) = call(
            &router,
            request("PATCH", "/api/server", &refused, r#"{"max_retries": 11}"#),
        )
        .await;
        assert_eq!(checked, StatusCode::CONFLICT, "{check}");
        assert!(check.contains("already-refused"), "{check}");
        assert_eq!((checked, problem(&check)), (saved, problem(&save)));

        // The same key with the text of the file is another change, as for the save.
        let text = [TEXT, ("idempotency-key", "the-form")];
        let (status, check) = call(
            &router,
            request("POST", "/api/server/check", &text, "max_retries = 4\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check}");
        assert_eq!(json(&check)["unchanged"], false, "{check}");
    }

    /// Without a key, the repeat of a change that a save refused is judged again, by the check and
    /// by the save alike, and both give the answer of the change, not `already-refused`: for a
    /// setting out of its range, for a refusal of the preflight, and for a stale `If-Match`
    /// (ADR-200, Codex DI-03 and DI-07). Each save of it adds one failed row.
    #[tokio::test]
    async fn the_dry_run_and_the_save_agree_after_a_refusal() {
        let (_dir, _state, router, manager, _hold) = refusing();
        let stale = {
            let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
            let last = tag.len() - 2;
            let mut other = tag.into_bytes();
            other[last] = if other[last] == b'0' { b'1' } else { b'0' };
            String::from_utf8(other).unwrap()
        };
        for (headers, body, first) in [
            (
                vec![JSON],
                r#"{"max_retries": 11}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                vec![JSON],
                r#"{"max_retries": 7}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                vec![JSON, ("if-match", stale.as_str())],
                r#"{"max_retries": 5}"#,
                StatusCode::CONFLICT,
            ),
        ] {
            let (status, refused) =
                call(&router, request("PATCH", "/api/server", &headers, body)).await;
            assert_eq!(status, first, "{refused}");
            let before = seen(&router, &manager).await;
            let (checked, check) = call(
                &router,
                request("POST", "/api/server/check", &headers, body),
            )
            .await;
            assert!(
                seen(&router, &manager).await == before,
                "the check recorded something"
            );
            let rows = manager.audit(0, 10_000).unwrap().len();
            let (saved, save) =
                call(&router, request("PATCH", "/api/server", &headers, body)).await;
            assert_eq!(checked, first, "{check}");
            assert!(!check.contains("already-refused"), "{check}");
            assert_eq!(
                (checked, problem(&check)),
                (saved, problem(&save)),
                "{body}"
            );
            assert_eq!(manager.audit(0, 10_000).unwrap().len(), rows + 1, "{body}");
        }
    }

    /// The history as (revision, state, command), newest first.
    async fn history(router: &axum::Router) -> Vec<(u64, String, String)> {
        let (status, body) = call(router, request("GET", "/api/revisions", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        json(&body)
            .as_array()
            .unwrap_or_else(|| panic!("no revisions: {body}"))
            .iter()
            .map(|row| {
                (
                    row["revision"].as_u64().unwrap(),
                    row["state"].as_str().unwrap().to_owned(),
                    row["command"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// A change sent with no key that the machine refused lands when it is sent again once the
    /// machine takes it, as a new attempt of the same identifier. Before ADR-200 it answered
    /// `409 already-refused` with the old reason for as long as the revision ran.
    #[tokio::test]
    async fn a_keyless_change_refused_by_the_machine_lands_once_the_machine_takes_it() {
        let (_dir, _state, router, manager, hold) = refusing();
        let send = || request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 7}"#);
        let (status, refused) = call(&router, send()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert!(
            refused.contains("certificate file does not read"),
            "{refused}"
        );

        hold.refusing.store(false, SeqCst);
        let (status, landed) = call(&router, send()).await;
        assert_eq!(status, StatusCode::OK, "{landed}");
        let landed = json(&landed);
        assert_eq!(landed["revision"], 3, "{landed}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));
        let rows = history(&router).await;
        assert_eq!(rows[0].0, 3, "{rows:?}");
        assert_eq!(rows[0].1, "activated", "{rows:?}");
        assert_eq!((rows[1].0, rows[1].1.as_str()), (2, "failed"), "{rows:?}");
        assert_eq!(rows[0].2, format!("{}#3", rows[1].2), "{rows:?}");
        assert_eq!(landed["command"], rows[0].2.as_str(), "{landed}");
    }

    /// A keyless change with `If-Match` that landed answers its first answer to a retry with the
    /// same tag, after a refusal of another change and another revision too. Codex DI-02 found a
    /// name that moved with the refusals of other changes turning that retry into a conflict.
    #[tokio::test]
    async fn a_keyless_if_match_retry_replays_after_a_refusal() {
        let (_dir, _state, router, manager, _hold) = refusing();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let guarded = [JSON, ("if-match", tag.as_str())];
        let send = || request("PATCH", "/api/server", &guarded, r#"{"max_retries": 4}"#);
        let (status, first) = call(&router, send()).await;
        assert_eq!(status, StatusCode::OK, "{first}");

        let (status, refused) = call(
            &router,
            request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 7}"#),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        let (status, other) = call(
            &router,
            request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 5}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{other}");
        let before = history(&router).await;

        let (status, again) = call(&router, send()).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let (first, again) = (json(&first), json(&again));
        assert_eq!(again["revision"], first["revision"], "{again}");
        assert_eq!(again["command"], first["command"], "{again}");
        assert_eq!(history(&router).await, before, "the retry recorded a row");
    }

    /// A stale `If-Match` without a key is judged each time it is sent, before and after a
    /// refusal of another change: `409 stale-revision` each time, with a row each time. Codex
    /// DI-07.
    #[tokio::test]
    async fn a_repeated_stale_if_match_is_judged_each_time() {
        let (_dir, _state, router, manager, _hold) = refusing();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let (status, _) = call(
            &router,
            request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let stale = [JSON, ("if-match", tag.as_str())];
        let send = || request("PATCH", "/api/server", &stale, r#"{"max_retries": 5}"#);
        for round in 0..3 {
            if round == 2 {
                let (status, _) = call(
                    &router,
                    request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 7}"#),
                )
                .await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            }
            let rows = manager.audit(0, 10_000).unwrap().len();
            let (status, answer) = call(&router, send()).await;
            assert_eq!(status, StatusCode::CONFLICT, "{round}: {answer}");
            assert_eq!(
                json(&answer)["type"],
                "/problems/stale-revision",
                "{answer}"
            );
            assert_eq!(manager.audit(0, 10_000).unwrap().len(), rows + 1, "{round}");
        }
    }

    /// Wait, without sleeping, until `taken` places among the changes are taken: a request takes
    /// its place after it has named its command.
    async fn places_taken(state: &crate::ApiState, taken: usize) {
        for _ in 0..1_000_000 {
            if crate::WRITING_AT_ONCE - state.writing.available_permits() >= taken {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("{taken} places were never taken");
    }

    /// A keyless rollback whose answer is lost joins the first when it is sent again while the
    /// first holds the write path, and makes one revision. Codex DI-01. A retry sent after the
    /// rollback landed names another command, because the revision that runs is in its name, and
    /// it makes a second rollback, as before ADR-200: a later task gives the command line a key
    /// for it.
    #[tokio::test]
    async fn a_lost_keyless_rollback_answer_joins_the_first() {
        let (_dir, state, router, manager, hold) = refusing();
        let _release = Release(Arc::clone(&hold));
        let (status, _) = call(
            &router,
            request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 4}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let entered = hold.entered.load(SeqCst);
        hold.held.store(true, SeqCst);
        let rollback = || {
            let router = router.clone();
            tokio::spawn(async move {
                call(
                    &router,
                    request("POST", "/api/revisions/1/rollback", &[], ""),
                )
                .await
            })
        };
        let first = rollback();
        places_taken(&state, 1).await;
        while hold.entered.load(SeqCst) == entered {
            tokio::task::yield_now().await;
        }
        let second = rollback();
        places_taken(&state, 2).await;
        hold.held.store(false, SeqCst);
        let (first, second) = (first.await.unwrap(), second.await.unwrap());
        assert_eq!(first.0, StatusCode::OK, "{}", first.1);
        assert_eq!(second.0, StatusCode::OK, "{}", second.1);
        let (first, second) = (json(&first.1), json(&second.1));
        assert_eq!(first["revision"], 3, "{first}");
        assert_eq!(second["revision"], first["revision"], "{second}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));
        assert_eq!(history(&router).await.len(), 3, "a second rollback");
    }

    /// Two identical keyless changes sent at once while the machine refuses them: the second waits
    /// behind the first, finds it refused and is judged again, so each is refused on its own with
    /// `422` and leaves a failed row. Review DI-A05 found the docs saying the second joins the
    /// first.
    #[tokio::test]
    async fn a_keyless_retry_behind_a_refusal_is_judged_again() {
        let (_dir, state, router, manager, hold) = refusing();
        let _release = Release(Arc::clone(&hold));
        let patch = || {
            let router = router.clone();
            tokio::spawn(async move {
                call(
                    &router,
                    request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 7}"#),
                )
                .await
            })
        };
        let before = history(&router).await.len();
        hold.held.store(true, SeqCst);
        let (one, two) = (patch(), patch());
        places_taken(&state, 2).await;
        hold.held.store(false, SeqCst);
        let (one, two) = (one.await.unwrap(), two.await.unwrap());
        assert_eq!(one.0, StatusCode::UNPROCESSABLE_ENTITY, "{}", one.1);
        assert_eq!(two.0, StatusCode::UNPROCESSABLE_ENTITY, "{}", two.1);
        let rows = history(&router).await;
        assert_eq!(rows.len(), before + 2, "{rows:?}");
        assert!(rows[..2].iter().all(|row| row.1 == "failed"), "{rows:?}");
        assert_eq!(
            rows[0].2,
            format!("{}#{}", rows[1].2, rows[0].0),
            "{rows:?}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// Two keyless writers at once, one refused by the machine, land and refuse on their own. Two
    /// identical resends of the refused one then make one attempt that lands, and the other joins
    /// it or finds it running. Codex DI-04.
    #[tokio::test]
    async fn two_keyless_writers_with_one_refused() {
        let (_dir, state, router, manager, hold) = refusing();
        let _release = Release(Arc::clone(&hold));
        let patch = |body: &'static str| {
            let router = router.clone();
            tokio::spawn(async move {
                call(&router, request("PATCH", "/api/server", &[JSON], body)).await
            })
        };
        hold.held.store(true, SeqCst);
        let refused = patch(r#"{"max_retries": 7}"#);
        let other = patch(r#"{"max_retries": 3}"#);
        places_taken(&state, 2).await;
        hold.held.store(false, SeqCst);
        assert_eq!(refused.await.unwrap().0, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(other.await.unwrap().0, StatusCode::OK);

        hold.refusing.store(false, SeqCst);
        let before = manager.audit(0, 10_000).unwrap().len();
        hold.held.store(true, SeqCst);
        let one = patch(r#"{"max_retries": 7}"#);
        let two = patch(r#"{"max_retries": 7}"#);
        places_taken(&state, 2).await;
        hold.held.store(false, SeqCst);
        let (one, two) = (one.await.unwrap(), two.await.unwrap());
        assert_eq!(
            (one.0, two.0),
            (StatusCode::OK, StatusCode::OK),
            "{} {}",
            one.1,
            two.1
        );
        assert_eq!(json(&one.1)["revision"], json(&two.1)["revision"]);
        assert_eq!(
            manager.audit(0, 10_000).unwrap().len(),
            before + 1,
            "two attempts"
        );
    }

    /// A refusal that the try of the save can change carries `"results_owed": true`, and one that
    /// the try cannot change, such as a stale revision, does not. Without an owed result, no
    /// refusal carries it.
    #[tokio::test]
    async fn a_refusal_says_where_the_save_can_answer_otherwise() {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let refusal = || {
            config::CommandError::Invalid(config::ConfigError::invalid(
                std::path::Path::new("server.toml"),
                "max_retries",
                "is past 10",
            ))
        };
        let caller = crate::auth::Caller {
            id: String::from("admin"),
            name: String::from("admin"),
            role: tadoru_core::Role::Admin,
            how: crate::auth::How::Token,
        };
        let read = |response: axum::response::Response| async move {
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, json(&String::from_utf8_lossy(&bytes)))
        };
        let (status, owing) = read(super::answer(
            &state,
            &caller,
            config::DryRun {
                outcome: Err(refusal()),
                results_owed: true,
            },
        ))
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(owing["results_owed"], true, "{owing}");
        assert_eq!(owing["setting"], "max_retries", "{owing}");
        let (_, plain) = read(super::answer(
            &state,
            &caller,
            config::DryRun {
                outcome: Err(refusal()),
                results_owed: false,
            },
        ))
        .await;
        assert!(plain.get("results_owed").is_none(), "{plain}");
        let stale = config::CommandError::Stale {
            submitted: "revision 1".into(),
            current: "2".into(),
        };
        let (status, stale) = read(super::answer(
            &state,
            &caller,
            config::DryRun {
                outcome: Err(stale),
                results_owed: true,
            },
        ))
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(stale.get("results_owed").is_none(), "{stale}");
    }

    /// A check that waits past the write timeout answers 503 `still-checking`, and one that finds
    /// every place among the changes taken answers 503 `too-many-changes`. Neither records
    /// anything.
    #[tokio::test(start_paused = true)]
    async fn a_held_write_path_answers_still_checking() {
        let (_dir, mut state, _, manager, hold) = refusing();
        // The clock is paused, and tokio moves it to the next timer while a read of the accounts
        // runs on a thread of its own, so the reads of this test run on the thread of the request.
        state.auth_reads = Arc::new(crate::auth::Reads::inline());
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        let _release = Release(Arc::clone(&hold));
        let entered = hold.entered.load(SeqCst);
        hold.held.store(true, SeqCst);
        let save = {
            let router = router.clone();
            tokio::spawn(async move {
                call(
                    &router,
                    request("PATCH", "/api/server", &[JSON], r#"{"max_retries": 4}"#),
                )
                .await
            })
        };
        for _ in 0..5000 {
            if hold.entered.load(SeqCst) > entered {
                break;
            }
            tokio::task::yield_now().await;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            hold.entered.load(SeqCst) > entered,
            "the save never held the write path"
        );
        let rows = manager.audit(0, 10_000).unwrap().len();
        let check = {
            let router = router.clone();
            tokio::spawn(async move {
                call(
                    &router,
                    request(
                        "POST",
                        "/api/server/check",
                        &[JSON],
                        r#"{"max_retries": 5}"#,
                    ),
                )
                .await
            })
        };
        for _ in 0..100 {
            if check.is_finished() {
                break;
            }
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        let (status, body) = check.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("still-checking"), "{body}");
        hold.held.store(false, SeqCst);
        let (status, body) = save.await.unwrap();
        assert!(
            status == StatusCode::OK || status == StatusCode::SERVICE_UNAVAILABLE,
            "{body}"
        );

        let _all = state
            .writing
            .clone()
            .acquire_many_owned(u32::try_from(crate::WRITING_AT_ONCE).unwrap())
            .await
            .unwrap();
        let (status, body) = call(
            &router,
            request(
                "POST",
                "/api/server/check",
                &[JSON],
                r#"{"max_retries": 5}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("too-many-changes"), "{body}");
        // The save's own row, and none of a check.
        assert!(manager.audit(0, 10_000).unwrap().len() <= rows + 1);
    }

    /// The admission of a check (CK-A01): four checks are admitted, each with a place of the
    /// checks and a place among the changes that wait. A fifth is refused with 503
    /// `too-many-changes`, and the free places among the changes stay as they were, so the saves
    /// keep four. Where the saves hold all but two places, two checks are admitted, and the third
    /// gives its place of the checks back. A check that ends gives both places back.
    #[test]
    fn four_checks_are_admitted_and_the_saves_keep_four_places() {
        let (_dir, state, _router, _manager, _hold) = refusing();
        let admitted: Vec<_> = (0..crate::CHECKING_AT_ONCE)
            .map(|_| super::admit(&state).expect("a place"))
            .collect();
        let free = state.writing.available_permits();
        assert_eq!(free, crate::WRITING_AT_ONCE - crate::CHECKING_AT_ONCE);
        let refused = super::admit(&state).err().expect("a refusal");
        assert_eq!(refused.status, 503);
        assert!(refused.kind.ends_with("too-many-changes"), "{refused:?}");
        assert_eq!(state.writing.available_permits(), free);
        drop(admitted);
        assert_eq!(state.writing.available_permits(), crate::WRITING_AT_ONCE);
        assert_eq!(state.checking.available_permits(), crate::CHECKING_AT_ONCE);

        let saves = state
            .writing
            .clone()
            .try_acquire_many_owned(u32::try_from(crate::WRITING_AT_ONCE - 2).unwrap())
            .unwrap();
        let two = [super::admit(&state).unwrap(), super::admit(&state).unwrap()];
        assert!(super::admit(&state).is_err());
        assert_eq!(
            state.checking.available_permits(),
            crate::CHECKING_AT_ONCE - 2
        );
        drop((two, saves));
        assert_eq!(state.writing.available_permits(), crate::WRITING_AT_ONCE);
    }

    /// Checks and saves that arrive together, on many threads, while a save holds the write path:
    /// no save answers `too-many-changes`, because the checks never hold more than
    /// `CHECKING_AT_ONCE` places, not even for a moment (CK-A01). And exactly `CHECKING_AT_ONCE`
    /// checks are admitted, so no check refuses another while places are free (CK-A02). Each round
    /// sends more checks than are admitted and as many saves as the places that stay free. Every
    /// place goes back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn checks_and_saves_at_once_leave_the_saves_their_places() {
        let (_dir, state, router, _manager, hold) = refusing();
        let _release = Release(Arc::clone(&hold));
        let saves = crate::WRITING_AT_ONCE - 1 - crate::CHECKING_AT_ONCE;
        for round in 0..10u32 {
            let entered = hold.entered.load(SeqCst);
            hold.held.store(true, SeqCst);
            let send = |method: &'static str, uri: &'static str, body: String| {
                let router = router.clone();
                tokio::spawn(
                    async move { call(&router, request(method, uri, &[JSON], &body)).await },
                )
            };
            // Another value each round, so the save is no repeat of what runs and meets the hold.
            let retries = format!(r#"{{"max_retries": {}}}"#, 2 + round % 2);
            let first = send("PATCH", "/api/server", retries);
            for _ in 0..5000 {
                if hold.entered.load(SeqCst) > entered {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            assert!(hold.entered.load(SeqCst) > entered, "the save never held");
            let mut checks = Vec::new();
            let mut changes = Vec::new();
            for at in 0..16u32 {
                checks.push(send(
                    "POST",
                    "/api/blocking/check",
                    String::from(r#"{"mode": "nodata"}"#),
                ));
                if (at as usize) < saves {
                    let body = format!(r#"{{"refresh_hours": {}}}"#, 2 + round * 4 + at);
                    changes.push(send("PATCH", "/api/blocking", body));
                }
            }
            for _ in 0..5000 {
                if state.writing.available_permits() == 0
                    && checks.iter().filter(|check| check.is_finished()).count()
                        == checks.len() - crate::CHECKING_AT_ONCE
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            // Exactly `CHECKING_AT_ONCE` checks were admitted while places stayed free: none
            // refused another (CK-A02), and the saves took the rest.
            let refused = checks.iter().filter(|check| check.is_finished()).count();
            assert_eq!(
                refused,
                checks.len() - crate::CHECKING_AT_ONCE,
                "round {round}"
            );
            assert_eq!(state.writing.available_permits(), 0, "round {round}");
            hold.held.store(false, SeqCst);
            assert_eq!(first.await.unwrap().0, StatusCode::OK);
            for change in changes {
                let (status, body) = change.await.unwrap();
                assert_eq!(status, StatusCode::OK, "round {round}: {body}");
            }
            for check in checks {
                let (status, body) = check.await.unwrap();
                assert!(
                    status == StatusCode::OK
                        || (status == StatusCode::SERVICE_UNAVAILABLE
                            && body.contains("too-many-changes")),
                    "round {round}: {body}"
                );
            }
            assert_eq!(state.writing.available_permits(), crate::WRITING_AT_ONCE);
            assert_eq!(state.checking.available_permits(), crate::CHECKING_AT_ONCE);
        }
    }

    /// Checks that wait for a held write path leave places for the saves (PLAN-K01). A save holds
    /// the write path, and as many checks as there are places arrive. `CHECKING_AT_ONCE` of them
    /// are admitted, and the others answer 503 `too-many-changes` at once. A save that comes next
    /// gets a place, waits, and applies. Before, the checks took every place, and the save was
    /// refused with nothing written.
    #[tokio::test]
    async fn waiting_checks_leave_places_for_the_saves() {
        let (_dir, state, router, manager, hold) = refusing();
        let _release = Release(Arc::clone(&hold));
        let entered = hold.entered.load(SeqCst);
        hold.held.store(true, SeqCst);
        let spawn = |method: &'static str, uri: &'static str, body: &'static str| {
            let router = router.clone();
            tokio::spawn(async move { call(&router, request(method, uri, &[JSON], body)).await })
        };
        let first = spawn("PATCH", "/api/server", r#"{"max_retries": 4}"#);
        for _ in 0..5000 {
            if hold.entered.load(SeqCst) > entered {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert!(hold.entered.load(SeqCst) > entered, "the save never held");

        let reserved = crate::WRITING_AT_ONCE - 1 - crate::CHECKING_AT_ONCE;
        let mut checks = Vec::new();
        for _ in 0..crate::WRITING_AT_ONCE {
            let free = state.writing.available_permits();
            let check = spawn("POST", "/api/blocking/check", r#"{"mode": "nodata"}"#);
            // The check either holds its place or has its answer.
            for _ in 0..5000 {
                if check.is_finished() || state.writing.available_permits() < free {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            checks.push(check);
        }
        let kept = crate::CHECKING_AT_ONCE;
        for _ in 0..5000 {
            let done = checks.iter().filter(|check| check.is_finished()).count();
            if done == checks.len() - kept && state.writing.available_permits() == reserved {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(state.writing.available_permits(), reserved);
        let save = spawn("PATCH", "/api/blocking", r#"{"mode": "nodata"}"#);
        for _ in 0..5000 {
            if save.is_finished() || state.writing.available_permits() < reserved {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert!(!save.is_finished(), "the save did not wait for its place");

        hold.held.store(false, SeqCst);
        assert_eq!(first.await.unwrap().0, StatusCode::OK);
        let mut refused = 0;
        for check in checks {
            let (status, body) = check.await.unwrap();
            if status == StatusCode::SERVICE_UNAVAILABLE {
                assert!(body.contains("too-many-changes"), "{body}");
                refused += 1;
            } else {
                assert_eq!(status, StatusCode::OK, "{body}");
            }
        }
        assert_eq!(refused, crate::WRITING_AT_ONCE - kept);
        let (status, body) = save.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            manager
                .file_of(
                    manager.generations().current().unwrap().unwrap(),
                    std::path::Path::new("blocking.toml")
                )
                .unwrap()
                .is_some_and(|text| String::from_utf8_lossy(&text).contains("nodata"))
        );
        assert_eq!(state.writing.available_permits(), crate::WRITING_AT_ONCE);
    }

    /// The document gives each check route both bodies and the answer of a dry run.
    #[test]
    fn the_document_gives_both_bodies_and_the_answer() {
        let document =
            serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
        for path in [
            "/api/server/check",
            "/api/node/check",
            "/api/blocking/check",
            "/api/clients/check",
        ] {
            let post = &document["paths"][path]["post"];
            let content = &post["requestBody"]["content"];
            assert!(
                content.get("application/json").is_some(),
                "{path}: {content}"
            );
            assert_eq!(
                content["text/plain"]["schema"]["type"], "string",
                "{path}: {content}"
            );
            let answer = &post["responses"]["200"]["content"]["application/json"]["schema"];
            assert_eq!(
                answer["$ref"], "#/components/schemas/CheckedChange",
                "{path}"
            );
            for status in [
                "400", "401", "403", "409", "415", "422", "429", "500", "503",
            ] {
                assert!(post["responses"].get(status).is_some(), "{path}: {status}");
            }
        }
        let schema = &document["components"]["schemas"]["CheckedChange"];
        let mut required: Vec<_> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap())
            .collect();
        required.sort_unstable();
        assert_eq!(required, ["results_owed", "unchanged", "waits_for_restart"]);
    }
}
