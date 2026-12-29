//! `PUT /api/node/pkcs12`: a new PKCS #12 file and its password, which come into force in one
//! revision, also across a crash.
//!
//! The handler writes no file. It reads the body with a fixed reader that decodes the password
//! into storage that is wiped, builds the change of `node.toml`, which holds the path and no
//! password, and sends both to the secret task, which stages the password, submits the change and
//! ends the transaction. A request with `Idempotency-Key` is refused: a repeat would answer the
//! first outcome, and a client could not tell which password holds. The same file and password
//! again need no key, because the task answers a pair that landed with no change.

pub mod body;

use crate::guard::Needs;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::{NodeSecret, Secret};
use tokio::sync::oneshot;

use crate::guard::Charge;
use crate::node_secrets::{
    Asked, Pkcs12Answer, Pkcs12Ask, Pkcs12Failed, SecretAsk, SecretReload, SecretReloadReason,
    bad_value, busy, lock_busy, lock_missing, nobody_answers, not_json, pending, uncertain,
    unwritten,
};
use crate::problem::Problem;
use crate::{ApiState, auth};

/// The body of a change of the PKCS #12 file and its password. The reader counts bytes, and the
/// lengths of the schema count characters.
#[derive(Debug, utoipa::ToSchema)]
pub struct Pkcs12Change {
    /// An absolute path, 1 to 4,096 bytes of UTF-8 with no NUL. The reader counts bytes.
    #[schema(min_length = 1, max_length = 4096)]
    pub file: String,
    /// 1 to 1,024 bytes of UTF-8, with no NUL and no line break. The reader counts bytes.
    #[schema(format = Password, write_only, min_length = 1, max_length = 1024)]
    pub password: String,
}

/// What a change of the PKCS #12 file and its password answers, once both are in force and
/// durable.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Pkcs12Changed {
    /// The revision in force at the end: the one of the change, or a later one of the same file.
    pub revision: u64,
    /// The command of the change, or absent where the file and its password were in force
    /// already, and nothing changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The settings whose change waits for a restart, as they stand when the answer is made, as
    /// the answer of a save lists them. Absent while none waits. Another change can land between
    /// this one and the answer, so the list is of the revision that runs then.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits_for_restart: Vec<String>,
    /// What the revision that runs holds that an operator wants to know, though it passed, as the
    /// answer of a save lists it. It is read when the answer is made, as `waits_for_restart` is, so
    /// another change that lands first gives the list of its revision. Present also where it is
    /// empty, also where nothing changed.
    pub warnings: Vec<settings::revision_warnings::RevisionWarning>,
    pub reload: Pkcs12Reload,
    /// Why the reload failed. Present with `reload: failed` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<SecretReloadReason>,
}

/// What the reload after the change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Pkcs12Reload {
    /// The certificate of the new file serves the next handshake.
    Served,
    /// Both are in place, and the reload failed. The health names the failure.
    Failed,
}

/// Change the PKCS #12 file of the node and its password together, so both change in one
/// revision, also across a crash. No route returns the password.
#[utoipa::path(
    put,
    path = "/api/node/pkcs12",
    tag = "configuration",
    params(("If-Match" = Option<String>, Header, description = "The `ETag` of a read of `GET /api/node`. A stale one refuses the change")),
    request_body(content = Pkcs12Change, description = "Two members, `file` and `password`, each once, and no other", example = json!({"file": "/etc/tadoru-tls/node.p12", "password": "the password of the file"})),
    responses(
        (status = 200, body = Pkcs12Changed, description = "The file and its password are in force and durable", example = json!({"revision": 12, "command": "api:4f1c0e2a9b7d3c51e8a6f402", "waits_for_restart": ["udp_workers"], "warnings": [], "reload": "served"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`unreadable-body`: the body is not the object of two strings. The problem holds nothing of the body. `bad-request`: a bad `If-Match`, or an `Idempotency-Key`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an admin, or a session with no forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "`stale-revision`: `If-Match` does not name the revision in force, and nothing was written. `pkcs12-in-place`: the file and the password are in force already, and `If-Match` names another revision or record. `pkcs12-same-file`: the path is the file in force, and the retry does not hold; a new password for it goes through `PUT /api/node/secrets/tls_pkcs12_password`. `pkcs12-superseded`: the revision landed and a later one took the file out, or the file changed, and the password of before stays. `pkcs12-pending`: an earlier change waits for its settle"),
        (status = 413, body = Problem, content_type = "application/problem+json", description = "`secret-too-long`: the password is over 1,024 bytes. `body-too-large`: the body is past 16 KiB"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`invalid-secret`: the password is empty, or holds a NUL or a line break. `invalid-configuration`: the file is no regular file, or does not open with the password, or the change refuses another setting. Nothing changed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "`busy`: another change of a secret runs, or `prune.lock` stayed held, as by a backup. `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`secret-unwritten`: nothing changed, as where `prune.lock` is missing. `secret-uncertain`: whether the change is in force is not known; read `GET /api/node` and `GET /api/node/secrets`, or send the same file and password again. `configuration-moving`: a revision landed after the check, and nothing changed. `out-of-time`: the change waited 20 seconds for its turn, and nothing changed. `unavailable`: nothing answers the routes of the secrets"),
    ),
)]
pub(crate) async fn change_node_pkcs12(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    // Read after the credential is checked, so a stranger learns about their rights first.
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    let caller = match changer(&state, &headers, local, client).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if headers.contains_key("idempotency-key") {
        return Problem::bad_request(
            "this route takes no Idempotency-Key: a repeat would answer the first outcome, and the \
             same file and password again need no key",
        )
        .into_response();
    }
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return not_json().into_response();
    }
    let against = match crate::entity_tag::against(&headers) {
        Ok(against) => against,
        Err(problem) => return problem.into_response(),
    };
    let read = body::read(&body);
    drop(body);
    let body::Body { file, password } = match read {
        Ok(read) => read,
        Err(body::Unread::Unreadable) => return unreadable().into_response(),
        Err(body::Unread::PasswordTooLong) => {
            return bad_value(tadoru_core::BadValue::TooLong).into_response();
        }
        Err(body::Unread::FileTooLong) => {
            return refused(&state, "names a path longer than 4,096 bytes").into_response();
        }
    };
    if let Err(bad) = NodeSecret::TlsPkcs12Password.check(&password) {
        return bad_value(bad).into_response();
    }
    let path = PathBuf::from(&file);
    if file.contains('\0') || !path.is_absolute() {
        return refused(
            &state,
            "names a path that is not absolute, or that holds a NUL",
        )
        .into_response();
    }
    let keep = charge.map(|axum::Extension(charge)| charge);
    let payload = payload(&file);
    ask(&state, &caller, (path, password), (payload, against), keep).await
}

/// The change of `node.toml`: the PKCS #12 file set, and the other sources of the certificate
/// taken out. Taking out a setting that the file does not hold leaves its text as it is.
pub fn payload(file: &str) -> config::Payload {
    let node = PathBuf::from(settings::node::FILE);
    let unset = |setting: &str| config::Payload::Unset {
        path: node.clone(),
        setting: setting.to_owned(),
    };
    config::Payload::Batch(vec![
        config::Payload::Set {
            path: node.clone(),
            setting: String::from("tls_pkcs12_file"),
            value: toml::Value::String(file.to_owned()).to_string(),
        },
        unset("tls_certificate_file"),
        unset("tls_private_key_file"),
        unset("tls_self_signed"),
    ])
}

/// Who asks: the caller, whose identifier the log line and the key of the command name, and whose
/// name the audit row takes. The kernel's word on the socket where no credential
/// arrived, as for the routes of the secrets.
async fn changer(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> Result<auth::Caller, Problem> {
    if let Some(local) = local.0
        && !auth::presented(crate::Door::Socket, headers)
    {
        auth::kernel_for_admin(client)?;
        return Ok(auth::Caller::local(local));
    }
    auth::writer(
        state,
        headers,
        client,
        Needs::Admin,
        crate::routes::now_seconds,
    )
    .await
}

/// Send the change to the secret task and answer with what it did.
async fn ask(
    state: &ApiState,
    caller: &auth::Caller,
    (file, password): (PathBuf, Secret),
    (payload, against): (config::Payload, Option<config::Against>),
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    let Some(control) = state.node_secrets.clone() else {
        return nobody_answers().into_response();
    };
    let Ok(permit) = Arc::clone(control.changing()).try_acquire_owned() else {
        return busy();
    };
    let (reply, answer) = oneshot::channel();
    let (origin, authority, acting) = caller.by();
    let ask = SecretAsk::Pkcs12(Box::new(Pkcs12Ask {
        file,
        password,
        payload,
        origin,
        authority,
        acting,
        caller: caller.id.clone(),
        against,
        actor: caller.id.clone(),
        deadline: tokio::time::Instant::now() + control.wait(),
        reply,
        permit,
        keep,
    }));
    match control.ask(ask, answer).await {
        Asked::Answered(answered) => answer_of(state, caller, answered),
        Asked::Closed => {
            unwritten("the change did not reach the writer of the secrets: the server is stopping")
                .into_response()
        }
        Asked::Full => unwritten(
            "the change did not reach the writer of the secrets, which was busy for the whole \
             wait. Send it again",
        )
        .into_response(),
        // No reply came, so this answer carries no command, also where the task made one.
        Asked::Unanswered => uncertain(
            "the writer of the secrets took the change, and its result did not come in time. \
             Whether the file and its password are in force is not known. Read GET /api/node and \
             GET /api/node/secrets, or send the same file and password again",
        )
        .into_response(),
    }
}

/// The answer of the route for what the task answered.
fn answer_of(
    state: &ApiState,
    caller: &auth::Caller,
    answered: Pkcs12Answer,
) -> axum::response::Response {
    match answered {
        Ok(done) => {
            let changed = crate::node_secrets::SecretChanged::from(done.reload);
            let reload = match changed.reload {
                SecretReload::Failed => Pkcs12Reload::Failed,
                SecretReload::Served | SecretReload::NextRequest | SecretReload::None => {
                    Pkcs12Reload::Served
                }
            };
            let reason = changed.reason;
            Json(Pkcs12Changed {
                revision: done.revision.value(),
                command: done.command.map(|id| id.as_str().to_owned()),
                waits_for_restart: crate::routes::running_waits(state),
                warnings: crate::routes::Warned::Listed.warnings(state, caller),
                reload,
                reason,
            })
            .into_response()
        }
        Err(Pkcs12Failed::Refused(words)) => refused_with(state, words).into_response(),
        Err(Pkcs12Failed::InPlace { revision }) => Problem::new(
            StatusCode::CONFLICT,
            "pkcs12-in-place",
            "The file and its password are in force already",
            format!(
                "the file and this password are in force at revision {revision}, and If-Match names \
                 another revision or record. A read of GET /api/node gives its tag"
            ),
        )
        .into_response(),
        Err(Pkcs12Failed::SameFile) => Problem::new(
            StatusCode::CONFLICT,
            "pkcs12-same-file",
            "The path is the file in force",
            "the path opens the PKCS #12 file in force. A new password for that file goes through \
             PUT /api/node/secrets/tls_pkcs12_password",
        )
        .into_response(),
        Err(Pkcs12Failed::Superseded { file_changed }) => Problem::new(
            StatusCode::CONFLICT,
            "pkcs12-superseded",
            "A later change came first",
            match file_changed {
                true => "the revision landed, and the file at its path changed and opens with the \
                         password of before, which stays",
                false => "the revision landed, and a later one took its file out. The password of \
                          before stays",
            },
        )
        .into_response(),
        Err(Pkcs12Failed::Pending(words)) => pending(format!(
            "{words}. Nothing was written. Read GET /api/node/secrets, and send the change again"
        ))
        .into_response(),
        Err(Pkcs12Failed::Busy) => lock_busy(),
        Err(Pkcs12Failed::LockMissing) => lock_missing().into_response(),
        Err(Pkcs12Failed::Unwritten) => unwritten(
            "a step of the disk failed before the change, such as the read of the pointer, the \
             sync of the PKCS #12 file or the write of the staged password, so nothing changed. \
             The log of the server names the step",
        )
        .into_response(),
        Err(Pkcs12Failed::Stopping) => {
            unwritten("the server is stopping, so this change did not start").into_response()
        }
        Err(Pkcs12Failed::Uncertain { command }) => uncertain(format!(
            "whether the file and its password are in force is not known{}. Read GET /api/node and \
             GET /api/node/secrets, or send the same file and password again",
            command.map_or_else(String::new, |id| format!(": the command is {}", id.as_str()))
        ))
        .into_response(),
        Err(Pkcs12Failed::Lost) => uncertain(
            "the writer of the secrets took the change and ended before it answered. Read GET \
             /api/node and GET /api/node/secrets",
        )
        .into_response(),
        Err(Pkcs12Failed::Command(error)) => caller.told(state, &error).into_response(),
    }
}

/// The one answer of every body that does not read. It holds nothing of the body.
fn unreadable() -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "unreadable-body",
        "The body is not one this route can use",
        "the body is one JSON object with two members, `file` and `password`, each a string",
    )
}

/// A refusal of the path of `tls_pkcs12_file`, as a refusal of the configuration names it.
fn refused(state: &ApiState, words: &str) -> Problem {
    refused_with(state, format!("node.toml: tls_pkcs12_file {words}"))
}

fn refused_with(state: &ApiState, words: String) -> Problem {
    let file = state.config.roots().config.path.join(settings::node::FILE);
    Problem::invalid(&settings::error::ConfigError::invalid(
        &file,
        "tls_pkcs12_file",
        words,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
