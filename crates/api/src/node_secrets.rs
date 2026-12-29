//! The three routes of the secrets of the node: `GET /api/node/secrets`, and `PUT` and `DELETE
//! /api/node/secrets/{name}`.
//!
//! On the socket, the kernel's word proves the caller of all three where no credential arrived:
//! root and the uid of the server can write `secrets/node/` on the disk already. It proves them for
//! these routes alone, and gives them no role of an admin. A credential that arrives decides, as on
//! every door.
//!
//! The handlers write no file. A change travels over a channel to a task of the binary, which hands
//! it to the secret task, the one writer of `secrets/node/`, and answers on a oneshot, as the cache
//! routes reach the cache. No route returns a value, and no answer, problem or log line here holds
//! one: a value is a [`Secret`] from the first copy that the reader of the body makes
//! ([`body::read`]).
//!
//! The routes of the secrets that all nodes share ([`crate::secrets`]) send their changes the same
//! way.
//!
//! A change starts only within the wait of its route, counted from the check of its caller. The
//! writer looks at that end right before it touches the file, so a change that waited behind
//! another one does not start on the word of a caller whose rights can be gone by then.
//!
//! One change runs at a time. Its permit goes with the ask and is dropped only after the task
//! answered it and the binary logged it, so a handler that gave up at its wait does not let a
//! second change in beside the first.
//!
//! The key that seals a second factor comes through the same handle, with a place of its own. No route gives it out.

pub mod body;
mod sealing;

pub use sealing::{NoSealingKey, SealingAsk};

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::Acting;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::{
    BadValue, NodeSecret, Refusal, Reload, ReloadFailure, Secret, SecretFault, ServerSecret,
    UnixSeconds,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::guard::Charge;
use crate::problem::Problem;
use crate::routes::{SecretHealthReason, SecretName, now_seconds};
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The end of the channel that the API holds. Every clone shares the one permit of a change.
#[derive(Debug, Clone)]
pub struct SecretControl {
    asks: mpsc::Sender<SecretAsk>,
    changing: Arc<Semaphore>,
    /// The one place of an ask for the key that seals a second factor.
    sealing: Arc<Semaphore>,
    /// How long a handler waits for its answer.
    wait: Duration,
}

impl SecretControl {
    /// The API's end and the binary's end of a new channel.
    pub fn channel() -> (Self, mpsc::Receiver<SecretAsk>) {
        // Room for one change and one list. More lists wait for room, within their wait.
        let (asks, received) = mpsc::channel(2);
        let control = Self {
            asks,
            changing: Arc::new(Semaphore::new(1)),
            sealing: Arc::new(Semaphore::new(1)),
            wait: WRITE_TIMEOUT,
        };
        (control, received)
    }

    /// The one permit of a change, which every clone shares.
    pub(crate) fn changing(&self) -> &Arc<Semaphore> {
        &self.changing
    }

    /// How long a handler waits for its answer.
    pub(crate) fn wait(&self) -> Duration {
        self.wait
    }

    /// The same, waiting `wait` for an answer, for the tests of a change that outlasts it.
    #[must_use]
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// Send `ask` and wait for its answer, both within the one wait of the control. An ask that the
    /// channel did not take was not sent, because the task is gone, as at a stop, or because its
    /// room stayed full for the whole wait. Either way the ask and its permit are dropped, and
    /// nothing of it ran. An ask that the channel took and that got no reply is not answered: the
    /// wait passed, or the task dropped the reply, and the task may still run it or may not.
    pub(crate) async fn ask<T>(&self, ask: SecretAsk, answer: oneshot::Receiver<T>) -> Asked<T> {
        let deadline = tokio::time::Instant::now() + self.wait;
        self.ask_until(deadline, ask, answer).await
    }

    /// [`SecretControl::ask`], with the end of the wait given.
    async fn ask_until<T>(
        &self,
        deadline: tokio::time::Instant,
        ask: SecretAsk,
        answer: oneshot::Receiver<T>,
    ) -> Asked<T> {
        match tokio::time::timeout_at(deadline, self.asks.send(ask)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Asked::Closed,
            Err(_) => return Asked::Full,
        }
        match tokio::time::timeout_at(deadline, answer).await {
            Ok(Ok(answered)) => Asked::Answered(answered),
            Ok(Err(_)) | Err(_) => Asked::Unanswered,
        }
    }
}

/// What became of one ask.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Asked<T> {
    Answered(T),
    /// The channel is closed: nothing reads it any more, as at a stop. Nothing of the ask ran.
    Closed,
    /// The room of the channel stayed full for the whole wait. Nothing of the ask ran.
    Full,
    /// The channel took the ask, and no reply came: the wait passed, or the reply was dropped.
    Unanswered,
}

/// One ask for the task of the binary that answers these routes.
#[derive(Debug)]
pub enum SecretAsk {
    /// What each name holds, from the book of now.
    List(oneshot::Sender<Vec<SecretListing>>),
    /// What each secret of the server holds that no account holds: the names of the book, and a
    /// look at the files of the keys.
    Every(oneshot::Sender<Vec<crate::secrets::Listed>>),
    /// Whether the client secret fits the settings `of`, in one word.
    ClientSecret {
        of: Arc<settings::sign_in::SignIn>,
        reply: oneshot::Sender<crate::routes::ClientSecretState>,
    },
    Change(ChangeAsk),
    /// A new PKCS #12 file and its password, in one revision.
    Pkcs12(Box<Pkcs12Ask>),
    /// The key that seals a new second factor.
    Sealing(SealingAsk),
}

/// A change of the PKCS #12 file and its password together. The secret task stages the password,
/// submits the command of `payload`, and ends the transaction, so both come into force in one
/// revision, also across a crash. The payload holds the path and no password.
#[derive(Debug)]
pub struct Pkcs12Ask {
    /// The PKCS #12 file, an absolute path.
    pub file: std::path::PathBuf,
    pub password: Secret,
    /// The change of `node.toml`: the file set, and the other sources of the certificate taken out.
    pub payload: config::Payload,
    /// Who asked, as the audit row of the command names them.
    pub origin: config::ChangeOrigin,
    /// On whose word the change is made.
    pub authority: config::Authority,
    /// Who asks, for the audit.
    pub acting: config::Acting,
    /// The account or the socket word that the id of the command is keyed on, with the id of the
    /// transaction, so each pair has a command of its own.
    pub caller: String,
    /// The `If-Match` of the request.
    pub against: Option<config::Against>,
    /// Who asked, as the log line names them.
    pub actor: String,
    /// The end of the wait of the route. The task starts no write past it.
    pub deadline: tokio::time::Instant,
    pub reply: oneshot::Sender<Pkcs12Answer>,
    /// Held until the change is answered and logged, as for a change of one secret.
    pub permit: OwnedSemaphorePermit,
    /// The charge of the body that the password was read from.
    pub keep: Option<Arc<Charge>>,
}

/// What a change of the PKCS #12 file and its password answers.
pub type Pkcs12Answer = Result<Pkcs12Done, Pkcs12Failed>;

/// The file and its password are in force, and durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs12Done {
    /// The revision in force at the end: the one of the pair, or a later one of the same file.
    pub revision: tadoru_core::Revision,
    /// The command of the pair, or `None` where the file and its password were in force already.
    pub command: Option<config::CommandId>,
    /// What the reload after the change did.
    pub reload: Reload,
}

/// The change did not happen, or is not known to have happened. No variant holds a byte of the
/// password.
#[derive(Debug)]
pub enum Pkcs12Failed {
    /// The path is not a regular file, or the file with the password fails a check. The words name
    /// `tls_pkcs12_file` and the file, and nothing changed.
    Refused(String),
    /// The file and this password are in force at `revision` already, and `If-Match` names
    /// another revision or record.
    InPlace {
        revision: tadoru_core::Revision,
    },
    /// The path opens the file in force, with another password or a file that does not open.
    SameFile,
    /// The revision landed, and a later one took the file out, or the file changed by hand and
    /// opens with the password of before. That password stays.
    Superseded {
        file_changed: bool,
    },
    /// A staged password of an earlier change waits for its settle. The words say why.
    Pending(String),
    /// `prune.lock` stayed held for the wait, as by a backup.
    Busy,
    /// `prune.lock` is missing in a running server. Nothing changed.
    LockMissing,
    /// A step of the disk before the submit failed: the read of the pointer, the sync of the
    /// file, or the write of the stage. Nothing changed.
    Unwritten,
    /// The end kept the stage after an error, or a sync of the promote failed. `command` is the
    /// command of the pair, where one was made.
    Uncertain {
        command: Option<config::CommandId>,
    },
    /// The command write path refused the command, or a revision landed after the check, or the
    /// `If-Match` is stale. The stage went with it.
    Command(config::CommandError),
    Stopping,
    /// The writer took the change and ended before it answered.
    Lost,
}

/// A write or a clear of one secret.
#[derive(Debug)]
pub struct ChangeAsk {
    pub secret: ServerSecret,
    pub change: SecretChange,
    /// Who asked, as the log line names them: the identifier of the account, or `uid:N` for the
    /// kernel's word on the socket.
    pub actor: String,
    pub reply: oneshot::Sender<ChangeAnswer>,
    /// Held until the change is answered and logged, and dropped then.
    pub permit: OwnedSemaphorePermit,
    /// The end of the wait of the route, counted from the check of the caller. A change of
    /// `tls_pkcs12_password` waits for `prune.lock` within it, and no change starts after it.
    pub deadline: tokio::time::Instant,
    /// The charge of the body that the value of a write is read from, held with the value until the
    /// change is answered and logged, and dropped with the permit. So a change that the task still
    /// holds after the handler answered keeps the bytes of its body counted. `None` for a clear,
    /// which reads no body.
    pub keep: Option<Arc<Charge>>,
}

/// What a change does. The `Debug` of a [`Secret`] prints `<redacted>`.
#[derive(Debug)]
pub enum SecretChange {
    Write(Secret),
    Clear,
}

/// What a change answers, in words alone.
pub type ChangeAnswer = Result<ChangeDone, ChangeFailed>;

/// The change is in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeDone {
    /// What the reload after the commit did.
    pub reload: Reload,
    /// Whether the sync after the commit passed. Where it failed, a crash can still lose the change.
    pub durable: bool,
    /// After a write of the client secret, whether this write set it for a provider. `None` for
    /// every other change.
    pub bound: Option<bool>,
    /// The provider that this write of the client secret set it for.
    pub provider: Option<tadoru_core::SecretBinding>,
}

/// The change did not happen, or it is not known whether it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeFailed {
    BadValue(BadValue),
    /// A source of the running revision did not take the value, and nothing was written.
    Refused(Refusal),
    /// A step before the commit failed, and the value of before stands.
    Unwritten,
    /// Whether the change took is not known, and the name reads as unsettled until the next
    /// change reads the disk again.
    Unknown,
    /// The writer took the change and ended before it answered, so whether the change took is
    /// not known.
    Lost,
    /// The server is stopping, and this change did not start.
    Stopping,
    /// The writer came to this change after its deadline, so it did not start.
    Expired,
    /// A staged password of a change of the PKCS #12 file waits for its settle, so the password
    /// does not change alone. The words say why, and name no value. Nothing was written.
    Pending(String),
    /// `prune.lock` stayed held for the wait, as by a backup. Nothing was written.
    Busy,
    /// `prune.lock` is missing in a running server. Nothing was written.
    LockMissing,
}

/// One name, and what it holds. No value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretListing {
    pub secret: NodeSecret,
    pub state: SecretState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretState {
    Unset,
    /// `changed_at` is the time of the last change of the file, in Unix seconds. A bare number or a
    /// time in milliseconds is not one:
    ///
    /// ```compile_fail
    /// use api::node_secrets::SecretState;
    /// let _ = SecretState::Set { changed_at: Some(1_763_100_000_i64) };
    /// ```
    ///
    /// ```compile_fail
    /// use api::node_secrets::SecretState;
    /// let _ = SecretState::Set { changed_at: Some(tadoru_core::UnixMillis::new(1)) };
    /// ```
    ///
    /// The same line with seconds builds:
    ///
    /// ```
    /// use api::node_secrets::SecretState;
    /// let _ = SecretState::Set { changed_at: Some(tadoru_core::UnixSeconds::new(1)) };
    /// ```
    Set {
        changed_at: Option<UnixSeconds>,
    },
    /// A file is there or may be there, and it is not read.
    Unreadable(SecretFault),
}

/// What `GET /api/node/secrets` answers: every name of the closed set, in its order.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NodeSecrets {
    pub secrets: Vec<NodeSecretEntry>,
}

/// One secret of the node. It holds no value, and no route returns one.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct NodeSecretEntry {
    pub name: SecretName,
    /// Whether a value is set. `true` with `readable: false` means that a file is there or may be
    /// there: `unsettled` does not prove that a file exists.
    pub set: bool,
    /// Whether the server read the value. `false` comes with `reason`.
    pub readable: bool,
    /// The time of the last change of the file, in Unix seconds. Absent where no value is set, or
    /// where the time does not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub changed_at: Option<UnixSeconds>,
    /// Why the secret is unreadable, the word of the health. Absent where it reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<SecretHealthReason>,
}

impl From<SecretListing> for NodeSecretEntry {
    fn from(listing: SecretListing) -> Self {
        let name = listing.secret.into();
        match listing.state {
            SecretState::Unset => Self {
                name,
                set: false,
                readable: true,
                changed_at: None,
                reason: None,
            },
            SecretState::Set { changed_at } => Self {
                name,
                set: true,
                readable: true,
                changed_at,
                reason: None,
            },
            SecretState::Unreadable(fault) => Self {
                name,
                set: true,
                readable: false,
                changed_at: None,
                reason: Some(fault.into()),
            },
        }
    }
}

/// The body of a write: one JSON object with the one member `value`, and no other member.
#[derive(Debug, utoipa::ToSchema)]
pub struct SecretValue {
    /// The secret, as a string: 1 to 1024 bytes of UTF-8, with no NUL and no line break.
    pub value: String,
}

/// What a change that is in place and durable answers.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SecretChanged {
    pub reload: SecretReload,
    /// Why the reload failed. Present with `reload: failed` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<SecretReloadReason>,
    /// Present after a write of the client secret alone: whether this write stored the value for a
    /// provider, the one that `sign-in.toml` of the configuration in force named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound: Option<bool>,
    /// Present with `bound: true`: the issuer that the value is set for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Present with `bound: true`: the client id that the value is set for. Absent too where it
    /// holds a `"` or a `\`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Present with `bound: false` alone: what to do next.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

/// The note of a write of the client secret while the settings name no provider.
pub const NOT_BOUND: &str = "the secret is stored and is not set for a provider: set issuer and \
     client_id in [oidc] of sign-in.toml, then write the secret again";

impl SecretChanged {
    /// The answer of a change that is in place.
    fn of(
        reload: Reload,
        bound: Option<bool>,
        provider: Option<tadoru_core::SecretBinding>,
    ) -> Self {
        // A client id can hold what a JSON string has to escape. The command takes no escape in an
        // answer, so such an id is left out.
        let plain = |text: &str| !text.contains(['"', '\\']);
        Self {
            bound,
            issuer: provider.as_ref().map(|at| at.issuer().to_owned()),
            client_id: provider
                .as_ref()
                .map(|at| at.client_id())
                .filter(|id| plain(id))
                .map(str::to_owned),
            note: (bound == Some(false)).then_some(NOT_BOUND),
            ..Self::from(reload)
        }
    }
}

/// What the reload after a change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretReload {
    /// The certificate of the file opened with the new value, and serves the next handshake.
    Served,
    /// The value is in place, and the reload failed. The old certificate keeps serving, and the
    /// health names the failure.
    Failed,
    /// A request through the outbound proxy reads this secret, and the next one takes it. Nothing
    /// tests the value on the network first.
    NextRequest,
    /// No source of this revision reads this secret.
    None,
}

/// Why the reload after a change failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretReloadReason {
    /// The file of the certificate source does not open with the value.
    DoesNotOpen,
    /// The certificate source cannot serve with the value, such as a key that is not the key of
    /// its leaf. The health says why.
    Refused,
    /// The revision or the source moved before the publish, and the next reload takes it.
    Moved,
}

impl From<Reload> for SecretChanged {
    fn from(reload: Reload) -> Self {
        let (reload, reason) = match reload {
            Reload::Served => (SecretReload::Served, None),
            Reload::Failed(ReloadFailure::DoesNotOpen) => {
                (SecretReload::Failed, Some(SecretReloadReason::DoesNotOpen))
            }
            Reload::Failed(ReloadFailure::Refused) => {
                (SecretReload::Failed, Some(SecretReloadReason::Refused))
            }
            Reload::Failed(ReloadFailure::Moved) => {
                (SecretReload::Failed, Some(SecretReloadReason::Moved))
            }
            Reload::NextRequest => (SecretReload::NextRequest, None),
            Reload::None => (SecretReload::None, None),
        };
        Self {
            reload,
            reason,
            bound: None,
            issuer: None,
            client_id: None,
            note: None,
        }
    }
}

/// Which secrets of the node are set and readable. No value: no route returns one.
#[utoipa::path(
    get,
    path = "/api/node/secrets",
    tag = "configuration",
    responses(
        (status = 200, body = NodeSecrets, description = "Every secret of the node, set or not", example = json!({"secrets": [{"name": "tls_pkcs12_password", "set": true, "readable": true, "changed_at": 1763100000}, {"name": "outbound_proxy_password", "set": false, "readable": true}]})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers the routes of the secrets, or the list did not come within its wait"),
    ),
)]
pub(crate) async fn read_node_secrets(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    // The kernel's word stands for an operator, which reads the list.
    let read = auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Node),
        now_seconds,
    )
    .await;
    if let Err(problem) = read {
        return problem.into_response();
    }
    let Some(control) = state.node_secrets.clone() else {
        return nobody_answers().into_response();
    };
    let (reply, answer) = oneshot::channel();
    match control.ask(SecretAsk::List(reply), answer).await {
        Asked::Answered(listed) => Json(NodeSecrets {
            secrets: listed.into_iter().map(NodeSecretEntry::from).collect(),
        })
        .into_response(),
        Asked::Closed => Problem::unavailable(
            "the server is stopping, so nothing answers the list of the secrets of the node",
        )
        .into_response(),
        Asked::Full => Problem::unavailable(
            "the writer of the secrets of the node was busy for the whole wait, so the list did \
             not come. Ask again",
        )
        .into_response(),
        Asked::Unanswered => {
            Problem::unavailable("the list of the secrets of the node did not come in time")
                .into_response()
        }
    }
}

/// Write a secret of the node. The value is tried first on a source of the running revision that
/// reads it, and the answer says what its reload did. No route returns the value.
///
/// A change is idempotent: the same value again ends in the same state. A retry after a change
/// whose answer did not come writes the value of the retry, also over a change that another admin
/// made in between.
#[utoipa::path(
    put,
    path = "/api/node/secrets/{name}",
    tag = "configuration",
    params(("name" = SecretName, Path, description = "The name of the secret")),
    request_body(content = SecretValue, description = "One member, `value`, and no other", example = json!({"value": "the password of the file"})),
    responses(
        (status = 200, body = SecretChanged, description = "The value is in place and durable, with what its reload did", example = json!({"reload": "served"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`unreadable-body`: the body is not one object with the one member `value`, a string. The problem holds nothing of the body"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an admin, or a session with no forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No secret of the node has this name"),
        (status = 413, body = Problem, content_type = "application/problem+json", description = "`secret-too-long`: the value is longer than 1024 bytes. `body-too-large`: the body is past 16 KiB"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`invalid-secret`: the value is empty or holds a NUL or a line break. `secret-refused`: the file of a running source does not open with it, or the source cannot serve with it, or the kind of the running proxy cannot carry it (more than 255 bytes for SOCKS5, or a control character for HTTP Basic), and the value of before stays"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another change of a secret is running. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`secret-unwritten`: the value of before stands. `secret-uncertain`: the change is in place and a crash can still lose it, or whether it took is not known. `unavailable`: nothing answers the routes of the secrets"),
    ),
)]
pub(crate) async fn write_node_secret(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    Path(name): Path<String>,
    charge: Option<axum::Extension<Arc<Charge>>>,
    // Read after the credential is checked, so a stranger learns about their rights first.
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    let by = match changer(&state, &headers, local, client).await {
        Ok(by) => by,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = NodeSecret::from_name(&name) else {
        return no_such_secret().into_response();
    };
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return not_json().into_response();
    }
    let value = match body::read(&body) {
        Ok(value) => value,
        Err(body::Unread::TooLong) => return bad_value(BadValue::TooLong).into_response(),
        Err(body::Unread::Unreadable) => return unreadable().into_response(),
    };
    drop(body);
    if let Err(bad) = secret.check(&value) {
        return bad_value(bad).into_response();
    }
    // The value is a copy of the body, so the ask keeps its charge.
    let keep = charge.map(|axum::Extension(charge)| charge);
    change(&state, by, secret.into(), SecretChange::Write(value), keep).await
}

/// Clear a secret of the node. A clear of a secret that is not set answers `reload: none`, so a
/// retry of a clear whose answer was lost ends with the secret not set, also over a write that
/// another admin made in between. The guard reads a body of at most 16 KiB and drops it.
#[utoipa::path(
    delete,
    path = "/api/node/secrets/{name}",
    tag = "configuration",
    params(("name" = SecretName, Path, description = "The name of the secret")),
    responses(
        (status = 200, body = SecretChanged, description = "The secret is not set, and durable, with what its reload did", example = json!({"reload": "none"})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an admin, or a session with no forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No secret of the node has this name"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`secret-refused`: a running source does not open its file with no password, or cannot serve with none, and the value stays"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another change of a secret is running. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`secret-unwritten`: the value of before stands. `secret-uncertain`: the clear is in place and a crash can still lose it, or whether it took is not known. `unavailable`: nothing answers the routes of the secrets"),
    ),
)]
pub(crate) async fn clear_node_secret(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    Path(name): Path<String>,
) -> axum::response::Response {
    let by = match changer(&state, &headers, local, client).await {
        Ok(by) => by,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = NodeSecret::from_name(&name) else {
        return no_such_secret().into_response();
    };
    change(&state, by, secret.into(), SecretChange::Clear, None).await
}

/// Who asks for a change, and since when: the moment before the check, which the end of the change
/// counts from.
pub(crate) struct Changer {
    by: Acting,
    since: tokio::time::Instant,
}

/// Who asks for a change, as the line of the change names them: the kernel's word on the socket
/// where no credential arrived, and otherwise a credential of an admin, with the
/// forgery token of a session. The guard checks the same first, and this holds the handler to it on
/// its own. `FromSocket` holds a word of the socket's door alone.
pub(crate) async fn changer(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> Result<Changer, Problem> {
    let since = tokio::time::Instant::now();
    if let Some(local) = local.0
        && !auth::presented(crate::Door::Socket, headers)
    {
        auth::kernel_for_admin(client)?;
        let by = Acting::socket(local.actor());
        return Ok(Changer { by, since });
    }
    let caller = auth::writer(state, headers, client, Needs::Admin, now_seconds).await?;
    let by = caller.acting;
    Ok(Changer { by, since })
}

/// Send one change and answer with what it did. The ask carries `keep`, the charge of the body of
/// a write, so the bytes stay counted while the task holds the value, also past the answer.
pub(crate) async fn change(
    state: &ApiState,
    Changer { by, since }: Changer,
    secret: ServerSecret,
    change: SecretChange,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    let Some(control) = state.node_secrets.clone() else {
        return nobody_answers().into_response();
    };
    let Ok(permit) = Arc::clone(&control.changing).try_acquire_owned() else {
        return busy();
    };
    let what = match &change {
        SecretChange::Write(_) => What::SetSecret(secret),
        SecretChange::Clear => What::ClearSecret(secret),
    };
    let begun = match acts::begin(state, &by, what).await {
        Ok(begun) => begun,
        Err(problem) => return problem.into_response(),
    };
    let (reply, answer, untaken) = begun.relay(change_ended);
    let deadline = since + control.wait;
    let ask = SecretAsk::Change(ChangeAsk {
        secret,
        change,
        actor: by.id().to_owned(),
        reply,
        permit,
        deadline,
        keep,
    });
    match control.ask_until(deadline, ask, answer).await {
        Asked::Answered(answered) => answer_of(answered),
        // Nothing took the change, and its permit went back with it.
        Asked::Closed => {
            untaken.because("not-taken");
            unwritten(
                "the change did not reach the writer of the secrets, so the value of before \
                 stands. The server is stopping",
            )
            .into_response()
        }
        Asked::Full => {
            untaken.because("not-taken");
            unwritten(
                "the change did not reach the writer of the secrets, which was busy for the whole \
                 wait, so the value of before stands. Send it again",
            )
            .into_response()
        }
        // Taken, and no result: the wait passed, or the task that hands it on ended.
        Asked::Unanswered => uncertain(
            "the writer of the secrets took the change, and its result did not come: the wait \
             passed, or the task that hands the change on ended. Whether it took is not known, and \
             it may still finish or not. The list shows what is in place",
        )
        .into_response(),
    }
}

/// How a change ended for the audit. A value that is in place and not synced can be lost by a crash,
/// so nobody knows its end yet.
fn change_ended(answered: &ChangeAnswer) -> Ended {
    match answered {
        Ok(ChangeDone { durable: true, .. }) => Ended::Done,
        Ok(ChangeDone { durable: false, .. }) | Err(ChangeFailed::Unknown | ChangeFailed::Lost) => {
            Ended::Unknown
        }
        Err(ChangeFailed::BadValue(_)) => Ended::Failed("bad-value"),
        Err(ChangeFailed::Refused(_)) => Ended::Failed("secret-refused"),
        Err(ChangeFailed::Unwritten) => Ended::Failed("unwritten"),
        Err(ChangeFailed::Stopping) => Ended::Failed("stopping"),
        Err(ChangeFailed::Expired) => Ended::Failed("expired"),
        Err(ChangeFailed::Pending(_)) => Ended::Failed("pkcs12-pending"),
        Err(ChangeFailed::Busy) => Ended::Failed("busy"),
        Err(ChangeFailed::LockMissing) => Ended::Failed("lock-missing"),
    }
}

/// The answer of the route for what the task answered.
fn answer_of(answered: ChangeAnswer) -> axum::response::Response {
    match answered {
        Ok(ChangeDone {
            reload,
            durable: true,
            bound,
            provider,
        }) => Json(SecretChanged::of(reload, bound, provider)).into_response(),
        Ok(ChangeDone {
            reload,
            durable: false,
            ..
        }) => uncertain(format!(
            "the change is in place and serves, and the sync after it failed, so a crash can \
             still lose it. Its reload: {}",
            reload.word()
        ))
        .into_response(),
        Err(ChangeFailed::BadValue(bad)) => bad_value(bad).into_response(),
        Err(ChangeFailed::Refused(refusal)) => Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret-refused",
            "A running source refused the value",
            format!("{refusal}, so nothing was written and the value of before stays"),
        )
        .into_response(),
        Err(ChangeFailed::Unwritten) => unwritten(
            "a step before the change took failed, so the value of before stands. The log of the \
             server names the step",
        )
        .into_response(),
        Err(ChangeFailed::Stopping) => unwritten(
            "the server is stopping, so this change did not start and the value of before stands",
        )
        .into_response(),
        Err(ChangeFailed::Expired) => unwritten(
            "the time of this change ended before the server made it, so nothing changed and the \
             value of before stands. Send it again",
        )
        .into_response(),
        Err(ChangeFailed::Unknown) => uncertain(
            "the server does not know whether the change took. The list shows the secret as not \
             readable, with the reason unsettled, until the next change reads the disk",
        )
        .into_response(),
        Err(ChangeFailed::Lost) => uncertain(
            "the writer of the secrets took the change and ended before it answered, so whether \
             the change took is not known. The list shows what is in place",
        )
        .into_response(),
        Err(ChangeFailed::Pending(words)) => pending(format!(
            "a staged password of a change of the PKCS #12 file waits for its settle, so the \
             password does not change alone: {words}. Read GET /api/node/secrets, and send the \
             change again once the stage is settled"
        ))
        .into_response(),
        Err(ChangeFailed::Busy) => lock_busy(),
        Err(ChangeFailed::LockMissing) => lock_missing().into_response(),
    }
}

/// A staged password waits for its settle.
pub(crate) fn pending(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "pkcs12-pending",
        "A change of the PKCS #12 file waits for its settle",
        detail,
    )
}

/// `prune.lock` stayed held for the whole wait, as by a backup that copies.
pub(crate) fn lock_busy() -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        "prune.lock stayed held for the wait, as by a backup that copies the state root. Nothing \
         was written. Try again when it ends",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// `prune.lock` is missing in a running server, which made it at its start.
pub(crate) fn lock_missing() -> Problem {
    unwritten(
        "prune.lock is missing from the state root, so nothing was written. The server made it at \
         its start and somebody removed it. Let a backup that runs finish, then restart the server, \
         which makes it again",
    )
}

pub(crate) fn nobody_answers() -> Problem {
    Problem::unavailable(
        "nothing answers the routes of the secrets, so there is nothing to read or change",
    )
}

fn no_such_secret() -> Problem {
    let names: Vec<&str> = NodeSecret::ALL.iter().map(|secret| secret.name()).collect();
    Problem::not_found(format!(
        "no secret of the node has this name. The names are: {}",
        names.join(", ")
    ))
}

pub(crate) fn not_json() -> Problem {
    Problem::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "wrong-content-type",
        "This route takes application/json",
        "send `content-type: application/json` with the body",
    )
}

/// The one answer of every body that does not read. It holds nothing of the body.
pub(crate) fn unreadable() -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "unreadable-body",
        "The body is not one this route can use",
        "the body is one JSON object with one member, `value`, whose value is the secret as a string",
    )
}

pub(crate) fn bad_value(bad: BadValue) -> Problem {
    match bad {
        BadValue::TooLong => Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "secret-too-long",
            "The value is too long for a secret",
            "a secret is at most 1024 bytes",
        ),
        BadValue::Empty | BadValue::Nul | BadValue::LineBreak => Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-secret",
            "That is not a value a secret can hold",
            format!("{bad}. A secret is 1 to 1024 bytes of UTF-8, with no NUL and no line break"),
        ),
        // Of a shared secret alone.
        BadValue::NotPrintable => Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-secret",
            "That is not a value a secret can hold",
            format!("{bad}. A shared secret is 1 to 1024 bytes of printable ASCII"),
        ),
    }
}

pub(crate) fn unwritten(detail: &str) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "secret-unwritten",
        "The secret was not changed",
        detail,
    )
}

pub(crate) fn uncertain(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "secret-uncertain",
        "The change of the secret is not certain",
        detail,
    )
}

/// A refusal because another change of a secret is running.
pub(crate) fn busy() -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        "another change of a secret is running. Try again in a second",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;
