//! The three routes of the TSIG keys: `GET` and `POST /api/tsig-keys`, and `DELETE
//! /api/tsig-keys/{name}`.
//!
//! On the socket, the kernel's word proves the caller of all three where no credential arrived:
//! root and the uid of the server can write `secrets/tsig/` on the disk already. A credential that
//! arrives decides, as on every door.
//!
//! The handlers write no file. A change travels over a channel to a task of the binary, which hands
//! it to the secret task, the one writer of `secrets/`, and answers on a oneshot, as the routes of
//! the secrets of the node do. The routes never call the command applier, so no command, audit row
//! or keyed answer exists for them.
//!
//! One answer holds a secret: the 201 of a `POST` whose secret the server made. Every copy of a
//! secret that this module makes is in a buffer that never grows and is wiped at its drop: the
//! body that the guard reads ([`crate::guard`]), the members that [`body::read`] decodes, the
//! octets that go to the task, the made secret that comes back ([`ShownSecret`]), and the body of
//! that one answer, which hyper gets as [`axum::body::Bytes::from_owner`] of a wiped buffer. No
//! problem, log line or `Debug` holds a secret.
//!
//! One change runs at a time. Its permit goes with the ask, and is dropped only after the task
//! answered it and the binary logged it, so a handler that gave up at its wait does not let a
//! second change in beside the first.

pub mod body;

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::Acting;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;
use dns_proto::Name;
use serde::Serialize;
use tadoru_core::{TsigAlgorithm, TsigFileFault, TsigKey, TsigKeyProblem};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use zeroize::Zeroizing;

use crate::guard::{Charge, Wiped};
use crate::problem::Problem;
use crate::routes::{TsigKeysReason, now_seconds};
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The end of the channel that the API holds. Every clone shares the one permit of a change.
#[derive(Debug, Clone)]
pub struct TsigControl {
    asks: mpsc::Sender<TsigAsk>,
    changing: Arc<Semaphore>,
    /// How long a handler waits for its answer.
    wait: Duration,
}

impl TsigControl {
    /// The API's end and the binary's end of a new channel.
    pub fn channel() -> (Self, mpsc::Receiver<TsigAsk>) {
        // Room for one change and one list. More lists wait for room, within their wait.
        let (asks, received) = mpsc::channel(2);
        let control = Self {
            asks,
            changing: Arc::new(Semaphore::new(1)),
            wait: WRITE_TIMEOUT,
        };
        (control, received)
    }

    /// The same, waiting `wait` for an answer, for the tests of a change that outlasts it.
    #[must_use]
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// Send `ask` and wait for its answer, both within the one wait of the control. An ask that the
    /// channel did not take never reached the task. An ask that it took and that got no reply may
    /// still run, or may not.
    async fn ask<T>(&self, ask: TsigAsk, answer: oneshot::Receiver<T>) -> Asked<T> {
        let deadline = tokio::time::Instant::now() + self.wait;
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
enum Asked<T> {
    Answered(T),
    /// Nothing reads the channel any more, as at a stop. The ask never reached the task.
    Closed,
    /// The room of the channel stayed full for the whole wait. The ask never reached the task.
    Full,
    /// The channel took the ask, and no reply came: the wait passed, or the reply was dropped.
    Unanswered,
}

/// One ask for the task of the binary that answers these routes.
#[derive(Debug)]
pub enum TsigAsk {
    /// What the key file holds now.
    List(oneshot::Sender<KeyList>),
    Change(KeyAsk),
}

/// An add or a remove of one key.
#[derive(Debug)]
pub struct KeyAsk {
    pub change: KeyChange,
    /// Who asked, as the log line names them: the identifier of the account, or `uid:N` for the
    /// kernel's word on the socket.
    pub actor: String,
    pub reply: oneshot::Sender<KeyAnswer>,
    /// Held until the change is answered and logged, and dropped then.
    pub permit: OwnedSemaphorePermit,
    /// The charge of the body that the secret is read from, held with it until the change is
    /// answered and logged. `None` for a remove, and where no guard charged the body.
    pub keep: Option<Arc<Charge>>,
}

/// What a change does.
#[derive(Debug)]
pub enum KeyChange {
    Add {
        name: Name<'static>,
        algorithm: TsigAlgorithm,
        secret: AddSecret,
    },
    Remove {
        name: Name<'static>,
    },
}

/// The secret of a key that a change adds.
pub enum AddSecret {
    /// The octets that the request gave, wiped at their drop.
    Given(Zeroizing<Vec<u8>>),
    /// None: the server makes one.
    Make,
}

impl std::fmt::Debug for AddSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Given(octets) => write!(formatter, "Given({} octets)", octets.len()),
            Self::Make => formatter.write_str("Make"),
        }
    }
}

/// A secret that the server made, as the base64 of RFC 4648 section 4 with its padding, for the one
/// answer that holds it. It prints as `<redacted>`, and is wiped at its drop. It has no `Display`
/// and no `Serialize`, so it goes into no text by accident.
pub struct ShownSecret(Zeroizing<String>);

impl ShownSecret {
    /// The secret in `text`, which this takes without a copy.
    #[must_use]
    pub fn new(text: Zeroizing<String>) -> Self {
        Self(text)
    }

    /// The base64 itself. Named so that each call says that a secret leaves the type.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ShownSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ShownSecret(<redacted>)")
    }
}

/// What a change answers.
pub type KeyAnswer = Result<KeyDone, KeyFailed>;

/// The change is in place.
#[derive(Debug)]
pub enum KeyDone {
    Added(AddedKey),
    /// `durable` is false where the sync after the rename failed.
    Removed {
        durable: bool,
    },
}

/// A key that a change added.
#[derive(Debug)]
pub struct AddedKey {
    /// In lower case.
    pub name: Name<'static>,
    pub algorithm: TsigAlgorithm,
    pub secret_octets: usize,
    pub made: bool,
    /// Seconds since the Unix epoch.
    pub created_at: u64,
    /// False where the sync after the rename failed, so a crash can still lose the key.
    pub durable: bool,
    /// The secret that the server made, for the one answer that holds it.
    pub secret: Option<ShownSecret>,
}

/// The change did not happen, or it is not known whether it did. Each holds a word, never an octet
/// of a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFailed {
    /// The name or the secret breaks a rule of a key.
    Key(TsigKeyProblem),
    /// The server makes no secret for this algorithm.
    Old(TsigAlgorithm),
    /// The file holds a key of that name, in some case.
    Exists,
    /// The file holds the most keys that it takes.
    Full,
    /// The file holds no key of that name.
    NotHeld,
    /// The key file does not read, so a write would replace keys that the server cannot see.
    Unreadable(TsigFileFault),
    /// A step before the commit failed, and the keys of before stand.
    Unwritten,
    /// Whether the change took is not known, and no key serves until the next change reads the
    /// disk again.
    Unknown,
    /// The writer took the change and ended before it answered, so whether the change took is
    /// not known.
    Lost,
    /// The server is stopping, and this change did not start.
    Stopping,
}

/// What the key file holds now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyList {
    /// The keys in the order of their names, or none where there is no file.
    Keys(Vec<KeyListing>),
    /// The file does not read, so the server holds no key.
    Unreadable(TsigFileFault),
}

/// One key, with no octet of its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyListing {
    /// In lower case.
    pub name: Name<'static>,
    pub algorithm: TsigAlgorithm,
    pub secret_octets: usize,
    pub made: bool,
    /// Seconds since the Unix epoch.
    pub created_at: u64,
}

/// The name of an algorithm, as RFC 8945 table 3 spells it. `hmac-sha1-96` is a name of this build
/// alone, for the truncation that section 6 asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub enum TsigAlgorithmName {
    #[serde(rename = "hmac-sha1")]
    HmacSha1,
    #[serde(rename = "hmac-sha1-96")]
    HmacSha1Trunc96,
    #[serde(rename = "hmac-sha224")]
    HmacSha224,
    #[serde(rename = "hmac-sha256")]
    HmacSha256,
    #[serde(rename = "hmac-sha256-128")]
    HmacSha256Trunc128,
    #[serde(rename = "hmac-sha384")]
    HmacSha384,
    #[serde(rename = "hmac-sha384-192")]
    HmacSha384Trunc192,
    #[serde(rename = "hmac-sha512")]
    HmacSha512,
    #[serde(rename = "hmac-sha512-256")]
    HmacSha512Trunc256,
}

impl From<TsigAlgorithm> for TsigAlgorithmName {
    fn from(algorithm: TsigAlgorithm) -> Self {
        match algorithm {
            TsigAlgorithm::HmacSha1 => Self::HmacSha1,
            TsigAlgorithm::HmacSha1Trunc96 => Self::HmacSha1Trunc96,
            TsigAlgorithm::HmacSha224 => Self::HmacSha224,
            TsigAlgorithm::HmacSha256 => Self::HmacSha256,
            TsigAlgorithm::HmacSha256Trunc128 => Self::HmacSha256Trunc128,
            TsigAlgorithm::HmacSha384 => Self::HmacSha384,
            TsigAlgorithm::HmacSha384Trunc192 => Self::HmacSha384Trunc192,
            TsigAlgorithm::HmacSha512 => Self::HmacSha512,
            TsigAlgorithm::HmacSha512Trunc256 => Self::HmacSha512Trunc256,
        }
    }
}

/// What `GET /api/tsig-keys` answers.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TsigKeyList {
    /// The keys, in the order of their names. Empty where the file does not read.
    pub keys: Vec<TsigKeyEntry>,
    /// Why the key file does not read, the word of `tsig_keys` in the health. `null` where it reads
    /// or where there is no file. Always there.
    #[schema(required = true)]
    pub fault: Option<TsigKeysReason>,
}

/// One key. No member holds its secret, and no route but the `POST` that made it returns one.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TsigKeyEntry {
    /// The name in lower case, in presentation form with its escapes and without its last dot.
    pub name: String,
    /// The algorithm of the key.
    pub algorithm: TsigAlgorithmName,
    /// The length of the secret, in octets.
    pub secret_octets: usize,
    /// Whether the server made the secret.
    pub made: bool,
    /// When the key was added, in Unix seconds.
    pub created_at: u64,
    /// Each setting of the revision in force that names the key. One revision answers the whole
    /// list.
    pub used_by: Vec<TsigKeyUse>,
    /// `true` where a zone that the account cannot view names the key too. Absent otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub hidden: bool,
}

/// One setting that names a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TsigKeyUse {
    /// The id of the zone whose `zone.toml` names the key. Absent for `server.toml`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub zone: Option<String>,
    /// The setting, as it is spelled in its file, such as `transfer.allow[0].key`.
    pub setting: String,
}

/// The body of `POST /api/tsig-keys`. The route reads it with a fixed reader of its own, which
/// decodes each member into a buffer that is wiped, so this type is for the document alone.
#[derive(Debug, utoipa::ToSchema)]
pub struct NewTsigKey {
    /// A domain name of at most 128 octets in wire format, not the root, with or without its last
    /// dot. Kept and compared in lower case.
    pub name: String,
    /// `hmac-sha256` where it is absent.
    #[schema(nullable = false)]
    pub algorithm: Option<TsigAlgorithmName>,
    /// The secret as the base64 of RFC 4648 section 4, with its padding: 16 to 512 octets.
    #[schema(nullable = false)]
    pub secret_base64: Option<String>,
    /// The secret as text, whose octets are its UTF-8: 16 to 512 octets, with no NUL and no line
    /// break. At most one of the two forms. With neither, the server makes the secret.
    #[schema(nullable = false)]
    pub secret_text: Option<String>,
}

/// What `POST /api/tsig-keys` answers.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TsigKeyAdded {
    /// The name in lower case, in presentation form with its escapes and without its last dot.
    pub name: String,
    /// The algorithm of the key.
    pub algorithm: TsigAlgorithmName,
    /// The length of the secret, in octets.
    pub secret_octets: usize,
    /// Whether the server made the secret.
    pub made: bool,
    /// When the key was added, in Unix seconds.
    pub created_at: u64,
    /// False where the key is in place and serves, and the sync after it failed, so a crash can
    /// still lose it. Read the list after a crash, and make the key again where it is gone.
    pub durable: bool,
    /// The secret that the server made, as base64. Present only where the server made it, in this
    /// answer alone: no later answer holds it.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "shown_secret"
    )]
    #[schema(value_type = Option<String>, nullable = false)]
    pub secret_base64: Option<ShownSecret>,
}

/// The one way a made secret goes into text: the member of the answer that holds it.
fn shown_secret<S: serde::Serializer>(
    secret: &Option<ShownSecret>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match secret {
        Some(secret) => serializer.serialize_some(secret.expose()),
        None => serializer.serialize_none(),
    }
}

/// What `DELETE /api/tsig-keys/{name}` answers.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TsigKeyRemoved {
    /// The name in lower case, in presentation form with its escapes and without its last dot.
    pub name: String,
    /// Always true: a key that is not gone answers a problem.
    pub removed: bool,
}

/// The answer of `409 tsig-key-in-use`: the members of a problem, and each setting that names the
/// key. Its own type, so the type of every other problem does not grow.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TsigKeyInUse {
    /// `/problems/tsig-key-in-use`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The refusal, in a few words.
    pub title: String,
    /// 409.
    pub status: u16,
    /// What to do, in words.
    pub detail: String,
    /// Each setting of the revision in force that names the key.
    pub used_by: Vec<TsigKeyUse>,
}

/// The room of the answer of a `POST`, which the largest answer fits: a name of 128 octets with
/// each octet escaped, then escaped again for JSON, the base64 of 64 octets, and the other members.
const ADDED_ROOM: usize = 2048;

/// The name in lower case, in presentation form with its escapes and without its last dot. The
/// escapes of the form are digits and backslashes, so folding its letters folds the name.
fn presented(name: &Name<'_>) -> String {
    let mut text = name.to_string().to_ascii_lowercase();
    if text.len() > 1 {
        text.pop();
    }
    text
}

/// Each setting of `uses`, one revision, that names the key `name`.
fn uses_of(uses: &config::tsig_uses::KeyUses, name: &Name<'_>) -> Vec<TsigKeyUse> {
    uses.of_key(name)
        .iter()
        .map(|place| TsigKeyUse {
            zone: place.zone.as_ref().map(|zone| zone.as_str().to_owned()),
            setting: place.setting.clone(),
        })
        .collect()
}

#[cfg(test)]
thread_local! {
    /// A test's step after each row of the list, which can land a revision between two rows. On
    /// the thread of the test alone, so no other test meets it.
    pub(crate) static AFTER_ROW: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The TSIG keys of the server, with no secret.
#[utoipa::path(
    get,
    path = "/api/tsig-keys",
    tag = "configuration",
    responses(
        (status = 200, body = TsigKeyList, description = "Every key, with no secret, and the settings of one revision in force that name each", example = json!({"keys": [{"name": "xfr.example.com", "algorithm": "hmac-sha256", "secret_octets": 32, "made": true, "created_at": 1796032800, "used_by": []}], "fault": null})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`unavailable`: nothing answers the routes of the keys, the server is stopping, or the list did not come within its wait"),
    ),
)]
pub(crate) async fn read_tsig_keys(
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
    let caller = match read {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(control) = state.tsig_control.clone() else {
        return nobody_answers().into_response();
    };
    let (reply, answer) = oneshot::channel();
    let listed = match control.ask(TsigAsk::List(reply), answer).await {
        Asked::Answered(listed) => listed,
        Asked::Closed => {
            return Problem::unavailable(
                "the server is stopping, so nothing answers the list of the TSIG keys",
            )
            .into_response();
        }
        Asked::Full => {
            return Problem::unavailable(
                "the writer of the TSIG keys was busy for the whole wait, so the list did not \
                 come. Ask again",
            )
            .into_response();
        }
        Asked::Unanswered => {
            return Problem::unavailable("the list of the TSIG keys did not come in time")
                .into_response();
        }
    };
    let list = match listed {
        KeyList::Keys(keys) => {
            // One snapshot and one walk of its rules for the whole list, so no list mixes two
            // revisions.
            let snapshot = state.live.snapshot();
            let uses = config::tsig_uses::KeyUses::of(&snapshot);
            // A setting of `server.toml` belongs to the resolver, and one of a zone to the zone.
            let sees = |of: &TsigKeyUse| match of.zone.as_deref().map(zone::ZoneId::new) {
                Some(Ok(id)) => caller.sees(&snapshot, &id),
                Some(Err(_)) => caller.views_every_zone(),
                None => caller.covers(Needs::view(Section::Resolver)),
            };
            TsigKeyList {
                keys: keys
                    .into_iter()
                    .map(|key| {
                        let mut used_by = uses_of(&uses, &key.name);
                        let all = used_by.len();
                        used_by.retain(sees);
                        let row = TsigKeyEntry {
                            hidden: used_by.len() < all,
                            used_by,
                            name: presented(&key.name),
                            algorithm: key.algorithm.into(),
                            secret_octets: key.secret_octets,
                            made: key.made,
                            created_at: key.created_at,
                        };
                        #[cfg(test)]
                        AFTER_ROW.with_borrow_mut(|step| {
                            if let Some(step) = step.as_mut() {
                                step();
                            }
                        });
                        row
                    })
                    .collect(),
                fault: None,
            }
        }
        KeyList::Unreadable(fault) => TsigKeyList {
            keys: Vec::new(),
            fault: Some(fault.into()),
        },
    };
    Json(list).into_response()
}

/// Add a TSIG key. With no secret in the body, the server makes one, and this answer alone holds
/// it. The route reads no `Idempotency-Key`: a retry of a key that is in place gets `409
/// tsig-key-exists`, with no secret.
#[utoipa::path(
    post,
    path = "/api/tsig-keys",
    tag = "configuration",
    request_body(content = NewTsigKey, description = "`name`, and optionally `algorithm` and one form of the secret. No other member", example = json!({"name": "xfr.example.com", "algorithm": "hmac-sha256"})),
    responses(
        (status = 201, body = TsigKeyAdded, description = "The key is in place. `secret_base64` is there only where the server made the secret, and no later answer holds it", example = json!({"name": "xfr.example.com", "algorithm": "hmac-sha256", "secret_octets": 32, "made": true, "created_at": 1796032800, "durable": true, "secret_base64": "<the secret, this answer alone>"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`unreadable-body`: the body is not one JSON object of the four string members alone, each at most once, with `name`. The problem holds nothing of the body"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "`forbidden`: a caller who is not an admin"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "`tsig-key-exists`: a key of this name is in place, in any case"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`tsig-key-name`, `tsig-algorithm`, `tsig-secret` or `tsig-keys-full`, with `setting` where a member caused it. A problem names the rule, never the value"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another change of a TSIG key is running. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`tsig-keys-unreadable`: the key file does not read. `tsig-keys-unwritten`: the keys of before stand. `tsig-keys-uncertain`: whether the key is in place is not known. `unavailable`: nothing answers the routes of the keys"),
    ),
)]
pub(crate) async fn add_tsig_key(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    // Read after the credential is checked, so a stranger learns about their rights first.
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    let by = match changer(&state, &headers, local, client).await {
        Ok(by) => by,
        Err(problem) => return problem.into_response(),
    };
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return not_json().into_response();
    }
    let read = body::read(&body);
    // The last handle of the wiped buffer of the guard, which is wiped as it drops.
    drop(body);
    let Ok(read) = read else {
        return unreadable().into_response();
    };
    let (name, algorithm, secret, form) = match judged(read) {
        Ok(judged) => judged,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    let change = KeyChange::Add {
        name,
        algorithm,
        secret,
    };
    match sent(&state, by, change, keep, Some(form)).await {
        Ok(Ok(KeyDone::Added(added))) => added_answer(added),
        Ok(Ok(KeyDone::Removed { .. })) => {
            uncertain("the writer answered a change that was not asked for").into_response()
        }
        Ok(Err(failed)) => failure(failed, Some(form)).into_response(),
        Err(answer) => answer,
    }
}

/// Remove a TSIG key, by its name in any case. A key that the revision in force names is refused.
#[utoipa::path(
    delete,
    path = "/api/tsig-keys/{name}",
    tag = "configuration",
    params(("name" = String, Path, description = "The name of the key, percent-encoded where it needs it, with or without its last dot, in any case")),
    responses(
        (status = 200, body = TsigKeyRemoved, description = "The key is gone, and durable", example = json!({"name": "xfr.example.com", "removed": true})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "`forbidden`: a caller who is not an admin"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "`tsig-key-unknown`: no key has this name, or the path cannot be the name of a key"),
        (status = 409, body = TsigKeyInUse, content_type = "application/problem+json", description = "`tsig-key-in-use`: the revision in force names the key, at each setting of `used_by`, whether the server holds a key of the name or not"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another change of a TSIG key is running. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`tsig-keys-unreadable`: the key file does not read. `tsig-keys-unwritten`: the keys of before stand. `tsig-keys-uncertain`: the key is gone and a crash can still bring it back, or whether it is gone is not known. `unavailable`: nothing answers the routes of the keys"),
    ),
)]
pub(crate) async fn remove_tsig_key(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let by = match changer(&state, &headers, local, client).await {
        Ok(by) => by,
        Err(problem) => return problem.into_response(),
    };
    // A name that cannot be the name of a key names no key, so the answer is that no key has it.
    // A path that does not decode to UTF-8 is one of them, checked after the caller.
    let Ok(Path(name)) = path else {
        return unknown().into_response();
    };
    let Some(name) = Name::from_text(&name)
        .filter(|name| !name.is_root() && name.wire_len() <= TsigKey::NAME_MAX)
    else {
        return unknown().into_response();
    };
    // The first of the two reads of a remove against a revision. The second is in the task of the
    // change, after the set is published without the key, and the warnings of each revision read
    // the set after its store. Each `ArcSwap` keeps one order of its loads and stores under its
    // default strategy, so of a revision and a remove that cross, one read sees the other.
    let used_by = uses_of(
        &config::tsig_uses::KeyUses::of(&state.live.snapshot()),
        &name,
    );
    if !used_by.is_empty() {
        return in_use(used_by);
    }
    let shown = presented(&name);
    match sent(&state, by, KeyChange::Remove { name }, None, None).await {
        Ok(Ok(KeyDone::Removed { durable: true })) => Json(TsigKeyRemoved {
            name: shown,
            removed: true,
        })
        .into_response(),
        Ok(Ok(KeyDone::Removed { durable: false })) => uncertain(
            "the key is gone and no request meets it, and the sync after the change failed, so a \
             crash can still bring it back. Read the list after a crash",
        )
        .into_response(),
        Ok(Ok(KeyDone::Added(_))) => {
            uncertain("the writer answered a change that was not asked for").into_response()
        }
        Ok(Err(failed)) => failure(failed, None).into_response(),
        Err(answer) => answer,
    }
}

/// Which form of the secret the request gave, for the `setting` of a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Base64,
    Text,
    Made,
}

/// The name, the algorithm and the secret of a body that reads, by the rules of a key, or the
/// refusal of the first rule that it breaks.
fn judged(read: body::Body) -> Result<(Name<'static>, TsigAlgorithm, AddSecret, Form), Problem> {
    let body::Body {
        name,
        algorithm,
        secret_base64,
        secret_text,
    } = read;
    let name = Name::from_text(&name).ok_or_else(|| {
        bad_name("the name is not a domain name. Write it as labels joined by dots")
    })?;
    if name.is_root() {
        return Err(bad_name("a key name cannot be the root"));
    }
    if name.wire_len() > TsigKey::NAME_MAX {
        return Err(bad_name(format!(
            "a key name takes at most {} octets in wire format, and this one has {}",
            TsigKey::NAME_MAX,
            name.wire_len()
        )));
    }
    let algorithm = match algorithm {
        None => TsigAlgorithm::DEFAULT,
        Some(text) => TsigAlgorithm::from_name(&text).ok_or_else(|| {
            let names: Vec<&str> = TsigAlgorithm::ALL
                .iter()
                .map(|known| known.name())
                .collect();
            bad_algorithm(format!(
                "this build carries no such algorithm. It carries: {}",
                names.join(", ")
            ))
        })?,
    };
    let (secret, form) = match (secret_base64, secret_text) {
        (Some(_), Some(_)) => {
            return Err(bad_secret(
                Form::Text,
                "a body takes one form of the secret at most: `secret_base64` or `secret_text`",
            ));
        }
        (Some(base64), None) => (decoded(&base64)?, Form::Base64),
        (None, Some(text)) => (octets_of(text)?, Form::Text),
        (None, None) => {
            if matches!(
                algorithm,
                TsigAlgorithm::HmacSha1 | TsigAlgorithm::HmacSha1Trunc96
            ) {
                return Err(made_for_old(algorithm));
            }
            (AddSecret::Make, Form::Made)
        }
    };
    if let AddSecret::Given(octets) = &secret {
        length_rule(octets.len(), form)?;
    }
    Ok((name, algorithm, secret, form))
}

/// The octets of `text` in base64, decoded into a buffer of their bound that never grows.
fn decoded(text: &str) -> Result<AddSecret, Problem> {
    use base64::Engine as _;
    // The room is the most octets that the rule takes, and three more, which the decoder asks for.
    // A text longer than that of 513 octets holds a secret past the rule, whatever its octets.
    let room = TsigKey::SECRET_MAX + 3;
    if text.len() > base64::encoded_len(TsigKey::SECRET_MAX + 1, true).unwrap_or(0) {
        return Err(bad_secret(
            Form::Base64,
            format!(
                "a secret takes at most {} octets, and this one has more",
                TsigKey::SECRET_MAX
            ),
        ));
    }
    let mut octets = Zeroizing::new(vec![0u8; room]);
    let written = base64::engine::general_purpose::STANDARD
        .decode_slice(text.as_bytes(), &mut octets[..])
        .map_err(|_| {
            bad_secret(
                Form::Base64,
                "the secret is not base64 of RFC 4648 section 4 with its padding",
            )
        })?;
    octets.truncate(written);
    Ok(AddSecret::Given(octets))
}

/// The octets of a secret given as text: its UTF-8, moved with no copy.
fn octets_of(mut text: Zeroizing<String>) -> Result<AddSecret, Problem> {
    if text.contains('\0') {
        return Err(bad_secret(Form::Text, "the secret holds a NUL"));
    }
    if text.contains(['\n', '\r']) {
        return Err(bad_secret(Form::Text, "the secret holds a line break"));
    }
    Ok(AddSecret::Given(Zeroizing::new(
        std::mem::take(&mut *text).into_bytes(),
    )))
}

/// The rule of the length of a given secret.
fn length_rule(octets: usize, form: Form) -> Result<(), Problem> {
    if octets < TsigKey::SECRET_MIN {
        return Err(bad_secret(
            form,
            format!(
                "a secret takes at least {} octets, and this one has {octets}",
                TsigKey::SECRET_MIN
            ),
        ));
    }
    if octets > TsigKey::SECRET_MAX {
        return Err(bad_secret(
            form,
            format!(
                "a secret takes at most {} octets, and this one has {octets}",
                TsigKey::SECRET_MAX
            ),
        ));
    }
    Ok(())
}

/// Who asks for a change, as the line of the change names them: the kernel's word on the socket
/// where no credential arrived, and otherwise a credential of an admin, with the forgery token of
/// a session. The guard checks the same first, and this holds the handler to it on its own.
async fn changer(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> Result<Acting, Problem> {
    if let Some(local) = local.0
        && !auth::presented(crate::Door::Socket, headers)
    {
        auth::kernel_for_admin(client)?;
        return Ok(Acting::socket(local.actor()));
    }
    let caller = auth::writer(state, headers, client, Needs::Admin, now_seconds).await?;
    Ok(caller.acting)
}

/// Send one change, and give what the task answered, or the problem of an ask that got no answer.
/// `form` is the form of the secret of an add, and `None` for a remove.
async fn sent(
    state: &ApiState,
    by: Acting,
    change: KeyChange,
    keep: Option<Arc<Charge>>,
    form: Option<Form>,
) -> Result<KeyAnswer, axum::response::Response> {
    let Some(control) = state.tsig_control.clone() else {
        return Err(nobody_answers().into_response());
    };
    let Ok(permit) = Arc::clone(&control.changing).try_acquire_owned() else {
        return Err(busy());
    };
    let what = match &change {
        KeyChange::Add { name, .. } => What::AddKey(presented(name)),
        KeyChange::Remove { name } => What::RemoveKey(presented(name)),
    };
    let begun = acts::begin(state, &by, what)
        .await
        .map_err(axum::response::IntoResponse::into_response)?;
    let (reply, answer, untaken) = begun.relay(change_ended);
    let ask = TsigAsk::Change(KeyAsk {
        change,
        actor: by.id().to_owned(),
        reply,
        permit,
        keep,
    });
    match control.ask(ask, answer).await {
        Asked::Answered(answered) => Ok(answered),
        // Nothing took the change, and its permit went back with it.
        Asked::Closed => {
            untaken.because("not-taken");
            Err(unwritten(
                "the change did not reach the writer of the TSIG keys, so the keys of before \
                 stand. The server is stopping",
            )
            .into_response())
        }
        Asked::Full => {
            untaken.because("not-taken");
            Err(unwritten(
                "the change did not reach the writer of the TSIG keys, which was busy for the \
                 whole wait, so the keys of before stand. Send it again",
            )
            .into_response())
        }
        // Taken, and no result: the wait passed, or the task that hands it on ended.
        Asked::Unanswered => Err(uncertain(&with_made(
            "the writer of the TSIG keys took the change, and its result did not come: the wait \
             passed, or the task that hands the change on ended. Whether it took is not known, and \
             it may still finish or not. The list shows what is in place",
            form,
        ))
        .into_response()),
    }
}

/// How a change ended for the audit. A key that is in place, or gone, and not synced can come back
/// or be lost by a crash, so nobody knows its end yet.
fn change_ended(answered: &KeyAnswer) -> Ended {
    match answered {
        Ok(KeyDone::Added(AddedKey { durable: true, .. }) | KeyDone::Removed { durable: true }) => {
            Ended::Done
        }
        Ok(_) | Err(KeyFailed::Unknown | KeyFailed::Lost) => Ended::Unknown,
        Err(KeyFailed::Key(_)) => Ended::Failed("bad-key"),
        Err(KeyFailed::Old(_)) => Ended::Failed("tsig-algorithm"),
        Err(KeyFailed::Exists) => Ended::Failed("tsig-key-exists"),
        Err(KeyFailed::Full) => Ended::Failed("tsig-keys-full"),
        Err(KeyFailed::NotHeld) => Ended::Failed("tsig-key-unknown"),
        Err(KeyFailed::Unreadable(_)) => Ended::Failed("tsig-keys-unreadable"),
        Err(KeyFailed::Unwritten) => Ended::Failed("tsig-keys-unwritten"),
        Err(KeyFailed::Stopping) => Ended::Failed("stopping"),
    }
}

/// The 201 of a key that is in place, rendered into a wiped buffer that never grows. hyper gets it
/// as the owner of the body, so the buffer is wiped when hyper drops the last handle of it.
fn added_answer(added: AddedKey) -> axum::response::Response {
    let AddedKey {
        name,
        algorithm,
        secret_octets,
        made,
        created_at,
        durable,
        secret,
    } = added;
    let answer = TsigKeyAdded {
        name: presented(&name),
        algorithm: algorithm.into(),
        secret_octets,
        made,
        created_at,
        durable,
        secret_base64: secret,
    };
    let mut buffer = Zeroizing::new(Vec::with_capacity(ADDED_ROOM));
    let reserved = buffer.capacity();
    let rendered = serde_json::to_writer(&mut *buffer, &answer);
    drop(answer);
    if rendered.is_err() || buffer.capacity() != reserved {
        // Serializing strings and numbers cannot fail, and the room holds the largest answer. A
        // buffer that grew left a copy behind, which a test holds to never.
        return Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Internal error",
            "the answer of the key did not fit its room. The key is in place: read the list, and \
             remove it and make it again where its secret matters",
        )
        .into_response();
    }
    let mut response = (
        StatusCode::CREATED,
        axum::body::Body::from(axum::body::Bytes::from_owner(Wiped(buffer))),
    )
        .into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// The answer of a refusal or a failure of the task. `form` is the form of the secret of an add.
fn failure(failed: KeyFailed, form: Option<Form>) -> Problem {
    match failed {
        KeyFailed::Key(problem @ (TsigKeyProblem::Root | TsigKeyProblem::NameTooLong { .. })) => {
            bad_name(problem.to_string())
        }
        KeyFailed::Key(
            problem
            @ (TsigKeyProblem::SecretTooShort { .. } | TsigKeyProblem::SecretTooLong { .. }),
        ) => bad_secret(form.unwrap_or(Form::Made), problem.to_string()),
        KeyFailed::Old(algorithm) => made_for_old(algorithm),
        KeyFailed::Exists => {
            let mut problem = Problem::new(
                StatusCode::CONFLICT,
                "tsig-key-exists",
                "A key of this name is in place",
                "a key of this name is in place, in some case. Remove it first to replace it. A \
                 retry of a creation whose answer was lost gets this too, and its made secret is \
                 lost: remove the key, and make it again",
            );
            problem.setting = Some(String::from("name"));
            problem
        }
        KeyFailed::Full => Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tsig-keys-full",
            "The server holds the most TSIG keys that it takes",
            format!(
                "the server holds {} keys, the most it takes. Remove one first",
                tadoru_core::TsigKeys::MAX
            ),
        ),
        KeyFailed::NotHeld => unknown(),
        KeyFailed::Unreadable(fault) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "tsig-keys-unreadable",
            "The TSIG key file does not read",
            format!(
                "the key file does not read ({}): {fault}. A change would replace keys that the \
                 server cannot see, so nothing changed. Fix the file, and the next change reads it \
                 again",
                fault.word()
            ),
        ),
        KeyFailed::Unwritten => unwritten(
            "a step before the change took failed, so the keys of before stand. The log of the \
             server names the step",
        ),
        KeyFailed::Stopping => unwritten(
            "the server is stopping, so this change did not start and the keys of before stand",
        ),
        KeyFailed::Unknown => uncertain(&with_made(
            "the server does not know whether the change took. Until the next change reads the \
             disk again, the server holds no key, and the list says `unsettled`",
            form,
        )),
        KeyFailed::Lost => uncertain(&with_made(
            "the writer of the TSIG keys took the change and ended before it answered, so whether \
             the change took is not known. The list shows what is in place",
            form,
        )),
    }
}

/// `detail`, and for an add whose secret the server made, that the secret is lost.
fn with_made(detail: &str, form: Option<Form>) -> String {
    match form {
        Some(Form::Made) => format!(
            "{detail}. A secret that the server made for this change is lost: remove the key, and \
             make it again"
        ),
        Some(Form::Base64 | Form::Text) | None => detail.to_owned(),
    }
}

fn nobody_answers() -> Problem {
    Problem::unavailable(
        "nothing answers the routes of the TSIG keys, so there is nothing to read or change",
    )
}

fn unknown() -> Problem {
    Problem::new(
        StatusCode::NOT_FOUND,
        "tsig-key-unknown",
        "No TSIG key has this name",
        "no key has this name, in any case. The list names each key",
    )
}

fn in_use(used_by: Vec<TsigKeyUse>) -> axum::response::Response {
    let problem = Problem::new(
        StatusCode::CONFLICT,
        "tsig-key-in-use",
        "The revision in force names this key",
        "the revision in force names this key. Take the key out of each setting of `used_by` \
         first",
    );
    let Problem {
        kind,
        title,
        status,
        detail,
        ..
    } = problem;
    (
        StatusCode::CONFLICT,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(TsigKeyInUse {
            kind,
            title,
            status,
            detail,
            used_by,
        }),
    )
        .into_response()
}

fn not_json() -> Problem {
    Problem::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "wrong-content-type",
        "This route takes application/json",
        "send `content-type: application/json` with the body",
    )
}

/// The one answer of every body that does not read. It holds nothing of the body.
fn unreadable() -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "unreadable-body",
        "The body is not one this route can use",
        "the body is one JSON object with the string members `name`, and optionally `algorithm` \
         and one of `secret_base64` and `secret_text`, each once, and no other member",
    )
}

fn at(mut problem: Problem, setting: &str) -> Problem {
    problem.setting = Some(setting.to_owned());
    problem
}

fn bad_name(detail: impl Into<String>) -> Problem {
    at(
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tsig-key-name",
            "That is not a name a TSIG key can have",
            detail,
        ),
        "name",
    )
}

fn bad_algorithm(detail: impl Into<String>) -> Problem {
    at(
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tsig-algorithm",
            "That is not an algorithm a TSIG key can have here",
            detail,
        ),
        "algorithm",
    )
}

fn made_for_old(algorithm: TsigAlgorithm) -> Problem {
    bad_algorithm(format!(
        "the server makes no secret for {}, which exists for an old peer. Give the secret of that \
         peer in `secret_base64` or `secret_text`",
        algorithm.name()
    ))
}

fn bad_secret(form: Form, detail: impl Into<String>) -> Problem {
    let setting = match form {
        Form::Base64 => "secret_base64",
        Form::Text | Form::Made => "secret_text",
    };
    let problem = Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "tsig-secret",
        "That is not a secret a TSIG key can have",
        detail,
    );
    match form {
        Form::Made => problem,
        Form::Base64 | Form::Text => at(problem, setting),
    }
}

fn unwritten(detail: &str) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "tsig-keys-unwritten",
        "The TSIG keys were not changed",
        detail,
    )
}

fn uncertain(detail: &str) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "tsig-keys-uncertain",
        "The change of the TSIG keys is not certain",
        detail,
    )
}

/// A refusal because another change of a TSIG key is running.
fn busy() -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        "another change of a TSIG key is running. Try again in a second",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
