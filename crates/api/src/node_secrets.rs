//! The routes of the secrets of the node, `/api/node/secrets` (`11-console-parity/07-web-service.md`,
//! "The secrets of a node", ADR-343 points 6 to 9). [`body`] reads the body of a write. Here are the
//! channel to the task of the binary that hands a change to the secret task, the asks and the
//! answers in words, and the schemas of the answers of the routes, which task 8c adds.

pub mod body;

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tadoru_core::{BadValue, NodeSecret, Refusal, Reload, ReloadFailure, Secret, SecretFault};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::WRITE_TIMEOUT;
use crate::routes::{SecretHealthReason, SecretName};

/// The end of the channel that the API holds. Every clone shares the one permit of a change.
#[derive(Debug, Clone)]
#[expect(
    dead_code,
    reason = "task 8c of 07-web-service.md reads the channel from the routes"
)]
pub struct SecretControl {
    asks: mpsc::Sender<SecretAsk>,
    changing: Arc<Semaphore>,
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

    /// Send `ask` and wait for its answer, both within the one wait of the control (reviews
    /// SR-C-001, SR-A-001 and SR-K-002). An ask that the channel did not take was not sent, because
    /// the task is gone, as at a stop, or because its room stayed full for the whole wait. Either
    /// way the ask and its permit are dropped, and nothing of it ran. An ask that the channel took
    /// and that got no reply is not answered: the wait passed, or the task dropped the reply, and
    /// the task may still run it or may not.
    #[expect(
        dead_code,
        reason = "task 8c of 07-web-service.md reads the channel from the routes"
    )]
    async fn ask<T>(&self, ask: SecretAsk, answer: oneshot::Receiver<T>) -> Asked<T> {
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
#[expect(
    dead_code,
    reason = "task 8c of 07-web-service.md reads the channel from the routes"
)]
enum Asked<T> {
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
    Change(ChangeAsk),
}

/// A write or a clear of one secret.
#[derive(Debug)]
pub struct ChangeAsk {
    pub secret: NodeSecret,
    pub change: SecretChange,
    /// Who asked, as the log line names them: the identifier of the account.
    pub actor: String,
    pub reply: oneshot::Sender<ChangeAnswer>,
    /// Held until the change is answered and logged, and dropped then.
    pub permit: OwnedSemaphorePermit,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeDone {
    /// What the reload after the commit did.
    pub reload: Reload,
    /// Whether the sync after the commit passed. Where it failed, a crash can still lose the change.
    pub durable: bool,
}

/// The change did not happen, or it is not known whether it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeFailed {
    BadValue(BadValue),
    /// A source of the running revision did not take the value, and nothing was written.
    Refused(Refusal),
    /// A step before the commit failed, and the value of before stands.
    Unwritten,
    /// Whether the change took is not known.
    Unknown,
    /// The server is stopping, and this change did not start.
    Stopping,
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
    /// `changed_at` is the time of the last change of the file, in Unix seconds.
    Set {
        changed_at: Option<i64>,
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
    pub changed_at: Option<i64>,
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
    /// A route reads this secret, and its next request takes it.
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
            Reload::Failed(ReloadFailure::Moved) => {
                (SecretReload::Failed, Some(SecretReloadReason::Moved))
            }
            Reload::NextRequest => (SecretReload::NextRequest, None),
            Reload::None => (SecretReload::None, None),
        };
        Self { reload, reason }
    }
}
