//! How the command of an upload stands: the look for a repeat, the submit and the record of a
//! refusal, each as one typed outcome.
//!
//! The answer of an upload is `ListUploaded`, with `repeat: true` for a keyed repeat and
//! `unchanged: true` for the same text with no key. A repeat can come from the look before the
//! work, and also from the submit or the record of a refusal, where an earlier try of the key
//! landed in between. So each of the three gives a [`Landed`], and the route builds its answer from
//! that alone. A revision that moved between the read and the command is the
//! `409` of the upload, and the route never reads again to write over it.

use std::sync::Arc;

use config::{Applied, Command, CommandError, ConfigManager};

use crate::problem::Problem;

/// Which route a command of a list file, or of the entries, is: the upload, the delete, or the
/// import. It picks the words of an answer, so a delete never says "upload". The upload's words are
/// as they were.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// `PUT /api/blocking/sources/{id}/list`.
    Upload,
    /// `DELETE /api/blocking/sources/{id}/list`.
    Delete,
    /// `POST /api/blocking/import` (`crate::list_import`).
    Import,
}

impl Act {
    /// What the words call the request.
    pub fn noun(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Delete => "delete",
            Self::Import => "import",
        }
    }

    /// The title of a task of the request that did not end.
    fn unfinished(self) -> &'static str {
        match self {
            Self::Upload => "The upload did not finish",
            Self::Delete => "The delete did not finish",
            Self::Import => "The import did not finish",
        }
    }
}

/// How the command of an upload stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landed {
    /// This request made the revision.
    Applied(Applied),
    /// An earlier try of the key made it, whatever runs now and whatever `If-Match` says.
    Repeat(Repeated),
    /// The request has no key, and the applier found under its lock that the batch writes what
    /// runs in the base, in a generation that verifies.
    Unchanged(NoChange),
}

/// The first answer of a key, as the ledger gives it. Only this module makes one, from an answer
/// of the ledger, so a route cannot make a repeat out of a revision it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repeated {
    first: Applied,
}

impl Repeated {
    /// The revision and the command of the first try.
    pub fn first(&self) -> &Applied {
        &self.first
    }
}

/// A batch that writes what runs, as the applier decided under its lock. Only [`applied`] makes
/// one, from that answer, so a route cannot answer `unchanged` from its snapshot alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoChange {
    revision: u64,
}

impl NoChange {
    /// The revision that runs, which is the base of the request.
    pub fn revision(&self) -> tadoru_core::Revision {
        tadoru_core::Revision::new(self.revision)
    }
}

/// How the route sent the command, which says what an answer of [`CommandError::AlreadyApplied`]
/// means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// With an `Idempotency-Key`, by [`ConfigManager::submit_on`] with no test of a change: only
    /// the ledger answers `AlreadyApplied`, for an earlier try of the key.
    Keyed,
    /// With none, by [`ConfigManager::submit_without_key`] against the base: the ledger, or the
    /// test that the batch writes what runs.
    Unkeyed,
}

/// The first answer of command `keyed`, where the request has a key and the ledger holds a command
/// of it that settled: [`Landed::Repeat`], or the answer of a refusal recorded under the key
/// (`409 already-refused`). `None` where the request has no key, or the ledger holds no such
/// command, or one that has not settled, which the applier decides under its lock.
///
/// The read waits for the ledger until `deadline` at most, and a deadline that passed reads
/// nothing. Either is `503 ledger-unread`: an earlier try may have landed, so the same key again
/// reads the ledger again.
///
/// `tell` gives the answer of an error, in the words that the caller of the request can read.
pub async fn repeat(
    config: &Arc<ConfigManager>,
    keyed: Option<Command>,
    deadline: tokio::time::Instant,
    act: Act,
    tell: impl Fn(&CommandError) -> Problem,
) -> Option<Result<Landed, Problem>> {
    let command = keyed?;
    if tokio::time::Instant::now() >= deadline {
        return Some(Err(crate::routes::ledger_unread()));
    }
    let config = Arc::clone(config);
    let read = tokio::task::spawn_blocking(move || config.early().repeat_of(&command));
    match tokio::time::timeout_at(deadline, read).await {
        Err(_) => Some(Err(crate::routes::ledger_unread())),
        Ok(Ok(Ok(None))) => None,
        // Not settled: the lock of the applier decides it, and a request that waits behind it gets
        // its final answer there.
        Ok(Ok(Ok(Some(CommandError::Unfinished { .. })))) => None,
        Ok(Ok(Ok(Some(CommandError::AlreadyApplied(first))))) => {
            Some(Ok(Landed::Repeat(Repeated { first })))
        }
        Ok(Ok(Ok(Some(error)))) | Ok(Ok(Err(error))) => Some(Err(tell(&error))),
        Ok(Err(error)) => Some(Err(unjoined(&error, "the read of the ledger", act))),
    }
}

/// The `500` of a blocking thread of the upload before the write that did not end, where `what`
/// names its work: the task id and what became of it, and never the `JoinError` itself, whose text
/// holds the payload of a panic, which can carry any text, a secret included, into an answer or a
/// log. Nothing was submitted, so the request is safe to send again.
pub fn unjoined(error: &tokio::task::JoinError, what: &str, act: Act) -> Problem {
    let became = match error.is_cancelled() {
        true => "was cancelled",
        false => "panicked",
    };
    Problem::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        act.unfinished(),
        format!("{what} did not end: task {} {became}", error.id()),
    )
}

/// The `500` of the thread of the write of command `name`, or of the record of its refusal, that
/// did not end. The write path can have recorded or applied it before the thread ended, so the
/// answer names the command in `command` and in its words, and says that its outcome is not known,
/// as `still-writing` does. The `JoinError` itself is never formatted.
pub fn unsettled(error: &tokio::task::JoinError, what: &str, name: &str, act: Act) -> Problem {
    let became = match error.is_cancelled() {
        true => "was cancelled",
        false => "panicked",
    };
    Problem {
        command: Some(Box::from(name)),
        ..Problem::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            act.unfinished(),
            format!(
                "{what} did not end: task {} {became}. It is command {name}, and its outcome is \
                 not known. Send it again with the same Idempotency-Key to get its outcome, or \
                 read /api/revisions and look for that identifier",
                error.id()
            ),
        )
    }
}

/// The `503 still-writing` of command `name`, whose write, or whose record of a refusal, had not
/// settled by the deadline: the `503 still-writing` that every write route gives, here with
/// `command` set, as [`unsettled`] sets it. Only the list routes call it.
pub fn still_writing(name: &str) -> Problem {
    Problem {
        command: Some(Box::from(name)),
        ..crate::routes::still_writing(name)
    }
}

/// What the submit of the batch of an upload against revision `base` came to, sent as `sent`.
pub fn applied(
    sent: Sent,
    result: Result<Applied, CommandError>,
    base: u64,
    act: Act,
    tell: impl Fn(&CommandError) -> Problem,
) -> Result<Landed, Problem> {
    match (sent, result) {
        (_, Ok(applied)) => Ok(Landed::Applied(applied)),
        (Sent::Keyed, Err(CommandError::AlreadyApplied(first))) => {
            Ok(Landed::Repeat(Repeated { first }))
        }
        // With no key, the test that the batch writes what runs answers the base itself, under the
        // lock and after the check of its generation. The ledger is read before the base, so an
        // answer of another revision is an equal request against the same base that landed first,
        // and other changes can have landed after it: the base moved.
        (Sent::Unkeyed, Err(CommandError::AlreadyApplied(running))) if running.revision == base => {
            Ok(Landed::Unchanged(NoChange { revision: base }))
        }
        (Sent::Unkeyed, Err(CommandError::AlreadyApplied(_))) => Err(moved(base, act)),
        (_, Err(CommandError::Moved { .. })) => Err(moved(base, act)),
        (_, Err(error)) => Err(tell(&error)),
    }
}

/// A refusal of an upload under the lock of the applier: the refusal that the route gave, or another
/// answer of the write path.
#[derive(Debug)]
pub enum Refusal<R> {
    /// The refusal stands, and the route answers it: a `Problem`, or the `ListProblem` of a list
    /// that a gate refuses.
    Stands(R),
    /// The write path answers otherwise: the `409` of a moved base, a stale `If-Match`, or a
    /// failure of the write path. Boxed, as `R` can be a type of no size and clippy refuses an
    /// enum whose variants differ by more than 200 bytes.
    Problem(Box<Problem>),
}

/// What the record of `refusal` against revision `base` came to ([`ConfigManager::refuse_on`]):
/// the refusal where it stands, a repeat where the command of the key landed first, and the `409`
/// of a moved revision where `base` no longer runs.
pub fn refused<R>(
    result: Result<(), CommandError>,
    refusal: R,
    base: u64,
    act: Act,
    tell: impl Fn(&CommandError) -> Problem,
) -> Result<Landed, Refusal<R>> {
    match result {
        Ok(()) => Err(Refusal::Stands(refusal)),
        Err(CommandError::AlreadyApplied(first)) => Ok(Landed::Repeat(Repeated { first })),
        Err(CommandError::Moved { .. }) => Err(Refusal::Problem(Box::new(moved(base, act)))),
        Err(error) => Err(Refusal::Problem(Box::new(tell(&error)))),
    }
}

/// The `409` of an upload whose revision moved while the list was checked: the upload names the
/// revision that the route read as its expected one, so it never writes over a change that landed
/// after that read.
pub fn moved(base: u64, act: Act) -> Problem {
    let detail = match act {
        Act::Upload => format!(
            "revision {base}, which the upload read, no longer runs: the configuration changed \
             while the list was checked, and nothing of this upload was written. Read the sources \
             again, and send the upload again"
        ),
        Act::Delete => format!(
            "revision {base}, which the delete read, no longer runs: the configuration changed \
             before the delete was written, and nothing was deleted. Read the sources again, and \
             send the delete again"
        ),
        Act::Import => format!(
            "revision {base}, which the import read, no longer runs: the configuration changed \
             before the import was written, and nothing was imported. Read the entries again, and \
             send the import again"
        ),
    };
    Problem::conflict(None, detail)
}

#[cfg(test)]
#[path = "landing_tests.rs"]
mod tests;
