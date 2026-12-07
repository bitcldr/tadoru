//! The writes of the ledger in the write queue of the process, and the savepoint of a write that
//! keeps nothing or undoes its rows at a refusal.

use rusqlite::Transaction;
use sqlite_base::write::WriteQueue;

use super::ControlStore;
use crate::error::StoreError;

impl ControlStore {
    /// Run `body` as one write of `length` of the ledger, in the write queue of the process: a long
    /// write first takes the long slot, then each takes the mutex of the ledger by the deadline of
    /// the write, then its place in the queue, then one `BEGIN IMMEDIATE` that commits where
    /// `body` gives `Ok` and rolls back where it gives an error. A write of one statement runs
    /// here too, since it takes the write lock as a transaction does.
    pub(super) fn queued<T>(
        &self,
        length: Length,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let body = |transaction: &Transaction<'_>| {
            #[cfg(test)]
            super::queue_tests::began();
            body(transaction)
        };
        // The hook of the tests comes right before `Ask::write` takes the place in the queue, with
        // no step that waits between them.
        match length {
            Length::Short => {
                let ask = WriteQueue::of_the_process().ask();
                let mut connection = self.connection.take_by(ask.deadline())?;
                #[cfg(test)]
                super::queue_tests::asking_the_queue();
                ask.write(&mut connection, body)
            }
            Length::Long => {
                let ask = WriteQueue::of_the_process().ask_long();
                let mut connection = self.connection.take_by(ask.deadline())?;
                #[cfg(test)]
                super::queue_tests::asking_the_queue();
                ask.write(&mut connection, body)
            }
        }
    }
}

/// The name of the savepoint of [`ended`].
const ENDING: &str = "ending";

/// How the body of [`ended`] ends: what it wrote stays, or goes.
pub(super) enum Ending<T> {
    /// What the body wrote stays, and its answer comes back.
    Keep(T),
    /// What the body wrote rolls back, and its answer still comes back: a refusal that the body
    /// meets after a write, such as a bound after the prune of the audit, which a start keeps
    /// only with its row.
    Undo(T),
}

/// Run `body` in a savepoint of `transaction`, and keep or roll back what it wrote as it ends. An
/// error of `body` rolls it back too, and goes back to the caller, so the write around it rolls
/// back. Where the rollback fails, its error comes first, with the error of `body` where that
/// failed too.
pub(super) fn ended<T>(
    transaction: &Transaction<'_>,
    body: impl FnOnce(&Transaction<'_>) -> Result<Ending<T>, StoreError>,
) -> Result<T, StoreError> {
    transaction
        .execute_batch(&format!("SAVEPOINT {ENDING}"))
        .map_err(|error| StoreError::failed("beginning a write", &error))?;
    let answer = match body(transaction) {
        Ok(Ending::Keep(value)) => {
            return transaction
                .execute_batch(&format!("RELEASE {ENDING}"))
                .map(|()| value)
                .map_err(|error| StoreError::failed("keeping a write", &error));
        }
        Ok(Ending::Undo(value)) => Ok(value),
        Err(error) => Err(error),
    };
    let Err(undone) = transaction.execute_batch(&format!("ROLLBACK TO {ENDING}; RELEASE {ENDING}"))
    else {
        return answer;
    };
    let problem = match answer {
        Ok(_) => undone.to_string(),
        Err(error) => format!("{undone}, after the write that it undoes failed: {error}"),
    };
    Err(StoreError::Failed {
        operation: "rolling back a write",
        problem,
    })
}

/// [`ended`] for a write whose answer is read and never kept: the check of the era of record
/// changes and the admission of a record change.
pub(super) fn kept_nothing<T>(
    transaction: &Transaction<'_>,
    body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    ended(transaction, |transaction| {
        body(transaction).map(Ending::Undo)
    })
}

/// How a write of the ledger runs in the write queue of the process. A write counts as long by its
/// kind, not by its hold: a batch of the prune of the ledger or of the record changes, and a chunk
/// of the give-back after migration 23.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Length {
    Short,
    Long,
}
