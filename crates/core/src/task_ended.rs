//! How a task ended without its result, as an error or a log line names it (task 8s of
//! `11-console-parity/04-logs-and-stats.md`, kind K5).
//!
//! The `Display` and the `Debug` of tokio's `JoinError` hold the message of a panic, and that
//! message is any text that the code or a library put in it, such as a value that a request
//! carried. The panic hook already writes the message to standard error (ADR-327). So an error, a
//! log line or a `500` names a task that ended by its id and by whether it panicked or was
//! cancelled, and never by its message. A caller builds it from `error.is_panic()` and the number
//! of `error.id()`, with [`TaskEnded::panicked`] or [`TaskEnded::cancelled`]. The id is a number,
//! so no text of the panic can pass for it (review LS3-005).

/// A task that ended without its result: panicked or cancelled, and its id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskEnded {
    panicked: bool,
    id: u64,
}

impl TaskEnded {
    /// The task of `id` panicked.
    #[must_use]
    pub fn panicked(id: u64) -> Self {
        Self { panicked: true, id }
    }

    /// The task of `id` was cancelled.
    #[must_use]
    pub fn cancelled(id: u64) -> Self {
        Self {
            panicked: false,
            id,
        }
    }
}

impl std::fmt::Display for TaskEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.panicked {
            true => write!(
                f,
                "the task {} panicked; its message is on standard error",
                self.id
            ),
            false => write!(f, "the task {} was cancelled", self.id),
        }
    }
}

impl std::error::Error for TaskEnded {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A task that ended is named by its id and by how it ended, in both forms.
    #[test]
    fn a_task_that_ended_names_its_id_and_how() {
        assert_eq!(
            TaskEnded::panicked(42).to_string(),
            "the task 42 panicked; its message is on standard error"
        );
        let cancelled = TaskEnded::cancelled(7);
        assert_eq!(cancelled.to_string(), "the task 7 was cancelled");
        assert_eq!(
            format!("{cancelled:?}"),
            "TaskEnded { panicked: false, id: 7 }"
        );
    }
}
