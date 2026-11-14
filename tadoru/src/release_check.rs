//! The update check: the request of the pages of the release feed of the project, and the reader
//! of its answer (`11-console-parity/09-update-check.md`, ADR-347 and ADR-357).
//!
//! [`Feed::check`] asks up to five pages of the releases of `bitcldr/tadoru`, each on the route of
//! the kind `updates` that it selects before the page, and gives the releases whose tag passed the
//! grammar of `tadoru_core::release`, or one [`Failure`] with its [`Reason`]. It follows no
//! redirect and sends no token. Nothing here keeps a state, spawns a task or writes a log line.
//!
//! No task runs the check yet: task 6 of the feature adds the task that owns its schedule, and
//! task 7 the settings that turn it on.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        unused_imports,
        reason = "task 6 of 09-update-check.md runs the check"
    )
)]

mod answer;
mod body;
mod feed;
mod way;

pub(crate) use answer::{Failure, Reason};
pub(crate) use feed::{Feed, OWNER, REPOSITORY, link};
pub(crate) use way::Way;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
