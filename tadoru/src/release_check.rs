//! The update check: the request of the pages of the release feed of the project, and the reader
//! of its answer (`11-console-parity/09-update-check.md`, ADR-347 and ADR-357).
//!
//! [`Feed::check`] asks up to five pages of the releases of `bitcldr/tadoru`, each on the route of
//! the kind `updates` that it selects before the page, and gives the releases whose tag passed the
//! grammar of `tadoru_core::release`, or one [`Failure`] with its [`Reason`]. It follows no
//! redirect and sends no token.
//!
//! [`ReleaseCheck`] owns the task that runs the check on its schedule, and the slot of `api` that
//! holds the report with the epoch of the task. Nothing calls it yet: task 7 of the feature calls
//! [`ReleaseCheck::apply`] from the commit of each revision, with the settings that turn it on.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        unused_imports,
        reason = "task 7 of 09-update-check.md calls ReleaseCheck::apply"
    )
)]

mod answer;
mod body;
mod feed;
mod task;
mod way;

pub(crate) use answer::{Failure, Reason};
pub(crate) use feed::{Feed, Gate, OWNER, REPOSITORY, link};
pub(crate) use task::{Draws, Parts, ReleaseCheck, Source, Wall};
pub(crate) use way::Way;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
