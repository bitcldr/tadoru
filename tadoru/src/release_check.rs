//! The update check: the request of the pages of the release feed of the project, and the reader
//! of its answer.
//!
//! [`Feed::check`] asks up to five pages of the releases of `bitcldr/tadoru`, each on the route of
//! the kind `updates` that it selects before the page, and gives the releases whose tag passed the
//! grammar of `tadoru_core::release`, or one [`Failure`] with its [`Reason`]. It follows no
//! redirect and sends no token.
//!
//! [`ReleaseCheck`] owns the task that runs the check on its schedule, and the slot of `api` that
//! holds the report with the epoch of the task. The commit of each revision calls
//! [`ReleaseCheck::apply`] with `update_check` and `update_prereleases` of its `node.toml`, and the
//! stop of the server calls [`ReleaseCheck::close`].

mod answer;
mod body;
mod feed;
mod task;
mod way;

pub(crate) use answer::{Failure, Reason};
pub(crate) use feed::{Feed, Gate, link};
#[cfg(test)]
pub(crate) use feed::{OWNER, REPOSITORY};
pub(crate) use task::ReleaseCheck;
#[cfg(test)]
pub(crate) use task::{Draws, Parts, Source, Wall};
pub(crate) use way::Way;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod testing;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod hooks;
