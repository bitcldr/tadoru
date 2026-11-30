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

pub use answer::{Failure, Reason};
pub use feed::Feed;
pub(crate) use feed::{Gate, link};
#[cfg(test)]
pub(crate) use feed::{OWNER, REPOSITORY};
pub use task::ReleaseCheck;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use task::{Draws, Parts, Source, Wall};
pub use way::Way;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests;

/// The fakes of the update check, which the tests of the binary use too. They only add to the
/// crate.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// A fake is made one way, so `new` with no argument has no `Default` beside it.
#[allow(clippy::new_without_default)]
pub mod testing;

/// The hooks of the update check, which change a path of production where a test sets them. The
/// tests of the binary set them in a build with debug assertions alone.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub mod hooks;

/// A build without debug assertions holds no hook of the update check. A twin of the name of the
/// module makes such a build fail to compile where its gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
mod hooks {}
