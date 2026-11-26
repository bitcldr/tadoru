//! Keeping the blocklists a source publishes.
//!
//! The pure half is the `blocklist` crate: the reader, the compiler, the matcher, the compiled
//! sets. This crate is the world it meets. The HTTP client, the timer and the files are here,
//! so the crates the request path depends on carry no socket.
//!
//! `pipeline` depends on `blocklist` and never on this. The binary wires the two together: it
//! spawns the task here and hands the query path the pointer the task writes to.
//!
//! What is here is the fetch, the refresh task that reads and compiles what it fetched, and the
//! files of the compiled sets.
//!
//! A revision crosses the boundary as a [`tadoru_core::Revision`], never as a bare number or a
//! cache generation, so the files of one revision are not read under another number:
//!
//! ```compile_fail
//! fn files(manager: std::sync::Arc<config::ConfigManager>) {
//!     let _ = blocklist_sources::RevisionFiles::new(manager, tadoru_core::Generation::new(1));
//! }
//! ```
//!
//! ```compile_fail
//! fn files(manager: std::sync::Arc<config::ConfigManager>) {
//!     let _ = blocklist_sources::RevisionFiles::new(manager, 1_u64);
//! }
//! ```
//!
//! The same line with a revision builds:
//!
//! ```
//! fn files(manager: std::sync::Arc<config::ConfigManager>) {
//!     let _ = blocklist_sources::RevisionFiles::new(manager, tadoru_core::Revision::new(1));
//! }
//! ```

mod arrived;
#[cfg(test)]
mod catalog_check;
mod fetch;
mod refresh;
mod store;

// What the binary needs and nothing else. A fetch is one client, a refresh is one task, and the
// shapes inside them are this crate's business. Found by review of a module list that was
// public for no caller.
pub use arrived::ArrivedAt;
pub use fetch::{Fetcher, Password, Way};
pub use refresh::{
    AcceptPass, Accepting, NextReads, NotTheFile, Passing, Refreshed, RefreshedAll, Refresher,
    RevisionFiles, SourceRefresh, SourceRefreshed, keep_current, load,
};
pub use store::{ATTEMPTS, DIRECTORY, Held, recorded, stored, stored_with_body};

/// The entry of the fuzz target of the redirect, which only a build of `cargo fuzz` has.
#[cfg(fuzzing)]
pub use fetch::redirect_for_fuzzing;
