//! Keeping the blocklists a source publishes.
//!
//! The pure half is the `blocklist` crate: the reader, the compiler, the matcher, the compiled
//! sets. This crate is the world it meets. The HTTP client, the timer and the files are here,
//! so the crates the request path depends on carry no socket
//! (`04-blocking-and-first-deploy/01-blocklist-engine.md`).
//!
//! `pipeline` depends on `blocklist` and never on this. The binary wires the two together: it
//! spawns the task here and hands the query path the pointer the task writes to.
//!
//! What is here today is the fetch and the pass that reads what it fetched. The artifact on
//! disk and the records an operator asks about are `02-atomic-list-compilation.md`.

#[cfg(test)]
mod catalog_check;
mod fetch;
mod refresh;
mod store;

// What the binary needs and nothing else. A fetch is one client, a refresh is one task, and the
// shapes inside them are this crate's business. Found by review of a module list that was
// public for no caller.
pub use fetch::{Fetcher, Password, Way};
pub use refresh::{
    AcceptPass, Accepting, NextReads, NotTheFile, Passing, Refreshed, RefreshedAll, Refresher,
    RevisionFiles, SourceRefresh, SourceRefreshed, keep_current, load,
};
pub use store::{ATTEMPTS, DIRECTORY, Held, recorded, stored, stored_with_body};
