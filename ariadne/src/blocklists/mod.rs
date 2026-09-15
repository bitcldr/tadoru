//! Keeping the blocklists a source publishes.
//!
//! The pure half is the `blocklist` crate: the reader, the compiler, the matcher. This half is
//! the world it meets. The HTTP client, the timer and the files live here, in the binary
//! crate, so the crates the request path depends on carry no socket
//! (`04-blocking-and-first-deploy/01-blocklist-engine.md`).
//!
//! What is here today is the fetch and the pass that reads what it fetched. The compiled sets
//! the query path reads, the artifact on disk and the records an operator asks about are
//! `02-atomic-list-compilation.md`.

pub mod fetch;
pub mod refresh;

pub use fetch::Fetcher;
pub use refresh::keep_current;
