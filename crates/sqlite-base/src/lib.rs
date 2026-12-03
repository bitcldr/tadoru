//! What every SQLite store of the state root shares: how a database file opens and migrates, the
//! modes of its files, the copy of a live database, and `StoreError`. Also the one state file,
//! `state.sqlite`: the list of its parts and their tables, the open of a part, and the authorizer
//! that keeps each part to its own tables. And the write queue of a process, with the deadline of
//! each write and the helper of maintenance.
//!
//! The open hands out a raw `rusqlite::Connection`, so only the store crates, `state` and
//! `query-log`, depend on this crate. Each store keeps its own open function, which says
//! how its file is set up, and speaks domain types to its callers.

pub mod error;
pub mod open;
pub mod part;
pub mod write;

pub use error::{Left, StoreError};
