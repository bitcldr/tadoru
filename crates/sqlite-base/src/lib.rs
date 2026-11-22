//! What every SQLite store of the state root shares: how a database file opens and migrates, the
//! modes of its files, the copy of a live database, and `StoreError`.
//!
//! The open hands out a raw `rusqlite::Connection`, so only the store crates, `state` and
//! `query-log`, depend on this crate (ADR-378). Each store keeps its own open function, which says
//! how its file is set up, and speaks domain types to its callers.

pub mod error;
pub mod open;

pub use error::{Left, StoreError};
