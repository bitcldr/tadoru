//! The part `query_log`: the small state of the store of the query log, which the log can lose
//! without harm, and nothing of its rows.
//!
//! This holds the ids of the rows and the id of the store, as the module `ids` says. The file of
//! the part comes next.

#[expect(
    dead_code,
    reason = "the start of the part, in the next commit, calls the ids"
)]
mod ids;
#[cfg(test)]
mod ids_tests;

pub use ids::{
    Again, Began, Exhausted, IDS_PER_MS, Ids, Log, MOST_UNSYNCED, RESERVE, Reserved, StoreId,
    Withheld,
};
