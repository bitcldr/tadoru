//! The fold of the hours that the writer loop runs: when the next pass is due (`13-stats.md`).

use std::time::Instant;

use rusqlite::Connection;

use super::{AGGREGATE_EVERY, Privacy, aggregate};

/// The fold of the writer: when the next pass is due.
#[derive(Debug)]
pub(super) struct Folding {
    /// When the last pass started or ended.
    last: Instant,
    /// The last pass stopped at its bound: the next one starts at once.
    more: bool,
}

impl Folding {
    /// The fold of a writer that starts: its first pass is due at once, so a restart catches up
    /// what the last run left.
    pub(super) fn new() -> Self {
        Self {
            last: Instant::now()
                .checked_sub(AGGREGATE_EVERY)
                .unwrap_or_else(Instant::now),
            more: true,
        }
    }

    /// One turn of the writer: run the pass that is due. Says whether it folded an hour, so the
    /// prune measures the lists again.
    pub(super) fn turn(&mut self, connection: &Connection, privacy: &Privacy) -> bool {
        if !(self.more || self.last.elapsed() >= AGGREGATE_EVERY) {
            return false;
        }
        let mut written = false;
        self.more = match aggregate(connection, privacy) {
            Ok(folded) => {
                if folded.hours > 0 {
                    written = true;
                    tracing::debug!(
                        hours = folded.hours,
                        folded_to = folded.folded_to,
                        "folded the query log into hourly buckets"
                    );
                }
                folded.more
            }
            Err(error) => {
                tracing::warn!(%error, "could not fold the query log");
                false
            }
        };
        self.last = Instant::now();
        written
    }
}
