//! The settings of `server.toml` about the query log.

use super::Server;

impl Server {
    /// Whether the query log stores the name that was asked for, the upstream that answered, and
    /// the path of the answer.
    pub fn store_names(&self) -> bool {
        self.store_names
    }

    /// Whether the query log stores who asked: the address, and the client name.
    pub fn store_clients(&self) -> bool {
        self.store_clients
    }

    /// How long a query log row is kept.
    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// The most room that the segments of the rows of the query log take, in MiB.
    pub fn retention_mib(&self) -> u32 {
        self.retention_mib
    }

    /// How long the hourly counts are kept.
    pub fn stats_retention_days(&self) -> u32 {
        self.stats_retention_days
    }

    /// Keep one question in this many as a row of the query log, 1 to 1,000. The others count in
    /// the statistics alone.
    pub fn keep_one_row_in(&self) -> u32 {
        self.keep_one_row_in
    }

    /// The retention of this revision, as the process keeps the one that the query log started
    /// with.
    pub fn retention_served(&self) -> tadoru_core::RetentionServed {
        tadoru_core::RetentionServed {
            days: self.retention_days,
            mib: self.retention_mib,
            stats_days: self.stats_retention_days,
        }
    }

    /// The settings of the retention that wait for a restart, against the retention that the
    /// query log started with: each of `retention_days`, `retention_mib` and
    /// `stats_retention_days` whose value here is not the one that runs, in the order of the
    /// rules. A value set back to the one that runs waits for nothing. Before the start asks,
    /// nothing waits.
    pub fn waits_for_restart(&self, serving: &tadoru_core::Serving) -> Vec<&'static str> {
        let Some(running) = serving.retention else {
            return Vec::new();
        };
        let asked = self.retention_served();
        [
            (asked.days != running.days, "retention_days"),
            (asked.mib != running.mib, "retention_mib"),
            (
                asked.stats_days != running.stats_days,
                "stats_retention_days",
            ),
        ]
        .into_iter()
        .filter_map(|(waits, setting)| waits.then_some(setting))
        .collect()
    }
}

#[cfg(test)]
mod tests;
