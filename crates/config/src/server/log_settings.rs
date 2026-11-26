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

    /// The most room that the query log and its statistics take, in MiB.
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
}

#[cfg(test)]
mod tests;
