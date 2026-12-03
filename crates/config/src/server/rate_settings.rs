//! The settings of `server.toml` about how much a client may ask.

use super::{RatePrefix, Server};

impl Server {
    /// How many queries one client address can send in a minute, where zero turns the limit off.
    pub fn rate_queries_per_minute(&self) -> u32 {
        self.rate_queries_per_minute
    }

    /// How many queries over plain UDP one client address can send in a minute, on the same count
    /// as `rate_queries_per_minute`, where zero turns this bar off:
    /// `rate_udp_queries_per_minute`, or `rate_queries_per_minute` where the file names none.
    pub fn rate_udp_queries_per_minute(&self) -> u32 {
        self.rate_udp_queries_per_minute
            .unwrap_or(self.rate_queries_per_minute)
    }

    /// How many resolutions one client address can start in a minute, where zero is off.
    pub fn rate_resolutions_per_minute(&self) -> u32 {
        self.rate_resolutions_per_minute
    }

    /// How many resolutions one client address can have running at once, where zero is off.
    pub fn rate_resolutions_in_flight(&self) -> u16 {
        self.rate_resolutions_in_flight
    }

    /// How many TCP connections one client address can hold open at once, where zero is off.
    pub fn rate_connections(&self) -> u16 {
        self.rate_connections
    }

    /// How many minutes one count of a client runs over, from 1 to 60. Each limit of a minute
    /// counts that many times over it.
    pub fn rate_window_minutes(&self) -> u8 {
        self.rate_window_minutes
    }

    /// The two prefix lengths that group the clients of the rate limits.
    pub fn rate_prefix(&self) -> RatePrefix {
        self.rate_prefix
    }

    /// How many answers of a zone one address outside the recursion list gets in a minute over
    /// plain UDP, where zero turns this bar off.
    pub fn rate_stranger_answers_per_minute(&self) -> u32 {
        self.rate_stranger_answers_per_minute
    }

    /// How many answers of a zone every client outside the recursion list gets together in one
    /// second over plain UDP, where zero turns this budget off.
    pub fn rate_stranger_answers_per_second(&self) -> u32 {
        self.rate_stranger_answers_per_second
    }
}

#[cfg(test)]
mod tests;
