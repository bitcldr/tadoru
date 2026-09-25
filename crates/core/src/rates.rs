//! How much one client may ask of this server.

use std::net::IpAddr;

use crate::ip_net::IpNet;

/// The limits one client is held to, and the clients no limit applies to.
///
/// The access list says who may ask. This says how much. A client past a limit is dropped rather
/// than answered (`05-recursive-resolver/07-rate-limiting.md`).
///
/// In `core` for the reason [`crate::Recursion`] is: `config` reads the numbers from `server.toml`
/// and the bypass list from `node.toml`, `pipeline` holds a client to them, and neither crate can
/// depend on the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimits {
    /// Queries of any kind in one minute, per client address. Zero turns the limit off.
    queries_per_minute: u32,
    /// The clients no limit applies to.
    bypass: Vec<IpNet>,
}

impl RateLimits {
    /// Queries a minute where nobody says otherwise. A browser and a laptop together ask tens of
    /// queries a minute, so this covers about a hundred machines behind one address.
    pub const DEFAULT_QUERIES_PER_MINUTE: u32 = 1000;

    /// These limits, with `bypass` exempt from them.
    #[must_use]
    pub fn new(queries_per_minute: u32, bypass: Vec<IpNet>) -> Self {
        Self {
            queries_per_minute,
            bypass,
        }
    }

    /// No limit for anybody, for a test that is not about limits.
    #[must_use]
    pub fn off() -> Self {
        Self::new(0, Vec::new())
    }

    /// Queries of any kind in one minute, per client address, or `None` where the limit is off.
    #[must_use]
    pub fn queries_per_minute(&self) -> Option<u32> {
        (self.queries_per_minute > 0).then_some(self.queries_per_minute)
    }

    /// Whether `client` is exempt from every limit.
    #[must_use]
    pub fn bypasses(&self, client: IpAddr) -> bool {
        self.bypass.iter().any(|range| range.contains(client))
    }

    /// The exempt ranges, in the order they were written.
    #[must_use]
    pub fn bypass(&self) -> &[IpNet] {
        &self.bypass
    }
}

impl Default for RateLimits {
    fn default() -> Self {
        Self::new(Self::DEFAULT_QUERIES_PER_MINUTE, Vec::new())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn zero_turns_a_limit_off() {
        assert_eq!(RateLimits::off().queries_per_minute(), None);
        assert_eq!(RateLimits::default().queries_per_minute(), Some(1000));
    }

    #[test]
    fn a_bypassed_range_holds_its_clients() {
        let limits = RateLimits::new(10, vec![IpNet::parse("10.0.5.0/24").unwrap()]);
        assert!(limits.bypasses("10.0.5.7".parse().unwrap()));
        assert!(!limits.bypasses("10.0.6.7".parse().unwrap()));
    }
}
