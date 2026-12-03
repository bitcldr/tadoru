//! How much one client may ask of this server.

use std::net::IpAddr;

use dns_proto::IpNet;

/// The limits one client is held to, and the clients no limit applies to.
///
/// The access list says who may ask. This says how much. A client past a limit is dropped rather
/// than answered.
///
/// Queries have one count and two bars: a query over plain UDP passes under
/// [`RateLimits::udp_queries_per_minute`], and a query over any other transport under
/// [`RateLimits::queries_per_minute`].
///
/// A client outside the recursion list over plain UDP, a stranger, is held to a bar of its own on
/// what a zone answers it, [`RateLimits::stranger_answers_per_minute`], and all strangers together
/// to one budget of the server, [`RateLimits::stranger_answers_per_second`]. Its source can be
/// forged, so each answer is one that a forger can aim at somebody else.
///
/// In `core` for the reason [`crate::Recursion`] is: `config` reads the numbers from `server.toml`
/// and the bypass list from `node.toml`, `pipeline` holds a client to them, and neither crate can
/// depend on the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimits {
    /// Queries of any kind in one minute, per client address, for a query over any transport but
    /// plain UDP. Zero turns this bar off.
    queries_per_minute: u32,
    /// The bar of the same count for a query over plain UDP. Zero turns this bar off.
    udp_queries_per_minute: u32,
    /// Resolutions started in one minute, per client address, which is what a miss costs. Zero
    /// turns the limit off.
    resolutions_per_minute: u32,
    /// Resolutions running at once, per client address, which is the burst neither rate catches.
    /// Zero turns the limit off.
    resolutions_in_flight: u16,
    /// TCP connections open at once, per client address. Five times as many can be accepted in
    /// one minute. Zero turns both limits off.
    connections: u16,
    /// Answers of a zone in one minute, per address of a stranger over plain UDP. Zero turns this
    /// bar off.
    stranger_answers_per_minute: u32,
    /// Answers of a zone in one second, to every stranger over plain UDP together. Zero turns this
    /// budget off.
    stranger_answers_per_second: u32,
    /// The clients no limit applies to.
    bypass: Vec<IpNet>,
}

impl RateLimits {
    /// Queries a minute where nobody says otherwise. A browser and a laptop together ask tens of
    /// queries a minute, so this covers about a hundred machines behind one address.
    pub const DEFAULT_QUERIES_PER_MINUTE: u32 = 1000;

    /// Resolutions a minute where nobody says otherwise: a machine meeting a hundred new names a
    /// minute. A browser does that on a busy page, and a scanner does it for ever.
    pub const DEFAULT_RESOLUTIONS_PER_MINUTE: u32 = 100;

    /// Resolutions at once where nobody says otherwise. One Mac at a cold start asks A, AAAA and
    /// HTTPS for each name together, and it went past 10. The server-wide cap still bounds the total.
    pub const DEFAULT_RESOLUTIONS_IN_FLIGHT: u16 = 100;

    /// Connections open at once where nobody says otherwise. A TCP listener holds a thousand, so
    /// fifty clients fill one rather than one client.
    pub const DEFAULT_CONNECTIONS: u16 = 20;

    /// How many times the cap on open connections can be accepted in a minute. Opening and closing
    /// in a loop never reaches the open cap, and it costs an accept each time.
    pub const ACCEPTED_FACTOR: u32 = 5;

    /// Answers a minute to one stranger where nobody says otherwise. A real resolver asks a zone
    /// for a name and then keeps the answer for its time to live, so it seldom asks one name twice
    /// in a minute, and past the bar it asks again over TCP.
    pub const DEFAULT_STRANGER_ANSWERS_PER_MINUTE: u32 = 60;

    /// Answers a second to every stranger together where nobody says otherwise. 500 answers of
    /// 1232 octets are about 5 Mbit/s, which bounds what a forger can make this server send.
    pub const DEFAULT_STRANGER_ANSWERS_PER_SECOND: u32 = 500;

    /// These query limits, with the default resolution limits and the default limits of
    /// strangers, and `bypass` exempt from them. The bar of UDP is the same as the bar of the
    /// other transports, which counts as one bar does.
    #[must_use]
    pub fn new(queries_per_minute: u32, bypass: Vec<IpNet>) -> Self {
        Self {
            queries_per_minute,
            udp_queries_per_minute: queries_per_minute,
            resolutions_per_minute: Self::DEFAULT_RESOLUTIONS_PER_MINUTE,
            resolutions_in_flight: Self::DEFAULT_RESOLUTIONS_IN_FLIGHT,
            connections: Self::DEFAULT_CONNECTIONS,
            stranger_answers_per_minute: Self::DEFAULT_STRANGER_ANSWERS_PER_MINUTE,
            stranger_answers_per_second: Self::DEFAULT_STRANGER_ANSWERS_PER_SECOND,
            bypass,
        }
    }

    /// The same, with these resolution limits.
    #[must_use]
    pub fn with_resolutions(mut self, per_minute: u32, in_flight: u16) -> Self {
        self.resolutions_per_minute = per_minute;
        self.resolutions_in_flight = in_flight;
        self
    }

    /// The same, with this bar for a query over plain UDP, on the one count of queries.
    #[must_use]
    pub fn with_udp_queries(mut self, per_minute: u32) -> Self {
        self.udp_queries_per_minute = per_minute;
        self
    }

    /// The same, with this cap on open connections.
    #[must_use]
    pub fn with_connections(mut self, open: u16) -> Self {
        self.connections = open;
        self
    }

    /// The same, with this bar of one stranger and this budget of every stranger together.
    #[must_use]
    pub fn with_strangers(mut self, per_minute: u32, per_second: u32) -> Self {
        self.stranger_answers_per_minute = per_minute;
        self.stranger_answers_per_second = per_second;
        self
    }

    /// No limit for anybody, for a test that is not about limits.
    #[must_use]
    pub fn off() -> Self {
        Self::new(0, Vec::new())
            .with_resolutions(0, 0)
            .with_connections(0)
            .with_strangers(0, 0)
    }

    /// The bar of queries in one minute, per client address, for a query over any transport but
    /// plain UDP, or `None` where the bar is off.
    #[must_use]
    pub fn queries_per_minute(&self) -> Option<u32> {
        (self.queries_per_minute > 0).then_some(self.queries_per_minute)
    }

    /// The bar of the same count for a query over plain UDP, or `None` where the bar is off.
    #[must_use]
    pub fn udp_queries_per_minute(&self) -> Option<u32> {
        (self.udp_queries_per_minute > 0).then_some(self.udp_queries_per_minute)
    }

    /// Resolutions started in one minute, per client address, or `None` where the limit is off.
    #[must_use]
    pub fn resolutions_per_minute(&self) -> Option<u32> {
        (self.resolutions_per_minute > 0).then_some(self.resolutions_per_minute)
    }

    /// Resolutions running at once, per client address, or `None` where the limit is off.
    #[must_use]
    pub fn resolutions_in_flight(&self) -> Option<u16> {
        (self.resolutions_in_flight > 0).then_some(self.resolutions_in_flight)
    }

    /// TCP connections open at once, per client address, or `None` where the limit is off.
    #[must_use]
    pub fn connections_open(&self) -> Option<u16> {
        (self.connections > 0).then_some(self.connections)
    }

    /// TCP connections accepted in one minute, per client address, or `None` where the limit is
    /// off: five times the cap on open ones.
    #[must_use]
    pub fn connections_accepted(&self) -> Option<u32> {
        self.connections_open()
            .map(|open| u32::from(open).saturating_mul(Self::ACCEPTED_FACTOR))
    }

    /// Answers of a zone in one minute, per address of a stranger over plain UDP, or `None` where
    /// the bar is off. Its prefix is allowed eight times as many, as for every limit of a client.
    #[must_use]
    pub fn stranger_answers_per_minute(&self) -> Option<u32> {
        (self.stranger_answers_per_minute > 0).then_some(self.stranger_answers_per_minute)
    }

    /// Answers of a zone in one second, to every stranger over plain UDP together, or `None` where
    /// the budget is off.
    #[must_use]
    pub fn stranger_answers_per_second(&self) -> Option<u32> {
        (self.stranger_answers_per_second > 0).then_some(self.stranger_answers_per_second)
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
        let off = RateLimits::off();
        assert_eq!(off.queries_per_minute(), None);
        assert_eq!(off.udp_queries_per_minute(), None);
        assert_eq!(off.resolutions_per_minute(), None);
        assert_eq!(off.resolutions_in_flight(), None);
        assert_eq!(off.connections_open(), None);
        assert_eq!(off.stranger_answers_per_minute(), None);
        assert_eq!(off.stranger_answers_per_second(), None);
        let on = RateLimits::default();
        assert_eq!(on.queries_per_minute(), Some(1000));
        assert_eq!(on.udp_queries_per_minute(), Some(1000));
        assert_eq!(on.resolutions_per_minute(), Some(100));
        assert_eq!(on.resolutions_in_flight(), Some(100));
        assert_eq!(on.connections_open(), Some(20));
        assert_eq!(on.connections_accepted(), Some(100));
        assert_eq!(on.stranger_answers_per_minute(), Some(60));
        assert_eq!(on.stranger_answers_per_second(), Some(500));
    }

    /// `with_strangers` sets the bar of a stranger and the budget of the server alone, and zero
    /// turns each off by itself. Break: one field behind both getters.
    #[test]
    fn the_limits_of_strangers_are_set_and_turned_off_apart() {
        let set = RateLimits::default().with_strangers(7, 11);
        assert_eq!(set.stranger_answers_per_minute(), Some(7));
        assert_eq!(set.stranger_answers_per_second(), Some(11));
        assert_eq!(set.queries_per_minute(), Some(1000));
        let no_bar = RateLimits::default().with_strangers(0, 11);
        assert_eq!(no_bar.stranger_answers_per_minute(), None);
        assert_eq!(no_bar.stranger_answers_per_second(), Some(11));
        let no_budget = RateLimits::default().with_strangers(7, 0);
        assert_eq!(no_budget.stranger_answers_per_minute(), Some(7));
        assert_eq!(no_budget.stranger_answers_per_second(), None);
    }

    /// `new` gives the bar of UDP the value of the other bar, and `with_udp_queries` sets it
    /// alone, where zero turns it off.
    #[test]
    fn the_bar_of_udp_follows_the_other_bar_unless_set() {
        assert_eq!(
            RateLimits::new(7, Vec::new()).udp_queries_per_minute(),
            Some(7)
        );
        let lower = RateLimits::new(1000, Vec::new()).with_udp_queries(100);
        assert_eq!(lower.udp_queries_per_minute(), Some(100));
        assert_eq!(lower.queries_per_minute(), Some(1000));
        let off = RateLimits::new(1000, Vec::new()).with_udp_queries(0);
        assert_eq!(off.udp_queries_per_minute(), None);
        assert_eq!(off.queries_per_minute(), Some(1000));
    }

    #[test]
    fn a_bypassed_range_holds_its_clients() {
        let limits = RateLimits::new(10, vec![IpNet::parse("10.0.5.0/24").unwrap()]);
        assert!(limits.bypasses("10.0.5.7".parse().unwrap()));
        assert!(!limits.bypasses("10.0.6.7".parse().unwrap()));
    }
}
