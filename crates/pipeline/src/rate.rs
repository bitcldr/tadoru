//! How much each client has asked in its window, and whether it may ask more.
//!
//! The access list says who may ask. This table says how much. Each client is counted twice: once
//! by its own address and once by the prefix around it, whose lengths the policy sets, a `/24` for
//! IPv4 and a `/56` for IPv6 by default. Both have to pass. The window lasts `rate_window_minutes`.
//! Queries have one count with two bars, one for plain UDP and one for the other transports. The
//! open connections of an IPv6 client are counted a third time, by the `/48` around it.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, RangeInclusive};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use dns_proto::{Name, Question, RecordType};
use tadoru_core::{Generation, RateLimits, Transport};

/// How many minutes one window of a key lasts, from 1 to 60 (`rate_window_minutes`). Each limit of
/// a minute counts that many times over the window, so a client can spend the whole of it at once.
/// The counts of what runs now, resolutions in flight and connections open, do not change with it.
///
/// Each key's window starts at its own first query, so windows are not aligned and a flood cannot
/// time itself to a shared boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window(u8);

impl Window {
    /// The window of one minute, which is the default.
    pub const ONE_MINUTE: Self = Self(1);

    /// The longest window, in minutes.
    pub const MOST_MINUTES: u8 = 60;

    /// A window of `minutes`, held to 1 to [`Window::MOST_MINUTES`]. For a caller whose value is
    /// checked already: `config` refuses a value outside the range before it converts it.
    #[must_use]
    pub fn of_minutes(minutes: u8) -> Self {
        Self(minutes.clamp(1, Self::MOST_MINUTES))
    }

    /// How many minutes the window lasts.
    #[must_use]
    pub fn minutes(self) -> u8 {
        self.0
    }

    /// How long the window lasts.
    #[must_use]
    pub fn length(self) -> Duration {
        Duration::from_secs(u64::from(self.0) * 60)
    }

    /// A limit of a minute over the whole window. 1000000 a minute, times 60, times eight for a
    /// prefix, stays far below `u32::MAX`, so the saturation is never met in range.
    fn times(self, limit: Option<u32>) -> Option<u32> {
        limit.map(|limit| limit.saturating_mul(u32::from(self.0)))
    }
}

impl Default for Window {
    fn default() -> Self {
        Self::ONE_MINUTE
    }
}

/// The two prefix lengths that group the clients of the limits beside their address
/// (`Settings::rate_prefix`): one for IPv4, from 8 to 32, and one for IPv6, from 32 to 128. A length of 32 or
/// 128 makes the prefix the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grouping {
    v4: u8,
    v6: u8,
}

impl Grouping {
    /// A `/24` and a `/56`, which is the default and the grouping of the peers of this server.
    pub const DEFAULT: Self = Self { v4: 24, v6: 56 };

    /// The lengths an IPv4 prefix can take.
    pub const V4_LENGTHS: RangeInclusive<u8> = 8..=32;

    /// The lengths an IPv6 prefix can take.
    pub const V6_LENGTHS: RangeInclusive<u8> = 32..=128;

    /// The grouping of `v4` and `v6`, each held to its range. For a caller whose values are
    /// checked already: `config` refuses a length outside its range before it converts it.
    #[must_use]
    pub fn of_lengths(v4: u8, v6: u8) -> Self {
        Self {
            v4: v4.clamp(*Self::V4_LENGTHS.start(), *Self::V4_LENGTHS.end()),
            v6: v6.clamp(*Self::V6_LENGTHS.start(), *Self::V6_LENGTHS.end()),
        }
    }

    /// The length of an IPv4 prefix.
    #[must_use]
    pub fn v4(self) -> u8 {
        self.v4
    }

    /// The length of an IPv6 prefix.
    #[must_use]
    pub fn v6(self) -> u8 {
        self.v6
    }
}

impl Default for Grouping {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A prefix around a client: its first address and its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Prefix {
    first: IpAddr,
    length: u8,
}

/// The prefix of `grouping` around `client`.
fn prefix_within(client: IpAddr, grouping: Grouping) -> Prefix {
    match client {
        IpAddr::V4(four) => {
            let mask = u32::MAX
                .checked_shl(32u32.saturating_sub(u32::from(grouping.v4)))
                .unwrap_or(0);
            Prefix {
                first: IpAddr::V4(Ipv4Addr::from(u32::from(four) & mask)),
                length: grouping.v4,
            }
        }
        IpAddr::V6(six) => {
            let mask = u128::MAX
                .checked_shl(128u32.saturating_sub(u32::from(grouping.v6)))
                .unwrap_or(0);
            Prefix {
                first: IpAddr::V6(Ipv6Addr::from(u128::from(six) & mask)),
                length: grouping.v6,
            }
        }
    }
}

/// The first address of the IPv6 `/48` around `client`, read in its canonical form, so a peer in
/// the mapped form is the IPv4 address it names and has none. All of `::ffff:0:0/96` sits in one
/// `/48`, and one key for every such peer would hold them all to one count.
fn network_of(client: IpAddr) -> Option<Ipv6Addr> {
    match client.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(six) => Some(Ipv6Addr::from(
            u128::from(six) & (u128::MAX << (128 - u32::from(NETWORK_LENGTH))),
        )),
    }
}

/// The length of one address of the family of `client`.
fn address_length(client: IpAddr) -> u8 {
    match client {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// How many times an address's limits a prefix is allowed. A `/24` holds 254 machines and a `/56`
/// holds 256 networks, so eight times one machine is generous for a home network and still far
/// below what a flood needs.
pub const PREFIX_FACTOR: u32 = 8;

/// The length of the IPv6 network whose open connections a third key counts: a `/48`, which a
/// provider routes to one customer, and which holds 256 prefixes of the default `/56`. So one
/// network of a host could fill the cap of a listener with seven of its prefixes.
const NETWORK_LENGTH: u8 = 48;

/// How many connections one IPv6 `/48` holds open at once, over every listener of the server: a
/// quarter of the 1000 connections of one listener. A fixed number rather than a setting, because a
/// setting of the cap of a listener would need the limit of open files of the unit to follow it.
/// It counts the clients of the recursion list too, as the two other keys do.
pub const NETWORK_CONNECTIONS: u32 = 250;

/// The most keys the table holds. That is a few megabytes, and more addresses than any network
/// this server is for.
const MOST_KEYS: usize = 65_536;

/// How many shards the table is split into. Every datagram takes a lock here, from every UDP
/// worker, so one lock for the table let one client's flood queue every other client behind it.
/// Review found it. A key's shard comes from a hash seeded per table, so nobody outside can aim a
/// flood at one shard.
const SHARDS: usize = 16;

/// How many entries an eviction looks at before it chooses. The delegation store and the answer
/// cache use a sample of the same kind, for the same reason: close to the true choice, at a
/// constant cost, and without a global order to keep.
const SAMPLE: usize = 16;

/// What a client is counted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    /// One address.
    Address(IpAddr),
    /// The prefix around an address. Its length is part of the key, so `10.0.0.0/8` and
    /// `10.0.0.0/24` are two keys.
    Prefix(Prefix),
}

/// Which key of a client refused a query or a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Address,
    Prefix,
    /// The IPv6 `/48` of a connection, which counts open connections alone.
    Network,
}

impl Scope {
    /// The metric label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Prefix => "prefix",
            Self::Network => "network",
        }
    }
}

/// Which limit refused a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// Queries of any kind in a window.
    Queries,
    /// Resolutions started in a window.
    Resolutions,
    /// Resolutions running at once.
    InFlight,
    /// Connections open at once, or accepted in a window.
    Connections,
}

impl Limit {
    /// The metric label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Queries => "queries",
            Self::Resolutions => "resolutions",
            Self::InFlight => "in_flight",
            Self::Connections => "connections",
        }
    }

    /// The bit of [`RateSpend::warned`] this limit sets.
    fn bit(self) -> u8 {
        match self {
            Self::Queries => 1,
            Self::Resolutions => 2,
            Self::InFlight => 4,
            Self::Connections => 8,
        }
    }
}

/// A query this table refused, and whether it is the first refusal of that key's window for that
/// limit, which is the one that gets a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Over {
    pub limit: Limit,
    pub scope: Scope,
    /// The address or the first address of the prefix.
    pub key: IpAddr,
    /// The length of the key: 32 or 128 for an address, and the length of the grouping in force at
    /// the refusal for a prefix. A later regroup does not change what a line says.
    pub length: u8,
    pub first: bool,
}

/// Which bar of the one count of queries a query is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bar {
    /// `rate_udp_queries_per_minute`, for plain DNS over UDP, whose source can be forged.
    Udp,
    /// `rate_queries_per_minute`, for every other transport. DoQ and DoH over HTTP/3 run on UDP,
    /// but their QUIC handshake proves the address, so they are here.
    Other,
}

impl Bar {
    /// The bar of a query that came over `transport`. The match names every transport, so a new
    /// one does not compile until somebody picks its bar.
    fn of(transport: Transport) -> Self {
        match transport {
            Transport::Udp => Self::Udp,
            Transport::Tcp
            | Transport::Tls
            | Transport::Https
            | Transport::Quic
            | Transport::Http3 => Self::Other,
        }
    }
}

/// What a charge counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cost {
    /// A query, whatever answers it, held to the bar of its transport. Every query adds to one
    /// count, whatever its bar.
    Query(Bar),
    /// A resolution: one in the window, and one running until its permit drops.
    Resolution,
    /// A connection: one accepted in the window, and one open until its permit drops.
    Connection,
}

/// The limits of one key over its window, where `None` is a limit that is off, and the window they
/// count over. A call of the table builds one, once, under its read of the shape, so every part of
/// that call reads one length.
#[derive(Debug, Clone, Copy)]
struct Budget {
    /// The bar of queries over the transports but plain UDP.
    queries: Option<u32>,
    /// The bar of the same count over plain UDP.
    udp_queries: Option<u32>,
    resolutions: Option<u32>,
    in_flight: Option<u32>,
    open: Option<u32>,
    accepted: Option<u32>,
    window: Window,
}

impl Budget {
    /// The limits of one address over `window`: the limits of a minute times its minutes, and the
    /// counts of now as they are.
    fn of(limits: &RateLimits, window: Window) -> Self {
        Self {
            queries: window.times(limits.queries_per_minute()),
            udp_queries: window.times(limits.udp_queries_per_minute()),
            resolutions: window.times(limits.resolutions_per_minute()),
            in_flight: limits.resolutions_in_flight().map(u32::from),
            open: limits.connections_open().map(u32::from),
            accepted: window.times(limits.connections_accepted()),
            window,
        }
    }

    /// The limits of `key`: an address's own, and eight times them for a prefix.
    fn scaled(self, key: Key) -> Self {
        let scale = |limit: Option<u32>| match key {
            Key::Address(_) => limit,
            Key::Prefix(_) => limit.map(|limit| limit.saturating_mul(PREFIX_FACTOR)),
        };
        Self {
            queries: scale(self.queries),
            udp_queries: scale(self.udp_queries),
            resolutions: scale(self.resolutions),
            in_flight: scale(self.in_flight),
            open: scale(self.open),
            accepted: scale(self.accepted),
            window: self.window,
        }
    }

    /// The limit of queries of `bar`.
    fn bar(self, bar: Bar) -> Option<u32> {
        match bar {
            Bar::Udp => self.udp_queries,
            Bar::Other => self.queries,
        }
    }
}

/// What one key has spent in its window, and what it is spending now.
#[derive(Debug, Clone, Copy)]
struct RateSpend {
    /// Queries of any kind, cached or not.
    queries: u32,
    /// Resolutions started, which is what a miss costs.
    resolutions: u32,
    /// Resolutions running right now. Up and down rather than up alone, and a new window leaves
    /// it where it is.
    in_flight: u32,
    /// Connections accepted in the window, so opening and closing in a loop costs the budget.
    connections: u32,
    /// Connections open right now, counted the way `in_flight` is.
    open: u32,
    /// The start of the window.
    since: Instant,
    /// When the key last asked, which is what eviction reads.
    used: Instant,
    /// Which limits logged a refusal in this window already, one bit each.
    warned: u8,
    /// Which window of the key this is. It moves at each roll, so a refund of a charge of an
    /// earlier window takes nothing from this one.
    period: u32,
    /// Where the key sits in [`Keys::slots`].
    slot: usize,
}

impl RateSpend {
    fn fresh(now: Instant, slot: usize) -> Self {
        Self {
            queries: 0,
            resolutions: 0,
            in_flight: 0,
            connections: 0,
            open: 0,
            since: now,
            used: now,
            warned: 0,
            period: 0,
            slot,
        }
    }

    /// Start a new window where the old one ended: where it started `length` or more ago. The
    /// length is the one in force, so a longer one extends a window that runs, and a shorter one
    /// ends a window that is past. The counts of now stay.
    fn roll(&mut self, now: Instant, length: Duration) {
        if now.saturating_duration_since(self.since) >= length {
            self.queries = 0;
            self.resolutions = 0;
            self.connections = 0;
            self.since = now;
            self.warned = 0;
            self.period = self.period.wrapping_add(1);
        }
    }

    /// Charge `cost` where `budget` allows it, and answer the window it landed in. Or say which
    /// limit refused it and whether that is the first refusal of the window for that limit.
    fn charge(&mut self, cost: Cost, budget: Budget, now: Instant) -> Result<u32, (Limit, bool)> {
        self.roll(now, budget.window.length());
        // A window starts at the first thing it counts. The shared bucket is made with the
        // table, and a first use in the table's 59th second otherwise got a whole second budget
        // one second later. Found by review.
        if self.queries == 0 && self.resolutions == 0 && self.connections == 0 && self.warned == 0 {
            self.since = now;
        }
        self.used = now;
        if let Some(limit) = self.refusing(cost, budget) {
            let first = self.warned & limit.bit() == 0;
            self.warned |= limit.bit();
            return Err((limit, first));
        }
        match cost {
            Cost::Query(_) => self.queries = self.queries.saturating_add(1),
            Cost::Resolution => {
                self.resolutions = self.resolutions.saturating_add(1);
                self.in_flight = self.in_flight.saturating_add(1);
            }
            Cost::Connection => {
                self.connections = self.connections.saturating_add(1);
                self.open = self.open.saturating_add(1);
            }
        }
        Ok(self.period)
    }

    /// Which limit refuses `cost` now, if one does. The window must be rolled first.
    fn refusing(&self, cost: Cost, budget: Budget) -> Option<Limit> {
        let over = |count: u32, limit: Option<u32>| limit.is_some_and(|limit| count >= limit);
        match cost {
            // One count, tested against the bar of the query alone. A bar that is off refuses
            // nothing, and the query is still counted against the other bar.
            Cost::Query(bar) => over(self.queries, budget.bar(bar)).then_some(Limit::Queries),
            Cost::Resolution if over(self.resolutions, budget.resolutions) => {
                Some(Limit::Resolutions)
            }
            Cost::Resolution => over(self.in_flight, budget.in_flight).then_some(Limit::InFlight),
            Cost::Connection => (over(self.open, budget.open)
                || over(self.connections, budget.accepted))
            .then_some(Limit::Connections),
        }
    }

    /// Whether [`RateSpend::charge`] takes `cost` now, without charging it. It reads a copy, so the
    /// window, the counts and the warnings of this key stay as they are.
    fn admits(&self, cost: Cost, budget: Budget, now: Instant) -> bool {
        let mut probe = *self;
        probe.roll(now, budget.window.length());
        probe.refusing(cost, budget).is_none()
    }

    /// Whether this key has spent less than half of its resolutions of the window and of its
    /// resolutions in flight, which a prefetch needs. It reads a rolled copy, as
    /// [`RateSpend::admits`] does, so a refusal changes nothing: no count, no warning bit, no `used`.
    /// A limit of 1 has a half of 0, so it admits no prefetch.
    fn under_half(&self, budget: Budget, now: Instant) -> bool {
        let mut probe = *self;
        probe.roll(now, budget.window.length());
        let below = |count: u32, limit: Option<u32>| limit.is_none_or(|limit| count < limit / 2);
        below(probe.resolutions, budget.resolutions) && below(probe.in_flight, budget.in_flight)
    }

    /// One resolution or one connection of this key ended.
    fn release(&mut self, cost: Cost) {
        match cost {
            Cost::Query(_) => {}
            Cost::Resolution => self.in_flight = self.in_flight.saturating_sub(1),
            Cost::Connection => self.open = self.open.saturating_sub(1),
        }
    }

    /// One resolution or one connection of this key was charged in window `period` and never
    /// started. The count of now always comes back. The count of the window comes back where that
    /// window still runs: a window that rolled between the charge and the refund has counts of
    /// other charges alone.
    fn refund(&mut self, cost: Cost, period: u32) {
        if self.period == period {
            match cost {
                Cost::Query(_) => {}
                Cost::Resolution => self.resolutions = self.resolutions.saturating_sub(1),
                Cost::Connection => self.connections = self.connections.saturating_sub(1),
            }
        }
        self.release(cost);
    }

    /// Add the counts of `address` to this entry of its prefix, in a regroup: the counts of its
    /// window, and its counts of now. The entry was last used when its latest address was.
    fn add(&mut self, address: &Self) {
        self.queries = self.queries.saturating_add(address.queries);
        self.resolutions = self.resolutions.saturating_add(address.resolutions);
        self.connections = self.connections.saturating_add(address.connections);
        self.in_flight = self.in_flight.saturating_add(address.in_flight);
        self.open = self.open.saturating_add(address.open);
        self.used = self.used.max(address.used);
    }

    /// Whether the entry holds a count of now, which a permit gives back.
    fn is_live(&self) -> bool {
        self.in_flight > 0 || self.open > 0
    }

    /// Whether eviction may take this entry: nothing running, and its window ended or it is under
    /// half of every limit. An entry over a limit is pinned until its window ends, so an attacker
    /// who invents a million keys cannot evict the entry of the client being limited. One just
    /// under a limit is held too, so an attacker cannot force its own entry out and start a fresh
    /// window. One with a resolution running is held, or its guard gives back a slot nobody took.
    /// The count of queries is read against both of its bars, so the smallest bar that is on
    /// decides, whatever the transport of the charge that looks for room: a flood over TCP cannot
    /// evict an entry that the bar of UDP holds.
    fn evictable(&self, budget: Budget, now: Instant) -> bool {
        // Twice the count against the limit, so an odd limit rounds half up rather than down.
        // With a limit of three, one query pinned an entry. Found by review.
        let under = |count: u32, limit: Option<u32>| {
            limit.is_none_or(|limit| count.saturating_mul(2) < limit)
        };
        !self.is_live()
            && (now.saturating_duration_since(self.since) >= budget.window.length()
                || (under(self.queries, budget.queries)
                    && under(self.queries, budget.udp_queries)
                    && under(self.resolutions, budget.resolutions)
                    && under(self.connections, budget.accepted)))
    }
}

/// Where a charge landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Landed {
    /// In the key's own entry.
    Tracked,
    /// In the shared bucket of the key's shard.
    Shared,
    /// Nowhere: a prefix the full table had no room for.
    Skipped,
}

/// Where the two charges of one client landed: its address, and then its prefix. A prefix is
/// `Skipped` where its address landed in the shared bucket, which stands for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Charged {
    address: Landed,
    prefix: Landed,
}

/// The table.
#[derive(Debug)]
struct Keys {
    spends: HashMap<Key, RateSpend>,
    /// Every key, so eviction can draw a sample by position.
    slots: Vec<Key>,
    /// Where a key goes when the table is full and nothing can be evicted. It carries the limits
    /// of one address, so a table an attacker filled costs the untracked clients one shared budget
    /// between them. It neither denies them nor lets them through unmeasured.
    shared: RateSpend,
    /// Turns the draws of a sample, so two evictions look at different entries.
    draws: u64,
    /// The most keys held, which is [`MOST_KEYS`] outside a test.
    most: usize,
}

/// What the lock of the table holds: the window, the grouping of the clients, and the epoch of
/// that grouping, which each regroup moves on by one.
#[derive(Debug, Clone, Copy)]
struct Shape {
    window: Window,
    grouping: Grouping,
    epoch: u64,
}

/// How much each client has asked in its window.
#[derive(Debug)]
pub struct RateTable {
    shards: Vec<Mutex<Keys>>,
    hasher: RandomState,
    /// The window, the grouping and its epoch in force. Each public call takes the read side once,
    /// at its start, builds one [`Budget`] from it, and holds it to its end, the refund of a
    /// refused prefix included. So a change waits for the calls that run, and no call reads two
    /// shapes. The drop of a counted [`Permit`] takes the read side too, before any lock of a
    /// shard, so it gives back wholly before a regroup or wholly after it. No inner function takes
    /// it again: the `RwLock` of std lets a waiting writer go first, so a nested read waits for the
    /// writer, which waits for the outer read. So no permit drops while its thread holds this
    /// lock, and debug builds check it (see [`tripwire`]).
    shape: RwLock<Shape>,
    /// The connections open now of each IPv6 `/48`, by the first address of the network: the third
    /// key of a connection. Apart from the shards, with no window, no eviction and no regroup: an
    /// entry lives while a connection of its network is open, so the map holds no more entries than
    /// the listeners hold connections. Its lock is taken alone, or inside the read of the shape,
    /// and never around another lock.
    networks: Mutex<HashMap<Ipv6Addr, Network>>,
    /// What a test runs at a stage of a call.
    #[cfg(test)]
    hook: Mutex<Option<Hook>>,
}

/// What one IPv6 `/48` holds now.
#[derive(Debug, Clone, Copy)]
struct Network {
    /// Its connections open now.
    open: u32,
    /// When a refusal of the network last wrote a line, so a flood writes one a window.
    warned: Option<Instant>,
}

/// What a test runs at a stage of a call, with the stage.
#[cfg(test)]
#[derive(Clone)]
struct Hook(Arc<HookFn>);

/// The function of a [`Hook`].
#[cfg(test)]
type HookFn = dyn Fn(&RateTable, Stage) + Send + Sync;

#[cfg(test)]
impl std::fmt::Debug for Hook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hook")
    }
}

/// Where a call of the table runs the hook of a test.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// In a charge, between the address and the prefix, under the read side.
    Between,
    /// In the drop of a permit, after it read the epoch and before it gives back, under the read
    /// side.
    Snapshot,
    /// In the drop of a permit, after its address got its count back and before its prefix.
    Address,
    /// In a prefetch, after both keys passed the half check and before either is charged, with
    /// the locks of their shards held and under the read side. A hook here must not lock those
    /// shards.
    Checked,
}

impl Default for RateTable {
    fn default() -> Self {
        Self::holding(MOST_KEYS, SHARDS)
    }
}

/// A resolution a client is running, or a connection it holds open, which gives its place back
/// when it drops.
///
/// Held by whoever does the work: the task that resolves, or the task that serves the
/// connection. So a leader whose client went away still counts until the resolution ends, which
/// is the burst the in-flight limit bounds.
#[derive(Debug)]
pub struct Permit {
    cost: Cost,
    /// Where a counted permit landed. `None` for a permit no limit counts.
    held: Option<Held>,
    /// The place of a connection in the count of its IPv6 `/48`. `None` for an IPv4 client, and
    /// for every permit but a counted connection.
    seat: Option<Seat>,
}

/// The place of one connection in the count of its IPv6 `/48`, which gives it back when it drops,
/// on every path: the end of the connection, a refusal by another key, a cancel and a panic.
#[derive(Debug)]
struct Seat {
    table: Arc<RateTable>,
    network: Ipv6Addr,
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.table.leave(self.network);
    }
}

/// Where the charges of a counted permit landed, and the epoch of the grouping they read.
#[derive(Debug)]
struct Held {
    table: Arc<RateTable>,
    client: IpAddr,
    charged: Charged,
    epoch: u64,
}

impl Permit {
    /// A permit no limit counts.
    fn free(cost: Cost) -> Self {
        Self {
            cost,
            held: None,
            seat: None,
        }
    }

    /// A connection permit no limit counts, for a sender the operator exempts from the
    /// per-client cap: a reverse proxy in `http_trust` carries the connections of many clients.
    /// The cap of the listener still holds it.
    #[must_use]
    pub fn uncounted_connection() -> Self {
        Self::free(Cost::Connection)
    }

    /// A resolution permit no limit counts, for a resolution that no client asked for: the
    /// lookups of the flattening task. The cap on
    /// resolutions still holds it.
    #[must_use]
    pub fn uncounted_resolution() -> Self {
        Self::free(Cost::Resolution)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        // The network first: its count takes no lock of the shape, so a release that the check
        // of a debug build skips below still gives it back.
        drop(self.seat.take());
        if let Some(held) = &self.held {
            held.table.give_back(held, self.cost);
        }
    }
}

/// A read of the shape, which debug builds mark as held by this thread.
struct ShapeRead<'a> {
    shape: RwLockReadGuard<'a, Shape>,
    _holding: tripwire::Holding,
}

impl Deref for ShapeRead<'_> {
    type Target = Shape;

    fn deref(&self) -> &Shape {
        &self.shape
    }
}

/// What one regroup did, for its log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Regrouped {
    from: Grouping,
    to: Grouping,
    kept: usize,
    dropped: usize,
}

impl RateTable {
    /// A table of at most `most` keys over `shards` shards, each holding its share. For a test
    /// alone, which needs a bound it can fill; this module and the tests of the crate use it.
    pub(crate) fn holding(most: usize, shards: usize) -> Self {
        let shards = shards.max(1);
        let now = Instant::now();
        Self {
            shards: (0..shards)
                .map(|_| {
                    Mutex::new(Keys {
                        spends: HashMap::new(),
                        slots: Vec::new(),
                        shared: RateSpend::fresh(now, usize::MAX),
                        draws: 0,
                        most: (most / shards).max(1),
                    })
                })
                .collect(),
            hasher: RandomState::new(),
            shape: RwLock::new(Shape {
                window: Window::ONE_MINUTE,
                grouping: Grouping::DEFAULT,
                epoch: 0,
            }),
            networks: Mutex::new(HashMap::new()),
            #[cfg(test)]
            hook: Mutex::new(None),
        }
    }

    /// An empty table that counts over `window` and groups by `grouping`, for a service a builder
    /// makes: it has a policy of its own, so it has a table of its own.
    pub(crate) fn with_shape(window: Window, grouping: Grouping) -> Self {
        let table = Self::default();
        {
            let mut shape = table.shape.write().unwrap_or_else(PoisonError::into_inner);
            shape.window = window;
            shape.grouping = grouping;
        }
        table
    }

    /// The window in force, for a test. A call of the table reads it once through its guard.
    #[cfg(test)]
    fn window(&self) -> Window {
        self.read().window
    }

    /// The grouping and its epoch in force, for a test.
    #[cfg(test)]
    fn grouping(&self) -> (Grouping, u64) {
        let shape = self.read();
        (shape.grouping, shape.epoch)
    }

    /// Put `window` in force for every key at once, and keep the grouping, for a test. The reload
    /// calls [`RateTable::set_shape_and`].
    #[cfg(test)]
    fn set_window(&self, window: Window) {
        self.shape
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .window = window;
    }

    /// Group by `grouping` with the limits of `limits`, and keep the window, for a test.
    #[cfg(test)]
    fn regroup(&self, grouping: Grouping, limits: &RateLimits, now: Instant) -> Option<Regrouped> {
        let mut shape = self.shape.write().unwrap_or_else(PoisonError::into_inner);
        let _holding = tripwire::Holding::of(self.address());
        self.rebuild(&mut shape, grouping, limits, now)
    }

    /// Put `window` and `grouping` in force for every key at once, then `publish`, all under one
    /// write guard, so no call of the table runs between them. In this order:
    ///
    /// 1. The window. A key's window ends at its start plus this length: a longer one extends
    ///    each window that runs, with its counts, and a shorter one ends each window whose start
    ///    plus it is past, at the next charge of that key. No entry is touched for it.
    /// 2. Where the grouping changes, the regroup of [`RateTable::rebuild`], with the limits of
    ///    the new policy, and the next epoch.
    /// 3. The grouping of `suppressed`, and `generation`, the cache generation of the policy. The
    ///    lock order is this shape, then the suppression.
    /// 4. `publish`. The reload stores its policy here, so a query that loads the new policy reads
    ///    the new window, the new grouping and the new suppression. A query that loaded the old
    ///    policy before and reaches the table after counts the limits of a minute of that policy
    ///    over the new window and the new grouping.
    ///
    /// `publish` must not call the table, and must drop no counted [`Permit`] of it, or it waits
    /// for itself. Debug builds panic where it drops one. A regroup writes its line once the write
    /// guard is gone.
    pub(crate) fn set_shape_and<T>(
        &self,
        window: Window,
        grouping: Grouping,
        limits: &RateLimits,
        (suppressed, generation): (&Suppressed, Generation),
        publish: impl FnOnce() -> T,
    ) -> T {
        let (published, regrouped) = {
            let mut shape = self.shape.write().unwrap_or_else(PoisonError::into_inner);
            let _holding = tripwire::Holding::of(self.address());
            shape.window = window;
            let regrouped = self.rebuild(&mut shape, grouping, limits, Instant::now());
            suppressed.regroup(grouping, generation);
            (publish(), regrouped)
        };
        if let Some(regrouped) = regrouped {
            tracing::info!(
                from = %format!("{}/{}", regrouped.from.v4, regrouped.from.v6),
                to = %format!("{}/{}", regrouped.to.v4, regrouped.to.v6),
                kept = regrouped.kept,
                dropped = regrouped.dropped,
                "the rate limits group clients by a new prefix, and each prefix starts its window \
                 again from the counts of its addresses"
            );
        }
        published
    }

    /// Put `window` and `grouping` in force for this table, as [`RateTable::set_shape_and`] does,
    /// with no log line and nothing published. For the table of strangers, which a reload shapes
    /// inside the guard of the table of the clients this server resolves for, so a query that reads
    /// the new policy reads the new shape of both. That one regroup has its line already.
    pub(crate) fn set_shape_beside(&self, window: Window, grouping: Grouping, limits: &RateLimits) {
        let mut shape = self.shape.write().unwrap_or_else(PoisonError::into_inner);
        let _holding = tripwire::Holding::of(self.address());
        shape.window = window;
        let _ = self.rebuild(&mut shape, grouping, limits, Instant::now());
    }

    /// Group the clients by `grouping`, where it is not the grouping of `shape`: drop every prefix
    /// entry, and build new ones from the address entries (a live regroup keeps the counts of what
    /// runs). Runs under the write guard of `shape`, so no charge and no permit runs, and takes the
    /// lock of one shard at a time.
    ///
    /// Each address entry is rolled first with the window of `shape`, so a window that ended adds
    /// nothing. It adds its counts, of its window and of now, to the entry of its new prefix, whose
    /// window starts at `now`. Eviction never takes an address with a count of now, so the counts of
    /// now of each new prefix are those of its addresses, which is what each permit gives back.
    /// Every new prefix with a count of now is kept, past the bound of its shard if it has to be.
    /// The others fill the room of their shard: first those that eviction cannot take under
    /// `limits`, then the most recently used. The rest are dropped, and start afresh.
    fn rebuild(
        &self,
        shape: &mut Shape,
        grouping: Grouping,
        limits: &RateLimits,
        now: Instant,
    ) -> Option<Regrouped> {
        if shape.grouping == grouping {
            return None;
        }
        let length = shape.window.length();
        let mut sums: HashMap<Prefix, RateSpend> = HashMap::new();
        for shard in &self.shards {
            let mut keys = lock(shard);
            let keys = &mut *keys;
            keys.spends.retain(|key, _| matches!(key, Key::Address(_)));
            keys.slots.clear();
            for (key, spend) in &mut keys.spends {
                spend.slot = keys.slots.len();
                keys.slots.push(*key);
                let Key::Address(address) = *key else {
                    continue;
                };
                spend.roll(now, length);
                sums.entry(prefix_within(address, grouping))
                    .or_insert_with(|| RateSpend {
                        used: spend.used,
                        ..RateSpend::fresh(now, 0)
                    })
                    .add(spend);
            }
        }
        let budget = Budget::of(limits, shape.window);
        let (live, mut rest): (Vec<_>, Vec<_>) =
            sums.into_iter().partition(|(_, spend)| spend.is_live());
        let mut kept = live.len();
        for (prefix, spend) in live {
            let key = Key::Prefix(prefix);
            self.lock(key).put(key, spend);
        }
        rest.sort_by_key(|(prefix, spend)| {
            (
                spend.evictable(budget.scaled(Key::Prefix(*prefix)), now),
                Reverse(spend.used),
            )
        });
        let mut dropped = 0;
        for (prefix, spend) in rest {
            let key = Key::Prefix(prefix);
            let mut keys = self.lock(key);
            if keys.spends.len() < keys.most {
                keys.put(key, spend);
                kept += 1;
            } else {
                dropped += 1;
            }
        }
        let from = shape.grouping;
        shape.grouping = grouping;
        shape.epoch = shape.epoch.wrapping_add(1);
        Some(Regrouped {
            from,
            to: grouping,
            kept,
            dropped,
        })
    }

    fn read(&self) -> ShapeRead<'_> {
        let shape = self.shape.read().unwrap_or_else(PoisonError::into_inner);
        ShapeRead {
            shape,
            _holding: tripwire::Holding::of(self.address()),
        }
    }

    /// Where this table sits in memory, which names it to the tripwire of debug builds.
    fn address(&self) -> usize {
        std::ptr::from_ref(self).addr()
    }

    /// Charge one query from `client` that came over `transport`, or say which key refused it.
    ///
    /// The address is tested and charged first, and only a query it let through is charged to
    /// the prefix. Charging both at once let one address spend the prefix budget and deny every
    /// neighbour, which is what two keys exist to prevent.
    ///
    /// Every query adds to one count, and is tested against the bar of its transport: the bar of
    /// UDP for plain UDP, and the other bar for the rest. A bar of zero is off for
    /// its transports, and its queries are still counted where the other bar is on. Only where
    /// both bars are off is nothing counted. A client `limits` exempts is never counted.
    pub fn charge_query(
        &self,
        client: IpAddr,
        transport: Transport,
        limits: &RateLimits,
        now: Instant,
    ) -> Result<(), Over> {
        let off =
            limits.queries_per_minute().is_none() && limits.udp_queries_per_minute().is_none();
        if off || limits.bypasses(client) {
            return Ok(());
        }
        let shape = self.read();
        let budget = Budget::of(limits, shape.window);
        let cost = Cost::Query(Bar::of(transport));
        self.charge_both(client, cost, budget, shape.grouping, now)
            .map(|_| ())
    }

    /// Start one resolution for `client`, or say which key and which limit refused it.
    ///
    /// The count of the window goes up, and so does the count running, which the permit brings
    /// back down when it drops. A prefix that refuses takes back what its address was charged,
    /// so a refused query holds nothing.
    pub fn start_resolution(
        self: &Arc<Self>,
        client: IpAddr,
        limits: &RateLimits,
        now: Instant,
    ) -> Result<Permit, Over> {
        self.permit(client, limits, Cost::Resolution, now)
    }

    /// Admit one prefetch paid for by `client`, or refuse it with nothing counted.
    ///
    /// A prefetch spends only the first half of the client's resolution budget. Each place that
    /// it charges is tested under half of the resolutions of the window and half of the
    /// resolutions in flight, before anything is charged: the address where its charge lands, and
    /// the prefix unless the address lands in the shared bucket, which stands for both. The two
    /// shards stay locked from the test to the charge, so prefetches
    /// that run at once cannot pass the half together, and a refusal charges nothing, evicts
    /// nothing and sets no warning bit: the line of a real refusal later in the window still
    /// comes. Where both are under half, the charge is what `start_resolution` charges, and it
    /// cannot reach a limit. A client in `rate_bypass`, and limits that are off, pay nothing, as
    /// they pay nothing for a miss.
    pub fn start_prefetch(
        self: &Arc<Self>,
        client: IpAddr,
        limits: &RateLimits,
        now: Instant,
    ) -> Option<Permit> {
        let shape = self.read();
        let budget = Budget::of(limits, shape.window);
        let off = budget.resolutions.is_none() && budget.in_flight.is_none();
        if off || limits.bypasses(client) {
            return Some(Permit::free(Cost::Resolution));
        }
        let charged = self.charge_half(client, budget, shape.grouping, now)?;
        let epoch = shape.epoch;
        // The guard goes before the permit is made, so no path of this call can drop a permit
        // under it.
        drop(shape);
        Some(self.counted(Cost::Resolution, client, charged, epoch))
    }

    /// Charge one resolution to the address and then to the prefix of `client` by `grouping`,
    /// where both are under half of their budget, and answer where each landed. `None` charges
    /// nothing.
    ///
    /// The shards of the two keys are locked together, in the order of their index, and once where
    /// they are one shard. Every other call of the table holds one shard at a time and waits for
    /// no other while it holds one, so this order cannot meet a reverse one. Under both locks, the
    /// test reads the address where its charge lands (see [`Keys::admits_half`]). Where that is
    /// the shared bucket, the charge skips the prefix, so the test does too.
    /// Otherwise it reads the prefix, and only then does the charge run. So no other call sees a
    /// count of this prefetch that a refusal takes back, and no real query is refused for it.
    fn charge_half(
        &self,
        client: IpAddr,
        budget: Budget,
        grouping: Grouping,
        now: Instant,
    ) -> Option<Charged> {
        let cost = Cost::Resolution;
        let address = Key::Address(client);
        let prefix = Key::Prefix(prefix_within(client, grouping));
        let mut pair = Pair::of(self, address, prefix);
        let lands = pair
            .address()
            .admits_half(address, budget, Full::Share, now)?;
        if lands != Landed::Shared {
            pair.prefix().admits_half(prefix, budget, Full::Skip, now)?;
        }
        #[cfg(test)]
        self.at(Stage::Checked);
        // Neither charge can refuse: each key is under half of a limit that it now meets, and the
        // address, once charged, runs a resolution, so the eviction of the prefix cannot take it.
        // Where one did, the address gets its charge back here, under the same locks.
        let (landed, period) = pair
            .address()
            .charge(address, cost, budget, Full::Share, now)
            .ok()?;
        if landed == Landed::Shared {
            return Some(Charged {
                address: landed,
                prefix: Landed::Skipped,
            });
        }
        match pair.prefix().charge(prefix, cost, budget, Full::Skip, now) {
            Ok((prefix, _)) => Some(Charged {
                address: landed,
                prefix,
            }),
            Err(_) => {
                pair.address().refund(address, landed, period, cost);
                None
            }
        }
    }

    /// Admit one connection from `client`, or say which key refused it.
    ///
    /// The same shape as a resolution: the count of the window goes up, and so does the count
    /// open, which the permit brings back down when the connection closes. An IPv6 client is
    /// held by a third key too, the `/48` around it, to [`NETWORK_CONNECTIONS`] open at once. That
    /// key is read first, and a refusal by it charges nothing to the address or the prefix.
    pub fn open_connection(
        self: &Arc<Self>,
        client: IpAddr,
        limits: &RateLimits,
        now: Instant,
    ) -> Result<Permit, Over> {
        self.permit(client, limits, Cost::Connection, now)
    }

    /// Whether [`RateTable::open_connection`] admits `client` now, without taking a permit. The
    /// address and its prefix are read as a charge reads them, and nothing is counted. A QUIC
    /// listener asks this before it proves an address, so a forged source address spends nobody's
    /// cap.
    pub fn admits_connection(&self, client: IpAddr, limits: &RateLimits, now: Instant) -> bool {
        if limits.connections_open().is_none() || limits.bypasses(client) {
            return true;
        }
        let shape = self.read();
        let budget = Budget::of(limits, shape.window);
        if !self.network_admits(client) {
            return false;
        }
        let address = Key::Address(client);
        // Bound first, so the address's lock is gone before the prefix's is taken. Two keys can
        // share a shard, as `charge_both` says.
        let landed = self
            .lock(address)
            .admits(address, Cost::Connection, budget, Full::Share, now);
        match landed {
            None => false,
            // The shared bucket stands for the prefix as well, as in a charge.
            Some(Landed::Shared) => true,
            Some(_) => {
                let prefix = Key::Prefix(prefix_within(client, shape.grouping));
                self.lock(prefix)
                    .admits(prefix, Cost::Connection, budget, Full::Skip, now)
                    .is_some()
            }
        }
    }

    /// A permit of `cost`, charged with the one budget of the shape that this call reads.
    fn permit(
        self: &Arc<Self>,
        client: IpAddr,
        limits: &RateLimits,
        cost: Cost,
        now: Instant,
    ) -> Result<Permit, Over> {
        let shape = self.read();
        let budget = Budget::of(limits, shape.window);
        let off = match cost {
            Cost::Query(_) => true,
            Cost::Resolution => budget.resolutions.is_none() && budget.in_flight.is_none(),
            Cost::Connection => budget.open.is_none(),
        };
        if off || limits.bypasses(client) {
            return Ok(Permit::free(cost));
        }
        // The seat of the network drops on each refusal below, under the read of the shape. Its
        // release takes the lock of the networks alone, so it waits for no writer of the shape.
        let seat = match cost {
            Cost::Connection => self.seat(client, budget.window, now)?,
            Cost::Query(_) | Cost::Resolution => None,
        };
        let charged = self.charge_both(client, cost, budget, shape.grouping, now)?;
        let epoch = shape.epoch;
        // The guard goes before the permit is made, so no path of this call can drop a permit
        // under it.
        drop(shape);
        let mut permit = self.counted(cost, client, charged, epoch);
        permit.seat = seat;
        Ok(permit)
    }

    /// Take a place in the count of the IPv6 `/48` of `client`, or say that the network holds
    /// [`NETWORK_CONNECTIONS`] open. An IPv4 client, and a peer in the mapped form, which names an
    /// IPv4 address, have no such key. The first refusal of a `window` writes the line.
    fn seat(
        self: &Arc<Self>,
        client: IpAddr,
        window: Window,
        now: Instant,
    ) -> Result<Option<Seat>, Over> {
        let Some(network) = network_of(client) else {
            return Ok(None);
        };
        let mut networks = lock_held(&self.networks);
        let entry = networks.entry(network).or_insert(Network {
            open: 0,
            warned: None,
        });
        if entry.open >= NETWORK_CONNECTIONS {
            let first = entry
                .warned
                .is_none_or(|at| now.saturating_duration_since(at) >= window.length());
            if first {
                entry.warned = Some(now);
            }
            return Err(Over {
                limit: Limit::Connections,
                scope: Scope::Network,
                key: IpAddr::V6(network),
                length: NETWORK_LENGTH,
                first,
            });
        }
        entry.open += 1;
        drop(networks);
        Ok(Some(Seat {
            table: Arc::clone(self),
            network,
        }))
    }

    /// Whether the IPv6 `/48` of `client` has a place for one more connection, without taking it.
    fn network_admits(&self, client: IpAddr) -> bool {
        network_of(client).is_none_or(|network| {
            lock_held(&self.networks)
                .get(&network)
                .is_none_or(|held| held.open < NETWORK_CONNECTIONS)
        })
    }

    /// Give back one place of `network`, and forget the network once none is left.
    fn leave(&self, network: Ipv6Addr) {
        let mut networks = lock_held(&self.networks);
        if let Some(held) = networks.get_mut(&network) {
            held.open = held.open.saturating_sub(1);
            if held.open == 0 {
                networks.remove(&network);
            }
        }
    }

    /// The connections open now of the `/48` of `client`, for a test.
    #[cfg(test)]
    fn network_open(&self, client: IpAddr) -> u32 {
        network_of(client)
            .and_then(|network| {
                lock_held(&self.networks)
                    .get(&network)
                    .map(|held| held.open)
            })
            .unwrap_or(0)
    }

    /// The permit of a charge that landed as `charged`, in the grouping of `epoch`.
    fn counted(
        self: &Arc<Self>,
        cost: Cost,
        client: IpAddr,
        charged: Charged,
        epoch: u64,
    ) -> Permit {
        Permit {
            cost,
            held: Some(Held {
                table: Arc::clone(self),
                client,
                charged,
                epoch,
            }),
            seat: None,
        }
    }

    /// Charge `cost` to the address and then to the prefix of `client` by `grouping`, and answer
    /// where each landed.
    fn charge_both(
        &self,
        client: IpAddr,
        cost: Cost,
        budget: Budget,
        grouping: Grouping,
        now: Instant,
    ) -> Result<Charged, Over> {
        let address = Key::Address(client);
        let (landed, period) = self
            .lock(address)
            .charge(address, cost, budget, Full::Share, now)
            .map_err(|(limit, first)| Over {
                limit,
                scope: Scope::Address,
                key: client,
                length: address_length(client),
                first,
            })?;
        #[cfg(test)]
        self.at(Stage::Between);
        // An address the full table could not hold was charged to the shared bucket, which
        // stands for its prefix as well. Charging the bucket twice for one query halved it.
        if landed == Landed::Shared {
            return Ok(Charged {
                address: landed,
                prefix: Landed::Skipped,
            });
        }
        let prefix = prefix_within(client, grouping);
        let key = Key::Prefix(prefix);
        // Bound first, so the prefix's lock is gone before the address's is taken again below.
        // Two keys can share a shard, and a lock held across the match locked it twice, which
        // deadlocks, and under the single flight's lock at that. Found by review.
        let charged = self.lock(key).charge(key, cost, budget, Full::Skip, now);
        match charged {
            Ok((prefix, _)) => Ok(Charged {
                address: landed,
                prefix,
            }),
            Err((limit, first)) => {
                self.refund(address, landed, period, cost);
                Err(Over {
                    limit,
                    scope: Scope::Prefix,
                    key: prefix.first,
                    length: prefix.length,
                    first,
                })
            }
        }
    }

    /// Take back a resolution or a connection `key` was charged for in window `period` and never
    /// started: the count of the window, where that window still runs, and the count running. A
    /// refused attempt otherwise spent the address's budget for something that never ran. Found by
    /// review. Another call can roll the window between the charge and this refund, and the count
    /// of the new window is then not this charge's. It runs inside the call, under
    /// its read of the shape, so no regroup comes between the charge and the refund.
    fn refund(&self, key: Key, landed: Landed, period: u32, cost: Cost) {
        self.lock(key).refund(key, landed, period, cost);
    }

    /// Give back the counts of now of a permit, which knows where it landed, under one read of the
    /// shape, so a regroup comes wholly before or wholly after.
    ///
    /// - An address in the shared bucket gives back to the bucket, and charged no prefix.
    /// - In the epoch of its charge, the grouping is the one of the charge, so the prefix is the
    ///   key it charged, and a prefix that was skipped gets nothing.
    /// - In a later epoch, the last regroup built the prefix of the address under the grouping in
    ///   force from the address entry, which still held this count, because eviction never takes
    ///   an address with a count of now. So that prefix gets it back, whatever the charge landed.
    fn give_back(&self, held: &Held, cost: Cost) {
        if !tripwire::may_release(self.address()) {
            return;
        }
        let shape = self.read();
        #[cfg(test)]
        self.at(Stage::Snapshot);
        let charged = held.charged;
        self.release(Key::Address(held.client), charged.address, cost);
        if charged.address == Landed::Shared {
            return;
        }
        #[cfg(test)]
        self.at(Stage::Address);
        let landed = match shape.epoch == held.epoch {
            true => charged.prefix,
            false => Landed::Tracked,
        };
        let prefix = Key::Prefix(prefix_within(held.client, shape.grouping));
        self.release(prefix, landed, cost);
    }

    /// Give back one running resolution or one open connection of `key`.
    fn release(&self, key: Key, landed: Landed, cost: Cost) {
        let mut keys = self.lock(key);
        match landed {
            Landed::Tracked => {
                if let Some(spend) = keys.spends.get_mut(&key) {
                    spend.release(cost);
                }
            }
            Landed::Shared => keys.shared.release(cost),
            Landed::Skipped => {}
        }
    }

    /// How many keys the table holds.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| lock(shard).spends.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self, key: Key) -> MutexGuard<'_, Keys> {
        lock(&self.shards[self.shard_of(key)])
    }

    /// The index of the shard of `key`.
    fn shard_of(&self, key: Key) -> usize {
        usize::try_from(self.hasher.hash_one(key)).unwrap_or(0) % self.shards.len()
    }

    /// Run the hook of a test at `stage`, where one is set. The hook is cloned out first, so its
    /// mutex is not held while it runs. A hook runs under the read of the shape at every stage, so
    /// a permit it drops panics in a debug build.
    #[cfg(test)]
    fn at(&self, stage: Stage) {
        let hook = lock_held(&self.hook).clone();
        if let Some(Hook(hook)) = hook {
            hook(self, stage);
        }
    }
}

impl crate::DnsService {
    /// Whether a connection of `client` over `transport` may take the reserve of a listener: the
    /// quarter of its cap that strangers cannot fill. It may where the recursion list that a query
    /// over `transport` reads allows `client`: `allow_recursion` for plain TCP, and
    /// `encrypted_allow_recursion` for the encrypted transports. The listener reads this once, at
    /// the accept, from the policy that runs, and the connection keeps what it read. A load
    /// balancer of `proxy_protocol_from` takes the reserve too, which the listener decides, since
    /// it knows whether it reads the PROXY header.
    pub fn takes_reserve(&self, client: IpAddr, transport: Transport) -> bool {
        self.inner
            .policy
            .load()
            .settings
            .recursion_for(transport)
            .allows(client)
    }
}

/// The check of debug builds that no counted permit drops while its thread holds the lock of the
/// shape of its table, read or write. Such a drop takes the read side, and waits for itself or for
/// a writer that waits for it, so the server hangs. Here it panics, with the address of the table.
/// The mark is a guard that drops on unwind too, so a panic leaves no mark behind, and a mark names
/// one table, so the lock of another table does not trip it.
#[cfg(debug_assertions)]
mod tripwire {
    use std::cell::RefCell;

    thread_local! {
        /// The tables whose shape lock this thread holds, one entry per guard.
        static HELD: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    /// The mark of one guard of the shape of the table at this address.
    pub(super) struct Holding(usize);

    impl Holding {
        pub(super) fn of(table: usize) -> Self {
            HELD.with_borrow_mut(|held| held.push(table));
            Self(table)
        }
    }

    impl Drop for Holding {
        fn drop(&mut self) {
            HELD.with_borrow_mut(|held| {
                if let Some(at) = held.iter().rposition(|table| *table == self.0) {
                    held.remove(at);
                }
            });
        }
    }

    /// Whether a permit of the table at `table` may take its shape lock to give back. Where this
    /// thread holds that lock, it panics. During the unwind of that panic, or of any other, it
    /// answers `false` rather than panic again, so a second permit that the unwind drops skips
    /// its release in place of waiting for the lock that its own thread holds.
    /// The first panic is the one that is reported. The counts of a skipped release stay, which
    /// is the cost of a fault that a debug build alone reaches.
    pub(super) fn may_release(table: usize) -> bool {
        let held = HELD.with_borrow(|held| held.contains(&table));
        if !held {
            return true;
        }
        if std::thread::panicking() {
            return false;
        }
        panic!(
            "a permit of the rate table at {table:#x} dropped while its thread holds the lock of \
             that table's shape, which waits for itself"
        );
    }
}

/// The twin of the check for a release build, which checks nothing.
#[cfg(not(debug_assertions))]
mod tripwire {
    pub(super) struct Holding;

    impl Holding {
        pub(super) fn of(_table: usize) -> Self {
            Self
        }
    }

    pub(super) fn may_release(_table: usize) -> bool {
        true
    }
}

fn lock(shard: &Mutex<Keys>) -> MutexGuard<'_, Keys> {
    match shard.lock() {
        Ok(keys) => keys,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The locks of the shards of one client's address and of its prefix, held together by a
/// prefetch: in the order of their index, and one lock where the two keys share a shard.
struct Pair<'a> {
    first: MutexGuard<'a, Keys>,
    /// The shard of the higher index, where the two keys are in two shards.
    second: Option<MutexGuard<'a, Keys>>,
    /// Whether the address is in the first shard.
    address_first: bool,
}

impl<'a> Pair<'a> {
    fn of(table: &'a RateTable, address: Key, prefix: Key) -> Self {
        let (at, other) = (table.shard_of(address), table.shard_of(prefix));
        let first = lock(&table.shards[at.min(other)]);
        let second = (at != other).then(|| lock(&table.shards[at.max(other)]));
        Self {
            first,
            second,
            address_first: at <= other,
        }
    }

    /// The shard of the address.
    fn address(&mut self) -> &mut Keys {
        match (&mut self.second, self.address_first) {
            (Some(second), false) => second,
            _ => &mut self.first,
        }
    }

    /// The shard of the prefix.
    fn prefix(&mut self) -> &mut Keys {
        match (&mut self.second, self.address_first) {
            (Some(second), true) => second,
            _ => &mut self.first,
        }
    }
}

/// What a new key does where its shard is full and nothing in it can go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Full {
    /// An address is charged to the shared bucket, which carries the limits of one address.
    Share,
    /// A prefix is not charged at all. Its address was, so the client is still held to the
    /// limit of one address. Charging the shared bucket at the address limit for a prefix let
    /// one busy prefix spend the bucket of every untracked client. Found by review.
    Skip,
}

impl Keys {
    /// Charge `key` against its own limits, which `budget` gives for an address and eight times
    /// that for a prefix, making room for it where it is new and the table is full. Answers where
    /// it landed and in which window of that entry.
    ///
    /// A new entry goes in only where the shard holds fewer than its bound after the one eviction
    /// of the charge. A regroup can leave a shard past its bound, and an eviction there makes no
    /// room, so the shard shrinks back one eviction at a time and never grows.
    fn charge(
        &mut self,
        key: Key,
        cost: Cost,
        budget: Budget,
        full: Full,
        now: Instant,
    ) -> Result<(Landed, u32), (Limit, bool)> {
        let own = budget.scaled(key);
        if let Some(spend) = self.spends.get_mut(&key) {
            return spend
                .charge(cost, own, now)
                .map(|period| (Landed::Tracked, period));
        }
        if self.spends.len() >= self.most {
            self.evict(budget, now);
        }
        if self.spends.len() >= self.most {
            return match full {
                Full::Share => self
                    .shared
                    .charge(cost, budget, now)
                    .map(|period| (Landed::Shared, period)),
                Full::Skip => Ok((Landed::Skipped, 0)),
            };
        }
        let spend = self.put(key, RateSpend::fresh(now, 0));
        spend
            .charge(cost, own, now)
            .map(|period| (Landed::Tracked, period))
    }

    /// Make `spend` the entry of `key`, at the end of the slots, and answer it.
    fn put(&mut self, key: Key, spend: RateSpend) -> &mut RateSpend {
        let slot = self.slots.len();
        self.slots.push(key);
        let entry = self.spends.entry(key).or_insert(spend);
        entry.slot = slot;
        entry
    }

    /// Whether [`Keys::charge`] takes `cost` for `key` now, and where it lands, without charging
    /// it or making an entry. A key the table does not hold is a fresh entry where there is room.
    /// Where the table is full, the address reads the shared bucket and the prefix is skipped, as
    /// a charge does where nothing can be evicted. A charge can evict instead, so this answer is
    /// the stricter of the two.
    fn admits(
        &self,
        key: Key,
        cost: Cost,
        budget: Budget,
        full: Full,
        now: Instant,
    ) -> Option<Landed> {
        let own = budget.scaled(key);
        let (admitted, landed) = match self.spends.get(&key) {
            Some(spend) => (spend.admits(cost, own, now), Landed::Tracked),
            None if self.spends.len() < self.most => (
                RateSpend::fresh(now, 0).admits(cost, own, now),
                Landed::Tracked,
            ),
            None => match full {
                Full::Share => (self.shared.admits(cost, budget, now), Landed::Shared),
                Full::Skip => (true, Landed::Skipped),
            },
        };
        admitted.then_some(landed)
    }

    /// Where [`Keys::charge`] of a prefetch of `key` lands now, where less than half of the
    /// resolutions of the window and of those in flight are spent there, or `None` where they are
    /// not. It charges nothing, evicts nothing and draws nothing, as
    /// [`Keys::admits`] does for a connection. It reads the place where the charge lands:
    ///
    /// - the entry of the key, against its own limits: `Tracked`;
    /// - a fresh entry, where the shard has room, or where it is at its bound and an eviction
    ///   takes an entry: `Tracked`. A fresh entry passes unless a limit is 1;
    /// - for an address with no room, the shared bucket, against the limits of one address:
    ///   `Shared`;
    /// - for a prefix with no room, nothing: its charge is skipped, so it passes as `Skipped`.
    ///
    /// A charge of the address that runs next under the same lock draws the same sample, so it
    /// lands where this read. A prefix in the shard of its address is read before the address is
    /// charged, and that charge can take the last room or evict the entry of the prefix. The prefix
    /// then lands in a fresh entry or is skipped, and both pass, so the answer still holds, though
    /// its place can differ.
    fn admits_half(&self, key: Key, budget: Budget, full: Full, now: Instant) -> Option<Landed> {
        let own = budget.scaled(key);
        if let Some(spend) = self.spends.get(&key) {
            return spend.under_half(own, now).then_some(Landed::Tracked);
        }
        let room = self.spends.len() < self.most
            || (self.spends.len() == self.most && self.victim(budget, now).0.is_some());
        match (room, full) {
            (true, _) => RateSpend::fresh(now, 0)
                .under_half(own, now)
                .then_some(Landed::Tracked),
            (false, Full::Share) => self
                .shared
                .under_half(budget, now)
                .then_some(Landed::Shared),
            (false, Full::Skip) => Some(Landed::Skipped),
        }
    }

    /// Take back a resolution or a connection that `key` was charged for in window `period` and
    /// never started, where it landed (see [`RateTable::refund`]).
    fn refund(&mut self, key: Key, landed: Landed, period: u32, cost: Cost) {
        match landed {
            Landed::Tracked => {
                if let Some(spend) = self.spends.get_mut(&key) {
                    spend.refund(cost, period);
                }
            }
            Landed::Shared => self.shared.refund(cost, period),
            Landed::Skipped => {}
        }
    }

    /// Drop the least recently used of a sample of entries that eviction may take. Answers
    /// whether one went. Each entry is read against its own limits, from the address `budget`.
    fn evict(&mut self, budget: Budget, now: Instant) -> bool {
        let (oldest, draws) = self.victim(budget, now);
        self.draws = draws;
        let Some(key) = oldest else {
            return false;
        };
        self.remove(key);
        true
    }

    /// The entry that [`Keys::evict`] would drop now, and the turn of the draws after its sample.
    /// It changes nothing, so a prefetch can read it and evict only once it is admitted.
    fn victim(&self, budget: Budget, now: Instant) -> (Option<Key>, u64) {
        let mut draws = self.draws;
        let mut oldest: Option<(Instant, Key)> = None;
        for _ in 0..SAMPLE {
            draws = draws.wrapping_add(1);
            let index = usize::try_from(mix(draws)).unwrap_or(0) % self.slots.len().max(1);
            let Some(key) = self.slots.get(index).copied() else {
                continue;
            };
            let Some(spend) = self.spends.get(&key) else {
                continue;
            };
            if spend.evictable(budget.scaled(key), now)
                && oldest.is_none_or(|(used, _)| spend.used < used)
            {
                oldest = Some((spend.used, key));
            }
        }
        (oldest.map(|(_, key)| key), draws)
    }

    fn remove(&mut self, key: Key) {
        let Some(spend) = self.spends.remove(&key) else {
            return;
        };
        self.slots.swap_remove(spend.slot);
        if let Some(moved) = self.slots.get(spend.slot).copied()
            && let Some(entry) = self.spends.get_mut(&moved)
        {
            entry.slot = spend.slot;
        }
    }
}

/// The prefix a peer of this server is counted by beside its own address: a `/24` for IPv4 and a
/// `/56` for IPv6, held as its first address. The limits of a zone transfer count by it, and so
/// does the plan of the NOTIFY rounds of the binary, which keeps near them. They limit the peers of
/// this server, not its clients, so the grouping of the policy does not change it.
pub fn prefix_of(client: IpAddr) -> IpAddr {
    prefix_within(client, Grouping::DEFAULT).first
}

/// A number to index the slot list with. Not from a random generator, for the reason the
/// delegation store gives: the list is private and its order comes from insertion, so nothing
/// outside can steer where a draw lands.
fn mix(draw: u64) -> u64 {
    let mut state = draw.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    state ^= state >> 33;
    state = state.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    state ^= state >> 29;
    state
}

/// How many resolutions run at once across every client, and a cap on it.
///
/// Outside the policy snapshot, because a reload replaces the snapshot, and a count inside it
/// forgot every resolution in flight, so the cap was passed by as many as were running.
#[derive(Debug, Default)]
pub struct Capacity {
    running: std::sync::atomic::AtomicUsize,
}

/// One resolution's place under the cap, given back when it drops.
#[derive(Debug)]
pub struct Running {
    capacity: Arc<Capacity>,
}

impl Capacity {
    /// A place for one more resolution where fewer than `cap` run, or `None` where the server is
    /// full.
    pub fn start(self: &Arc<Self>, cap: usize) -> Option<Running> {
        use std::sync::atomic::Ordering;
        self.running
            .try_update(Ordering::AcqRel, Ordering::Acquire, |running| {
                (running < cap).then_some(running + 1)
            })
            .ok()?;
        metrics::gauge!(crate::telemetry::RESOLUTIONS_IN_FLIGHT).increment(1.0);
        Some(Running {
            capacity: Arc::clone(self),
        })
    }

    /// How many resolutions run right now.
    pub fn running(&self) -> usize {
        self.running.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.capacity
            .running
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        metrics::gauge!(crate::telemetry::RESOLUTIONS_IN_FLIGHT).decrement(1.0);
    }
}

/// How long a costly failure keeps its client's prefix from walking the same name again. One
/// second is the floor RFC 9520 section 3.2 sets for a failure entry.
pub const SUPPRESSION: Duration = Duration::from_secs(1);

/// The most failures the suppression table holds, over all its shards. A flood of distinct failing
/// names in one second fills it. Then the holds that ended go first, and where none did, the half
/// of the whole table that a query met least recently.
const MOST_SUPPRESSED: usize = 4096;

/// The shard count of the suppression table where the machine cannot say how many cores it has.
const FALLBACK_SHARDS: usize = 8;

/// The key of one held failure: the prefix that asked, the name and the type. The table owns its
/// names, and a lookup borrows the name of the query ([`find_held`]).
type HeldKey<'a> = (Prefix, Name<'a>, RecordType);

/// The names whose resolution failed at a cost a moment ago, per client prefix.
///
/// A failure this server caused is not cached, because it says nothing about the name. So a client
/// asking one name that spends the walk's budget each time walks again each time, and a rate limit
/// catches the hundredth of those and not the second. This holds one such failure for one second,
/// for the prefix that asked: the name is denied to nobody else. The scope is the prefix of the
/// grouping in force rather than the address, so a client with a whole `/64` cannot walk the same
/// failing name once per address. With `"32/128"` the
/// prefix is the address.
///
/// Every client miss asks this table, so it is split into shards by the hash of the name, as the
/// answer cache is: a cold cache or a flood of random names asks many shards, not one lock. A
/// call holds one shard and never two. The bound is one count over all the shards, so one failing
/// name asked from many prefixes can take the whole table, as it could before the split: a share
/// of one shard let those prefixes push each other out and walk the name again. Each shard keeps
/// the grouping beside its holds, so a hold always reads one grouping, whichever policy its query
/// loaded. [`RateTable::set_shape_and`] sets it in each shard in turn, under the write side of the
/// shape, so the lock order is the shape, then one shard. No call here takes the shape, and none
/// holds a shard across an await.
///
/// Each shard keeps the cache generation in force beside its grouping too, and a write or a read
/// of another generation does nothing. A hold rests on the zones and the routes of the policy that
/// its query loaded, and a change of the stop of a secondary moves the generation. So a writer of
/// the old policy that resumes after the move writes nothing, and a reader of the old policy reads
/// nothing.
#[derive(Debug)]
pub struct Suppressed {
    shards: Box<[Mutex<Holds>]>,
    /// The hash of a name that picks its shard, seeded for each table, so nobody outside can aim
    /// names at one shard. A hasher of its own, apart from the one of each map.
    hasher: RandomState,
    /// The holds over all the shards. A new hold takes a place under the lock of its shard before
    /// it goes in, and a drop gives the places back under the lock of its shard.
    count: std::sync::atomic::AtomicUsize,
    /// The most holds over all the shards, which is [`MOST_SUPPRESSED`] outside a test.
    most: usize,
    /// What a test runs once a cut of a full table has kept its place, with no shard held.
    #[cfg(test)]
    after_room: RoomHook,
    /// What a test runs once at the start of the next write of a hold, with no shard held.
    #[cfg(test)]
    before_write: RoomHook,
    /// What a test runs in a cut of the older half, after it read the times and before it drops,
    /// with no shard held.
    #[cfg(test)]
    after_read: RoomHook,
    /// What a test runs in the drop of a cut of the older half, before it asks for a place ahead
    /// of each shard, with the count of shards it reached before and no shard held.
    #[cfg(test)]
    before_shard: ShardHook,
}

/// What a test runs once at [`Suppressed`]'s `after_room` or `after_read`.
#[cfg(test)]
#[derive(Default)]
struct RoomHook(Mutex<Option<Box<RoomFn>>>);

/// The function of a [`RoomHook`].
#[cfg(test)]
type RoomFn = dyn FnOnce(&Suppressed) + Send;

#[cfg(test)]
impl std::fmt::Debug for RoomHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoomHook")
    }
}

/// What a test runs at [`Suppressed`]'s `before_shard`, each time it is reached.
#[cfg(test)]
#[derive(Default)]
struct ShardHook(Mutex<Option<Box<ShardFn>>>);

/// The function of a [`ShardHook`].
#[cfg(test)]
type ShardFn = dyn FnMut(&Suppressed, usize) + Send;

#[cfg(test)]
impl std::fmt::Debug for ShardHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShardHook")
    }
}

/// Drop from `map` the holds that ended by `now`, and say how many went.
fn drop_ended(map: &mut HashMap<HeldKey<'static>, Hold>, now: Instant) -> usize {
    let before = map.len();
    map.retain(|_, hold| hold.until > now);
    before - map.len()
}

/// The held failures of one shard, the grouping their prefixes are of, and the cache generation
/// they were written under.
#[derive(Debug)]
struct Holds {
    grouping: Grouping,
    generation: Generation,
    map: HashMap<HeldKey<'static>, Hold>,
}

/// One held failure.
#[derive(Debug)]
struct Hold {
    until: Instant,
    /// When a query last met it, which is what eviction reads. A cell, so a lookup writes it
    /// through the shared view of the map that its borrowed key reads.
    used: Cell<Instant>,
}

impl Default for Suppressed {
    fn default() -> Self {
        Self::grouped(Grouping::DEFAULT)
    }
}

impl Suppressed {
    /// An empty table of holds whose prefixes are of `grouping`, at the first cache generation of
    /// a service.
    pub(crate) fn grouped(grouping: Grouping) -> Self {
        Self::sharded(grouping, shard_count(), MOST_SUPPRESSED)
    }

    /// An empty table of holds for the policy that a builder makes: its grouping and its cache
    /// generation.
    pub(crate) fn of(policy: &crate::policy::Policy) -> Self {
        let table = Self::grouped(policy.settings.rate_prefix);
        table.regroup(policy.settings.rate_prefix, policy.cache_generation);
        table
    }

    /// The same, over `shards` shards (a power of two at the least one) that hold `most` together.
    fn sharded(grouping: Grouping, shards: usize, most: usize) -> Self {
        let shards = shards.max(1).next_power_of_two();
        Self {
            shards: (0..shards)
                .map(|_| {
                    Mutex::new(Holds {
                        grouping,
                        generation: crate::policy::Policy::FIRST_CACHE_GENERATION,
                        map: HashMap::new(),
                    })
                })
                .collect(),
            hasher: RandomState::new(),
            count: std::sync::atomic::AtomicUsize::new(0),
            most: most.max(1),
            #[cfg(test)]
            after_room: RoomHook::default(),
            #[cfg(test)]
            before_write: RoomHook::default(),
            #[cfg(test)]
            after_read: RoomHook::default(),
            #[cfg(test)]
            before_shard: ShardHook::default(),
        }
    }

    /// The index of the shard of `name`. The count is a power of two, so the mask is the modulo.
    fn index(&self, name: &Name<'_>) -> usize {
        usize::try_from(self.hasher.hash_one(name)).unwrap_or(0) & (self.shards.len() - 1)
    }

    /// Hold the failure of `question` for `client`'s prefix until [`SUPPRESSION`] from `now`.
    ///
    /// Where the table is full, room is made one shard lock at a time: first the holds that ended,
    /// in the shard of the name and then in each other shard, stopping at the first that gives up
    /// holds, and only where none ended, the half of the whole table met least recently. So a live
    /// hold goes only where no ended hold is left to take its place, and never before a hold met
    /// less recently in any shard. The caller keeps one of the places that went for itself, so no
    /// other hold can take it before it goes in.
    ///
    /// `generation` is the cache generation of the policy that the writer loaded. A shard of
    /// another generation drops the write, under its lock, and gives back a place that the write
    /// kept for itself.
    pub fn hold(
        &self,
        client: IpAddr,
        question: &Question<'_>,
        generation: Generation,
        now: Instant,
    ) {
        #[cfg(test)]
        if let Some(hook) = lock_held(&self.before_write.0).take() {
            hook(self);
        }
        // The one copy of the name, before the lock: the table keeps it.
        let name = question.name.clone().into_owned();
        let qtype = question.qtype;
        let at = self.index(&name);
        let fresh = Hold {
            until: now + SUPPRESSION,
            used: Cell::new(now),
        };
        let mut held = lock_held(&self.shards[at]);
        if held.generation != generation {
            return;
        }
        let key = (prefix_within(client, held.grouping), name, qtype);
        if let Some(old) = held.map.get_mut(&key) {
            *old = fresh;
            return;
        }
        if !self.take_place() {
            let ended = drop_ended(&mut held.map, now);
            match ended.checked_sub(1) {
                Some(rest) => self.give_back(rest),
                None => {
                    // This shard has nothing that ended: the others, with this one let go.
                    drop(held);
                    let placed = self.make_room(at, now);
                    held = lock_held(&self.shards[at]);
                    // The generation can have moved while the shard was let go, and the place
                    // that this write kept goes back with it.
                    if held.generation != generation {
                        self.give_back(usize::from(placed));
                        return;
                    }
                    // The grouping can have moved while the shard was let go.
                    let key = (prefix_within(client, held.grouping), key.1, qtype);
                    if let Some(old) = held.map.get_mut(&key) {
                        *old = fresh;
                        self.give_back(usize::from(placed));
                    } else if placed {
                        held.map.insert(key, fresh);
                    }
                    return;
                }
            }
        }
        held.map.insert(key, fresh);
    }

    /// Make room in a full table for a hold of shard `at`, with no shard held, and keep one place
    /// for it: the holds that ended in each other shard, and where none did, the half of the whole
    /// table met least recently ([`Suppressed::drop_older_half_of_table`]). `false` where no place
    /// came free: every shard is empty and every place is kept by a hold on its way in, or every
    /// hold at or below the time of the cut was met or written again between its read and its
    /// drop, so it is newer than the cut and nothing went. The new hold is then not kept, and the
    /// name walks once more; a table of thousands of places meets neither in practice.
    fn make_room(&self, at: usize, now: Instant) -> bool {
        let shards = self.shards.len();
        for index in (1..shards).map(|step| (at + step) & (shards - 1)) {
            if self.take_place() {
                return true;
            }
            let ended = {
                let mut shard = lock_held(&self.shards[index]);
                let ended = drop_ended(&mut shard.map, now);
                // All but the one place this caller keeps go back under the lock of the shard.
                self.give_back(ended.saturating_sub(1));
                ended
            };
            if ended > 0 {
                return true;
            }
        }
        if self.take_place() {
            return true;
        }
        if self.drop_older_half_of_table(at) {
            #[cfg(test)]
            if let Some(hook) = lock_held(&self.after_room.0).take() {
                hook(self);
            }
            return true;
        }
        self.take_place()
    }

    /// Drop the half of the whole table that a query met least recently, and keep one of their
    /// places for the caller: `true` where it kept one. One shard lock at a time and never two, as
    /// every call here: one pass reads the times of use and finds the time that cuts the half, and
    /// one or two drop, from shard `at` on. Where many holds share the time of the cut, the strict
    /// test of the first drops too few, so the second takes the rest of the half at that time too.
    ///
    /// The half of the whole table, not of one shard. A shard is picked by the hash of a name, not
    /// by its size, so a cut of the shard of each new hold drove one shard down round after round,
    /// until it dropped holds that a query had met a moment before while another shard kept far
    /// older ones. Found by review. A hold that a query meets between the passes is newer than the
    /// cut and stays.
    ///
    /// Another caller can free places while this one reads, so a place is asked for again before
    /// each shard that the drop would cut, until this one has kept a place, and the cut ends
    /// there where one is free. Without it, two callers that met a full table both cut, and the
    /// second dropped the holds met most recently while thousands of places stood free. Found by
    /// review.
    fn drop_older_half_of_table(&self, at: usize) -> bool {
        let shards = self.shards.len();
        let order = || (0..shards).map(|step| &self.shards[(at + step) & (shards - 1)]);
        let mut times: Vec<Instant> = Vec::with_capacity(self.len());
        for shard in order() {
            times.extend(lock_held(shard).map.values().map(|hold| hold.used.get()));
        }
        let Some(last) = times.len().div_ceil(2).checked_sub(1) else {
            return false;
        };
        let half = last + 1;
        let (_, &mut cut, _) = times.select_nth_unstable(last);
        #[cfg(test)]
        if let Some(hook) = lock_held(&self.after_read.0).take() {
            hook(self);
        }
        let (mut dropped, mut kept) = (0, false);
        #[cfg(test)]
        let mut reached = 0;
        for strict in [true, false] {
            for shard in order() {
                if dropped >= half {
                    break;
                }
                #[cfg(test)]
                {
                    if let Some(hook) = lock_held(&self.before_shard.0).as_mut() {
                        hook(self, reached);
                    }
                    reached += 1;
                }
                if !kept && self.take_place() {
                    return true;
                }
                let mut held = lock_held(shard);
                let before = held.map.len();
                held.map.retain(|_, hold| {
                    let used = hold.used.get();
                    let older = if strict { used < cut } else { used <= cut };
                    let drop = older && dropped < half;
                    dropped += usize::from(drop);
                    !drop
                });
                let gone = before - held.map.len();
                // All but the one place this caller keeps go back under the lock of the shard.
                let keep = !kept && gone > 0;
                self.give_back(gone - usize::from(keep));
                kept |= keep;
            }
        }
        kept
    }

    /// A place in the bound for a new hold, where one is free.
    fn take_place(&self) -> bool {
        self.count
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |count| (count < self.most).then_some(count + 1),
            )
            .is_ok()
    }

    /// Give back the places of `gone` holds.
    fn give_back(&self, gone: usize) {
        self.count
            .fetch_sub(gone, std::sync::atomic::Ordering::AcqRel);
    }

    /// Whether `client`'s prefix is held off `question` at `now`, for a reader of the policy of
    /// `generation`. A shard of another generation holds nothing for it. The key borrows the name
    /// of the question, so a lookup that finds nothing allocates nothing.
    pub fn holds(
        &self,
        client: IpAddr,
        question: &Question<'_>,
        generation: Generation,
        now: Instant,
    ) -> bool {
        let held = lock_held(&self.shards[self.index(&question.name)]);
        if held.generation != generation {
            return false;
        }
        let key = (
            prefix_within(client, held.grouping),
            question.name.borrowed(),
            question.qtype,
        );
        let Some(hold) = find_held(&held.map, &key) else {
            return false;
        };
        hold.used.set(now);
        hold.until > now
    }

    /// Group the holds by `grouping`, under the cache generation `generation`. A change of either
    /// clears them: a hold lasts one second, so the cost is one more walk of a failing name for
    /// each prefix at most, just after the change. Each shard in turn: a hold that lands in a
    /// shard not yet reached is cleared when it is.
    pub(crate) fn regroup(&self, grouping: Grouping, generation: Generation) {
        for shard in &self.shards {
            let mut held = lock_held(shard);
            if held.grouping != grouping || held.generation != generation {
                held.grouping = grouping;
                held.generation = generation;
                let gone = held.map.len();
                held.map.clear();
                self.give_back(gone);
            }
        }
    }

    /// Run `hook` once, at the start of the next write of a hold, with no shard held, for a test.
    /// Its one caller is a test of a build with debug assertions.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn before_write(&self, hook: impl FnOnce(&Self) + Send + 'static) {
        *lock_held(&self.before_write.0) = Some(Box::new(hook));
    }

    /// The grouping in force, for a test: that of the first shard, which a regroup sets with the
    /// rest.
    #[cfg(test)]
    pub(crate) fn grouping(&self) -> Grouping {
        self.shards
            .first()
            .map_or(Grouping::DEFAULT, |shard| lock_held(shard).grouping)
    }

    /// How many holds the table has, over all its shards.
    pub fn len(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The shard count of the suppression table, picked as the answer cache picks its own: one shard
/// for each core, a power of two, and [`FALLBACK_SHARDS`] where the machine cannot say.
fn shard_count() -> usize {
    std::thread::available_parallelism()
        .map_or(FALLBACK_SHARDS, std::num::NonZeroUsize::get)
        .next_power_of_two()
}

/// The hold of `key` in `map`. The map owns its keys and `key` borrows its name, so the map is read
/// here as a map of keys of the shorter life: a map is covariant in its key, so the owned keys read
/// as borrowed ones and the borrowed key finds them, with no copy of the name.
fn find_held<'k>(map: &'k HashMap<HeldKey<'k>, Hold>, key: &HeldKey<'k>) -> Option<&'k Hold> {
    map.get(key)
}

/// Drop the older half of `map`, by the time that `at` reads of each entry: half of its entries,
/// rounded up, so a map of one is emptied. One pass to find the time that cuts the half, and one or
/// two to drop. Where many entries share the time of the cut, the strict test of the first pass
/// drops too few, so the second takes the rest of the half at that time too.
pub(crate) fn drop_older_half<K, V>(map: &mut HashMap<K, V>, at: impl Fn(&V) -> Instant) {
    let Some(last) = map.len().div_ceil(2).checked_sub(1) else {
        return;
    };
    let half = last + 1;
    let mut times: Vec<Instant> = map.values().map(&at).collect();
    let (_, &mut cut, _) = times.select_nth_unstable(last);
    let mut dropped = 0;
    map.retain(|_, value| {
        let drop = at(value) < cut && dropped < half;
        dropped += usize::from(drop);
        !drop
    });
    if dropped < half {
        map.retain(|_, value| {
            let drop = at(value) <= cut && dropped < half;
            dropped += usize::from(drop);
            !drop
        });
    }
}

fn lock_held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod suppressed_tests;

#[cfg(test)]
mod tests;
