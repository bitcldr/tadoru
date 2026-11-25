//! How much each client has asked in its window, and whether it may ask more.
//!
//! The access list says who may ask. This table says how much. Each client is counted twice: once
//! by its own address and once by the prefix around it, whose lengths the policy sets, a `/24` for
//! IPv4 and a `/56` for IPv6 by default. Both have to pass. The window lasts `rate_window_minutes`.
//! Queries have one count with two bars, one for plain UDP and one for the other transports.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, RangeInclusive};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use dns_proto::{Name, Question, RecordType};
use tadoru_core::{RateLimits, Transport};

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

/// Which of a client's two keys refused a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Address,
    Prefix,
}

impl Scope {
    /// The metric label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Prefix => "prefix",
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

    /// The bit of [`Spend::warned`] this limit sets.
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
struct Spend {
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

impl Spend {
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

    /// Whether [`Spend::charge`] takes `cost` now, without charging it. It reads a copy, so the
    /// window, the counts and the warnings of this key stay as they are.
    fn admits(&self, cost: Cost, budget: Budget, now: Instant) -> bool {
        let mut probe = *self;
        probe.roll(now, budget.window.length());
        probe.refusing(cost, budget).is_none()
    }

    /// Whether this key has spent less than half of its resolutions of the window and of its
    /// resolutions in flight, which a prefetch needs. It reads a rolled copy, as
    /// [`Spend::admits`] does, so a refusal changes nothing: no count, no warning bit, no `used`.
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
    spends: HashMap<Key, Spend>,
    /// Every key, so eviction can draw a sample by position.
    slots: Vec<Key>,
    /// Where a key goes when the table is full and nothing can be evicted. It carries the limits
    /// of one address, so a table an attacker filled costs the untracked clients one shared budget
    /// between them. It neither denies them nor lets them through unmeasured.
    shared: Spend,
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
    /// What a test runs at a stage of a call.
    #[cfg(test)]
    hook: Mutex<Option<Hook>>,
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
        Self { cost, held: None }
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
                        shared: Spend::fresh(now, usize::MAX),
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
    /// 3. The grouping of `suppressed`. The lock order is this shape, then the suppression.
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
        suppressed: &Suppressed,
        publish: impl FnOnce() -> T,
    ) -> T {
        let (published, regrouped) = {
            let mut shape = self.shape.write().unwrap_or_else(PoisonError::into_inner);
            let _holding = tripwire::Holding::of(self.address());
            shape.window = window;
            let regrouped = self.rebuild(&mut shape, grouping, limits, Instant::now());
            suppressed.regroup(grouping);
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
        let mut sums: HashMap<Prefix, Spend> = HashMap::new();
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
                    .or_insert_with(|| Spend {
                        used: spend.used,
                        ..Spend::fresh(now, 0)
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
    /// open, which the permit brings back down when the connection closes.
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
        let charged = self.charge_both(client, cost, budget, shape.grouping, now)?;
        let epoch = shape.epoch;
        // The guard goes before the permit is made, so no path of this call can drop a permit
        // under it.
        drop(shape);
        Ok(self.counted(cost, client, charged, epoch))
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
        let spend = self.put(key, Spend::fresh(now, 0));
        spend
            .charge(cost, own, now)
            .map(|period| (Landed::Tracked, period))
    }

    /// Make `spend` the entry of `key`, at the end of the slots, and answer it.
    fn put(&mut self, key: Key, spend: Spend) -> &mut Spend {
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
            None if self.spends.len() < self.most => {
                (Spend::fresh(now, 0).admits(cost, own, now), Landed::Tracked)
            }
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
            (true, _) => Spend::fresh(now, 0)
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

/// The held failures of one shard, and the grouping their prefixes are of.
#[derive(Debug)]
struct Holds {
    grouping: Grouping,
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
    /// An empty table of holds whose prefixes are of `grouping`, for a service a builder makes.
    pub(crate) fn grouped(grouping: Grouping) -> Self {
        Self::sharded(grouping, shard_count(), MOST_SUPPRESSED)
    }

    /// The same, over `shards` shards (a power of two at the least one) that hold `most` together.
    fn sharded(grouping: Grouping, shards: usize, most: usize) -> Self {
        let shards = shards.max(1).next_power_of_two();
        Self {
            shards: (0..shards)
                .map(|_| {
                    Mutex::new(Holds {
                        grouping,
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
    pub fn hold(&self, client: IpAddr, question: &Question<'_>, now: Instant) {
        // The one copy of the name, before the lock: the table keeps it.
        let name = question.name.clone().into_owned();
        let qtype = question.qtype;
        let at = self.index(&name);
        let fresh = Hold {
            until: now + SUPPRESSION,
            used: Cell::new(now),
        };
        let mut held = lock_held(&self.shards[at]);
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

    /// Whether `client`'s prefix is held off `question` at `now`. The key borrows the name of the
    /// question, so a lookup that finds nothing allocates nothing.
    pub fn holds(&self, client: IpAddr, question: &Question<'_>, now: Instant) -> bool {
        let held = lock_held(&self.shards[self.index(&question.name)]);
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

    /// Group the holds by `grouping`. A change clears them: a hold lasts one second, so the cost
    /// is one more walk of a failing name for each prefix at most, just after the change. Each
    /// shard in turn: a hold that lands in a shard not yet reached is cleared when it is.
    pub(crate) fn regroup(&self, grouping: Grouping) {
        for shard in &self.shards {
            let mut held = lock_held(shard);
            if held.grouping != grouping {
                held.grouping = grouping;
                let gone = held.map.len();
                held.map.clear();
                self.give_back(gone);
            }
        }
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The window of before the setting, and the default.
    const MINUTE: Duration = Duration::from_secs(60);

    /// A budget of `limit` queries and no other limit, over one minute.
    fn queries(limit: u32) -> Budget {
        Budget {
            queries: Some(limit),
            udp_queries: Some(limit),
            resolutions: None,
            in_flight: None,
            open: None,
            accepted: None,
            window: Window::ONE_MINUTE,
        }
    }

    fn limits(queries: u32) -> RateLimits {
        RateLimits::new(queries, Vec::new())
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Run `hook` at each stage of each call of `table`.
    fn set_hook(table: &RateTable, hook: impl Fn(&RateTable, Stage) + Send + Sync + 'static) {
        *lock_held(&table.hook) = Some(Hook(Arc::new(hook)));
    }

    fn charge_times(table: &RateTable, client: &str, limit: u32, times: u32, now: Instant) -> u32 {
        (0..times)
            .filter(|_| {
                table
                    .charge_query(ip(client), Transport::Udp, &limits(limit), now)
                    .is_ok()
            })
            .count() as u32
    }

    #[test]
    fn a_key_under_its_limit_is_answered() {
        let table = RateTable::default();
        let now = Instant::now();
        assert_eq!(charge_times(&table, "192.0.2.1", 1000, 999, now), 999);
    }

    #[test]
    fn a_key_over_its_limit_is_refused_and_the_first_refusal_is_marked() {
        let table = RateTable::default();
        let now = Instant::now();
        charge_times(&table, "192.0.2.1", 10, 10, now);
        let over = table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
            .unwrap_err();
        assert_eq!(over.scope, Scope::Address);
        assert!(over.first, "the first refusal of the window is logged");
        let again = table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
            .unwrap_err();
        assert!(!again.first, "and only the first");
    }

    /// Two addresses in one `/24` share the prefix limit and keep their own.
    #[test]
    fn two_addresses_in_one_prefix_share_its_limit() {
        let table = RateTable::default();
        let now = Instant::now();
        let mut answered = 0;
        for last in 1..=20 {
            answered += charge_times(&table, &format!("192.0.2.{last}"), 10, 10, now);
        }
        assert_eq!(answered, 80, "eight times one address, across the prefix");
        let over = table
            .charge_query(ip("192.0.2.30"), Transport::Udp, &limits(10), now)
            .unwrap_err();
        assert_eq!(over.scope, Scope::Prefix);
        assert_eq!(over.key, ip("192.0.2.0"));
    }

    /// A query the address limit refuses is never charged to the prefix, so one address at ten
    /// times its limit leaves its neighbour answered.
    #[test]
    fn one_address_cannot_spend_its_neighbours_budget() {
        let table = RateTable::default();
        let now = Instant::now();
        charge_times(&table, "192.0.2.1", 10, 100, now);
        assert_eq!(charge_times(&table, "192.0.2.2", 10, 10, now), 10);
    }

    /// An IPv6 client is counted by its `/128` and by its `/56`, so a client with a whole `/64`
    /// cannot multiply itself.
    #[test]
    fn an_ipv6_client_is_counted_by_its_prefix() {
        let table = RateTable::default();
        let now = Instant::now();
        let mut answered = 0;
        for host in 1..=100 {
            answered += charge_times(&table, &format!("2001:db8:0:1::{host:x}"), 10, 10, now);
        }
        assert_eq!(answered, 80);
        assert_eq!(prefix_of(ip("2001:db8:0:ff::1")), ip("2001:db8::"));
        assert_eq!(prefix_of(ip("2001:db8:0:100::1")), ip("2001:db8:0:100::"));
    }

    #[test]
    fn the_window_resets() {
        let table = RateTable::default();
        let now = Instant::now();
        charge_times(&table, "192.0.2.1", 10, 10, now);
        assert!(
            table
                .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
                .is_err()
        );
        assert!(
            table
                .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now + MINUTE)
                .is_ok()
        );
    }

    /// Two keys that started at different times reset at different times.
    #[test]
    fn windows_are_not_aligned() {
        let table = RateTable::default();
        let now = Instant::now();
        let later = now + Duration::from_secs(30);
        charge_times(&table, "192.0.2.1", 10, 10, now);
        charge_times(&table, "198.51.100.1", 10, 10, later);
        let reset = now + MINUTE;
        assert!(
            table
                .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), reset)
                .is_ok()
        );
        assert!(
            table
                .charge_query(ip("198.51.100.1"), Transport::Udp, &limits(10), reset)
                .is_err()
        );
    }

    #[test]
    fn a_bypassed_client_is_never_counted() {
        let table = RateTable::default();
        let now = Instant::now();
        let exempt = RateLimits::new(10, vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()]);
        for _ in 0..100 {
            assert!(
                table
                    .charge_query(ip("192.0.2.1"), Transport::Udp, &exempt, now)
                    .is_ok()
            );
        }
        assert!(table.is_empty(), "nothing was counted");
    }

    #[test]
    fn a_limit_of_zero_is_off() {
        let table = RateTable::default();
        let now = Instant::now();
        assert_eq!(charge_times(&table, "192.0.2.1", 0, 5000, now), 5000);
        assert!(table.is_empty());
    }

    /// Three times as many clients as the table holds leave it at its bound. A million clients took
    /// thirteen seconds in a debug build for the same assertion.
    #[test]
    fn many_keys_leave_the_table_at_its_bound() {
        let table = RateTable::default();
        let now = Instant::now();
        for index in 0..200_000u32 {
            let client = IpAddr::V4(Ipv4Addr::from(index.wrapping_mul(2_654_435_761)));
            let _ = table.charge_query(client, Transport::Udp, &limits(1000), now);
        }
        assert!(table.len() <= MOST_KEYS);
    }

    /// A key over its limit is not evicted while fresh keys fill the table, and a key just under
    /// its limit is not either. Least recently used eviction fails both, which is the point.
    #[test]
    fn a_key_at_its_limit_is_not_evicted() {
        let table = RateTable::default();
        let now = Instant::now();
        charge_times(&table, "203.0.113.1", 10, 10, now);
        charge_times(&table, "203.0.113.2", 10, 9, now);
        for index in 0..300_000u32 {
            let client = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | index));
            let _ = table.charge_query(client, Transport::Udp, &limits(10), now);
        }
        assert!(
            table
                .charge_query(ip("203.0.113.1"), Transport::Udp, &limits(10), now)
                .is_err(),
            "still over"
        );
        assert!(
            table
                .charge_query(ip("203.0.113.2"), Transport::Udp, &limits(10), now)
                .is_ok(),
            "its tenth query"
        );
        assert!(
            table
                .charge_query(ip("203.0.113.2"), Transport::Udp, &limits(10), now)
                .is_err(),
            "still counted"
        );
    }

    fn resolving(per_minute: u32, in_flight: u16) -> RateLimits {
        RateLimits::new(0, Vec::new()).with_resolutions(per_minute, in_flight)
    }

    /// A resolution holds its place until its guard drops, and then the next one fits.
    #[test]
    fn a_resolution_gives_its_place_back_when_it_ends() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = resolving(100, 2);
        let first = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let _second = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let over = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap_err();
        assert_eq!(over.limit, Limit::InFlight);
        drop(first);
        assert!(
            table
                .start_resolution(ip("192.0.2.1"), &limits, now)
                .is_ok()
        );
    }

    /// A prefix that refuses a resolution gives back the place its address took, so a refused
    /// query holds nothing.
    #[test]
    fn a_resolution_the_prefix_refuses_holds_no_place() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = resolving(100, 1);
        // Eight addresses fill the prefix's eight places.
        let held: Vec<Permit> = (1..=8)
            .map(|host| {
                table
                    .start_resolution(ip(&format!("192.0.2.{host}")), &limits, now)
                    .unwrap()
            })
            .collect();
        let over = table
            .start_resolution(ip("192.0.2.9"), &limits, now)
            .unwrap_err();
        assert_eq!((over.scope, over.limit), (Scope::Prefix, Limit::InFlight));
        drop(held);
        assert!(
            table
                .start_resolution(ip("192.0.2.9"), &limits, now)
                .is_ok(),
            "its own place was given back"
        );
    }

    /// A refused attempt spends none of the address's window either. With a rate of one, the
    /// attempt the prefix refused leaves the address its one resolution. Found by review.
    #[test]
    fn a_resolution_the_prefix_refuses_spends_no_rate() {
        let table = Arc::new(RateTable::holding(MOST_KEYS, 1));
        let now = Instant::now();
        let limits = resolving(1, 1);
        // Eight addresses fill the prefix's eight places. A new window then clears every rate,
        // and the places stay taken, so only the count running refuses the ninth.
        let held: Vec<Permit> = (1..=8)
            .map(|host| {
                table
                    .start_resolution(ip(&format!("192.0.2.{host}")), &limits, now)
                    .unwrap()
            })
            .collect();
        let later = now + MINUTE;
        let over = table
            .start_resolution(ip("192.0.2.9"), &limits, later)
            .unwrap_err();
        assert_eq!((over.scope, over.limit), (Scope::Prefix, Limit::InFlight));
        drop(held);
        assert!(
            table
                .start_resolution(ip("192.0.2.9"), &limits, later)
                .is_ok(),
            "the refused attempt left the address its one resolution"
        );
    }

    /// The count of the window is its own limit beside the count running.
    #[test]
    fn resolutions_have_a_rate_of_their_own() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = resolving(2, 10);
        for _ in 0..2 {
            drop(
                table
                    .start_resolution(ip("192.0.2.1"), &limits, now)
                    .unwrap(),
            );
        }
        let over = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap_err();
        assert_eq!(over.limit, Limit::Resolutions);
        assert!(over.first);
        assert!(
            table
                .charge_query(ip("192.0.2.1"), Transport::Udp, &limits, now)
                .is_ok(),
            "queries are counted apart"
        );
    }

    /// An entry with a resolution running is never evicted, so its guard never gives back a
    /// place nobody took.
    #[test]
    fn an_entry_with_a_resolution_running_is_pinned() {
        let now = Instant::now();
        let budget = Budget {
            queries: None,
            udp_queries: None,
            resolutions: Some(100),
            in_flight: Some(10),
            open: None,
            accepted: None,
            window: Window::ONE_MINUTE,
        };
        let mut spend = Spend::fresh(now, 0);
        spend.charge(Cost::Resolution, budget, now).unwrap();
        assert!(
            !spend.evictable(budget, now + MINUTE),
            "running, past its window"
        );
        spend.release(Cost::Resolution);
        assert!(spend.evictable(budget, now + MINUTE));
    }

    /// The cap is exact, and a finished resolution gives its place back.
    #[test]
    fn the_cap_is_exact() {
        let capacity = Arc::new(Capacity::default());
        let held: Vec<Running> = (0..3).map(|_| capacity.start(3).unwrap()).collect();
        assert!(capacity.start(3).is_none());
        assert_eq!(capacity.running(), 3);
        drop(held);
        assert_eq!(capacity.running(), 0);
        assert!(capacity.start(3).is_some());
    }

    fn question(text: &str) -> Question<'static> {
        Question {
            name: Name::from_text(text).unwrap(),
            qtype: RecordType::A,
            qclass: dns_proto::Class::IN,
        }
    }

    /// A held failure lasts one second, for the prefix that asked and nobody else.
    #[test]
    fn a_suppression_is_for_one_prefix_and_one_second() {
        let held = Suppressed::default();
        let now = Instant::now();
        let asked = question("slow.example.com");
        held.hold(ip("192.0.2.1"), &asked, now);
        assert!(
            held.holds(ip("192.0.2.200"), &asked, now),
            "the whole prefix"
        );
        assert!(
            !held.holds(ip("198.51.100.1"), &asked, now),
            "another prefix"
        );
        assert!(!held.holds(ip("192.0.2.1"), &question("other.example.com"), now));
        let mut other_type = asked.clone();
        other_type.qtype = RecordType::AAAA;
        assert!(!held.holds(ip("192.0.2.1"), &other_type, now));
        assert!(!held.holds(ip("192.0.2.1"), &asked, now + SUPPRESSION));
    }

    #[test]
    fn the_suppression_table_is_bounded() {
        let held = Suppressed::default();
        let now = Instant::now();
        for index in 0..(MOST_SUPPRESSED as u32 * 3) {
            let client = IpAddr::V4(Ipv4Addr::from(index << 8));
            held.hold(client, &question("slow.example.com"), now);
            assert!(held.len() <= MOST_SUPPRESSED);
        }
    }

    /// A full table drops the least recently met holds, so a hold that queries keep meeting stays
    /// for its second. Found by review.
    #[test]
    fn a_full_suppression_table_keeps_the_hold_in_use() {
        let held = Suppressed::sharded(Grouping::DEFAULT, 1, MOST_SUPPRESSED);
        let now = Instant::now();
        let asked = question("slow.example.com");
        let busy = ip("203.0.113.1");
        held.hold(busy, &asked, now);
        for index in 1..MOST_SUPPRESSED as u32 {
            let client = IpAddr::V4(Ipv4Addr::from(index << 8));
            held.hold(client, &asked, now);
        }
        let later = now + Duration::from_millis(100);
        assert!(held.holds(busy, &asked, later));
        held.hold(ip("198.51.100.1"), &asked, later);
        assert!(held.len() <= MOST_SUPPRESSED / 2 + 1, "half went at once");
        assert!(held.holds(busy, &asked, later), "the hold in use stayed");
    }

    fn connecting(open: u16) -> RateLimits {
        RateLimits::off().with_connections(open)
    }

    /// A key past its cap of open connections has the next one refused, and a closed connection
    /// gives its place back.
    #[test]
    fn open_connections_have_a_cap() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = connecting(2);
        let first = table
            .open_connection(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let _second = table
            .open_connection(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let over = table
            .open_connection(ip("192.0.2.1"), &limits, now)
            .unwrap_err();
        assert_eq!(over.limit, Limit::Connections);
        drop(first);
        assert!(table.open_connection(ip("192.0.2.1"), &limits, now).is_ok());
    }

    /// The read of the cap answers what a charge answers, and it counts nothing: a client at its
    /// cap reads `false`, a thousand reads spend no budget, and an unknown client gets no entry.
    #[test]
    fn the_cap_is_read_without_a_charge() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = connecting(2);
        let client = ip("192.0.2.1");

        for _ in 0..1_000 {
            assert!(table.admits_connection(client, &limits, now));
        }
        assert_eq!(table.len(), 0, "a read made an entry");
        // The reads spent neither the open cap nor the accepted count.
        let first = table.open_connection(client, &limits, now).unwrap();
        let _second = table.open_connection(client, &limits, now).unwrap();
        let len = table.len();
        assert!(!table.admits_connection(client, &limits, now));
        assert!(table.open_connection(client, &limits, now).is_err());
        assert_eq!(table.len(), len);
        drop(first);
        assert!(table.admits_connection(client, &limits, now));
        assert!(table.open_connection(client, &limits, now).is_ok());

        // A neighbour in the prefix shares its cap, which is eight times the address cap.
        let neighbours: Vec<_> = (2..=16)
            .filter_map(|last| {
                table
                    .open_connection(ip(&format!("192.0.2.{last}")), &limits, now)
                    .ok()
            })
            .collect();
        // `_second` is open, and the permit of the last open above dropped at once, so the
        // neighbours fill the other 15 places.
        assert_eq!(neighbours.len(), 15, "the prefix holds 16 open at once");
        assert!(!table.admits_connection(ip("192.0.2.100"), &limits, now));
        assert!(
            table
                .open_connection(ip("192.0.2.100"), &limits, now)
                .is_err()
        );

        // Limits that are off always read `true`.
        assert!(table.admits_connection(client, &RateLimits::off(), now));
    }

    /// A read after the window ends sees the window a charge would start, so a client whose
    /// accepted count ran out is admitted again a minute later.
    #[test]
    fn the_read_rolls_the_window_as_a_charge_does() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = connecting(2);
        let client = ip("192.0.2.1");
        while table.open_connection(client, &limits, now).is_ok() {}
        assert!(!table.admits_connection(client, &limits, now));
        let later = now + MINUTE;
        assert!(table.admits_connection(client, &limits, later));
        assert!(table.open_connection(client, &limits, later).is_ok());
    }

    /// Opening and closing in a loop spends the window's count of accepted connections, which is
    /// five times the cap on open ones, so churn does not get round the cap.
    #[test]
    fn churn_spends_the_accepted_count() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = connecting(2);
        let accepted = (0..20)
            .filter(|_| table.open_connection(ip("192.0.2.1"), &limits, now).is_ok())
            .count();
        assert_eq!(accepted, 10);
        assert!(
            table
                .open_connection(ip("192.0.2.1"), &limits, now + MINUTE)
                .is_ok()
        );
    }

    /// An odd limit rounds half up, so one query of three leaves an entry evictable.
    #[test]
    fn half_of_an_odd_limit_rounds_up() {
        let now = Instant::now();
        let three = queries(3);
        let mut spend = Spend::fresh(now, 0);
        spend.charge(Cost::Query(Bar::Other), three, now).unwrap();
        assert!(spend.evictable(three, now), "one of three is under half");
        spend.charge(Cost::Query(Bar::Other), three, now).unwrap();
        assert!(!spend.evictable(three, now), "two of three is not");
    }

    /// The shared bucket's window starts at its first query, not when the table was made.
    #[test]
    fn the_shared_window_starts_at_its_first_use() {
        let made = Instant::now();
        let mut shared = Spend::fresh(made, usize::MAX);
        let first = made + Duration::from_secs(59);
        shared
            .charge(Cost::Query(Bar::Other), queries(1), first)
            .unwrap();
        assert!(
            shared
                .charge(
                    Cost::Query(Bar::Other),
                    queries(1),
                    first + Duration::from_secs(2)
                )
                .is_err(),
            "the window runs from the first use"
        );
    }

    /// A tracked address whose prefix the full table has no room for is held to its own limit
    /// alone, and the shared bucket is left to the untracked clients. Found by review.
    #[test]
    fn a_prefix_with_no_room_does_not_spend_the_shared_bucket() {
        let table = RateTable::holding(10, 1);
        let now = Instant::now();
        // Five addresses of one prefix at their limit, and one pinned address of another prefix
        // with its prefix pinned too: nine keys, all pinned but the first prefix.
        for host in 1..=4 {
            charge_times(&table, &format!("192.0.2.{host}"), 2, 2, now);
        }
        for host in 1..=4 {
            charge_times(&table, &format!("198.51.100.{host}"), 2, 2, now);
        }
        assert_eq!(table.len(), 10);
        // A new prefix, with its address admitted in place of nothing: the table is full, so the
        // address goes to the shared bucket and its prefix is skipped.
        assert_eq!(charge_times(&table, "203.0.113.1", 2, 1, now), 1);
        assert_eq!(
            charge_times(&table, "100.64.0.1", 2, 1, now),
            1,
            "the shared bucket had room for a second client"
        );
    }

    /// A full table of pinned entries charges a new key to the shared bucket, which has limits of
    /// its own rather than none.
    #[test]
    fn a_full_table_of_pinned_keys_charges_the_shared_bucket() {
        let table = RateTable::holding(10, 1);
        let now = Instant::now();
        // Two prefixes of four addresses each, every address at its limit of two. Each prefix
        // then holds eight, which is half of its sixteen, so all ten keys are pinned.
        for prefix in ["192.0.2", "198.51.100"] {
            for host in 1..=4 {
                charge_times(&table, &format!("{prefix}.{host}"), 2, 2, now);
            }
        }
        assert_eq!(table.len(), 10);
        let answered = charge_times(&table, "203.0.113.9", 2, 10, now)
            + charge_times(&table, "100.64.0.9", 2, 10, now);
        assert_eq!(answered, 2, "one budget of one address, shared");
        assert_eq!(table.len(), 10);
    }

    fn five() -> Window {
        Window::of_minutes(5)
    }

    /// The entry of `key`, copied out.
    fn entry(table: &RateTable, key: Key) -> Spend {
        *table.lock(key).spends.get(&key).unwrap()
    }

    /// With five minutes, a client at the default sends 5000 queries in its window, all at once,
    /// and the next is refused until the five minutes end. Breaks: `Budget::of` that does not
    /// multiply, and a roll that reads one minute.
    #[test]
    fn with_five_minutes_a_client_sends_five_thousand_queries_in_its_window() {
        let table = RateTable::default();
        table.set_window(five());
        let now = Instant::now();
        assert_eq!(charge_times(&table, "192.0.2.1", 1000, 6000, now), 5000);
        let over = table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(1000), now)
            .unwrap_err();
        assert_eq!((over.limit, over.scope), (Limit::Queries, Scope::Address));
        let almost = now + 5 * MINUTE - Duration::from_secs(1);
        assert_eq!(charge_times(&table, "192.0.2.1", 1000, 1, almost), 0);
        assert_eq!(
            charge_times(&table, "192.0.2.1", 1000, 1, now + 5 * MINUTE),
            1
        );
        // The control: one minute holds 1000.
        let one = RateTable::default();
        assert_eq!(charge_times(&one, "192.0.2.1", 1000, 6000, now), 1000);
    }

    /// Resolutions in flight and connections open are counts of now: a window of five minutes
    /// does not multiply their caps, and a change of the window and the roll after it leave them
    /// as they are, so each permit gives its place back. Connections accepted in a window do
    /// count over it. Breaks: `in_flight` times the minutes, and a roll that clears `open`.
    #[test]
    fn in_flight_and_open_counts_do_not_change_with_the_window() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let client = ip("192.0.2.1");
        let address = Key::Address(client);
        let resolutions = resolving(100, 2);
        let connections = connecting(2);
        let running: Vec<Permit> = (0..2)
            .map(|_| table.start_resolution(client, &resolutions, now).unwrap())
            .collect();
        let open: Vec<Permit> = (0..2)
            .map(|_| table.open_connection(client, &connections, now).unwrap())
            .collect();
        table.set_window(five());
        let over = table
            .start_resolution(client, &resolutions, now)
            .unwrap_err();
        assert_eq!(
            over.limit,
            Limit::InFlight,
            "two at once, at five minutes too"
        );
        let over = table
            .open_connection(client, &connections, now)
            .unwrap_err();
        assert_eq!(over.limit, Limit::Connections);

        // A shorter window again, and a charge past its end that rolls the entry.
        table.set_window(Window::ONE_MINUTE);
        let later = now + MINUTE;
        assert!(
            table
                .charge_query(client, Transport::Udp, &limits(10), later)
                .is_ok()
        );
        let rolled = entry(&table, address);
        assert_eq!((rolled.queries, rolled.resolutions), (1, 0), "it rolled");
        assert_eq!((rolled.in_flight, rolled.open), (2, 2));
        drop(running);
        drop(open);
        let freed = entry(&table, address);
        assert_eq!((freed.in_flight, freed.open), (0, 0));
        let again: Vec<Permit> = (0..2)
            .map(|_| table.start_resolution(client, &resolutions, later).unwrap())
            .collect();
        assert!(table.start_resolution(client, &resolutions, later).is_err());
        drop(again);

        // Ten accepted a minute, at an open cap of two, so 50 in a window of five minutes.
        let churn = Arc::new(RateTable::default());
        churn.set_window(five());
        let accepted = (0..60)
            .filter(|_| churn.open_connection(client, &connections, now).is_ok())
            .count();
        assert_eq!(accepted, 50);
    }

    /// A change of the window applies to a window that runs. Longer: the 1000 of a minute stay,
    /// and the client gets 4000 more inside the same window. Shorter: the 3000 of five minutes
    /// refuse the next query until one minute from the start, and then the window ends. Breaks: a
    /// `set_window` that sets nothing, and a length kept per entry from its start.
    #[test]
    fn a_longer_window_extends_a_running_window_and_a_shorter_one_ends_a_window_that_is_past() {
        let t0 = Instant::now();
        let longer = RateTable::default();
        assert_eq!(charge_times(&longer, "192.0.2.1", 1000, 1001, t0), 1000);
        longer.set_window(five());
        let inside = t0 + 3 * MINUTE;
        assert_eq!(
            charge_times(&longer, "192.0.2.1", 1000, 4001, inside),
            4000,
            "the 1000 of before stay in the window"
        );
        assert_eq!(
            charge_times(&longer, "192.0.2.1", 1000, 1, t0 + 5 * MINUTE),
            1
        );

        let shorter = RateTable::default();
        shorter.set_window(five());
        assert_eq!(charge_times(&shorter, "192.0.2.1", 1000, 3000, t0), 3000);
        shorter.set_window(Window::ONE_MINUTE);
        let early = t0 + Duration::from_secs(30);
        assert_eq!(charge_times(&shorter, "192.0.2.1", 1000, 1, early), 0);
        assert_eq!(
            charge_times(&shorter, "192.0.2.1", 1000, 1001, t0 + MINUTE),
            1000,
            "the window ended, and its 3000 with it"
        );
    }

    /// The calls after a change from one minute to five read five, so none of them clears the
    /// 1000 charges of the window that runs. A call of one minute at 70 seconds cleared them, and
    /// gave a new allowance. Break: a roll that reads one minute.
    #[test]
    fn no_call_after_a_longer_window_clears_the_count_of_the_window() {
        let table = RateTable::default();
        let t0 = Instant::now();
        assert_eq!(charge_times(&table, "192.0.2.1", 1000, 1000, t0), 1000);
        table.set_window(five());
        let later = t0 + Duration::from_secs(70);
        assert_eq!(charge_times(&table, "192.0.2.1", 1000, 5000, later), 4000);
        let kept = entry(&table, Key::Address(ip("192.0.2.1")));
        assert_eq!((kept.queries, kept.since), (5000, t0));
    }

    static HELD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Runs between the address and the prefix of a charge, or between the check and the charge
    /// of a prefetch: the write side of the window cannot be taken there, so no change of the
    /// window comes in the middle of a call.
    fn held_across(table: &RateTable, stage: Stage) {
        if !matches!(stage, Stage::Between | Stage::Checked) {
            return;
        }
        assert!(
            matches!(
                table.shape.try_write(),
                Err(std::sync::TryLockError::WouldBlock)
            ),
            "the read of the window was let go in the middle of the call"
        );
        HELD.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Each public call that charges holds its one read of the window through the whole charge,
    /// so no change can come between two reads of it. Break: `start_resolution`
    /// that copies the window out of the guard and drops it before `permit`.
    #[test]
    fn a_call_holds_its_window_to_its_end() {
        let table = Arc::new(RateTable::default());
        set_hook(&table, held_across);
        let now = Instant::now();
        let client = ip("192.0.2.1");
        assert!(
            table
                .charge_query(client, Transport::Udp, &limits(10), now)
                .is_ok()
        );
        let resolution = table
            .start_resolution(client, &resolving(10, 10), now)
            .unwrap();
        let prefetch = table
            .start_prefetch(client, &resolving(10, 10), now)
            .unwrap();
        let connection = table.open_connection(client, &connecting(2), now).unwrap();
        assert_eq!(HELD.load(std::sync::atomic::Ordering::SeqCst), 4);
        drop((resolution, prefetch, connection));
        *lock_held(&table.hook) = None;
        assert!(table.shape.try_write().is_ok(), "no read outlives its call");
    }

    /// A change of the window touches no entry and takes no lock of a shard: it ends while a shard
    /// is held, and the entry keeps its counts, its start and its window. The change runs in a
    /// worker with a deadline, and the shard is let go before the join, so a broken change fails
    /// the test rather than hangs it. Break: a `set_window` that locks each shard.
    #[test]
    fn a_change_of_the_window_touches_no_entry() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        assert_eq!(charge_times(&table, "192.0.2.1", 10, 10, now), 10);
        let key = Key::Address(ip("192.0.2.1"));
        let before = entry(&table, key);
        let held = table.lock(key);
        let (done, finished) = std::sync::mpsc::sync_channel(1);
        let worker = {
            let table = Arc::clone(&table);
            std::thread::spawn(move || {
                table.set_window(five());
                let _ = done.send(());
            })
        };
        let waited = finished.recv_timeout(Duration::from_secs(5));
        drop(held);
        // A worker whose end did not come is not joined, so the test fails and does not hang.
        assert!(waited.is_ok(), "the change waited for a shard");
        worker.join().unwrap();
        let after = entry(&table, key);
        assert_eq!(
            (after.queries, after.since, after.period),
            (before.queries, before.since, before.period)
        );
        assert_eq!(table.window(), five());
    }

    /// Ten entries that a resolution in flight pins, so nothing can be evicted for as long as the
    /// permits live: four addresses of each of two prefixes, and the two prefixes.
    fn pinned(table: &Arc<RateTable>, limits: &RateLimits, now: Instant) -> Vec<Permit> {
        let held: Vec<Permit> = ["192.0.2", "198.51.100"]
            .iter()
            .flat_map(|prefix| (1..=4).map(move |host| ip(&format!("{prefix}.{host}"))))
            .map(|client| table.start_resolution(client, limits, now).unwrap())
            .collect();
        assert_eq!(table.len(), 10);
        held
    }

    /// The shared bucket counts over the window, and so does the half check of a prefetch,
    /// for a tracked address and for the shared bucket. With five minutes and ten resolutions a
    /// minute, half is 25. Breaks: a shared bucket charged over one minute, and a half
    /// check of one minute.
    #[test]
    fn the_shared_bucket_and_the_half_budget_check_of_a_prefetch_read_the_same_window() {
        let t0 = Instant::now();
        let later = t0 + MINUTE;
        let past = t0 + 5 * MINUTE;

        // The queries of untracked clients: two a minute, ten in five minutes, between them.
        let table = Arc::new(RateTable::holding(10, 1));
        table.set_window(five());
        let both = RateLimits::new(2, Vec::new()).with_resolutions(100, 100);
        let _held = pinned(&table, &both, t0);
        let shared = |client: &str, times: u32, now: Instant| {
            (0..times)
                .filter(|_| {
                    table
                        .charge_query(ip(client), Transport::Udp, &both, now)
                        .is_ok()
                })
                .count()
        };
        assert_eq!(
            shared("203.0.113.9", 6, t0) + shared("100.64.0.9", 6, t0),
            10
        );
        assert_eq!(
            shared("203.0.113.9", 1, later),
            0,
            "the bucket's window runs on"
        );
        assert_eq!(shared("203.0.113.9", 1, past), 1);
        assert_eq!(table.len(), 10, "every client above went to the bucket");

        // A prefetch from the shared bucket: 24 resolutions leave room for one, 25 do not.
        let table = Arc::new(RateTable::holding(10, 1));
        table.set_window(five());
        let limits = resolving(10, 100);
        let _held = pinned(&table, &limits, t0);
        for _ in 0..24 {
            drop(
                table
                    .start_resolution(ip("203.0.113.9"), &limits, t0)
                    .unwrap(),
            );
        }
        let prefetch = table.start_prefetch(ip("100.64.0.9"), &limits, t0);
        assert!(prefetch.is_some(), "24 of 50 is under half");
        drop(prefetch);
        assert!(
            table
                .start_prefetch(ip("100.64.0.9"), &limits, t0)
                .is_none()
        );
        assert!(
            table
                .start_prefetch(ip("100.64.0.9"), &limits, later)
                .is_none()
        );
        assert!(
            table
                .start_prefetch(ip("100.64.0.9"), &limits, past)
                .is_some()
        );

        // The same for a tracked address.
        let table = Arc::new(RateTable::default());
        table.set_window(five());
        let client = ip("192.0.2.1");
        for _ in 0..24 {
            drop(table.start_resolution(client, &limits, t0).unwrap());
        }
        drop(table.start_prefetch(client, &limits, t0).unwrap());
        assert!(table.start_prefetch(client, &limits, t0).is_none());
        assert!(table.start_prefetch(client, &limits, later).is_none());
        assert!(table.start_prefetch(client, &limits, past).is_some());
    }

    /// With 60 minutes, a full table of entries at their limit keeps every one of them for its
    /// hour, so a new client goes to the shared bucket. An hour on, one makes room. A change to one
    /// minute frees them at once. Break: `evictable` that reads one minute.
    #[test]
    fn an_entry_at_its_limit_is_pinned_until_its_long_window_ends() {
        let t0 = Instant::now();
        let tracked = |table: &RateTable, client: &str| {
            let key = Key::Address(ip(client));
            table.lock(key).spends.contains_key(&key)
        };
        let full = || {
            let table = RateTable::holding(10, 1);
            table.set_window(Window::of_minutes(60));
            // Each address at its 120 of an hour, and each prefix at half of its 960.
            for prefix in ["192.0.2", "198.51.100"] {
                for host in 1..=4 {
                    let client = format!("{prefix}.{host}");
                    assert_eq!(charge_times(&table, &client, 2, 121, t0), 120);
                }
            }
            assert_eq!(table.len(), 10);
            table
        };
        let table = full();
        let _ = table.charge_query(
            ip("203.0.113.9"),
            Transport::Udp,
            &limits(2),
            t0 + 59 * MINUTE,
        );
        assert!(
            !tracked(&table, "203.0.113.9"),
            "every entry is pinned for its hour"
        );
        let _ = table.charge_query(
            ip("203.0.113.10"),
            Transport::Udp,
            &limits(2),
            t0 + 60 * MINUTE,
        );
        assert!(
            tracked(&table, "203.0.113.10"),
            "an hour on, an entry made room"
        );

        let table = full();
        table.set_window(Window::ONE_MINUTE);
        let _ = table.charge_query(
            ip("203.0.113.9"),
            Transport::Udp,
            &limits(2),
            t0 + 2 * MINUTE,
        );
        assert!(
            tracked(&table, "203.0.113.9"),
            "past a window of one minute"
        );
    }

    /// The two halves of a call, by hand: a resolution charged to an address in its window of five
    /// minutes, the window cut to one, and another call a minute later that rolls the entry and
    /// charges it. The prefix then refuses the first call, and its refund gives back its place in
    /// flight and takes nothing from the new window. The control: a refund of a
    /// charge of the window that runs takes its count. Break: a refund that ignores the period.
    #[test]
    fn a_refund_after_a_roll_takes_nothing_from_the_new_window() {
        let table = RateTable::default();
        let t0 = Instant::now();
        let address = Key::Address(ip("192.0.2.1"));
        let limits = resolving(10, 10);
        let (landed, period) = table
            .lock(address)
            .charge(
                address,
                Cost::Resolution,
                Budget::of(&limits, five()),
                Full::Share,
                t0,
            )
            .unwrap();
        table.set_window(Window::ONE_MINUTE);
        let later = t0 + MINUTE;
        let (_, second) = table
            .lock(address)
            .charge(
                address,
                Cost::Resolution,
                Budget::of(&limits, Window::ONE_MINUTE),
                Full::Share,
                later,
            )
            .unwrap();
        assert_ne!(second, period, "the second charge is of a new window");
        table.refund(address, landed, period, Cost::Resolution);
        let kept = entry(&table, address);
        assert_eq!(
            (kept.resolutions, kept.in_flight),
            (1, 1),
            "the second charge stays, and the first one's place came back"
        );
        table.refund(address, landed, second, Cost::Resolution);
        let gone = entry(&table, address);
        assert_eq!((gone.resolutions, gone.in_flight), (0, 0));
    }

    /// A service puts the window of each revision in force, and a reload of the default puts one
    /// minute back. A plain clone shares the table, as it shares the policy. A builder on a clone
    /// makes a table of its own, so the window and the counts of the origin stay.
    /// Breaks: drop the change of the window in `reload_as`, and keep the shared table in
    /// `built_as`.
    #[test]
    fn a_revision_puts_its_window_in_force_and_a_builder_keeps_its_own() {
        let service = crate::DnsService::new();
        let with = |minutes: u8| crate::Settings {
            rate_window: Window::of_minutes(minutes),
            ..crate::Settings::default()
        };
        service.reload(tadoru_core::Revision::new(1), with(5));
        assert_eq!(service.inner.rates.window(), five());
        let limits = service.settings().rates;
        let now = Instant::now();
        let client = ip("192.0.2.1");
        let answered = (0..5001)
            .filter(|_| {
                service
                    .inner
                    .rates
                    .charge_query(client, Transport::Udp, &limits, now)
                    .is_ok()
            })
            .count();
        assert_eq!(answered, 5000);

        let clone = service.clone();
        clone.reload(tadoru_core::Revision::new(2), crate::Settings::default());
        assert_eq!(
            service.inner.rates.window(),
            Window::ONE_MINUTE,
            "one table"
        );
        service.reload(tadoru_core::Revision::new(3), with(5));

        let built = service.clone().built_with(with(3));
        assert_eq!(built.inner.rates.window(), Window::of_minutes(3));
        assert_eq!(
            service.inner.rates.window(),
            five(),
            "the origin keeps its window"
        );
        assert!(
            built
                .inner
                .rates
                .charge_query(client, Transport::Udp, &limits, now)
                .is_ok()
        );
        assert!(
            service
                .inner
                .rates
                .charge_query(client, Transport::Udp, &limits, now)
                .is_err(),
            "and its counts"
        );
    }

    /// Numbers for the property, from a seed, so a failure names the seed that makes it again.
    struct Draws(u64);

    impl Draws {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            mix(self.0) % bound.max(1)
        }
    }

    /// What one key does, written from the events alone: a window starts at the first query it
    /// counts, it ends at that start plus the length in force at a query, and a query passes where
    /// the window holds fewer than the limit times the minutes in force.
    #[derive(Default)]
    struct Model {
        start: Option<Instant>,
        count: u32,
    }

    impl Model {
        fn query(&mut self, now: Instant, minutes: u8, limit: u32) -> bool {
            let ended = self.start.is_some_and(|start| {
                now.saturating_duration_since(start) >= Duration::from_secs(60 * u64::from(minutes))
            });
            if ended || self.start.is_none() {
                self.start = Some(now);
                self.count = 0;
            }
            let passes = self.count < limit * u32::from(minutes);
            if passes {
                self.count += 1;
            }
            passes
        }
    }

    /// For random limits, windows, changes of the window and queries, each decision of the table is
    /// the decision of the model, the table keeps the count of the model, and the count that the
    /// table keeps never passes the limit times the longest minutes of the calls since the table
    /// last started the window. The times land on both sides
    /// of the end of the window under the length before a change and the length after it, for
    /// changes both ways. Breaks: `>` for `>=` in `refusing`, a roll of one
    /// minute, and a `Budget::of` that does not multiply.
    #[test]
    fn a_key_never_passes_its_limit_times_its_minutes() {
        let client = ip("192.0.2.1");
        let address = Key::Address(client);
        for seed in 0..300u64 {
            let mut draws = Draws(seed);
            let table = RateTable::default();
            let limit = 1 + draws.below(5) as u32;
            let mut model = Model::default();
            let (mut minutes, mut before) = (1u8, 1u8);
            let mut now = Instant::now();
            let (mut since_seen, mut widest_seen) = (None, 0u8);
            for step in 0..60 {
                match draws.below(10) {
                    0 | 1 => {
                        before = minutes;
                        minutes =
                            [1, 2, 3, 5, 60, 1 + draws.below(60) as u8][draws.below(6) as usize];
                        table.set_window(Window::of_minutes(minutes));
                    }
                    2..=4 => {
                        let length = |minutes: u8| Duration::from_secs(60 * u64::from(minutes));
                        let around = |end: Instant, draws: &mut Draws| match draws.below(3) {
                            0 => end - Duration::from_secs(1),
                            1 => end,
                            _ => end + Duration::from_secs(1),
                        };
                        let next = match (draws.below(3), model.start) {
                            (0, Some(start)) => around(start + length(minutes), &mut draws),
                            (1, Some(start)) => around(start + length(before), &mut draws),
                            _ => now + Duration::from_secs(draws.below(181)),
                        };
                        now = now.max(next);
                    }
                    _ => {
                        let burst = 1 + draws.below(2 * u64::from(limit) * u64::from(minutes) + 2);
                        for call in 0..burst {
                            let passed = table
                                .charge_query(client, Transport::Udp, &limits(limit), now)
                                .is_ok();
                            let expected = model.query(now, minutes, limit);
                            assert_eq!(passed, expected, "seed {seed}, step {step}, call {call}");
                        }
                        let kept = entry(&table, address);
                        assert_eq!(kept.queries, model.count, "seed {seed}");
                        // The bound, read from the table alone: the longest window of the calls
                        // since the table last started the window of the key.
                        if since_seen != Some(kept.since) {
                            since_seen = Some(kept.since);
                            widest_seen = 0;
                        }
                        widest_seen = widest_seen.max(minutes);
                        assert!(
                            kept.queries <= limit * u32::from(widest_seen),
                            "seed {seed}, step {step}"
                        );
                    }
                }
            }
        }
    }

    /// A reload stores the window and the policy under one write guard. While a call of the table
    /// holds its read, the reload puts neither in force, and once the read ends both go in force.
    /// The reload runs in a worker with deadlines, and the read is let go before the join, so a
    /// broken reload fails the test rather than hangs it. Break: put the policy
    /// in force before `set_window_and` in `reload_as`.
    #[test]
    fn a_reload_puts_its_window_and_its_policy_in_force_under_one_guard() {
        let service = crate::DnsService::new();
        let held = service.inner.rates.read();
        let (done, finished) = std::sync::mpsc::sync_channel(1);
        let worker = {
            let service = service.clone();
            std::thread::spawn(move || {
                service.reload(
                    tadoru_core::Revision::new(1),
                    crate::Settings {
                        rate_window: five(),
                        ..crate::Settings::default()
                    },
                );
                let _ = done.send(());
            })
        };
        let early = finished.recv_timeout(Duration::from_millis(300));
        let revision = service.revision();
        drop(held);
        let ended = early.is_ok() || finished.recv_timeout(Duration::from_secs(5)).is_ok();
        // A worker whose end did not come is not joined, so the test fails and does not hang.
        assert!(ended, "the reload did not end after the call");
        worker.join().unwrap();
        assert!(
            early.is_err(),
            "the reload ended while a call held the window"
        );
        assert_eq!(
            revision, 0,
            "the policy went in force while a call held the window"
        );
        assert_eq!(
            (service.revision(), service.inner.rates.window()),
            (tadoru_core::Revision::new(1), five())
        );
    }

    // The grouping of the clients.

    fn grouped(v4: u8, v6: u8) -> Grouping {
        Grouping::of_lengths(v4, v6)
    }

    /// The key of the prefix of `client` under `grouping`.
    fn prefix_key(client: &str, grouping: Grouping) -> Key {
        Key::Prefix(prefix_within(ip(client), grouping))
    }

    /// The counts of now of `key`, or `None` where the table holds no entry for it.
    fn live(table: &RateTable, key: Key) -> Option<(u32, u32)> {
        table
            .lock(key)
            .spends
            .get(&key)
            .map(|spend| (spend.in_flight, spend.open))
    }

    /// The counts of the window of `key`: queries, resolutions and connections.
    fn spent(table: &RateTable, key: Key) -> (u32, u32, u32) {
        let spend = entry(table, key);
        (spend.queries, spend.resolutions, spend.connections)
    }

    /// The counts of now of the shared bucket of the shard of `key`.
    fn shared_live(table: &RateTable, key: Key) -> (u32, u32) {
        let keys = table.lock(key);
        (keys.shared.in_flight, keys.shared.open)
    }

    /// Lengths that are not whole octets mask both sides of their edge, in both families, and the
    /// length is kept. `prefix_of` keeps its `/24` and `/56`, and `of_lengths` holds each length
    /// to its range. The expected prefixes are written by hand. Breaks: a mask of
    /// `32 - length` ones from the right; `prefix_of` through a grouping other than the default.
    #[test]
    fn a_prefix_masks_lengths_that_are_not_whole_octets() {
        let cases: [(&str, (u8, u8), &str, u8); 14] = [
            ("192.0.31.255", (20, 56), "192.0.16.0", 20),
            ("192.0.32.0", (20, 56), "192.0.32.0", 20),
            ("192.0.15.255", (20, 56), "192.0.0.0", 20),
            ("10.127.255.255", (9, 56), "10.0.0.0", 9),
            ("10.128.0.0", (9, 56), "10.128.0.0", 9),
            ("10.200.1.1", (8, 56), "10.0.0.0", 8),
            ("192.0.2.7", (32, 56), "192.0.2.7", 32),
            ("2001:db8:abcf:ffff::1", (24, 44), "2001:db8:abc0::", 44),
            ("2001:db8:abd0::", (24, 44), "2001:db8:abd0::", 44),
            ("2001:db8:7fff:ffff::", (24, 33), "2001:db8::", 33),
            ("2001:db8:8000::", (24, 33), "2001:db8:8000::", 33),
            ("2001:db8:ffff::1", (24, 32), "2001:db8::", 32),
            ("2001:db8::1:7", (24, 128), "2001:db8::1:7", 128),
            ("2001:db8:0:1ff::", (24, 63), "2001:db8:0:1fe::", 63),
        ];
        for (client, (v4, v6), first, length) in cases {
            assert_eq!(
                prefix_within(ip(client), grouped(v4, v6)),
                Prefix {
                    first: ip(first),
                    length,
                },
                "{client} at {v4}/{v6}"
            );
        }
        assert_eq!(prefix_of(ip("192.0.2.255")), ip("192.0.2.0"));
        assert_eq!(prefix_of(ip("192.0.3.0")), ip("192.0.3.0"));
        assert_eq!(prefix_of(ip("2001:db8:0:ff::1")), ip("2001:db8::"));
        assert_eq!(prefix_of(ip("2001:db8:0:100::")), ip("2001:db8:0:100::"));
        let held = Grouping::of_lengths(7, 31);
        assert_eq!((held.v4(), held.v6()), (8, 32));
        let held = Grouping::of_lengths(33, 129);
        assert_eq!((held.v4(), held.v6()), (32, 128));
    }

    /// Nine addresses of one `/24` at their limit of 10: the default holds them to 80 between them,
    /// and the refusal names the prefix and its length. At `"32/128"` each is counted apart, so all
    /// 90 pass. The same for nine addresses of one `/56`. Break: `charge_both` keys the prefix by
    /// `prefix_of`.
    #[test]
    fn with_32_128_two_addresses_of_one_24_are_counted_apart() {
        let now = Instant::now();
        for (hosts, first, length) in [
            (
                (1..=9)
                    .map(|host| format!("192.0.2.{host}"))
                    .collect::<Vec<_>>(),
                "192.0.2.0",
                24,
            ),
            (
                (1..=9)
                    .map(|host| format!("2001:db8:0:1::{host}"))
                    .collect(),
                "2001:db8::",
                56,
            ),
        ] {
            let table = RateTable::with_shape(Window::ONE_MINUTE, Grouping::DEFAULT);
            let answered: u32 = hosts[..8]
                .iter()
                .map(|host| charge_times(&table, host, 10, 10, now))
                .sum();
            assert_eq!(answered, 80, "{first}");
            let over = table
                .charge_query(ip(&hosts[8]), Transport::Udp, &limits(10), now)
                .unwrap_err();
            assert_eq!(
                (over.scope, over.key, over.length),
                (Scope::Prefix, ip(first), length)
            );
            let over = table
                .charge_query(ip(&hosts[0]), Transport::Udp, &limits(10), now)
                .unwrap_err();
            let whole = if length == 24 { 32 } else { 128 };
            assert_eq!(
                (over.scope, over.key, over.length),
                (Scope::Address, ip(&hosts[0]), whole)
            );

            let apart = RateTable::with_shape(Window::ONE_MINUTE, grouped(32, 128));
            let answered: u32 = hosts
                .iter()
                .map(|host| charge_times(&apart, host, 10, 10, now))
                .sum();
            assert_eq!(answered, 90, "{first} at 32/128");
        }
    }

    /// At `"32/128"` a hold is for its address alone, and at the default for its `/24`. A regroup
    /// clears the holds, and a costly failure that ends after it holds under the new grouping, as
    /// old work does that finishes after a reload. A regroup to the grouping in
    /// force keeps them. Break: `hold` keys by `prefix_of`.
    #[test]
    fn with_32_128_two_addresses_are_suppressed_apart() {
        let now = Instant::now();
        let asked = question("slow.example.com");
        let apart = Suppressed::grouped(grouped(32, 128));
        apart.hold(ip("192.0.2.1"), &asked, now);
        assert!(apart.holds(ip("192.0.2.1"), &asked, now));
        assert!(!apart.holds(ip("192.0.2.2"), &asked, now), "its neighbour");

        let together = Suppressed::default();
        together.hold(ip("192.0.2.1"), &asked, now);
        assert!(together.holds(ip("192.0.2.2"), &asked, now), "the control");
        together.regroup(Grouping::DEFAULT);
        assert!(together.holds(ip("192.0.2.2"), &asked, now), "no change");
        together.regroup(grouped(32, 128));
        assert!(!together.holds(ip("192.0.2.1"), &asked, now), "cleared");
        together.hold(ip("192.0.2.1"), &asked, now);
        assert!(together.holds(ip("192.0.2.1"), &asked, now));
        assert!(
            !together.holds(ip("192.0.2.2"), &asked, now),
            "a late hold reads the grouping in force"
        );
    }

    /// `10.0.0.0/8` and `10.0.0.0/24` have one first address and are two keys: the `/24` at its
    /// limit leaves the `/8` its whole budget. Break: a `Key::Prefix` of the first address alone.
    #[test]
    fn ten_slash_eight_and_ten_slash_twenty_four_are_two_keys() {
        let table = RateTable::holding(16, 1);
        let now = Instant::now();
        let narrow = prefix_key("10.0.0.1", grouped(24, 56));
        let wide = prefix_key("10.0.0.1", grouped(8, 56));
        let (Key::Prefix(one), Key::Prefix(two)) = (narrow, wide) else {
            panic!("two prefixes");
        };
        assert_eq!(one.first, two.first);
        let charge = |key: Key| {
            (0..100)
                .filter(|_| {
                    table
                        .lock(key)
                        .charge(key, Cost::Query(Bar::Other), queries(10), Full::Skip, now)
                        .is_ok()
                })
                .count()
        };
        assert_eq!(charge(narrow), 80);
        assert_eq!(charge(wide), 80, "a key of its own");
    }

    /// A table of one shard with room for three: one resolution of 192.0.2.1 holds its address and
    /// its `/24`, and one of 198.51.100.1 holds its address alone, its prefix skipped.
    fn skipped_prefix(table: &Arc<RateTable>, now: Instant) -> (Permit, Permit) {
        let limits = resolving(100, 100);
        let first = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let skipped = table
            .start_resolution(ip("198.51.100.1"), &limits, now)
            .unwrap();
        assert_eq!(
            skipped.held.as_ref().map(|held| held.charged),
            Some(Charged {
                address: Landed::Tracked,
                prefix: Landed::Skipped,
            })
        );
        (first, skipped)
    }

    /// A permit whose prefix was skipped gives nothing to the entry that the prefix gets later in
    /// the same epoch, because that entry never held its count. Break: give back to a skipped
    /// prefix in the epoch of the charge.
    #[test]
    fn a_skipped_prefix_gives_nothing_to_a_later_prefix_entry() {
        let table = Arc::new(RateTable::holding(3, 1));
        let now = Instant::now();
        let (first, skipped) = skipped_prefix(&table, now);
        drop(first);
        // The two entries of 192.0.2.1 can go now, so the next resolution of the `/24` of
        // 198.51.100.1 makes its address and its prefix.
        let later = table
            .start_resolution(ip("198.51.100.2"), &resolving(100, 100), now)
            .unwrap();
        let prefix = prefix_key("198.51.100.1", Grouping::DEFAULT);
        assert_eq!(live(&table, prefix), Some((1, 0)));
        drop(skipped);
        assert_eq!(live(&table, prefix), Some((1, 0)), "the later count stays");
        drop(later);
        assert_eq!(live(&table, prefix), Some((0, 0)));
    }

    /// Across a regroup, the same permit gives back to the new prefix of its address, which the
    /// regroup gave its count, though its old prefix was skipped. A permit of the shared bucket
    /// gives back to the bucket alone. Breaks: the row of an older epoch reads the landing of the
    /// prefix, and a regroup that keeps the epoch.
    #[test]
    fn a_skipped_prefix_across_a_regroup_gives_back_to_the_new_prefix() {
        let table = Arc::new(RateTable::holding(3, 1));
        let now = Instant::now();
        let limits = resolving(100, 100);
        let (first, skipped) = skipped_prefix(&table, now);
        table.regroup(grouped(16, 56), &limits, now).unwrap();
        let wide = prefix_key("198.51.100.1", grouped(16, 56));
        assert_eq!(live(&table, wide), Some((1, 0)), "from its address");
        assert_eq!(table.len(), 4, "two addresses and two live prefixes");
        drop(skipped);
        assert_eq!(live(&table, wide), Some((0, 0)));
        assert_eq!(live(&table, Key::Address(ip("198.51.100.1"))), Some((0, 0)));
        drop(first);
        assert_eq!(
            live(&table, prefix_key("192.0.2.1", grouped(16, 56))),
            Some((0, 0))
        );

        // The shared bucket: a table of room for two, both live.
        let table = Arc::new(RateTable::holding(2, 1));
        let first = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let shared = table
            .start_resolution(ip("203.0.113.1"), &limits, now)
            .unwrap();
        let address = Key::Address(ip("203.0.113.1"));
        assert_eq!(shared_live(&table, address), (1, 0));
        table.regroup(grouped(16, 56), &limits, now).unwrap();
        let other = prefix_key("192.0.2.1", grouped(16, 56));
        assert_eq!(live(&table, other), Some((1, 0)));
        drop(shared);
        assert_eq!(shared_live(&table, address), (0, 0));
        assert_eq!(live(&table, other), Some((1, 0)), "no prefix changed");
        assert_eq!(
            live(&table, prefix_key("203.0.113.1", grouped(16, 56))),
            None
        );
        drop(first);
    }

    /// A regroup to `"32/128"` on a full shard of resolutions running and a connection open keeps
    /// every live prefix, past the bound, and each permit gives back to it. Then the shard holds
    /// more than its bound, and a new address lands in the shared bucket rather than in a place
    /// that an eviction made. Rounds of charges, drops and regroups hold the
    /// addresses to the bound, with exact counts of now. Breaks: a bound on the live prefixes of a
    /// regroup; an entry made after an eviction that left the shard full.
    #[test]
    fn a_regroup_on_a_full_table_keeps_every_live_prefix() {
        let table = Arc::new(RateTable::holding(4, 1));
        let now = Instant::now();
        let resolutions = resolving(100, 100);
        let held = vec![
            table
                .start_resolution(ip("192.0.2.1"), &resolutions, now)
                .unwrap(),
            table
                .start_resolution(ip("192.0.2.2"), &resolutions, now)
                .unwrap(),
            table
                .open_connection(ip("198.51.100.1"), &connecting(20), now)
                .unwrap(),
        ];
        assert_eq!(
            table.len(),
            4,
            "three addresses and one prefix, the second skipped"
        );
        let apart = grouped(32, 128);
        let regrouped = table.regroup(apart, &resolutions, now).unwrap();
        assert_eq!((regrouped.kept, regrouped.dropped), (3, 0));
        assert_eq!(table.len(), 6, "past the bound of four");
        for (client, counts) in [
            ("192.0.2.1", (1, 0)),
            ("192.0.2.2", (1, 0)),
            ("198.51.100.1", (0, 1)),
        ] {
            assert_eq!(
                live(&table, prefix_key(client, apart)),
                Some(counts),
                "{client}"
            );
        }
        drop(held);
        for client in ["192.0.2.1", "192.0.2.2", "198.51.100.1"] {
            assert_eq!(
                live(&table, prefix_key(client, apart)),
                Some((0, 0)),
                "{client}"
            );
            assert_eq!(
                live(&table, Key::Address(ip(client))),
                Some((0, 0)),
                "{client}"
            );
        }

        // Six entries, each one evictable now: one eviction leaves five, which is still past four.
        let newcomer = ip("203.0.113.1");
        let shared = table.start_resolution(newcomer, &resolutions, now).unwrap();
        assert_eq!(table.len(), 5, "one entry went, and none came");
        assert_eq!(live(&table, Key::Address(newcomer)), None);
        assert_eq!(shared_live(&table, Key::Address(newcomer)), (1, 0));
        drop(shared);

        let many = resolving(10_000, 1_000);
        let mut draws = Draws(7);
        for round in 0..40u32 {
            let grouping =
                [grouped(32, 128), Grouping::DEFAULT, grouped(16, 48)][draws.below(3) as usize];
            let permits: Vec<Permit> = (0..3)
                .map(|_| {
                    let client =
                        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (draws.below(1 << 16) as u32)));
                    table.start_resolution(client, &many, now).unwrap()
                })
                .collect();
            let _ = table.regroup(grouping, &many, now);
            let addresses = lock(&table.shards[0])
                .spends
                .keys()
                .filter(|key| matches!(key, Key::Address(_)))
                .count();
            assert!(addresses <= 4, "round {round}: {addresses} addresses");
            drop(permits);
            let keys = lock(&table.shards[0]);
            assert!(
                keys.spends.values().all(|spend| !spend.is_live()),
                "round {round}"
            );
            assert_eq!((keys.shared.in_flight, keys.shared.open), (0, 0));
        }
    }

    /// At a full regroup, the prefixes with counts of their window alone fill the room that is
    /// left: first those that eviction cannot take under the new limits, then the latest used.
    /// From `"8/56"` to the default, ten entries: five addresses of `10.1.0.0/24` at their limit,
    /// whose `/24` then holds 50 of its 80 and is pinned, one address of each of `10.3.0.0/24` and
    /// `10.2.0.0/24`, asked in that order, and a resolution of 192.0.2.1. With room for one prefix
    /// after the live one, the pinned one stays. With room for two, the latest used stays too.
    /// The same with a UDP bar of 10 and a bar of 1000, over UDP: the `/24` at 50 is past half of
    /// the 80 of UDP and far under half of the 8000 of the others, so the bar of UDP alone pins it.
    /// Breaks: an order by the time of use alone; a sort whose budget leaves
    /// out the bar of UDP.
    #[test]
    fn a_full_regroup_keeps_the_pinned_prefixes_first() {
        let t0 = Instant::now();
        for limits in [
            RateLimits::new(10, Vec::new()),
            RateLimits::new(1000, Vec::new()).with_udp_queries(10),
        ] {
            let limits = limits.with_resolutions(100, 100);
            for (most, kept) in [
                (10, ["10.1.0.1"].as_slice()),
                (11, &["10.1.0.1", "10.2.0.1"]),
            ] {
                let case = format!("{limits:?} with room for {most}");
                let table = Arc::new(RateTable::holding(most, 1));
                // An empty table regroups with nothing to build, which sets its grouping.
                table.regroup(grouped(8, 56), &limits, t0).unwrap();
                let udp = Transport::Udp;
                for host in 1..=5 {
                    let client = format!("10.1.0.{host}");
                    assert_eq!(
                        ask_over(&table, &client, udp, &limits, 11, t0),
                        10,
                        "{case}"
                    );
                }
                ask_over(
                    &table,
                    "10.3.0.1",
                    udp,
                    &limits,
                    1,
                    t0 + Duration::from_secs(1),
                );
                ask_over(
                    &table,
                    "10.2.0.1",
                    udp,
                    &limits,
                    1,
                    t0 + Duration::from_secs(2),
                );
                let running = table
                    .start_resolution(ip("192.0.2.1"), &limits, t0 + Duration::from_secs(3))
                    .unwrap();
                assert_eq!(table.len(), 10, "{case}");
                let at = t0 + Duration::from_secs(4);
                let regrouped = table.regroup(Grouping::DEFAULT, &limits, at).unwrap();
                assert_eq!(regrouped.kept, 1 + kept.len(), "{case}");
                assert_eq!(regrouped.dropped, 3 - kept.len(), "{case}");
                for client in ["10.1.0.1", "10.2.0.1", "10.3.0.1"] {
                    let key = prefix_key(client, Grouping::DEFAULT);
                    let held = table.lock(key).spends.contains_key(&key);
                    assert_eq!(held, kept.contains(&client), "{client}, {case}");
                }
                assert_eq!(
                    spent(&table, prefix_key("10.1.0.1", Grouping::DEFAULT)),
                    (50, 0, 0),
                    "{case}"
                );
                drop(running);
            }
        }
    }

    /// One window of one minute: 192.0.2.1 asks 3 queries at three minutes, and 192.0.2.2 asks 2
    /// at the start and holds a resolution. At six minutes the window becomes five minutes and
    /// the grouping a `/16`. The regroup rolls each address with five minutes: the window of the
    /// first runs on, and the second's ended, though its resolution still counts. The new `/16`
    /// holds 3 queries, no resolution of its window and the one in flight, from six minutes on.
    /// Break: a roll with one minute, or none.
    #[test]
    fn a_regroup_rolls_with_the_new_window() {
        let table = Arc::new(RateTable::default());
        let t0 = Instant::now();
        let limits = RateLimits::new(10, Vec::new()).with_resolutions(10, 10);
        charge_times(&table, "192.0.2.2", 10, 2, t0);
        let running = table
            .start_resolution(ip("192.0.2.2"), &limits, t0)
            .unwrap();
        charge_times(&table, "192.0.2.1", 10, 3, t0 + 3 * MINUTE);
        table.set_window(five());
        let at = t0 + 6 * MINUTE;
        table.regroup(grouped(16, 56), &limits, at).unwrap();
        let first = Key::Address(ip("192.0.2.1"));
        let second = Key::Address(ip("192.0.2.2"));
        assert_eq!(spent(&table, first), (3, 0, 0));
        assert_eq!(spent(&table, second), (0, 0, 0), "its window ended");
        assert_eq!(
            live(&table, second),
            Some((1, 0)),
            "and its resolution counts"
        );
        let wide = prefix_key("192.0.2.1", grouped(16, 56));
        assert_eq!(spent(&table, wide), (3, 0, 0));
        assert_eq!(live(&table, wide), Some((1, 0)));
        assert_eq!(entry(&table, wide).since, at);
        drop(running);
        assert_eq!(live(&table, wide), Some((0, 0)));
    }

    /// A worked case: 1000 queries of one address at its limit of 1000, then at 30 seconds a
    /// regroup to `"32/128"` and a limit of 10, so 80 for the prefix. At 61 seconds the address
    /// rolled, and its own prefix, whose window started at the regroup with the 1000, still
    /// refuses. At 91 seconds that window ends too. So `"32/128"` stops the grouping of two
    /// addresses, and the counts that a change carries can refuse for one window.
    #[test]
    fn the_counts_that_a_regroup_carries_refuse_for_one_window() {
        let table = RateTable::default();
        let t0 = Instant::now();
        assert_eq!(charge_times(&table, "192.0.2.1", 1000, 1000, t0), 1000);
        table
            .regroup(grouped(32, 128), &limits(10), t0 + Duration::from_secs(30))
            .unwrap();
        let over = table
            .charge_query(
                ip("192.0.2.1"),
                Transport::Udp,
                &limits(10),
                t0 + Duration::from_secs(61),
            )
            .unwrap_err();
        assert_eq!(
            (over.scope, over.key, over.length),
            (Scope::Prefix, ip("192.0.2.1"), 32)
        );
        assert!(
            table
                .charge_query(
                    ip("192.0.2.1"),
                    Transport::Udp,
                    &limits(10),
                    t0 + Duration::from_secs(91)
                )
                .is_ok()
        );
    }

    /// Three regroups, the last back to the grouping of the charge, and a second permit of the
    /// last epoch on the same address. Each count is asserted before the last drop, so a
    /// saturating subtraction cannot hide a wrong refund. A drop before a regroup leaves the new
    /// prefix with nothing of now. Breaks: an older permit that gives back to the prefix it
    /// charged; a regroup that keeps the epoch.
    #[test]
    fn a_permit_gives_back_across_many_regroups() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = resolving(100, 100);
        let client = ip("192.0.2.1");
        let address = Key::Address(client);
        let old = table.start_resolution(client, &limits, now).unwrap();
        for grouping in [grouped(16, 56), grouped(32, 128), Grouping::DEFAULT] {
            table.regroup(grouping, &limits, now).unwrap();
        }
        assert_eq!(table.grouping(), (Grouping::DEFAULT, 3));
        let new = table.start_resolution(client, &limits, now).unwrap();
        let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
        assert_eq!(
            (live(&table, address), live(&table, prefix)),
            (Some((2, 0)), Some((2, 0)))
        );
        drop(old);
        assert_eq!(
            (live(&table, address), live(&table, prefix)),
            (Some((1, 0)), Some((1, 0)))
        );
        drop(new);
        assert_eq!(
            (live(&table, address), live(&table, prefix)),
            (Some((0, 0)), Some((0, 0)))
        );

        // A drop, then a regroup: the new prefix holds the count of the window and nothing of now.
        let gone = table.start_resolution(client, &limits, now).unwrap();
        drop(gone);
        table.regroup(grouped(16, 56), &limits, now).unwrap();
        let wide = prefix_key("192.0.2.1", grouped(16, 56));
        assert_eq!(live(&table, wide), Some((0, 0)));
        assert_eq!(spent(&table, wide), (0, 3, 0));
    }

    /// How long a test waits for a step that has to come.
    const STEP: Duration = Duration::from_secs(5);

    /// How long a test waits to see that a step does not come.
    const QUIET: Duration = Duration::from_millis(300);

    /// A drop paused at `stage`, under its read of the shape, and a regroup in another worker.
    /// The regroup cannot end until the drop goes on, and the counts end exact. Every wait has a
    /// deadline, the drop is let go before any assert, and a worker is joined only once its end
    /// came, so a broken table fails the test and does not hang it.
    fn a_regroup_waits_for_a_drop_paused_at(stage: Stage) {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = resolving(100, 100);
        let permit = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let (paused, at_pause) = std::sync::mpsc::sync_channel(1);
        let (resume, resumed) = std::sync::mpsc::sync_channel::<()>(1);
        let resumed = Mutex::new(resumed);
        set_hook(&table, move |_, at| {
            if at == stage {
                let _ = paused.send(());
                let _ = lock_held(&resumed).recv_timeout(STEP);
            }
        });
        let (dropped, drop_ended) = std::sync::mpsc::sync_channel(1);
        let dropping = std::thread::spawn(move || {
            drop(permit);
            let _ = dropped.send(());
        });
        let reached = at_pause.recv_timeout(STEP);
        // The drop is paused here. Its read of the shape has to be held, whatever the scheduler
        // does with the regroup below, so the write side is refused now. A
        // guard that the probe gets drops at once, at the end of this statement.
        let held = matches!(
            table.shape.try_write(),
            Err(std::sync::TryLockError::WouldBlock)
        );
        let (regrouped, regroup_ended) = std::sync::mpsc::sync_channel(1);
        let regrouping = {
            let table = Arc::clone(&table);
            let limits = limits.clone();
            std::thread::spawn(move || {
                let _ = table.regroup(grouped(16, 56), &limits, now);
                let _ = regrouped.send(());
            })
        };
        let early = regroup_ended.recv_timeout(QUIET);
        let _ = resume.send(());
        let drop_end = drop_ended.recv_timeout(STEP);
        let regroup_end = match early {
            Ok(()) => Ok(()),
            Err(_) => regroup_ended.recv_timeout(STEP),
        };
        *lock_held(&table.hook) = None;
        if drop_end.is_ok() {
            dropping.join().unwrap();
        }
        if regroup_end.is_ok() {
            regrouping.join().unwrap();
        }
        assert!(reached.is_ok(), "the drop did not reach {stage:?}");
        assert!(
            held,
            "the drop paused at {stage:?} held no read of the shape"
        );
        assert!(
            early.is_err(),
            "the regroup ended while a drop was paused at {stage:?}"
        );
        assert!(
            drop_end.is_ok() && regroup_end.is_ok(),
            "a worker did not end"
        );
        assert_eq!(table.grouping().1, 1);
        assert_eq!(live(&table, Key::Address(ip("192.0.2.1"))), Some((0, 0)));
        let wide = prefix_key("192.0.2.1", grouped(16, 56));
        assert_eq!(live(&table, wide), Some((0, 0)));
        assert_eq!(
            live(&table, prefix_key("192.0.2.1", Grouping::DEFAULT)),
            None
        );
    }

    /// A drop paused after it read the epoch holds off the regroup. Break: a drop that reads the
    /// epoch with no read held across its counts, which leaves the new prefix at 1 for ever.
    #[test]
    fn a_regroup_waits_for_a_drop_after_its_snapshot() {
        a_regroup_waits_for_a_drop_paused_at(Stage::Snapshot);
    }

    /// A drop paused between its address and its prefix holds off the regroup too. Break: a read
    /// let go after the address.
    #[test]
    fn a_regroup_waits_for_a_drop_between_its_two_keys() {
        a_regroup_waits_for_a_drop_paused_at(Stage::Address);
    }

    /// The text of a panic that `f` ends with, or `None` where it ends. For the tests of the
    /// tripwire, which a debug build alone has.
    #[cfg(debug_assertions)]
    fn panic_of(f: impl FnOnce()) -> Option<String> {
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        ended.err().map(|cause| {
            cause
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| cause.downcast_ref::<&str>().map(ToString::to_string))
                .unwrap_or_default()
        })
    }

    /// A counted permit dropped inside a call, under its read of the shape, panics in a debug build
    /// rather than waits for a writer that waits for it. The mark goes with the read, so a drop
    /// after the call gives back as it should. Break: a `ShapeRead` with no mark.
    #[cfg(debug_assertions)]
    #[test]
    fn a_permit_dropped_under_a_read_of_its_table_panics() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let resolutions = resolving(100, 100);
        let inside = Arc::new(Mutex::new(Some(
            table
                .start_resolution(ip("192.0.2.1"), &resolutions, now)
                .unwrap(),
        )));
        let held = Arc::clone(&inside);
        set_hook(&table, move |_, stage| {
            if stage == Stage::Between {
                drop(lock_held(&held).take());
            }
        });
        let panicked = panic_of(|| {
            let _ = table.charge_query(ip("198.51.100.1"), Transport::Udp, &limits(10), now);
        });
        *lock_held(&table.hook) = None;
        assert!(
            panicked.is_some_and(|text| text.contains("dropped while its thread holds")),
            "no panic of the tripwire"
        );
        // A permit of another table dropped under this table's read does not trip it.
        let other = Arc::new(RateTable::default());
        let theirs = other
            .start_resolution(ip("192.0.2.1"), &resolutions, now)
            .unwrap();
        let shape = table.read();
        drop(theirs);
        drop(shape);
        let after = table
            .start_resolution(ip("192.0.2.1"), &resolutions, now)
            .unwrap();
        drop(after);
        assert_eq!(
            live(&table, Key::Address(ip("192.0.2.1"))),
            Some((1, 0)),
            "the permit that panicked"
        );
        assert_eq!(live(&other, Key::Address(ip("192.0.2.1"))), Some((0, 0)));
    }

    /// A counted permit dropped in the publication of `set_shape_and`, under the write guard,
    /// panics in a debug build, and the mark goes on unwind, so the next drop on that thread gives
    /// back. Without the mark the drop waits for its own write guard, so the whole case runs in a
    /// worker, and the test waits for its answer with a deadline and touches the table only once
    /// the answer came. Break: a `set_shape_and` with no mark, which then fails at the deadline.
    #[cfg(debug_assertions)]
    #[test]
    fn a_permit_dropped_in_a_publication_panics() {
        let table = Arc::new(RateTable::default());
        let (answer, answered) = std::sync::mpsc::sync_channel(1);
        let worker = {
            let table = Arc::clone(&table);
            std::thread::spawn(move || {
                let now = Instant::now();
                let limits = resolving(100, 100);
                let inside = table
                    .start_resolution(ip("192.0.2.1"), &limits, now)
                    .unwrap();
                let suppressed = Suppressed::default();
                let panicked = panic_of(|| {
                    table.set_shape_and(
                        Window::ONE_MINUTE,
                        Grouping::DEFAULT,
                        &limits,
                        &suppressed,
                        || {
                            drop(inside);
                        },
                    );
                });
                let next = table
                    .start_resolution(ip("192.0.2.2"), &limits, now)
                    .unwrap();
                drop(next);
                let _ = answer.send(panicked);
            })
        };
        let panicked = answered.recv_timeout(STEP);
        assert!(
            panicked.is_ok(),
            "the publication hung on the drop of a permit"
        );
        worker.join().unwrap();
        assert!(
            panicked
                .unwrap()
                .is_some_and(|text| text.contains("dropped while its thread holds")),
            "no panic of the tripwire"
        );
        assert_eq!(live(&table, Key::Address(ip("192.0.2.2"))), Some((0, 0)));
    }

    /// The same case with two permits: the first panics, and the unwind drops the second under the
    /// same write guard. The second skips its release rather than wait for the lock of its own
    /// thread, so the worker ends, the panic of the first is the one that comes back, and the
    /// counts of both stay. The case runs in a worker with a deadline. Break: a check that lets a
    /// permit take the lock during any unwind, which then fails at the deadline.
    #[cfg(debug_assertions)]
    #[test]
    fn two_permits_dropped_in_a_publication_panic_once_and_end() {
        let table = Arc::new(RateTable::default());
        let (answer, answered) = std::sync::mpsc::sync_channel(1);
        let worker = {
            let table = Arc::clone(&table);
            std::thread::spawn(move || {
                let now = Instant::now();
                let limits = resolving(100, 100);
                let both: Vec<Permit> = ["192.0.2.1", "198.51.100.1"]
                    .iter()
                    .map(|client| table.start_resolution(ip(client), &limits, now).unwrap())
                    .collect();
                let suppressed = Suppressed::default();
                let panicked = panic_of(|| {
                    table.set_shape_and(
                        Window::ONE_MINUTE,
                        Grouping::DEFAULT,
                        &limits,
                        &suppressed,
                        || {
                            drop(both);
                        },
                    );
                });
                let _ = answer.send(panicked);
            })
        };
        let panicked = answered.recv_timeout(STEP);
        assert!(
            panicked.is_ok(),
            "the unwind hung on the drop of the second permit"
        );
        worker.join().unwrap();
        assert!(
            panicked
                .unwrap()
                .is_some_and(|text| text.contains("dropped while its thread holds")),
            "not the panic of the first permit"
        );
        for client in ["192.0.2.1", "198.51.100.1"] {
            assert_eq!(
                live(&table, Key::Address(ip(client))),
                Some((1, 0)),
                "{client}"
            );
        }
    }

    /// The warning line of a refusal names its length: 24 for the `/24` of the default, and 32 for
    /// an address. The capture keeps a second subscriber registered, so a thread
    /// of another test that meets the line first cannot make its interest "never" for this
    /// capture. Break: take `length` out of the line in `note_limited`.
    #[test]
    fn the_line_of_a_refusal_names_its_length() {
        use std::io::Write;
        #[derive(Clone, Default)]
        struct Kept(Arc<Mutex<Vec<u8>>>);
        impl Write for Kept {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                lock_held(&self.0).extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
            type Writer = Self;
            fn make_writer(&'a self) -> Self {
                self.clone()
            }
        }
        static BESIDE: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        BESIDE.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));

        let table = RateTable::default();
        let now = Instant::now();
        for host in 1..=8 {
            charge_times(&table, &format!("192.0.2.{host}"), 10, 10, now);
        }
        let prefix = table
            .charge_query(ip("192.0.2.9"), Transport::Udp, &limits(10), now)
            .unwrap_err();
        let address = table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
            .unwrap_err();
        assert!(
            prefix.first && address.first,
            "both are the first of their window"
        );
        let kept = Kept::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            crate::note_limited(prefix);
            crate::note_limited(address);
        });
        let logged = String::from_utf8_lossy(&lock_held(&kept.0)).into_owned();
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("a client reached a rate limit"))
            .collect();
        assert_eq!(lines.len(), 2, "{logged}");
        assert!(
            lines[0].contains("key=192.0.2.0") && lines[0].contains("length=24"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains("key=192.0.2.1") && lines[1].contains("length=32"),
            "{}",
            lines[1]
        );
    }

    /// The publication of `set_shape_and` comes last: by then the new prefixes are built, and the
    /// suppression reads the new grouping. The checks run inside the publication
    /// and come back out, so no assert fails under the write guard. Break: the regroup of the
    /// suppression after `publish`.
    #[test]
    fn the_publication_comes_after_the_regroup_and_the_suppression() {
        let table = Arc::new(RateTable::default());
        let now = Instant::now();
        let limits = resolving(100, 100);
        let permit = table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .unwrap();
        let suppressed = Suppressed::default();
        let apart = grouped(32, 128);
        let wide = prefix_key("192.0.2.1", apart);
        let (built, grouping) = table.set_shape_and(five(), apart, &limits, &suppressed, || {
            (live(&table, wide), suppressed.grouping())
        });
        assert_eq!(built, Some((1, 0)), "the prefixes were built before");
        assert_eq!(grouping, apart, "the suppression was regrouped before");
        assert_eq!(table.grouping(), (apart, 1));
        assert_eq!(table.window(), five());
        // The same shape again: no regroup, and the epoch stays.
        table.set_shape_and(five(), apart, &limits, &suppressed, || ());
        assert_eq!(table.grouping(), (apart, 1));
        drop(permit);
        assert_eq!(live(&table, wide), Some((0, 0)));
    }

    /// A service regroups at a revision that changes `Settings::rate_prefix`, once, and keeps its epoch at a
    /// revision that does not. A builder on a clone gets a table and a suppression of its own, so
    /// the grouping of the origin stays. Breaks: no regroup in `set_shape_and`, a regroup at each
    /// reload, and a builder that shares the suppression.
    #[test]
    fn a_revision_puts_its_grouping_in_force_and_a_builder_keeps_its_own() {
        let service = crate::DnsService::new();
        let with = |grouping: Grouping| crate::Settings {
            rate_prefix: grouping,
            ..crate::Settings::default()
        };
        let apart = grouped(32, 128);
        service.reload(tadoru_core::Revision::new(1), with(apart));
        assert_eq!(service.inner.rates.grouping(), (apart, 1));
        assert_eq!(service.inner.suppressed.grouping(), apart);
        service.reload(tadoru_core::Revision::new(2), with(apart));
        assert_eq!(
            service.inner.rates.grouping(),
            (apart, 1),
            "no change, no regroup"
        );

        let other = grouped(16, 48);
        let built = service.clone().built_with(with(other));
        assert_eq!(built.inner.rates.grouping(), (other, 0));
        assert_eq!(built.inner.suppressed.grouping(), other);
        assert_eq!(
            service.inner.rates.grouping(),
            (apart, 1),
            "the origin keeps its table"
        );
        assert_eq!(
            service.inner.suppressed.grouping(),
            apart,
            "and its suppression"
        );
    }

    /// Each live permit, and where the oracle says its counts of now sit.
    struct Live {
        permit: Permit,
        cost: Cost,
        client: IpAddr,
        /// Whether the prefix of the grouping in force holds its count: its prefix landed
        /// `Tracked` at its charge, or a regroup came after its charge. False for an address in
        /// the shared bucket.
        in_prefix: bool,
        /// Whether its address entry holds its count, rather than the shared bucket.
        tracked: bool,
    }

    /// For random charges of resolutions and connections over a small table, drops, times and
    /// regroups, the counts of now of each entry equal an oracle written from the events alone:
    /// an address holds its live permits that were tracked, and a prefix those of them whose
    /// prefix under the grouping in force holds them. After each regroup, each prefix holds the
    /// sum of its addresses. After the last drop, every count of now is 0. Breaks: a drop that
    /// gives back to the prefix of its charge, and a regroup that keeps the epoch.
    #[test]
    fn after_a_regroup_each_prefix_holds_the_sum_of_its_addresses() {
        let groupings = [
            Grouping::DEFAULT,
            grouped(16, 48),
            grouped(32, 128),
            grouped(8, 32),
        ];
        let clients = [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.3.1",
            "192.1.0.1",
            "198.51.100.1",
            "2001:db8::1",
            "2001:db8:0:1::1",
            "2001:db8:1::1",
        ];
        let limits = RateLimits::new(0, Vec::new())
            .with_resolutions(1000, 1000)
            .with_connections(200);
        for seed in 0..300u64 {
            let mut draws = Draws(seed);
            let table = Arc::new(RateTable::holding(2 + draws.below(10) as usize, 1));
            let mut grouping = Grouping::DEFAULT;
            let mut now = Instant::now();
            let mut held: Vec<Live> = Vec::new();
            for step in 0..80 {
                match draws.below(10) {
                    0 => {
                        grouping = groupings[draws.below(4) as usize];
                        if table.regroup(grouping, &limits, now).is_none() {
                            continue;
                        }
                        for live in &mut held {
                            live.in_prefix = live.tracked;
                        }
                        // The sum of the addresses, read from the table alone.
                        let keys = lock(&table.shards[0]);
                        let mut sums: HashMap<Prefix, (u32, u32)> = HashMap::new();
                        for (key, spend) in &keys.spends {
                            if let Key::Address(address) = key {
                                let sum =
                                    sums.entry(prefix_within(*address, grouping)).or_default();
                                *sum = (sum.0 + spend.in_flight, sum.1 + spend.open);
                            }
                        }
                        for (key, spend) in &keys.spends {
                            if let Key::Prefix(prefix) = key {
                                assert_eq!(
                                    (spend.in_flight, spend.open),
                                    sums.get(prefix).copied().unwrap_or_default(),
                                    "seed {seed}, step {step}, {prefix:?}"
                                );
                            }
                        }
                        // And each sum with a count of now has its entry: a live prefix is
                        // never dropped.
                        for (prefix, sum) in &sums {
                            if *sum != (0, 0) {
                                assert!(
                                    keys.spends.contains_key(&Key::Prefix(*prefix)),
                                    "seed {seed}, step {step}: {prefix:?} holds {sum:?} and no entry"
                                );
                            }
                        }
                    }
                    1 => now += Duration::from_secs(draws.below(90)),
                    2..=4 if !held.is_empty() => {
                        let at = draws.below(held.len() as u64) as usize;
                        drop(held.swap_remove(at).permit);
                    }
                    _ => {
                        let client = ip(clients[draws.below(clients.len() as u64) as usize]);
                        let cost = [Cost::Resolution, Cost::Connection][draws.below(2) as usize];
                        let charged = match cost {
                            Cost::Connection => table.open_connection(client, &limits, now),
                            _ => table.start_resolution(client, &limits, now),
                        };
                        let permit = charged.unwrap();
                        let landed = permit.held.as_ref().unwrap().charged;
                        held.push(Live {
                            permit,
                            cost,
                            client,
                            in_prefix: landed.prefix == Landed::Tracked,
                            tracked: landed.address == Landed::Tracked,
                        });
                    }
                }
                let count = |cost: Cost, of: &dyn Fn(&Live) -> bool| {
                    held.iter()
                        .filter(|live| live.cost == cost && of(live))
                        .count() as u32
                };
                let keys = lock(&table.shards[0]);
                for (key, spend) in &keys.spends {
                    let of: Box<dyn Fn(&Live) -> bool> = match *key {
                        Key::Address(address) => {
                            Box::new(move |live: &Live| live.tracked && live.client == address)
                        }
                        Key::Prefix(prefix) => Box::new(move |live: &Live| {
                            live.in_prefix && prefix_within(live.client, grouping) == prefix
                        }),
                    };
                    assert_eq!(
                        (spend.in_flight, spend.open),
                        (count(Cost::Resolution, &*of), count(Cost::Connection, &*of)),
                        "seed {seed}, step {step}, {key:?}"
                    );
                }
                // Each live permit has the entries that hold its count, so no count of now sits
                // in a key that is gone.
                for live in &held {
                    if live.tracked {
                        assert!(
                            keys.spends.contains_key(&Key::Address(live.client)),
                            "seed {seed}, step {step}: no entry of {}",
                            live.client
                        );
                    }
                    if live.in_prefix {
                        let prefix = Key::Prefix(prefix_within(live.client, grouping));
                        assert!(
                            keys.spends.contains_key(&prefix),
                            "seed {seed}, step {step}: no entry of {prefix:?}"
                        );
                    }
                }
                let shared = |live: &Live| !live.tracked;
                assert_eq!(
                    (keys.shared.in_flight, keys.shared.open),
                    (
                        count(Cost::Resolution, &shared),
                        count(Cost::Connection, &shared)
                    ),
                    "seed {seed}, step {step}, the shared bucket"
                );
            }
            drop(held);
            let keys = lock(&table.shards[0]);
            assert!(
                keys.spends.values().all(|spend| !spend.is_live()),
                "seed {seed}"
            );
            assert_eq!(
                (keys.shared.in_flight, keys.shared.open),
                (0, 0),
                "seed {seed}"
            );
        }
    }

    // The half check of a prefetch and its charge under the locks of their shards.

    /// Whether the shard of each of `keys` is locked now. A probe from the thread that holds a
    /// lock is refused as well, so a hook can ask it of its own call.
    fn locked(table: &RateTable, keys: &[Key]) -> bool {
        keys.iter().all(|key| {
            matches!(
                table.shards[table.shard_of(*key)].try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            )
        })
    }

    /// Run `call` in a worker, and answer its result where it ends within [`STEP`], or `None`
    /// where it does not (see [`within_for`]).
    fn within<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        within_for(STEP, call)
    }

    /// The bound of the body of a test of prefetches in turn, which waits up to [`STEP`] twice.
    const BODY: Duration = Duration::from_secs(15);

    /// Run `call` in a worker, and answer its result where it ends within `bound`, or `None` where
    /// it does not. A worker is joined only once its end came, so a call that hangs fails the test
    /// and does not hang it. A body that holds counted permits runs here whole,
    /// with their drops, so the test thread holds no permit whose drop waits for a shard that a
    /// stuck worker holds. It answers plain values.
    fn within_for<T: Send + 'static>(
        bound: Duration,
        call: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (done, ended) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let _ = done.send(call());
        });
        let result = ended.recv_timeout(bound).ok()?;
        worker.join().unwrap();
        Some(result)
    }

    /// The fields of an entry that a refused prefetch must leave as they are: its five counts, its
    /// start, its last use, its warning bits and its window.
    type Mark = (u32, u32, u32, u32, u32, Instant, Instant, u8, u32);

    /// The [`Mark`] of `spend`.
    fn mark(spend: &Spend) -> Mark {
        (
            spend.queries,
            spend.resolutions,
            spend.in_flight,
            spend.connections,
            spend.open,
            spend.since,
            spend.used,
            spend.warned,
            spend.period,
        )
    }

    /// What [`in_turn`] saw: whether the shards of the first prefetch were locked between its
    /// check and its charge, and the answers of the two prefetches, `None` where a worker did not
    /// end.
    struct Turns {
        held: bool,
        first: Option<Option<Permit>>,
        second: Option<Option<Permit>>,
    }

    /// Whether the locks were held, whether the first ended and passed, and whether the second
    /// ended and passed.
    type Plain = (bool, Option<bool>, Option<bool>);

    /// The first passes and the second is refused, with the locks held between the check and the
    /// charge of the first.
    const PASSED_ONCE: Plain = (true, Some(true), Some(false));

    impl Turns {
        /// What was seen, as plain values. The permits drop here, in the body that holds them.
        fn plain(self) -> Plain {
            (
                self.held,
                self.first.map(|permit| permit.is_some()),
                self.second.map(|permit| permit.is_some()),
            )
        }
    }

    /// Two prefetches in turn. `first` runs in a worker. Where it passed its half check, a hook
    /// at [`Stage::Checked`] reads that the shards of its address and its prefix are locked, and
    /// starts `second` in another worker, which has to wait for those locks. So the second reads
    /// the charge of the first. The hook cannot read the counts there: its thread holds the locks.
    /// Every wait has a deadline, and a worker is joined only once its end came.
    fn in_turn(
        table: &Arc<RateTable>,
        first: IpAddr,
        second: IpAddr,
        limits: &RateLimits,
        now: Instant,
    ) -> Turns {
        let grouping = table.grouping().0;
        let keys = [
            Key::Address(first),
            Key::Prefix(prefix_within(first, grouping)),
        ];
        let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (done, ended) = std::sync::mpsc::sync_channel(1);
        let start = Mutex::new(Some((Arc::clone(table), limits.clone(), done)));
        let worker = Arc::new(Mutex::new(None));
        {
            let held = Arc::clone(&held);
            let worker = Arc::clone(&worker);
            set_hook(table, move |table, stage| {
                if stage != Stage::Checked {
                    return;
                }
                let Some((table_of_second, limits, done)) = lock_held(&start).take() else {
                    return;
                };
                held.store(locked(table, &keys), std::sync::atomic::Ordering::SeqCst);
                *lock_held(&worker) = Some(std::thread::spawn(move || {
                    let _ = done.send(table_of_second.start_prefetch(second, &limits, now));
                }));
            });
        }
        let first = {
            let table = Arc::clone(table);
            let limits = limits.clone();
            within(move || table.start_prefetch(first, &limits, now))
        };
        let second = ended.recv_timeout(STEP).ok();
        // The hook holds the table, so it goes, and the cycle with it.
        *lock_held(&table.hook) = None;
        if second.is_some()
            && let Some(worker) = lock_held(&worker).take()
        {
            worker.join().unwrap();
        }
        Turns {
            held: held.load(std::sync::atomic::Ordering::SeqCst),
            first,
            second,
        }
    }

    /// Two prefetches of one address at 24 of a half of 25, in turn: the first passes and the
    /// second is refused, and no warning bit is set, so a real refusal later in the window still
    /// writes its line. The body runs in a worker that holds every counted permit, so the test
    /// thread holds none. Breaks: the check of each key under its own lock, let
    /// go before the charge (the hook reads the shards free); the test and the charge as two lock
    /// spans, as before (both pass, 26).
    #[test]
    fn two_prefetches_of_one_address_at_24_of_a_half_of_25_pass_once() {
        let seen = within_for(BODY, || {
            let table = Arc::new(RateTable::default());
            table.set_window(five());
            let t0 = Instant::now();
            let limits = resolving(10, 100);
            let client = ip("192.0.2.1");
            for _ in 0..24 {
                drop(table.start_resolution(client, &limits, t0).unwrap());
            }
            let turns = in_turn(&table, client, client, &limits, t0).plain();
            let spend = entry(&table, Key::Address(client));
            let after = (spend.resolutions, spend.in_flight, spend.warned);
            for _ in 0..25 {
                drop(table.start_resolution(client, &limits, t0).unwrap());
            }
            let over = table
                .start_resolution(client, &limits, t0)
                .err()
                .map(|over| (over.limit, over.scope, over.first));
            (turns, after, over)
        });
        let Some((turns, after, over)) = seen else {
            panic!("the body did not end");
        };
        assert_eq!(turns, PASSED_ONCE);
        assert_eq!(after, (25, 0, 0));
        assert_eq!(over, Some((Limit::Resolutions, Scope::Address, true)));
    }

    /// Two prefetches of two new addresses of one prefix at 39 of a half of 40, in turn: the first
    /// passes and the second is refused by the prefix, with no entry made for its address.
    /// Breaks: as for one address (the prefix ends at 41).
    #[test]
    fn two_prefetches_of_one_prefix_at_39_of_a_half_of_40_pass_once() {
        let seen = within_for(BODY, || {
            let table = Arc::new(RateTable::default());
            let t0 = Instant::now();
            let limits = resolving(10, 100);
            for (host, times) in [(1, 9), (2, 9), (3, 9), (4, 9), (5, 3)] {
                for _ in 0..times {
                    drop(
                        table
                            .start_resolution(ip(&format!("192.0.2.{host}")), &limits, t0)
                            .unwrap(),
                    );
                }
            }
            let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
            let before = spent(&table, prefix).1;
            let turns = in_turn(&table, ip("192.0.2.6"), ip("192.0.2.7"), &limits, t0).plain();
            let refused = Key::Address(ip("192.0.2.7"));
            let made = table.lock(refused).spends.contains_key(&refused);
            (before, turns, spent(&table, prefix).1, made)
        });
        let Some((before, turns, after, made)) = seen else {
            panic!("the body did not end");
        };
        assert_eq!(before, 39);
        assert_eq!(turns, PASSED_ONCE);
        assert_eq!(after, 40);
        assert!(!made, "the refused address got an entry");
    }

    /// Two prefetches of two clients that the full table sends to the shared bucket, at 24 of a
    /// half of 25, in turn: the first passes and the second is refused, and the table keeps its
    /// keys. The pinning permits live in the body worker. Breaks: as for one address.
    #[test]
    fn two_prefetches_in_the_shared_bucket_at_24_of_a_half_of_25_pass_once() {
        let seen = within_for(BODY, || {
            let table = Arc::new(RateTable::holding(10, 1));
            table.set_window(five());
            let t0 = Instant::now();
            let limits = resolving(10, 100);
            let held = pinned(&table, &limits, t0);
            for _ in 0..24 {
                drop(
                    table
                        .start_resolution(ip("203.0.113.9"), &limits, t0)
                        .unwrap(),
                );
            }
            let turns = in_turn(&table, ip("100.64.0.9"), ip("203.0.113.9"), &limits, t0).plain();
            let keys = lock(&table.shards[0]);
            let after = (
                keys.shared.resolutions,
                keys.shared.warned,
                keys.spends.len(),
            );
            drop(keys);
            drop(held);
            (turns, after)
        });
        let Some((turns, after)) = seen else {
            panic!("the body did not end");
        };
        assert_eq!(turns, PASSED_ONCE);
        assert_eq!(after, (25, 0, 10));
    }

    /// Two prefetches of one address at 4 of a half of 5 in flight, in turn: the first passes and
    /// runs, and the second is refused. The running permits live in the body worker. Breaks: as
    /// for one address (6 in flight).
    #[test]
    fn two_prefetches_at_4_of_a_half_of_5_in_flight_pass_once() {
        let seen = within_for(BODY, || {
            let table = Arc::new(RateTable::default());
            let t0 = Instant::now();
            let limits = resolving(100, 10);
            let client = ip("192.0.2.1");
            let running: Vec<Permit> = (0..4)
                .map(|_| table.start_resolution(client, &limits, t0).unwrap())
                .collect();
            let turns = in_turn(&table, client, client, &limits, t0);
            let flying = live(&table, Key::Address(client));
            let turns = turns.plain();
            drop(running);
            (turns, flying)
        });
        let Some((turns, flying)) = seen else {
            panic!("the body did not end");
        };
        assert_eq!(turns, PASSED_ONCE);
        assert_eq!(flying, Some((5, 0)));
    }

    /// A shard that stays locked after the check of a prefetch fails its test within the bound of
    /// the body, though the body holds counted permits, whose drop waits for that shard. A hook at
    /// [`Stage::Checked`] keeps the locks of the first prefetch until it is let go, which stands
    /// for a worker that never ends. The bound holds whatever the body does after it, because the
    /// test thread holds no permit and waits for nothing past the bound.
    #[test]
    fn a_shard_held_past_its_check_fails_the_test_within_its_bound() {
        let (release, released) = std::sync::mpsc::sync_channel::<()>(1);
        let released = Mutex::new(released);
        let start = Instant::now();
        let seen = within_for(BODY, move || {
            let table = Arc::new(RateTable::default());
            let t0 = Instant::now();
            let limits = resolving(100, 10);
            let client = ip("192.0.2.1");
            let running: Vec<Permit> = (0..4)
                .map(|_| table.start_resolution(client, &limits, t0).unwrap())
                .collect();
            set_hook(&table, move |_, stage| {
                if stage == Stage::Checked {
                    // Held until the test lets it go, and at most for a minute.
                    let _ = lock_held(&released).recv_timeout(Duration::from_secs(60));
                }
            });
            let first = {
                let table = Arc::clone(&table);
                let limits = limits.clone();
                within(move || table.start_prefetch(client, &limits, t0).is_some())
            };
            // The prefetch is stuck under the locks, so this drop waits for its shard.
            drop(running);
            first
        });
        let waited = start.elapsed();
        let _ = release.send(());
        assert!(seen.is_none(), "the body ended with a shard held");
        assert!(
            waited < BODY + STEP,
            "the test waited {waited:?}, past its bound of {BODY:?}"
        );
    }

    /// A prefetch never takes for a moment a resolution that a real one needs.
    /// The prefix is at its half of 8, and the limit of an address is 2. A new address and an
    /// address with an entry and nothing spent each ask a prefetch, which is refused before
    /// anything is charged: it never reaches the stage between its check and its charge. The new
    /// address gets no entry, and the entry of the other keeps its counts, its start, its last use
    /// and its warning bits. Two real resolutions of each then pass. Break: a charge of the address
    /// before the check of the prefix, which a refund takes back. The new address then keeps an
    /// entry (the assert on `contains_key` fails), and the other gets a new last use (its mark
    /// changes).
    #[test]
    fn a_prefetch_that_its_prefix_refuses_takes_nothing_from_a_real_resolution() {
        let table = Arc::new(RateTable::default());
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(1);
        let limits = RateLimits::new(100, Vec::new()).with_resolutions(2, 100);
        for host in 1..=4 {
            for _ in 0..2 {
                drop(
                    table
                        .start_resolution(ip(&format!("192.0.2.{host}")), &limits, t0)
                        .unwrap(),
                );
            }
        }
        let known = ip("192.0.2.10");
        assert!(
            table
                .charge_query(known, Transport::Udp, &limits, t0)
                .is_ok()
        );
        let kept = mark(&entry(&table, Key::Address(known)));
        let checked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let checked = Arc::clone(&checked);
            set_hook(&table, move |_, stage| {
                if stage == Stage::Checked {
                    checked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
        let client = ip("192.0.2.9");
        assert!(table.start_prefetch(client, &limits, later).is_none());
        assert!(table.start_prefetch(known, &limits, later).is_none());
        *lock_held(&table.hook) = None;
        assert_eq!(checked.load(std::sync::atomic::Ordering::SeqCst), 0);
        let address = Key::Address(client);
        assert!(!table.lock(address).spends.contains_key(&address));
        assert_eq!(mark(&entry(&table, Key::Address(known))), kept);
        for asker in [client, known] {
            let real: Vec<Permit> = (0..2)
                .map(|_| table.start_resolution(asker, &limits, later).unwrap())
                .collect();
            assert_eq!(spent(&table, Key::Address(asker)).1, 2);
            drop(real);
        }
    }

    /// An address that the full table sends to the shared bucket charges no prefix, so its
    /// prefetch reads no prefix. The shard of the address is full of an entry
    /// that runs a resolution, the prefix is at 40 of 80 in another shard, and the bucket is at
    /// 0. The prefetch is admitted as `Shared` and `Skipped`, and the prefix keeps its count.
    /// Break: a check of the prefix wherever the address lands.
    #[test]
    fn a_prefetch_in_the_shared_bucket_reads_no_prefix() {
        let table = Arc::new(RateTable::holding(2, 2));
        let t0 = Instant::now();
        let limits = resolving(10, 100);
        let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
        let shard_of_prefix = table.shard_of(prefix);
        let client = (1..=254)
            .map(|host| ip(&format!("192.0.2.{host}")))
            .find(|client| table.shard_of(Key::Address(*client)) != shard_of_prefix)
            .unwrap();
        let shard = table.shard_of(Key::Address(client));
        let other = (1..=254)
            .map(|host| Key::Address(ip(&format!("198.51.100.{host}"))))
            .find(|key| table.shard_of(*key) == shard)
            .unwrap();
        {
            let mut keys = lock(&table.shards[shard_of_prefix]);
            keys.put(prefix, Spend::fresh(t0, 0)).resolutions = 40;
        }
        {
            let mut keys = lock(&table.shards[shard]);
            keys.put(other, Spend::fresh(t0, 0)).in_flight = 1;
            assert_eq!(keys.spends.len(), keys.most);
        }
        let permit = table.start_prefetch(client, &limits, t0).unwrap();
        assert_eq!(
            permit.held.as_ref().map(|held| held.charged),
            Some(Charged {
                address: Landed::Shared,
                prefix: Landed::Skipped,
            })
        );
        assert_eq!(lock(&table.shards[shard]).shared.resolutions, 1);
        drop(permit);
        assert_eq!(spent(&table, prefix), (0, 40, 0));
        let keys = lock(&table.shards[shard]);
        assert_eq!((keys.shared.in_flight, keys.spends.len()), (0, 1));
    }

    /// The fields of the entry of `key`, the draws of its shard and the keys of the table. Each
    /// guard goes before the next lock is taken.
    fn address_state(table: &RateTable, key: Key) -> (Mark, u64, usize) {
        let fields = mark(&entry(table, key));
        let draws = table.lock(key).draws;
        (fields, draws, table.len())
    }

    /// A refused prefetch leaves an address entry at its half, and the shared bucket at its half,
    /// as they were: every count, the start of the window, the last use, the warning bits, the
    /// window, the draws of the shard and its keys. Break: a refusal at the half that sets `used`
    /// or a warning bit.
    #[test]
    fn a_refused_prefetch_charges_nothing() {
        let t0 = Instant::now();
        let later = t0 + MINUTE;
        let limits = resolving(10, 100);

        let table = Arc::new(RateTable::default());
        table.set_window(five());
        let client = ip("192.0.2.1");
        for _ in 0..25 {
            drop(table.start_resolution(client, &limits, t0).unwrap());
        }
        let address = Key::Address(client);
        let before = address_state(&table, address);
        assert!(table.start_prefetch(client, &limits, later).is_none());
        let after = address_state(&table, address);
        assert_eq!(after, before);

        let table = Arc::new(RateTable::holding(10, 1));
        table.set_window(five());
        let _held = pinned(&table, &limits, t0);
        for _ in 0..25 {
            drop(
                table
                    .start_resolution(ip("203.0.113.9"), &limits, t0)
                    .unwrap(),
            );
        }
        let state = |table: &RateTable| {
            let keys = lock(&table.shards[0]);
            (mark(&keys.shared), keys.draws, keys.spends.len())
        };
        let before = state(&table);
        assert!(
            table
                .start_prefetch(ip("100.64.0.9"), &limits, later)
                .is_none()
        );
        assert_eq!(state(&table), before);
    }

    /// A shard that a regroup left past its bound, with entries that eviction may take, and its
    /// shared bucket at its half: a prefetch of a new address is refused, and evicts nothing and
    /// draws nothing, because the one eviction of a charge would leave the shard full and the
    /// charge would land in the bucket. Once the window of the bucket ends, the
    /// prefetch is admitted, and only then evicts. Break: an eviction before the check.
    #[test]
    fn a_prefetch_into_an_overfull_shard_evicts_only_once_admitted() {
        let table = Arc::new(RateTable::holding(10, 1));
        table.set_window(five());
        let t0 = Instant::now();
        let past = t0 + 5 * MINUTE;
        let limits = resolving(10, 100);
        let held = pinned(&table, &limits, t0);
        assert!(table.regroup(grouped(32, 128), &limits, t0).is_some());
        assert_eq!(table.len(), 16);
        for _ in 0..25 {
            drop(
                table
                    .start_resolution(ip("203.0.113.9"), &limits, t0)
                    .unwrap(),
            );
        }
        // Every entry can go now, so a sample finds one wherever it draws.
        drop(held);
        let draws = |table: &RateTable| lock(&table.shards[0]).draws;
        let before = draws(&table);
        assert!(
            table
                .start_prefetch(ip("100.64.0.9"), &limits, t0)
                .is_none()
        );
        assert_eq!((table.len(), draws(&table)), (16, before));
        let permit = table
            .start_prefetch(ip("100.64.0.9"), &limits, past)
            .unwrap();
        assert_eq!(
            permit.held.as_ref().map(|held| held.charged.address),
            Some(Landed::Shared)
        );
        assert_eq!(table.len(), 15, "the admitted charge made its one eviction");
    }

    /// A limit of 1 has a half of 0, so it admits no prefetch: for an address the table does not
    /// hold, for one it holds with nothing spent, and for one in the shared bucket. A limit of 2
    /// admits one. Break: a fresh entry that passes the check unread.
    #[test]
    fn a_limit_of_one_admits_no_prefetch() {
        let t0 = Instant::now();
        let one = resolving(1, 100);
        let client = ip("192.0.2.1");

        let table = Arc::new(RateTable::default());
        assert!(table.start_prefetch(client, &one, t0).is_none());
        assert!(table.is_empty());
        assert!(
            table
                .start_prefetch(client, &resolving(2, 100), t0)
                .is_some()
        );

        let table = Arc::new(RateTable::default());
        let queried = RateLimits::new(100, Vec::new()).with_resolutions(1, 100);
        assert!(
            table
                .charge_query(client, Transport::Udp, &queried, t0)
                .is_ok()
        );
        assert!(table.start_prefetch(client, &queried, t0).is_none());
        assert_eq!(spent(&table, Key::Address(client)), (1, 0, 0));

        let table = Arc::new(RateTable::holding(10, 1));
        let _held = pinned(&table, &one, t0);
        assert!(table.start_prefetch(ip("100.64.0.9"), &one, t0).is_none());
        let keys = lock(&table.shards[0]);
        assert_eq!((keys.shared.resolutions, keys.shared.in_flight), (0, 0));
        drop(keys);

        let table = Arc::new(RateTable::default());
        let flight = resolving(100, 1);
        assert!(table.start_prefetch(client, &flight, t0).is_none());
    }

    /// A shard at its bound, every entry of which eviction may take, and its shared bucket at its
    /// half: a prefetch of a new address takes the room that an eviction makes, and does not
    /// read the bucket. Break: a check that reads the bucket wherever the shard is full.
    #[test]
    fn a_prefetch_takes_the_room_of_an_eviction_past_a_shared_bucket_at_its_half() {
        let table = Arc::new(RateTable::holding(10, 1));
        table.set_window(five());
        let t0 = Instant::now();
        let limits = resolving(10, 100);
        let held = pinned(&table, &limits, t0);
        for _ in 0..25 {
            drop(
                table
                    .start_resolution(ip("203.0.113.9"), &limits, t0)
                    .unwrap(),
            );
        }
        drop(held);
        let permit = table.start_prefetch(ip("100.64.0.9"), &limits, t0).unwrap();
        assert_eq!(
            permit.held.as_ref().map(|held| held.charged.address),
            Some(Landed::Tracked)
        );
        assert_eq!(spent(&table, Key::Address(ip("100.64.0.9"))).1, 1);
        let keys = lock(&table.shards[0]);
        assert_eq!((keys.shared.resolutions, keys.spends.len()), (25, 10));
    }

    /// A tracked address whose prefix the full table has no room for: the prefetch skips the
    /// prefix, as its charge does, even with the shared bucket at its half. Break: a check of a
    /// prefix with no room that reads the shared bucket, as before.
    #[test]
    fn a_prefetch_skips_a_prefix_with_no_room_past_a_shared_bucket_at_its_half() {
        let table = Arc::new(RateTable::holding(10, 1));
        table.set_window(five());
        let t0 = Instant::now();
        let limits = resolving(10, 100);
        let mut held: Vec<Permit> = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
            .into_iter()
            .chain(["198.51.100.1", "198.51.100.2", "198.51.100.3"])
            .map(|client| table.start_resolution(ip(client), &limits, t0).unwrap())
            .collect();
        assert_eq!(table.len(), 9);
        let client = ip("203.0.113.5");
        let skipped = table.start_resolution(client, &limits, t0).unwrap();
        assert_eq!(
            skipped.held.as_ref().map(|held| held.charged),
            Some(Charged {
                address: Landed::Tracked,
                prefix: Landed::Skipped,
            })
        );
        held.push(skipped);
        for _ in 0..25 {
            drop(
                table
                    .start_resolution(ip("100.64.0.9"), &limits, t0)
                    .unwrap(),
            );
        }
        assert_eq!(lock(&table.shards[0]).shared.resolutions, 25);
        let permit = table.start_prefetch(client, &limits, t0).unwrap();
        assert_eq!(
            permit.held.as_ref().map(|held| held.charged),
            Some(Charged {
                address: Landed::Tracked,
                prefix: Landed::Skipped,
            })
        );
        assert_eq!(spent(&table, Key::Address(client)).1, 2);
        assert_eq!(lock(&table.shards[0]).shared.resolutions, 25);
    }

    /// Twenty workers, two for each of ten addresses of one prefix, start at one gate and send
    /// eight prefetches each. With 10 resolutions a minute, each address ends at 5 or less and the
    /// prefix at 40, its half, for every order of the workers: the count of the prefix only grows,
    /// a refusal by the prefix means it held 40, and ten addresses of 5 would make 50. A
    /// supplement to the tests in turn above, which are the breaks: the code of before passes it
    /// where the workers do not meet. Every wait has a deadline.
    #[test]
    fn prefetches_at_once_never_pass_the_half_of_their_keys() {
        let table = Arc::new(RateTable::default());
        let t0 = Instant::now();
        let limits = resolving(10, 100);
        let clients: Vec<IpAddr> = (1..=10)
            .map(|host| ip(&format!("192.0.2.{host}")))
            .collect();
        let (done, ended) = std::sync::mpsc::channel();
        let mut gates = Vec::new();
        let mut workers = Vec::new();
        for (index, client) in clients.iter().chain(clients.iter()).copied().enumerate() {
            let (go, gate) = std::sync::mpsc::sync_channel::<()>(1);
            gates.push(go);
            let (table, limits, done) = (Arc::clone(&table), limits.clone(), done.clone());
            workers.push(Some(std::thread::spawn(move || {
                let started = gate.recv_timeout(STEP).is_ok();
                if started {
                    for _ in 0..8 {
                        drop(table.start_prefetch(client, &limits, t0));
                    }
                }
                let _ = done.send((index, started));
            })));
        }
        drop(done);
        for go in &gates {
            let _ = go.send(());
        }
        let deadline = Instant::now() + 2 * STEP;
        let mut finished = 0;
        while finished < workers.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok((index, started)) = ended.recv_timeout(left) else {
                break;
            };
            assert!(started, "worker {index} saw no start");
            if let Some(worker) = workers[index].take() {
                worker.join().unwrap();
            }
            finished += 1;
        }
        assert_eq!(finished, workers.len(), "a worker did not end");
        // An address whose prefetches all came after the prefix filled has no entry.
        for client in &clients {
            let address = Key::Address(*client);
            let resolutions = table
                .lock(address)
                .spends
                .get(&address)
                .map_or(0, |spend| spend.resolutions);
            assert!(resolutions <= 5, "{client}: {resolutions}");
        }
        assert_eq!(
            spent(&table, prefix_key("192.0.2.1", Grouping::DEFAULT)).1,
            40
        );
    }

    // One count with two bars.

    /// `other` queries a minute over every transport but plain UDP, and `udp` over plain UDP, on
    /// one count, with no other limit.
    fn bars(other: u32, udp: u32) -> RateLimits {
        RateLimits::new(other, Vec::new())
            .with_udp_queries(udp)
            .with_resolutions(0, 0)
            .with_connections(0)
    }

    /// How many of `times` queries of `client` over `transport` the table lets through.
    fn ask_over(
        table: &RateTable,
        client: &str,
        transport: Transport,
        limits: &RateLimits,
        times: u32,
        now: Instant,
    ) -> u32 {
        (0..times)
            .filter(|_| {
                table
                    .charge_query(ip(client), transport, limits, now)
                    .is_ok()
            })
            .count() as u32
    }

    /// A UDP bar of 100 and a bar of 1000: the 101st query over UDP is refused by the limit of
    /// queries of the address, and a query over TCP passes and spends the same count. Break:
    /// `refusing` reads `budget.queries` for both bars.
    #[test]
    fn a_lower_udp_bar_refuses_udp_and_lets_tcp_pass() {
        let table = RateTable::default();
        let now = Instant::now();
        let limits = bars(1000, 100);
        let client = "192.0.2.1";
        assert_eq!(
            ask_over(&table, client, Transport::Udp, &limits, 100, now),
            100
        );
        let over = table
            .charge_query(ip(client), Transport::Udp, &limits, now)
            .unwrap_err();
        assert_eq!((over.limit, over.scope), (Limit::Queries, Scope::Address));
        assert!(
            table
                .charge_query(ip(client), Transport::Tcp, &limits, now)
                .is_ok()
        );
        assert_eq!(spent(&table, Key::Address(ip(client))).0, 101);
    }

    /// 900 queries over TCP leave exactly 100 over UDP at a UDP bar of 1000, and TCP still has
    /// room under its own bar. Break: count a query over UDP apart from the others.
    #[test]
    fn tcp_spends_the_count_of_udp() {
        let table = RateTable::default();
        let now = Instant::now();
        let limits = bars(5000, 1000);
        let client = "192.0.2.1";
        assert_eq!(
            ask_over(&table, client, Transport::Tcp, &limits, 900, now),
            900
        );
        assert_eq!(
            ask_over(&table, client, Transport::Udp, &limits, 200, now),
            100
        );
        assert!(
            table
                .charge_query(ip(client), Transport::Tcp, &limits, now)
                .is_ok()
        );
    }

    /// Each row of the table of zero. Both on: each transport is held to its bar. A UDP bar of 0:
    /// no query over UDP is refused, and each is counted against the other bar. A bar of 0 for the
    /// others: the same the other way. Both off: nothing is counted. Breaks: return at once where
    /// `queries_per_minute` alone is off (row 3 counts nothing); read a bar of 0 as a limit of 0
    /// (rows 2 and 3 refuse at once).
    #[test]
    fn each_row_of_the_table_of_zero() {
        let now = Instant::now();
        let client = "192.0.2.1";
        let (udp, tcp) = (Transport::Udp, Transport::Tcp);

        let table = RateTable::default();
        assert_eq!(ask_over(&table, client, udp, &bars(3, 2), 5, now), 2);
        assert_eq!(ask_over(&table, client, tcp, &bars(3, 2), 5, now), 1);

        let table = RateTable::default();
        assert_eq!(ask_over(&table, client, udp, &bars(3, 0), 5, now), 5);
        assert_eq!(ask_over(&table, client, tcp, &bars(3, 0), 1, now), 0);
        assert_eq!(spent(&table, Key::Address(ip(client))).0, 5);

        let table = RateTable::default();
        assert_eq!(ask_over(&table, client, tcp, &bars(0, 3), 5, now), 5);
        assert_eq!(ask_over(&table, client, udp, &bars(0, 3), 1, now), 0);
        assert_eq!(spent(&table, Key::Address(ip(client))).0, 5);

        let table = RateTable::default();
        for transport in [udp, tcp] {
            assert_eq!(
                ask_over(&table, client, transport, &bars(0, 0), 5000, now),
                5000
            );
        }
        assert!(table.is_empty());
    }

    /// DoQ and DoH, over HTTP/3 or not, and DoT take the bar of the other transports: at a UDP
    /// bar of 1, each passes where a query over UDP is refused. Break: `Bar::of` gives `Quic` the
    /// bar of UDP.
    #[test]
    fn doq_and_the_other_transports_take_the_other_bar() {
        let table = RateTable::default();
        let now = Instant::now();
        let limits = bars(5, 1);
        let client = "192.0.2.1";
        assert_eq!(ask_over(&table, client, Transport::Udp, &limits, 2, now), 1);
        for transport in [
            Transport::Quic,
            Transport::Https,
            Transport::Tls,
            Transport::Tcp,
        ] {
            assert!(
                table
                    .charge_query(ip(client), transport, &limits, now)
                    .is_ok(),
                "{transport:?}"
            );
        }
        assert_eq!(
            ask_over(&table, client, Transport::Quic, &limits, 1, now),
            0
        );
    }

    /// An entry is pinned from half of the smallest bar that is on, rounded up, and evictable just
    /// below it, for an address and for a prefix at eight times: with an odd UDP bar and a high
    /// other bar, with the other bar off, and with the bar of UDP off. Break: take the
    /// multiplication by two out of the test of the bar of UDP in `evictable`.
    #[test]
    fn the_udp_bar_pins_an_entry_from_half_of_it() {
        let now = Instant::now();
        let address = Key::Address(ip("192.0.2.1"));
        let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
        // The bars, and per key the count just below half and the count at half.
        for (other, udp, cases) in [
            (Some(1000), Some(9), [(address, 4, 5), (prefix, 35, 36)]),
            (Some(1000), Some(10), [(address, 4, 5), (prefix, 39, 40)]),
            (None, Some(9), [(address, 4, 5), (prefix, 35, 36)]),
            (Some(9), None, [(address, 4, 5), (prefix, 35, 36)]),
        ] {
            let budget = Budget {
                queries: other,
                udp_queries: udp,
                ..queries(1)
            };
            for (key, below, at) in cases {
                let own = budget.scaled(key);
                let counted = |queries| Spend {
                    queries,
                    ..Spend::fresh(now, 0)
                };
                assert!(
                    counted(below).evictable(own, now),
                    "{other:?}/{udp:?} {key:?} at {below}"
                );
                assert!(
                    !counted(at).evictable(own, now),
                    "{other:?}/{udp:?} {key:?} at {at}"
                );
            }
        }
    }

    /// The same in a table that a flood of new keys over the transport of the other bar fills: the
    /// address at half of an odd UDP bar and the prefix at half of eight times it keep their
    /// entries and their counts, and the address and the prefix just below go. Also with the other
    /// bar off, and with the bar of UDP off and the flood over UDP. Break: take the multiplication
    /// by two out of the test of the bar of UDP in `evictable`.
    #[test]
    fn a_flood_over_the_other_transport_evicts_no_entry_that_a_bar_pins() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(1);
        for (limits, asked, flood) in [
            (bars(1000, 9), Transport::Udp, Transport::Tcp),
            (bars(0, 9), Transport::Udp, Transport::Tcp),
            (bars(9, 0), Transport::Tcp, Transport::Udp),
        ] {
            let table = RateTable::holding(64, 1);
            assert_eq!(ask_over(&table, "198.51.100.1", asked, &limits, 5, t0), 5);
            assert_eq!(ask_over(&table, "198.51.101.1", asked, &limits, 4, t0), 4);
            for host in 1..=4 {
                let pinned = format!("203.0.113.{host}");
                assert_eq!(ask_over(&table, &pinned, asked, &limits, 9, t0), 9);
                let below = format!("203.0.114.{host}");
                let times = if host == 4 { 8 } else { 9 };
                assert_eq!(ask_over(&table, &below, asked, &limits, times, t0), times);
            }
            for index in 0..3000u32 {
                let client = IpAddr::V4(Ipv4Addr::from(0x0a00_0001 | (index << 8)));
                let _ = table.charge_query(client, flood, &limits, later);
            }
            let case = format!("{limits:?} over {flood:?}");
            let held = |key: Key| table.lock(key).spends.get(&key).map(|spend| spend.queries);
            assert_eq!(held(Key::Address(ip("198.51.100.1"))), Some(5), "{case}");
            assert_eq!(held(Key::Address(ip("198.51.101.1"))), None, "{case}");
            assert_eq!(
                held(prefix_key("203.0.113.1", Grouping::DEFAULT)),
                Some(36),
                "{case}"
            );
            assert_eq!(
                held(prefix_key("203.0.114.1", Grouping::DEFAULT)),
                None,
                "{case}"
            );
        }
    }

    /// A prefetch reads no bar of queries: a client at its UDP bar of 1, with room for
    /// resolutions, is admitted, and its count of queries stays. In a full shard whose entries the
    /// bar of UDP alone pins, a prefetch of a new client lands in the shared bucket, and the
    /// pinned entries keep their counts. Breaks: a half check of the queries in
    /// `Spend::under_half` (the first part); `evictable` without the bar of UDP (the second).
    #[test]
    fn a_prefetch_reads_no_bar_of_queries() {
        let now = Instant::now();
        let limits = bars(1000, 1).with_resolutions(100, 100);
        let client = "192.0.2.1";
        let table = Arc::new(RateTable::default());
        assert_eq!(ask_over(&table, client, Transport::Udp, &limits, 2, now), 1);
        // Room for a resolution, so the prefetch is admitted.
        let permit = table.start_prefetch(ip(client), &limits, now).unwrap();
        assert_eq!(spent(&table, Key::Address(ip(client))), (1, 1, 0));
        drop(permit);

        let table = Arc::new(RateTable::holding(10, 1));
        // Each address at 1 of its UDP bar of 1, and each prefix at 4 of 8: all pinned by the bar
        // of UDP alone, as the other bar is 1000.
        for prefix in ["192.0.2", "198.51.100"] {
            for host in 1..=4 {
                let address = format!("{prefix}.{host}");
                assert_eq!(
                    ask_over(&table, &address, Transport::Udp, &limits, 1, now),
                    1
                );
            }
        }
        assert_eq!(table.len(), 10);
        // The shared bucket is under half, so the prefetch is admitted there.
        let permit = table
            .start_prefetch(ip("203.0.113.9"), &limits, now)
            .unwrap();
        assert_eq!(
            permit.held.as_ref().map(|held| held.charged),
            Some(Charged {
                address: Landed::Shared,
                prefix: Landed::Skipped,
            })
        );
        assert_eq!(table.len(), 10);
        for prefix in ["192.0.2", "198.51.100"] {
            let first = format!("{prefix}.1");
            assert_eq!(spent(&table, prefix_key(&first, Grouping::DEFAULT)).0, 4);
            for host in 1..=4 {
                let address = Key::Address(ip(&format!("{prefix}.{host}")));
                assert_eq!(spent(&table, address).0, 1);
            }
        }
        drop(permit);
    }

    /// The shared bucket of a full shard carries both bars of one address on its one count: with a
    /// UDP bar of 1 and a bar of 5, a new client over UDP passes once, new clients over TCP pass
    /// until the count reaches 5, and then a new client is refused over either transport. The
    /// shard is full of entries that the bar of UDP alone pins, and keeps them.
    /// Break: the shared bucket held to the other bar for a query over UDP too.
    #[test]
    fn the_shared_bucket_holds_both_bars_of_one_address() {
        let now = Instant::now();
        let limits = bars(5, 1);
        let table = RateTable::holding(10, 1);
        // Each address at 1 of its UDP bar of 1, and each prefix at 4 of 8: pinned by the bar of
        // UDP alone, as the other bar is 5, and 40 for a prefix.
        for prefix in ["192.0.2", "198.51.100"] {
            for host in 1..=4 {
                let address = format!("{prefix}.{host}");
                assert_eq!(
                    ask_over(&table, &address, Transport::Udp, &limits, 1, now),
                    1
                );
            }
        }
        assert_eq!(table.len(), 10);
        let shared = |table: &RateTable| lock(&table.shards[0]).shared.queries;
        assert_eq!(
            ask_over(&table, "203.0.113.9", Transport::Udp, &limits, 1, now),
            1
        );
        let over = table
            .charge_query(ip("203.0.113.9"), Transport::Udp, &limits, now)
            .unwrap_err();
        assert_eq!(
            (over.limit, over.scope, over.key),
            (Limit::Queries, Scope::Address, ip("203.0.113.9"))
        );
        assert_eq!(shared(&table), 1);
        assert_eq!(
            ask_over(&table, "100.64.0.9", Transport::Tcp, &limits, 10, now),
            4
        );
        assert_eq!(shared(&table), 5);
        for transport in [Transport::Udp, Transport::Tcp] {
            assert_eq!(
                ask_over(&table, "100.64.0.10", transport, &limits, 1, now),
                0
            );
        }
        assert_eq!(table.len(), 10);
        for prefix in ["192.0.2", "198.51.100"] {
            let first = format!("{prefix}.1");
            assert_eq!(spent(&table, prefix_key(&first, Grouping::DEFAULT)).0, 4);
        }
    }

    /// With two equal bars, which is the setting absent, a refusal says what it said with one bar:
    /// the limit of queries, the scope, the key and its length. The first refusal of a key's window
    /// is marked once, whatever transport meets it, and the next window marks its first again. The
    /// same for a prefix. Break: a warning bit of its own for the bar of UDP.
    #[test]
    fn equal_bars_refuse_as_one_bar_did() {
        let table = RateTable::default();
        let now = Instant::now();
        let limits = RateLimits::new(2, Vec::new());
        let client = ip("192.0.2.1");
        let refusal = |transport, at| {
            table
                .charge_query(client, transport, &limits, at)
                .unwrap_err()
        };
        let over = |first| Over {
            limit: Limit::Queries,
            scope: Scope::Address,
            key: client,
            length: 32,
            first,
        };
        assert!(
            table
                .charge_query(client, Transport::Udp, &limits, now)
                .is_ok()
        );
        assert!(
            table
                .charge_query(client, Transport::Tcp, &limits, now)
                .is_ok()
        );
        assert_eq!(refusal(Transport::Udp, now), over(true));
        assert_eq!(refusal(Transport::Tcp, now), over(false));
        assert_eq!(refusal(Transport::Udp, now), over(false));
        let next = now + MINUTE;
        assert_eq!(
            ask_over(&table, "192.0.2.1", Transport::Tcp, &limits, 2, next),
            2
        );
        assert_eq!(refusal(Transport::Tcp, next), over(true));
        assert_eq!(refusal(Transport::Udp, next), over(false));

        // Eight addresses of one /24 spend its 16, and a ninth is refused by the prefix.
        for host in 2..=9 {
            assert_eq!(
                ask_over(
                    &table,
                    &format!("198.51.100.{host}"),
                    Transport::Udp,
                    &limits,
                    2,
                    now
                ),
                2
            );
        }
        let neighbour = ip("198.51.100.10");
        let prefix = |transport, first| {
            let over = table
                .charge_query(neighbour, transport, &limits, now)
                .unwrap_err();
            assert_eq!(
                over,
                Over {
                    limit: Limit::Queries,
                    scope: Scope::Prefix,
                    key: ip("198.51.100.0"),
                    length: 24,
                    first,
                }
            );
        };
        prefix(Transport::Udp, true);
        prefix(Transport::Tcp, false);
    }

    /// For random bars, equal or not and either of them 0, and random transports, each decision
    /// of the table is that of a model of one count with two bars, and the table keeps the count
    /// of the model. Breaks: `>` for `>=` in `refusing`; a count kept per bar.
    #[test]
    fn one_count_with_two_bars_decides_as_the_model() {
        let client = ip("192.0.2.1");
        let transports = [
            Transport::Udp,
            Transport::Tcp,
            Transport::Tls,
            Transport::Https,
            Transport::Quic,
        ];
        for seed in 0..300u64 {
            let mut draws = Draws(seed);
            let other = draws.below(6) as u32;
            let udp = match draws.below(3) {
                0 => other,
                _ => draws.below(6) as u32,
            };
            let limits = bars(other, udp);
            let table = RateTable::default();
            let now = Instant::now();
            let mut count = 0u32;
            for step in 0..40 {
                let transport = transports[draws.below(5) as usize];
                let bar = match transport {
                    Transport::Udp => udp,
                    _ => other,
                };
                let counted = other > 0 || udp > 0;
                let passes = !counted || bar == 0 || count < bar;
                if counted && passes {
                    count += 1;
                }
                let passed = table.charge_query(client, transport, &limits, now).is_ok();
                assert_eq!(passed, passes, "seed {seed}, step {step}, {transport:?}");
                let kept = table
                    .lock(Key::Address(client))
                    .spends
                    .get(&Key::Address(client))
                    .map_or(0, |spend| spend.queries);
                assert_eq!(kept, count, "seed {seed}, step {step}");
            }
        }
    }
}
