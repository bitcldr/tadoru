//! How much each client has asked in its window, and whether it may ask more.
//!
//! The access list says who may ask. This table says how much. Each client is counted twice: once
//! by its own address and once by the prefix around it, a `/24` for IPv4 and a `/56` for IPv6,
//! which [`Grouping::DEFAULT`] holds. Both have to pass. See `docs/05-recursive-resolver/07-rate-limiting.md`. The window lasts
//! `rate_window_minutes` (`docs/11-console-parity/06-transport-settings.md`, "The window").

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use dns_proto::{Name, Question, RecordType};
use tadoru_core::RateLimits;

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
/// (the grouping of the policy): one for IPv4, from 8 to 32, and one for IPv6, from 32 to 128. A length of 32 or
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

/// What a charge counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cost {
    /// A query, whatever answers it.
    Query,
    /// A resolution: one in the window, and one running until its permit drops.
    Resolution,
    /// A connection: one accepted in the window, and one open until its permit drops.
    Connection,
}

/// The limits of one key over its window, where `None` is a limit that is off, and the window they
/// count over. A call of the table builds one, once, under its read of the window, so every part of
/// that call reads one length.
#[derive(Debug, Clone, Copy)]
struct Budget {
    queries: Option<u32>,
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
            resolutions: scale(self.resolutions),
            in_flight: scale(self.in_flight),
            open: scale(self.open),
            accepted: scale(self.accepted),
            window: self.window,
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
            Cost::Query => self.queries = self.queries.saturating_add(1),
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
            Cost::Query => over(self.queries, budget.queries).then_some(Limit::Queries),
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

    /// One resolution or one connection of this key ended.
    fn release(&mut self, cost: Cost) {
        match cost {
            Cost::Query => {}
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
                Cost::Query => {}
                Cost::Resolution => self.resolutions = self.resolutions.saturating_sub(1),
                Cost::Connection => self.connections = self.connections.saturating_sub(1),
            }
        }
        self.release(cost);
    }

    /// Whether eviction may take this entry: nothing running, and its window ended or it is under
    /// half of every limit. An entry over a limit is pinned until its window ends, so an attacker
    /// who invents a million keys cannot evict the entry of the client being limited. One just
    /// under a limit is held too, so an attacker cannot force its own entry out and start a fresh
    /// window. One with a resolution running is held, or its guard gives back a slot nobody took.
    fn evictable(&self, budget: Budget, now: Instant) -> bool {
        // Twice the count against the limit, so an odd limit rounds half up rather than down.
        // With a limit of three, one query pinned an entry. Found by review.
        let under = |count: u32, limit: Option<u32>| {
            limit.is_none_or(|limit| count.saturating_mul(2) < limit)
        };
        self.in_flight == 0
            && self.open == 0
            && (now.saturating_duration_since(self.since) >= budget.window.length()
                || (under(self.queries, budget.queries)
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

/// How much each client has asked in its window.
#[derive(Debug)]
pub struct RateTable {
    shards: Vec<Mutex<Keys>>,
    hasher: RandomState,
    /// The window in force. Each public call takes the read side once, at its start, builds one
    /// [`Budget`] from it, and holds it to its end, the refund of a refused prefix included. So a
    /// change of the window waits for the calls that run, and no call reads two lengths. No inner
    /// function takes it again: the `RwLock` of std lets a waiting writer go first, so a nested
    /// read waits for the writer, which waits for the outer read. The drop of a [`Permit`] does not
    /// take it, because it gives back counts of now alone.
    window: RwLock<Window>,
    /// What a test runs in the middle of a charge, between the address and the prefix.
    #[cfg(test)]
    between: Mutex<Option<fn(&RateTable)>>,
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
    table: Option<Arc<RateTable>>,
    cost: Cost,
    held: Vec<(Key, Landed)>,
}

impl Permit {
    /// A permit no limit counts.
    fn free(cost: Cost) -> Self {
        Self {
            table: None,
            cost,
            held: Vec::new(),
        }
    }

    /// A connection permit no limit counts, for a sender the operator exempts from the
    /// per-client cap: a reverse proxy in `http_trust` carries the connections of many clients
    /// (`08-encrypted-transports/02-doh.md`). The cap of the listener still holds it.
    #[must_use]
    pub fn uncounted_connection() -> Self {
        Self::free(Cost::Connection)
    }

    /// A resolution permit no limit counts, for a resolution that no client asked for: the
    /// lookups of the flattening task (`09-authoritative-zones/03-aname.md`). The cap on
    /// resolutions still holds it.
    #[must_use]
    pub fn uncounted_resolution() -> Self {
        Self::free(Cost::Resolution)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(table) = &self.table {
            for (key, landed) in &self.held {
                table.release(*key, *landed, self.cost);
            }
        }
    }
}

impl RateTable {
    /// A table of at most `most` keys over `shards` shards, each holding its share. Private,
    /// because only a test needs a bound it can fill.
    fn holding(most: usize, shards: usize) -> Self {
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
            window: RwLock::new(Window::ONE_MINUTE),
            #[cfg(test)]
            between: Mutex::new(None),
        }
    }

    /// An empty table that counts over `window`, for a service a builder makes: it has a policy of
    /// its own, so it has a table of its own.
    pub(crate) fn with_window(window: Window) -> Self {
        let table = Self::default();
        table.set_window(window);
        table
    }

    /// The window in force, for a test. A call of the table reads it once through its guard.
    #[cfg(test)]
    fn window(&self) -> Window {
        *self.read()
    }

    /// Put `window` in force for every key at once. A key's window ends at its start plus this
    /// length: a longer one extends each window that runs, with its counts, and a shorter one ends
    /// each window whose start plus it is past, at the next charge of that key. No entry is
    /// touched here.
    pub(crate) fn set_window(&self, window: Window) {
        self.set_window_and(window, || ());
    }

    /// [`RateTable::set_window`], and `publish` after it under the same write guard, so no call of
    /// the table runs between the two. The reload stores its policy here, so a query that loads
    /// the new policy reads the new window. A query that loaded the old policy before and reaches
    /// the table after counts the limits of a minute of that policy over the new window. `publish`
    /// must not call the table, or it waits for itself.
    pub(crate) fn set_window_and<T>(&self, window: Window, publish: impl FnOnce() -> T) -> T {
        let mut held = self.window.write().unwrap_or_else(PoisonError::into_inner);
        *held = window;
        let published = publish();
        drop(held);
        published
    }

    fn read(&self) -> RwLockReadGuard<'_, Window> {
        self.window.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Charge one query from `client`, or say which key refused it.
    ///
    /// The address is tested and charged first, and only a query it let through is charged to
    /// the prefix. Charging both at once let one address spend the prefix budget and deny every
    /// neighbour, which is what two keys exist to prevent.
    ///
    /// A client `limits` exempts is never counted, and a limit of zero is off.
    pub fn charge_query(
        &self,
        client: IpAddr,
        limits: &RateLimits,
        now: Instant,
    ) -> Result<(), Over> {
        if limits.queries_per_minute().is_none() || limits.bypasses(client) {
            return Ok(());
        }
        let window = self.read();
        self.charge_both(client, Cost::Query, Budget::of(limits, *window), now)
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
        let window = self.read();
        let budget = Budget::of(limits, *window);
        let off = budget.resolutions.is_none() && budget.in_flight.is_none();
        self.permit(client, limits, budget, Cost::Resolution, off, now)
    }

    /// Admit one prefetch paid for by `client`, or refuse it with nothing counted
    /// (`06-advanced-cache/02-prefetch.md`, ADR-039).
    ///
    /// A prefetch spends only the first half of the client's resolution budget. Both keys, the
    /// address and the prefix, are tested under half of the resolutions a minute and half of the
    /// resolutions in flight before anything is charged, so a refusal here charges nothing and sets
    /// no warning bit: the line of a real refusal later in the window still comes. Where both are
    /// under half, the charge is what `start_resolution` charges, and it cannot reach a limit. A
    /// client in `rate_bypass`, and limits that are off, pay nothing, as they pay nothing for a miss.
    pub fn start_prefetch(
        self: &Arc<Self>,
        client: IpAddr,
        limits: &RateLimits,
        now: Instant,
    ) -> Option<Permit> {
        let window = self.read();
        let budget = Budget::of(limits, *window);
        let off = budget.resolutions.is_none() && budget.in_flight.is_none();
        if off || limits.bypasses(client) {
            return Some(Permit::free(Cost::Resolution));
        }
        let address = Key::Address(client);
        let prefix = Key::Prefix(prefix_within(client, Grouping::DEFAULT));
        if !self.under_half(address, budget, now) || !self.under_half(prefix, budget, now) {
            return None;
        }
        let held = self
            .charge_both(client, Cost::Resolution, budget, now)
            .ok()?;
        Some(Permit {
            table: Some(Arc::clone(self)),
            cost: Cost::Resolution,
            held,
        })
    }

    /// Whether `key` has spent less than half of its resolutions of the window and of its
    /// resolutions in flight. A key the table does not track has spent nothing.
    fn under_half(&self, key: Key, budget: Budget, now: Instant) -> bool {
        let mut keys = self.lock(key);
        let below = |count: u32, limit: Option<u32>| limit.is_none_or(|limit| count < limit / 2);
        let (spend, own) = match keys.spends.contains_key(&key) {
            true => (keys.spends.get_mut(&key), budget.scaled(key)),
            // A key the table has no room for is charged to the shared bucket with the limits of
            // one address, so the test reads that bucket. The first version called it spent-nothing,
            // and a refused charge there set the bucket's warning bit. Found by review.
            false if keys.spends.len() >= keys.most => (Some(&mut keys.shared), budget),
            false => return true,
        };
        let Some(spend) = spend else {
            return true;
        };
        spend.roll(now, budget.window.length());
        below(spend.resolutions, own.resolutions) && below(spend.in_flight, own.in_flight)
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
        let window = self.read();
        let off = limits.connections_open().is_none();
        self.permit(
            client,
            limits,
            Budget::of(limits, *window),
            Cost::Connection,
            off,
            now,
        )
    }

    /// Whether [`RateTable::open_connection`] admits `client` now, without taking a permit. The
    /// address and its prefix are read as a charge reads them, and nothing is counted. A QUIC
    /// listener asks this before it proves an address, so a forged source address spends nobody's
    /// cap (`08-encrypted-transports/03-doq.md`).
    pub fn admits_connection(&self, client: IpAddr, limits: &RateLimits, now: Instant) -> bool {
        if limits.connections_open().is_none() || limits.bypasses(client) {
            return true;
        }
        let window = self.read();
        let budget = Budget::of(limits, *window);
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
                let prefix = Key::Prefix(prefix_within(client, Grouping::DEFAULT));
                self.lock(prefix)
                    .admits(prefix, Cost::Connection, budget, Full::Skip, now)
                    .is_some()
            }
        }
    }

    /// A permit of `cost`, charged with the one `budget` of the call that asks for it.
    fn permit(
        self: &Arc<Self>,
        client: IpAddr,
        limits: &RateLimits,
        budget: Budget,
        cost: Cost,
        off: bool,
        now: Instant,
    ) -> Result<Permit, Over> {
        if off || limits.bypasses(client) {
            return Ok(Permit::free(cost));
        }
        let held = self.charge_both(client, cost, budget, now)?;
        Ok(Permit {
            table: Some(Arc::clone(self)),
            cost,
            held,
        })
    }

    /// Charge `cost` to the address and then to the prefix of `client`, and answer where each
    /// landed.
    fn charge_both(
        &self,
        client: IpAddr,
        cost: Cost,
        budget: Budget,
        now: Instant,
    ) -> Result<Vec<(Key, Landed)>, Over> {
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
        self.between();
        let mut held = vec![(address, landed)];
        // An address the full table could not hold was charged to the shared bucket, which
        // stands for its prefix as well. Charging the bucket twice for one query halved it.
        if landed == Landed::Shared {
            return Ok(held);
        }
        let around = prefix_within(client, Grouping::DEFAULT);
        let prefix = Key::Prefix(around);
        // Bound first, so the prefix's lock is gone before the address's is taken again below.
        // Two keys can share a shard, and a lock held across the match locked it twice, which
        // deadlocks, and under the single flight's lock at that. Found by review.
        let charged = self
            .lock(prefix)
            .charge(prefix, cost, budget, Full::Skip, now);
        match charged {
            Ok((landed, _)) => held.push((prefix, landed)),
            Err((limit, first)) => {
                self.refund(address, landed, period, cost);
                return Err(Over {
                    limit,
                    scope: Scope::Prefix,
                    key: around.first,
                    length: around.length,
                    first,
                });
            }
        }
        Ok(held)
    }

    /// Take back a resolution or a connection `key` was charged for in window `period` and never
    /// started: the count of the window, where that window still runs, and the count running. A
    /// refused attempt otherwise spent the address's budget for something that never ran. Found by
    /// review. Another call can roll the window between the charge and this refund, and the count
    /// of the new window is then not this charge's (review RW-P-002).
    fn refund(&self, key: Key, landed: Landed, period: u32, cost: Cost) {
        let mut keys = self.lock(key);
        match landed {
            Landed::Tracked => {
                if let Some(spend) = keys.spends.get_mut(&key) {
                    spend.refund(cost, period);
                }
            }
            Landed::Shared => keys.shared.refund(cost, period),
            Landed::Skipped => {}
        }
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
        let index = usize::try_from(self.hasher.hash_one(key)).unwrap_or(0) % self.shards.len();
        lock(&self.shards[index])
    }

    /// Run the hook of a test, where one is set.
    #[cfg(test)]
    fn between(&self) {
        let hook = *lock_held(&self.between);
        if let Some(hook) = hook {
            hook(self);
        }
    }
}

fn lock(shard: &Mutex<Keys>) -> MutexGuard<'_, Keys> {
    match shard.lock() {
        Ok(keys) => keys,
        Err(poisoned) => poisoned.into_inner(),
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
        if self.spends.len() >= self.most && !self.evict(budget, now) {
            return match full {
                Full::Share => self
                    .shared
                    .charge(cost, budget, now)
                    .map(|period| (Landed::Shared, period)),
                Full::Skip => Ok((Landed::Skipped, 0)),
            };
        }
        let slot = self.slots.len();
        self.slots.push(key);
        let spend = self.spends.entry(key).or_insert(Spend::fresh(now, slot));
        spend
            .charge(cost, own, now)
            .map(|period| (Landed::Tracked, period))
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

    /// Drop the least recently used of a sample of entries that eviction may take. Answers
    /// whether one went. Each entry is read against its own limits, from the address `budget`.
    fn evict(&mut self, budget: Budget, now: Instant) -> bool {
        let mut oldest: Option<(Instant, Key)> = None;
        for _ in 0..SAMPLE {
            self.draws = self.draws.wrapping_add(1);
            let index = usize::try_from(mix(self.draws)).unwrap_or(0) % self.slots.len().max(1);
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
        let Some((_, key)) = oldest else {
            return false;
        };
        self.remove(key);
        true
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

/// How many resolutions run at once across every client, and a cap on it
/// (`05-recursive-resolver/09-outbound-network.md`).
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

/// The most failures the suppression table holds. A flood of distinct failing names in one second
/// fills it, and then the entry closest to its end goes.
const MOST_SUPPRESSED: usize = 4096;

/// The key of one held failure: the prefix that asked, the name and the type.
type HeldKey = (Prefix, Name<'static>, RecordType);

/// The names whose resolution failed at a cost a moment ago, per client prefix.
///
/// A failure this server caused is not cached, because it says nothing about the name. So a client
/// asking one name that spends the walk's budget each time walks again each time, and a rate limit
/// catches the hundredth of those and not the second. This holds one such failure for one second,
/// for the prefix that asked: the name is denied to nobody else. The scope is the prefix of the
/// grouping in force rather than the address, so a client with a whole `/64` cannot walk the same
/// failing name once per address (`05-recursive-resolver/07-rate-limiting.md`). With `"32/128"` the
/// prefix is the address.
///
/// The grouping sits under the one mutex of the holds, so a hold always reads the grouping in force,
/// whichever policy its query loaded. No call here takes another lock, and none holds the mutex
/// across an await.
#[derive(Debug, Default)]
pub struct Suppressed {
    held: Mutex<Holds>,
}

/// The held failures, and the grouping their prefixes are of.
#[derive(Debug, Default)]
struct Holds {
    grouping: Grouping,
    map: HashMap<HeldKey, Hold>,
}

/// One held failure.
#[derive(Debug, Clone, Copy)]
struct Hold {
    until: Instant,
    /// When a query last met it, which is what eviction reads.
    used: Instant,
}

impl Suppressed {
    /// An empty table of holds whose prefixes are of `grouping`, for a service a builder makes.
    /// Only a test calls it until the reload regroups the clients, in task 16a2.
    #[allow(dead_code)]
    pub(crate) fn grouped(grouping: Grouping) -> Self {
        Self {
            held: Mutex::new(Holds {
                grouping,
                map: HashMap::new(),
            }),
        }
    }

    /// Hold the failure of `question` for `client`'s prefix until [`SUPPRESSION`] from `now`.
    pub fn hold(&self, client: IpAddr, question: &Question<'_>, now: Instant) {
        let name = question.name.clone().into_owned();
        let mut held = lock_held(&self.held);
        let key = (prefix_within(client, held.grouping), name, question.qtype);
        if held.map.len() >= MOST_SUPPRESSED && !held.map.contains_key(&key) {
            forget_held(&mut held.map, now);
        }
        held.map.insert(
            key,
            Hold {
                until: now + SUPPRESSION,
                used: now,
            },
        );
    }

    /// Whether `client`'s prefix is held off `question` at `now`.
    pub fn holds(&self, client: IpAddr, question: &Question<'_>, now: Instant) -> bool {
        let name = question.name.clone().into_owned();
        let mut held = lock_held(&self.held);
        let key = (prefix_within(client, held.grouping), name, question.qtype);
        let Some(hold) = held.map.get_mut(&key) else {
            return false;
        };
        hold.used = now;
        hold.until > now
    }

    /// Group the holds by `grouping`. A change clears them: a hold lasts one second, so the cost
    /// is one more walk of a failing name for each prefix at most, just after the change. Only a
    /// test calls it until the reload regroups the clients, in task 16a2.
    #[allow(dead_code)]
    pub(crate) fn regroup(&self, grouping: Grouping) {
        let mut held = lock_held(&self.held);
        if held.grouping != grouping {
            held.grouping = grouping;
            held.map.clear();
        }
    }

    pub fn len(&self) -> usize {
        lock_held(&self.held).map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Make room in a full suppression table: every hold that ended, and where none did, the least
/// recently used half. Half at once, so a flood of new failures pays one pass for thousands of
/// entries rather than one for each. The first version scanned the table for every new entry and
/// took the one closest to its end, however often it was met. Found by review.
fn forget_held(held: &mut HashMap<HeldKey, Hold>, now: Instant) {
    held.retain(|_, hold| hold.until > now);
    if held.len() < MOST_SUPPRESSED {
        return;
    }
    let mut used: Vec<Instant> = held.values().map(|hold| hold.used).collect();
    let middle = used.len() / 2;
    used.select_nth_unstable(middle);
    let cut = used[middle];
    let mut dropped = 0;
    held.retain(|_, hold| {
        let drop = hold.used < cut && dropped < middle;
        dropped += usize::from(drop);
        !drop
    });
    // Where most entries share one time of use, the strict test above drops too few, so the rest
    // of the half goes by that time too.
    if held.len() >= MOST_SUPPRESSED {
        held.retain(|_, hold| {
            let drop = hold.used <= cut && dropped < middle;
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The window of before the setting, and the default.
    const MINUTE: Duration = Duration::from_secs(60);

    /// A budget of `limit` queries and no other limit, over one minute.
    fn queries(limit: u32) -> Budget {
        Budget {
            queries: Some(limit),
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

    fn charge_times(table: &RateTable, client: &str, limit: u32, times: u32, now: Instant) -> u32 {
        (0..times)
            .filter(|_| table.charge_query(ip(client), &limits(limit), now).is_ok())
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
            .charge_query(ip("192.0.2.1"), &limits(10), now)
            .unwrap_err();
        assert_eq!(over.scope, Scope::Address);
        assert!(over.first, "the first refusal of the window is logged");
        let again = table
            .charge_query(ip("192.0.2.1"), &limits(10), now)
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
            .charge_query(ip("192.0.2.30"), &limits(10), now)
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
                .charge_query(ip("192.0.2.1"), &limits(10), now)
                .is_err()
        );
        assert!(
            table
                .charge_query(ip("192.0.2.1"), &limits(10), now + MINUTE)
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
                .charge_query(ip("192.0.2.1"), &limits(10), reset)
                .is_ok()
        );
        assert!(
            table
                .charge_query(ip("198.51.100.1"), &limits(10), reset)
                .is_err()
        );
    }

    #[test]
    fn a_bypassed_client_is_never_counted() {
        let table = RateTable::default();
        let now = Instant::now();
        let exempt = RateLimits::new(10, vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()]);
        for _ in 0..100 {
            assert!(table.charge_query(ip("192.0.2.1"), &exempt, now).is_ok());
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

    /// Three times as many clients as the table holds leave it at its bound. The design asks for
    /// a million, which took thirteen seconds in a debug build for the same assertion.
    #[test]
    fn many_keys_leave_the_table_at_its_bound() {
        let table = RateTable::default();
        let now = Instant::now();
        for index in 0..200_000u32 {
            let client = IpAddr::V4(Ipv4Addr::from(index.wrapping_mul(2_654_435_761)));
            let _ = table.charge_query(client, &limits(1000), now);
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
            let _ = table.charge_query(client, &limits(10), now);
        }
        assert!(
            table
                .charge_query(ip("203.0.113.1"), &limits(10), now)
                .is_err(),
            "still over"
        );
        assert!(
            table
                .charge_query(ip("203.0.113.2"), &limits(10), now)
                .is_ok(),
            "its tenth query"
        );
        assert!(
            table
                .charge_query(ip("203.0.113.2"), &limits(10), now)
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
            table.charge_query(ip("192.0.2.1"), &limits, now).is_ok(),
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
        let held = Suppressed::default();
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
        spend.charge(Cost::Query, three, now).unwrap();
        assert!(spend.evictable(three, now), "one of three is under half");
        spend.charge(Cost::Query, three, now).unwrap();
        assert!(!spend.evictable(three, now), "two of three is not");
    }

    /// The shared bucket's window starts at its first query, not when the table was made.
    #[test]
    fn the_shared_window_starts_at_its_first_use() {
        let made = Instant::now();
        let mut shared = Spend::fresh(made, usize::MAX);
        let first = made + Duration::from_secs(59);
        shared.charge(Cost::Query, queries(1), first).unwrap();
        assert!(
            shared
                .charge(Cost::Query, queries(1), first + Duration::from_secs(2))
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
            .charge_query(ip("192.0.2.1"), &limits(1000), now)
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
        assert!(table.charge_query(client, &limits(10), later).is_ok());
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
    /// gave a new allowance (review RW-P-001). Break: a roll that reads one minute.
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

    /// Runs between the address and the prefix of a charge: the write side of the window cannot
    /// be taken there, so no change of the window comes in the middle of a call.
    fn held_across(table: &RateTable) {
        assert!(
            matches!(
                table.window.try_write(),
                Err(std::sync::TryLockError::WouldBlock)
            ),
            "the read of the window was let go in the middle of the call"
        );
        HELD.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Each public call that charges holds its one read of the window through the whole charge,
    /// so no change can come between two reads of it (review RW-P-006). Break: `start_resolution`
    /// that copies the window out of the guard and drops it before `permit`.
    #[test]
    fn a_call_holds_its_window_to_its_end() {
        let table = Arc::new(RateTable::default());
        *lock_held(&table.between) = Some(held_across);
        let now = Instant::now();
        let client = ip("192.0.2.1");
        assert!(table.charge_query(client, &limits(10), now).is_ok());
        let resolution = table
            .start_resolution(client, &resolving(10, 10), now)
            .unwrap();
        let prefetch = table
            .start_prefetch(client, &resolving(10, 10), now)
            .unwrap();
        let connection = table.open_connection(client, &connecting(2), now).unwrap();
        assert_eq!(HELD.load(std::sync::atomic::Ordering::SeqCst), 4);
        drop((resolution, prefetch, connection));
        *lock_held(&table.between) = None;
        assert!(
            table.window.try_write().is_ok(),
            "no read outlives its call"
        );
    }

    /// A change of the window touches no entry and takes no lock of a shard: it ends while a shard
    /// is held, and the entry keeps its counts, its start and its window. The change runs in a
    /// worker with a deadline, and the shard is let go before the join, so a broken change fails
    /// the test rather than hangs it (review RW-P-007). Break: a `set_window` that locks each shard.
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
        worker.join().unwrap();
        assert!(waited.is_ok(), "the change waited for a shard");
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
    /// minute, half is 25 (ADR-039). Breaks: a shared bucket charged over one minute, and a half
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
                .filter(|_| table.charge_query(ip(client), &both, now).is_ok())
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
        let _ = table.charge_query(ip("203.0.113.9"), &limits(2), t0 + 59 * MINUTE);
        assert!(
            !tracked(&table, "203.0.113.9"),
            "every entry is pinned for its hour"
        );
        let _ = table.charge_query(ip("203.0.113.10"), &limits(2), t0 + 60 * MINUTE);
        assert!(
            tracked(&table, "203.0.113.10"),
            "an hour on, an entry made room"
        );

        let table = full();
        table.set_window(Window::ONE_MINUTE);
        let _ = table.charge_query(ip("203.0.113.9"), &limits(2), t0 + 2 * MINUTE);
        assert!(
            tracked(&table, "203.0.113.9"),
            "past a window of one minute"
        );
    }

    /// The two halves of a call, by hand: a resolution charged to an address in its window of five
    /// minutes, the window cut to one, and another call a minute later that rolls the entry and
    /// charges it. The prefix then refuses the first call, and its refund gives back its place in
    /// flight and takes nothing from the new window (review RW-P-002). The control: a refund of a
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
    /// makes a table of its own, so the window and the counts of the origin stay (review RW-P-004).
    /// Breaks: drop the change of the window in `reload_as`, and keep the shared table in
    /// `built_as`.
    #[test]
    fn a_revision_puts_its_window_in_force_and_a_builder_keeps_its_own() {
        let service = crate::DnsService::new();
        let with = |minutes: u8| crate::Settings {
            rate_window: Window::of_minutes(minutes),
            ..crate::Settings::default()
        };
        service.reload(1, with(5));
        assert_eq!(service.rates.window(), five());
        let limits = service.settings().rates;
        let now = Instant::now();
        let client = ip("192.0.2.1");
        let answered = (0..5001)
            .filter(|_| service.rates.charge_query(client, &limits, now).is_ok())
            .count();
        assert_eq!(answered, 5000);

        let clone = service.clone();
        clone.reload(2, crate::Settings::default());
        assert_eq!(service.rates.window(), Window::ONE_MINUTE, "one table");
        service.reload(3, with(5));

        let built = service.clone().built_with(with(3));
        assert_eq!(built.rates.window(), Window::of_minutes(3));
        assert_eq!(
            service.rates.window(),
            five(),
            "the origin keeps its window"
        );
        assert!(built.rates.charge_query(client, &limits, now).is_ok());
        assert!(
            service.rates.charge_query(client, &limits, now).is_err(),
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

    /// What the design says one key does, written from the events alone: a window starts at the
    /// first query it counts, it ends at that start plus the length in force at a query, and a
    /// query passes where the window holds fewer than the limit times the minutes in force.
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
    /// changes both ways (review RW-P-005). Breaks: `>` for `>=` in `refusing`, a roll of one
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
                            let passed = table.charge_query(client, &limits(limit), now).is_ok();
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
    /// broken reload fails the test rather than hangs it (review RW-A-004). Break: put the policy
    /// in force before `set_window_and` in `reload_as`.
    #[test]
    fn a_reload_puts_its_window_and_its_policy_in_force_under_one_guard() {
        let service = crate::DnsService::new();
        let held = service.rates.read();
        let (done, finished) = std::sync::mpsc::sync_channel(1);
        let worker = {
            let service = service.clone();
            std::thread::spawn(move || {
                service.reload(
                    1,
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
        let late = finished.recv_timeout(Duration::from_secs(5));
        worker.join().unwrap();
        assert!(
            early.is_err(),
            "the reload ended while a call held the window"
        );
        assert_eq!(
            revision, 0,
            "the policy went in force while a call held the window"
        );
        assert!(late.is_ok(), "the reload did not end after the call");
        assert_eq!((service.revision(), service.rates.window()), (1, five()));
    }

    // The grouping of the clients (`06-transport-settings.md`, "The prefix", decision 315).

    fn grouped(v4: u8, v6: u8) -> Grouping {
        Grouping::of_lengths(v4, v6)
    }

    /// The key of the prefix of `client` under `grouping`.
    fn prefix_key(client: &str, grouping: Grouping) -> Key {
        Key::Prefix(prefix_within(ip(client), grouping))
    }

    /// Lengths that are not whole octets mask both sides of their edge, in both families, and the
    /// length is kept. `prefix_of` keeps its `/24` and `/56`, and `of_lengths` holds each length
    /// to its range. The expected prefixes are written by hand (review RP-P-006). Breaks: a mask of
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

    /// At `"32/128"` a hold is for its address alone, and at the default for its `/24`. A regroup
    /// clears the holds, and a costly failure that ends after it holds under the new grouping, as
    /// old work does that finishes after a reload (review RP-P-003). A regroup to the grouping in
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
                        .charge(key, Cost::Query, queries(10), Full::Skip, now)
                        .is_ok()
                })
                .count()
        };
        assert_eq!(charge(narrow), 80);
        assert_eq!(charge(wide), 80, "a key of its own");
    }

    /// The warning line of a refusal names its length: 24 for the `/24` of the default, and 32 for
    /// an address (review RP-A-007). The capture keeps a second subscriber registered, so a thread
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
            .charge_query(ip("192.0.2.9"), &limits(10), now)
            .unwrap_err();
        let address = table
            .charge_query(ip("192.0.2.1"), &limits(10), now)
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
}
