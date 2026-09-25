//! How much each client has asked this minute, and whether it may ask more.
//!
//! The access list says who may ask. This table says how much. Each client is counted twice: once
//! by its own address and once by the prefix around it, a `/24` for IPv4 and a `/56` for IPv6.
//! Both have to pass. See `docs/05-recursive-resolver/07-rate-limiting.md`.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ariadne_core::RateLimits;

/// How long one window lasts. Each key's window starts at its own first query, so windows are
/// not aligned and a flood cannot time itself to a shared boundary.
pub const WINDOW: Duration = Duration::from_secs(60);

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
    /// The prefix around an address, held as its first address.
    Prefix(IpAddr),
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

/// A query this table refused, and whether it is the first refusal of that key's window, which is
/// the one that gets a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Over {
    pub scope: Scope,
    /// The address or the first address of the prefix.
    pub key: IpAddr,
    pub first: bool,
}

/// What one key has spent in its window.
#[derive(Debug, Clone, Copy)]
struct Spend {
    /// Queries of any kind, cached or not.
    queries: u32,
    /// The start of the window.
    since: Instant,
    /// When the key last asked, which is what eviction reads.
    used: Instant,
    /// Whether a refusal in this window was logged already.
    warned: bool,
    /// Where the key sits in [`Keys::slots`].
    slot: usize,
}

impl Spend {
    fn fresh(now: Instant, slot: usize) -> Self {
        Self {
            queries: 0,
            since: now,
            used: now,
            warned: false,
            slot,
        }
    }

    /// Start a new window where the old one ended.
    fn roll(&mut self, now: Instant) {
        if now.saturating_duration_since(self.since) >= WINDOW {
            self.queries = 0;
            self.since = now;
            self.warned = false;
        }
    }

    /// Charge one query where `limit` allows it.
    fn charge(&mut self, limit: u32, now: Instant) -> Result<(), bool> {
        self.roll(now);
        // A window starts at the first query it counts. The shared bucket is made with the
        // table, and a first use in the table's 59th second otherwise got a whole second budget
        // one second later. Found by review.
        if self.queries == 0 && !self.warned {
            self.since = now;
        }
        self.used = now;
        if self.queries >= limit {
            let first = !std::mem::replace(&mut self.warned, true);
            return Err(first);
        }
        self.queries += 1;
        Ok(())
    }

    /// Whether eviction may take this entry: its window ended, or it is under half of every
    /// limit. An entry over a limit is pinned until its window ends, so an attacker who invents a
    /// million keys cannot evict the entry of the client being limited. One just under a limit is
    /// held too, so an attacker cannot force its own entry out and start a fresh window.
    fn evictable(&self, limit: u32, now: Instant) -> bool {
        // Twice the count against the limit, so an odd limit rounds half up rather than down.
        // With a limit of three, one query pinned an entry. Found by review.
        now.saturating_duration_since(self.since) >= WINDOW
            || self.queries.saturating_mul(2) < limit
    }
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

/// How much each client has asked this minute.
#[derive(Debug)]
pub struct RateTable {
    shards: Vec<Mutex<Keys>>,
    hasher: RandomState,
}

impl Default for RateTable {
    fn default() -> Self {
        Self::holding(MOST_KEYS, SHARDS)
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
        }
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
        let Some(limit) = limits.queries_per_minute() else {
            return Ok(());
        };
        if limits.bypasses(client) {
            return Ok(());
        }
        let address = Key::Address(client);
        let tracked = self
            .lock(address)
            .charge(address, limit, Full::Share, now)
            .map_err(|first| Over {
                scope: Scope::Address,
                key: client,
                first,
            })?;
        // An address the full table could not hold was charged to the shared bucket, which
        // stands for its prefix as well. Charging the bucket twice for one query halved it.
        if !tracked {
            return Ok(());
        }
        let prefix = Key::Prefix(prefix_of(client));
        self.lock(prefix)
            .charge(prefix, limit, Full::Skip, now)
            .map(|_| ())
            .map_err(|first| Over {
                scope: Scope::Prefix,
                key: prefix_of(client),
                first,
            })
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
    /// Charge `key` against its own limit, which `limit` gives for an address and eight times
    /// that for a prefix, making room for it where it is new and the table is full.
    ///
    /// Answers whether the key is in the table. A key that is not was charged to the shared
    /// bucket, which carries the limits of one address.
    fn charge(&mut self, key: Key, limit: u32, full: Full, now: Instant) -> Result<bool, bool> {
        let own = limit_of(key, limit);
        if let Some(spend) = self.spends.get_mut(&key) {
            return spend.charge(own, now).map(|()| true);
        }
        if self.spends.len() >= self.most && !self.evict(limit, now) {
            return match full {
                Full::Share => self.shared.charge(limit, now).map(|()| false),
                Full::Skip => Ok(false),
            };
        }
        let slot = self.slots.len();
        self.slots.push(key);
        let spend = self.spends.entry(key).or_insert(Spend::fresh(now, slot));
        spend.charge(own, now).map(|()| true)
    }

    /// Drop the least recently used of a sample of entries that eviction may take. Answers
    /// whether one went. Each entry is read against its own limit, from the address `limit`.
    fn evict(&mut self, limit: u32, now: Instant) -> bool {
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
            if spend.evictable(limit_of(key, limit), now)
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

/// The limit of `key`, from the limit of one address.
fn limit_of(key: Key, limit: u32) -> u32 {
    match key {
        Key::Address(_) => limit,
        Key::Prefix(_) => limit.saturating_mul(PREFIX_FACTOR),
    }
}

/// The prefix a client is counted by beside its own address: a `/24` for IPv4 and a `/56` for
/// IPv6, held as its first address.
fn prefix_of(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V4(four) => IpAddr::V4(Ipv4Addr::from(u32::from(four) & 0xffff_ff00)),
        IpAddr::V6(six) => IpAddr::V6(Ipv6Addr::from(u128::from(six) & !((1u128 << 72) - 1))),
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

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
                .charge_query(ip("192.0.2.1"), &limits(10), now + WINDOW)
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
        let reset = now + WINDOW;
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
        let exempt = RateLimits::new(
            10,
            vec![ariadne_core::IpNet::parse("192.0.2.0/24").unwrap()],
        );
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

    /// An odd limit rounds half up, so one query of three leaves an entry evictable.
    #[test]
    fn half_of_an_odd_limit_rounds_up() {
        let now = Instant::now();
        let mut spend = Spend::fresh(now, 0);
        spend.charge(3, now).unwrap();
        assert!(spend.evictable(3, now), "one of three is under half");
        spend.charge(3, now).unwrap();
        assert!(!spend.evictable(3, now), "two of three is not");
    }

    /// The shared bucket's window starts at its first query, not when the table was made.
    #[test]
    fn the_shared_window_starts_at_its_first_use() {
        let made = Instant::now();
        let mut shared = Spend::fresh(made, usize::MAX);
        let first = made + Duration::from_secs(59);
        shared.charge(1, first).unwrap();
        assert!(
            shared.charge(1, first + Duration::from_secs(2)).is_err(),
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
}
