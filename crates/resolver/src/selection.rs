//! Which name server of a zone the walk asks, and what it learned about each one.
//!
//! A zone has several name servers and they are not alike. One answers in 8 milliseconds and
//! another in 300, and one does not answer at all. The walk remembers how fast each address
//! answered and asks the fastest most of the time, which is RFC 4697 section 2.11.1. See
//! `docs/05-recursive-resolver/05-ns-selection.md`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use dns_proto::Name;
use metrics::counter;

use crate::delegation::{Delegation, address_of, sendable};
use crate::health::{DEFAULT_ALPHA_PERCENT, FASTEST_PERCENT, blend};
use crate::telemetry::ALL_LAME;

/// The most addresses the table holds.
///
/// An entry is a few dozen bytes, so this is under a mebibyte. The delegation store holds about
/// ten thousand zones of one server each, and most zones share their servers with others, so a
/// homelab does not reach it. A namespace built to fill it does, and then the oldest entries go.
const MOST_ADDRESSES: usize = 16_384;

/// How long an address can go without a sample before a full table forgets it. A server the
/// walk has not asked for an hour is one whose zone it has not visited, and its first query
/// measures it again.
const STALE: Duration = Duration::from_secs(3600);

/// The most lame servers the table holds, each for one zone.
///
/// A lame delegation is a mistake somebody has to fix, and a homelab meets a few dozen. A
/// namespace built to fill the table does fill it, and then the entries closest to their end go.
/// Forgetting one costs a query to a server that answers uselessly.
const MOST_LAME: usize = 4096;

/// One name server of a delegation, and the addresses to try it at, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server<'d> {
    pub name: &'d Name<'static>,
    /// Empty for a server named outside the zone with no address known, which the walk resolves
    /// by name.
    pub addresses: Vec<IpAddr>,
}

/// What the walk learned about each name server address, whatever zone it serves.
///
/// Keyed by address rather than held on a delegation. Speed is a property of a machine, so it
/// outlives the delegation that introduced it, and the store replaces a delegation's address
/// sets whole.
///
/// One lock for the table. A walk takes it twice per server it asks, once to order and once to
/// record, and each hold is a few map operations. That is small beside the round trip it measures.
///
/// The lame servers are a second table beside the first, because lameness is about a zone and an
/// address together (RFC 4697 section 2.2.1). The class is IN for every query the walk sends, so
/// the key is the pair, and the class is an invariant rather than a field.
#[derive(Debug, Default)]
pub struct ServerHealth {
    held: Mutex<HashMap<IpAddr, Reached>>,
    /// When each address was marked lame for each zone.
    lame: Mutex<HashMap<(Name<'static>, IpAddr), Instant>>,
}

/// What is known about one address.
#[derive(Debug, Clone, Copy)]
struct Reached {
    /// The smoothed round-trip time in microseconds. Never zero, because an entry exists only
    /// once a sample arrived.
    latency: u32,
    /// When the last sample arrived, which is what eviction reads.
    used: Instant,
}

impl ServerHealth {
    /// Record how long `address` took to reply.
    ///
    /// A timeout is recorded as a sample at the timeout. That makes a silent server the slowest
    /// one rather than an unmeasured one, which RFC 4697 section 2.11.1 asks for.
    pub fn record(&self, address: IpAddr, rtt: Duration, now: Instant) {
        let sample = u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX).max(1);
        let mut held = self.lock();
        if held.len() >= MOST_ADDRESSES && !held.contains_key(&address) {
            evict(&mut held, now);
        }
        let reached = held.entry(address).or_insert(Reached {
            latency: 0,
            used: now,
        });
        reached.latency = blend(reached.latency, sample, DEFAULT_ALPHA_PERCENT);
        reached.used = now;
    }

    /// The smoothed round-trip time of `address`, or `None` before its first sample.
    pub fn latency(&self, address: IpAddr) -> Option<Duration> {
        self.lock()
            .get(&address)
            .map(|reached| Duration::from_micros(u64::from(reached.latency)))
    }

    /// Leave `address` alone for `zone`, because it answered for the zone as though it did not
    /// hold it.
    ///
    /// The table keeps when the mark was made, and `interval` is read each time a mark is. So a
    /// reload that shortens `lame_interval_minutes` shortens the marks already held. The first
    /// version kept the end, and a mark made under a day outlived a change to thirty minutes.
    /// Found by review.
    ///
    /// Answers whether the pair was not already marked, which is when the walk logs it. The mark
    /// is for this zone alone. A server lame for a parent can serve a child, so a zone below
    /// reads no mark of the zone above it.
    pub fn mark_lame(
        &self,
        zone: &Name<'_>,
        address: IpAddr,
        now: Instant,
        interval: Duration,
    ) -> bool {
        let mut lame = lock(&self.lame);
        let key = (zone.clone().into_owned(), address);
        let was = lame
            .get(&key)
            .is_some_and(|marked| holds(*marked, now, interval));
        if lame.len() >= MOST_LAME && !lame.contains_key(&key) {
            forget_lame(&mut lame, now, interval);
        }
        lame.insert(key, now);
        !was
    }

    /// Whether `address` is left alone for `zone` at `now`, for marks that last `interval`.
    pub fn lame(&self, zone: &Name<'_>, address: IpAddr, now: Instant, interval: Duration) -> bool {
        let key = (zone.clone().into_owned(), address);
        lock(&self.lame)
            .get(&key)
            .is_some_and(|marked| holds(*marked, now, interval))
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The servers of `zone`, in the order to ask them, for choice number `turn` of that zone.
    ///
    /// A name server name is chosen first, and an address of it second, so every name in the NS
    /// set weighs the same. The other order gives a server with four addresses four times the
    /// share of a server with one.
    ///
    /// Inside one name, an address with no sample goes first, because one query buys a
    /// measurement that later queries use. The faster addresses follow.
    ///
    /// Across names, a name with no sample leads, and `turn` rotates among such names. Once every
    /// name has a sample, the fastest leads 90 turns in a hundred, by the time of its best address.
    /// The other ten spread over the rest, so a server that recovered is noticed. The other names
    /// follow the lead, fastest first. The arrival order of the NS set is not read.
    ///
    /// A name with no address known goes last, because asking it costs a lookup first.
    ///
    /// An address marked lame for this zone at `now` is left out, and so is a name with no other
    /// address. Where that leaves no server with an address, the lame ones are asked anyway,
    /// which RFC 4697 section 2.2.1 asks for. Some servers are lame for one type and serve
    /// another (RFC 4074), and a zone nobody can reach is worse than a wasted query. They come
    /// after the servers with no address known, which are not known to be lame. The first version
    /// dropped them where such a server existed, so a failed lookup left the zone unreachable.
    /// Found by review.
    pub fn order<'d>(
        &self,
        zone: &'d Delegation,
        turn: u64,
        now: Instant,
        interval: Duration,
    ) -> Vec<Server<'d>> {
        let mut servers = servers_of(zone);
        // The arrival order is the sender's choice, so the names are sorted before anything is
        // chosen. Two copies of one NS set in two orders then give the same answer.
        servers.sort_by_cached_key(|server| server.name.to_string().to_ascii_lowercase());
        let (mut named, unaddressed): (Vec<_>, Vec<_>) = servers
            .into_iter()
            .partition(|server| !server.addresses.is_empty());
        let usable = self.without_lame(zone.apex(), &named, now, interval);
        let mut lame = Vec::new();
        match usable.is_empty() && !named.is_empty() {
            true => {
                counter!(ALL_LAME).increment(1);
                if !unaddressed.is_empty() {
                    lame = std::mem::take(&mut named);
                }
            }
            false => named = usable,
        }

        let latencies: HashMap<IpAddr, u32> = {
            let held = self.lock();
            named
                .iter()
                .flat_map(|server| server.addresses.iter())
                .filter_map(|address| Some((*address, held.get(address)?.latency)))
                .collect()
        };
        let latency = |address: &IpAddr| latencies.get(address).copied();
        // `None` sorts before `Some`, so an address with no sample goes first. The sort is stable,
        // so two addresses with no sample keep the order `servers_of` gave, which is IPv4 first.
        for server in &mut named {
            server.addresses.sort_by_key(latency);
        }
        let best = |server: &Server<'_>| server.addresses.iter().filter_map(latency).min();

        let unmeasured: Vec<usize> = (0..named.len())
            .filter(|index| best(&named[*index]).is_none())
            .collect();
        let lead = match unmeasured.is_empty() {
            false => unmeasured.get(nth(turn, unmeasured.len())).copied(),
            true => {
                let fastest = (0..named.len()).min_by_key(|index| best(&named[*index]));
                let percent = u32::try_from(turn % 100).unwrap_or(0);
                match fastest {
                    // The position inside the explore window, so the ten turns spread over the
                    // slower names, as `UpstreamHealth` spreads them.
                    Some(fastest) if percent >= FASTEST_PERCENT && named.len() > 1 => {
                        let explore = u64::from(percent - FASTEST_PERCENT);
                        (0..named.len())
                            .filter(|index| *index != fastest)
                            .nth(nth(explore, named.len() - 1))
                    }
                    fastest => fastest,
                }
            }
        };

        let mut ordered = Vec::with_capacity(named.len() + unaddressed.len());
        if let Some(lead) = lead {
            ordered.push(named.remove(lead));
        }
        named.sort_by_key(|server| best(server));
        ordered.extend(named);
        ordered.extend(unaddressed);
        ordered.extend(lame);
        ordered
    }

    /// `named` with every address lame for `zone` taken out, and every server left with none.
    fn without_lame<'d>(
        &self,
        zone: &Name<'_>,
        named: &[Server<'d>],
        now: Instant,
        interval: Duration,
    ) -> Vec<Server<'d>> {
        let lame = lock(&self.lame);
        if lame.is_empty() {
            return named.to_vec();
        }
        let zone = zone.clone().into_owned();
        named
            .iter()
            .filter_map(|server| {
                let addresses: Vec<IpAddr> = server
                    .addresses
                    .iter()
                    .copied()
                    .filter(|address| {
                        !lame
                            .get(&(zone.clone(), *address))
                            .is_some_and(|marked| holds(*marked, now, interval))
                    })
                    .collect();
                (!addresses.is_empty()).then_some(Server {
                    name: server.name,
                    addresses,
                })
            })
            .collect()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, Reached>> {
        lock(&self.held)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Whether a mark made at `marked` still holds at `now`.
fn holds(marked: Instant, now: Instant, interval: Duration) -> bool {
    now.saturating_duration_since(marked) < interval
}

/// Make room for one lame mark: every mark that ended, and where none did, the older half.
fn forget_lame(
    lame: &mut HashMap<(Name<'static>, IpAddr), Instant>,
    now: Instant,
    interval: Duration,
) {
    lame.retain(|_, marked| holds(*marked, now, interval));
    if lame.len() < MOST_LAME {
        return;
    }
    let mut marks: Vec<(Instant, (Name<'static>, IpAddr))> = lame
        .iter()
        .map(|(key, marked)| (*marked, key.clone()))
        .collect();
    let middle = marks.len() / 2;
    marks.select_nth_unstable_by_key(middle, |(marked, _)| *marked);
    for (_, key) in &marks[..middle] {
        lame.remove(key);
    }
}

/// `turn` as a position in a list of `len`.
fn nth(turn: u64, len: usize) -> usize {
    match u64::try_from(len) {
        Ok(len) if len > 0 => usize::try_from(turn % len).unwrap_or(0),
        _ => 0,
    }
}

/// Make room for one entry.
///
/// What went stale goes first, all of it at once, so a table that fills slowly pays one pass over
/// it now and then. Where nothing is stale, the least recently sampled half goes. The table is
/// then under attack or far past a homelab, and a pass that frees half of it runs once for every
/// eight thousand new addresses. The first version looked at the first eight entries of the map.
/// Its order does not change between calls, so the same few places lost their entry again and
/// again while stale ones elsewhere stayed. Found by review.
fn evict(held: &mut HashMap<IpAddr, Reached>, now: Instant) {
    held.retain(|_, reached| now.saturating_duration_since(reached.used) < STALE);
    if held.len() < MOST_ADDRESSES {
        return;
    }
    let mut entries: Vec<(Instant, IpAddr)> = held
        .iter()
        .map(|(address, reached)| (reached.used, *address))
        .collect();
    let middle = entries.len() / 2;
    entries.select_nth_unstable(middle);
    for (_, address) in &entries[..middle] {
        held.remove(address);
    }
}

/// The servers of a delegation, each with the addresses it can be sent to.
///
/// A server inside the zone with no address is left out. Its address can only come from the zone
/// itself, and reaching the zone needs one (RFC 9471 section 3).
///
/// Within one server, IPv4 before IPv6 where neither has a sample. `09-outbound-network.md` owns
/// that choice, and until it lands the family every network has goes first.
pub(crate) fn servers_of(zone: &Delegation) -> Vec<Server<'_>> {
    let mut servers: Vec<Server<'_>> = Vec::new();
    for name in zone.server_names() {
        let mut addresses: Vec<IpAddr> = zone
            .addresses()
            .iter()
            .filter(|known| known.value().name() == name)
            .flat_map(|known| known.value().rdata())
            .filter_map(address_of)
            .filter(|address| sendable(*address))
            .collect();
        addresses.sort_by_key(IpAddr::is_ipv6);
        if !addresses.is_empty() || !name.is_subdomain_of(zone.apex()) {
            servers.push(Server { name, addresses });
        }
    }
    servers
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::delegation::{Known, Source};
    use ariadne_core::RecordSet;
    use dns_proto::{Class, RData, Record, Ttl};
    use std::net::Ipv4Addr;

    const HOUR: Duration = Duration::from_secs(3600);
    const TIMEOUT: Duration = Duration::from_secs(2);

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    /// A delegation of `example.com` to `servers`, each named inside the zone with the addresses
    /// given, in the order given.
    fn zone(servers: &[(&str, &[u8])]) -> Delegation {
        zone_at("example.com", servers)
    }

    /// The same for the zone at `apex`.
    fn zone_at(apex: &str, servers: &[(&str, &[u8])]) -> Delegation {
        let now = Instant::now();
        let ttl = Ttl::new(300).unwrap();
        let ns = servers
            .iter()
            .map(|(server, _)| Record::new(name(apex), Class::IN, ttl, RData::Ns(name(server))))
            .collect();
        let addresses = servers
            .iter()
            .map(|(server, lasts)| {
                let records = lasts
                    .iter()
                    .map(|last| {
                        Record::new(
                            name(server),
                            Class::IN,
                            ttl,
                            RData::A(Ipv4Addr::new(192, 0, 2, *last)),
                        )
                    })
                    .collect();
                Known::new(
                    RecordSet::new(records).unwrap(),
                    now + HOUR,
                    Source::Additional,
                )
            })
            .collect();
        Delegation::new(
            name(apex),
            Known::new(RecordSet::new(ns).unwrap(), now + HOUR, Source::Parent),
            addresses,
        )
        .unwrap()
    }

    fn lead(health: &ServerHealth, zone: &Delegation, turn: u64) -> String {
        health.order(zone, turn, Instant::now(), HOUR)[0]
            .name
            .to_string()
    }

    fn millis(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn a_name_with_four_addresses_does_not_outweigh_a_name_with_one() {
        let zone = zone(&[("a.example.com", &[1, 2, 3, 4]), ("b.example.com", &[5])]);
        let health = ServerHealth::default();
        let leads_a = (0..200)
            .filter(|turn| lead(&health, &zone, *turn) == "a.example.com.")
            .count();
        assert_eq!(leads_a, 100);
    }

    #[test]
    fn an_unmeasured_address_is_asked_first_inside_its_name() {
        let zone = zone(&[("a.example.com", &[1, 2])]);
        let health = ServerHealth::default();
        health.record(ip(1), millis(10), Instant::now());
        assert_eq!(
            health.order(&zone, 0, Instant::now(), HOUR)[0].addresses,
            vec![ip(2), ip(1)]
        );
    }

    #[test]
    fn an_unmeasured_name_leads() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let health = ServerHealth::default();
        health.record(ip(1), millis(10), Instant::now());
        for turn in 0..100 {
            assert_eq!(lead(&health, &zone, turn), "b.example.com.");
        }
    }

    /// The share `UpstreamHealth` carries, over the new shape: the fastest 90 in a hundred, and
    /// the other ten spread over the rest.
    #[test]
    fn the_fastest_name_leads_ninety_turns_in_a_hundred() {
        let zone = zone(&[
            ("a.example.com", &[1]),
            ("b.example.com", &[2]),
            ("c.example.com", &[3]),
        ]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(1), millis(50), now);
        health.record(ip(2), millis(10), now);
        health.record(ip(3), millis(80), now);
        let mut counts: HashMap<String, usize> = HashMap::new();
        for turn in 0..100 {
            *counts.entry(lead(&health, &zone, turn)).or_default() += 1;
        }
        assert_eq!(counts["b.example.com."], 90);
        assert_eq!(counts["a.example.com."], 5);
        assert_eq!(counts["c.example.com."], 5);
    }

    #[test]
    fn the_names_after_the_lead_are_fastest_first() {
        let zone = zone(&[
            ("a.example.com", &[1]),
            ("b.example.com", &[2]),
            ("c.example.com", &[3]),
        ]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(1), millis(50), now);
        health.record(ip(2), millis(10), now);
        health.record(ip(3), millis(80), now);
        let names: Vec<String> = health
            .order(&zone, 95, Instant::now(), HOUR)
            .iter()
            .map(|server| server.name.to_string())
            .collect();
        assert_eq!(names[1..], ["b.example.com.", "a.example.com."]);
    }

    /// The sample is the timeout, so one timeout moves an address from the head of its name to
    /// the tail.
    #[test]
    fn a_timeout_sinks_an_address() {
        let zone = zone(&[("a.example.com", &[1, 2])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(1), millis(10), now);
        health.record(ip(2), millis(20), now);
        assert_eq!(
            health.order(&zone, 0, Instant::now(), HOUR)[0].addresses,
            vec![ip(1), ip(2)]
        );
        health.record(ip(1), TIMEOUT, now);
        assert_eq!(
            health.order(&zone, 0, Instant::now(), HOUR)[0].addresses,
            vec![ip(2), ip(1)]
        );
    }

    /// A silent server still leads on the explore turns. Asserting only that it appears in the
    /// order proves nothing, because every server appears.
    #[test]
    fn a_silent_name_still_leads_sometimes() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(1), TIMEOUT, now);
        health.record(ip(2), millis(10), now);
        let leads = (0..100)
            .filter(|turn| lead(&health, &zone, *turn) == "a.example.com.")
            .count();
        assert_eq!(leads, 10);
    }

    #[test]
    fn the_arrival_order_is_not_read() {
        let forward = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let backward = zone(&[("b.example.com", &[2]), ("a.example.com", &[1])]);
        let health = ServerHealth::default();
        for turn in 0..10 {
            assert_eq!(
                health.order(&forward, turn, Instant::now(), HOUR),
                health.order(&backward, turn, Instant::now(), HOUR)
            );
        }
        let now = Instant::now();
        health.record(ip(1), millis(30), now);
        health.record(ip(2), millis(10), now);
        for turn in 0..100 {
            assert_eq!(
                health.order(&forward, turn, Instant::now(), HOUR),
                health.order(&backward, turn, Instant::now(), HOUR)
            );
        }
    }

    /// A name with no address known costs a lookup, so it goes after every name that has one.
    #[test]
    fn a_name_without_an_address_goes_last() {
        let now = Instant::now();
        let ttl = Ttl::new(300).unwrap();
        let ns = ["a.example.net", "b.example.com"]
            .iter()
            .map(|server| Record::new(name("example.com"), Class::IN, ttl, RData::Ns(name(server))))
            .collect();
        let glue = RecordSet::new(vec![Record::new(
            name("b.example.com"),
            Class::IN,
            ttl,
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        )])
        .unwrap();
        let zone = Delegation::new(
            name("example.com"),
            Known::new(RecordSet::new(ns).unwrap(), now + HOUR, Source::Parent),
            vec![Known::new(glue, now + HOUR, Source::Additional)],
        )
        .unwrap();
        let order = ServerHealth::default().order(&zone, 0, Instant::now(), HOUR);
        assert_eq!(order[0].name.to_string(), "b.example.com.");
        assert_eq!(order[1].name.to_string(), "a.example.net.");
        assert!(order[1].addresses.is_empty());
    }

    fn names(order: &[Server<'_>]) -> Vec<String> {
        order.iter().map(|server| server.name.to_string()).collect()
    }

    #[test]
    fn a_lame_address_is_left_out_for_its_zone() {
        let zone = zone(&[("a.example.com", &[1, 2]), ("b.example.com", &[3])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        assert!(health.mark_lame(&name("example.com"), ip(1), now, HOUR));
        assert!(health.mark_lame(&name("example.com"), ip(3), now, HOUR));
        for turn in 0..10 {
            let order = health.order(&zone, turn, now, HOUR);
            assert_eq!(names(&order), ["a.example.com."]);
            assert_eq!(order[0].addresses, vec![ip(2)]);
        }
    }

    /// Lameness is not inherited. A server lame for a parent can serve a child.
    #[test]
    fn a_lame_mark_is_for_its_zone_alone() {
        let child = zone_at("sub.example.com", &[("a.sub.example.com", &[1])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.mark_lame(&name("example.com"), ip(1), now, HOUR);
        assert_eq!(health.order(&child, 0, now, HOUR)[0].addresses, vec![ip(1)]);
        assert!(!health.lame(&name("sub.example.com"), ip(1), now, HOUR));
    }

    /// Where every server is lame, every server is asked, in the ordinary order.
    #[test]
    fn every_address_lame_means_every_address_is_asked() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.mark_lame(&name("example.com"), ip(1), now, HOUR);
        health.mark_lame(&name("example.com"), ip(2), now, HOUR);
        let unmarked = ServerHealth::default();
        for turn in 0..10 {
            assert_eq!(
                health.order(&zone, turn, now, HOUR),
                unmarked.order(&zone, turn, now, HOUR)
            );
        }
    }

    #[test]
    fn a_lame_mark_expires() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.mark_lame(&name("example.com"), ip(1), now, HOUR);
        assert!(health.lame(&name("example.com"), ip(1), now, HOUR));
        let later = now + HOUR;
        assert!(!health.lame(&name("example.com"), ip(1), later, HOUR));
        assert_eq!(health.order(&zone, 0, later, HOUR).len(), 2);
        assert!(
            health.mark_lame(&name("example.com"), ip(1), later, HOUR),
            "a mark that ended is new again, so it is logged again"
        );
        assert!(!health.mark_lame(&name("example.com"), ip(1), later, HOUR));
    }

    #[test]
    fn the_lame_table_is_bounded() {
        let health = ServerHealth::default();
        let start = Instant::now();
        let most = u32::try_from(MOST_LAME).unwrap();
        let mut now = start;
        for index in 0..most * 3 {
            now = start + Duration::from_micros(u64::from(index));
            let address = IpAddr::V4(Ipv4Addr::from(index));
            health.mark_lame(&name("example.com"), address, now, HOUR);
            assert!(lock(&health.lame).len() <= MOST_LAME);
        }
        let last = IpAddr::V4(Ipv4Addr::from(most * 3 - 1));
        assert!(health.lame(&name("example.com"), last, now, HOUR));
        assert!(!health.lame(
            &name("example.com"),
            IpAddr::V4(Ipv4Addr::from(0)),
            now,
            HOUR
        ));
    }

    /// A shorter interval after a reload shortens the marks already held. Found by review.
    #[test]
    fn a_shorter_interval_shortens_the_marks_held() {
        let health = ServerHealth::default();
        let now = Instant::now();
        let day = Duration::from_secs(86_400);
        health.mark_lame(&name("example.com"), ip(1), now, day);
        let later = now + HOUR;
        assert!(health.lame(&name("example.com"), ip(1), later, day));
        assert!(!health.lame(
            &name("example.com"),
            ip(1),
            later,
            Duration::from_secs(1800)
        ));
    }

    /// Where every server with an address is lame and one without an address exists, the lame
    /// ones still come back, after it. A lookup that fails otherwise left the zone unreachable.
    /// Found by review.
    #[test]
    fn lame_servers_follow_a_server_without_an_address() {
        let now = Instant::now();
        let ttl = Ttl::new(300).unwrap();
        let ns = ["a.example.net", "b.example.com"]
            .iter()
            .map(|server| Record::new(name("example.com"), Class::IN, ttl, RData::Ns(name(server))))
            .collect();
        let glue = RecordSet::new(vec![Record::new(
            name("b.example.com"),
            Class::IN,
            ttl,
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        )])
        .unwrap();
        let zone = Delegation::new(
            name("example.com"),
            Known::new(RecordSet::new(ns).unwrap(), now + HOUR, Source::Parent),
            vec![Known::new(glue, now + HOUR, Source::Additional)],
        )
        .unwrap();
        let health = ServerHealth::default();
        health.mark_lame(&name("example.com"), ip(2), now, HOUR);
        let order = health.order(&zone, 0, now, HOUR);
        assert_eq!(names(&order), ["a.example.net.", "b.example.com."]);
    }

    #[test]
    fn the_table_is_bounded() {
        let health = ServerHealth::default();
        let now = Instant::now();
        let most = u32::try_from(MOST_ADDRESSES).unwrap();
        for index in 0..most * 3 {
            health.record(IpAddr::V4(Ipv4Addr::from(index)), millis(1), now);
            assert!(health.len() <= MOST_ADDRESSES);
        }
    }

    /// A full table forgets what went stale, and keeps what the walk still asks.
    #[test]
    fn a_full_table_forgets_the_stale_entries_first() {
        let health = ServerHealth::default();
        let start = Instant::now();
        let most = u32::try_from(MOST_ADDRESSES).unwrap();
        let fresh = start + STALE + millis(1);
        for index in 0..most {
            let when = match index % 2 {
                0 => start,
                _ => fresh,
            };
            health.record(IpAddr::V4(Ipv4Addr::from(index)), millis(1), when);
        }
        health.record(IpAddr::V4(Ipv4Addr::from(most)), millis(1), fresh);
        assert_eq!(health.len(), MOST_ADDRESSES / 2 + 1);
        assert!(health.latency(IpAddr::V4(Ipv4Addr::from(1))).is_some());
        assert!(health.latency(IpAddr::V4(Ipv4Addr::from(0))).is_none());
    }

    /// Where nothing is stale, the older half goes, and the newest entries stay.
    #[test]
    fn a_full_table_of_fresh_entries_keeps_the_newest() {
        let health = ServerHealth::default();
        let start = Instant::now();
        let most = u32::try_from(MOST_ADDRESSES).unwrap();
        for index in 0..=most {
            let when = start + Duration::from_micros(u64::from(index));
            health.record(IpAddr::V4(Ipv4Addr::from(index)), millis(1), when);
        }
        assert!(health.len() <= MOST_ADDRESSES / 2 + 1);
        assert!(health.latency(IpAddr::V4(Ipv4Addr::from(most))).is_some());
        assert!(
            health
                .latency(IpAddr::V4(Ipv4Addr::from(most - 1)))
                .is_some()
        );
        assert!(health.latency(IpAddr::V4(Ipv4Addr::from(0))).is_none());
    }
}
