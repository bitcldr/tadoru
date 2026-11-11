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

/// How many exchanges in a row an address can stay silent before the walk rests it. One
/// resolution sends one address at most three queries (RFC 9520 section 3.1), so this is up to
/// nine packets with nothing back.
const QUIET_LIMIT: u16 = 3;

/// How long a silent address rests. It is not asked at all while it rests, not even on an explore
/// turn, because that is still traffic at a machine that answers nothing (RFC 4697 sections 2.4.1
/// and 2.5.1). At the end of it the address is asked once.
const REST: Duration = Duration::from_secs(60);

/// How long a name server name whose lookup found nothing is left out of the explore turns. A
/// name that does not resolve is a mistake in a zone, like a lame delegation, and it waits for a
/// person as long.
const UNFOUND: Duration = Duration::from_secs(30 * 60);

/// The most lame servers the table holds, each for one zone. The names whose lookup failed have
/// the same bound.
///
/// A lame delegation is a mistake somebody has to fix, and a homelab meets a few dozen. A
/// namespace built to fill the table does fill it, and then the entries closest to their end go.
/// Forgetting one costs a query to a server that answers uselessly.
const MOST_LAME: usize = 4096;

/// Which address family the walk reaches a name server over (`09-outbound-network.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Family {
    /// Both. The order of this module sorts the measured addresses by speed, and the first query
    /// to a server with no measurement races its two families.
    #[default]
    Enabled,
    /// IPv4 alone, for a network with an IPv6 route and no IPv6 connectivity. Every IPv6 address
    /// of a name server is left out of the order.
    Disabled,
    /// Both, with IPv6 first where an address has no measurement.
    Preferred,
}

impl Family {
    /// Whether a query in this mode can go to `address`.
    pub(crate) fn reaches(self, address: IpAddr) -> bool {
        self != Self::Disabled || address.is_ipv4()
    }
}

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
    /// Until when each name server name whose lookup failed is left out of the explore turns.
    unfound: Mutex<HashMap<Name<'static>, Instant>>,
    /// Whether each address answered a query with an EDNS Client Subnet option with one of its own,
    /// and until when that is known (`08-ecs.md`).
    subnet: Mutex<HashMap<IpAddr, (bool, Instant)>>,
}

/// How long this server remembers whether a server supports the EDNS Client Subnet option. A day,
/// which is the period RFC 7871 section 12.1 suggests for probing again.
pub const SUBNET_MEMORY: Duration = Duration::from_secs(24 * 3600);

/// Why the lead of an order leads ([`ServerHealth::order_led`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Led {
    /// An address whose rest ended, asked once to see whether it answers again.
    Probe,
    /// A name with no sample, which leads so that it gets one.
    Unknown,
    /// The fastest name, as in 90 turns of a hundred.
    Fastest,
    /// A slower name, or one with no address known, in the 10 turns of a hundred that explore.
    Explore,
    /// Every address is lame or down, so the lame ones are asked anyway.
    Fallback,
}

/// Which server leads an order.
enum Lead {
    /// A server with an address, by its position among those.
    Named(usize),
    /// A server whose address needs a lookup, by its position among those.
    Unaddressed(usize),
}

/// What is known about one address.
#[derive(Debug, Clone, Copy)]
struct Reached {
    /// The smoothed round-trip time in microseconds. Never zero, because an entry exists only
    /// once a sample arrived.
    latency: u32,
    /// When the last sample arrived, which is what eviction reads.
    used: Instant,
    /// Exchanges in a row that got nothing back. A reply of any kind clears it.
    quiet: u16,
    /// Until when the address rests, after [`QUIET_LIMIT`] silent exchanges in a row.
    resting_until: Option<Instant>,
}

impl ServerHealth {
    /// Record that `address` replied, as a sample of `rtt`.
    ///
    /// A reply of any kind clears the silence count and ends a rest, because the machine is up.
    /// A useless reply still arrives with `rtt` at the timeout, so it sinks by the same arithmetic
    /// as a silent one.
    pub fn record(&self, address: IpAddr, rtt: Duration, now: Instant) {
        let mut held = self.lock();
        let reached = entry(&mut held, address, now);
        reached.latency = blend(reached.latency, micros(rtt), DEFAULT_ALPHA_PERCENT);
        reached.used = now;
        reached.quiet = 0;
        reached.resting_until = None;
    }

    /// Record that `address` sent nothing back, as a sample at `timeout`.
    ///
    /// A timeout is a sample at the timeout. That makes a silent server the slowest one rather
    /// than an unmeasured one, which RFC 4697 section 2.11.1 asks for. The third silent exchange
    /// in a row rests the address for a minute, and so does each one after it. Answers whether
    /// that started a rest, which is what the walk counts.
    pub fn record_silence(&self, address: IpAddr, timeout: Duration, now: Instant) -> bool {
        let mut held = self.lock();
        let reached = entry(&mut held, address, now);
        reached.latency = blend(reached.latency, micros(timeout), DEFAULT_ALPHA_PERCENT);
        reached.used = now;
        reached.quiet = reached.quiet.saturating_add(1);
        if reached.quiet < QUIET_LIMIT {
            return false;
        }
        let was = reached.resting_until.is_some_and(|until| until > now);
        reached.resting_until = Some(now + REST);
        !was
    }

    /// Record that an exchange with `address` failed on a socket error, as a sample at `timeout`.
    ///
    /// The count of silences stays where it is. A socket error can be this machine's own, such as
    /// a bind that failed or a link that is down, and a forged ICMP message can raise one. So it
    /// sinks the address and never rests it. Review found the first version counting it as a
    /// silence.
    pub fn record_failure(&self, address: IpAddr, timeout: Duration, now: Instant) {
        let mut held = self.lock();
        let reached = entry(&mut held, address, now);
        reached.latency = blend(reached.latency, micros(timeout), DEFAULT_ALPHA_PERCENT);
        reached.used = now;
    }

    /// Whether `address` is down: silent three times in a row, with no reply since. It stays down
    /// past the end of its rest, until a probe gets a reply.
    pub fn down(&self, address: IpAddr) -> bool {
        self.lock().get(&address).is_some_and(Reached::down)
    }

    /// Whether `address` rests at `now`, after too many silent exchanges in a row.
    pub fn resting(&self, address: IpAddr, now: Instant) -> bool {
        self.lock()
            .get(&address)
            .is_some_and(|reached| reached.rests(now))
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
    ///
    /// An address that rests is left out too. At the end of its minute it is asked once, first,
    /// which is the probe. One probe per zone per call, the address whose rest ended first, and
    /// the call claims it for another minute. So concurrent resolutions do not all send it, and a
    /// zone whose servers are all down gets one query a minute. Review found the first version
    /// asking a resting address at once where every address rested, and leaving a recovered one
    /// to wait for an explore turn.
    pub fn order<'d>(
        &self,
        zone: &'d Delegation,
        turn: u64,
        now: Instant,
        interval: Duration,
    ) -> Vec<Server<'d>> {
        self.order_in(zone, turn, now, interval, Family::Enabled)
    }

    /// The same, reaching the servers over `family`. `Disabled` leaves out every IPv6 address, and
    /// a server inside the zone with no other address with it. `Preferred` puts an IPv6 address with no sample
    /// before an IPv4 one with none, inside each name.
    pub fn order_in<'d>(
        &self,
        zone: &'d Delegation,
        turn: u64,
        now: Instant,
        interval: Duration,
        family: Family,
    ) -> Vec<Server<'d>> {
        self.order_led(zone, turn, now, interval, family).0
    }

    /// [`ServerHealth::order_in`], with why its lead leads, from the same reading of the table and
    /// of `turn`. The group of the walk sends a turn of exploration alone, so the explored server
    /// gets a sample (`11-console-parity/05-resolver-and-forwarders.md`, decision 455). A second
    /// call for the reason could read another turn.
    pub(crate) fn order_led<'d>(
        &self,
        zone: &'d Delegation,
        turn: u64,
        now: Instant,
        interval: Duration,
        family: Family,
    ) -> (Vec<Server<'d>>, Led) {
        let mut servers = servers_of(zone);
        // A server outside the zone that had IPv6 glue alone stays, with no address, so the walk
        // looks up its IPv4 one. Sibling glue made that case, and dropping the server lost an
        // address a lookup finds. Found by review. A server inside the zone has nowhere else to
        // get an address, so it goes.
        if family == Family::Disabled {
            let apex = zone.apex();
            servers.retain_mut(|server| {
                let had = !server.addresses.is_empty();
                server.addresses.retain(IpAddr::is_ipv4);
                !had || !server.addresses.is_empty() || !server.name.is_subdomain_of(apex)
            });
        }
        // The arrival order is the sender's choice, so the names are sorted before anything is
        // chosen. Two copies of one NS set in two orders then give the same answer.
        servers.sort_by_cached_key(|server| server.name.to_string().to_ascii_lowercase());
        let (mut named, mut unaddressed): (Vec<_>, Vec<_>) = servers
            .into_iter()
            .partition(|server| !server.addresses.is_empty());
        let not_lame = self.without_lame(zone.apex(), &named, now, interval);
        let probe = self.probe(&not_lame, now);
        let awake = self.without_down(&not_lame);
        // Asked after the servers with no address known, which are not known to be lame.
        let mut last = Vec::new();
        let fallback = awake.is_empty() && probe.is_none() && !named.is_empty();
        match fallback {
            // Every address is lame or down. The lame ones are up, so they are asked anyway
            // (RFC 4697 section 2.2.1). Where every one is down and none is due a probe, the zone
            // gets no query until one is.
            true => {
                let lame = self.without_down(&named);
                if !lame.is_empty() {
                    counter!(ALL_LAME).increment(1);
                }
                match unaddressed.is_empty() {
                    true => named = lame,
                    false => {
                        named = Vec::new();
                        last = lame;
                    }
                }
            }
            false => named = awake,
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
        // Within one family, `None` sorts before `Some`, so an address with no sample goes first.
        // Across families, a family with a sample goes before a family with none, because a number
        // beats no number (`09-outbound-network.md`). The other family is then asked where the
        // measured one fails or is slow enough to hedge. Found by review. The sort is stable, so
        // two addresses that tie keep the order `servers_of` gave, which is IPv4 first, and
        // `Preferred` puts IPv6 first among those.
        for server in &mut named {
            let sampled = |four: bool| {
                server
                    .addresses
                    .iter()
                    .any(|address| address.is_ipv4() == four && latency(address).is_some())
            };
            let (four, six) = (sampled(true), sampled(false));
            let behind = move |address: &IpAddr| match address.is_ipv4() {
                true => !four && six,
                false => !six && four,
            };
            let preferred = family == Family::Preferred;
            server.addresses.sort_by_key(|address| {
                (
                    behind(address),
                    latency(address),
                    preferred && address.is_ipv4(),
                )
            });
        }
        let best = |server: &Server<'_>| server.addresses.iter().filter_map(latency).min();

        let unmeasured: Vec<usize> = (0..named.len())
            .filter(|index| best(&named[*index]).is_none())
            .collect();
        // A name with no address known takes part in the explore turns, where its last lookup
        // did not fail a moment ago. It otherwise went last, and a zone whose other servers
        // answered never measured it. Found by review.
        let explorable: Vec<usize> = {
            let unfound = lock(&self.unfound);
            (0..unaddressed.len())
                .filter(|index| {
                    !unfound
                        .get(unaddressed[*index].name)
                        .is_some_and(|until| *until > now)
                })
                .collect()
        };
        let mut led = Led::Unknown;
        let lead = match unmeasured.is_empty() {
            false => unmeasured
                .get(nth(turn, unmeasured.len()))
                .copied()
                .map(Lead::Named),
            true => {
                let fastest = (0..named.len()).min_by_key(|index| best(&named[*index]));
                let percent = u32::try_from(turn % 100).unwrap_or(0);
                match fastest {
                    // The position inside the explore window, so the ten turns spread over the
                    // slower names, as `UpstreamHealth` spreads them.
                    Some(fastest)
                        if percent >= FASTEST_PERCENT
                            && (named.len() > 1 || !explorable.is_empty()) =>
                    {
                        // Each block of a hundred turns starts the ten where the last one
                        // stopped, so a zone with more than ten slower servers still reaches
                        // every one. The first version started each block at the same place,
                        // and the eleventh server never led. Found by review.
                        led = Led::Explore;
                        let explore = (turn / 100)
                            .saturating_mul(u64::from(100 - FASTEST_PERCENT))
                            .saturating_add(u64::from(percent - FASTEST_PERCENT));
                        let slower = named.len() - 1;
                        let pick = nth(explore, slower + explorable.len());
                        match pick.checked_sub(slower) {
                            Some(at) => explorable.get(at).copied().map(Lead::Unaddressed),
                            None => (0..named.len())
                                .filter(|index| *index != fastest)
                                .nth(pick)
                                .map(Lead::Named),
                        }
                    }
                    fastest => {
                        led = Led::Fastest;
                        fastest.map(Lead::Named)
                    }
                }
            }
        };
        let led = match (probe.is_some(), fallback) {
            (true, _) => Led::Probe,
            (false, true) => Led::Fallback,
            (false, false) => led,
        };

        let mut ordered = Vec::with_capacity(named.len() + unaddressed.len() + 1);
        ordered.extend(probe);
        match lead {
            Some(Lead::Named(lead)) => ordered.push(named.remove(lead)),
            Some(Lead::Unaddressed(lead)) => ordered.push(unaddressed.remove(lead)),
            None => {}
        }
        named.sort_by_key(|server| best(server));
        ordered.extend(named);
        ordered.extend(unaddressed);
        ordered.extend(last);
        (ordered, led)
    }

    /// Record that a lookup of the name server `name` found no address. The name is left out of
    /// the explore turns for [`UNFOUND`], because each such turn costs a walk of its own. It is
    /// still asked where every other server failed, because it is then the only way in.
    ///
    /// A full table drops every mark that ended, and where none did, the half closest to its end.
    /// The first version dropped any one mark, which could be one made a moment ago. Found by
    /// review.
    pub fn mark_unfound(&self, name: &Name<'_>, now: Instant) {
        let mut unfound = lock(&self.unfound);
        let name = name.clone().into_owned();
        if unfound.len() >= MOST_LAME && !unfound.contains_key(&name) {
            unfound.retain(|_, until| *until > now);
            if unfound.len() >= MOST_LAME {
                let mut ends: Vec<(Instant, Name<'static>)> = unfound
                    .iter()
                    .map(|(name, until)| (*until, name.clone()))
                    .collect();
                let middle = ends.len() / 2;
                ends.select_nth_unstable_by_key(middle, |(until, _)| *until);
                for (_, name) in &ends[..middle] {
                    unfound.remove(name);
                }
            }
        }
        unfound.insert(name, now + UNFOUND);
    }

    /// Whether `address` is known not to support the EDNS Client Subnet option at `now`. An address
    /// with no record is not, so the next query to it is the probe (RFC 7871 section 12.1).
    pub fn subnet_unsupported(&self, address: IpAddr, now: Instant) -> bool {
        lock(&self.subnet)
            .get(&address)
            .is_some_and(|(supported, until)| !supported && *until > now)
    }

    /// Record whether `address` answered the option with one of its own, for a day. Answers
    /// whether this marked it as not supporting the option where it was not marked so already.
    pub fn mark_subnet(&self, address: IpAddr, supported: bool, now: Instant) -> bool {
        let mut known = lock(&self.subnet);
        if known.len() >= MOST_ADDRESSES && !known.contains_key(&address) {
            known.retain(|_, (_, until)| *until > now);
            if known.len() >= MOST_ADDRESSES {
                // Every record is live. Forgetting one costs one probe, so any one goes.
                if let Some(any) = known.keys().next().copied() {
                    known.remove(&any);
                }
            }
        }
        let was = known
            .get(&address)
            .is_some_and(|(held, until)| !held && *until > now);
        known.insert(address, (supported, now + SUBNET_MEMORY));
        !supported && !was
    }

    /// Whether the last lookup of the name server `name` found nothing, and its mark lives at `now`.
    #[cfg(test)]
    pub(crate) fn unfound(&self, name: &Name<'_>, now: Instant) -> bool {
        let name = name.clone().into_owned();
        lock(&self.unfound)
            .get(&name)
            .is_some_and(|until| *until > now)
    }

    /// Record that a lookup of the name server `name` found an address, which ends its mark.
    pub fn mark_found(&self, name: &Name<'_>) {
        let name = name.clone().into_owned();
        lock(&self.unfound).remove(&name);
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

    /// `named` with every address that is down taken out, and every server left with none. An
    /// address is down from its third silence in a row until a reply, whether its rest ended or
    /// not. Only [`Self::probe`] asks one.
    fn without_down<'d>(&self, named: &[Server<'d>]) -> Vec<Server<'d>> {
        let held = self.lock();
        named
            .iter()
            .filter_map(|server| {
                let addresses: Vec<IpAddr> = server
                    .addresses
                    .iter()
                    .copied()
                    .filter(|address| !held.get(address).is_some_and(Reached::down))
                    .collect();
                (!addresses.is_empty()).then_some(Server {
                    name: server.name,
                    addresses,
                })
            })
            .collect()
    }

    /// The address of `named` due a probe at `now`: down, with its rest over, and the one whose
    /// rest ended first. It is claimed for another minute, so the next call does not hand it out
    /// again. A reply ends the claim, and a silence renews it.
    fn probe<'d>(&self, named: &[Server<'d>], now: Instant) -> Option<Server<'d>> {
        let mut held = self.lock();
        let (name, address) = named
            .iter()
            .flat_map(|server| {
                server
                    .addresses
                    .iter()
                    .map(move |address| (server.name, *address))
            })
            .filter(|(_, address)| {
                held.get(address)
                    .is_some_and(|reached| reached.down() && !reached.rests(now))
            })
            .min_by_key(|(_, address)| {
                held.get(address).and_then(|reached| reached.resting_until)
            })?;
        if let Some(reached) = held.get_mut(&address) {
            reached.resting_until = Some(now + REST);
        }
        Some(Server {
            name,
            addresses: vec![address],
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, Reached>> {
        lock(&self.held)
    }
}

impl Reached {
    fn rests(&self, now: Instant) -> bool {
        self.resting_until.is_some_and(|until| until > now)
    }

    /// Silent too many times in a row, with no reply since.
    fn down(&self) -> bool {
        self.quiet >= QUIET_LIMIT
    }
}

/// The entry for `address`, made where there is none, with room made for it where the table is
/// full.
fn entry(held: &mut HashMap<IpAddr, Reached>, address: IpAddr, now: Instant) -> &mut Reached {
    if held.len() >= MOST_ADDRESSES && !held.contains_key(&address) {
        evict(held, now);
    }
    held.entry(address).or_insert(Reached {
        latency: 0,
        used: now,
        quiet: 0,
        resting_until: None,
    })
}

/// A duration as the microseconds the table holds, at least one.
fn micros(duration: Duration) -> u32 {
    u32::try_from(duration.as_micros())
        .unwrap_or(u32::MAX)
        .max(1)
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
    use dns_proto::{Class, RData, Record, Ttl};
    use std::net::Ipv4Addr;
    use tadoru_core::RecordSet;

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

    fn silence(health: &ServerHealth, address: IpAddr, times: usize, now: Instant) -> bool {
        (0..times)
            .map(|_| health.record_silence(address, TIMEOUT, now))
            .last()
            .unwrap_or(false)
    }

    /// Three silent exchanges in a row rest an address, and the order leaves it out, even on the
    /// explore turns.
    #[test]
    fn three_silences_rest_an_address() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(2), millis(10), now);
        assert!(!silence(&health, ip(1), 2, now));
        assert!(!health.resting(ip(1), now));
        assert!(
            health.record_silence(ip(1), TIMEOUT, now),
            "the third starts a rest"
        );
        assert!(health.resting(ip(1), now));
        for turn in 0..100 {
            assert_eq!(
                names(&health.order(&zone, turn, now, HOUR)),
                ["b.example.com."]
            );
        }
    }

    /// A reply of any kind clears the count, so only silences in a row add up.
    #[test]
    fn a_reply_clears_the_silence_count() {
        let health = ServerHealth::default();
        let now = Instant::now();
        silence(&health, ip(1), 2, now);
        health.record(ip(1), TIMEOUT, now);
        silence(&health, ip(1), 2, now);
        assert!(!health.resting(ip(1), now));
    }

    /// At the end of the minute the address is asked again. Another silence rests it for another
    /// minute at once, and a reply ends the rest.
    #[test]
    fn one_probe_ends_a_rest() {
        let health = ServerHealth::default();
        let now = Instant::now();
        silence(&health, ip(1), 3, now);
        let later = now + REST;
        assert!(!health.resting(ip(1), later));
        assert!(health.record_silence(ip(1), TIMEOUT, later), "a new minute");
        assert!(health.resting(ip(1), later));
        health.record(ip(1), millis(10), later);
        assert!(!health.resting(ip(1), later));
    }

    /// Where every address rests, the zone gets no query until a rest ends. Then one address is
    /// asked, the one whose rest ended first, and the next call does not hand it out again.
    #[test]
    fn every_address_resting_costs_one_probe_a_minute() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2, 3])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        silence(&health, ip(2), 3, now);
        silence(&health, ip(1), 3, now + millis(1));
        silence(&health, ip(3), 3, now + millis(2));
        assert!(health.order(&zone, 0, now + millis(3), HOUR).is_empty());
        let due = now + REST + millis(5);
        let order = health.order(&zone, 1, due, HOUR);
        assert_eq!(names(&order), ["b.example.com."]);
        assert_eq!(order[0].addresses, vec![ip(2)]);
        let next = health.order(&zone, 2, due, HOUR);
        assert_eq!(
            next.len(),
            1,
            "one probe per call, and the first is claimed"
        );
        assert_eq!(next[0].addresses, vec![ip(1)]);
    }

    /// A recovered server is noticed at the end of its minute, even beside a live one. The probe
    /// leads, and the live server follows it. Found by review.
    #[test]
    fn the_probe_leads_beside_a_live_server() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(2), millis(10), now);
        silence(&health, ip(1), 3, now);
        let due = now + REST;
        let order = health.order(&zone, 0, due, HOUR);
        assert_eq!(names(&order), ["a.example.com.", "b.example.com."]);
        let again = health.order(&zone, 1, due, HOUR);
        assert_eq!(names(&again), ["b.example.com."]);
        health.record(ip(1), millis(5), due);
        assert!(!health.down(ip(1)));
    }

    /// A lame server is up, so it is asked while every other address rests. A lame address is
    /// never the probe.
    #[test]
    fn a_lame_server_is_asked_while_the_others_rest() {
        let zone = zone(&[("a.example.com", &[1]), ("b.example.com", &[2])]);
        let health = ServerHealth::default();
        let now = Instant::now();
        health.mark_lame(&name("example.com"), ip(1), now, HOUR);
        silence(&health, ip(2), 3, now);
        assert_eq!(
            names(&health.order(&zone, 0, now + millis(1), HOUR)),
            ["a.example.com."]
        );
        let due = now + REST;
        assert_eq!(
            names(&health.order(&zone, 1, due, HOUR)),
            ["b.example.com."]
        );
    }

    /// A socket error sinks an address and never rests it, because it can be this machine's own.
    /// Found by review.
    #[test]
    fn a_socket_error_never_rests_an_address() {
        let health = ServerHealth::default();
        let now = Instant::now();
        for _ in 0..10 {
            health.record_failure(ip(1), TIMEOUT, now);
        }
        assert!(!health.down(ip(1)));
        assert_eq!(health.latency(ip(1)), Some(TIMEOUT));
    }

    /// A delegation of `example.com` to `b.example.com` with glue at `ip(2)` and to
    /// `a.example.net`, which has no address known.
    fn half_known() -> Delegation {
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
        Delegation::new(
            name("example.com"),
            Known::new(RecordSet::new(ns).unwrap(), now + HOUR, Source::Parent),
            vec![Known::new(glue, now + HOUR, Source::Additional)],
        )
        .unwrap()
    }

    /// A name with no address known leads the explore turns like any slower name, so a zone
    /// whose other server answers still measures it. Found by review.
    #[test]
    fn a_name_without_an_address_takes_the_explore_turns() {
        let zone = half_known();
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(2), millis(10), now);
        let leads = (0..100)
            .filter(|turn| lead(&health, &zone, *turn) == "a.example.net.")
            .count();
        assert_eq!(leads, 10);
    }

    /// A name whose lookup found nothing is left out of the explore turns for a while, because
    /// each turn costs a walk. It is still in the order, last.
    #[test]
    fn a_name_whose_lookup_failed_takes_no_explore_turn() {
        let zone = half_known();
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(2), millis(10), now);
        health.mark_unfound(&name("a.example.net"), now);
        for turn in 0..100 {
            assert_eq!(
                names(&health.order(&zone, turn, now, HOUR)),
                ["b.example.com.", "a.example.net."]
            );
        }
        let later = now + UNFOUND;
        assert_eq!(lead(&health, &zone, 95), "b.example.com.");
        assert_eq!(
            names(&health.order(&zone, 95, later, HOUR))[0],
            "a.example.net.",
            "the cooldown ends"
        );
    }

    /// A zone with more than ten slower servers still gives each one a turn, because each block
    /// of a hundred starts its explore turns where the last block stopped. Found by review.
    #[test]
    fn every_slower_server_leads_in_time() {
        let names: Vec<String> = (1..=12).map(|n| format!("ns{n:02}.example.com")).collect();
        let servers: Vec<(&str, Vec<u8>)> = names
            .iter()
            .zip(1u8..)
            .map(|(name, last)| (name.as_str(), vec![last]))
            .collect();
        let borrowed: Vec<(&str, &[u8])> = servers
            .iter()
            .map(|(name, lasts)| (*name, lasts.as_slice()))
            .collect();
        let zone = zone(&borrowed);
        let health = ServerHealth::default();
        let now = Instant::now();
        for last in 1u8..=12 {
            health.record(ip(last), millis(u64::from(last)), now);
        }
        let led: std::collections::HashSet<String> =
            (0..200).map(|turn| lead(&health, &zone, turn)).collect();
        assert_eq!(led.len(), 12, "{led:?}");
    }

    /// A lookup that found an address ends the mark at once.
    #[test]
    fn a_found_name_takes_explore_turns_again() {
        let zone = half_known();
        let health = ServerHealth::default();
        let now = Instant::now();
        health.record(ip(2), millis(10), now);
        health.mark_unfound(&name("a.example.net"), now);
        health.mark_found(&name("A.Example.Net"));
        assert_eq!(lead(&health, &zone, 95), "a.example.net.");
    }

    /// A delegation of `example.com` to one server with an IPv4 and an IPv6 address, and to one
    /// with an IPv6 address alone.
    fn dual() -> Delegation {
        let now = Instant::now();
        let ttl = Ttl::new(300).unwrap();
        let ns = ["a.example.com", "b.example.com"]
            .iter()
            .map(|server| Record::new(name("example.com"), Class::IN, ttl, RData::Ns(name(server))))
            .collect();
        let record = |owner: &str, rdata| Record::new(name(owner), Class::IN, ttl, rdata);
        let known = |records| {
            Known::new(
                RecordSet::new(records).unwrap(),
                now + HOUR,
                Source::Additional,
            )
        };
        Delegation::new(
            name("example.com"),
            Known::new(RecordSet::new(ns).unwrap(), now + HOUR, Source::Parent),
            vec![
                known(vec![record(
                    "a.example.com",
                    RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                )]),
                known(vec![record(
                    "a.example.com",
                    RData::Aaaa("2001:db8::1".parse().unwrap()),
                )]),
                known(vec![record(
                    "b.example.com",
                    RData::Aaaa("2001:db8::2".parse().unwrap()),
                )]),
            ],
        )
        .unwrap()
    }

    /// `Disabled` leaves out every IPv6 address, and a server that had nothing else.
    #[test]
    fn disabled_leaves_ipv6_out() {
        let health = ServerHealth::default();
        let zone = dual();
        let order = health.order_in(&zone, 0, Instant::now(), HOUR, Family::Disabled);
        assert_eq!(names(&order), ["a.example.com."]);
        assert_eq!(order[0].addresses, vec![ip(1)]);
    }

    /// `Disabled` keeps a server outside the zone whose glue was IPv6 alone, with no address, so the
    /// walk looks up its IPv4 one. Found by review.
    #[test]
    fn disabled_keeps_an_outside_server_to_look_up() {
        let now = Instant::now();
        let ttl = Ttl::new(300).unwrap();
        let ns = vec![Record::new(
            name("example.com"),
            Class::IN,
            ttl,
            RData::Ns(name("ns.provider.com")),
        )];
        let zone = Delegation::new(
            name("example.com"),
            Known::new(RecordSet::new(ns).unwrap(), now + HOUR, Source::Parent),
            vec![Known::new(
                RecordSet::new(vec![Record::new(
                    name("ns.provider.com"),
                    Class::IN,
                    ttl,
                    RData::Aaaa("2001:db8::53".parse().unwrap()),
                )])
                .unwrap(),
                now + HOUR,
                Source::Additional,
            )],
        )
        .unwrap();
        let order = ServerHealth::default().order_in(&zone, 0, now, HOUR, Family::Disabled);
        assert_eq!(names(&order), ["ns.provider.com."]);
        assert!(order[0].addresses.is_empty());
    }

    /// `Preferred` asks an unmeasured IPv6 address first, and a measured address keeps its place.
    #[test]
    fn preferred_asks_ipv6_first_where_nothing_is_measured() {
        let health = ServerHealth::default();
        let zone = dual();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let order = health.order_in(&zone, 0, Instant::now(), HOUR, Family::Preferred);
        let a = order
            .iter()
            .find(|server| server.name.to_string() == "a.example.com.")
            .unwrap();
        assert_eq!(a.addresses, vec![v6, ip(1)]);
        let enabled = health.order_in(&zone, 0, Instant::now(), HOUR, Family::Enabled);
        let a = enabled
            .iter()
            .find(|server| server.name.to_string() == "a.example.com.")
            .unwrap();
        assert_eq!(
            a.addresses,
            vec![ip(1), v6],
            "enabled keeps IPv4 first between equals"
        );
        health.record(ip(1), millis(5), Instant::now());
        health.record(v6, millis(50), Instant::now());
        let measured = health.order_in(&zone, 0, Instant::now(), HOUR, Family::Preferred);
        let a = measured
            .iter()
            .find(|server| server.name.to_string() == "a.example.com.")
            .unwrap();
        assert_eq!(a.addresses, vec![ip(1), v6], "a number beats no number");
    }

    /// A server measured in one family and not the other asks the measured one first, in every
    /// mode that asks both. Found by review.
    #[test]
    fn a_measured_family_goes_before_an_unmeasured_one() {
        let zone = dual();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        for family in [Family::Enabled, Family::Preferred] {
            let health = ServerHealth::default();
            health.record(ip(1), millis(50), Instant::now());
            let order = health.order_in(&zone, 0, Instant::now(), HOUR, family);
            let a = order
                .iter()
                .find(|server| server.name.to_string() == "a.example.com.")
                .unwrap();
            assert_eq!(a.addresses, vec![ip(1), v6], "{family:?}");
            let health = ServerHealth::default();
            health.record(v6, millis(50), Instant::now());
            let order = health.order_in(&zone, 0, Instant::now(), HOUR, family);
            let a = order
                .iter()
                .find(|server| server.name.to_string() == "a.example.com.")
                .unwrap();
            assert_eq!(a.addresses, vec![v6, ip(1)], "{family:?}");
        }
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
