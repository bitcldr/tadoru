//! The limits of a zone transfer (`docs/12-zone-replication/02-axfr.md`, ADR-190 point 8,
//! ADR-306).
//!
//! The counts live in `DnsService`, beside the rate table, and not in the policy, so a revision
//! resets none of them. One lock holds them all: a transfer is admitted a few times a minute for
//! each client, and the lock is held for a map read, or for the one `Zone::footprint` of a version
//! that no transfer holds yet.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The window of the starts.
const MINUTE: Duration = Duration::from_secs(60);

/// The window of the octets.
const HOUR: Duration = Duration::from_secs(3600);

/// The largest message of a transfer, which what is left of the octets of an hour must hold for a
/// transfer to start: the two-octet length in front of a message over TCP.
const MESSAGE_OCTETS: u64 = u16::MAX as u64;

/// The limits of a transfer, the constants of the table of `02-axfr.md` by default. A value
/// rather than constants alone, so a test reaches a limit without a gibibyte of messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TransferLimits {
    /// Transfers at once on the server.
    pub(crate) transfers: usize,
    /// Transfers at once for one address, and for one prefix.
    pub(crate) per_client: usize,
    /// Starts a minute for one address.
    pub(crate) starts: u32,
    /// Starts a minute for one prefix.
    pub(crate) prefix_starts: u32,
    /// Octets of transfer messages an hour for one address.
    pub(crate) octets: u64,
    /// Versions of one zone that transfers hold, the live one included where one holds it: each
    /// is retained once the live set moves past it.
    pub(crate) versions: usize,
    /// The footprints of every version that transfers hold, live or not.
    pub(crate) budget: usize,
    /// Keys of the table of counts, addresses and prefixes together (ADR-306).
    pub(crate) keys: usize,
}

impl Default for TransferLimits {
    fn default() -> Self {
        Self {
            transfers: 10,
            per_client: 2,
            starts: 6,
            prefix_starts: 12,
            octets: 1 << 30,
            versions: 2,
            budget: 256 << 20,
            keys: 4096,
        }
    }
}

/// The limit that refused a transfer, the label of its log line and its counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Limit {
    Starts,
    Places,
    Octets,
    Versions,
    Budget,
    /// The table of counts was full, so the address or the prefix of the client has no count
    /// (ADR-306).
    Keys,
}

impl Limit {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Starts => "starts",
            Self::Places => "places",
            Self::Octets => "octets",
            Self::Versions => "versions",
            Self::Budget => "budget",
            Self::Keys => "keys",
        }
    }
}

/// What a client is counted by. Tagged, so an address that is the first address of its own prefix,
/// such as `192.0.2.0`, keeps a count apart from its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Address(IpAddr),
    Prefix(IpAddr),
}

impl Key {
    /// The two keys of `client`: its address, and its prefix by [`crate::rate::prefix_of`], a `/24`
    /// of IPv4 or a `/56` of IPv6. The grouping of the policy groups the clients of the rate table, not the
    /// peers of a transfer, so it does not change this.
    fn of(client: IpAddr) -> [Self; 2] {
        [
            Self::Address(client),
            Self::Prefix(crate::rate::prefix_of(client)),
        ]
    }
}

/// The counts of one key.
#[derive(Debug, Clone, Copy)]
struct Count {
    /// Starts in the window that began at `minute`.
    starts: u32,
    minute: Instant,
    /// Octets in the window that began at `hour`. An address key alone counts them.
    octets: u64,
    hour: Instant,
    /// Transfers that run now.
    places: usize,
}

impl Count {
    fn fresh(now: Instant) -> Self {
        Self {
            starts: 0,
            minute: now,
            octets: 0,
            hour: now,
            places: 0,
        }
    }

    /// Start a new window where the old one ended.
    fn roll(&mut self, now: Instant) {
        if now.saturating_duration_since(self.minute) >= MINUTE {
            self.starts = 0;
            self.minute = now;
        }
        if now.saturating_duration_since(self.hour) >= HOUR {
            self.octets = 0;
            self.hour = now;
        }
    }

    /// Whether the table may drop this count: no transfer runs, its minute is over, and its hour
    /// holds no octets.
    fn idle(&self, now: Instant) -> bool {
        let over =
            |since: Instant, window: Duration| now.saturating_duration_since(since) >= window;
        self.places == 0 && over(self.minute, MINUTE) && (self.octets == 0 || over(self.hour, HOUR))
    }
}

/// One version of a zone that transfers hold.
#[derive(Debug)]
struct HeldVersion {
    zone: Arc<zone::Zone>,
    /// Its `Zone::footprint`, measured once, as its first transfer is admitted.
    footprint: usize,
    holders: usize,
}

#[derive(Debug, Default)]
struct State {
    counts: HashMap<Key, Count>,
    /// Transfers that run now on the server.
    running: usize,
    versions: Vec<HeldVersion>,
    /// The footprints of the runs of differences that incremental transfers hold, which share
    /// the budget with the versions (`03-ixfr.md`, "The decision in the pipeline").
    runs: usize,
}

impl State {
    /// What the budget holds now: every version held, and every run.
    fn reserved(&self) -> usize {
        let versions = self.versions.iter().map(|version| version.footprint);
        versions.fold(self.runs, usize::saturating_add)
    }
}

/// The counts of every transfer of a service.
#[derive(Debug)]
pub(crate) struct Transfers {
    limits: TransferLimits,
    state: Mutex<State>,
    /// How many times a version was measured, which the test of the order of the checks reads.
    measured: AtomicU64,
}

impl Default for Transfers {
    fn default() -> Self {
        Self::new(TransferLimits::default())
    }
}

/// The places of one admitted transfer, and what it holds against the budget, given back when it
/// drops.
#[derive(Debug)]
pub(crate) struct Held {
    transfers: Arc<Transfers>,
    client: IpAddr,
    retained: Retained,
}

/// What one transfer holds against the versions and the budget.
#[derive(Debug)]
enum Retained {
    /// A place alone, which no version and no run fills yet ([`Transfers::place`]).
    Place,
    /// A version of a zone, which counts against the versions of its zone and the budget.
    Version(Arc<zone::Zone>),
    /// The footprint of a run of differences, which counts against the budget alone. An
    /// incremental transfer holds no version of its zone (ADR-195 point 9).
    Run(usize),
}

impl Transfers {
    pub(crate) fn new(limits: TransferLimits) -> Self {
        Self {
            limits,
            state: Mutex::default(),
            measured: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many times `Zone::footprint` ran.
    #[cfg(test)]
    pub(crate) fn measured(&self) -> u64 {
        self.measured.load(Ordering::Relaxed)
    }

    /// Record one start of `client` at `now`: every AXFR and IXFR query on plain TCP, a FORMERR and
    /// a refusal included. The two keys of the client are made together or not at all, so a start
    /// that the full table has no room for counts against neither (R-AP-001), and
    /// [`Transfers::starts_within`] then refuses its client.
    pub(crate) fn start(&self, client: IpAddr, now: Instant) {
        let mut state = self.lock();
        let keys = Key::of(client);
        if !self.room_for(&mut state, &keys, now) {
            return;
        }
        for key in keys {
            let count = state.counts.entry(key).or_insert_with(|| Count::fresh(now));
            count.roll(now);
            count.starts = count.starts.saturating_add(1);
        }
    }

    /// Whether the table has room for each of `keys` that it has no count for, all of them at
    /// once. A table without that room first drops every idle count.
    fn room_for(&self, state: &mut State, keys: &[Key], now: Instant) -> bool {
        let fits = |state: &State| {
            let missing = keys
                .iter()
                .filter(|key| !state.counts.contains_key(key))
                .count();
            state.counts.len().saturating_add(missing) <= self.limits.keys
        };
        if fits(state) {
            return true;
        }
        Self::drop_idle(state, now);
        fits(state)
    }

    /// Drop every idle count. A prefix holds no octets, so it stays while any address under it
    /// is not idle: a client the table counts never loses the prefix half of its count (R-APA-002).
    fn drop_idle(state: &mut State, now: Instant) {
        let busy: HashSet<IpAddr> = state
            .counts
            .iter()
            .filter_map(|(key, count)| match key {
                Key::Address(address) if !count.idle(now) => Some(crate::rate::prefix_of(*address)),
                _ => None,
            })
            .collect();
        state.counts.retain(|key, count| {
            !count.idle(now) || matches!(key, Key::Prefix(prefix) if busy.contains(prefix))
        });
    }

    /// The transfers that run now for the address of `client`, and for its prefix: the places that
    /// [`Transfers::place`] took, whatever each holds now, a version, a run or nothing yet. They
    /// are the counts that the limit of the places reads.
    pub(crate) fn places_of(&self, client: IpAddr) -> super::TransferPlaces {
        let state = self.lock();
        let [address, prefix] =
            Key::of(client).map(|key| state.counts.get(&key).map_or(0, |count| count.places));
        super::TransferPlaces { address, prefix }
    }

    /// Whether `client` stays inside its starts at `now`: the starts of the minute, this one
    /// included, of its address and of its prefix. A key with no count is refused (ADR-306).
    pub(crate) fn starts_within(&self, client: IpAddr, now: Instant) -> Result<(), Limit> {
        let mut state = self.lock();
        let limits = [self.limits.starts, self.limits.prefix_starts];
        for (key, limit) in Key::of(client).into_iter().zip(limits) {
            let count = state.counts.get_mut(&key).ok_or(Limit::Keys)?;
            count.roll(now);
            if count.starts > limit {
                return Err(Limit::Starts);
            }
        }
        Ok(())
    }

    /// Admit one transfer of `zone` for `client` at `now`: its place ([`Transfers::place`]),
    /// then its version ([`Held::with_version`]). The checks run cheapest first, and
    /// `Zone::footprint` last of all, only for a version that no transfer holds (review AZ-008):
    ///
    /// 1. The places: 10 on the server, 2 for the address and 2 for the prefix.
    /// 2. The octets of the hour of the address: what is left holds one message of 65,535 octets.
    /// 3. `Arc::ptr_eq` against the versions held: a version that a transfer holds is shared.
    /// 4. A new version: the versions of its zone that transfers hold, each once, this one
    ///    included, stay at most 2. Each is retained once the live set moves past it, so the
    ///    bound holds whatever the set publishes after, and a live version that no transfer holds
    ///    takes no room (R-AP-002). Then its footprint, once.
    /// 5. The budget: the footprints of every version held, live or not, this one included, and
    ///    of every run of differences held ([`Held::with_run`]), stay at most 256 MiB. Every held
    ///    version is charged, so the sum holds whatever the live set publishes after, and
    ///    `reload_zones` needs no part in it (AP-003).
    ///
    /// The decision calls the two steps itself, so an IXFR takes its place before it reads a list.
    /// The tests of the limits call this.
    #[cfg(test)]
    pub(crate) fn admit(
        self: &Arc<Self>,
        client: IpAddr,
        zone: &Arc<zone::Zone>,
        now: Instant,
    ) -> Result<Held, Limit> {
        self.place(client, now)?.with_version(zone)
    }

    /// Take a place of a transfer for `client` at `now`, which holds nothing against the budget
    /// yet: the places and the octets of the hour, checks 1 and 2 of [`Transfers::admit`]. An
    /// IXFR takes it before it reads the list of its zone, so a client that finds every place
    /// taken costs no walk of a list (R-IX12-001 of the review). The place goes back where it
    /// drops before [`Held::with_version`] or [`Held::with_run`] turns it into a transfer.
    pub(crate) fn place(self: &Arc<Self>, client: IpAddr, now: Instant) -> Result<Held, Limit> {
        let mut state = self.lock();
        self.room_to_start(&mut state, client, now)?;
        Ok(self.take_places(&mut state, client, Retained::Place))
    }

    /// Whether a transfer of `client` can start at `now`: the places, 10 on the server, 2 for the
    /// address and 2 for the prefix, and the octets of the hour of the address.
    fn room_to_start(&self, state: &mut State, client: IpAddr, now: Instant) -> Result<(), Limit> {
        let limits = self.limits;
        if state.running >= limits.transfers {
            return Err(Limit::Places);
        }
        for key in Key::of(client) {
            let count = state.counts.get_mut(&key).ok_or(Limit::Keys)?;
            count.roll(now);
            if count.places >= limits.per_client {
                return Err(Limit::Places);
            }
            // A transfer starts only where its first message, of up to 65,535 octets, fits what is
            // left of the hour (R-APA-003).
            let left = limits.octets.saturating_sub(count.octets);
            if matches!(key, Key::Address(_)) && left < MESSAGE_OCTETS {
                return Err(Limit::Octets);
            }
        }
        Ok(())
    }

    /// Take the places of one admitted transfer of `client`, which holds `retained`.
    fn take_places(
        self: &Arc<Self>,
        state: &mut State,
        client: IpAddr,
        retained: Retained,
    ) -> Held {
        state.running += 1;
        metrics::gauge!(crate::telemetry::TRANSFERS_IN_FLIGHT).increment(1.0);
        for key in Key::of(client) {
            if let Some(count) = state.counts.get_mut(&key) {
                count.places += 1;
            }
        }
        Held {
            transfers: Arc::clone(self),
            client,
            retained,
        }
    }

    /// The octets of the hour of `client`, for a test.
    #[cfg(test)]
    pub(crate) fn octets_of(&self, client: IpAddr) -> u64 {
        self.lock()
            .counts
            .get(&Key::Address(client))
            .map_or(0, |count| count.octets)
    }

    /// Charge `octets` to the hour of `client` where they fit, for a test that fills the hour.
    #[cfg(test)]
    pub(crate) fn spend(&self, client: IpAddr, octets: u64, now: Instant) {
        let mut state = self.lock();
        let key = Key::Address(client);
        if self.room_for(&mut state, &[key], now) {
            let count = state.counts.entry(key).or_insert_with(|| Count::fresh(now));
            count.roll(now);
            count.octets = count.octets.saturating_add(octets);
        }
    }

    /// How many versions transfers hold, and how many transfers run.
    #[cfg(test)]
    pub(crate) fn holding(&self) -> (usize, usize) {
        let state = self.lock();
        (state.versions.len(), state.running)
    }

    /// What the budget holds now, the versions and the runs, and the runs alone, for a test. The
    /// tests that read it build with debug assertions alone.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn reserved(&self) -> (usize, usize) {
        let state = self.lock();
        (state.reserved(), state.runs)
    }
}

impl Held {
    /// The client the places count for.
    pub(crate) fn client(&self) -> IpAddr {
        self.client
    }

    /// This place, holding the version `zone`: checks 3 to 5 of [`Transfers::admit`], under one
    /// hold of the lock. A refusal drops the place.
    pub(crate) fn with_version(mut self, zone: &Arc<zone::Zone>) -> Result<Held, Limit> {
        let transfers = Arc::clone(&self.transfers);
        let limits = transfers.limits;
        let mut state = transfers.lock();
        let held = state
            .versions
            .iter()
            .position(|version| Arc::ptr_eq(&version.zone, zone));
        let at = match held {
            Some(at) => at,
            None => {
                // The versions of the zone held after this admission, each once. Every one of them
                // is retained once the live set moves past it: where the live version is among
                // them, its turn is reserved, and where no transfer holds it, it never turns
                // retained, so it takes no room (R-AP-002).
                let of_zone = state
                    .versions
                    .iter()
                    .filter(|version| version.zone.apex() == zone.apex())
                    .count();
                if of_zone.saturating_add(1) > limits.versions {
                    return Err(Limit::Versions);
                }
                transfers.measured.fetch_add(1, Ordering::Relaxed);
                let footprint = zone.footprint();
                if state.reserved().saturating_add(footprint) > limits.budget {
                    return Err(Limit::Budget);
                }
                state.versions.push(HeldVersion {
                    zone: Arc::clone(zone),
                    footprint,
                    holders: 0,
                });
                state.versions.len() - 1
            }
        };
        if let Some(version) = state.versions.get_mut(at) {
            version.holders += 1;
        }
        drop(state);
        self.retained = Retained::Version(Arc::clone(zone));
        Ok(self)
    }

    /// This place, holding a run of differences whose footprint is `footprint`, which shares the
    /// budget with every version and every run held, under one hold of the lock. It holds no
    /// version, so it counts against no version of its zone (`03-ixfr.md`, "The decision in the
    /// pipeline"). A refusal gives the place back with its limit, so the whole zone can take it.
    pub(crate) fn with_run(mut self, footprint: usize) -> Result<Held, (Held, Limit)> {
        let transfers = Arc::clone(&self.transfers);
        let mut state = transfers.lock();
        if state.reserved().saturating_add(footprint) > transfers.limits.budget {
            drop(state);
            return Err((self, Limit::Budget));
        }
        state.runs = state.runs.saturating_add(footprint);
        drop(state);
        self.retained = Retained::Run(footprint);
        Ok(self)
    }

    /// Charge `octets` of one message to the hour of the client at `now`, where they fit what is
    /// left of it. Answers whether they did, and charges nothing where they do not.
    pub(crate) fn charge(&self, octets: usize, now: Instant) -> bool {
        let octets = u64::try_from(octets).unwrap_or(u64::MAX);
        let limit = self.transfers.limits.octets;
        let mut state = self.transfers.lock();
        let Some(count) = state.counts.get_mut(&Key::Address(self.client)) else {
            return false;
        };
        count.roll(now);
        match count
            .octets
            .checked_add(octets)
            .filter(|after| *after <= limit)
        {
            Some(after) => {
                count.octets = after;
                true
            }
            None => false,
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut state = self.transfers.lock();
        state.running = state.running.saturating_sub(1);
        metrics::gauge!(crate::telemetry::TRANSFERS_IN_FLIGHT).decrement(1.0);
        for key in Key::of(self.client) {
            if let Some(count) = state.counts.get_mut(&key) {
                count.places = count.places.saturating_sub(1);
            }
        }
        match &self.retained {
            Retained::Version(zone) => {
                if let Some(at) = state
                    .versions
                    .iter()
                    .position(|version| Arc::ptr_eq(&version.zone, zone))
                    && let Some(version) = state.versions.get_mut(at)
                {
                    version.holders = version.holders.saturating_sub(1);
                    if version.holders == 0 {
                        state.versions.swap_remove(at);
                    }
                }
            }
            Retained::Run(footprint) => state.runs = state.runs.saturating_sub(*footprint),
            Retained::Place => {}
        }
    }
}
