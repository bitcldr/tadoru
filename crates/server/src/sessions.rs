//! The TLS sessions that a DoT or DoH listener can resume, each for a bounded time.
//!
//! rustls bounds no age. It keeps its own cache of sessions by count alone, and a TLS 1.2 ticket
//! that a resumed handshake renews keeps the master secret of the first handshake. So a TLS 1.2
//! client could resume a session of any age, and RFC 9325 section 3.4 asks a TLS 1.2 server not
//! to resume a session that is too old.
//!
//! These listeners issue no ticket that holds its own secret. rustls then keeps every session
//! here. A TLS 1.2 session is stored once, at the full handshake, under its session ID, and a
//! resumption reads it and stores nothing. A TLS 1.3 ticket is stored under an ID that rustls
//! draws, and a resumption takes it, so it serves once, and the resumption stores a new one.
//!
//! Every entry carries the time of the full handshake that began its chain. A TLS 1.2 session is
//! its own chain. A TLS 1.3 ticket that a resumption stores carries the chain of the ticket it
//! resumed. An entry is resumed for [`LIFETIME`] after that time and never after it. So every
//! client makes a full handshake at least once in 12 hours, however often it resumes in between.
//! RFC 8446 section 4.6.1 asks for a limit on such a chain, and this is a limit in time rather
//! than in a count of resumptions.
//!
//! The chain of a new ticket is known only once the handshake has finished, because rustls can
//! take a ticket and then refuse it. So a [`Handshake`] stores its ticket in the earliest chain of
//! the tickets it took, which can only end it sooner, and [`Handshake::finish`] then sets the
//! chain that rustls chose. Where that earliest chain ended between the take and the put, the put
//! stores nothing and pushes out nothing, so rustls sends no ticket and no fresh session of
//! another client goes for it. Each ticket carries the marker of the handshake that stored it, in the
//! data that rustls keeps with a session for the server, and `received_resumption_data` hands
//! back the marker of the ticket that resumed.
//!
//! The store has two parts. A session that a full handshake stored is new. It moves to the
//! resumed part once a handshake has resumed from it: a TLS 1.3 ticket that a resumption stores,
//! and a TLS 1.2 session that a client resumed. A new session pushes out a resumed one only where
//! more than three quarters of the store are resumed, so a flood of full handshakes cannot push
//! out the clients that come back. Each address holds [`PER_ADDRESS`] sessions at most and each
//! prefix [`PER_PREFIX`], so one peer cannot fill the store. A session of an address or a prefix
//! that holds its limit pushes out the new session of it that ends first, and where it holds
//! resumed ones alone, its resumed one that ends first: the clients behind one address or one
//! network compete among themselves, and no other one loses a session.
//!
//! The store wipes a session when it drops it, and drops an old session at its next call rather
//! than on a timer. No call returns an old session, so a quiet store only holds old secrets in
//! memory until the next handshake. The copy that a read hands to rustls is not wiped.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use metrics::{Gauge, counter, gauge};
use pipeline::telemetry;
use rustls::{HandshakeKind, ProtocolVersion};
use tokio::time::Instant;
use zeroize::Zeroizing;

/// One moment on two clocks: the wall clock, which goes on while the machine sleeps, and the
/// monotonic clock, which does not go back when somebody sets the wall clock. A chain ages by the
/// later of the two, so it ends when either clock says 12 hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Moment {
    monotonic: Instant,
    wall: SystemTime,
}

impl Moment {
    fn now() -> Self {
        Self {
            monotonic: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// How long after `self` the moment `now` is: the later of the two clocks. A wall clock that
    /// went back counts no time, and the monotonic one still does.
    fn age_at(self, now: Moment) -> Duration {
        let wall = now.wall.duration_since(self.wall).unwrap_or_default();
        wall.max(now.monotonic.saturating_duration_since(self.monotonic))
    }

    /// The earlier of `self` and `other` on each clock, so a chain of either ends no later.
    fn earlier(self, other: Moment) -> Moment {
        Moment {
            monotonic: self.monotonic.min(other.monotonic),
            wall: self.wall.min(other.wall),
        }
    }
}

impl std::ops::Add<Duration> for Moment {
    type Output = Moment;

    fn add(self, by: Duration) -> Moment {
        Moment {
            monotonic: self.monotonic + by,
            wall: self.wall + by,
        }
    }
}

impl std::ops::Sub<Duration> for Moment {
    type Output = Moment;

    fn sub(self, by: Duration) -> Moment {
        Moment {
            monotonic: self.monotonic - by,
            wall: self.wall - by,
        }
    }
}

/// How long a chain of sessions can be resumed, counted from the full handshake that began it.
///
/// The lifetime that the tickets of rustls advertised before. Every client makes one
/// full handshake per 12 hours at least, and an idle phone pays one per 12 hours at most.
pub(crate) const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);

/// How many sessions one configuration keeps.
///
/// A client that keeps resuming holds one entry, because a TLS 1.3 resumption takes one ticket and
/// gets one, and a TLS 1.2 resumption stores nothing. Every full handshake stores one more. A full
/// store holds about 6 MB at worst and about 3 MB for sessions of a usual size, measured with
/// every index. A store of a listener that asks for client certificates measures about 14 MB of
/// resident size at worst, with sessions of a real handshake of 2,559 octets, of which the
/// sessions are 10.5 MB.
const CAPACITY: usize = 4096;

/// How many resumed sessions a new one cannot push out from a store of `capacity`: three
/// quarters of it, 3072 of the 4096.
///
/// New sessions use every place these leave, so a store that starts empty holds 4096 new ones.
/// While more are resumed, a new session pushes out the resumed one that ends first, so new
/// sessions keep a quarter of the store.
const fn protected_of(capacity: usize) -> usize {
    capacity - capacity / 4
}

/// How many sessions one address holds. A household behind one address, with a phone or two each
/// that resumes, holds one entry per device, and a probe that never resumes holds these alone.
const PER_ADDRESS: usize = 32;

/// How many sessions one prefix holds: a `/24` for IPv4 and a `/56` for IPv6, the prefixes and
/// the eight times of the rate limits (`pipeline::rate`), so a host that walks the addresses of
/// its network still meets a bound.
const PER_PREFIX: usize = 8 * PER_ADDRESS;

/// The length of every key that rustls stores here: a TLS 1.2 session ID and the ID of a TLS 1.3
/// ticket, both 32 random octets that this server drew.
///
/// Both live in one map. A TLS 1.2 session ID travels in clear text in the ServerHello, so anyone
/// who observes the ID can offer it as a TLS 1.3 identity. That takes the session out, and rustls
/// refuses it for its cipher suite before any secret is used. The client of the session then pays
/// one full handshake, and no secret leaks.
///
/// A client chooses what it offers, and a TLS 1.3 client can offer many identities of up to
/// 65535 octets in one hello. Any other length is no key of this store, so it is refused before
/// the lock and before a hash.
const KEY_LENGTH: usize = 32;

/// A key of this store. It holds its octets in place, so a key costs no allocation of its own.
type Key = [u8; KEY_LENGTH];

/// The largest session that a store of a listener that asks for no client certificate keeps, in
/// octets. Such a session holds a server name of up to 253 octets, a master secret of 48, an ALPN
/// name of eight and a marker of eight, under 400 in all.
const VALUE_MAX: usize = 512;

/// The largest session that a store of a listener that asks for client certificates keeps, in
/// octets.
///
/// rustls stores the chain that the client showed in the value of its session, and restores it on
/// a resumption. So this is the 400 of a session and 2 KiB for a leaf: a leaf of ECDSA P-256, such
/// as the client identity of this server, is under 700 octets, and a leaf of RSA 4096 about 1,500.
/// The store keeps no longer session, so a client with a longer chain, such as a leaf with an
/// authority above it, makes a full handshake each time, and goes on.
const VALUE_MAX_CERTIFIED: usize = 2_560;

/// `value` in a `Vec` of its own length, with the one it came in wiped as it drops.
///
/// rustls writes a session into a `Vec` that grows by doubling, so a session of 2,559 octets came
/// in a `Vec` of 5,080. The store keeps thousands, so it keeps none of that slack. A shrink in
/// place could hand the old memory back to the allocator unwiped, so this copies.
fn exact(value: Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    if value.capacity() == value.len() {
        return value;
    }
    Zeroizing::new(value.as_slice().to_vec())
}

/// The prefix an address counts in beside itself: a `/24` for IPv4 and a `/56` for IPv6, held as
/// its first address. The same prefixes as `pipeline::rate`.
fn prefix_of(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(four) => IpAddr::V4(Ipv4Addr::from(u32::from(four) & 0xffff_ff00)),
        IpAddr::V6(six) => IpAddr::V6(Ipv6Addr::from(u128::from(six) & !((1u128 << 72) - 1))),
    }
}

/// The part of the store an entry is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// Stored by a full handshake, and not resumed since.
    New,
    /// Stored by a resumption, or resumed since it was stored.
    Resumed,
}

impl Part {
    /// The `part` label of the gauge of stored sessions.
    fn label(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Resumed => "resumed",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::New => 0,
            Self::Resumed => 1,
        }
    }
}

/// Why the store pushed out a fresh entry, the `reason` label of `dns_tls_sessions_evicted_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// The address of the new session held [`PER_ADDRESS`], and a new session of it went.
    Address,
    /// The address held [`PER_ADDRESS`] resumed sessions alone, and the one that ends first went.
    AddressResumed,
    /// The prefix of the new session held [`PER_PREFIX`], and a new session of it went.
    Prefix,
    /// The prefix held [`PER_PREFIX`] resumed sessions alone, and the one that ends first went.
    PrefixResumed,
    /// The store was full, and a new session went.
    CapacityNew,
    /// The store was full with more than three quarters of it resumed, and a resumed session
    /// went.
    CapacityResumed,
}

impl Reason {
    const ALL: [Self; 6] = [
        Self::Address,
        Self::AddressResumed,
        Self::Prefix,
        Self::PrefixResumed,
        Self::CapacityNew,
        Self::CapacityResumed,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::AddressResumed => "address_resumed",
            Self::Prefix => "prefix",
            Self::PrefixResumed => "prefix_resumed",
            Self::CapacityNew => "capacity_new",
            Self::CapacityResumed => "capacity_resumed",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Address => 0,
            Self::AddressResumed => 1,
            Self::Prefix => 2,
            Self::PrefixResumed => 3,
            Self::CapacityNew => 4,
            Self::CapacityResumed => 5,
        }
    }
}

/// How many fresh entries one put pushed out, by reason.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Evicted([u64; 6]);

impl Evicted {
    fn add(&mut self, reason: Reason) {
        self.0[reason.index()] += 1;
    }

    #[cfg(test)]
    fn of(self, reason: Reason) -> u64 {
        self.0[reason.index()]
    }
}

/// The sessions of one TLS configuration.
///
/// One per configuration, so a session of DoT never resumes on DoH, and a new certificate starts
/// with none. Nothing reaches it but through a [`Handshake`].
pub(crate) struct Sessions {
    store: Mutex<Store>,
    /// The largest session it keeps: [`VALUE_MAX`], or [`VALUE_MAX_CERTIFIED`] for a listener
    /// that asks for client certificates.
    value_max: usize,
    /// The `transport` label of an eviction: `tls` or `https`.
    transport: &'static str,
    /// The marker of the next handshake. It names a handshake inside this store alone.
    markers: AtomicU64,
    /// The number of this store among all stores of the process, which [`SERVING`] names.
    number: u64,
    /// The gauges of the stored sessions, where this store serves.
    gauges: Mutex<Option<Gauges>>,
}

/// The store that serves each transport, by its number, so the gauges show that store alone: a
/// store that a preflight built, or one that a reload replaced, sets nothing.
///
/// A gauge is set with this lock held, by the store that serves, by a store that starts to serve,
/// and by a clear. So a store that loses its place cannot set a gauge after the store that took it,
/// or after a clear. A store takes its own lock before this one.
static SERVING: Mutex<Vec<(&'static str, u64)>> = Mutex::new(Vec::new());

/// The numbers of stores, from 1.
static NUMBERS: AtomicU64 = AtomicU64::new(1);

/// The gauges of one serving store, and the counts they show, so a call that changed no count
/// sets nothing.
struct Gauges {
    handles: [Gauge; 2],
    shown: [usize; 2],
}

/// The list of serving stores, locked. Each write of it is one change of a list, so a poisoned
/// lock still holds a whole list.
fn serving() -> MutexGuard<'static, Vec<(&'static str, u64)>> {
    SERVING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Make the store numbered `number` the one that serves `transport` in `serving`, or none where
/// it is `None`.
fn mark_serving(
    serving: &mut Vec<(&'static str, u64)>,
    transport: &'static str,
    number: Option<u64>,
) {
    serving.retain(|&(other, _)| other != transport);
    if let Some(number) = number {
        serving.push((transport, number));
    }
}

/// The gauges of `transport`, from the recorder that runs now.
fn handles(transport: &'static str) -> [Gauge; 2] {
    [Part::New, Part::Resumed].map(|part| {
        gauge!(
            crate::telemetry::TLS_SESSIONS_STORED,
            "transport" => transport,
            "part" => part.label()
        )
    })
}

/// Stop the gauges of `transport` and set them to 0, where no store serves it any longer.
pub(crate) fn clear(transport: &'static str) {
    let mut serving = serving();
    mark_serving(&mut serving, transport, None);
    for handle in handles(transport) {
        handle.set(0.0);
    }
}

/// A test holds here the publish of the store it names, after the check of the store that serves,
/// until it lets the publish go or a second has passed.
#[cfg(test)]
static PAUSE: Mutex<Option<Pause>> = Mutex::new(None);

/// The store whose next publish waits, and the two signals of the wait.
#[cfg(test)]
struct Pause {
    number: u64,
    reached: std::sync::mpsc::Sender<()>,
    go: std::sync::mpsc::Receiver<()>,
}

/// Wait here where a test named the store numbered `number`, once.
#[cfg(test)]
fn pause(number: u64) {
    let taken = {
        let mut held = PAUSE.lock().unwrap_or_else(PoisonError::into_inner);
        held.take_if(|pause| pause.number == number)
    };
    if let Some(pause) = taken {
        let _ = pause.reached.send(());
        let _ = pause.go.recv_timeout(Duration::from_secs(1));
    }
}

impl Sessions {
    /// An empty store, for the listener that `transport` names, whose offer of a client certificate
    /// is `offer`. The offer sets the largest session that it keeps.
    pub(crate) fn new(transport: &'static str, offer: crate::tls::ClientOffer) -> Self {
        let value_max = match offer {
            crate::tls::ClientOffer::Off => VALUE_MAX,
            crate::tls::ClientOffer::On => VALUE_MAX_CERTIFIED,
        };
        Self {
            value_max,
            ..Self::with_capacity(transport, CAPACITY)
        }
    }

    /// An empty store for the listener of this one, with the same capacity and the same bound of
    /// a session.
    pub(crate) fn empty_like(&self) -> Self {
        let capacity = self.locked().capacity;
        Self {
            value_max: self.value_max,
            ..Self::with_capacity(self.transport, capacity)
        }
    }

    fn with_capacity(transport: &'static str, capacity: usize) -> Self {
        Self {
            store: Mutex::new(Store::new(capacity)),
            value_max: VALUE_MAX,
            transport,
            markers: AtomicU64::new(1),
            number: NUMBERS.fetch_add(1, Ordering::Relaxed),
            gauges: Mutex::new(None),
        }
    }

    /// Make this store the one that serves its transport, and show its counts. The binary calls it
    /// when it puts the configuration of this store in its slot, and again once its recorder of
    /// metrics runs, so the gauges take their handles from that recorder.
    pub(crate) fn serve(&self) {
        let store = self.locked();
        let mut serving = serving();
        mark_serving(&mut serving, self.transport, Some(self.number));
        let shown = store.held();
        let handles = handles(self.transport);
        for (handle, held) in handles.iter().zip(shown) {
            handle.set(f64::from(u32::try_from(held).unwrap_or(u32::MAX)));
        }
        *self.gauges.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Gauges { handles, shown });
    }

    /// Show the counts of `store` where this store serves and a count changed. Called with the
    /// lock of the store held, so the counts it shows are the ones of the last call. The check and
    /// the set run under one lock of [`SERVING`], so no store that took over meanwhile is
    /// overwritten.
    fn publish(&self, store: &Store) {
        let serving = serving();
        if !serving
            .iter()
            .any(|&(transport, number)| transport == self.transport && number == self.number)
        {
            return;
        }
        #[cfg(test)]
        pause(self.number);
        let mut gauges = self.gauges.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(gauges) = gauges.as_mut() else {
            return;
        };
        let held = store.held();
        if held == gauges.shown {
            return;
        }
        for (handle, count) in gauges.handles.iter().zip(held) {
            handle.set(f64::from(u32::try_from(count).unwrap_or(u32::MAX)));
        }
        gauges.shown = held;
        drop(serving);
    }

    /// The store, locked. No code that holds the lock panics, so a poisoned lock still holds a
    /// whole store.
    fn locked(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many sessions `address` holds, for a test of a listener.
    #[cfg(test)]
    pub(crate) fn held_by(&self, address: IpAddr) -> usize {
        self.locked().addresses.get(&address).map_or(0, Vec::len)
    }

    /// The chain of each entry on its two clocks, oldest put first, for a test of a listener.
    #[cfg(test)]
    pub(crate) fn chains(&self) -> Vec<(Instant, SystemTime)> {
        let store = self.locked();
        let mut serials: Vec<&u64> = store.entries.keys().collect();
        serials.sort();
        serials
            .into_iter()
            .map(|serial| {
                let chain = store.entries[serial].chain;
                (chain.monotonic, chain.wall)
            })
            .collect()
    }

    /// The length of the value of each entry, in no order, for a test.
    #[cfg(test)]
    pub(crate) fn value_lengths(&self) -> Vec<usize> {
        let store = self.locked();
        store
            .entries
            .values()
            .map(|entry| entry.value.len())
            .collect()
    }

    /// Whether each entry is in the resumed part, oldest put first, for a test of a listener.
    #[cfg(test)]
    pub(crate) fn resumed(&self) -> Vec<bool> {
        let store = self.locked();
        let mut serials: Vec<&u64> = store.entries.keys().collect();
        serials.sort();
        serials
            .into_iter()
            .map(|serial| store.entries[serial].part == Part::Resumed)
            .collect()
    }

    /// Store `value` of `address` under `key`, in the chain that began at `chain`, or in a new
    /// chain where it is `None`, and count what it evicted. `None` where the chain ended before
    /// this put: then nothing is stored and nothing is counted.
    fn put(
        &self,
        key: Key,
        value: Zeroizing<Vec<u8>>,
        chain: Option<Moment>,
        marker: u64,
        address: IpAddr,
    ) -> Option<Stored> {
        let (stored, evicted) = {
            let mut store = self.locked();
            let now = Moment::now();
            let put = Put {
                key,
                value,
                chain: chain.unwrap_or(now),
                marker,
                address,
            };
            let stored = store.put(now, put);
            // The expiry of a put can change the counts, also where it stored nothing.
            self.publish(&store);
            let (serial, evicted) = stored?;
            (Stored { serial, at: now }, evicted)
        };
        self.count(evicted);
        Some(stored)
    }

    /// Count what one call of the store pushed out, by reason.
    fn count(&self, evicted: Evicted) {
        for reason in Reason::ALL {
            let count = evicted.0[reason.index()];
            if count > 0 {
                counter!(
                    telemetry::TLS_SESSIONS_EVICTED,
                    "transport" => self.transport,
                    "reason" => reason.label()
                )
                .increment(count);
            }
        }
    }
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sessions")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// The store as one handshake sees it.
///
/// [`crate::tls::Config::handshake`] makes one per handshake, so what rustls stores and takes in
/// one handshake reaches the store through one view. It keeps the chain of each ticket the
/// handshake took and the serial of each entry it stored, so [`Handshake::finish`] can set the
/// chain that rustls chose and the part of the store the entry belongs in.
#[derive(Debug)]
pub(crate) struct Handshake {
    sessions: Arc<Sessions>,
    /// The address whose sessions this handshake stores: the client a PROXY header named, or the
    /// peer of the socket.
    address: IpAddr,
    /// The marker of this handshake, in every session it stores.
    marker: u64,
    seen: Mutex<Seen>,
}

/// What one handshake took, read and stored.
#[derive(Debug, Default)]
struct Seen {
    /// The tickets it took, each with its chain and the marker of the handshake that stored it.
    candidates: Vec<Candidate>,
    /// The serial of the TLS 1.2 session it read, if any. rustls reads one at most.
    read: Option<u64>,
    /// The entries it stored.
    stored: Vec<Stored>,
}

#[derive(Debug, Clone, Copy)]
struct Candidate {
    chain: Moment,
    marker: u64,
}

/// An entry a handshake stored: its serial and the time of the put.
#[derive(Debug, Clone, Copy)]
struct Stored {
    serial: u64,
    at: Moment,
}

/// What a finished handshake did, as [`Handshake::settle`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// A full handshake, with or without a HelloRetryRequest.
    Full,
    /// A TLS 1.3 resumption of the ticket with this marker, where rustls handed one back.
    Resumed(Option<u64>),
    /// A TLS 1.2 resumption of the session it read. It stored nothing.
    ResumedTls12,
}

impl Handshake {
    /// A view of `sessions` for one handshake, whose sessions count against `address`.
    pub(crate) fn new(sessions: Arc<Sessions>, address: IpAddr) -> Self {
        let marker = sessions.markers.fetch_add(1, Ordering::Relaxed);
        Self {
            sessions,
            address,
            marker,
            seen: Mutex::new(Seen::default()),
        }
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put the marker of this handshake in every session it stores. Called once the ClientHello
    /// is read and before the client's Finished, which is when rustls stores a ticket.
    pub(crate) fn mark(&self, connection: &mut rustls::ServerConnection) {
        connection.set_resumption_data(&self.marker.to_be_bytes());
    }

    /// Set the chain and the part of each entry this handshake stored or resumed, now that
    /// rustls has chosen. A handshake that failed never calls this, and its entries keep the
    /// earliest chain it took, in the new part.
    pub(crate) fn finish(&self, connection: &rustls::ServerConnection) {
        let outcome = match connection.handshake_kind() {
            None => return,
            Some(HandshakeKind::Resumed)
                if connection.protocol_version() == Some(ProtocolVersion::TLSv1_3) =>
            {
                Outcome::Resumed(
                    connection
                        .received_resumption_data()
                        .and_then(|data| <[u8; 8]>::try_from(data).ok())
                        .map(u64::from_be_bytes),
                )
            }
            Some(HandshakeKind::Resumed) => Outcome::ResumedTls12,
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest) => Outcome::Full,
        };
        self.settle(outcome);
    }

    /// Set the chain and the part of each entry this handshake stored from `outcome`. A full
    /// handshake began a chain at each put, in the new part. A resumption continues the chain of
    /// the ticket rustls chose, in the resumed part. Where no ticket carries the marker, the
    /// entries keep the earliest chain this handshake took. A TLS 1.2 resumption moves the
    /// session it read into the resumed part.
    fn settle(&self, outcome: Outcome) {
        let seen = std::mem::take(&mut *self.seen());
        let chosen = |marker: Option<u64>| {
            seen.candidates
                .iter()
                .find(|candidate| Some(candidate.marker) == marker)
                .map(|candidate| candidate.chain)
        };
        let settled: Vec<(u64, Moment, Part)> = match outcome {
            Outcome::Full => seen
                .stored
                .iter()
                .map(|stored| (stored.serial, stored.at, Part::New))
                .collect(),
            Outcome::Resumed(marker) => match chosen(marker) {
                Some(chain) => seen
                    .stored
                    .iter()
                    .map(|stored| (stored.serial, chain, Part::Resumed))
                    .collect(),
                None => Vec::new(),
            },
            Outcome::ResumedTls12 => Vec::new(),
        };
        let promoted = match outcome {
            Outcome::ResumedTls12 => seen.read,
            Outcome::Full | Outcome::Resumed(_) => None,
        };
        if settled.is_empty() && promoted.is_none() {
            return;
        }
        let evicted = {
            let mut store = self.sessions.locked();
            let promoted = promoted.map(|serial| (serial, self.address));
            let evicted = store.finish(Moment::now(), settled, promoted);
            self.sessions.publish(&store);
            evicted
        };
        if let Some(evicted) = evicted {
            self.sessions.count(evicted);
        }
    }

    /// The chain that a session stored now continues: the earliest of the tickets taken, or a new
    /// one where none was.
    fn chain(&self) -> Option<Moment> {
        self.seen()
            .candidates
            .iter()
            .map(|candidate| candidate.chain)
            .reduce(Moment::earlier)
    }
}

impl rustls::server::StoresServerSessions for Handshake {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        // The session holds its master secret, so every refusal below wipes it as it drops.
        let value = Zeroizing::new(value);
        let Ok(key) = Key::try_from(key) else {
            return false;
        };
        if value.len() > self.sessions.value_max {
            return false;
        }
        // A chain that ended during this handshake gets no ticket, so rustls sends none.
        let Some(stored) = self
            .sessions
            .put(key, value, self.chain(), self.marker, self.address)
        else {
            return false;
        };
        self.seen().stored.push(stored);
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = Key::try_from(key).ok()?;
        let (value, serial) = {
            let mut store = self.sessions.locked();
            let read = store.get(Moment::now(), &key);
            self.sessions.publish(&store);
            read?
        };
        self.seen().read = Some(serial);
        Some(value)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = Key::try_from(key).ok()?;
        let found = {
            let mut store = self.sessions.locked();
            let taken = store.take(Moment::now(), &key);
            self.sessions.publish(&store);
            taken?
        };
        self.seen().candidates.push(Candidate {
            chain: found.chain,
            marker: found.marker,
        });
        Some(found.value)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// What one put stores. The session is wiped where the put refuses it.
struct Put {
    key: Key,
    value: Zeroizing<Vec<u8>>,
    chain: Moment,
    marker: u64,
    address: IpAddr,
}

/// The entries, by serial, by key, by the time their chain began on each clock in each part, and
/// by address and prefix. Every change of an entry changes every index under the one lock.
struct Store {
    entries: HashMap<u64, Entry>,
    keys: HashMap<Key, u64>,
    ends: [Ends; 2],
    /// The serials of each address, and of each prefix. At most [`PER_ADDRESS`] and
    /// [`PER_PREFIX`] long, so a scan for the entry to push out is short.
    addresses: HashMap<IpAddr, Vec<u64>>,
    prefixes: HashMap<IpAddr, Vec<u64>>,
    next: u64,
    capacity: usize,
    protected: usize,
}

struct Entry {
    key: Key,
    /// The full handshake that began the chain of this entry.
    chain: Moment,
    /// The marker of the handshake that stored it.
    marker: u64,
    part: Part,
    address: IpAddr,
    /// The session, with its master secret, wiped when the entry drops.
    value: Zeroizing<Vec<u8>>,
}

impl Entry {
    /// Whether the entry can still be resumed at `now`.
    fn is_fresh(&self, now: Moment) -> bool {
        self.chain.age_at(now) < LIFETIME
    }
}

/// The order in which entries end at `now`, as a key whose least is the entry that ends first:
/// the larger age by both clocks first, and of two equal ages the lower serial, the older put.
fn end_order(chain: Moment, serial: u64, now: Moment) -> (Reverse<Duration>, u64) {
    (Reverse(chain.age_at(now)), serial)
}

/// The entries of one part by the time their chain began, on each clock on its own.
///
/// An entry ends where either clock says [`LIFETIME`], and the entries that ended by one clock are
/// the first ones of the set of that clock. Which clock ends an entry first depends on how far the
/// two clocks stand apart at the time of asking, which a wall clock set back or a sleep of the
/// machine changes, so no single order holds for every time. Of the entries that have not ended,
/// the one that ends first is the oldest by one of the clocks, so it is the first of one of the two
/// sets.
#[derive(Default)]
struct Ends {
    monotonic: BTreeSet<(Instant, u64)>,
    wall: BTreeSet<(SystemTime, u64)>,
}

impl Ends {
    fn insert(&mut self, chain: Moment, serial: u64) {
        self.monotonic.insert((chain.monotonic, serial));
        self.wall.insert((chain.wall, serial));
    }

    fn remove(&mut self, chain: Moment, serial: u64) {
        self.monotonic.remove(&(chain.monotonic, serial));
        self.wall.remove(&(chain.wall, serial));
    }

    fn len(&self) -> usize {
        self.monotonic.len()
    }

    fn is_empty(&self) -> bool {
        self.monotonic.is_empty()
    }

    /// The oldest entry by each clock: the monotonic one, then the wall one.
    fn firsts(&self) -> [Option<u64>; 2] {
        [
            self.monotonic.first().map(|&(_, serial)| serial),
            self.wall.first().map(|&(_, serial)| serial),
        ]
    }

    #[cfg(test)]
    fn contains(&self, chain: Moment, serial: u64) -> bool {
        self.monotonic.contains(&(chain.monotonic, serial))
            && self.wall.contains(&(chain.wall, serial))
    }
}

/// An entry that a take found.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    value: Vec<u8>,
    chain: Moment,
    marker: u64,
}

/// Drop `serial` from the list of `owner`, and the list where it empties. A list that shrank to a
/// quarter of its room gives the rest back, so a list that once held its limit and now holds one
/// entry costs one entry, not the limit.
fn unlist(lists: &mut HashMap<IpAddr, Vec<u64>>, owner: IpAddr, serial: u64) {
    if let Some(list) = lists.get_mut(&owner) {
        if let Some(at) = list.iter().position(|&listed| listed == serial) {
            list.swap_remove(at);
        }
        if list.is_empty() {
            lists.remove(&owner);
        } else if list.capacity() > 4 * list.len() {
            list.shrink_to(2 * list.len());
        }
    }
}

impl Store {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            keys: HashMap::new(),
            ends: [Ends::default(), Ends::default()],
            addresses: HashMap::new(),
            prefixes: HashMap::new(),
            next: 0,
            capacity,
            protected: protected_of(capacity),
        }
    }

    /// Store `put` at `now` in the new part, in place of what its key held. Returns its serial,
    /// and what it pushed out to make room, by reason.
    ///
    /// `None` where the chain of `put` ended at `now`. A handshake stores its ticket in the
    /// earliest chain of the tickets it took, and that chain can end between the take and the put.
    /// Such a put stores nothing, takes no serial, and pushes out nothing, also not what its key
    /// held: a fresh session of another client must not go for a ticket that has ended. Only the
    /// expiry that every call runs drops what ended.
    fn put(&mut self, now: Moment, put: Put) -> Option<(u64, Evicted)> {
        self.expire(now);
        if put.chain.age_at(now) >= LIFETIME {
            return None;
        }
        self.remove(&put.key);
        let mut evicted = Evicted::default();
        self.make_room(now, put.address, true, &mut evicted);
        while self.entries.len() >= self.capacity {
            let resumed = self.ends[Part::Resumed.index()].len();
            let (part, reason) =
                if resumed > self.protected || self.ends[Part::New.index()].is_empty() {
                    (Part::Resumed, Reason::CapacityResumed)
                } else {
                    (Part::New, Reason::CapacityNew)
                };
            let Some(serial) = self.first_to_end(part, now) else {
                break;
            };
            // A serial that names no entry would leave the store as full as before.
            if self.drop_serial(serial).is_none() {
                break;
            }
            evicted.add(reason);
        }
        let serial = self.next;
        self.next += 1;
        self.keys.insert(put.key, serial);
        self.ends[Part::New.index()].insert(put.chain, serial);
        self.addresses.entry(put.address).or_default().push(serial);
        self.prefixes
            .entry(prefix_of(put.address))
            .or_default()
            .push(serial);
        self.entries.insert(
            serial,
            Entry {
                key: put.key,
                chain: put.chain,
                marker: put.marker,
                part: Part::New,
                address: put.address,
                value: exact(put.value),
            },
        );
        Some((serial, evicted))
    }

    /// Make room for one more entry of `address` where it holds its limit, then in its prefix
    /// where `in_prefix` says the entry joins the prefix too: the new entry of each that ends first
    /// goes, and where it holds resumed ones alone, its resumed one that ends first. Both are chosen
    /// before anything goes, and an entry of the address that goes makes room in the prefix too.
    fn make_room(&mut self, now: Moment, address: IpAddr, in_prefix: bool, evicted: &mut Evicted) {
        let by_address = self.first_over(now, self.addresses.get(&address), PER_ADDRESS, None);
        let by_prefix = if in_prefix {
            self.first_over(
                now,
                self.prefixes.get(&prefix_of(address)),
                PER_PREFIX,
                by_address.map(|(serial, _)| serial),
            )
        } else {
            None
        };
        for (found, new, resumed) in [
            (by_address, Reason::Address, Reason::AddressResumed),
            (by_prefix, Reason::Prefix, Reason::PrefixResumed),
        ] {
            if let Some((serial, part)) = found {
                self.drop_serial(serial);
                evicted.add(match part {
                    Part::New => new,
                    Part::Resumed => resumed,
                });
            }
        }
    }

    /// The entry that makes room in a list that may hold `limit`, where `going` goes first, and its
    /// part: `None` where the list has room, its new entry that ends first, or, where the list
    /// holds resumed entries alone, its resumed one that ends first at `now`, by both clocks.
    fn first_over(
        &self,
        now: Moment,
        list: Option<&Vec<u64>>,
        limit: usize,
        going: Option<u64>,
    ) -> Option<(u64, Part)> {
        let list = list?;
        let held = list.len() - usize::from(going.is_some_and(|going| list.contains(&going)));
        if held < limit {
            return None;
        }
        let first_of = |part: Part| {
            list.iter()
                .filter(|&&serial| Some(serial) != going)
                .filter_map(|serial| {
                    let entry = self.entries.get(serial)?;
                    (entry.part == part).then_some((entry.chain, *serial))
                })
                .min_by_key(|&(chain, serial)| end_order(chain, serial, now))
                .map(|(_, serial)| (serial, part))
        };
        first_of(Part::New).or_else(|| first_of(Part::Resumed))
    }

    /// The value and the serial of the entry under `key`, where it is fresh at `now`. It stays, as
    /// a TLS 1.2 session does.
    fn get(&mut self, now: Moment, key: &Key) -> Option<(Vec<u8>, u64)> {
        self.expire(now);
        let serial = *self.keys.get(key)?;
        let entry = self.entries.get(&serial)?;
        entry.is_fresh(now).then(|| (entry.value.to_vec(), serial))
    }

    /// The entry under `key` where it is fresh at `now`. It goes, as a TLS 1.3 ticket does.
    fn take(&mut self, now: Moment, key: &Key) -> Option<Found> {
        self.expire(now);
        let entry = self.remove(key)?;
        entry.is_fresh(now).then(|| Found {
            value: entry.value.to_vec(),
            chain: entry.chain,
            marker: entry.marker,
        })
    }

    /// Move the entry `serial`, where it is still here, into the chain that began at `chain` and
    /// into `part`. The counts of its address and prefix do not change.
    fn settle(&mut self, serial: u64, chain: Moment, part: Part) {
        let Some(entry) = self.entries.get_mut(&serial) else {
            return;
        };
        self.ends[entry.part.index()].remove(entry.chain, serial);
        entry.chain = chain;
        entry.part = part;
        self.ends[part.index()].insert(chain, serial);
    }

    /// What a finished handshake does at `now`: each entry of `settled` moves into its chain and
    /// part, then every entry that ended goes, and then `promoted`, a TLS 1.2 session and the
    /// address that resumed it, moves into the resumed part. The expiry comes after every move,
    /// because a full handshake moves its ticket from the chain it took into a new one, and before
    /// the promotion, so an ended session neither moves nor makes room. Returns what went to make
    /// room.
    fn finish(
        &mut self,
        now: Moment,
        settled: Vec<(u64, Moment, Part)>,
        promoted: Option<(u64, IpAddr)>,
    ) -> Option<Evicted> {
        for (serial, chain, part) in settled {
            self.settle(serial, chain, part);
        }
        self.expire(now);
        promoted.map(|(serial, address)| self.promote(now, serial, address))
    }

    /// Move the entry `serial`, where it is still here, into the resumed part, in its own chain,
    /// and to `address`, the address that resumed it. Where that address holds its limit, the
    /// entry that makes room goes first, by the rule of a put, all under the one lock. Every entry
    /// that ended at `now` goes before, this one too. Returns what went to make room.
    fn promote(&mut self, now: Moment, serial: u64, address: IpAddr) -> Evicted {
        self.expire(now);
        let mut evicted = Evicted::default();
        let Some((chain, from)) = self
            .entries
            .get(&serial)
            .map(|entry| (entry.chain, entry.address))
        else {
            return evicted;
        };
        if from != address {
            // Within one prefix the entry stays in the count of the prefix.
            let other_prefix = prefix_of(from) != prefix_of(address);
            self.make_room(now, address, other_prefix, &mut evicted);
            unlist(&mut self.addresses, from, serial);
            self.addresses.entry(address).or_default().push(serial);
            if other_prefix {
                unlist(&mut self.prefixes, prefix_of(from), serial);
                self.prefixes
                    .entry(prefix_of(address))
                    .or_default()
                    .push(serial);
            }
            if let Some(entry) = self.entries.get_mut(&serial) {
                entry.address = address;
            }
        }
        self.settle(serial, chain, Part::Resumed);
        evicted
    }

    fn remove(&mut self, key: &Key) -> Option<Entry> {
        let serial = *self.keys.get(key)?;
        self.drop_serial(serial)
    }

    /// Drop the entry `serial` from every index.
    fn drop_serial(&mut self, serial: u64) -> Option<Entry> {
        let entry = self.entries.remove(&serial)?;
        self.keys.remove(&entry.key);
        self.ends[entry.part.index()].remove(entry.chain, serial);
        unlist(&mut self.addresses, entry.address, serial);
        unlist(&mut self.prefixes, prefix_of(entry.address), serial);
        Some(entry)
    }

    /// The entry of `part` that ends first at `now`: of the oldest by each clock, the one of the
    /// larger age, by [`end_order`].
    fn first_to_end(&self, part: Part, now: Moment) -> Option<u64> {
        self.ends[part.index()]
            .firsts()
            .into_iter()
            .flatten()
            .filter_map(|serial| Some((self.entries.get(&serial)?.chain, serial)))
            .min_by_key(|&(chain, serial)| end_order(chain, serial, now))
            .map(|(_, serial)| serial)
    }

    /// Drop every entry that is no longer fresh at `now`. The entries that ended by one clock are
    /// the first ones of the set of that clock, so each set gives up its first while that has
    /// ended, and the walk stops where the first of both is fresh.
    ///
    /// A store that nothing calls keeps its old entries until the next call, but no call returns
    /// one: `get` and `take` check the age of what they return.
    fn expire(&mut self, now: Moment) {
        for part in [Part::New, Part::Resumed] {
            loop {
                let ended = self.ends[part.index()]
                    .firsts()
                    .into_iter()
                    .flatten()
                    .find(|serial| {
                        self.entries
                            .get(serial)
                            .is_some_and(|entry| !entry.is_fresh(now))
                    });
                let Some(serial) = ended else {
                    break;
                };
                self.drop_serial(serial);
            }
        }
    }

    /// How many entries each part holds, new first.
    fn held(&self) -> [usize; 2] {
        [Part::New, Part::Resumed].map(|part| self.ends[part.index()].len())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.check();
        self.entries.len()
    }

    /// Every index agrees with the entries, and every bound holds.
    #[cfg(test)]
    fn check(&self) {
        let [new, resumed] = &self.ends;
        assert_eq!(self.entries.len(), self.keys.len());
        assert_eq!(self.entries.len(), new.len() + resumed.len());
        for ends in &self.ends {
            assert_eq!(ends.monotonic.len(), ends.wall.len());
        }
        assert!(self.entries.len() <= self.capacity);
        for (serial, entry) in &self.entries {
            assert_eq!(self.keys.get(&entry.key), Some(serial));
            assert!(self.ends[entry.part.index()].contains(entry.chain, *serial));
            assert!(self.addresses[&entry.address].contains(serial));
            assert!(self.prefixes[&prefix_of(entry.address)].contains(serial));
        }
        for (lists, limit) in [(&self.addresses, PER_ADDRESS), (&self.prefixes, PER_PREFIX)] {
            assert_eq!(
                lists.values().map(Vec::len).sum::<usize>(),
                self.entries.len()
            );
            assert!(
                lists
                    .values()
                    .all(|list| !list.is_empty() && list.len() <= limit)
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
