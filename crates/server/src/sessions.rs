//! The TLS sessions that a DoT or DoH listener can resume, each for a bounded time (ADR-175,
//! ADR-305).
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
//! than in a count of resumptions (ADR-305).
//!
//! The chain of a new ticket is known only once the handshake has finished, because rustls can
//! take a ticket and then refuse it. So a [`Handshake`] stores its ticket in the earliest chain of
//! the tickets it took, which can only end it sooner, and [`Handshake::finish`] then sets the
//! chain that rustls chose. Each ticket carries the marker of the handshake that stored it, in the
//! data that rustls keeps with a session for the server, and `received_resumption_data` hands
//! back the marker of the ticket that resumed.
//!
//! The store wipes a session when it drops it, and drops an old session at its next call rather
//! than on a timer. No call returns an old session, so a quiet store only holds old secrets in
//! memory until the next handshake. The copy that a read hands to rustls is not wiped.
//!
//! See `docs/08-encrypted-transports/01-dot.md`, "TLS settings".

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use metrics::counter;
use pipeline::telemetry;
use rustls::{HandshakeKind, ProtocolVersion};
use tokio::time::Instant;
use zeroize::Zeroizing;

/// One moment on two clocks: the wall clock, which goes on while the machine sleeps, and the
/// monotonic clock, which does not go back when somebody sets the wall clock. A chain ages by the
/// later of the two, so it ends when either clock says 12 hours (ADR-305).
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
/// The lifetime that the tickets of rustls advertised before (ADR-175). Every client makes one
/// full handshake per 12 hours at least, and an idle phone pays one per 12 hours at most
/// (ADR-305).
pub(crate) const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);

/// How many sessions one configuration keeps. The one that ends first goes first.
///
/// This counts sessions that nobody resumed yet, not clients. A client that keeps resuming holds
/// one entry, because a TLS 1.3 resumption takes one ticket and gets one, and a TLS 1.2 resumption
/// stores nothing. Every full handshake stores one more. So one peer that never resumes, such as
/// a probe every 10 seconds, fills the store in 12 hours and pushes out every other session, and
/// a flood of new clients does it in seconds. Each client that returns then pays one full
/// handshake. At most about 3 MB (ADR-175).
const CAPACITY: usize = 4096;

/// The length of every key that rustls stores here: a TLS 1.2 session ID and the ID of a TLS 1.3
/// ticket, both 32 random octets that this server drew.
///
/// Both live in one map. A TLS 1.2 session ID travels in clear text in the ServerHello, so anyone
/// who observes the ID can offer it as a TLS 1.3 identity. That takes the session out, and rustls
/// refuses it for its cipher suite before any secret is used. The client of the session then pays
/// one full handshake, and no secret leaks (ADR-175).
///
/// A client chooses what it offers, and a TLS 1.3 client can offer many identities of up to
/// 65535 octets in one hello. Any other length is no key of this store, so it is refused before
/// the lock and before a hash.
const KEY_LENGTH: usize = 32;

/// A key of this store.
type Key = [u8; KEY_LENGTH];

/// The largest session this store keeps, in octets. A session of these listeners holds a server
/// name of up to 253 octets, a master secret of 48, an ALPN name of eight and a marker of eight,
/// under 400 in all. rustls stores no client certificate here, because the listeners ask for none.
const VALUE_MAX: usize = 512;

/// The sessions of one TLS configuration.
///
/// One per configuration, so a session of DoT never resumes on DoH, and a new certificate starts
/// with none. Nothing reaches it but through a [`Handshake`].
pub(crate) struct Sessions {
    store: Mutex<Store>,
    /// The `transport` label of an eviction: `tls` or `https`.
    transport: &'static str,
    /// The marker of the next handshake. It names a handshake inside this store alone.
    markers: AtomicU64,
}

impl Sessions {
    /// An empty store, for the listener that `transport` names.
    pub(crate) fn new(transport: &'static str) -> Self {
        Self::with_capacity(transport, CAPACITY)
    }

    fn with_capacity(transport: &'static str, capacity: usize) -> Self {
        Self {
            store: Mutex::new(Store::new(capacity)),
            transport,
            markers: AtomicU64::new(1),
        }
    }

    /// The store, locked. No code that holds the lock panics, so a poisoned lock still holds a
    /// whole store.
    fn locked(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// Store `value` under `key`, in the chain that began at `chain`, or in a new chain where it
    /// is `None`, and count what it evicted.
    fn put(&self, key: Key, value: Vec<u8>, chain: Option<Moment>, marker: u64) -> Stored {
        let (stored, evicted) = {
            let mut store = self.locked();
            let now = Moment::now();
            let (serial, evicted) = store.put(now, key, value, chain.unwrap_or(now), marker);
            (Stored { serial, at: now }, evicted)
        };
        if evicted > 0 {
            counter!(telemetry::TLS_SESSIONS_EVICTED, "transport" => self.transport)
                .increment(evicted);
        }
        stored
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
/// chain that rustls chose.
#[derive(Debug)]
pub(crate) struct Handshake {
    sessions: Arc<Sessions>,
    /// The marker of this handshake, in every session it stores.
    marker: u64,
    seen: Mutex<Seen>,
}

/// What one handshake took and stored.
#[derive(Debug, Default)]
struct Seen {
    /// The tickets it took, each with its chain and the marker of the handshake that stored it.
    candidates: Vec<Candidate>,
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
    /// A TLS 1.2 resumption. It stored nothing.
    ResumedTls12,
}

impl Handshake {
    /// A view of `sessions` for one handshake.
    pub(crate) fn new(sessions: Arc<Sessions>) -> Self {
        let marker = sessions.markers.fetch_add(1, Ordering::Relaxed);
        Self {
            sessions,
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

    /// Set the chain of each entry this handshake stored, now that rustls has chosen. A handshake
    /// that failed never calls this, and its entries keep the earliest chain it took.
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

    /// Set the chain of each entry this handshake stored from `outcome`. A full handshake began
    /// a chain at each put. A resumption continues the chain of the ticket rustls chose. Where no
    /// ticket carries the marker, the entries keep the earliest chain this handshake took.
    fn settle(&self, outcome: Outcome) {
        let seen = std::mem::take(&mut *self.seen());
        let chain = |stored: &Stored| match outcome {
            Outcome::Full => Some(stored.at),
            Outcome::Resumed(marker) => seen
                .candidates
                .iter()
                .find(|candidate| Some(candidate.marker) == marker)
                .map(|candidate| candidate.chain),
            Outcome::ResumedTls12 => None,
        };
        let settled: Vec<(u64, Moment)> = seen
            .stored
            .iter()
            .filter_map(|stored| Some((stored.serial, chain(stored)?)))
            .collect();
        if settled.is_empty() {
            return;
        }
        let mut store = self.sessions.locked();
        for (serial, chain) in settled {
            store.settle(serial, chain);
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
        let Ok(key) = Key::try_from(key) else {
            return false;
        };
        if value.len() > VALUE_MAX {
            return false;
        }
        let stored = self.sessions.put(key, value, self.chain(), self.marker);
        self.seen().stored.push(stored);
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = Key::try_from(key).ok()?;
        self.sessions.locked().get(Moment::now(), &key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = Key::try_from(key).ok()?;
        let found = self.sessions.locked().take(Moment::now(), &key)?;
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

/// The entries, by serial, by key, and by the time their chain began.
///
/// `ends` holds the chain and the serial of every entry, so its first is the entry that ends
/// first. Serials rise with each put, so of two entries of one chain the older goes first.
struct Store {
    entries: HashMap<u64, Entry>,
    keys: HashMap<Key, u64>,
    ends: BTreeSet<(Instant, u64)>,
    next: u64,
    capacity: usize,
}

struct Entry {
    key: Key,
    /// The full handshake that began the chain of this entry.
    chain: Moment,
    /// The marker of the handshake that stored it.
    marker: u64,
    /// The session, with its master secret, wiped when the entry drops.
    value: Zeroizing<Vec<u8>>,
}

impl Entry {
    /// Whether the entry can still be resumed at `now`.
    fn is_fresh(&self, now: Moment) -> bool {
        self.chain.age_at(now) < LIFETIME
    }

    fn found(&self) -> Found {
        Found {
            value: self.value.to_vec(),
            chain: self.chain,
            marker: self.marker,
        }
    }
}

/// An entry that a take found.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    value: Vec<u8>,
    chain: Moment,
    marker: u64,
}

impl Store {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            keys: HashMap::new(),
            ends: BTreeSet::new(),
            next: 0,
            capacity,
        }
    }

    /// Store `value` under `key` at `now`, in place of what the key held, in the chain that began
    /// at `chain`. Returns the serial of the entry, and how many fresh entries it evicted to make
    /// room.
    fn put(
        &mut self,
        now: Moment,
        key: Key,
        value: Vec<u8>,
        chain: Moment,
        marker: u64,
    ) -> (u64, u64) {
        self.expire(now);
        self.remove(&key);
        let mut evicted = 0;
        while self.entries.len() >= self.capacity {
            let Some((_, first)) = self.ends.pop_first() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&first) {
                self.keys.remove(&entry.key);
            }
            evicted += 1;
        }
        let serial = self.next;
        self.next += 1;
        self.keys.insert(key, serial);
        self.ends.insert((chain.monotonic, serial));
        self.entries.insert(
            serial,
            Entry {
                key,
                chain,
                marker,
                value: Zeroizing::new(value),
            },
        );
        (serial, evicted)
    }

    /// The value under `key` where it is fresh at `now`. It stays, as a TLS 1.2 session does.
    fn get(&mut self, now: Moment, key: &Key) -> Option<Vec<u8>> {
        self.expire(now);
        let entry = self.entries.get(self.keys.get(key)?)?;
        entry.is_fresh(now).then(|| entry.value.to_vec())
    }

    /// The entry under `key` where it is fresh at `now`. It goes, as a TLS 1.3 ticket does.
    fn take(&mut self, now: Moment, key: &Key) -> Option<Found> {
        self.expire(now);
        let entry = self.remove(key)?;
        entry.is_fresh(now).then(|| entry.found())
    }

    /// Move the entry `serial`, where it is still here, into the chain that began at `chain`.
    fn settle(&mut self, serial: u64, chain: Moment) {
        let Some(entry) = self.entries.get_mut(&serial) else {
            return;
        };
        self.ends.remove(&(entry.chain.monotonic, serial));
        entry.chain = chain;
        self.ends.insert((chain.monotonic, serial));
    }

    fn remove(&mut self, key: &Key) -> Option<Entry> {
        let serial = self.keys.remove(key)?;
        let entry = self.entries.remove(&serial)?;
        self.ends.remove(&(entry.chain.monotonic, serial));
        Some(entry)
    }

    /// Drop every entry that is no longer fresh at `now`, the one that ends first first.
    ///
    /// A store that nothing calls keeps its old entries until the next call, but no call returns
    /// one: `get` and `take` check the age of what they return.
    fn expire(&mut self, now: Moment) {
        while let Some(&(_, serial)) = self.ends.first() {
            if self
                .entries
                .get(&serial)
                .is_some_and(|entry| entry.is_fresh(now))
            {
                break;
            }
            self.ends.pop_first();
            if let Some(entry) = self.entries.remove(&serial) {
                self.keys.remove(&entry.key);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        debug_assert_eq!(self.entries.len(), self.keys.len());
        debug_assert_eq!(self.entries.len(), self.ends.len());
        self.entries.len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
