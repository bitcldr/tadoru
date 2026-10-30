//! The TLS sessions that a DoT or DoH listener can resume, each for a bounded time (ADR-175).
//!
//! rustls bounds no age. It keeps its own cache of sessions by count alone, and a TLS 1.2 ticket
//! that a resumed handshake renews keeps the master secret of the first handshake. So a TLS 1.2
//! client could resume a session of any age, and RFC 9325 section 3.4 asks a TLS 1.2 server not
//! to resume a session that is too old.
//!
//! These listeners issue no ticket that holds its own secret. rustls then keeps every session
//! here. A TLS 1.2 session is stored once, at the full handshake, under its session ID, and a
//! resumption reads it and stores nothing. A TLS 1.3 ticket is stored under an ID that rustls
//! draws, and a resumption takes it, so it serves once. Each entry is resumed for [`LIFETIME`]
//! after it was stored and never after it. So a TLS 1.2 session ends 12 hours after its full
//! handshake, whatever resumed it in between. A TLS 1.3 ticket ends 12 hours after the handshake
//! that issued it, but a resumption issues a new one, so a chain of TLS 1.3 resumptions ends only
//! at a restart or a new certificate.
//!
//! The store wipes a session when it drops it, and drops an old session at its next call rather
//! than on a timer. No call returns an old session, so a quiet store only holds old secrets in
//! memory until the next handshake. The copy that a read hands to rustls is not wiped.
//!
//! See `docs/08-encrypted-transports/01-dot.md`, "TLS settings".

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use metrics::counter;
use pipeline::telemetry;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// How long a stored session can be resumed, counted from the handshake that stored it.
///
/// The lifetime that the tickets of rustls advertised before (ADR-175). An idle phone pays one
/// full handshake per 12 hours at most.
pub(crate) const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);

/// How many sessions one configuration keeps. The oldest goes first.
///
/// This counts sessions that nobody resumed yet, not clients. A client that keeps resuming holds
/// one entry, because a TLS 1.3 resumption takes one ticket and gets one, and a TLS 1.2 resumption
/// stores nothing. Every full handshake stores one more. So one peer that never resumes, such as
/// a probe every 10 seconds, fills the store in 12 hours and pushes out every other session, and
/// a flood of new clients does it in seconds. Each client that returns then pays one full handshake. At most
/// about 3 MB (ADR-175).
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

/// The largest session this store keeps, in octets. A session of these listeners holds a server
/// name of up to 253 octets, a master secret of 48 and an ALPN name of eight, under 400 in all.
/// rustls stores no client certificate here, because the listeners ask for none.
const VALUE_MAX: usize = 512;

/// The sessions of one TLS configuration.
///
/// One per configuration, so a session of DoT never resumes on DoH, and a new certificate starts
/// with none.
pub(crate) struct Sessions {
    store: Mutex<Store>,
    /// The `transport` label of an eviction: `tls` or `https`.
    transport: &'static str,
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
        }
    }

    /// The store, locked. No code that holds the lock panics, so a poisoned lock still holds a
    /// whole store.
    fn locked(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sessions")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl rustls::server::StoresServerSessions for Sessions {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        if key.len() != KEY_LENGTH || value.len() > VALUE_MAX {
            return false;
        }
        let evicted = {
            let mut store = self.locked();
            store.put(Instant::now(), key, value)
        };
        if evicted > 0 {
            counter!(telemetry::TLS_SESSIONS_EVICTED, "transport" => self.transport)
                .increment(evicted);
        }
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        if key.len() != KEY_LENGTH {
            return None;
        }
        let mut store = self.locked();
        store.get(Instant::now(), key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        if key.len() != KEY_LENGTH {
            return None;
        }
        let mut store = self.locked();
        store.take(Instant::now(), key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// The store as one handshake sees it.
///
/// [`crate::tls::Config::handshake`] makes one per handshake, so what rustls stores and takes in
/// one handshake reaches the store through one view.
#[derive(Debug)]
pub(crate) struct Handshake {
    sessions: Arc<Sessions>,
}

impl Handshake {
    /// A view of `sessions` for one handshake.
    pub(crate) fn new(sessions: Arc<Sessions>) -> Self {
        Self { sessions }
    }
}

impl rustls::server::StoresServerSessions for Handshake {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.sessions.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.sessions.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.sessions.take(key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// The entries, by key and by age.
///
/// `order` holds the serial of every entry, and serials rise with each store, so its first entry
/// is the oldest. The clock is read under the lock, so the times rise in the same order.
struct Store {
    entries: HashMap<Vec<u8>, Entry>,
    order: BTreeMap<u64, Vec<u8>>,
    next: u64,
    capacity: usize,
}

struct Entry {
    stored: Instant,
    serial: u64,
    /// The session, with its master secret, wiped when the entry drops.
    value: Zeroizing<Vec<u8>>,
}

impl Entry {
    /// Whether the entry can still be resumed at `now`.
    fn is_fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.stored) < LIFETIME
    }
}

impl Store {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
            capacity,
        }
    }

    /// Store `value` under `key` at `now`, in place of what the key held. Returns how many fresh
    /// entries it evicted to make room.
    fn put(&mut self, now: Instant, key: Vec<u8>, value: Vec<u8>) -> u64 {
        self.expire(now);
        self.remove(&key);
        let mut evicted = 0;
        while self.entries.len() >= self.capacity {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
            evicted += 1;
        }
        let serial = self.next;
        self.next += 1;
        self.order.insert(serial, key.clone());
        self.entries.insert(
            key,
            Entry {
                stored: now,
                serial,
                value: Zeroizing::new(value),
            },
        );
        evicted
    }

    /// The value under `key` where it is fresh at `now`. It stays, as a TLS 1.2 session does.
    fn get(&mut self, now: Instant, key: &[u8]) -> Option<Vec<u8>> {
        self.expire(now);
        let entry = self.entries.get(key)?;
        entry.is_fresh(now).then(|| entry.value.to_vec())
    }

    /// The value under `key` where it is fresh at `now`. It goes, as a TLS 1.3 ticket does.
    fn take(&mut self, now: Instant, key: &[u8]) -> Option<Vec<u8>> {
        self.expire(now);
        let entry = self.remove(key)?;
        entry.is_fresh(now).then(|| entry.value.to_vec())
    }

    fn remove(&mut self, key: &[u8]) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.order.remove(&entry.serial);
        Some(entry)
    }

    /// Drop every entry that is no longer fresh at `now`, oldest first.
    ///
    /// A store that nothing calls keeps its old entries until the next call, but no call returns
    /// one: `get` and `take` check the age of what they return.
    fn expire(&mut self, now: Instant) {
        while let Some((_, oldest)) = self.order.first_key_value() {
            if self
                .entries
                .get(oldest)
                .is_some_and(|entry| entry.is_fresh(now))
            {
                break;
            }
            if let Some((_, oldest)) = self.order.pop_first() {
                self.entries.remove(&oldest);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        debug_assert_eq!(self.entries.len(), self.order.len());
        self.entries.len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
