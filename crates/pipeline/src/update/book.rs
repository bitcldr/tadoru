//! The bounds of the forwards of updates: the cap of the forwards in flight, the book of the
//! updates that are on their way to a primary, and the listeners of this server, which no forward
//! goes to.
//!
//! The identity of an update is a keyed hash of the update without its TSIG record, with ID 0 and
//! ARCOUNT less one. It does not change with the ID, the key, Time Signed or a truncated MAC. So a
//! copy that comes back through this server with any new ID and any new signature has the identity
//! of the first, and the forward of a held update, signed again, has the identity of its request.
//!
//! A resend of a client is the same update from the same endpoint, signed by the same name, with
//! the same ID. The endpoint has one source: the address and port that a trusted proxy named, or
//! the peer of the socket with its scope. Every other arrival of an identity in the book is a copy.
//! Two clients behind one address with other ports or other keys are two clients.
//!
//! The admission is one step under the lock of the book: the check of a resend and of a copy
//! against the updates in flight, the permit of the cap and the place in the book. The TSIG step of
//! a signed update is one step under the same lock too ([`Step`]): the check of its record with
//! its replay, and, where it passed and can forward, its place in the book of admissions. So a
//! replay that the replay book refuses meets the request that passed from the moment the replay
//! book took it, until it is in flight and after: a resend of its client gets no answer, and a
//! copy from another client gets a signed SERVFAIL. A replay never takes a place, so two replays
//! never hide each other, and an update that does not forward takes none, so a replay of it gets
//! BADTIME. That book serves the check of a replay alone. The admission never reads it, so a
//! resend that waits before its check never turns its first copy away.

use std::hash::{BuildHasher, RandomState};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use dns_proto::{Name, tsig};
use resolver::ForwardWay;
use tadoru_core::Transport;
use tadoru_core::destination::DnsListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::{DnsService, QueryContext};

/// The most forwards of updates in flight at once, for the whole service across revisions.
pub const MAX_FORWARDS: usize = 64;

/// The most entries of the book: one for each forward in flight, and room for as many again.
const MOST_ENTRIES: usize = 2 * MAX_FORWARDS;

/// The bounds of the forwards of one service, shared by every clone and kept across a reload.
#[derive(Debug, Clone)]
pub(crate) struct Forwards {
    cap: Arc<Semaphore>,
    book: Arc<Mutex<Book>>,
    hasher: RandomState,
    listeners: Arc<OnceLock<watch::Receiver<Arc<[DnsListener]>>>>,
    /// The holds that the tests of the service set in its TSIG step.
    #[cfg(test)]
    pub(crate) holds: Arc<super::forward::hooks::Holds>,
}

impl Default for Forwards {
    fn default() -> Self {
        Self {
            cap: Arc::new(Semaphore::new(MAX_FORWARDS)),
            book: Arc::default(),
            hasher: RandomState::new(),
            listeners: Arc::default(),
            #[cfg(test)]
            holds: Arc::default(),
        }
    }
}

/// The updates in flight, and the held updates between the TSIG step and their admission that
/// passed the check of their replay and can forward.
#[derive(Debug, Default)]
struct Book {
    flying: Vec<Entry>,
    admitting: Vec<(u64, Entry)>,
    next: u64,
}

/// One update: its identity, and the endpoint, the signer and the ID of its client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    identity: u64,
    client: SocketAddr,
    signer: Name<'static>,
    id: u16,
}

impl Entry {
    /// Whether `other` is a resend of this update by its client.
    fn resent_by(&self, other: &Entry) -> bool {
        self.identity == other.identity
            && self.client == other.client
            && self.id == other.id
            && self.signer == other.signer
    }
}

/// What an update meets in the book.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Met {
    /// Nothing: the update is no copy of one in flight.
    Nothing,
    /// A resend of the client of an update in flight, or, for a replay, in its admission.
    Resend,
    /// The same update from another client in flight: a copy that came back, or a second client.
    Copy,
}

/// The place of an update in the book, which its drop gives back.
#[derive(Debug)]
pub(crate) struct Booked {
    book: Arc<Mutex<Book>>,
    entry: Entry,
}

impl Drop for Booked {
    fn drop(&mut self) {
        let mut book = lock(&self.book);
        if let Some(at) = book.flying.iter().position(|held| *held == self.entry) {
            book.flying.swap_remove(at);
        }
    }
}

/// The place of a held update in the book of admissions, from its TSIG step until its admission
/// or the end of its query. Its release, or its drop, takes it out.
#[derive(Debug)]
pub(crate) struct Admitting {
    book: Arc<Mutex<Book>>,
    serial: u64,
}

impl Admitting {
    /// Take the update out of the book of admissions.
    fn release(&self) {
        let mut book = lock(&self.book);
        book.admitting.retain(|(serial, _)| *serial != self.serial);
    }
}

impl Drop for Admitting {
    fn drop(&mut self) {
        self.release();
    }
}

/// Why an update takes no place in the book.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    Resend,
    Copy,
    Full,
}

fn lock(book: &Mutex<Book>) -> MutexGuard<'_, Book> {
    book.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The TSIG step of a signed update under the lock of the book: the check of its record with its
/// replay, then its place in the book of admissions or what its replay meets, in one step. A
/// replay of it that comes meanwhile waits for the lock, so it never falls between the two. The
/// step holds no await, and the check of a record is short.
pub(crate) struct Step<'a> {
    book: &'a Arc<Mutex<Book>>,
    held: MutexGuard<'a, Book>,
}

impl Step<'_> {
    /// Enter `entry`, a held update that passed the check of its replay in this step and can
    /// forward, in the book of admissions.
    pub(crate) fn publish(&mut self, entry: Entry) -> Admitting {
        let serial = self.held.next;
        self.held.next += 1;
        self.held.admitting.push((serial, entry));
        Admitting {
            book: Arc::clone(self.book),
            serial,
        }
    }

    /// What `entry`, an update that the replay book refused in this step, meets among the updates
    /// in flight and in admission: a resend of its client, a copy from another client, or nothing.
    pub(crate) fn replay_met(&self, entry: &Entry) -> Met {
        let book = &*self.held;
        let held = || {
            book.flying
                .iter()
                .chain(book.admitting.iter().map(|(_, held)| held))
        };
        if held().any(|held| held.resent_by(entry)) {
            return Met::Resend;
        }
        match held().any(|held| held.identity == entry.identity) {
            true => Met::Copy,
            false => Met::Nothing,
        }
    }
}

impl Forwards {
    /// The entry of an update without its TSIG record, `update`, from `ctx`, signed by `signer`.
    pub(crate) fn entry(&self, update: &[u8], ctx: &QueryContext, signer: &Name<'_>) -> Entry {
        let mut zeroed = update.to_vec();
        if let Some(id) = zeroed.get_mut(..2) {
            id.copy_from_slice(&[0, 0]);
        }
        let id = update
            .get(..2)
            .map_or(0, |id| u16::from_be_bytes([id[0], id[1]]));
        Entry {
            identity: self.hasher.hash_one(&zeroed),
            client: ctx.client_endpoint(),
            signer: signer.clone().into_owned(),
            id,
        }
    }

    /// The entry of `message`, an update as it came with its TSIG record, or `None` where its
    /// record does not read.
    pub(crate) fn entry_of_signed(&self, message: &[u8], ctx: &QueryContext) -> Option<Entry> {
        let found = tsig::find(message).ok()??;
        let signer = found.record().name().clone().into_owned();
        Some(self.entry(&tsig::without(&found), ctx, &signer))
    }

    /// Whether a step or an admission holds the lock of the book now, for a test.
    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        self.book.try_lock().is_err()
    }

    /// Take the lock of the book for the TSIG step of a signed update.
    pub(crate) fn step(&self) -> Step<'_> {
        Step {
            book: &self.book,
            held: lock(&self.book),
        }
    }

    /// What `entry` meets among the updates in flight: a resend of its client, a copy, or nothing.
    fn met_in_flight(book: &Book, entry: &Entry) -> Met {
        if book.flying.iter().any(|held| held.resent_by(entry)) {
            return Met::Resend;
        }
        match book
            .flying
            .iter()
            .any(|held| held.identity == entry.identity)
        {
            true => Met::Copy,
            false => Met::Nothing,
        }
    }

    /// The admission of `entry`, in one step under the lock of the book: a resend, then a copy,
    /// both against the updates in flight alone, then the permit of the cap, then the place in the
    /// book. `admitting` is the admission of a signed update, which leaves the book of admissions.
    pub(crate) fn admit(
        &self,
        entry: Entry,
        admitting: Option<&Admitting>,
    ) -> Result<(OwnedSemaphorePermit, Booked), NotAdmitted> {
        let mut book = lock(&self.book);
        let own = admitting.map(|admitting| admitting.serial);
        match Self::met_in_flight(&book, &entry) {
            Met::Resend => return Err(NotAdmitted::Resend),
            Met::Copy => return Err(NotAdmitted::Copy),
            Met::Nothing => {}
        }
        if book.flying.len() >= MOST_ENTRIES {
            return Err(NotAdmitted::Full);
        }
        let permit = Arc::clone(&self.cap)
            .try_acquire_owned()
            .map_err(|_| NotAdmitted::Full)?;
        book.flying.push(entry.clone());
        if let Some(own) = own {
            book.admitting.retain(|(serial, _)| *serial != own);
        }
        Ok((
            permit,
            Booked {
                book: Arc::clone(&self.book),
                entry,
            },
        ))
    }

    /// Whether `address` is a listener of this service for `way`, by the list of every listener
    /// that the binary publishes, read now. A listener counts by the protocol of its socket: UDP
    /// for DNS over UDP, QUIC and HTTP/3, and TCP for DNS over TCP, TLS and HTTPS. An IPv6 address
    /// of a link matches by the rule of [`same`]. A service that the binary gave no list knows no
    /// listener.
    ///
    /// The read takes the lock of the list and lets it go before the send or the write that it
    /// guards. A reload that publishes the primary as a listener between the two lets that one
    /// send or write go: a residual window of at most one send, which the next read closes.
    pub(crate) fn is_listener(&self, address: SocketAddr, way: ForwardWay) -> bool {
        self.listeners.get().is_some_and(|listeners| {
            listeners.borrow().iter().any(|listener| {
                over_udp(listener.transport) == matches!(way, ForwardWay::Udp)
                    && same(listener.address, address)
            })
        })
    }
}

/// Whether the socket of a listener of `transport` is a UDP socket.
const fn over_udp(transport: Transport) -> bool {
    match transport {
        Transport::Udp | Transport::Quic | Transport::Http3 => true,
        Transport::Tcp | Transport::Tls | Transport::Https => false,
    }
}

/// Whether two endpoints are one: the same port and the same address in its canonical form. For
/// an IPv6 address of a link, two scopes that are both named must be the same. A scope of 0 meets
/// every scope, which fails closed: a listener on a device binds its address of a link with no
/// scope, since the configuration refuses a scope with a device.
fn same(listener: SocketAddr, address: SocketAddr) -> bool {
    if listener.port() != address.port()
        || listener.ip().to_canonical() != address.ip().to_canonical()
    {
        return false;
    }
    match (listener, address) {
        (SocketAddr::V6(bound), SocketAddr::V6(asked)) if bound.ip().is_unicast_link_local() => {
            bound.scope_id() == 0 || asked.scope_id() == 0 || bound.scope_id() == asked.scope_id()
        }
        _ => true,
    }
}

impl DnsService {
    /// Know every DNS listener of this service, which the binary publishes after each bind and
    /// each close, so no forward of an update goes to one of them. Once for the service: a second
    /// call keeps the first list.
    pub fn know_listeners(&self, listeners: watch::Receiver<Arc<[DnsListener]>>) {
        let _ = self.inner.forwards.listeners.set(listeners);
    }
}

/// `met`, what a replay met, with its count. A resend of a client whose update is on its way to a
/// primary or in its admission gets no answer, and counts as a duplicate. A copy of an update in
/// flight from another client counts as looped.
pub(crate) fn counted(met: Met) -> Met {
    match met {
        Met::Resend => super::forward::count_outcome(super::forward::DUPLICATE),
        Met::Copy => super::forward::count_outcome(super::forward::LOOPED),
        Met::Nothing => {}
    }
    met
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An IPv6 address of a link is a listener only on the scope of the listener, a scope of 0 meets
    /// every scope, and an address in its IPv4-mapped form is its IPv4 address. Break: compare the
    /// addresses without scope, compare a scope of 0 strictly.
    #[test]
    fn an_address_of_a_link_matches_with_its_scope_alone() {
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        assert!(same(at("[fe80::53%2]:53"), at("[fe80::53%2]:53")));
        assert!(!same(at("[fe80::53%2]:53"), at("[fe80::53%3]:53")));
        // A listener on a device: `[fe80::53]:53` with `device = "eth1"`, which the configuration
        // takes, binds with no scope.
        assert!(same(at("[fe80::53]:53"), at("[fe80::53%2]:53")));
        assert!(same(at("[fe80::53%2]:53"), at("[fe80::53]:53")));
        assert!(same(at("[2001:db8::53]:53"), at("[2001:db8::53]:53")));
        assert!(same(at("192.0.2.53:53"), at("[::ffff:192.0.2.53]:53")));
        assert!(!same(at("192.0.2.53:53"), at("192.0.2.53:54")));
    }

    /// A listener counts by the protocol of its socket: DNS over TLS on TCP, DNS over QUIC on UDP.
    /// Break: match the transport of a plain listener alone.
    #[test]
    fn a_listener_counts_by_the_protocol_of_its_socket() {
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        let forwards = Forwards::default();
        let (_publish, listeners) = watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![
            DnsListener {
                address: at("192.0.2.53:853"),
                transport: Transport::Tls,
            },
            DnsListener {
                address: at("192.0.2.53:8853"),
                transport: Transport::Quic,
            },
        ]));
        forwards.listeners.set(listeners).unwrap();
        assert!(forwards.is_listener(at("192.0.2.53:853"), ForwardWay::Tcp));
        assert!(!forwards.is_listener(at("192.0.2.53:853"), ForwardWay::Udp));
        assert!(forwards.is_listener(at("192.0.2.53:8853"), ForwardWay::Udp));
        assert!(!forwards.is_listener(at("192.0.2.53:8853"), ForwardWay::Tcp));
    }
}
