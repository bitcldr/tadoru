//! The client of a zone transfer over TLS (RFC 9103) and over QUIC (RFC 9250 section 5.7): the
//! TLS of a secondary zone whose primaries are encrypted, and one connection of a try to one of them.
//!
//! A zone names how it asks its primaries in a [`PrimaryPolicy`]: its entries, the pins of their
//! keys, and whether it shows the client identity of this node. [`ZoneTls`] holds one TLS client
//! configuration for each transport, built once for that policy, so a try an hour later resumes
//! its session. rustls resumes a session only with the verifier and the resolver of the client
//! certificate that made its ticket, so neither is ever made again for one link.
//!
//! The authentication is the Strict profile of RFC 8310 section 5, and nothing weaker:
//!
//! - A zone with no pin checks the chain of the certificate of the primary to the roots of the
//!   machine, its name or its address, and its dates.
//! - A zone with pins checks that the SHA-256 digest of the SubjectPublicKeyInfo of the leaf is one
//!   of them (RFC 7858 section 4.2), and nothing of the chain, the name or the dates. A key above
//!   the leaf never matches, because no chain is checked that would make it count.
//! - Both check that the primary signed the handshake with the key of its leaf.
//!
//! A check that fails ends the try for that primary, and nothing goes out in clear text in its
//! place. TLS 1.3 alone, the ALPN `dot` or `doq`, and no early data.
//!
//! [`UpstreamClient::link`] checks, before anything goes out, that the entry is one of the zone,
//! that the [`ZoneTls`] holds the policy of the try, and that it holds the client identity in force.
//! Where it does not, it builds the [`ZoneTls`] again with empty stores of sessions. So a session
//! made under other pins, other entries or another identity never resumes, because a resumption
//! of TLS 1.3 shows no certificate on either side.
//!
//! [`XotClients`] holds the client identity of the node behind one pointer with a turn that only
//! grows. A replace or a removal moves the turn, and the next link builds again. It also fences the
//! sends of the QUIC sockets that its links made: once [`XotClients::fence`] returns, no send that
//! passed its gate before the call is still in flight.
//!
//! Every send of a link asks the gate of its try at each poll (`crate::gate`), from the first
//! octet of the handshake on. What stays is the one write of a poll whose gate passed just before
//! a revision moved the turn. Over QUIC alone, the socket of a link also reads the deadline of the
//! try at each send, so a send of the drivers of quinn that asks from then on sends nothing. The
//! same window of one send stays: a send whose clock read came before the deadline can still reach
//! `sendto`, and a datagram that the kernel queued can leave later.
//!
//! [`UpstreamClient::link`]: crate::UpstreamClient::link

use std::sync::{Arc, Mutex, PoisonError, RwLock, TryLockError, Weak};

use arc_swap::ArcSwap;
use dns_proto::KeyPin;
use rustls::client::Resumption;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore};
use tadoru_core::EncryptedPrimary;

mod doq;
mod exchange;
mod extended;
mod failed;
mod identity;
pub(crate) mod link;
mod quic;
mod socket;
mod verify;

mod hooks;

pub use exchange::{XotAsk, XotCheckFailed, XotTransferFailed};
pub use extended::Extended;
pub use failed::LinkFailed;
pub use link::Link;
pub use verify::pin_of;

use identity::OneKey;
use verify::{Judged, Refusal};

/// The gate of a try, which the client keeps for the life of each link of the try: the test that a
/// caller answers at each poll of each send, `true` while the revision in force still asks this
/// primary as the try does.
///
/// A gate answers at once. A gated QUIC socket asks it under its own lock and the read lock of
/// the sends of its clients, so a gate takes no lock that a send or a fence can hold, does no I/O,
/// never sends through a gated socket and never calls [`XotClients::fence`]. A debug build
/// refuses the last two.
pub type SharedGate = Arc<dyn Fn() -> bool + Send + Sync>;

/// The ALPN token of a transfer over TLS (RFC 9103 section 7.1).
pub(crate) const ALPN_DOT: &[u8] = b"dot";

/// The ALPN token of DNS over QUIC (RFC 9250 section 4.1).
pub(crate) const ALPN_DOQ: &[u8] = b"doq";

/// The sessions that each configuration keeps, the default of rustls: one for each server name of
/// the zone, and many to spare.
const SESSIONS: usize = 256;

/// The TLS clients of the encrypted primaries of every zone of the process: the roots of the
/// machine, and the client identity of the node with its turn.
///
/// A clone shares the identity.
#[derive(Clone)]
pub struct XotClients {
    inner: Arc<Clients>,
}

struct Clients {
    roots: Arc<RootCertStore>,
    shown: ArcSwap<Shown>,
    /// The last turn of [`Shown`], held while a new one is taken and stored, so the turns go out in
    /// the order in which they were taken.
    order: Mutex<u64>,
    /// The pauses of a show, in a test.
    pauses: hooks::ShowPauses,
    /// Read by each send of a QUIC socket of these clients across its gate and its system call,
    /// and written by a fence.
    sends: Arc<RwLock<()>>,
    /// The fences that ended, which a test build counts.
    fences: Fences,
    /// The pause of a fence that found a send in flight, in a test.
    fence_pause: hooks::FencePause,
}

/// The count of the fences that ended, which only a build of the tests keeps.
#[cfg(any(test, feature = "test-signing"))]
type Fences = std::sync::atomic::AtomicUsize;

/// No count of the fences outside a build of the tests.
#[cfg(not(any(test, feature = "test-signing")))]
type Fences = ();

/// One more fence that ended.
#[cfg(any(test, feature = "test-signing"))]
fn fenced_once(fences: &Fences) {
    fences.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// No count outside a build of the tests.
#[cfg(not(any(test, feature = "test-signing")))]
fn fenced_once(_: &Fences) {}

/// The client identity in force, and its turn.
#[derive(Debug)]
pub(crate) struct Shown {
    turn: u64,
    key: Option<Arc<CertifiedKey>>,
}

impl XotClients {
    /// The clients over the roots of the machine, with no client identity yet.
    pub fn new(roots: Arc<RootCertStore>) -> Self {
        Self {
            inner: Arc::new(Clients {
                roots,
                shown: ArcSwap::from_pointee(Shown { turn: 0, key: None }),
                order: Mutex::new(0),
                pauses: Default::default(),
                sends: Arc::default(),
                fences: Fences::default(),
                fence_pause: Default::default(),
            }),
        }
    }

    /// Put `key` in force as the client identity of the node, or none. The turn moves at each
    /// call, also to none, and the key and its turn are stored in one hold of the lock of the turns.
    /// So a later call always stores a later turn, and the next link of a zone that shows a
    /// certificate builds its configuration again. A caller shows the state that the store of the
    /// identity holds after a change, never a key that it kept from an earlier one.
    pub fn show(&self, key: Option<Arc<CertifiedKey>>) {
        hooks::show_before_lock(&self.inner.pauses);
        let mut last = self
            .inner
            .order
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let turn = last.saturating_add(1);
        *last = turn;
        hooks::show_inside_lock(&self.inner.pauses);
        self.inner.shown.store(Arc::new(Shown { turn, key }));
    }

    /// The client identity in force.
    pub(crate) fn shown(&self) -> Arc<Shown> {
        self.inner.shown.load_full()
    }

    /// Wait until each send of a QUIC socket of these clients that passed its gate before the call
    /// is over. A send that asks its gate after the call reads the gate as it stands then. So once
    /// a caller has shut its gate and the fence returns, no socket of its links sends again.
    ///
    /// A send holds the lock of the sends across one system call that does not block, so the
    /// fence waits that long at most. It blocks its thread, so a caller on a runtime calls it on a
    /// thread of its own, such as one of `spawn_blocking`. The fence covers the sockets of every
    /// user of these clients.
    pub fn fence(&self) {
        hooks::fence_outside_send();
        let sends = &self.inner.sends;
        let fenced = match sends.try_write() {
            Ok(fenced) => fenced,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                hooks::fence_contended(&self.inner.fence_pause);
                sends.write().unwrap_or_else(PoisonError::into_inner)
            }
        };
        drop(fenced);
        fenced_once(&self.inner.fences);
    }

    /// The fences that ended, for a test.
    #[cfg(any(test, feature = "test-signing"))]
    pub fn fences_for_tests(&self) -> usize {
        self.inner.fences.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether no send holds the lock of the sends now, for a test.
    #[cfg(test)]
    pub(crate) fn sends_free_for_tests(&self) -> bool {
        self.inner.sends.try_write().is_ok()
    }

    /// The pause of a fence that finds a send in flight, for a test.
    #[cfg(test)]
    pub(crate) fn fence_pause_for_tests(&self) -> &hooks::FencePause {
        &self.inner.fence_pause
    }

    /// The lock of the sends, which each QUIC socket of these clients reads.
    pub(crate) fn sends(&self) -> Arc<RwLock<()>> {
        Arc::clone(&self.inner.sends)
    }

    /// The pauses of [`XotClients::show`], for a test.
    #[cfg(test)]
    pub(crate) fn pauses_for_tests(&self) -> &hooks::ShowPauses {
        &self.inner.pauses
    }
}

impl std::fmt::Debug for XotClients {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("XotClients")
            .field("turn", &self.shown().turn)
            .finish_non_exhaustive()
    }
}

/// How a secondary zone asks its encrypted primaries: the entries in the order of the file, the
/// pins that apply to each of them, and whether it shows the client identity of this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryPolicy {
    entries: Vec<EncryptedPrimary>,
    pins: Vec<KeyPin>,
    shows_client_certificate: bool,
}

impl PrimaryPolicy {
    /// The policy of a zone: `entries`, the pins of `primary_pins`, and the value of
    /// `primary_client_certificate`.
    pub fn new(
        entries: Vec<EncryptedPrimary>,
        pins: Vec<KeyPin>,
        shows_client_certificate: bool,
    ) -> Self {
        Self {
            entries,
            pins,
            shows_client_certificate,
        }
    }

    /// Whether `primary` is one of the entries.
    fn holds(&self, primary: &EncryptedPrimary) -> bool {
        self.entries.contains(primary)
    }
}

/// The TLS of one secondary zone with encrypted primaries: a configuration for DoT and one for
/// DoQ, each built on its own, each with its own verifier, its own resolver of the client
/// certificate and its own store of sessions, built once by one [`XotClients`], for one policy and
/// one client identity. Neither is a clone of the other, because a clone shares its store of
/// sessions.
pub struct ZoneTls {
    /// The clients that built it: their roots and their identity are the ones it holds.
    owner: Weak<Clients>,
    policy: PrimaryPolicy,
    /// The turn of the identity that the configurations show, where the zone shows one.
    identity: Option<u64>,
    /// Whether the zone shows a certificate and no identity was in force at the build.
    no_identity: bool,
    dot: Built,
    doq: Built,
    /// The configuration of DoQ in the form that quinn takes, over the same store of sessions.
    quic: Arc<quinn::crypto::rustls::QuicClientConfig>,
}

/// One configuration, and the verifier in it whose cell holds the refusal of a handshake.
pub(crate) struct Built {
    config: Arc<ClientConfig>,
    judged: Arc<Judged>,
}

/// A TLS client of a zone that could not be built.
#[derive(Debug, thiserror::Error)]
#[error("the TLS client of the zone could not be built: {0}")]
pub struct ZoneTlsError(#[source] rustls::Error);

impl ZoneTls {
    /// The TLS of a zone of `policy`, with the client identity in force in `clients`.
    ///
    /// # Errors
    ///
    /// [`ZoneTlsError`] where rustls refuses the configuration, which the ring provider and TLS
    /// 1.3 never make it do.
    pub fn new(clients: &XotClients, policy: PrimaryPolicy) -> Result<Self, ZoneTlsError> {
        let shown = clients.shown();
        let (identity, key) = match policy.shows_client_certificate {
            true => (Some(shown.turn), shown.key.clone()),
            false => (None, None),
        };
        let no_identity = policy.shows_client_certificate && key.is_none();
        let resolver: Option<Arc<OneKey>> = key.map(|key| Arc::new(OneKey::new(key)));
        let build =
            |alpn: &[u8]| Built::new(&clients.inner.roots, &policy.pins, resolver.as_ref(), alpn);
        let dot = build(ALPN_DOT)?;
        let doq = build(ALPN_DOQ)?;
        // quinn refuses a configuration without the suite of the initial packets, which ring has.
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&doq.config))
            .map_err(|error| ZoneTlsError(rustls::Error::General(error.to_string())))?;
        Ok(Self {
            owner: Arc::downgrade(&clients.inner),
            policy,
            identity,
            no_identity,
            dot,
            doq,
            quic: Arc::new(quic),
        })
    }

    /// Whether the configurations still fit `policy` and the identity of `clients`: the same
    /// clients, whose roots and key it holds, the same policy, and where it shows a certificate,
    /// the turn of the identity in force. The turns of two clients are not of one order, so a zone
    /// built by others never fits.
    fn fits(&self, clients: &XotClients, policy: &PrimaryPolicy) -> bool {
        std::ptr::eq(self.owner.as_ptr(), Arc::as_ptr(&clients.inner))
            && self.policy == *policy
            && (!policy.shows_client_certificate || self.identity == Some(clients.shown().turn))
    }

    /// The configuration of DoT.
    fn dot(&self) -> &Built {
        &self.dot
    }

    /// The configuration of DoT, to read the count of its full handshakes or seed its cell, in a
    /// test.
    #[cfg(test)]
    pub(crate) fn dot_for_tests(&self) -> &Built {
        &self.dot
    }

    /// The configuration of DoQ.
    fn doq(&self) -> &Built {
        &self.doq
    }

    /// The configuration of DoQ, to read the count of its full handshakes or seed its cell, in a
    /// test.
    #[cfg(test)]
    pub(crate) fn doq_for_tests(&self) -> &Built {
        &self.doq
    }

    /// The configurations of DoT and DoQ, for a test.
    #[cfg(test)]
    pub(crate) fn configs_for_tests(&self) -> [&ClientConfig; 2] {
        [&self.dot.config, &self.doq.config]
    }
}

impl Built {
    /// A configuration of `alpn` that checks by `pins`, or by the chain to `roots` where there is
    /// none, and that shows the key of `resolver` where there is one.
    fn new(
        roots: &Arc<RootCertStore>,
        pins: &[KeyPin],
        resolver: Option<&Arc<OneKey>>,
        alpn: &[u8],
    ) -> Result<Self, ZoneTlsError> {
        let provider = crate::crypto::tls_provider();
        let judged = Arc::new(Judged::new(roots, pins, &provider));
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(ZoneTlsError)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&judged) as _);
        let mut config = match resolver {
            Some(resolver) => builder.with_client_cert_resolver(Arc::clone(resolver) as _),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![alpn.to_vec()];
        config.enable_early_data = false;
        config.resumption = Resumption::in_memory_sessions(SESSIONS);
        Ok(Self {
            config: Arc::new(config),
            judged,
        })
    }

    /// Clear the cell of the verifier before a handshake.
    fn clear(&self) {
        let _ = self.judged.take();
    }

    /// The refusal of the verifier of the last handshake, which leaves the cell empty.
    fn refusal(&self) -> Option<Refusal> {
        self.judged.take()
    }

    /// The full handshakes of this configuration, for a test: a resumed one asks no verifier.
    #[cfg(test)]
    pub(crate) fn verified_for_tests(&self) -> usize {
        self.judged.verified()
    }

    /// Put `refusal` in the cell, as a handshake whose refusal no link read would, for a test.
    #[cfg(test)]
    pub(crate) fn seed_for_tests(&self, refusal: Refusal) {
        self.judged.keep(refusal);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
