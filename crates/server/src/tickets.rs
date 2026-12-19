//! The ticket keys of DoQ and DoH3, each with a bounded life, and the chain of resumptions that
//! each ticket carries, with a bounded life too.
//!
//! DoQ and DoH3 put a session in a ticket that the client holds, sealed with a key of the server,
//! so rustls never takes early data on them. The
//! ring ticketer of rustls changes its key only when a ticket is sealed or opened, and only one
//! step at a time. So after a quiet stretch of any length its old key still opened a ticket, and
//! RFC 9325 section 3.4 asks that old ticket keys are destroyed.
//!
//! [`Tickets`] keeps generations of keys. Each is one ring ticketer of rustls, so this module seals
//! nothing itself. A generation seals new tickets for [`SEALS`] after it was made and opens them
//! until [`OPENS`] after it was made, by the later of two clocks: the wall clock, which goes on
//! while the machine sleeps, and the monotonic clock, which a change of the wall clock does not
//! move back. So no ticket opens 12 hours or more after its key was made, by either clock. DoQ and
//! DoH3 of one certificate share one ticketer where they ask for no client certificate, and a DoQ
//! that asks has one of its own, `crate::quic::TicketKeys`. At most two generations live in each,
//! and each ring ticketer holds its current key and, once it changed on its own wall clock, the
//! one before: up to four keys of 32 octets for each ticketer, eight for the certificate where DoQ
//! asks. A ticketer starts with no key, and the first ticket it seals makes one.
//!
//! Every call drops the generations that ended before it seals or opens, so no call uses one, and
//! so does a task once a minute, so a quiet endpoint holds no ended key for more than a minute.
//! The first generation starts the task, from the runtime that seals it, so a ticketer built
//! outside a runtime gets its task too. A dropped key is freed. ring does not promise to wipe the
//! memory of a key, so nothing here promises it either.
//!
//! A resumption seals a new ticket with the newest key, so the bound of a key alone lets a client
//! that resumes inside every 6 hours resume for ever. So each ticket also carries the start of its
//! chain: the moment of the full handshake that began it, on both clocks, in [`START`] octets in
//! front of the plaintext of rustls, inside the seal, where a client can neither read nor change
//! it. A ticket whose chain is 12 hours old by either clock does not open, as a session of DoT and
//! DoH does not resume (`crate::sessions`). Each connection reaches the keys through a
//! [`Handshake`] of its own, which seals in the earliest start that its connection opened, on each
//! clock apart, or in a new chain where it opened none. The ticketer of a configuration that no
//! connection got a view for is [`Unbound`], which seals and opens nothing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use metrics::counter;
use rustls::server::ProducesTickets;
use tokio::time::Instant;
use tracing::warn;

use crate::sessions::LIFETIME;

/// How long a generation seals new tickets, from the moment it was made.
const SEALS: Duration = Duration::from_secs(6 * 60 * 60);

/// How long a generation opens tickets, from the moment it was made. A ticket it sealed last
/// opens for 6 hours, one it sealed first for 12. The ring ticketer advertised the same 12 hours.
const OPENS: Duration = Duration::from_secs(12 * 60 * 60);

/// How many generations live at once at most.
const LIVE: usize = 2;

/// How often the task drops the generations that ended.
const PURGE: Duration = Duration::from_secs(60);

/// How often the log says, at most, that no new key could be made.
const WARN_EVERY: Duration = Duration::from_secs(60 * 60);

/// The octets of the start of a chain in front of each sealed session: the wall clock in
/// nanoseconds since 1970, then the monotonic clock in nanoseconds since the ticketer was made,
/// each a big-endian `u64`.
const START: usize = 16;

/// A source of new keys: one ring ticketer of rustls in a server.
type Source = fn() -> Result<Arc<dyn ProducesTickets>, rustls::Error>;

/// One moment, on both clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Now {
    wall: SystemTime,
    monotonic: Instant,
}

impl Now {
    fn read() -> Self {
        Self {
            wall: SystemTime::now(),
            monotonic: Instant::now(),
        }
    }

    /// How long after `self` the moment `now` is: the later of the two clocks. A wall clock that
    /// went back counts no time, and the monotonic one still does.
    pub(crate) fn age_at(self, now: Now) -> Duration {
        let wall = now.wall.duration_since(self.wall).unwrap_or_default();
        wall.max(now.monotonic.saturating_duration_since(self.monotonic))
    }

    /// The earlier of `self` and `other` on each clock on its own, so a chain of either ends no
    /// later by either clock. After a step of the wall clock two starts can stand in opposite
    /// orders on the two clocks, so no whole start of the two is the earlier one.
    fn earlier(self, other: Now) -> Now {
        Now {
            wall: self.wall.min(other.wall),
            monotonic: self.monotonic.min(other.monotonic),
        }
    }
}

/// One generation of keys and the moment it was made.
#[derive(Debug)]
struct Generation {
    born: Now,
    keys: Arc<dyn ProducesTickets>,
}

impl Generation {
    /// How old the generation is at `now`: the later of its age on the wall clock and on the
    /// monotonic one. A wall clock that went back counts no age, and the monotonic one holds.
    fn age(&self, now: Now) -> Duration {
        self.born.age_at(now)
    }
}

/// The ticketer of the QUIC endpoints of one certificate, which DoQ and DoH3 share, so the two
/// hold two generations of keys in all. It starts with none, and the first ticket it
/// seals makes the first. A connection seals and opens through a [`Handshake`].
pub(crate) struct Tickets {
    /// Oldest first, [`LIVE`] at most.
    generations: Mutex<Vec<Arc<Generation>>>,
    source: Source,
    /// The moment this ticketer was made, from which a ticket counts the monotonic start of its
    /// chain. A ticket opens in this ticketer alone, so no other origin reads it.
    born: Now,
    /// This ticketer, for the task that drops its ended generations.
    this: Weak<Tickets>,
    /// Whether that task runs.
    purging: AtomicBool,
    /// When the log last said that no key could be made.
    warned: Mutex<Option<Instant>>,
    /// How far a test moved both clocks.
    #[cfg(test)]
    ahead: Mutex<Duration>,
    /// The moment a test fixed both clocks at, which wins over `ahead`.
    #[cfg(test)]
    fixed: Mutex<Option<Now>>,
    /// What the tests read of the seals and opens.
    #[cfg(test)]
    seen: Mutex<Seen>,
    /// Where a test holds the first seal of a view that opened a ticket.
    #[cfg(test)]
    hold: Mutex<Option<Hold>>,
}

/// The seals and opens of one ticketer, for a test.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Seen {
    /// The start of each ticket sealed, in order.
    pub(crate) sealed: Vec<Now>,
    /// The tickets that a live generation opened.
    pub(crate) opened: usize,
    /// Of those, the ones refused because their chain ended.
    pub(crate) ended: usize,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tickets").finish_non_exhaustive()
    }
}

/// The ring ticketer of rustls, as the source of each generation.
fn ring() -> Result<Arc<dyn ProducesTickets>, rustls::Error> {
    rustls::crypto::ring::Ticketer::new()
}

/// What a ticket says of its life, in seconds: the 12 hours that a key opens. A chain can end
/// sooner, and a client that offers a ticket of an ended chain makes a full handshake, as it must.
fn lifetime() -> u32 {
    u32::try_from(OPENS.as_secs()).unwrap_or(u32::MAX)
}

impl Tickets {
    /// A ticketer with no key yet. A key that ring cannot draw then costs the tickets of that
    /// moment alone, and not the configuration of the certificate.
    pub(crate) fn new() -> Arc<Self> {
        Self::with_source(ring)
    }

    fn with_source(source: Source) -> Arc<Self> {
        Self::born_at(source, Now::read())
    }

    fn born_at(source: Source, born: Now) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            generations: Mutex::new(Vec::new()),
            source,
            born,
            this: this.clone(),
            purging: AtomicBool::new(false),
            warned: Mutex::new(None),
            #[cfg(test)]
            ahead: Mutex::new(Duration::ZERO),
            #[cfg(test)]
            fixed: Mutex::new(None),
            #[cfg(test)]
            seen: Mutex::new(Seen::default()),
            #[cfg(test)]
            hold: Mutex::new(None),
        })
    }

    fn generations(&self) -> MutexGuard<'_, Vec<Arc<Generation>>> {
        self.generations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The moment now, on both clocks.
    fn now(&self) -> Now {
        let now = Now::read();
        #[cfg(test)]
        let now = {
            let ahead = *self.ahead.lock().unwrap_or_else(PoisonError::into_inner);
            let fixed = *self.fixed.lock().unwrap_or_else(PoisonError::into_inner);
            fixed.unwrap_or(Now {
                wall: now.wall + ahead,
                monotonic: now.monotonic + ahead,
            })
        };
        now
    }

    /// Fix both clocks of this ticketer at `at`, for a test.
    #[cfg(test)]
    pub(crate) fn fix(&self, at: Now) {
        *self.fixed.lock().unwrap_or_else(PoisonError::into_inner) = Some(at);
    }

    /// The moment this ticketer was made, for a test.
    #[cfg(test)]
    pub(crate) fn born(&self) -> Now {
        self.born
    }

    /// Move both clocks of this ticketer `by`, for a test.
    #[cfg(test)]
    pub(crate) fn advance(&self, by: Duration) {
        *self.ahead.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }

    /// What this ticketer sealed and opened, for a test.
    #[cfg(test)]
    pub(crate) fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Seal `plain` at `now` with the generation that seals, made where none does. `None` where
    /// no new generation could be made, so rustls sends no ticket.
    fn seal_at(&self, now: Now, plain: &[u8]) -> Option<Vec<u8>> {
        let sealing = |generations: &Vec<Arc<Generation>>| {
            generations
                .last()
                .filter(|newest| newest.age(now) < SEALS)
                .map(Arc::clone)
        };
        let found = {
            let mut generations = self.generations();
            generations.retain(|generation| generation.age(now) < OPENS);
            sealing(&generations)
        };
        let generation = match found {
            Some(generation) => generation,
            None => self.renew(now, sealing)?,
        };
        generation.keys.encrypt(plain)
    }

    /// Make a new generation outside the lock, and keep it unless another call made one first.
    fn renew(
        &self,
        now: Now,
        sealing: impl Fn(&Vec<Arc<Generation>>) -> Option<Arc<Generation>>,
    ) -> Option<Arc<Generation>> {
        let made = (self.source)();
        let mut generations = self.generations();
        generations.retain(|generation| generation.age(now) < OPENS);
        if let Some(newest) = sealing(&generations) {
            return Some(newest);
        }
        let keys = match made {
            Ok(keys) => keys,
            Err(error) => {
                drop(generations);
                self.failed(&error);
                return None;
            }
        };
        let generation = Arc::new(Generation { born: now, keys });
        generations.push(Arc::clone(&generation));
        // A wall clock that jumps can leave an older one young. The oldest goes, so its tickets
        // stop opening, and never more than two live.
        while generations.len() > LIVE {
            generations.remove(0);
        }
        drop(generations);
        self.purge_later();
        Some(generation)
    }

    /// Start the task that drops ended generations, once, from the runtime that runs this call.
    /// Where none runs, as in a test, the next generation tries again.
    fn purge_later(&self) {
        if self.purging.load(Ordering::Acquire) {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current()
            && !self.purging.swap(true, Ordering::AcqRel)
        {
            runtime.spawn(purge_while_alive(self.this.clone()));
        }
    }

    /// Drop every generation that ended at `now`.
    fn purge_at(&self, now: Now) {
        self.generations()
            .retain(|generation| generation.age(now) < OPENS);
    }

    /// Count a key that could not be made, and say so at most once an hour.
    fn failed(&self, error: &rustls::Error) {
        counter!(crate::telemetry::QUIC_TICKET_KEY_FAILURES).increment(1);
        let now = Instant::now();
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        if warned.is_none_or(|last| now.saturating_duration_since(last) >= WARN_EVERY) {
            *warned = Some(now);
            warn!(
                %error,
                "cannot make a new ticket key, so new QUIC connections get no ticket to resume"
            );
        }
    }

    /// Open `cipher` at `now` with a generation that still opens, the newest first.
    fn open_at(&self, now: Now, cipher: &[u8]) -> Option<Vec<u8>> {
        let live: Vec<Arc<Generation>> = {
            let mut generations = self.generations();
            generations.retain(|generation| generation.age(now) < OPENS);
            generations.iter().rev().map(Arc::clone).collect()
        };
        live.iter()
            .find_map(|generation| generation.keys.decrypt(cipher))
    }

    /// The octets of `start`, or `None` where they cannot hold it: a wall clock before 1970 or
    /// past the last nanosecond of a `u64`, and a monotonic clock before this ticketer was made or
    /// as far past it. Nothing is clamped, because a clamped start could begin a chain later than
    /// it did.
    fn write_start(&self, start: Now) -> Option<[u8; START]> {
        let wall = start.wall.duration_since(SystemTime::UNIX_EPOCH).ok()?;
        let wall = u64::try_from(wall.as_nanos()).ok()?;
        let monotonic = start
            .monotonic
            .checked_duration_since(self.born.monotonic)?;
        let monotonic = u64::try_from(monotonic.as_nanos()).ok()?;
        let mut octets = [0; START];
        octets[..8].copy_from_slice(&wall.to_be_bytes());
        octets[8..].copy_from_slice(&monotonic.to_be_bytes());
        Some(octets)
    }

    /// The start that `octets` hold, read at `now`, or `None` where it cannot be: a sum past what
    /// a clock holds, or a monotonic start after `now`, which no seal before `now` wrote. A wall
    /// start after `now` can be, after somebody set the wall clock back: its wall age is 0, and the
    /// monotonic clock bounds it.
    fn read_start(&self, now: Now, octets: [u8; START]) -> Option<Now> {
        let [wall, monotonic] = [&octets[..8], &octets[8..]].map(|half| {
            let mut be = [0; 8];
            be.copy_from_slice(half);
            Duration::from_nanos(u64::from_be_bytes(be))
        });
        let wall = SystemTime::UNIX_EPOCH.checked_add(wall)?;
        let monotonic = self.born.monotonic.checked_add(monotonic)?;
        (monotonic <= now.monotonic).then_some(Now { wall, monotonic })
    }

    /// Seal `plain` at `now`, behind the start of its chain. `None` where the start cannot be
    /// written or no key seals, so rustls sends no ticket.
    fn seal_start(&self, now: Now, start: Now, plain: &[u8]) -> Option<Vec<u8>> {
        let head = self.write_start(start)?;
        let mut whole = Vec::with_capacity(START + plain.len());
        whole.extend_from_slice(&head);
        whole.extend_from_slice(plain);
        let sealed = self.seal_at(now, &whole);
        #[cfg(test)]
        if sealed.is_some() {
            self.seen().sealed.push(start);
        }
        sealed
    }

    /// Open `cipher` at `now`: the start of its chain and the plaintext of rustls, where a live
    /// generation opens it, its start can be read, and its chain is younger than 12 hours by
    /// both clocks.
    fn open_start(&self, now: Now, cipher: &[u8]) -> Option<(Now, Vec<u8>)> {
        let whole = self.open_at(now, cipher)?;
        #[cfg(test)]
        {
            self.seen().opened += 1;
        }
        let head = <[u8; START]>::try_from(whole.get(..START)?).ok()?;
        let start = self.read_start(now, head)?;
        if start.age_at(now) >= LIFETIME {
            #[cfg(test)]
            {
                self.seen().ended += 1;
            }
            return None;
        }
        Some((start, whole[START..].to_vec()))
    }

    /// Hold the next seal of a view that opened a ticket, for a test.
    #[cfg(test)]
    pub(crate) fn hold(&self) -> MutexGuard<'_, Option<Hold>> {
        self.hold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Seal `bytes` as they are with the generation that seals, for a test of the read of a start.
    #[cfg(test)]
    pub(crate) fn seal_raw(&self, now: Now, bytes: &[u8]) -> Option<Vec<u8>> {
        self.seal_at(now, bytes)
    }
}

/// Drop the ended generations of `tickets` once a minute, until the ticketer is gone.
async fn purge_while_alive(tickets: Weak<Tickets>) {
    let mut every = tokio::time::interval(PURGE);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let Some(tickets) = tickets.upgrade() else {
            return;
        };
        tickets.purge_at(tickets.now());
    }
}

/// The ticketer as one connection sees it.
///
/// rustls calls a ticketer with a ticket or a plaintext alone, so the ticketer cannot tell one
/// connection from another. So each connection gets a copy of the configuration with a view of
/// its own (`crate::quic::Crypto`). The view keeps the earliest start of the chains of the tickets
/// that its connection opened, on each clock apart, and seals each new ticket of the connection in
/// it, or in a new chain at its seal where it opened none.
///
/// rustls opens each ticket that a client offers until one resumes, and the view cannot learn
/// which one rustls chose. So a full handshake that opened a ticket and refused it seals in the
/// chain of that ticket, which can only end the new ticket sooner. rustls seals only after the
/// client's Finished, so a handshake that fails seals nothing.
#[derive(Debug)]
pub(crate) struct Handshake {
    tickets: Arc<Tickets>,
    /// The earliest start on each clock of what this connection opened.
    start: Mutex<Option<Now>>,
}

impl Handshake {
    /// A view of `tickets` for one connection.
    pub(crate) fn new(tickets: Arc<Tickets>) -> Self {
        Self {
            tickets,
            start: Mutex::new(None),
        }
    }

    fn start(&self) -> MutexGuard<'_, Option<Now>> {
        self.start.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The two signals of a seal that a test holds: the seal says that it is reached, then waits for
/// the test to let it go, or for five seconds.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Hold {
    pub(crate) reached: std::sync::mpsc::Sender<()>,
    pub(crate) go: std::sync::mpsc::Receiver<()>,
}

impl ProducesTickets for Handshake {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let opened = *self.start();
        #[cfg(test)]
        if opened.is_some() {
            let held = self.tickets.hold().take();
            if let Some(hold) = held {
                let _ = hold.reached.send(());
                let _ = hold.go.recv_timeout(Duration::from_secs(5));
            }
        }
        let now = self.tickets.now();
        self.tickets.seal_start(now, opened.unwrap_or(now), plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let (start, plain) = self.tickets.open_start(self.tickets.now(), cipher)?;
        let mut held = self.start();
        *held = Some(held.map_or(start, |held| held.earlier(start)));
        Some(plain)
    }
}

/// The ticketer of a configuration that no connection got a view for: it seals and opens no
/// ticket, so no handshake on it skips the bound of a chain. It says it is enabled, so rustls
/// still keeps early data off.
#[derive(Debug)]
pub(crate) struct Unbound;

impl ProducesTickets for Unbound {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        lifetime()
    }

    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
