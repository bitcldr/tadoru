//! The ticket keys of DoQ and DoH3, each with a bounded life (ADR-305).
//!
//! DoQ and DoH3 put a session in a ticket that the client holds, sealed with a key of the server,
//! so rustls never takes early data on them (`08-encrypted-transports/03-doq.md`, "0-RTT"). The
//! ring ticketer of rustls changes its key only when a ticket is sealed or opened, and only one
//! step at a time. So after a quiet stretch of any length its old key still opened a ticket, and
//! RFC 9325 section 3.4 asks that old ticket keys are destroyed.
//!
//! [`Tickets`] keeps generations of keys. Each is one ring ticketer of rustls, so this module seals
//! nothing itself. A generation seals new tickets for [`SEALS`] after it was made and opens them
//! until [`OPENS`] after it was made, by the later of two clocks: the wall clock, which goes on
//! while the machine sleeps, and the monotonic clock, which a change of the wall clock does not
//! move back. So no ticket opens 12 hours or more after its key was made, by either clock. DoQ and
//! DoH3 of one certificate share one ticketer, `crate::quic::TicketKeys`. At most two generations
//! live, and each ring ticketer holds its current key and, once it changed on its own wall clock,
//! the one before: up to four keys of 32 octets for the certificate. A ticketer starts with no
//! key, and the first ticket it seals makes one.
//!
//! Every call drops the generations that ended before it seals or opens, so no call uses one, and
//! so does a task once a minute, so a quiet endpoint holds no ended key for more than a minute.
//! The first generation starts the task, from the runtime that seals it, so a ticketer built
//! outside a runtime gets its task too. A dropped key is freed. ring does not promise to wipe the
//! memory of a key, so nothing here promises it either.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use metrics::counter;
use rustls::server::ProducesTickets;
use tokio::time::Instant;
use tracing::warn;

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

/// A source of new keys: one ring ticketer of rustls in a server.
type Source = fn() -> Result<Arc<dyn ProducesTickets>, rustls::Error>;

/// One moment, on both clocks.
#[derive(Debug, Clone, Copy)]
struct Now {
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
        let wall = now.wall.duration_since(self.born.wall).unwrap_or_default();
        let monotonic = now.monotonic.saturating_duration_since(self.born.monotonic);
        wall.max(monotonic)
    }
}

/// The ticketer of the QUIC endpoints of one certificate, which DoQ and DoH3 share, so the two
/// hold two generations of keys in all (ADR-305). It starts with none, and the first ticket it
/// seals makes the first.
pub(crate) struct Tickets {
    /// Oldest first, [`LIVE`] at most.
    generations: Mutex<Vec<Arc<Generation>>>,
    source: Source,
    /// This ticketer, for the task that drops its ended generations.
    this: Weak<Tickets>,
    /// Whether that task runs.
    purging: AtomicBool,
    /// When the log last said that no key could be made.
    warned: Mutex<Option<Instant>>,
    /// How far a test moved both clocks.
    #[cfg(test)]
    ahead: Mutex<Duration>,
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

impl Tickets {
    /// A ticketer with no key yet. A key that ring cannot draw then costs the tickets of that
    /// moment alone, and not the configuration of the certificate.
    pub(crate) fn new() -> Arc<Self> {
        Self::with_source(ring)
    }

    fn with_source(source: Source) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            generations: Mutex::new(Vec::new()),
            source,
            this: this.clone(),
            purging: AtomicBool::new(false),
            warned: Mutex::new(None),
            #[cfg(test)]
            ahead: Mutex::new(Duration::ZERO),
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
            Now {
                wall: now.wall + ahead,
                monotonic: now.monotonic + ahead,
            }
        };
        now
    }

    /// Move both clocks of this ticketer `by`, for a test.
    #[cfg(test)]
    pub(crate) fn advance(&self, by: Duration) {
        *self.ahead.lock().unwrap_or_else(PoisonError::into_inner) += by;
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

impl ProducesTickets for Tickets {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        u32::try_from(OPENS.as_secs()).unwrap_or(u32::MAX)
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.seal_at(self.now(), plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.open_at(self.now(), cipher)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
