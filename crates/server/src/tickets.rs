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
//! Every call drops the generations that ended before it seals or opens, so no call uses one. A
//! quiet endpoint keeps an ended key in memory until its next call. A dropped key is freed. ring
//! does not promise to wipe the memory of a key, so nothing here promises it either.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use rustls::server::ProducesTickets;
use tokio::time::Instant;

/// How long a generation seals new tickets, from the moment it was made.
const SEALS: Duration = Duration::from_secs(6 * 60 * 60);

/// How long a generation opens tickets, from the moment it was made. A ticket it sealed last
/// opens for 6 hours, one it sealed first for 12. The ring ticketer advertised the same 12 hours.
const OPENS: Duration = Duration::from_secs(12 * 60 * 60);

/// How many generations live at once at most.
const LIVE: usize = 2;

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
        Arc::new(Self {
            generations: Mutex::new(Vec::new()),
            source,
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
        let keys = made.ok()?;
        let generation = Arc::new(Generation { born: now, keys });
        generations.push(Arc::clone(&generation));
        // A wall clock that jumps can leave an older one young. The oldest goes, so its tickets
        // stop opening, and never more than two live.
        while generations.len() > LIVE {
            generations.remove(0);
        }
        Some(generation)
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
