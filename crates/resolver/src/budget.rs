//! The socket budget: how many query sockets and open connections may exist at once.
//!
//! A socket per query makes the port unpredictable, and it makes sockets a resource a client can
//! spend. Dnsmasq and Unbound both cap this for the same reason. Past the ceiling a query is
//! refused rather than queued: a queue here is memory an attacker chooses the size of, and the
//! coalescing of requests is what keeps the real number far below it.
//!
//! An open DoT or DoH connection holds one permit for the life of its socket, and a DoQ endpoint
//! holds one. A query on an open connection takes none.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::UpstreamError;

/// How many query sockets may exist at once, by default.
pub const DEFAULT_MAX_SOCKETS: usize = 1024;

/// How many sockets are in use, and the ceiling they share.
///
/// Shared state rather than a global, so two servers in one process do not spend each other's
/// budget and a test does not spend another test's. A clone shares the count, which is the point:
/// the limit is on sockets, and a clone does not create more file descriptors. The connections of
/// the encrypted upstreams outlive a revision of the configuration, so the binary makes one budget
/// for the run and hands a clone to the client of each revision.
#[derive(Debug, Clone)]
pub struct SocketBudget {
    counts: Arc<Counts>,
}

#[derive(Debug)]
struct Counts {
    in_flight: AtomicUsize,
    limit: usize,
}

impl SocketBudget {
    /// A budget of `limit` sockets.
    pub fn new(limit: usize) -> Self {
        Self {
            counts: Arc::new(Counts {
                in_flight: AtomicUsize::new(0),
                limit,
            }),
        }
    }

    /// The ceiling.
    pub fn limit(&self) -> usize {
        self.counts.limit
    }

    /// The places taken now.
    pub fn in_flight(&self) -> usize {
        self.counts.in_flight.load(Ordering::Relaxed)
    }

    /// A place in the budget, or `NoSocketsLeft` where every place is taken.
    pub(crate) fn acquire(&self) -> Result<Permit, UpstreamError> {
        // Increment only when there is room, rather than incrementing and rolling back. A rollback
        // leaves the count briefly above the limit, and a query arriving in that window is refused
        // even though a socket has just been freed.
        let limit = self.counts.limit;
        self.counts
            .in_flight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |taken| {
                (taken < limit).then_some(taken + 1)
            })
            .map(|_| Permit(self.clone()))
            .map_err(|_| UpstreamError::NoSocketsLeft { limit })
    }
}

impl Default for SocketBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SOCKETS)
    }
}

/// Holds one socket's place in the budget and gives it back on drop.
///
/// A guard rather than a pair of counter calls, because every early return in an attempt would
/// otherwise have to remember to decrement, and one that forgets leaks the budget until a restart.
/// It owns a handle of the budget, so a connection can hold it for as long as its socket lives.
#[derive(Debug)]
pub(crate) struct Permit(SocketBudget);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.counts.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A full budget refuses, a dropped permit makes room, and a clone shares the count.
    #[test]
    fn a_permit_holds_a_place_until_it_drops() {
        let budget = SocketBudget::new(1);
        let held = budget.acquire().unwrap();
        let shared = budget.clone();
        assert!(matches!(
            shared.acquire(),
            Err(UpstreamError::NoSocketsLeft { limit: 1 })
        ));
        drop(held);
        assert!(shared.acquire().is_ok());
    }
}
