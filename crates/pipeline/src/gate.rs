//! The one point of admission for the queries of one connection
//! (`08-encrypted-transports/07-proxy-protocol.md`).
//!
//! A connection can carry many queries, and a revision can withdraw the trust that a connection
//! was opened under while some of them run. So each connection holds a gate. `DnsService::handle`
//! admits each query through it, and three things close it: a failed trust check, an answer that
//! ends the connection, and an idle shutdown. Once closed, the gate never opens again, and the
//! connection drains: the queries it admitted finish, and no other query starts.
//!
//! Admission and the close are serialized on one lock, with no await inside, so a query that
//! `admit` accepts has its deadline in `latest` before a later `close` returns. The connection
//! task then knows the latest moment an admitted query can still answer.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

/// The gate of one connection. A UDP query has none, because a datagram is no connection.
#[derive(Debug, Default)]
pub struct ConnectionGate {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// Set by the first `close`. A gate that drains admits nothing again.
    draining: bool,
    /// The latest deadline of a query this gate admitted, or `None` before the first one.
    latest: Option<Instant>,
}

impl ConnectionGate {
    /// Admit one query that may run for `allowance`, or `None` where the gate drains.
    ///
    /// The deadline of the query is now plus `allowance`. `latest` keeps the later of it and the
    /// deadlines before it, so a revision that shortens the allowance never lowers the bound of a
    /// drain below a query admitted earlier.
    pub fn admit(&self, allowance: Duration) -> Option<Instant> {
        let mut state = self.lock();
        if state.draining {
            return None;
        }
        let deadline = Instant::now() + allowance;
        state.latest = Some(state.latest.map_or(deadline, |latest| latest.max(deadline)));
        Some(deadline)
    }

    /// Stop admitting, and return the latest deadline of a query admitted before. A second call
    /// changes nothing and returns the same value.
    pub fn close(&self) -> Option<Instant> {
        let mut state = self.lock();
        state.draining = true;
        state.latest
    }

    /// Whether the gate drains. A transport reads it before a read, to save the read of a query
    /// that `handle` would refuse. It guarantees nothing: `admit` is the decision.
    pub fn is_draining(&self) -> bool {
        self.lock().draining
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Many tasks admit while one closes. Every deadline that `admit` gave is at or before the
    /// value `close` returned, and every `admit` after the close is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admission_and_the_close_are_one_order() {
        for _ in 0..50 {
            let gate = Arc::new(ConnectionGate::default());
            let mut admitting = Vec::new();
            for task in 0..8u64 {
                let gate = Arc::clone(&gate);
                admitting.push(tokio::spawn(async move {
                    let mut admitted = Vec::new();
                    for round in 0..200u64 {
                        let allowance = Duration::from_millis(1000 + (task * 200 + round) % 997);
                        match gate.admit(allowance) {
                            Some(deadline) => admitted.push(deadline),
                            None => {
                                // Closed: nothing is admitted again.
                                assert!(gate.admit(allowance).is_none());
                                break;
                            }
                        }
                        tokio::task::yield_now().await;
                    }
                    admitted
                }));
            }
            tokio::task::yield_now().await;
            let latest = gate.close();
            let mut every = Vec::new();
            for task in admitting {
                every.extend(task.await.unwrap());
            }
            if let Some(latest) = latest {
                // A task admitted after the close would carry a deadline past `latest`, or none.
                let after = gate.close();
                assert_eq!(after, Some(latest), "a second close moved the bound");
                for deadline in &every {
                    assert!(*deadline <= latest, "an admitted deadline past the bound");
                }
            } else {
                assert!(every.is_empty(), "admitted before a close that saw none");
            }
            assert!(gate.admit(Duration::from_secs(1)).is_none());
        }
    }

    /// A revision shortens the allowance from 3000 to 1000 milliseconds. The query admitted
    /// before keeps its 3000, and the second does not lower `latest`, so the bound of the drain
    /// follows the first query.
    #[tokio::test(start_paused = true)]
    async fn a_shorter_allowance_never_lowers_the_bound() {
        let gate = ConnectionGate::default();
        let start = Instant::now();
        let first = gate.admit(Duration::from_millis(3000)).unwrap();
        assert_eq!(first, start + Duration::from_millis(3000));
        tokio::time::advance(Duration::from_millis(500)).await;
        let second = gate.admit(Duration::from_millis(1000)).unwrap();
        assert_eq!(second, start + Duration::from_millis(1500));
        assert_eq!(gate.close(), Some(first));
        assert!(gate.is_draining());
    }

    /// A gate closed before any query returns no deadline, and refuses every query after.
    #[test]
    fn a_gate_closed_first_admits_nothing() {
        let gate = ConnectionGate::default();
        assert!(!gate.is_draining());
        assert_eq!(gate.close(), None);
        assert!(gate.admit(Duration::from_secs(1)).is_none());
        assert_eq!(gate.close(), None);
    }
}
