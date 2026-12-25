//! What a stranger is charged for an answer: a client that this server does not resolve for, over
//! plain UDP, where its source can be forged and each answer goes to whoever the datagram names.
//!
//! Two limits hold such answers, and past either one the stranger gets the empty answer with TC
//! set, so a real client asks again over TCP:
//!
//! - The bar of a stranger, per address and eight times it per prefix, in the table of strangers.
//!   It bounds what one victim gets.
//! - One budget of the server, a count of each second for every stranger together. It bounds what
//!   the server sends, where a forger spreads over many victims, each under its bar.
//!
//! The bar is charged first, so a stranger refused there spends nothing of the budget, and one
//! stranger past its bar cannot spend the answers of the others.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use metrics::counter;
use tadoru_core::RateLimits;

use crate::{DnsService, Transport, rate, telemetry};

/// The seconds between two warning lines of one kind, so a flood that lasts writes one line a minute
/// rather than one a second.
const WARNING_EVERY_SECONDS: u64 = 60;

/// Why an answer to a stranger was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The bar of the address or of the prefix of the stranger.
    Client(rate::Over),
    /// The budget of the server, which every stranger shares. `first` where this refusal writes
    /// the warning line.
    Server { first: bool },
}

/// The answers that every stranger got together in the second that runs.
///
/// One atomic word holds the second, counted from `epoch`, in its high half, and the answers of
/// that second in its low half, so a charge reads and moves both at once with no lock. Shared by
/// every clone of the service and kept across a reload.
#[derive(Debug)]
pub(crate) struct ServerBudget {
    /// The zero of the seconds of `spent`.
    epoch: Instant,
    /// The second of the count in the high 32 bits, and the answers charged in it in the low 32.
    spent: AtomicU64,
    /// The second of the last warning line plus one, or zero where none was written yet.
    warned: AtomicU64,
}

impl Default for ServerBudget {
    fn default() -> Self {
        Self::since(Instant::now())
    }
}

impl ServerBudget {
    /// A budget whose seconds count from `epoch`, for a test that fixes the time.
    pub(crate) fn since(epoch: Instant) -> Self {
        Self {
            epoch,
            spent: AtomicU64::new(0),
            warned: AtomicU64::new(0),
        }
    }

    /// Charge one answer at `now` under `per_second` answers a second, or say that the second
    /// has spent them all.
    ///
    /// A charge of a later second starts that second at one. A charge whose `now` reads before the
    /// second of the count, as a thread that took the time before another one charged can, counts
    /// in the second of the count, so the time never runs back. A refusal charges nothing.
    pub(crate) fn charge(&self, per_second: u32, now: Instant) -> Result<(), Refusal> {
        let second = self.second_of(now);
        let mut seen = self.spent.load(Ordering::Acquire);
        loop {
            let (at, count) = unpacked(seen);
            let next = if second > at {
                packed(second, 1)
            } else if count < per_second {
                packed(at, count + 1)
            } else {
                return Err(Refusal::Server {
                    first: self.warns(at),
                });
            };
            match self
                .spent
                .compare_exchange_weak(seen, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(now_seen) => seen = now_seen,
            }
        }
    }

    /// The second of `now` from `epoch`, which holds in 32 bits for 136 years, and stays at the
    /// last one past that.
    fn second_of(&self, now: Instant) -> u32 {
        let seconds = now.saturating_duration_since(self.epoch).as_secs();
        u32::try_from(seconds).unwrap_or(u32::MAX)
    }

    /// Whether a refusal in `second` writes the warning line, by the rule of [`warns`].
    fn warns(&self, second: u32) -> bool {
        warns(&self.warned, u64::from(second))
    }
}

/// Whether an event in `second` writes its warning line: the first one ever, and then the first one
/// a minute or more after the last line. `last` holds the second of that line plus one, or zero
/// where none was written. One caller wins the line where many come at once.
pub(crate) fn warns(last: &AtomicU64, second: u64) -> bool {
    let mark = second.saturating_add(1);
    let held = last.load(Ordering::Acquire);
    let due = held == 0 || mark >= held.saturating_add(WARNING_EVERY_SECONDS);
    due && last
        .compare_exchange(held, mark, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// The second and the count of one word of [`ServerBudget::spent`].
fn unpacked(word: u64) -> (u32, u32) {
    let second = u32::try_from(word >> 32).unwrap_or(u32::MAX);
    let count = u32::try_from(word & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    (second, count)
}

/// One word of [`ServerBudget::spent`] from its second and its count.
fn packed(second: u32, count: u32) -> u64 {
    (u64::from(second) << 32) | u64::from(count)
}

/// The limits that the table of strangers holds a stranger to: the bar of a stranger as the bar of
/// plain UDP, and no other limit. The bypass list is read before the table, by the caller.
pub(crate) fn bar_of(rates: &RateLimits) -> RateLimits {
    RateLimits::off().with_udp_queries(rates.stranger_answers_per_minute().unwrap_or(0))
}

impl DnsService {
    /// Charge one answer to `client`, a stranger, or say what refused it: first the bar of a
    /// stranger, on its address and its prefix in the table of strangers, then the budget of the
    /// server. A client in `rate_bypass` is charged nothing, and a limit at 0 charges nothing of
    /// its own. A method of its own, so a test charges it at a time it fixes.
    pub(crate) fn charge_stranger(
        &self,
        client: IpAddr,
        rates: &RateLimits,
        now: Instant,
    ) -> Result<(), Refusal> {
        if rates.bypasses(client) {
            return Ok(());
        }
        if rates.stranger_answers_per_minute().is_some() {
            self.inner
                .strangers
                .charge_query(client, Transport::Udp, &bar_of(rates), now)
                .map_err(Refusal::Client)?;
        }
        match rates.stranger_answers_per_second() {
            Some(per_second) => self.inner.stranger_budget.charge(per_second, now),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
impl DnsService {
    /// This service with `budget` as its budget of the server, for a test that fixes its second.
    pub(crate) fn with_stranger_budget(mut self, budget: ServerBudget) -> Self {
        std::sync::Arc::make_mut(&mut self.inner).stranger_budget = std::sync::Arc::new(budget);
        self
    }
}

/// The count and the line of an answer past a limit of strangers, which gets an empty answer with
/// TC set rather than silence. The bar of an address or a prefix has the labels and the line of
/// every limit of a client, with a text of its own. The budget of the server is `scope="server"`,
/// with one line a minute at most, which names no client: the many strangers of a flood share it.
pub(crate) fn note_truncated(refusal: Refusal) {
    match refusal {
        Refusal::Client(over) => {
            counter!(
                telemetry::RATE_LIMITED,
                "limit" => over.limit.label(),
                "scope" => over.scope.label(),
            )
            .increment(1);
            if over.first {
                tracing::warn!(
                    key = %over.key,
                    length = over.length,
                    scope = over.scope.label(),
                    limit = over.limit.label(),
                    "a client outside allow_recursion reached a rate limit, and this server \
                     answers what goes past it empty with TC set, so a real client asks again \
                     over TCP"
                );
            }
        }
        Refusal::Server { first } => {
            counter!(
                telemetry::RATE_LIMITED,
                "limit" => rate::Limit::Queries.label(),
                "scope" => SERVER_SCOPE,
            )
            .increment(1);
            if first {
                tracing::warn!(
                    scope = SERVER_SCOPE,
                    limit = rate::Limit::Queries.label(),
                    "the clients outside allow_recursion together reached \
                     rate_stranger_answers_per_second, and this server answers what goes past it \
                     empty with TC set until the second ends, so a real client asks again over TCP"
                );
            }
        }
    }
}

/// The count of a TSIG refusal past a limit of strangers, which gets no answer at all: the counter
/// of the limit, with no line, because the TSIG step logs its refusals on its own.
pub(crate) fn note_dropped(refusal: &Refusal) {
    let (limit, scope) = match refusal {
        Refusal::Client(over) => (over.limit.label(), over.scope.label()),
        Refusal::Server { .. } => (rate::Limit::Queries.label(), SERVER_SCOPE),
    };
    counter!(telemetry::RATE_LIMITED, "limit" => limit, "scope" => scope).increment(1);
}

/// The label `scope` of a refusal by the budget of the server.
const SERVER_SCOPE: &str = "server";

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// 500 answers of one second pass, and the 501st is refused. The next second starts again from
    /// zero. Break: a budget that never refuses, or one that never starts a new second.
    #[test]
    fn a_second_holds_its_answers_and_the_next_one_starts_afresh() {
        let epoch = Instant::now();
        let budget = ServerBudget::since(epoch);
        let at = epoch + Duration::from_millis(1500);
        for sent in 0..500 {
            assert!(budget.charge(500, at).is_ok(), "answer {sent}");
        }
        assert!(matches!(
            budget.charge(500, at),
            Err(Refusal::Server { .. })
        ));
        assert!(
            budget
                .charge(500, epoch + Duration::from_millis(1999))
                .is_err()
        );
        assert!(budget.charge(500, epoch + Duration::from_secs(2)).is_ok());
    }

    /// A charge that reads a time before the second of the count counts in that second, so it is
    /// refused where that second is spent, and it does not move the count back. Break: start a new
    /// second for an earlier time.
    #[test]
    fn a_charge_of_an_earlier_time_counts_in_the_second_that_runs() {
        let epoch = Instant::now();
        let budget = ServerBudget::since(epoch);
        let late = epoch + Duration::from_secs(5);
        assert!(budget.charge(2, late).is_ok());
        assert!(budget.charge(2, epoch).is_ok());
        assert!(budget.charge(2, epoch).is_err());
        assert!(budget.charge(2, late).is_err());
        assert_eq!(unpacked(budget.spent.load(Ordering::Acquire)), (5, 2));
    }

    /// The first refusal writes the line, the refusals of the next minute do not, and the first
    /// one a minute after it does again. Break: a line for each refusal, or for each second.
    #[test]
    fn the_line_comes_once_a_minute() {
        let epoch = Instant::now();
        let budget = ServerBudget::since(epoch);
        let first = |second: u64| {
            let at = epoch + Duration::from_secs(second);
            assert!(budget.charge(1, at).is_ok(), "second {second}");
            match budget.charge(1, at) {
                Err(Refusal::Server { first }) => first,
                other => panic!("second {second}: {other:?}"),
            }
        };
        assert!(first(0));
        assert!(!first(1));
        assert!(!first(59));
        assert!(first(60));
        assert!(!first(61));
        assert!(first(120));
    }

    /// Eight threads, released together, charge one second under a budget of 1000, 400 each:
    /// exactly 1000 pass. Break: a load and a store in place of the exchange.
    #[test]
    fn threads_at_once_never_pass_more_than_the_budget() {
        let epoch = Instant::now();
        let budget = std::sync::Arc::new(ServerBudget::since(epoch));
        // Every worker waits here, so the charges start together and contend.
        let start = std::sync::Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let budget = std::sync::Arc::clone(&budget);
                let start = std::sync::Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    (0..400)
                        .filter(|_| budget.charge(1000, epoch).is_ok())
                        .count()
                })
            })
            .collect();
        // A worker that panicked fails the test rather than counting as zero.
        let passed: usize = threads
            .into_iter()
            .map(|thread| match thread.join() {
                Ok(passed) => passed,
                Err(_) => panic!("a worker panicked"),
            })
            .sum();
        assert_eq!(passed, 1000);
    }

    /// The word holds the second and the count apart, at both ends. Break: a shift of 16.
    #[test]
    fn a_word_keeps_its_second_and_its_count() {
        for (second, count) in [(0, 0), (1, u32::MAX), (u32::MAX, 1), (u32::MAX, u32::MAX)] {
            assert_eq!(unpacked(packed(second, count)), (second, count));
        }
    }
}
