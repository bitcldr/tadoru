//! What each exchange of the walk leaves behind: a sample of its server, which orders the servers
//! of a zone, and one count for the last hour of the whole walk.
//!
//! The unit of a count is one exchange of the resolver with one server, whatever number of queries
//! it sends. An exchange whose end is known counts once, also where a bound of the walk or a
//! shortage of sockets then ends the walk with no sample. These exchanges count nothing:
//!
//! - one that sent nothing, or that found no socket for its next query;
//! - one that the deadline of the question cut short, because its end is not known;
//! - one with a reply that nobody read, because the walk ended first.
//!
//! One set of counts serves every address, so its size does not grow with the servers that the
//! walk meets.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use metrics::counter;
use tokio::time::Instant;

use super::{Iteration, THROTTLED, Told, replied, told};
use crate::client::Exchange;
use crate::error::UpstreamError;
use crate::recent::{Attempt, Figures, Recent};

/// The counts of a walk that starts now, or none for the walk of a stub and of a probe.
#[derive(Debug, Clone)]
pub(super) struct LastHour(Option<Arc<Recent>>);

impl LastHour {
    pub(super) fn new() -> Self {
        Self(Some(Arc::new(Recent::new(Instant::now()))))
    }

    /// A walk that counts nothing.
    pub(super) const fn off() -> Self {
        Self(None)
    }

    pub(super) fn count(&self, attempt: Attempt) {
        if let Some(recent) = &self.0 {
            recent.record(attempt, Instant::now());
        }
    }
}

/// How an exchange that ended in an error ran, which says what the error means.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ran {
    /// Whether the deadline of the walk cut its wait short of a whole timeout, as whoever set the
    /// timer knew it. The time that went by does not say it, because a late task finds both over.
    cut: bool,
    /// Whether a second query followed a reply, or the bound withheld one after a reply.
    replied: bool,
    /// Whether any reply was read, that of a first query with another allowance included.
    heard: bool,
    /// Whether any query left.
    sent: bool,
}

impl Ran {
    pub(super) fn of(exchange: &Exchange, cut: bool) -> Self {
        Self {
            cut,
            replied: replied(exchange),
            heard: exchange.replied,
            sent: exchange.used.total() > 0,
        }
    }
}

impl Iteration {
    /// What the servers that this walk asked did in the last hour, all of them together, or `None`
    /// for the walk of a stub, which counts nothing. Every clone of the walk counts in the same
    /// place, and a reload carries it over ([`Iteration::keeping`]).
    pub fn last_hour(&self, now: Instant) -> Option<Figures> {
        self.last_hour.0.as_ref().map(|recent| recent.read(now))
    }

    /// This walk for a probe of the server, whose questions and whose lookups of an address count
    /// nothing, those for a server of a stub on the walk from the root included. The caller of the
    /// probe of a stub asks for the DS and DNSKEY records itself, and those lookups can count.
    pub(crate) fn uncounted(&self) -> Self {
        let outside = self.outside.as_deref();
        Self {
            last_hour: LastHour::off(),
            outside: outside.map(|outside| Arc::new(outside.uncounted())),
            ..self.clone()
        }
    }

    /// Record that the walk used a reply of `address` after `rtt`. Each real time comes here.
    pub(super) fn sample(&self, address: IpAddr, rtt: Duration) {
        self.health.record(address, rtt, StdInstant::now());
        self.last_hour.count(Attempt::Answered(rtt));
    }

    /// Record that `address` sent a reply that the walk cannot use.
    pub(super) fn useless(&self, address: IpAddr) {
        self.sink(address);
        self.last_hour.count(Attempt::Failed);
    }

    /// Record that the exchange with `address` ended in `error`.
    pub(super) fn failed(&self, address: IpAddr, error: &UpstreamError, ran: Ran) {
        // A second query follows a reply, so a timeout after it is not silence. Review found a
        // server that truncates and then drops TCP put to rest.
        match (told(error, ran.cut), ran.replied) {
            (Told::Silence, false) => self.silent(address),
            (Told::Silence | Told::UselessReply, _) => self.sink(address),
            (Told::Unreachable, _) => {
                self.health
                    .record_failure(address, self.client.timeout(), StdInstant::now());
            }
            (Told::Nothing, _) => {}
        }
        self.count_error(error, ran);
    }

    /// Count an exchange that ended in `error`, with no sample of its server.
    pub(super) fn count_error(&self, error: &UpstreamError, ran: Ran) {
        let failed = match (error, told(error, ran.cut)) {
            // The bound withheld a query. The reply before it, where one came, was of no use.
            (UpstreamError::Bounded { .. }, _) => ran.replied || ran.heard,
            (_, Told::Silence | Told::UselessReply) => true,
            // Where nothing left, the error is this machine's own.
            (_, Told::Unreachable) => ran.sent,
            (_, Told::Nothing) => false,
        };
        if failed {
            self.last_hour.count(Attempt::Failed);
        }
    }

    /// Record that the walk dropped the exchange with `address`, which it had asked, because another
    /// server answered. `waited` is the sample, where the drop earns one.
    pub(super) fn dropped(&self, address: IpAddr, waited: Option<Duration>) {
        if let Some(waited) = waited {
            self.health
                .record_failure(address, waited, StdInstant::now());
        }
        self.last_hour.count(Attempt::Dropped);
    }

    /// Sample a reply of no use. It is worth the timeout, as silence is, but the machine is up, so
    /// it ends the silence count and a rest.
    fn sink(&self, address: IpAddr) {
        self.health
            .record(address, self.client.timeout(), StdInstant::now());
    }

    /// Sample a silence. The third in a row rests the server for a minute.
    fn silent(&self, address: IpAddr) {
        let now = StdInstant::now();
        if self
            .health
            .record_silence(address, self.client.timeout(), now)
        {
            counter!(THROTTLED).increment(1);
            tracing::debug!(server = %address, "a name server stayed silent, so it rests for a minute");
        }
    }
}
