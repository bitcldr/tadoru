//! What one question may still send to one server address.
//!
//! RFC 9520 section 3.1 says a resolver must not retry a given query to a server address over a
//! given DNS transport more than twice, which is three queries in total. The query is the name,
//! the type and the class. UDP, TCP, DNS over TLS, DNS over HTTPS and DNS over QUIC are five
//! transports (RFC 9520 section 1), so each has a count of its own.
//!
//! An exchange spends from its [`Allowance`] before each query leaves, so no path inside it can
//! pass the bound. That holds for the stream after a truncated datagram, the retry without an OPT
//! record, the steps of the case sequence, and the resend after a lost connection. The caller
//! keeps the allowance of each address and question, and hands the remainder to the next exchange.
//!
//! See `docs/02-forwarder-and-cache/01-upstream-client.md` and
//! `docs/05-recursive-resolver/01-iterative-resolution.md`.

use metrics::counter;

use crate::telemetry::ADDRESS_BOUND;
use crate::upstream::UpstreamProtocol;

/// The queries one question may send to one server address over one transport (RFC 9520
/// section 3.1).
pub const PER_TRANSPORT: u8 = 3;

/// One count for each transport.
const TRANSPORTS: usize = 5;

/// Where `protocol` keeps its count. A `match` with every arm, so a new protocol has to name one.
const fn slot(protocol: UpstreamProtocol) -> usize {
    match protocol {
        UpstreamProtocol::Udp => 0,
        UpstreamProtocol::Tcp => 1,
        UpstreamProtocol::Tls => 2,
        UpstreamProtocol::Https => 3,
        UpstreamProtocol::Quic => 4,
    }
}

/// What one question may still send to one server address, by transport, and at most in all.
///
/// The total is for a caller with a bound of its own on what one exchange spends, which root
/// priming has for the addresses it chases. It does not count toward the address bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowance {
    left: [u8; TRANSPORTS],
    total: u32,
}

impl Allowance {
    /// Three queries on every transport, and no other bound.
    pub const FULL: Self = Self {
        left: [PER_TRANSPORT; TRANSPORTS],
        total: u32::MAX,
    };

    /// How many queries are left over `protocol`.
    pub const fn left(self, protocol: UpstreamProtocol) -> u8 {
        self.left[slot(protocol)]
    }

    /// The most queries in all, over every transport together.
    pub const fn total(self) -> u32 {
        self.total
    }

    /// The same, with no more than `total` queries in all.
    #[must_use]
    pub const fn at_most(mut self, total: u32) -> Self {
        if total < self.total {
            self.total = total;
        }
        self
    }

    /// What is left after `used`.
    #[must_use]
    pub fn after(mut self, used: Used) -> Self {
        for (left, used) in self.left.iter_mut().zip(used.0) {
            *left = left.saturating_sub(used);
        }
        self.total = self.total.saturating_sub(used.total());
        self
    }
}

/// The queries one exchange sent, by transport.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Used([u8; TRANSPORTS]);

impl Used {
    /// One query over `protocol`.
    pub const fn one(protocol: UpstreamProtocol) -> Self {
        let mut used = [0; TRANSPORTS];
        used[slot(protocol)] = 1;
        Self(used)
    }

    /// How many went over `protocol`.
    pub const fn on(self, protocol: UpstreamProtocol) -> u8 {
        self.0[slot(protocol)]
    }

    /// The queries of two exchanges together.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        let mut both = self.0;
        for (sum, more) in both.iter_mut().zip(other.0) {
            *sum = sum.saturating_add(more);
        }
        Self(both)
    }

    /// How many went out in all.
    pub fn total(self) -> u32 {
        self.0.iter().map(|used| u32::from(*used)).sum()
    }

    pub(crate) fn from_counts(counts: [u8; TRANSPORTS]) -> Self {
        Self(counts)
    }
}

/// Which bound withheld a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceiling {
    /// The three queries of one question to one address over one transport.
    Address,
    /// A bound of the caller's own on one exchange.
    Resolution,
}

/// The step of an exchange that the bound on one address stopped, the label of
/// `dns_address_bound_total`. A closed set, so a label cannot drift from the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundStep {
    /// The first query of an exchange, or a whole attempt the forwarder did not start.
    Initial,
    /// The stream after a truncated datagram.
    Stream,
    /// The query without an OPT record, after a server refused the record.
    Plain,
    /// A step of the case sequence: a fresh case over TCP, or the caller's case.
    Case,
    /// The second send of an encrypted query after a lost connection.
    Resend,
    /// The question again without the client subnet option, after a server refused the option.
    Subnet,
}

impl BoundStep {
    /// A stable label for the metric.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Stream => "stream",
            Self::Plain => "plain",
            Self::Case => "case",
            Self::Resend => "resend",
            Self::Subnet => "subnet",
        }
    }

    /// Count one query the bound on one address withheld at this step.
    pub fn refused(self) {
        counter!(ADDRESS_BOUND, "step" => self.label()).increment(1);
    }
}

pub(crate) const fn slot_of(protocol: UpstreamProtocol) -> usize {
    slot(protocol)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ALL: [UpstreamProtocol; 5] = [
        UpstreamProtocol::Udp,
        UpstreamProtocol::Tcp,
        UpstreamProtocol::Tls,
        UpstreamProtocol::Https,
        UpstreamProtocol::Quic,
    ];

    /// Each transport keeps its own count. Spending one leaves the other four whole, which is
    /// what RFC 9520 section 3.1 means by a given transport. TLS and QUIC on one socket are two.
    #[test]
    fn each_transport_keeps_its_own_count() {
        for spent in ALL {
            let left = Allowance::FULL.after(Used::one(spent));
            for protocol in ALL {
                let expected = match protocol == spent {
                    true => 2,
                    false => 3,
                };
                assert_eq!(
                    left.left(protocol),
                    expected,
                    "{spent:?} spent, {protocol:?}"
                );
            }
        }
    }

    /// The count stops at zero, and a total spends with every transport.
    #[test]
    fn a_spent_transport_stays_at_zero() {
        let mut left = Allowance::FULL.at_most(4);
        for _ in 0..5 {
            left = left.after(Used::one(UpstreamProtocol::Udp));
        }
        assert_eq!(left.left(UpstreamProtocol::Udp), 0);
        assert_eq!(left.total, 0);
        assert_eq!(left.left(UpstreamProtocol::Tcp), 3);
    }

    /// Each step counts its refusals under the label the manual names, written here by hand.
    #[test]
    fn every_step_counts_under_its_label() {
        let steps = [
            (BoundStep::Initial, "initial"),
            (BoundStep::Stream, "stream"),
            (BoundStep::Plain, "plain"),
            (BoundStep::Case, "case"),
            (BoundStep::Resend, "resend"),
            (BoundStep::Subnet, "subnet"),
        ];
        for (step, label) in steps {
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            metrics::with_local_recorder(&recorder, || step.refused());
            let rendered = handle.render();
            let series: Vec<&str> = rendered
                .lines()
                .filter(|line| line.starts_with("dns_address_bound_total"))
                .collect();
            assert_eq!(
                series,
                [format!("dns_address_bound_total{{step=\"{label}\"}} 1").as_str()],
                "{step:?}"
            );
        }
    }

    /// A permit dropped before its query left, which is a cancellation, gives back the allowance
    /// and the count together. An attempt that ended before its query left gives back the
    /// allowance and stays counted, as the work of the attempt. A permit kept where the bytes leave
    /// stays counted, the attempt ended or not. Found by review.
    #[test]
    fn a_permit_gives_back_what_its_query_did_not_spend() {
        let tls = UpstreamProtocol::Tls;
        let one = Allowance::FULL.after(Used::one(tls)).after(Used::one(tls));
        let sends = crate::client::Sends::within(one);
        let permit = sends.take(tls, BoundStep::Initial).unwrap();
        assert_eq!(
            sends.take(tls, BoundStep::Resend).err(),
            Some(Ceiling::Address),
            "past the allowance"
        );
        drop(permit);
        assert_eq!((sends.count(), sends.used().on(tls)), (0, 0), "cancelled");
        sends.take(tls, BoundStep::Initial).unwrap().done();
        assert_eq!(
            (sends.count(), sends.used().on(tls)),
            (1, 0),
            "ended unsent"
        );
        let mut kept = sends.take(tls, BoundStep::Initial).unwrap();
        kept.mark_sent();
        kept.done();
        assert_eq!((sends.count(), sends.used().on(tls)), (2, 1), "sent");
    }
}
