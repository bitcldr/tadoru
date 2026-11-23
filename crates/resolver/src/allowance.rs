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

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use metrics::counter;

use crate::offer::Offer;
use crate::telemetry::ADDRESS_BOUND;
use crate::upstream::UpstreamProtocol;

/// The queries one question may send to one server address over one transport (RFC 9520
/// section 3.1).
pub const PER_TRANSPORT: u8 = 3;

/// One count for each transport: the allowance, the queries of an exchange ([`Used`]) and the
/// counts of `Sends` all take this length.
pub(crate) const TRANSPORTS: usize = UpstreamProtocol::ALL.len();

/// Where `protocol` keeps its count. A `match` with every arm, so a new protocol has to name one.
const fn slot(protocol: UpstreamProtocol) -> usize {
    match protocol {
        UpstreamProtocol::Udp => 0,
        UpstreamProtocol::Tcp => 1,
        UpstreamProtocol::Tls => 2,
        UpstreamProtocol::Https => 3,
        UpstreamProtocol::Quic => 4,
        UpstreamProtocol::Http3 => 5,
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

    /// The queries of `counts`, each a protocol and its count, for a test that names a few.
    #[cfg(test)]
    pub(crate) fn of(counts: &[(UpstreamProtocol, u8)]) -> Self {
        let mut used = [0; TRANSPORTS];
        for (protocol, count) in counts {
            used[slot(*protocol)] = *count;
        }
        Self(used)
    }
}

/// Which bound withheld a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceiling {
    /// The three queries of one question to one address over one transport.
    Address,
    /// The queries of the whole resolution, or a bound of the caller's own on one exchange, such
    /// as the chase of root priming.
    Resolution,
}

/// What one resolution may still send, whatever address each query goes to, shared by every
/// exchange of it.
///
/// A query is counted before anything is set up for it. Where it never left, a cancelled attempt
/// gives it back, and a failed one keeps it as work, so no other exchange can take it in between.
/// So the two halves of a hedge spend from one count, and an exchange dropped while it waits, the
/// loser of a hedge or the forwarders of a stub cut short by the deadline, leaves counted what it
/// sent. A test of the bound
/// before each exchange, with the most one exchange can send held back, refused a server that
/// would have answered with one query. Found by review.
///
/// It carries the [`Offer`] of its resolution too, because it is the one value that every exchange
/// of a walk shares: its lookups, its chase, priming and the forwarders of a stub. So each of them
/// offers 1232 once a datagram of the walk that offered more was lost.
#[derive(Debug, Clone)]
pub struct Budget(Arc<Spending>);

#[derive(Debug)]
struct Spending {
    spent: AtomicU32,
    limit: u32,
    offer: Offer,
}

impl Budget {
    pub fn new(limit: u32) -> Self {
        Self::offering(limit, Offer::default())
    }

    /// The same, for a resolution whose datagrams offer what `offer`, the state of its client
    /// question, says. The chase of a forwarded answer hands the offer of the question to the walk
    /// that asks one of its chain questions.
    pub fn offering(limit: u32, offer: Offer) -> Self {
        Self(Arc::new(Spending {
            spent: AtomicU32::new(0),
            limit,
            offer,
        }))
    }

    /// The size that the datagrams of this resolution offer.
    pub fn offer(&self) -> &Offer {
        &self.0.offer
    }

    /// The queries counted so far.
    pub fn spent(&self) -> u32 {
        self.0.spent.load(Ordering::Relaxed)
    }

    /// The queries left before the bound.
    pub fn left(&self) -> u32 {
        self.0.limit.saturating_sub(self.spent())
    }

    /// Count `queries` that no exchange took, such as a test's walk that starts with most of its
    /// bound spent. It needs no room, so nothing that sends a query counts through it: a failed
    /// attempt once did, after giving its query back, and passed the bound. Found by review.
    pub fn add(&self, queries: u32) {
        let _ = self
            .0
            .spent
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |spent| {
                Some(spent.saturating_add(queries))
            });
    }

    /// Count one query before it leaves, where the bound has room for it.
    pub(crate) fn take(&self) -> bool {
        let limit = self.0.limit;
        self.0
            .spent
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |spent| {
                (spent < limit).then_some(spent + 1)
            })
            .is_ok()
    }

    /// Take up to `wanted` queries at once, where the bound has room for them. The group of the
    /// walk takes the first query of each of its members this way, before any member runs. So no
    /// member spends the room of another on a retry. The guard it answers gives back, at its drop,
    /// each query that no `Sends` took from it ([`crate::client::Sends::holding`]).
    pub(crate) fn reserve(&self, wanted: u32) -> Reserved {
        let limit = self.0.limit;
        let mut taken = 0;
        let _ = self
            .0
            .spent
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |spent| {
                taken = wanted.min(limit.saturating_sub(spent));
                (taken > 0).then_some(spent + taken)
            });
        Reserved {
            budget: self.clone(),
            count: taken,
        }
    }

    /// Give back one query counted that never left.
    pub(crate) fn give_back(&self) {
        let _ = self
            .0
            .spent
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |spent| {
                spent.checked_sub(1)
            });
    }
}

/// Queries that a [`Budget`] counted already, for the first queries of the members of a group of
/// the walk ([`Budget::reserve`]). Each `Sends` of a member takes one
/// ([`crate::client::Sends::holding`]). The drop gives back each one that no `Sends` took, so no
/// caller counts them back by hand.
#[derive(Debug)]
#[must_use]
pub(crate) struct Reserved {
    budget: Budget,
    count: u32,
}

impl Reserved {
    /// How many queries it holds now.
    pub(crate) const fn count(&self) -> u32 {
        self.count
    }

    /// Take one of its queries, where one is left.
    pub(crate) fn take_one(&mut self) -> bool {
        match self.count.checked_sub(1) {
            Some(left) => {
                self.count = left;
                true
            }
            None => false,
        }
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let count = std::mem::take(&mut self.count);
        let _ = self
            .budget
            .0
            .spent
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |spent| {
                Some(spent.saturating_sub(count))
            });
    }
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

    const ALL: [UpstreamProtocol; TRANSPORTS] = UpstreamProtocol::ALL;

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

    /// A permit dropped before its query left, which is a cancellation, gives back the allowance,
    /// the budget and the count together. An attempt that ended before its query left gives back
    /// the allowance, and keeps the count and the budget, as the work of the attempt. A permit kept
    /// where the bytes leave stays counted, the attempt ended or not. Found by review.
    #[test]
    fn a_permit_gives_back_what_its_query_did_not_spend() {
        let tls = UpstreamProtocol::Tls;
        let one = Allowance::FULL.after(Used::one(tls)).after(Used::one(tls));
        let budget = Budget::new(5);
        let sends = crate::client::Sends::within(one).spending(&budget);
        let permit = sends.take(tls, BoundStep::Initial).unwrap();
        assert_eq!(
            sends.take(tls, BoundStep::Resend).err(),
            Some(Ceiling::Address),
            "past the allowance"
        );
        drop(permit);
        assert_eq!(
            (sends.count(), sends.used().on(tls), budget.spent()),
            (0, 0, 0),
            "cancelled"
        );
        sends.take(tls, BoundStep::Initial).unwrap().done();
        assert_eq!(
            (sends.count(), sends.used().on(tls), budget.spent()),
            (1, 0, 1),
            "ended unsent"
        );
        let mut kept = sends.take(tls, BoundStep::Initial).unwrap();
        kept.mark_sent();
        kept.done();
        assert_eq!(
            (sends.count(), sends.used().on(tls), budget.spent()),
            (2, 1, 2),
            "sent"
        );
    }

    /// The budget of the resolution refuses at its bound, whatever the allowance of the address
    /// still holds, and the refusal leaves the allowance as it was.
    #[test]
    fn the_budget_refuses_at_its_bound() {
        let udp = UpstreamProtocol::Udp;
        let budget = Budget::new(1);
        let sends = crate::client::Sends::default().spending(&budget);
        sends.take(udp, BoundStep::Initial).unwrap().mark_sent();
        assert_eq!(
            sends.take(udp, BoundStep::Initial).err(),
            Some(Ceiling::Resolution)
        );
        assert_eq!(
            (sends.used().on(udp), budget.spent(), budget.left()),
            (1, 1, 0)
        );
        // A second exchange of the same resolution shares the count.
        let other = crate::client::Sends::default().spending(&budget);
        assert_eq!(
            other.take(udp, BoundStep::Initial).err(),
            Some(Ceiling::Resolution)
        );
    }
}

/// The exchange held to its allowance, against a server that answers by a script.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod exchange_tests {
    use super::*;
    use crate::client::{Ask, OnMismatch, Sends, UpstreamClient};
    use crate::error::UpstreamError;
    use crate::request::{Recursion, Request};
    use crate::scripted::{Act, Over, Scripted};
    use crate::upstream::UpstreamAddress;
    use dns_proto::{Class, Message, Name, Question, RData, Rcode, RecordType};
    use std::time::Duration;

    const REAL: [u8; 4] = [192, 0, 2, 7];

    fn request() -> Request<'static> {
        Request::new(Question {
            name: Name::parse(b"\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        })
    }

    /// `allowance` less `udp` datagrams and `tcp` streams.
    fn less(udp: u8, tcp: u8) -> Allowance {
        Allowance::FULL.after(Used::of(&[
            (UpstreamProtocol::Udp, udp),
            (UpstreamProtocol::Tcp, tcp),
        ]))
    }

    /// One exchange with `server` under `allowance`, its server's counts, and the refusals
    /// counted at each step.
    async fn exchanged(
        client: &UpstreamClient,
        server: &Scripted,
        allowance: Allowance,
    ) -> (crate::client::Exchange, (usize, usize), String) {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let sends = Sends::within(allowance);
        let asked = request();
        let address = UpstreamAddress::plain(server.address);
        let asking = client.exchange_counted(
            Ask {
                request: &asked,
                protocol: UpstreamProtocol::Udp,
                address: &address,
                deadline: tokio::time::Instant::now() + Duration::from_secs(2),
                recursion: Recursion::Clear,
                on_mismatch: OnMismatch::Escalate,
            },
            &sends,
        );
        let exchange = metrics::with_local_recorder(&recorder, || {
            tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(asking))
        });
        let refused = handle
            .render()
            .lines()
            .filter(|line| line.starts_with(crate::telemetry::ADDRESS_BOUND))
            .collect::<Vec<_>>()
            .join("\n");
        (exchange, server.counts(), refused)
    }

    /// Two exchanges of one walk race for its last query, and the bound holds whichever wins. One
    /// that takes the last query holds it while its query waits, so a DNS over TLS query to a port
    /// that refuses the connection, asked meanwhile, sends nothing and charges nothing. One that
    /// takes it and fails before its query leaves keeps it, as the work of its attempt, so the
    /// exchange after it is refused. A failed attempt once charged its work after the fact, with no
    /// place in the budget, and the budget then passed its bound. Found by review.
    #[tokio::test]
    async fn two_exchanges_racing_for_the_last_query_stay_inside_the_budget() {
        let peer = crate::dot::tests::peer(crate::dot::tests::NAME).await;
        let client = UpstreamClient::new().with_encrypted(crate::Encrypted::new(
            &crate::TlsClients::new(peer.roots.clone()).unwrap(),
        ));
        let (_refused, closed) = crate::scripted::closed_tcp();
        let refusing =
            crate::upstream::Upstream::tls(peer.address.server_name().cloned().unwrap(), [closed]);
        let refusing = refusing.addresses()[0].clone();
        // A server that hears and never answers holds a query while it waits.
        let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let waiting = UpstreamAddress::plain(silent.local_addr().unwrap());
        let asked = request();
        let (before, after) = (Budget::new(1), Budget::new(1));
        let (holds, races) = (
            Sends::default().spending(&before),
            Sends::default().spending(&before),
        );
        let (fails, follows) = (
            Sends::default().spending(&after),
            Sends::default().spending(&after),
        );
        let ask = |protocol, address, sends| {
            client.exchange_counted(
                Ask {
                    request: &asked,
                    protocol,
                    address,
                    deadline: tokio::time::Instant::now() + Duration::from_millis(300),
                    recursion: Recursion::Clear,
                    on_mismatch: OnMismatch::Escalate,
                },
                sends,
            )
        };
        let spent = |reply: &Result<Message<'static>, UpstreamError>| {
            matches!(
                reply,
                Err(UpstreamError::Bounded {
                    ceiling: Ceiling::Resolution,
                    ..
                })
            )
        };

        // The datagram first: it takes the last query, and the TLS query asked while it waits is
        // refused before it connects.
        let budget = &before;
        let holding = ask(UpstreamProtocol::Udp, &waiting, &holds);
        tokio::pin!(holding);
        tokio::select! {
            _ = &mut holding => panic!("the silent server answered"),
            () = async {
                while budget.spent() == 0 {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        let refused = ask(UpstreamProtocol::Tls, &refusing, &races).await;
        assert!(spent(&refused.reply), "{:?}", refused.reply);
        assert_eq!((refused.queries, budget.spent()), (0, 1));
        let timed_out = holding.await;
        assert_eq!((timed_out.queries, budget.spent()), (1, 1));

        // The TLS query first: it takes the last query and fails at the connect, and keeps it, so
        // the datagram after it is refused.
        let budget = &after;
        let failed = ask(UpstreamProtocol::Tls, &refusing, &fails).await;
        assert!(!spent(&failed.reply), "{:?}", failed.reply);
        assert_eq!(
            (failed.queries, failed.used, budget.spent()),
            (1, Used::default(), 1)
        );
        let refused = ask(UpstreamProtocol::Udp, &waiting, &follows).await;
        assert!(spent(&refused.reply), "{:?}", refused.reply);
        assert_eq!((refused.queries, budget.spent()), (0, 1));
    }

    /// A resend after a lost connection that never left, because its new connection was refused,
    /// keeps its place in the budget, as a first send does. So the exchange after it, which would
    /// pass the bound, is refused. Such a resend was given back as if it had been cancelled, the
    /// exchange charged one query for two places, and the walk then did more than its bound
    /// counted. Found by review.
    #[tokio::test]
    async fn a_resend_that_never_left_keeps_its_place_in_the_budget() {
        use crate::dot::tests::{NAME, peer, read_frame, write_frame};
        let mut peer = peer(NAME).await;
        let client = UpstreamClient::new().with_encrypted(crate::Encrypted::new(
            &crate::TlsClients::new(peer.roots.clone()).unwrap(),
        ));
        let address = peer.address.clone();
        let mut streams =
            std::mem::replace(&mut peer.streams, tokio::sync::mpsc::unbounded_channel().1);
        // The server echoes the first query, which proves the connection answers, and closes on
        // the second once it read it.
        let (echoed, heard) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut stream = streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &frame).await;
            let _ = echoed.send(());
            read_frame(&mut stream).await.unwrap();
        });
        let asked = request();
        let ask = |protocol, address, sends| {
            client.exchange_counted(
                Ask {
                    request: &asked,
                    protocol,
                    address,
                    deadline: tokio::time::Instant::now() + Duration::from_secs(2),
                    recursion: Recursion::Clear,
                    on_mismatch: OnMismatch::Escalate,
                },
                sends,
            )
        };
        let (warm, budget) = (Sends::default(), Budget::new(2));
        let (lost, after) = (
            Sends::default().spending(&budget),
            Sends::default().spending(&budget),
        );
        // The echo is no answer, but it opens the connection, outside the budget.
        let _ = ask(UpstreamProtocol::Tls, &address, &warm).await;
        heard.await.unwrap();
        // No new connection gets in.
        peer.accepting.abort();
        let _ = (&mut peer.accepting).await;

        let failed = ask(UpstreamProtocol::Tls, &address, &lost).await;
        assert!(failed.reply.is_err());
        assert_eq!(
            (
                failed.queries,
                failed.used.on(UpstreamProtocol::Tls),
                budget.spent()
            ),
            (2, 1, 2),
            "the send that left, and the resend that did not"
        );
        let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let waiting = UpstreamAddress::plain(silent.local_addr().unwrap());
        let refused = ask(UpstreamProtocol::Udp, &waiting, &after).await;
        assert!(
            matches!(
                refused.reply,
                Err(UpstreamError::Bounded {
                    ceiling: Ceiling::Resolution,
                    ..
                })
            ),
            "{:?}",
            refused.reply
        );
        assert_eq!((refused.queries, budget.spent()), (0, 2));
    }

    fn address_of(exchange: &crate::client::Exchange) -> Option<RData<'static>> {
        exchange
            .reply
            .as_ref()
            .ok()
            .and_then(|reply| reply.answers.first())
            .map(|record| record.rdata.clone())
    }

    /// An exchange to an address with no datagram left of the question sends nothing, and counts
    /// the refusal of its first query.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_exchange_with_nothing_left_sends_nothing() {
        let script = |_: Over, _: usize, _: bool| Act::Answer(REAL);
        let client = UpstreamClient::new();
        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, refused) = exchanged(&client, &server, less(3, 0)).await;
        assert!(
            matches!(
                exchange.reply,
                Err(UpstreamError::Bounded {
                    replied: false,
                    ceiling: Ceiling::Address,
                    ..
                })
            ),
            "{:?}",
            exchange.reply
        );
        assert_eq!((exchange.queries, counts), (0, (0, 0)));
        assert_eq!(refused, "dns_address_bound_total{step=\"initial\"} 1");
    }

    /// A query that fails before it leaves, here for want of a socket, spends nothing of the
    /// allowance of the address. The budget of the resolution counts the attempt, which is work.
    /// The first version took the allowance before the socket, so such a failure spent it. Found
    /// by review.
    #[tokio::test]
    async fn a_query_that_never_left_spends_no_allowance() {
        let client = UpstreamClient::new().with_max_sockets(0);
        let budget = Budget::new(10);
        let sends = Sends::default().spending(&budget);
        let address = UpstreamAddress::plain(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            9,
        )));
        let exchange = client
            .exchange_counted(
                Ask {
                    request: &request(),
                    protocol: UpstreamProtocol::Udp,
                    address: &address,
                    deadline: tokio::time::Instant::now() + Duration::from_secs(1),
                    recursion: Recursion::Clear,
                    on_mismatch: OnMismatch::Escalate,
                },
                &sends,
            )
            .await;
        assert!(
            matches!(exchange.reply, Err(UpstreamError::NoSocketsLeft { .. })),
            "{:?}",
            exchange.reply
        );
        assert_eq!(exchange.used, Used::default());
        assert_eq!((exchange.queries, sends.count(), budget.spent()), (1, 1, 1));
    }

    /// A truncated datagram is followed by a stream only where the address has a stream left. A
    /// truncated reply is not an answer, so the exchange fails, and the failure says a reply came.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stream_after_a_truncated_datagram_waits_for_the_allowance() {
        let script = |over: Over, _: usize, _: bool| match over {
            Over::Udp => Act::Truncate,
            Over::Tcp => Act::Answer(REAL),
        };
        let client = UpstreamClient::new();
        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, refused) = exchanged(&client, &server, less(0, 3)).await;
        assert!(
            matches!(
                exchange.reply,
                Err(UpstreamError::Bounded { replied: true, .. })
            ),
            "{:?}",
            exchange.reply
        );
        assert_eq!((exchange.queries, counts), (1, (1, 0)));
        assert_eq!(refused, "dns_address_bound_total{step=\"stream\"} 1");

        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, refused) = exchanged(&client, &server, Allowance::FULL).await;
        assert_eq!(address_of(&exchange), Some(RData::A(REAL.into())));
        assert_eq!((exchange.queries, counts), (2, (1, 1)));
        assert_eq!(refused, "", "a full allowance refuses nothing");
    }

    /// The question again without an OPT record goes out only where the address has a datagram
    /// left. Without one, the refusal of the record is what the server said.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_retry_without_an_opt_record_waits_for_the_allowance() {
        let script = |_: Over, _: usize, edns: bool| match edns {
            true => Act::Code(Rcode::FORMERR),
            false => Act::Answer(REAL),
        };
        let client = UpstreamClient::new();
        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, refused) = exchanged(&client, &server, less(2, 0)).await;
        assert_eq!(
            exchange.reply.as_ref().map(Message::rcode).ok(),
            Some(Rcode::FORMERR)
        );
        assert_eq!(counts, (1, 0));
        assert_eq!(refused, "dns_address_bound_total{step=\"plain\"} 1");

        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, _) = exchanged(&client, &server, Allowance::FULL).await;
        assert_eq!(address_of(&exchange), Some(RData::A(REAL.into())));
        assert_eq!(counts, (2, 0));
    }

    /// The case sequence stops where the address has no stream left. The reply in another case
    /// stands as the failure. With a stream left, the caller's case gets the answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_case_sequence_stops_at_the_allowance() {
        // Every reply rewrites the case, except a stream that is not the first.
        let script = |over: Over, at: usize, _: bool| match (over, at) {
            (Over::Tcp, 2..) => Act::Answer(REAL),
            _ => Act::Flipped(REAL),
        };
        let client = UpstreamClient::new().with_case_randomisation(true);
        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, refused) = exchanged(&client, &server, less(0, 2)).await;
        assert!(
            matches!(exchange.reply, Err(UpstreamError::CaseMismatch { .. })),
            "{:?}",
            exchange.reply
        );
        assert_eq!(counts, (1, 1));
        assert_eq!(refused, "dns_address_bound_total{step=\"case\"} 1");

        let client = UpstreamClient::new().with_case_randomisation(true);
        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, _) = exchanged(&client, &server, Allowance::FULL).await;
        assert_eq!(address_of(&exchange), Some(RData::A(REAL.into())));
        assert_eq!(counts, (1, 2));
    }

    /// The longest exchange there is: a datagram and its stream, both again without the OPT record,
    /// and one more stream in the caller's case. Two datagrams and three streams, which is
    /// [`crate::Exchange::MOST_QUERIES`], and inside the allowance of three per transport.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_exchange_sends_five_at_most() {
        let script = |over: Over, at: usize, edns: bool| match (over, edns, at) {
            (Over::Udp, _, _) => Act::Truncate,
            (Over::Tcp, true, _) => Act::Code(Rcode::FORMERR),
            (Over::Tcp, false, 2) => Act::Flipped(REAL),
            (Over::Tcp, false, _) => Act::Answer(REAL),
        };
        let client = UpstreamClient::new().with_case_randomisation(true);
        let server = Scripted::serve(Box::new(script)).await;
        let (exchange, counts, refused) = exchanged(&client, &server, Allowance::FULL).await;
        assert_eq!(address_of(&exchange), Some(RData::A(REAL.into())));
        assert_eq!((exchange.queries, counts), (5, (2, 3)));
        assert_eq!(exchange.queries, crate::client::Exchange::MOST_QUERIES);
        assert_eq!(
            exchange.used,
            Used::of(&[(UpstreamProtocol::Udp, 2), (UpstreamProtocol::Tcp, 3)])
        );
        assert_eq!(refused, "");
    }
}
