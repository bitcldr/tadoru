//! The servers known to refuse the OPT record, per peer and transport, for five minutes.
//!
//! A server that predates EDNS answers a query with an OPT record FORMERR or NOTIMP, with no OPT
//! record of its own, and answers the same question without the record (RFC 6891 sections 6.2.2
//! and 7). Without a memory, every query to it pays both round trips. RFC 6891 section 6.2.2 lets a
//! requestor "cache this knowledge for a brief time", and five minutes is this server's reading of
//! brief: a server that was fixed is noticed within five minutes, and a forged refusal costs no
//! more than five minutes of plain queries, which carry no DO bit and no option a request needed,
//! because `UpstreamClient::edns_required` gates every read and every write.
//!
//! The key is the peer and the transport, not the configured upstream. The peer is the address and
//! port that the upstream was built with, or the name and port of one that a proxy reaches by its
//! name, so two such names have marks of their own (`11-console-parity/08-outbound-proxy.md`).
//! The address is never put in a canonical form, so the key of an upstream of today stays its
//! socket address. A datagram and the
//! stream after it are two transports, and a server can refuse the record over one alone. The
//! table lives as long as the `DnsService` that holds it, so a reload of any setting keeps it. See
//! `docs/02-forwarder-and-cache/01-upstream-client.md`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tadoru_core::Destination;

use crate::upstream::UpstreamProtocol;

/// How long a server is asked without the OPT record after it refused one.
pub const MARK_LIFE: Duration = Duration::from_secs(300);

/// How many marks the table holds. A server that refuses EDNS is rare, and a table that grew with
/// every address would be memory that somebody else's namespace chose the size of.
const MOST_MARKS: usize = 4096;

/// The servers known to refuse the OPT record, by peer and transport, each with the end of its
/// mark.
#[derive(Debug, Default)]
pub struct EdnsMarks {
    held: Mutex<HashMap<(Destination, UpstreamProtocol), Instant>>,
    /// How many entries the table holds, so the common case of none takes no lock. Each lookup
    /// drops the entries that ended, so the count is of live marks at the last lookup.
    count: AtomicUsize,
}

impl EdnsMarks {
    /// Whether `address` refused the OPT record over `protocol` and its mark lives at `now`.
    ///
    /// A lookup drops the marks that ended, so the count falls back to zero once every mark is
    /// over, and the common case of none takes no lock again. A count of entries that never fell
    /// took the lock on every query for the life of the process after one mark (R-UF-007).
    pub fn refuses(&self, address: &Destination, protocol: UpstreamProtocol, now: Instant) -> bool {
        if self.count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let mut held = self.lock();
        held.retain(|_, until| *until > now);
        self.count.store(held.len(), Ordering::Relaxed);
        held.contains_key(&(address.clone(), protocol))
    }

    /// Mark `address` over `protocol` from `now` for [`MARK_LIFE`]. Answers whether it was not
    /// marked already, which is when the client logs it.
    pub fn mark(&self, address: &Destination, protocol: UpstreamProtocol, now: Instant) -> bool {
        let key = (address.clone(), protocol);
        let mut held = self.lock();
        let was = held.get(&key).is_some_and(|until| *until > now);
        if held.len() >= MOST_MARKS && !held.contains_key(&key) {
            // What died goes first, and where nothing did, one mark goes to make room. Forgetting
            // one costs that server two round trips once more.
            held.retain(|_, until| *until > now);
            if held.len() >= MOST_MARKS
                && let Some(any) = held.keys().next().cloned()
            {
                held.remove(&any);
            }
        }
        held.insert(key, now + MARK_LIFE);
        self.count.store(held.len(), Ordering::Relaxed);
        !was
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(Destination, UpstreamProtocol), Instant>> {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::upstream::named;
    use std::net::{Ipv4Addr, SocketAddr};

    fn server(last: u8) -> Destination {
        Destination::Address(SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 53)))
    }

    /// A mark lives five minutes from its proof, and no longer. Break: drop the end, and the
    /// last assertion fails.
    #[test]
    fn a_mark_ends_after_five_minutes() {
        let marks = EdnsMarks::default();
        let start = Instant::now();
        assert!(
            marks.mark(&server(1), UpstreamProtocol::Udp, start),
            "a new mark"
        );
        assert!(
            !marks.mark(&server(1), UpstreamProtocol::Udp, start),
            "the same one"
        );
        let late = start + Duration::from_secs(299);
        assert!(marks.refuses(&server(1), UpstreamProtocol::Udp, late));
        let ended = start + Duration::from_secs(300);
        assert!(!marks.refuses(&server(1), UpstreamProtocol::Udp, ended));
    }

    /// Once every mark has ended, a lookup drops them and the count is zero again, so the next
    /// lookup takes no lock. Break: leave ended marks in the table, and the count stays at one.
    #[test]
    fn an_ended_mark_leaves_the_count_at_zero() {
        let marks = EdnsMarks::default();
        let start = Instant::now();
        marks.mark(&server(1), UpstreamProtocol::Udp, start);
        let ended = start + Duration::from_secs(301);
        assert!(!marks.refuses(&server(2), UpstreamProtocol::Udp, ended));
        assert_eq!(marks.count.load(Ordering::Relaxed), 0);
        assert!(marks.lock().is_empty());
    }

    /// The transport is part of the key: a server that refused the record over the stream is still
    /// asked with it over a datagram, and another address is not marked. Break: key by address
    /// alone, and the datagram reads the mark of the stream.
    #[test]
    fn a_mark_is_one_address_over_one_transport() {
        let marks = EdnsMarks::default();
        let now = Instant::now();
        marks.mark(&server(1), UpstreamProtocol::Tcp, now);
        assert!(marks.refuses(&server(1), UpstreamProtocol::Tcp, now));
        assert!(!marks.refuses(&server(1), UpstreamProtocol::Udp, now));
        assert!(!marks.refuses(&server(2), UpstreamProtocol::Tcp, now));
    }

    /// A full table makes room, dead marks first, and never holds more than its bound.
    /// Break: skip the eviction, and the table grows past 4,096.
    #[test]
    fn a_full_table_stays_at_its_bound() {
        let marks = EdnsMarks::default();
        let now = Instant::now();
        for n in 0..=MOST_MARKS {
            let port = u16::try_from(n % 60_000 + 1).unwrap();
            let address = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), port));
            marks.mark(&Destination::Address(address), UpstreamProtocol::Udp, now);
        }
        assert_eq!(marks.lock().len(), MOST_MARKS);
        assert_eq!(marks.count.load(Ordering::Relaxed), MOST_MARKS);
    }

    /// Two names at one port, and one name at two ports, are three peers. A mark of one over TLS
    /// moves no other peer, no other transport, and no address. Breaks: key by the host alone, and
    /// `a.invalid:443` reads the mark; key by the port alone, and `b.invalid:853` reads it.
    #[test]
    fn a_mark_is_one_named_peer_over_one_transport() {
        let marks = EdnsMarks::default();
        let now = Instant::now();
        assert!(marks.mark(&named("a.invalid", 853), UpstreamProtocol::Tls, now));
        assert!(marks.refuses(&named("a.invalid", 853), UpstreamProtocol::Tls, now));
        assert!(marks.refuses(&named("A.Invalid.", 853), UpstreamProtocol::Tls, now));
        assert!(!marks.refuses(&named("b.invalid", 853), UpstreamProtocol::Tls, now));
        assert!(!marks.refuses(&named("a.invalid", 443), UpstreamProtocol::Tls, now));
        assert!(!marks.refuses(&named("a.invalid", 853), UpstreamProtocol::Https, now));
        let address = Destination::Address(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 853)));
        assert!(!marks.refuses(&address, UpstreamProtocol::Tls, now));
        assert!(marks.mark(&named("b.invalid", 853), UpstreamProtocol::Tls, now));
        assert!(!marks.refuses(&named("a.invalid", 443), UpstreamProtocol::Tls, now));
    }
}
