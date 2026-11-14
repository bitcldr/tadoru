//! Transport adapters: UDP, TCP, DNS over TLS and DNS over HTTPS now, DNS over QUIC later in
//! phase 08.
//!
//! An adapter reads bytes from a socket, calls `pipeline::DnsService`, and writes
//! the answer back. No DNS logic lives here. What differs between transports is
//! framing, timeouts, and how many messages share a connection. DNS over TLS adds
//! a handshake and then uses the connection loop of [`tcp`] unchanged.
//!
//! Every transport shares one rule about a failed read or accept, which
//! [`Failures`] holds: the listener stays open, whatever the error was.
//!
//! See `docs/01-wire-format-and-transports/05-udp-transport.md`,
//! `06-tcp-transport.md` and `docs/08-encrypted-transports/01-dot.md`.

use std::io;
use std::time::Duration;

use metrics::counter;
use tracing::{debug, warn};

pub mod device;
pub mod doq;
pub mod handle;
pub mod http3;
pub mod https;
pub mod proxy;
pub mod quic;
mod sessions;
pub mod tcp;
pub mod telemetry;
#[cfg(test)]
mod testing;
mod tickets;
pub mod tls;
pub mod udp;

/// A socket of the family of the address of `entry`, bound to its device where it names one, and
/// not bound to an address yet. An IPv6 socket is IPv6 only (`IPV6_V6ONLY`), so the kernel never
/// hands it an IPv4 client in the mapped form `::ffff:192.0.2.1`, and it refuses a bind to a
/// mapped address. Every listener of DNS opens its socket here
/// (`04-blocking-and-first-deploy/05-client-identity.md`), and binds it with [`device::bind`].
///
/// The device comes first, before any other option and before the bind, so the kernel checks the
/// address of the bind in the routing table of the device (`11-console-parity/06-transport-
/// settings.md`).
pub(crate) fn listening_socket(
    entry: &tadoru_core::ListenEntry,
    kind: socket2::Type,
    protocol: socket2::Protocol,
) -> io::Result<socket2::Socket> {
    let address = entry.address();
    let socket = socket2::Socket::new(socket2::Domain::for_address(address), kind, Some(protocol))?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    device::set(&socket, entry)?;
    Ok(socket)
}

/// The peer a socket of `transport` reported, or `None` where its address is in the IPv4-mapped
/// form. No socket of [`listening_socket`] gives a real client in that form, so such a peer is a
/// forged IPv6 source. The caller drops what it sent, and this counts it in
/// [`pipeline::telemetry::FORGED_PEERS`] (`04-blocking-and-first-deploy/05-client-identity.md`).
pub(crate) fn peer_of(
    reported: std::net::SocketAddr,
    transport: &'static str,
) -> Option<pipeline::PeerAddress> {
    let peer = pipeline::PeerAddress::new(reported);
    if peer.is_none() {
        counter!(pipeline::telemetry::FORGED_PEERS, "transport" => transport).increment(1);
        debug!(%reported, transport, "dropped a peer in the IPv4-mapped form");
    }
    peer
}

/// How long a listener that is making no progress waits before it tries again.
///
/// Short, and review is the reason. A failed accept can take a connection out of
/// the kernel's queue, so a good connection waits behind every bad one. At one
/// millisecond a thousand bad entries cost a second. An earlier draft waited 50
/// milliseconds, which made the same queue cost 45 seconds.
///
/// One millisecond is still 1000 attempts a second rather than millions, which is
/// what keeps a stuck loop off its core.
const BUSY_WAIT: Duration = Duration::from_millis(1);

/// How many failures in a row a listener absorbs before it starts waiting.
///
/// The wait must never slow a listener that is working. Rust names a kind for
/// some of the errors that describe one peer and leaves the rest
/// `Uncategorized`, which is also where a full descriptor table lands, so the
/// error alone cannot say which happened. Review found five such errnos that
/// Linux reports from `accept` and asks a caller to retry.
///
/// This is the number that makes the difference harmless. A failure with a
/// success anywhere near it costs nothing. 100 failures in a row with nothing
/// read or accepted between them is a loop making no progress, and there one
/// millisecond costs nothing either.
const FAILURES_BEFORE_WAITING: u32 = 100;

/// How many failures a run writes a second warning after.
///
/// 10000 of them past the threshold is about ten seconds of waiting. One line per
/// failure is a second denial of service this server performs on itself, and
/// silence leaves a stuck listener looking like an idle one.
const WARN_EVERY: u32 = 10_000;

/// True for an error about one peer rather than about this socket.
///
/// A UDP socket reports the first four from its error queue, which describe a
/// datagram this server already sent. An accept reports `ConnectionAborted` for
/// a client that went away between the handshake and the accept, and Linux
/// reports a pending network error of the new connection the same way. The
/// socket is still usable in every case, so the next call is worth making at
/// once.
fn is_peer_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::Interrupted
    )
}

/// The failures one listener loop has seen since its last success.
///
/// A loop that returned on the first error it did not recognize gave up a whole
/// transport for one aborted connection, and `main.rs` ends the process with it.
/// Nothing here ends a listener now. Review argued that half as well: a restart
/// under descriptor pressure drops a thousand healthy connections and frees
/// nothing the machine wants, and systemd stops restarting after five tries. So
/// the loop keeps reading, and this counts how long it has read nothing.
///
/// What that gives up is the one error a retry cannot fix. A closed descriptor
/// fails every call, and this loop tries for ever rather than reporting it.
/// Nothing closes the descriptor a loop owns, so the case needs a bug here to
/// reach. The counter and the warning every 10000 failures are the report until
/// phase 18 gives a watchdog something to read.
#[derive(Debug, Default)]
struct Failures {
    /// Failures since the last success. An error about one peer does not count.
    in_a_row: u32,
}

impl Failures {
    /// A read or an accept worked, so the run of failures is over.
    fn cleared(&mut self) {
        self.in_a_row = 0;
    }

    /// Absorb one failure, and leave the listener open.
    ///
    /// `transport` names the caller in the log line and in the metric label.
    async fn absorb(&mut self, transport: &'static str, error: &io::Error) {
        counter!(pipeline::telemetry::LISTENER_ERRORS, "transport" => transport).increment(1);
        if is_peer_error(error) {
            debug!(transport, %error, "a listener ignored an error about one peer");
            return;
        }

        self.in_a_row += 1;
        // The first failure of a run says so at a level an operator reads, and a
        // run that lasts says so again. The counter carries the volume between
        // those two.
        if self.in_a_row == 1 || self.in_a_row.is_multiple_of(WARN_EVERY) {
            warn!(
                transport, %error, failures = self.in_a_row,
                "a listener cannot read or accept"
            );
        } else {
            debug!(transport, %error, failures = self.in_a_row, "a listener failed again");
        }

        if self.in_a_row > FAILURES_BEFORE_WAITING {
            tokio::time::sleep(BUSY_WAIT).await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An error of a kind no listener has a rule for.
    fn busy() -> io::Error {
        // What `EMFILE` becomes: the kind is not one the standard library names,
        // which is why the loop reads it as a condition of the machine.
        io::Error::from_raw_os_error(24)
    }

    /// An aborted connection is the cheap one to send, so it must cost nothing at
    /// any volume. This is the attack review asked about: a client that resets
    /// every connection must not slow the accept loop down.
    #[tokio::test(start_paused = true)]
    async fn a_peer_error_never_waits_and_never_counts() {
        let start = tokio::time::Instant::now();
        let mut failures = Failures::default();
        let error = io::Error::from(io::ErrorKind::ConnectionAborted);
        for _ in 0..FAILURES_BEFORE_WAITING * 10 {
            failures.absorb("tcp", &error).await;
        }
        assert_eq!(failures.in_a_row, 0, "a peer error counted toward the wait");
        assert_eq!(start.elapsed(), Duration::ZERO, "a peer error waited");
    }

    /// The window that makes a misread error kind harmless.
    #[tokio::test(start_paused = true)]
    async fn the_first_failures_of_a_run_never_wait() {
        let start = tokio::time::Instant::now();
        let mut failures = Failures::default();
        for _ in 0..FAILURES_BEFORE_WAITING {
            failures.absorb("tcp", &busy()).await;
        }
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "a listener waited too soon"
        );
    }

    /// Past the window the loop is making no progress, and then it waits.
    #[tokio::test(start_paused = true)]
    async fn a_listener_that_reads_nothing_waits() {
        let mut failures = Failures::default();
        for _ in 0..FAILURES_BEFORE_WAITING {
            failures.absorb("udp", &busy()).await;
        }
        let start = tokio::time::Instant::now();
        failures.absorb("udp", &busy()).await;
        assert_eq!(start.elapsed(), BUSY_WAIT, "a stuck listener spun instead");
    }

    /// One success between failures is a listener that works, whatever the volume.
    #[tokio::test(start_paused = true)]
    async fn one_success_clears_the_run() {
        let start = tokio::time::Instant::now();
        let mut failures = Failures::default();
        for _ in 0..FAILURES_BEFORE_WAITING * 10 {
            failures.absorb("tcp", &busy()).await;
            failures.cleared();
        }
        assert_eq!(start.elapsed(), Duration::ZERO, "a working listener waited");
    }

    /// `EMFILE` is the condition the wait exists for, so it must not read as a
    /// peer error and skip the wait.
    #[test]
    fn a_full_descriptor_table_is_not_a_peer_error() {
        assert!(!is_peer_error(&busy()));
    }

    /// Every listener of DNS opens its IPv6 socket as IPv6 only, so each refuses a bind to an IPv4
    /// address in the mapped form, and binds `::1`. The control is a plain IPv6 socket without the
    /// option, which binds the mapped address on the same machine.
    #[test]
    fn every_ipv6_listener_is_ipv6_only() {
        if !crate::testing::ipv6_loopback() {
            return;
        }
        let mapped: std::net::SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
        let plain =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        plain.set_only_v6(false).unwrap();
        assert!(
            plain.bind(&mapped.into()).is_ok(),
            "the control did not bind"
        );

        let loopback: std::net::SocketAddr = "[::1]:0".parse().unwrap();
        for address in [mapped, loopback] {
            let refused = address == mapped;
            assert_eq!(udp::bind_all(address, 1).is_err(), refused, "udp {address}");
            assert_eq!(tcp::bind(address).is_err(), refused, "tcp {address}");
            assert_eq!(quic::bind(address).is_err(), refused, "quic {address}");
        }
    }
}
