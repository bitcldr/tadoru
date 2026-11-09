//! The handles on the sockets of a running listener (`11-console-parity/06-transport-settings.md`,
//! decision 320).
//!
//! The workers and quinn own the sockets of a listener, and the accept loop owns its TCP socket. A
//! handle is a second descriptor of the same open socket, from `try_clone` at the bind. So a
//! revision can set a buffer or the backlog on a socket that serves, with no new socket and no
//! restart. Each handle is one more descriptor, which the test of `LimitNOFILE` in
//! `tadoru/tests/packaging.rs` counts.
//!
//! A handle keeps its socket open, so the task that serves the socket holds the handle, behind an
//! `Arc`, and the running listener holds a [`WeakUdp`] or a [`WeakTcp`] of it. When the task ends,
//! by a stop, a failure or the drop of the runtime, the socket closes with it.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

/// One of the two buffers of a UDP socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Receive,
    Send,
}

/// The raw sizes of the two buffers that the kernel gave a UDP socket before any explicit value.
#[derive(Clone, Copy, Debug)]
struct Defaults {
    receive: usize,
    send: usize,
}

impl Defaults {
    fn of(self, direction: Direction) -> usize {
        match direction {
            Direction::Receive => self.receive,
            Direction::Send => self.send,
        }
    }
}

/// A handle on a UDP socket of a DNS listener: a worker of `listen`, or the socket of a DoQ or an
/// HTTP/3 endpoint.
///
/// Each size here is in the terms of a setting: on Linux, half the raw value that the kernel
/// reports, because the kernel doubles a value for its own accounting. Elsewhere, the raw value.
#[derive(Clone, Debug)]
pub struct Udp {
    socket: Arc<socket2::Socket>,
    defaults: Defaults,
}

impl Udp {
    /// A handle on `socket`, which keeps the buffers that the socket has now as its defaults. The
    /// bind takes it before any explicit value, so a later reset asks for what the kernel gave.
    pub(crate) fn of(socket: &socket2::Socket) -> io::Result<Self> {
        let socket = socket.try_clone()?;
        let defaults = Defaults {
            receive: socket.recv_buffer_size()?,
            send: socket.send_buffer_size()?,
        };
        Ok(Self {
            socket: Arc::new(socket),
            defaults,
        })
    }

    /// A handle that does not keep the socket open.
    pub fn downgrade(&self) -> WeakUdp {
        WeakUdp {
            socket: Arc::downgrade(&self.socket),
            defaults: self.defaults,
        }
    }

    /// The address that the socket is bound to.
    pub fn address(&self) -> io::Result<SocketAddr> {
        local_address(&self.socket)
    }

    /// The size of the buffer now, as the kernel reports it.
    pub fn buffer(&self, direction: Direction) -> io::Result<usize> {
        Ok(from_kernel(self.raw_buffer(direction)?))
    }

    /// The size of the buffer before any explicit value, which a reset asks for again.
    pub fn default_buffer(&self, direction: Direction) -> usize {
        from_kernel(self.defaults.of(direction))
    }

    /// Ask for a buffer of `bytes`, and answer the size that the kernel gave, which its cap can
    /// make smaller. Linux applies it at once to a socket that is bound and serves.
    pub fn set_buffer(&self, direction: Direction, bytes: usize) -> io::Result<usize> {
        match direction {
            Direction::Receive => self.socket.set_recv_buffer_size(bytes)?,
            Direction::Send => self.socket.set_send_buffer_size(bytes)?,
        }
        self.buffer(direction)
    }

    fn raw_buffer(&self, direction: Direction) -> io::Result<usize> {
        match direction {
            Direction::Receive => self.socket.recv_buffer_size(),
            Direction::Send => self.socket.send_buffer_size(),
        }
    }
}

/// A [`Udp`] that does not keep its socket open, which the running listener holds.
#[derive(Clone, Debug)]
pub struct WeakUdp {
    socket: Weak<socket2::Socket>,
    defaults: Defaults,
}

impl WeakUdp {
    /// The handle, or `None` where the task that served the socket ended and the socket closed.
    pub fn upgrade(&self) -> Option<Udp> {
        Some(Udp {
            socket: self.socket.upgrade()?,
            defaults: self.defaults,
        })
    }
}

/// A handle on the listening socket of a TCP listener of DNS: plain TCP, DoT, DoH, or the plain
/// HTTP of a proxy.
#[derive(Clone, Debug)]
pub struct Tcp {
    socket: Arc<socket2::Socket>,
}

impl Tcp {
    /// A handle on `socket`.
    pub(crate) fn of(socket: &socket2::Socket) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(socket.try_clone()?),
        })
    }

    /// A handle that does not keep the socket open.
    pub fn downgrade(&self) -> WeakTcp {
        WeakTcp {
            socket: Arc::downgrade(&self.socket),
        }
    }

    /// The address that the socket is bound to.
    pub fn address(&self) -> io::Result<SocketAddr> {
        local_address(&self.socket)
    }

    /// Set how many connections wait for the accept. A second `listen` on a socket that listens
    /// sets its backlog again. The kernel caps the value with no word, at `net.core.somaxconn` on
    /// Linux, and the backlog cannot be read back.
    pub fn set_backlog(&self, backlog: u32) -> io::Result<()> {
        self.socket
            .listen(i32::try_from(backlog).unwrap_or(i32::MAX))
    }
}

/// A [`Tcp`] that does not keep its socket open, which the running listener holds.
#[derive(Clone, Debug)]
pub struct WeakTcp {
    socket: Weak<socket2::Socket>,
}

impl WeakTcp {
    /// The handle, or `None` where the accept loop ended and the socket closed.
    pub fn upgrade(&self) -> Option<Tcp> {
        Some(Tcp {
            socket: self.socket.upgrade()?,
        })
    }
}

/// The local address of `socket`, which is always an IP address on a listener of DNS.
fn local_address(socket: &socket2::Socket) -> io::Result<SocketAddr> {
    socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("the socket has no IP address"))
}

/// A raw buffer size of the kernel, in the terms of a setting. Linux reports twice the size that
/// it keeps (`socket(7)`), so this is the value to ask for to get the same raw size again, where
/// the raw size is even and its half is under the cap.
#[cfg(target_os = "linux")]
fn from_kernel(raw: usize) -> usize {
    raw / 2
}

/// A raw buffer size of the kernel, in the terms of a setting: the same, outside Linux.
#[cfg(not(target_os = "linux"))]
fn from_kernel(raw: usize) -> usize {
    raw
}

/// What the tests of the handles share: a size to ask for on this host.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod testing {
    use super::Direction;

    /// The cap of an explicit buffer, `net.core.rmem_max` or `wmem_max`, or `None` where it does
    /// not read, as outside Linux.
    pub(crate) fn cap(direction: Direction) -> Option<usize> {
        let name = match direction {
            Direction::Receive => "rmem_max",
            Direction::Send => "wmem_max",
        };
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// The smallest request that the tests make, in the terms of a setting. Linux keeps a buffer
    /// at least `2048 + sizeof(struct sk_buff)` raw, twice that for a send buffer, so a request
    /// under 4608 can read back as the floor rather than as asked.
    pub(crate) const FLOOR: usize = 4608;

    /// A size to ask for that is unlike `now`, in the terms of a setting, at least [`FLOOR`] and
    /// at most the cap of this host, so a value that did not apply reads back otherwise. `None`
    /// where the cap leaves no such size, and the test then skips what needs it.
    pub(crate) fn request_unlike(now: usize, direction: Direction) -> Option<usize> {
        let request = request_within(now, cap(direction));
        if request.is_none() {
            eprintln!("skipped: the cap of {direction:?} on this host leaves no size to ask for");
        }
        request
    }

    /// The choice of [`request_unlike`], for a cap that the caller names.
    pub(crate) fn request_within(now: usize, cap: Option<usize>) -> Option<usize> {
        let cap = cap.unwrap_or(usize::MAX);
        [65_536, 98_304, 49_152, 32_768, 16_384, 8_192, cap, cap / 2]
            .into_iter()
            .find(|&size| size != now && (FLOOR..=cap).contains(&size))
    }

    /// The raw size that the kernel reports for a request of `asked`, under the cap.
    pub(crate) fn raw_of(asked: usize) -> usize {
        if cfg!(target_os = "linux") {
            asked * 2
        } else {
            asked
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::testing::{cap, raw_of, request_unlike, request_within};
    use super::*;

    /// A UDP socket of a listener, bound to a free port of the loopback.
    fn bound_udp() -> socket2::Socket {
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket =
            crate::listening_socket(address, socket2::Type::DGRAM, socket2::Protocol::UDP).unwrap();
        socket.bind(&address.into()).unwrap();
        socket
    }

    /// The raw size of a buffer, as the kernel reports it, read from the socket the listener owns.
    fn raw(socket: &socket2::Socket, direction: Direction) -> usize {
        match direction {
            Direction::Receive => socket.recv_buffer_size().unwrap(),
            Direction::Send => socket.send_buffer_size().unwrap(),
        }
    }

    const BOTH: [Direction; 2] = [Direction::Receive, Direction::Send];

    #[test]
    fn a_buffer_set_on_a_bound_socket_reads_back() {
        for direction in BOTH {
            let socket = bound_udp();
            let handle = Udp::of(&socket).unwrap();
            let Some(asked) = request_unlike(handle.buffer(direction).unwrap(), direction) else {
                continue;
            };
            assert_eq!(
                handle.set_buffer(direction, asked).unwrap(),
                asked,
                "{direction:?}"
            );
            assert_eq!(handle.buffer(direction).unwrap(), asked, "{direction:?}");
            // The socket that the listener owns has it: the handle is the same socket. Linux
            // reports the doubled size.
            assert_eq!(raw(&socket, direction), raw_of(asked), "{direction:?}");
        }
    }

    /// A size over the cap of the host reads back as the cap, which the warning of task 12 reads.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_buffer_over_the_cap_reads_back_the_cap() {
        for direction in BOTH {
            let cap = cap(direction).expect("the cap reads on Linux");
            if cap < super::testing::FLOOR {
                eprintln!("skipped: the cap of {direction:?} is under the floor of the kernel");
                continue;
            }
            let socket = bound_udp();
            let handle = Udp::of(&socket).unwrap();
            assert_eq!(
                handle.set_buffer(direction, cap + 4096).unwrap(),
                cap,
                "{direction:?}"
            );
            assert_eq!(raw(&socket, direction), 2 * cap, "{direction:?}");
        }
    }

    /// The other buffer keeps its size when one is set.
    #[test]
    fn a_buffer_leaves_the_other_alone() {
        for (set, other) in [
            (Direction::Receive, Direction::Send),
            (Direction::Send, Direction::Receive),
        ] {
            let socket = bound_udp();
            let handle = Udp::of(&socket).unwrap();
            let kept = raw(&socket, other);
            let Some(asked) = request_unlike(handle.buffer(set).unwrap(), set) else {
                continue;
            };
            handle.set_buffer(set, asked).unwrap();
            assert_eq!(raw(&socket, other), kept, "a set of {set:?}");
        }
    }

    /// The default is what the socket has when the handle is taken, so the bind takes the handle
    /// before any explicit value.
    #[test]
    fn the_default_is_what_the_socket_has_when_the_handle_is_taken() {
        let socket = bound_udp();
        let Some(asked) = request_unlike(
            from_kernel(raw(&socket, Direction::Receive)),
            Direction::Receive,
        ) else {
            return;
        };
        socket.set_recv_buffer_size(asked).unwrap();
        let handle = Udp::of(&socket).unwrap();
        assert_eq!(handle.default_buffer(Direction::Receive), asked);
    }

    /// The size that the tests ask for comes from the cap of the host and stays above the floor of
    /// the kernel, and a cap that leaves none gives `None`, so the test skips rather than fails.
    #[test]
    fn a_request_fits_the_cap_of_the_host() {
        // What the buffer is now, the cap, and the request.
        for (now, cap, request) in [
            (106_496, Some(212_992), Some(65_536)),
            (65_536, Some(212_992), Some(98_304)),
            (106_496, None, Some(65_536)),
            // A cap of 8192: the request is the cap.
            (106_496, Some(8_192), Some(8_192)),
            // A cap of 8192 that the buffer already has: half of it is under the floor.
            (8_192, Some(8_192), None),
            // A cap of 6000: the cap itself, above the floor.
            (4_608, Some(6_000), Some(6_000)),
            (106_496, Some(4_000), None),
        ] {
            assert_eq!(request_within(now, cap), request, "{now} under {cap:?}");
        }
    }

    /// A handle keeps the socket open, and a weak one does not: the port is held until the last
    /// handle drops, and a weak handle then has nothing to upgrade.
    #[test]
    fn a_handle_holds_its_socket_until_it_drops() {
        let socket = bound_udp();
        let handle = Udp::of(&socket).unwrap();
        let weak = handle.downgrade();
        let address = handle.address().unwrap();
        assert_eq!(
            Some(address),
            socket.local_addr().unwrap().as_socket(),
            "another socket"
        );
        drop(socket);
        assert!(
            std::net::UdpSocket::bind(address).is_err(),
            "the handle let go"
        );
        assert_eq!(weak.upgrade().unwrap().address().unwrap(), address);
        drop(handle);
        assert!(weak.upgrade().is_none(), "a weak handle kept the socket");
        std::net::UdpSocket::bind(address).expect("the handle held the port after its drop");
    }

    /// The same of a TCP handle.
    #[test]
    fn a_weak_tcp_handle_does_not_hold_its_socket() {
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket =
            crate::listening_socket(address, socket2::Type::STREAM, socket2::Protocol::TCP)
                .unwrap();
        socket.bind(&address.into()).unwrap();
        socket.listen(8).unwrap();
        let handle = Tcp::of(&socket).unwrap();
        let weak = handle.downgrade();
        let address = handle.address().unwrap();
        drop(socket);
        assert_eq!(weak.upgrade().unwrap().address().unwrap(), address);
        drop(handle);
        assert!(weak.upgrade().is_none(), "a weak handle kept the socket");
        std::net::TcpListener::bind(address).expect("the handle held the port after its drop");
    }
}
