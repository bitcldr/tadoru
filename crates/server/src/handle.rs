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
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};

use metrics::gauge;
use tracing::warn;

/// One of the two buffers of a UDP socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Receive,
    Send,
}

impl Direction {
    /// Both, in the order of the settings.
    pub const BOTH: [Self; 2] = [Self::Receive, Self::Send];

    /// The label of the gauge.
    pub fn label(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Send => "send",
        }
    }

    /// The sysctl that caps an explicit value on Linux.
    pub fn cap_sysctl(self) -> &'static str {
        match self {
            Self::Receive => "net.core.rmem_max",
            Self::Send => "net.core.wmem_max",
        }
    }
}

/// The buffers that a revision asks for, in bytes in the terms of a setting. `None` keeps the
/// default of the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Buffers {
    pub receive: Option<usize>,
    pub send: Option<usize>,
}

impl Buffers {
    /// The defaults of the kernel: no explicit value.
    pub const KERNEL: Self = Self {
        receive: None,
        send: None,
    };

    /// The size asked for `direction`.
    pub fn of(self, direction: Direction) -> Option<usize> {
        match direction {
            Direction::Receive => self.receive,
            Direction::Send => self.send,
        }
    }
}

/// What the kernel gave a buffer that a bind or a revision set, read back after the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Given {
    /// The size asked, or more.
    Asked(usize),
    /// Less than asked, because the cap of the kernel is lower.
    Capped { asked: usize, given: usize },
    /// A reset that gave back the raw size of the bind.
    Restored(usize),
    /// A reset that could not give back the raw size of the bind (decision 425).
    Unrestored(Reset),
}

impl Given {
    /// The size given, in the terms of a setting, which the gauge shows.
    pub fn size(&self) -> usize {
        match self {
            Self::Asked(size) | Self::Restored(size) => *size,
            Self::Capped { given, .. } => *given,
            Self::Unrestored(reset) => reset.given(),
        }
    }

    /// The warning line of a buffer of `address` that the kernel set otherwise than asked, or
    /// `None` where it gave what was asked. `cap` is the cap of the kernel of now, where it reads.
    /// The line of a cut names the sysctl that raises the cap on Linux. The line of a reset names
    /// it only where half the raw default is above the cap, because an odd default comes back one
    /// byte short whatever the cap.
    pub fn warning(
        &self,
        address: SocketAddr,
        direction: Direction,
        cap: Option<usize>,
    ) -> Option<String> {
        let buffer = direction.label();
        let raise = format!(". Raise {} to give more", direction.cap_sysctl());
        match self {
            Self::Asked(_) | Self::Restored(_) => None,
            Self::Capped { asked, given } => Some(format!(
                "the {buffer} buffer of the UDP sockets of {address} is {given} bytes, not the \
                 {asked} asked{}",
                if cfg!(target_os = "linux") {
                    raise.as_str()
                } else {
                    ""
                }
            )),
            Self::Unrestored(reset) => {
                let default = from_kernel(reset.raw_default());
                let capped = cfg!(target_os = "linux") && cap.is_some_and(|cap| default > cap);
                Some(format!(
                    "the {buffer} buffer of the UDP sockets of {address} went back to {} bytes \
                     ({} raw), not the {default} ({} raw) of the bind, because the kernel caps \
                     and doubles an explicit value{}. Restart the server for the default",
                    reset.given(),
                    reset.raw_given(),
                    reset.raw_default(),
                    if capped { raise.as_str() } else { "" }
                ))
            }
        }
    }
}

/// What a set of one buffer of one socket gave: what the kernel gave, or the error of the call,
/// which leaves the socket with the size that it had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Given(Given),
    Failed(String),
}

impl Outcome {
    /// The outcome of a call of [`Udp::apply_buffer`].
    pub fn of(applied: io::Result<Given>) -> Self {
        match applied {
            Ok(given) => Self::Given(given),
            Err(error) => Self::Failed(error.to_string()),
        }
    }

    /// The warning line of this outcome, as [`Given::warning`], and the line of a call that failed.
    pub fn warning(
        &self,
        address: SocketAddr,
        direction: Direction,
        cap: Option<usize>,
    ) -> Option<String> {
        match self {
            Self::Given(given) => given.warning(address, direction, cap),
            Self::Failed(error) => Some(format!(
                "the {} buffer of a UDP socket of {address} did not change, and keeps its size: \
                 {error}",
                direction.label()
            )),
        }
    }
}

/// The outcomes of the two buffers of one socket, in the order of [`Direction::BOTH`], `None` for
/// a buffer that nothing set.
pub type Applied = [Option<Outcome>; 2];

/// The warning lines of the sockets of `address`, one per socket in `applied`: every line once,
/// in order, so the workers that got the same say it once and one that got another says so.
pub fn warnings(address: SocketAddr, applied: &[Applied]) -> Vec<String> {
    let caps = Direction::BOTH.map(cap);
    let mut lines = Vec::new();
    for socket in applied {
        for ((direction, cap), outcome) in Direction::BOTH.into_iter().zip(caps).zip(socket) {
            if let Some(line) = outcome
                .as_ref()
                .and_then(|outcome| outcome.warning(address, direction, cap))
                && !lines.contains(&line)
            {
                lines.push(line);
            }
        }
    }
    lines
}

/// Write the lines of [`warnings`].
pub fn warn_buffers(address: SocketAddr, applied: &[Applied]) {
    for line in warnings(address, applied) {
        warn!("{line}");
    }
}

/// The cap of an explicit buffer on Linux, `net.core.rmem_max` or `wmem_max`, or `None` where it
/// does not read, as outside Linux.
pub fn cap(direction: Direction) -> Option<usize> {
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

    /// The device that the socket is bound to, as the kernel gives it back, or `None` for none.
    /// `None` on a system that is not Linux.
    pub fn device(&self) -> io::Result<Option<String>> {
        crate::device::of(&self.socket)
    }

    /// What the kernel shows now of the device of the socket against `device`, the device of its
    /// entry ([`crate::device::Held`]).
    pub fn held(&self, device: &tadoru_core::Device) -> io::Result<crate::device::Held> {
        crate::device::held(&self.socket, device)
    }

    /// The size of the buffer now, as the kernel reports it.
    pub fn buffer(&self, direction: Direction) -> io::Result<usize> {
        Ok(from_kernel(self.raw_buffer(direction)?))
    }

    /// The size of the buffer before any explicit value, which [`Udp::reset_buffer`] asks for.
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

    /// Set the buffer back to its default, and answer what the kernel gave.
    ///
    /// On Linux this is best effort. The kernel sets a default raw, but an explicit value is
    /// capped at `net.core.rmem_max` or `wmem_max` and then doubled. So where the raw default is
    /// odd, or half of it is above the cap of now, the socket gets another size than a fresh one,
    /// and [`Reset::restored`] says so. An explicit value also sets a lock flag of the kernel,
    /// which stays. A UDP buffer does not grow by itself, so the flag changes nothing here.
    pub fn reset_buffer(&self, direction: Direction) -> io::Result<Reset> {
        let default = self.defaults.of(direction);
        self.set_buffer(direction, from_kernel(default))?;
        Ok(Reset {
            default,
            given: self.raw_buffer(direction)?,
        })
    }

    /// Set the buffer to `asked`, or back to its default where `asked` is `None`, and answer what
    /// the kernel gave.
    pub fn apply_buffer(&self, direction: Direction, asked: Option<usize>) -> io::Result<Given> {
        let Some(asked) = asked else {
            let reset = self.reset_buffer(direction)?;
            return Ok(match reset.restored() {
                true => Given::Restored(reset.given()),
                false => Given::Unrestored(reset),
            });
        };
        let given = self.set_buffer(direction, asked)?;
        Ok(match given < asked {
            true => Given::Capped { asked, given },
            false => Given::Asked(given),
        })
    }

    /// Set the gauge of `address` to the size of each buffer of this socket now. A caller passes
    /// the first socket of an address, which speaks for its workers, after a commit and once the
    /// recorder of the metrics runs.
    pub fn publish_buffers(&self, address: SocketAddr) {
        for direction in Direction::BOTH {
            if let Ok(size) = self.buffer(direction) {
                publish(address, direction, size);
            }
        }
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

/// What a reset of a buffer gave: the raw size of the bind, and the raw size of now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reset {
    default: usize,
    given: usize,
}

impl Reset {
    /// The size that the kernel gave, in the terms of a setting.
    pub fn given(&self) -> usize {
        from_kernel(self.given)
    }

    /// Whether the socket has the raw size of its bind again, the size of a fresh socket.
    pub fn restored(&self) -> bool {
        self.given == self.default
    }

    /// The raw size that the kernel gave the socket at its bind.
    pub fn raw_default(&self) -> usize {
        self.default
    }

    /// The raw size that the kernel reports after the reset.
    pub fn raw_given(&self) -> usize {
        self.given
    }
}

/// A handle on the listening socket of a TCP listener of DNS: plain TCP, DoT, DoH, or the plain
/// HTTP of a proxy.
#[derive(Clone, Debug)]
pub struct Tcp {
    socket: Arc<socket2::Socket>,
    /// The backlog that the last `listen` asked for, which the kernel cannot give back.
    backlog: Arc<AtomicU32>,
}

impl Tcp {
    /// A handle on `socket`, which listens with `backlog` already.
    pub(crate) fn of(socket: &socket2::Socket, backlog: u32) -> io::Result<Self> {
        Ok(Self {
            socket: Arc::new(socket.try_clone()?),
            backlog: Arc::new(AtomicU32::new(backlog)),
        })
    }

    /// A handle that does not keep the socket open.
    pub fn downgrade(&self) -> WeakTcp {
        WeakTcp {
            socket: Arc::downgrade(&self.socket),
            backlog: Arc::clone(&self.backlog),
        }
    }

    /// The address that the socket is bound to.
    pub fn address(&self) -> io::Result<SocketAddr> {
        local_address(&self.socket)
    }

    /// The device that the socket is bound to, as the kernel gives it back, or `None` for none.
    /// `None` on a system that is not Linux.
    pub fn device(&self) -> io::Result<Option<String>> {
        crate::device::of(&self.socket)
    }

    /// What the kernel shows now of the device of the socket against `device`, the device of its
    /// entry ([`crate::device::Held`]).
    pub fn held(&self, device: &tadoru_core::Device) -> io::Result<crate::device::Held> {
        crate::device::held(&self.socket, device)
    }

    /// The backlog that the last `listen` of the socket asked for. The kernel can cut it with no
    /// word, and it cannot be read back, so this is what the server asked rather than what the
    /// kernel gives.
    pub fn backlog(&self) -> u32 {
        self.backlog.load(Ordering::Relaxed)
    }

    /// Set how many connections wait for the accept. A second `listen` on a socket that listens
    /// sets its backlog again. The kernel caps the value with no word, at `net.core.somaxconn` on
    /// Linux.
    pub fn set_backlog(&self, backlog: u32) -> io::Result<()> {
        self.socket
            .listen(i32::try_from(backlog).unwrap_or(i32::MAX))?;
        self.backlog.store(backlog, Ordering::Relaxed);
        Ok(())
    }
}

/// A [`Tcp`] that does not keep its socket open, which the running listener holds.
#[derive(Clone, Debug)]
pub struct WeakTcp {
    socket: Weak<socket2::Socket>,
    backlog: Arc<AtomicU32>,
}

impl WeakTcp {
    /// The handle, or `None` where the accept loop ended and the socket closed.
    pub fn upgrade(&self) -> Option<Tcp> {
        Some(Tcp {
            socket: self.socket.upgrade()?,
            backlog: Arc::clone(&self.backlog),
        })
    }
}

/// The gauge of a buffer of `address`.
fn publish(address: SocketAddr, direction: Direction, size: usize) {
    #[allow(clippy::cast_precision_loss)]
    gauge!(
        crate::telemetry::UDP_SOCKET_BUFFER,
        "address" => address.to_string(),
        "direction" => direction.label()
    )
    .set(size as f64);
}

/// The cap of a backlog on Linux, `net.core.somaxconn`, or `None` where it does not read.
pub fn somaxconn() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The warning line of a backlog over the cap of the kernel, which cuts it with no word, or `None`
/// where the cap does not read or the backlog is under it.
pub fn backlog_warning(backlog: u32, somaxconn: Option<u32>) -> Option<String> {
    let cap = somaxconn.filter(|cap| backlog > *cap)?;
    Some(format!(
        "the backlog of the TCP listeners is {backlog}, and the kernel cuts it to {cap}. Raise \
         net.core.somaxconn to give more"
    ))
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

    /// The cap of an explicit buffer of this host.
    pub(crate) fn cap(direction: Direction) -> Option<usize> {
        super::cap(direction)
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
        let socket = crate::listening_socket(
            &address.into(),
            socket2::Type::DGRAM,
            socket2::Protocol::UDP,
        )
        .unwrap();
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

    #[test]
    fn a_reset_gives_back_the_raw_size_of_the_bind() {
        for direction in BOTH {
            let socket = bound_udp();
            let before = raw(&socket, direction);
            let handle = Udp::of(&socket).unwrap();
            let Some(asked) = request_unlike(handle.buffer(direction).unwrap(), direction) else {
                continue;
            };
            handle.set_buffer(direction, asked).unwrap();
            assert_ne!(
                raw(&socket, direction),
                before,
                "{direction:?} did not change"
            );

            let reset = handle.reset_buffer(direction).unwrap();
            assert_eq!(reset.raw_default(), before, "{direction:?}");
            assert_eq!(reset.raw_given(), raw(&socket, direction), "{direction:?}");
            assert_eq!(
                reset.given(),
                handle.buffer(direction).unwrap(),
                "{direction:?}"
            );
            // Exact where the raw default is even and its half is under the cap, as on a host with
            // the sysctls of the kernel. Another host is the case of the test below.
            let exact = !cfg!(target_os = "linux")
                || (before.is_multiple_of(2)
                    && cap(direction).is_some_and(|cap| before / 2 <= cap));
            if exact {
                assert!(reset.restored(), "{direction:?}: {reset:?}");
                assert_eq!(raw(&socket, direction), before, "{direction:?}");
            } else {
                eprintln!("skipped the exact reset of {direction:?}: this host cannot restore it");
            }
        }
    }

    /// The setter of Linux, after `socket(7)` and `sock_setsockopt`: the request capped at the
    /// maximum, doubled, and at least the floor of the kernel. The kernel is the dependency here,
    /// so the host keeps its sysctls.
    #[cfg(target_os = "linux")]
    fn linux_set(asked: usize, max: usize) -> usize {
        (asked.min(max) * 2).max(2304)
    }

    /// A reset asks for half the raw default, so it is exact only where the raw default is even and
    /// its half is under the cap of now, and [`Reset`] says when it is not.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reset_that_the_kernel_cannot_restore_says_so() {
        // The raw default, the cap of now, whether a reset gives the raw default back, and the
        // size it gives in the terms of a setting.
        for (default, max, restored, given) in [
            (212_992, 212_992, true, 106_496),
            // An odd default that someone wrote into rmem_default.
            (212_993, 212_992, false, 106_496),
            // A default far above a cap that is lower, or was lowered after the bind.
            (1_048_576, 65_536, false, 65_536),
            // Half the default is the cap: exact.
            (1_048_576, 524_288, true, 524_288),
            // Half the default is one above the cap.
            (1_048_578, 524_288, false, 524_288),
        ] {
            let reset = Reset {
                default,
                given: linux_set(from_kernel(default), max),
            };
            assert_eq!(reset.restored(), restored, "{default} under {max}");
            assert_eq!(reset.given(), given, "{default} under {max}");
            assert_eq!(reset.raw_default(), default);
        }
    }

    /// The other buffer keeps its size when one is set and reset.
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
            handle.reset_buffer(set).unwrap();
            assert_eq!(raw(&socket, other), kept, "a reset of {set:?}");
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

    /// A size under the cap reads back as asked, and gives no warning. A size over the cap reads
    /// back as the cap, and its warning names the address, both sizes and, on Linux, the sysctl that
    /// raises the cap.
    #[test]
    fn a_buffer_over_the_cap_warns_with_its_sysctl() {
        let address: SocketAddr = "192.0.2.1:53".parse().unwrap();
        for direction in BOTH {
            let socket = bound_udp();
            let handle = Udp::of(&socket).unwrap();
            if let Some(asked) = request_unlike(handle.buffer(direction).unwrap(), direction) {
                let given = handle.apply_buffer(direction, Some(asked)).unwrap();
                assert_eq!(given, Given::Asked(asked), "{direction:?}");
                assert_eq!(given.warning(address, direction, cap(direction)), None);
            }
            let Some(cap) = cap(direction).filter(|cap| *cap >= super::testing::FLOOR) else {
                continue;
            };
            let given = handle.apply_buffer(direction, Some(cap + 4096)).unwrap();
            assert_eq!(
                given,
                Given::Capped {
                    asked: cap + 4096,
                    given: cap
                },
                "{direction:?}"
            );
            let warning = given.warning(address, direction, Some(cap)).unwrap();
            for part in [
                "192.0.2.1:53".to_owned(),
                cap.to_string(),
                (cap + 4096).to_string(),
                direction.cap_sysctl().to_owned(),
            ] {
                assert!(warning.contains(&part), "{part} is not in: {warning}");
            }
        }
        assert_eq!(Direction::Receive.cap_sysctl(), "net.core.rmem_max");
        assert_eq!(Direction::Send.cap_sysctl(), "net.core.wmem_max");
    }

    /// A reset that gives the raw size of the bind back says nothing, and one that cannot writes
    /// both sizes in the terms of the setting with the raw ones beside them. It names the sysctl
    /// only where half the raw default is above the cap, and not for an odd default under it
    /// (review SO-A-004). The host keeps its sysctls, so the outcomes are built by hand.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reset_that_does_not_restore_warns_with_both_sizes() {
        let address: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let restored = Given::Restored(106_496);
        assert_eq!(
            restored.warning(address, Direction::Receive, Some(212_992)),
            None
        );
        assert_eq!(restored.size(), 106_496);
        let odd = Given::Unrestored(Reset {
            default: 212_993,
            given: 212_992,
        });
        assert_eq!(odd.size(), 106_496);
        let warning = odd
            .warning(address, Direction::Send, Some(212_992))
            .unwrap();
        for part in [
            "192.0.2.1:53",
            "106496 bytes (212992 raw)",
            "106496 (212993 raw)",
            "send",
            "Restart",
        ] {
            assert!(warning.contains(part), "{part} is not in: {warning}");
        }
        assert!(
            !warning.contains("net.core"),
            "an odd default named a sysctl: {warning}"
        );
        let capped = Given::Unrestored(Reset {
            default: 1_048_576,
            given: 131_072,
        });
        let warning = capped
            .warning(address, Direction::Receive, Some(65_536))
            .unwrap();
        for part in [
            "65536 bytes (131072 raw)",
            "524288 (1048576 raw)",
            "net.core.rmem_max",
        ] {
            assert!(warning.contains(part), "{part} is not in: {warning}");
        }
    }

    /// The lines of the workers of one address: each line once, so workers that got the same say
    /// it once, and a worker whose call failed while the first one's did not says so (review
    /// SO-C-003).
    #[test]
    fn every_worker_that_differs_has_its_line() {
        let address: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let capped = Some(Outcome::Given(Given::Capped {
            asked: 4_194_304,
            given: 212_992,
        }));
        let failed = Some(Outcome::Failed(String::from("Operation not permitted")));
        let asked = Some(Outcome::Given(Given::Asked(65_536)));
        // Three workers that the cap cut alike: one line.
        let alike: Vec<Applied> = (0..3).map(|_| [capped.clone(), None]).collect();
        assert_eq!(warnings(address, &alike).len(), 1);
        // The first is fine and the second fails: the failure is the line.
        let lines = warnings(address, &[[asked.clone(), None], [failed.clone(), None]]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("Operation not permitted"), "{lines:?}");
        assert!(lines[0].contains("receive"), "{lines:?}");
        // A cut and a failure: both, in order.
        let lines = warnings(address, &[[capped, None], [failed, None]]);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("212992"), "{lines:?}");
        // What was asked gives no line.
        assert!(warnings(address, &[[asked.clone(), asked]]).is_empty());
    }

    /// A reset through `apply_buffer` gives the default back where the host can, as a reset does.
    #[test]
    fn an_absent_buffer_gives_back_the_default() {
        let socket = bound_udp();
        let before = raw(&socket, Direction::Receive);
        let handle = Udp::of(&socket).unwrap();
        let Some(asked) = request_unlike(
            handle.buffer(Direction::Receive).unwrap(),
            Direction::Receive,
        ) else {
            return;
        };
        handle
            .apply_buffer(Direction::Receive, Some(asked))
            .unwrap();
        let given = handle.apply_buffer(Direction::Receive, None).unwrap();
        match given {
            Given::Restored(size) => {
                assert_eq!(size, from_kernel(before));
                assert_eq!(raw(&socket, Direction::Receive), before);
            }
            Given::Unrestored(reset) => assert_eq!(reset.raw_default(), before),
            other => panic!("a reset gave {other:?}"),
        }
    }

    /// A backlog over `net.core.somaxconn` warns with the sysctl and the cut, and one under it or a
    /// cap that does not read says nothing.
    #[test]
    fn a_backlog_over_somaxconn_warns_with_its_sysctl() {
        let warning = backlog_warning(4096, Some(128)).unwrap();
        for part in ["4096", "128", "net.core.somaxconn"] {
            assert!(warning.contains(part), "{part} is not in: {warning}");
        }
        assert_eq!(backlog_warning(128, Some(128)), None);
        assert_eq!(backlog_warning(4096, None), None);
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
        let socket = crate::listening_socket(
            &address.into(),
            socket2::Type::STREAM,
            socket2::Protocol::TCP,
        )
        .unwrap();
        socket.bind(&address.into()).unwrap();
        socket.listen(8).unwrap();
        let handle = Tcp::of(&socket, 8).unwrap();
        let weak = handle.downgrade();
        let address = handle.address().unwrap();
        drop(socket);
        assert_eq!(weak.upgrade().unwrap().address().unwrap(), address);
        drop(handle);
        assert!(weak.upgrade().is_none(), "a weak handle kept the socket");
        std::net::TcpListener::bind(address).expect("the handle held the port after its drop");
    }
}
