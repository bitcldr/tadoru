//! The device of a listening socket: `SO_BINDTODEVICE` on Linux, the words of each refusal of
//! the kernel, and the probes of a device that bind nothing that stays
//! (`11-console-parity/06-transport-settings.md`, "A listener on a device", decision 316).
//!
//! A socket takes its device after it opens and before its bind, in [`crate::listening_socket`],
//! so the kernel checks the address of the bind in the routing table of that device. That is the
//! table of its VRF where the device is a VRF or a member of one, and the main table elsewhere.
//! The kernel does not check that the device holds an IPv4 address, or an IPv6 address of global
//! scope, and `ip_nonlocal_bind` lets any address pass. It checks a link-local or a loopback IPv6
//! address on the device itself.
//!
//! On Linux 5.7 and later a process with no capability can give a socket its device once, which
//! is all that this server does. Linux 5.6 and older ask for `CAP_NET_RAW`, which the packaged
//! unit never holds (ADR-035).

use std::io;
use std::net::SocketAddr;

use rustix::io::Errno;
use tadoru_core::{Device, ListenEntry};

/// Give `socket` the device of `entry`, where it names one. Before the bind.
///
/// An entry with a scope and a device is refused before any call: the bind of an address with a
/// scope binds the socket to the device of that scope in place of this one, with no error.
pub(crate) fn set(socket: &socket2::Socket, entry: &ListenEntry) -> io::Result<()> {
    let Some(device) = entry.device() else {
        return Ok(());
    };
    if let SocketAddr::V6(address) = entry.address()
        && address.scope_id() != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{entry} names the scope %{} and the device \"{device}\". The scope of an address \
                 names a device too, so write one of them",
                address.scope_id()
            ),
        ));
    }
    bind_device(socket, device).map_err(|error| device_refused(&error, device, release()))
}

/// Bind `socket` to the address of `entry`, after [`set`]. A refusal of the address says where
/// the kernel looked for it.
pub(crate) fn bind(socket: &socket2::Socket, entry: &ListenEntry) -> io::Result<()> {
    socket
        .bind(&entry.address().into())
        .map_err(|error| address_refused(error, entry))
}

/// The device that `socket` is bound to, as the kernel gives it back, or `None` for none. `None`
/// on a system that is not Linux.
pub(crate) fn of(socket: &socket2::Socket) -> io::Result<Option<String>> {
    #[cfg(target_os = "linux")]
    {
        Ok(socket
            .device()?
            .map(|name| String::from_utf8_lossy(&name).into_owned()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Ok(None)
    }
}

/// Check over UDP that the address of `entry` binds with its device, or with none where it names
/// none, on port 0 so that no served port is touched. The socket closes before this returns, and
/// the answer is the address that it was bound to.
///
/// What it shows holds at the moment of the call: the device exists, and the kernel took the
/// address in its routing table. It does not test the port of the entry.
pub fn probe_udp(entry: &ListenEntry) -> io::Result<SocketAddr> {
    probe(entry, socket2::Type::DGRAM, socket2::Protocol::UDP)
}

/// [`probe_udp`] over TCP. The socket is bound and never listens.
pub fn probe_tcp(entry: &ListenEntry) -> io::Result<SocketAddr> {
    probe(entry, socket2::Type::STREAM, socket2::Protocol::TCP)
}

fn probe(
    entry: &ListenEntry,
    kind: socket2::Type,
    protocol: socket2::Protocol,
) -> io::Result<SocketAddr> {
    let mut address = entry.address();
    address.set_port(0);
    let entry = ListenEntry::new(address, entry.device().cloned());
    let socket = crate::listening_socket(&entry, kind, protocol)?;
    bind(&socket, &entry)?;
    let bound = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("the socket of a probe is bound to no IP address"))?;
    drop(socket);
    Ok(bound)
}

#[cfg(target_os = "linux")]
fn bind_device(socket: &socket2::Socket, device: &Device) -> io::Result<()> {
    socket.bind_device(Some(device.as_str().as_bytes()))
}

#[cfg(not(target_os = "linux"))]
fn bind_device(_: &socket2::Socket, _: &Device) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "a listener binds to a device on Linux alone",
    ))
}

/// The release of the kernel, such as `5.10.0`, or `None` where it cannot be read. Read only for
/// the words of a refusal.
fn release() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    Some(text.trim().to_owned()).filter(|release| !release.is_empty())
}

/// The words of a refusal of `SO_BINDTODEVICE` for `device`, with the error of the kernel kept in
/// them and its kind kept, and the release of the kernel where it is known.
fn device_refused(error: &io::Error, device: &Device, release: Option<String>) -> io::Error {
    let words = match Errno::from_io_error(error) {
        Some(Errno::NODEV) => format!("no device named \"{device}\" exists on this host ({error})"),
        Some(Errno::PERM) => {
            let mut words = format!(
                "the kernel refused to bind the socket to the device \"{device}\" ({error}). One \
                 cause is Linux 5.6 or older, which lets only a process with CAP_NET_RAW do it, \
                 and the packaged unit grants CAP_NET_BIND_SERVICE alone. A security policy of \
                 the host can refuse it too"
            );
            if let Some(release) = release {
                words.push_str(&format!(". This kernel is {release}"));
            }
            words
        }
        _ => format!("cannot bind the socket to the device \"{device}\" ({error})"),
    };
    io::Error::new(error.kind(), words)
}

/// The words of a refusal of the bind of `entry`, where they can say more than the error: a
/// link-local or a loopback IPv6 address that the device does not hold, which the kernel looks for
/// on the device itself (review LD-A-002), another address that the routing table of the device
/// does not hold, or a link-local address with no device and no scope. Any other error is given
/// back as it is.
fn address_refused(error: io::Error, entry: &ListenEntry) -> io::Error {
    let address = entry.address();
    let words = match (Errno::from_io_error(&error), entry.device()) {
        (Some(Errno::ADDRNOTAVAIL), Some(device)) if on_the_device(address) => format!(
            "the device \"{device}\" does not hold {}, and a link-local or a loopback IPv6 \
             address binds only on the device that holds it ({error})",
            address.ip()
        ),
        (Some(Errno::ADDRNOTAVAIL), Some(device)) => format!(
            "{} is not an address of this host in the routing table of the device \"{device}\", \
             which is the table of its VRF where it has one ({error})",
            address.ip()
        ),
        (Some(Errno::INVAL), None) if needs_a_device(address) => format!(
            "{} is a link-local address, which binds only with a device or a scope ({error})",
            address.ip()
        ),
        _ => return error,
    };
    io::Error::new(error.kind(), words)
}

/// Whether the kernel looks for `address` on the device itself rather than in a routing table: an
/// IPv6 link-local or loopback address.
fn on_the_device(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V6(address) => {
            address.ip().is_unicast_link_local() || address.ip().is_loopback()
        }
        SocketAddr::V4(_) => false,
    }
}

/// Whether `address` is an IPv6 link-local address with no scope.
fn needs_a_device(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V6(address) => address.scope_id() == 0 && address.ip().is_unicast_link_local(),
        SocketAddr::V4(_) => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
