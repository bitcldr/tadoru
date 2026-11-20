//! A served listener whose sockets do not all hold the device of the name of their entry, as the
//! watch of the devices of the binary last read them, for the health answer
//! (`11-console-parity/06-transport-settings.md`, task 18b).
//!
//! A socket keeps the index of the device of its bind, and the kernel never changes it. Each fact
//! here is what one read of the kernel showed, not a history of the device: a device moved to
//! another network namespace reads as gone, and a device that took the old index reads as the
//! same device.

use crate::{ListenEntry, ListenList};

/// One served listener with a device, where the last read saw at least one socket that does not
/// hold the index of the device of the name of its entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFault {
    /// The list of the listener.
    pub list: ListenList,
    /// The entry of the bind: the address and the device that the sockets were bound to.
    pub entry: ListenEntry,
    /// The entry that a restart binds, where the revision in force names another device for the
    /// address than the device of the bind. `None` where it names that device.
    pub restart: Option<ListenEntry>,
    /// The live sockets of the listener that the read saw.
    pub sockets: SocketCounts,
    /// Each state that the read saw of a socket that does not hold the device, with its sockets,
    /// in the order of [`DeviceHeld`].
    pub states: Vec<DeviceState>,
}

/// A count of sockets by protocol. The list of a listener names its transport on top: the UDP
/// socket of `quic_listen` carries DNS over QUIC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketCounts {
    /// The UDP sockets: the workers of `listen`, or the socket of a listener of QUIC or HTTP/3.
    pub udp: usize,
    /// The TCP socket of `listen`, or of a listener of TLS, HTTPS or HTTP.
    pub tcp: usize,
}

/// The sockets of a listener in one state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceState {
    pub held: DeviceHeld,
    pub sockets: SocketCounts,
}

/// What the kernel showed of a socket that does not hold the index of the device of the name of
/// its entry. A socket that holds it is not a fault, so it has no state here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceHeld {
    /// No device has `index`, the index of the socket, and no device has the name.
    Gone { index: u32 },
    /// No device has `index`, the index of the socket, and the device of the name has the index
    /// `named`.
    MadeAgain { index: u32, named: u32 },
    /// The device of `index`, the index of the socket, is named `name` now. `named` is the index
    /// of the device of the name of the entry, where a device has it.
    Renamed {
        index: u32,
        name: String,
        named: Option<u32>,
    },
}
