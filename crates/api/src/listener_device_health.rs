//! The field `listener_devices` of the full health: each served listener whose sockets do not all
//! hold the index of the device of the name of their entry, as the watch of the devices last read
//! them (`11-console-parity/06-transport-settings.md`, task 18b, decision 824).
//!
//! It lists the faults that a read saw, not every listener. Each fact is what the kernel showed at
//! the read, not a history of the device. Beside what `listen` shows, it gives the index of the
//! device that the sockets hold, the index of the device that has the name now, and the name that
//! a renamed device has now. The full report gives it to the socket and to a caller with a
//! credential of any role, never to the answer of liveness.

use serde::Serialize;
use tadoru_core::{DeviceFault, DeviceHeld, ListenList, SocketCounts};

/// A served listener with a device, where the last read saw at least one socket that does not
/// hold the index of the device of the name of its entry.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListenerDeviceHealth {
    /// The entry of the bind, as `node.toml` writes it: the address with its port, and `@` with
    /// the device that the sockets were bound to.
    pub listener: String,
    /// The list of the entry in `node.toml`.
    pub setting: ListenSetting,
    /// The live sockets of the listener that the read saw.
    pub sockets: SocketCountsHealth,
    /// Each state of the sockets that do not hold the device, with their count. Never empty.
    pub states: Vec<ListenerDeviceStateHealth>,
    /// The entry that a restart binds, where the revision in force names another device for the
    /// address. It comes with the next read after the revision. Absent where the revision names
    /// the device of the bind.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub restart: Option<String>,
}

/// The six DNS listen lists of `node.toml`. The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListenSetting {
    /// `listen`: plain DNS over UDP and TCP.
    Listen,
    /// `tls_listen`: DNS over TLS.
    TlsListen,
    /// `https_listen`: DNS over HTTPS.
    HttpsListen,
    /// `http_listen`: plain HTTP from a reverse proxy.
    HttpListen,
    /// `quic_listen`: DNS over QUIC.
    QuicListen,
    /// `http3_listen`: DNS over HTTPS on HTTP/3.
    Http3Listen,
}

impl From<ListenList> for ListenSetting {
    fn from(list: ListenList) -> Self {
        match list {
            ListenList::Listen => Self::Listen,
            ListenList::TlsListen => Self::TlsListen,
            ListenList::HttpsListen => Self::HttpsListen,
            ListenList::HttpListen => Self::HttpListen,
            ListenList::QuicListen => Self::QuicListen,
            ListenList::Http3Listen => Self::Http3Listen,
        }
    }
}

/// A count of sockets by protocol, 0 where the listener has none of it. The list of the listener
/// names the transport on top: the UDP socket of `quic_listen` carries DNS over QUIC.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SocketCountsHealth {
    /// The UDP sockets: one for each UDP worker of `listen`, or the socket of a listener of QUIC or
    /// HTTP/3.
    pub udp: usize,
    /// The TCP socket of `listen`, or the socket of a listener of TLS, HTTPS or HTTP.
    pub tcp: usize,
}

impl From<SocketCounts> for SocketCountsHealth {
    fn from(counts: SocketCounts) -> Self {
        Self {
            udp: counts.udp,
            tcp: counts.tcp,
        }
    }
}

/// The sockets of a listener in one state.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListenerDeviceStateHealth {
    /// What the kernel showed of these sockets.
    pub state: ListenerDeviceState,
    /// The index of the device that these sockets hold.
    pub index: u32,
    /// The index of the device that has the name of the entry now. Present for `made_again`, and
    /// for `renamed` where a device has the name. Absent for `gone`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub named: Option<u32>,
    /// The name that the device of `index` has now. Present for `renamed` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub name: Option<String>,
    /// The sockets in this state.
    pub sockets: SocketCountsHealth,
}

/// What the kernel showed of a socket that does not hold the index of the device of the name of
/// its entry. The set is closed. A client that meets a word that it does not know, from a later
/// build, shows it as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListenerDeviceState {
    /// No device has the index of the socket, and no device has the name. A socket bound to an
    /// index that no device has takes no packet.
    Gone,
    /// No device has the index of the socket, and another device has the name, as after a
    /// device is deleted and made again under its name. The socket takes no packet.
    MadeAgain,
    /// The device of the socket has another name now. The socket takes the packets of that device.
    Renamed,
}

impl ListenerDeviceState {
    /// Every state, in the order of the schema.
    pub const ALL: [Self; 3] = [Self::Gone, Self::MadeAgain, Self::Renamed];
}

impl ListenerDeviceHealth {
    /// The field from what the binary published, in its order.
    pub fn of(faults: &[DeviceFault]) -> Vec<Self> {
        faults
            .iter()
            .map(|fault| Self {
                listener: fault.entry.to_string(),
                setting: fault.list.into(),
                sockets: fault.sockets.into(),
                states: fault
                    .states
                    .iter()
                    .map(|state| {
                        let (word, index, named, name) = match &state.held {
                            DeviceHeld::Gone { index } => {
                                (ListenerDeviceState::Gone, *index, None, None)
                            }
                            DeviceHeld::MadeAgain { index, named } => {
                                (ListenerDeviceState::MadeAgain, *index, Some(*named), None)
                            }
                            DeviceHeld::Renamed { index, name, named } => (
                                ListenerDeviceState::Renamed,
                                *index,
                                *named,
                                Some(name.clone()),
                            ),
                        };
                        ListenerDeviceStateHealth {
                            state: word,
                            index,
                            named,
                            name,
                            sockets: state.sockets.into(),
                        }
                    })
                    .collect(),
                restart: fault.restart.as_ref().map(ToString::to_string),
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "listener_device_health/tests.rs"]
mod tests;
