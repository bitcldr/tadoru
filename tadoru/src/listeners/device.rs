//! The devices of the DNS listeners: the device that each served listener was bound to, and the
//! probe of each device that a revision asks for (`11-console-parity/06-transport-settings.md`,
//! "A listener on a device", decision 316).
//!
//! A served listener keeps the sockets of its bind, and so their device, until a restart. A
//! revision that changes the device of a served address is published, and `waits_for_restart`
//! names its list. Before that, the check half of the preflight probes what the revision asks
//! for, on port 0, so a device that does not exist or an address outside its routing table
//! refuses the revision rather than the next start. A dry run runs the check half, so it probes
//! too. A probe tests no port.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;

use tadoru_core::{Device, ListenEntry, ListenList};

use super::{Kind, Listeners};

/// A probe of one transport, from `server::device`.
type Probe = fn(&ListenEntry) -> io::Result<SocketAddr>;

/// The probes of a listener of `list`, each with the name of its transport in the words of a
/// refusal, which are those of the bind.
fn probes(list: ListenList) -> &'static [(&'static str, Probe)] {
    const UDP: Probe = server::device::probe_udp;
    const TCP: Probe = server::device::probe_tcp;
    match list {
        ListenList::Listen => &[("UDP", UDP), ("TCP", TCP)],
        ListenList::TlsListen => &[("TLS", TCP)],
        ListenList::HttpsListen => &[("HTTPS", TCP)],
        ListenList::HttpListen => &[("HTTP", TCP)],
        ListenList::QuicListen => &[("QUIC", UDP)],
        ListenList::Http3Listen => &[("HTTP/3", UDP)],
    }
}

impl Kind {
    /// The DNS listen list that a listener of this kind serves, or `None` for `doh.sock` and the
    /// doors, which take no device. A plain HTTP listener is of `http_listen` in each of its modes,
    /// so an address of `acme_http_listen` alone is there too, with no device; `waits_for_restart`
    /// reads the entries of the list alone.
    pub(super) fn list(self) -> Option<ListenList> {
        match self {
            Self::Plain => Some(ListenList::Listen),
            Self::Tls => Some(ListenList::TlsListen),
            Self::Https => Some(ListenList::HttpsListen),
            Self::Http => Some(ListenList::HttpListen),
            Self::Quic => Some(ListenList::QuicListen),
            Self::Http3 => Some(ListenList::Http3Listen),
            Self::Socket | Self::Api | Self::Console => None,
        }
    }
}

impl Listeners {
    /// The device that each served DNS listener was bound to, `None` for none, by its list and its
    /// address, for [`tadoru_core::Serving`]. From the binds, not from the revision: a served
    /// listener keeps its device.
    pub fn devices(&self) -> BTreeMap<(ListenList, SocketAddr), Option<Device>> {
        let running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        running
            .iter()
            .filter_map(|((kind, address), served)| {
                Some(((kind.list()?, *address), served.device.clone()))
            })
            .collect()
    }

    /// Probe each entry of the six lists of `node` whose device the binds of now do not hold: a
    /// new address that names a device, and a served address whose device the revision changes,
    /// removes included (review LD-P-001). Each transport of its list is probed on port 0, and
    /// the first that fails refuses the revision with its words. Nothing is bound that stays, and
    /// what an earlier preflight bound is left as it is.
    ///
    /// A new address with no device is not probed: its bind in the preflight is the test, as
    /// before, and a dry run tests no port.
    ///
    /// A change of the device of a served address that the revision in force asks for already
    /// passed its probe, and waits for a restart. It is not probed again, so a later revision, such
    /// as an edit of a zone, is not refused for a device that went down since (review LD-A-004).
    pub(crate) fn probe_devices(&self, node: &config::Node) -> Result<(), String> {
        let served = self.devices();
        let asked = match self.asked.lock() {
            Ok(asked) => asked.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        for list in ListenList::ALL {
            for entry in node.listen_list(list) {
                let key = (list, entry.address());
                let held = served.get(&key);
                let wanted = match held {
                    Some(device) => {
                        device.as_ref() != entry.device()
                            && !asked
                                .get(&key)
                                .is_some_and(|asked| asked.as_ref() == entry.device())
                    }
                    None => entry.device().is_some(),
                };
                if !wanted {
                    continue;
                }
                for (transport, probe) in probes(list) {
                    probe(entry).map_err(|error| match held {
                        Some(device) => format!(
                            "cannot listen on {entry} over {transport}, in place of {} that is \
                             served: {error}",
                            ListenEntry::new(entry.address(), device.clone())
                        ),
                        None => format!("cannot listen on {entry} over {transport}: {error}"),
                    })?;
                }
            }
        }
        Ok(())
    }

    /// Keep what `node`, the revision that this commit puts in force, asks for each entry of the
    /// six lists, for [`Listeners::probe_devices`].
    pub(super) fn note_asked(&self, node: &config::Node) {
        let now = ListenList::ALL
            .into_iter()
            .flat_map(|list| {
                node.listen_list(list)
                    .iter()
                    .map(move |entry| ((list, entry.address()), entry.device().cloned()))
            })
            .collect();
        match self.asked.lock() {
            Ok(mut asked) => *asked = now,
            Err(poisoned) => *poisoned.into_inner() = now,
        }
    }
}

/// The tests bind sockets to devices and join network namespaces, which Linux alone offers
/// (review LD-001). The check of the form of an entry and its refusal on another system are tests
/// of `config`, which run everywhere.
#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests;
