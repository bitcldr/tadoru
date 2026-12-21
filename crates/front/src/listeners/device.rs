//! The devices of the DNS listeners: the device that each served listener was bound to, and the
//! probe of each device that a revision asks for.
//!
//! A served listener keeps the sockets of its bind, and so their device, until a restart. A
//! revision that changes the device of a served address is published, and `waits_for_restart`
//! names its list. Before that, the check half of the preflight probes what the revision asks
//! for, on port 0, so a device that does not exist or an address outside its routing table
//! refuses the revision rather than the next start. A dry run runs the check half, so it probes
//! too. A probe tests no port.
//!
//! A socket keeps the index of the device of its bind, so a device that is deleted and made again
//! under its name is not the device of the socket. The watch of [`watch_devices`] reads each
//! socket of a served listener with a device every [`DEVICE_PERIOD`], and writes a line where
//! what it reads changes. The same observation gives the entry of the listener in the
//! health answer, which each pass and each commit publish.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use server::device::Held;
use tadoru_core::{
    Device, DeviceFault, DeviceHeld, DeviceState, ListenEntry, ListenList, SocketCounts,
};

use super::{Kind, Listeners, Running};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::listeners::device";

/// How often the watch of the devices reads the sockets. It polls, so a change that is undone
/// within one period can go unseen.
pub(super) const DEVICE_PERIOD: Duration = Duration::from_secs(10);

/// The sockets of one bind that do not hold the device of the name of their entry, by what the
/// kernel shows of them, with their count by protocol.
type Faults = BTreeMap<Held, SocketCounts>;

/// The protocol of a socket of a listener: its UDP sockets, or its TCP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Udp,
    Tcp,
}

/// Add one socket of `protocol` to `counts`.
fn count(counts: &mut SocketCounts, protocol: Protocol) {
    match protocol {
        Protocol::Udp => counts.udp += 1,
        Protocol::Tcp => counts.tcp += 1,
    }
}

/// What the watch last saw of the sockets of one bind of a listener.
#[derive(Debug, Default)]
pub(super) struct Seen {
    /// Tells this bind from a new bind of the same address, which starts with nothing seen.
    bind: Arc<()>,
    /// The state of each socket, its UDP sockets and then its TCP socket, as the last pass saw it.
    /// Empty at the bind, which reads as `Same` for each.
    sockets: Vec<Held>,
    /// The sockets of the last pass that are not `Same`. Empty at the bind.
    faults: Faults,
    /// The entry that a restart binds, which the last line named where it is not the entry of the
    /// bind. A change of it is a change too, so a corrected advice is written.
    restart: Option<ListenEntry>,
    /// The entry of the health answer, built once from the observation of the last pass that
    /// gave `faults`, with the live sockets of that pass. `None` where `faults` is empty.
    report: Option<DeviceFault>,
}

/// What a pass copies of one running listener with a device, under the lock of `running`. The
/// handles are weak, so the copy keeps no socket open.
struct Look {
    key: (Kind, SocketAddr),
    bind: Arc<()>,
    device: Device,
    udp: Vec<server::handle::WeakUdp>,
    tcp: Option<server::handle::WeakTcp>,
    /// The state of each socket that the pass before saw.
    last: Vec<Held>,
}

/// What a pass saw of the sockets of one listener whose handles are live.
struct Observed {
    faults: Faults,
    /// The live sockets, by protocol.
    totals: SocketCounts,
    /// The state of each socket, in the order of [`Seen::sockets`].
    sockets: Vec<Held>,
}

/// One socket in a pass: its protocol, and what its read gave, or `None` where its handle expired.
type Read = (Protocol, Option<io::Result<Held>>);

/// What a pass prepares for one bind before it applies anything: what it saw, and its change. A
/// pass that panics while it prepares changes neither what was seen nor the health, so the next
/// pass finds every change that waited.
struct Pending {
    key: (Kind, SocketAddr),
    seen: Seen,
    change: Option<Change>,
}

/// A listener whose sockets a pass saw in another state than the pass before, with its lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Change {
    pub(super) kind: Kind,
    pub(super) address: SocketAddr,
    /// The name of the list of the listener in `node.toml`.
    pub(super) setting: &'static str,
    pub(super) entry: ListenEntry,
    pub(super) lines: Vec<Line>,
}

/// One line of a [`Change`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Line {
    /// A warning for the sockets that `sockets` names, which are in one state.
    Warn { sockets: String, words: String },
    /// Every socket read holds the device of the name again.
    Info { words: String },
}

impl Change {
    fn log(&self) {
        for line in &self.lines {
            match line {
                Line::Warn { sockets, words } => tracing::warn!(
                    target: TARGET,
                    listener = %self.entry, setting = self.setting, sockets = %sockets, "{words}"
                ),
                Line::Info { words } => {
                    tracing::info!(target: TARGET, listener = %self.entry, setting = self.setting, "{words}")
                }
            }
        }
    }
}

/// The name of the transport of a socket of a listener of `kind`: its UDP sockets where `udp`,
/// and its TCP socket elsewhere.
fn transport(kind: Kind, udp: bool) -> &'static str {
    match (kind, udp) {
        (Kind::Plain, true) => "UDP",
        (Kind::Plain, false) => "TCP",
        (Kind::Tls, _) => "TLS",
        (Kind::Https, _) => "HTTPS",
        (Kind::Http, _) => "HTTP",
        (Kind::Quic, _) => "QUIC",
        (Kind::Http3, _) => "HTTP/3",
        (Kind::Socket | Kind::Api | Kind::Console | Kind::ConsoleHttp3, _) => "socket",
    }
}

/// The words of the sockets of `device` that the kernel shows in the state `held`. They say what
/// the kernel shows, and nothing of what happened before. `restart` is the entry
/// that the revision in force names where its device is not `device`: a restart binds that one,
/// so the advice names it.
fn words(held: &Held, device: &Device, restart: Option<&ListenEntry>) -> String {
    let advice = |own: &str| match restart {
        Some(entry) => format!(" A restart binds {entry}, which the revision in force names"),
        None => own.to_owned(),
    };
    match held {
        Held::Same => format!("these sockets hold the index of the device named \"{device}\""),
        Held::Gone { index } => format!(
            "these sockets hold the index {index}, which no device has now, and no device is \
             named \"{device}\". A socket bound to an index that no device has takes no packet.{}",
            advice(" Restart the server once a device has that name")
        ),
        Held::MadeAgain { index, named } => format!(
            "these sockets hold the index {index}, which no device has now, and the device named \
             \"{device}\" has the index {named}. A socket bound to an index that no device has \
             takes no packet.{}",
            advice(" Restart the server to bind them to that device")
        ),
        Held::Renamed { index, name, named } => {
            let now = match named {
                Some(named) => format!("the device named \"{device}\" has the index {named}"),
                None => format!("no device is named \"{device}\""),
            };
            let advice = match restart {
                Some(_) => format!(".{}", advice("")),
                None => String::new(),
            };
            format!(
                "these sockets hold the index {index}, whose device is named \"{name}\" now, and \
                 {now}{advice}"
            )
        }
    }
}

/// The lines of a listener of `device` whose sockets are now as `observed` says: one warning for
/// each state of the sockets that do not hold the device of the name, with the count of each
/// transport against the live sockets of that transport. An info line where every live socket
/// holds it. `restart` as in [`words`].
fn lines(
    kind: Kind,
    device: &Device,
    observed: &Observed,
    restart: Option<&ListenEntry>,
) -> Vec<Line> {
    if observed.faults.is_empty() {
        return vec![Line::Info {
            words: format!(
                "every socket of this listener holds the index of the device named \"{device}\" \
                 again"
            ),
        }];
    }
    observed
        .faults
        .iter()
        .map(|(held, counts)| Line::Warn {
            sockets: [
                (true, counts.udp, observed.totals.udp),
                (false, counts.tcp, observed.totals.tcp),
            ]
            .into_iter()
            .filter(|(_, count, _)| *count > 0)
            .map(|(udp, count, of)| format!("{} {count} of {of}", transport(kind, udp)))
            .collect::<Vec<_>>()
            .join(", "),
            words: words(held, device, restart),
        })
        .collect()
}

/// The state of the health answer of a socket that the kernel shows as `held`, or `None` where it
/// holds the device of the name.
fn fault_state(held: &Held) -> Option<DeviceHeld> {
    match held {
        Held::Same => None,
        Held::Gone { index } => Some(DeviceHeld::Gone { index: *index }),
        Held::MadeAgain { index, named } => Some(DeviceHeld::MadeAgain {
            index: *index,
            named: *named,
        }),
        Held::Renamed { index, name, named } => Some(DeviceHeld::Renamed {
            index: *index,
            name: name.clone(),
            named: *named,
        }),
    }
}

/// The entry of the health answer of the listener of `list` bound as `entry`, from the same
/// observation as its lines, or `None` where every live socket holds the device. `restart` as in
/// [`words`].
fn fault_of(
    list: ListenList,
    entry: &ListenEntry,
    observed: &Observed,
    restart: Option<&ListenEntry>,
) -> Option<DeviceFault> {
    let states: Vec<DeviceState> = observed
        .faults
        .iter()
        .filter_map(|(held, sockets)| {
            Some(DeviceState {
                held: fault_state(held)?,
                sockets: *sockets,
            })
        })
        .collect();
    (!states.is_empty()).then(|| DeviceFault {
        list,
        entry: entry.clone(),
        restart: restart.cloned(),
        sockets: observed.totals,
        states,
    })
}

/// What a pass saw of a listener from the `reads` of its sockets, in the order of `last`, which
/// the pass before saw. A socket whose read failed keeps the state of the pass before, so a failed
/// read never reads as a recovery or lowers a count of a fault. A socket whose
/// handle expired keeps its state too, and is not counted. `None` where no handle is live: every
/// task of the listener ended, which `stopped` reported already.
fn fold(reads: Vec<Read>, last: &[Held]) -> Option<Observed> {
    let mut observed = Observed {
        faults: Faults::new(),
        totals: SocketCounts::default(),
        sockets: Vec::with_capacity(reads.len()),
    };
    for (slot, (protocol, read)) in reads.into_iter().enumerate() {
        let before = last.get(slot).cloned().unwrap_or(Held::Same);
        let Some(read) = read else {
            observed.sockets.push(before);
            continue;
        };
        let held = read.unwrap_or(before);
        count(&mut observed.totals, protocol);
        if held != Held::Same {
            count(observed.faults.entry(held.clone()).or_default(), protocol);
        }
        observed.sockets.push(held);
    }
    (observed.totals != SocketCounts::default()).then_some(observed)
}

/// Read each live socket of `look`, each handle upgraded for its read alone, and fold the reads
/// with what the pass before saw. A read that fails writes a debug line.
fn observe(look: &Look) -> Option<Observed> {
    let entry = ListenEntry::new(look.key.1, Some(look.device.clone()));
    let read = |protocol: Protocol, held: Option<io::Result<Held>>| {
        if let Some(Err(error)) = &held {
            tracing::debug!(
                target: TARGET,
                listener = %entry, transport = transport(look.key.0, protocol == Protocol::Udp),
                %error,
                "the device of a socket of this listener did not read, and the watch reads it again"
            );
        }
        (protocol, held)
    };
    let mut reads: Vec<Read> = look
        .udp
        .iter()
        .map(|weak| {
            let held = weak.upgrade().map(|handle| handle.held(&look.device));
            read(Protocol::Udp, held)
        })
        .collect();
    if let Some(weak) = &look.tcp {
        let held = weak.upgrade().map(|handle| handle.held(&look.device));
        reads.push(read(Protocol::Tcp, held));
    }
    fold(reads, &look.last)
}

/// What a pass makes of `observed`, the sockets of the bind of `look` in the list `list`, against
/// `before`, what the pass before saw of that bind: what it sees now, and its change where its
/// faults or its advice moved. `restart` is the entry that a restart binds, as in [`words`]. It
/// changes nothing, so a pass applies all that it prepared or none of it. The
/// entry of the health comes from the same observation as the lines, with the live sockets of this
/// pass even where nothing else moved.
fn prepare(
    look: Look,
    list: ListenList,
    observed: Observed,
    before: &Seen,
    restart: Option<ListenEntry>,
) -> Pending {
    let (kind, address) = look.key;
    // The advice counts only where a line gives it, that is where a socket is not well.
    let advised = (!observed.faults.is_empty()).then_some(restart).flatten();
    let entry = ListenEntry::new(address, Some(look.device.clone()));
    let change = (before.faults != observed.faults || before.restart != advised).then(|| Change {
        kind,
        address,
        setting: list.setting(),
        entry: entry.clone(),
        lines: lines(kind, &look.device, &observed, advised.as_ref()),
    });
    let report = fault_of(list, &entry, &observed, advised.as_ref());
    Pending {
        key: look.key,
        seen: Seen {
            bind: look.bind,
            sockets: observed.sockets,
            faults: observed.faults,
            restart: advised,
            report,
        },
        change,
    }
}

/// The entries of the health answer, in the order of their lists and then of their addresses.
fn report_of<'a>(entries: impl Iterator<Item = &'a DeviceFault>) -> Vec<DeviceFault> {
    let mut report: Vec<DeviceFault> = entries.cloned().collect();
    report.sort_by_key(|fault| (fault.list, fault.entry.address()));
    report
}

/// Watch the devices of the served listeners: one pass every `DEVICE_PERIOD`, the first one
/// period after the start, on the blocking pool, because a read of the kernel has no bound on its
/// time. One pass at a time. A pass that fails writes an error, and the watch
/// goes on. The watch holds the listeners and no socket, and it ends with the runtime.
pub fn watch_devices(
    runtime: &tokio::runtime::Handle,
    listeners: Arc<Listeners>,
) -> tokio::task::JoinHandle<()> {
    // The first period counts from the call, not from the first poll of the task.
    let first = tokio::time::Instant::now() + DEVICE_PERIOD;
    runtime.spawn(async move {
        let mut every = tokio::time::interval_at(first, DEVICE_PERIOD);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let at = every.tick().await;
            let checking = Arc::clone(&listeners);
            match tokio::task::spawn_blocking(move || checking.check_devices()).await {
                Ok(changes) => {
                    for change in &changes {
                        change.log();
                    }
                    listeners.passed(at, changes);
                }
                Err(error) => tracing::error!(
                    target: TARGET,
                    %error,
                    "the check of the devices of the listeners failed, and runs again in 10 seconds"
                ),
            }
        }
    })
}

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
            Self::Socket | Self::Api | Self::Console | Self::ConsoleHttp3 => None,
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

    /// One pass of the watch of the devices: read each socket of each served listener with a
    /// device, and give each listener whose sockets are in another state than the pass before saw.
    ///
    /// The handles are copied under the lock of `running` and read outside it. Each result is
    /// written only into the bind that it read: a listener that a revision removed or bound again
    /// since the copy is left out. A listener whose every handle expired keeps what was seen.
    ///
    /// Under the lock, the pass prepares what it saw of each bind and the entries of the health,
    /// and then applies them together, with the health. The changes it gives come from the same
    /// observation, and the watch writes their lines after the lock is given back, so the health
    /// can show a state before its line is in the log. The work
    /// under the lock grows with the listeners with a device and the states that they hold.
    pub(super) fn check_devices(&self) -> Vec<Change> {
        let looks: Vec<Look> = {
            let running = match self.running.lock() {
                Ok(running) => running,
                Err(poisoned) => poisoned.into_inner(),
            };
            running
                .iter()
                .filter_map(|(key, served)| {
                    Some(Look {
                        key: *key,
                        bind: Arc::clone(&served.seen.bind),
                        device: served.device.clone()?,
                        udp: served.handles.udp.clone(),
                        tcp: served.handles.tcp.clone(),
                        last: served.seen.sockets.clone(),
                    })
                })
                .collect()
        };
        let observed: Vec<(Look, Observed)> = looks
            .into_iter()
            .filter_map(|look| {
                let observed = observe(&look)?;
                Some((look, observed))
            })
            .collect();
        #[cfg(test)]
        if let Some(between) = match self.device_between.lock() {
            Ok(mut between) => between.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        } {
            between();
        }
        let mut running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        // What the revision in force asks for each entry, for the advice of a restart. Read under
        // the lock of `running`, which the commit holds where it writes both, so the asks and the
        // listeners are of one commit.
        let asked = match self.asked.lock() {
            Ok(asked) => asked.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        // Prepare first, and change nothing: a panic here leaves what was seen and the health as
        // the pass before left them.
        let mut pending: Vec<Pending> = Vec::with_capacity(observed.len());
        for (look, observed) in observed {
            let Some(served) = running.get(&look.key) else {
                continue;
            };
            if !Arc::ptr_eq(&served.seen.bind, &look.bind) {
                continue;
            }
            let Some(list) = look.key.0.list() else {
                continue;
            };
            let address = look.key.1;
            let restart = asked
                .get(&(list, address))
                .filter(|wanted| wanted.as_ref() != Some(&look.device))
                .map(|wanted| ListenEntry::new(address, wanted.clone()));
            pending.push(prepare(look, list, observed, &served.seen, restart));
            #[cfg(test)]
            if let Some(prepared) = match self.device_prepared.lock() {
                Ok(mut prepared) => prepared.take(),
                Err(poisoned) => poisoned.into_inner().take(),
            } {
                prepared();
            }
        }
        // The keys of what was prepared, so the report takes each running listener once, in a time
        // that grows with the listeners alone.
        let prepared: std::collections::HashSet<(Kind, SocketAddr)> =
            pending.iter().map(|pending| pending.key).collect();
        let report = report_of(
            running
                .iter()
                .filter(|(key, _)| !prepared.contains(*key))
                .filter_map(|(_, served)| served.seen.report.as_ref())
                .chain(
                    pending
                        .iter()
                        .filter_map(|pending| pending.seen.report.as_ref()),
                ),
        );
        // Then apply, with moves alone.
        let mut changes = Vec::with_capacity(pending.len());
        for Pending { key, seen, change } in pending {
            if let Some(served) = running.get_mut(&key) {
                served.seen = seen;
            }
            changes.extend(change);
        }
        self.device_report.store(Arc::new(report));
        changes
    }

    /// Publish the entries of the health answer that the binds of `running` keep, from the
    /// observations of the passes before. A commit calls it under the lock of `running`, so a
    /// listener that it stops leaves the health at once, and a new bind, which starts with nothing
    /// seen, is not in it.
    pub(super) fn publish_devices(
        &self,
        running: &std::collections::HashMap<(Kind, SocketAddr), Running>,
    ) {
        self.device_report.store(Arc::new(report_of(
            running
                .values()
                .filter_map(|served| served.seen.report.as_ref()),
        )));
    }

    /// What the health answer reads of the listeners whose sockets do not hold the device of their
    /// name, which each pass of the watch and each commit publish.
    pub fn device_report(&self) -> Arc<arc_swap::ArcSwap<Vec<DeviceFault>>> {
        Arc::clone(&self.device_report)
    }

    /// Tell a test the tick of a pass of the watch of the devices, and its changes.
    #[cfg(test)]
    fn passed(&self, at: tokio::time::Instant, changes: Vec<Change>) {
        let passes = match self.device_passes.lock() {
            Ok(passes) => passes,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(passes) = passes.as_ref() {
            let _ = passes.send((at, changes));
        }
    }

    #[cfg(not(test))]
    fn passed(&self, _: tokio::time::Instant, _: Vec<Change>) {}

    /// Probe each entry of the six lists of `node` whose device the binds of now do not hold: a
    /// new address that names a device, and a served address whose device the revision changes,
    /// removes included. Each transport of its list is probed on port 0, and
    /// the first that fails refuses the revision with its words and the name of its list. Nothing
    /// is bound that stays, and what an earlier preflight bound is left as it is.
    ///
    /// A new address with no device is not probed: its bind in the preflight is the test, as
    /// before, and a dry run tests no port.
    ///
    /// A change of the device of a served address that the revision in force asks for already
    /// passed its probe, and waits for a restart. It is not probed again, so a later revision, such
    /// as an edit of a zone, is not refused for a device that went down since.
    pub fn probe_devices(
        &self,
        node: &settings::Node,
    ) -> Result<(), config::command::SettingRefusal> {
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
                    probe(entry).map_err(|error| {
                        let words = match held {
                            Some(device) => format!(
                                "cannot listen on {entry} over {transport}, in place of {} that \
                                 is served: {error}",
                                ListenEntry::new(entry.address(), device.clone())
                            ),
                            None => format!("cannot listen on {entry} over {transport}: {error}"),
                        };
                        config::command::SettingRefusal::new(list.setting(), words)
                    })?;
                }
            }
        }
        Ok(())
    }

    /// Keep what `node`, the revision that this commit puts in force, asks for each entry of the
    /// six lists, for [`Listeners::probe_devices`].
    pub(super) fn note_asked(&self, node: &settings::Node) {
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

/// The tests bind sockets to devices and join network namespaces, which Linux alone offers. The
/// check of the form of an entry and its refusal on another system are tests of `config`, which run
/// everywhere.
#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests;
