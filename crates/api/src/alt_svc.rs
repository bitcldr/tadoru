//! The `Alt-Svc` of the TCP doors of `console_listen`: which UDP door of the console each one names
//! to a browser (`11-console-parity/07-web-service.md`, "`Alt-Svc`", task 21, ADR-345 point 5).
//!
//! A TCP door of an address names the UDP door of the same address, `h3=":<port>"; ma=86400`, on an
//! answer over HTTP/1.1 or HTTP/2, only where all of these hold:
//!
//! - the UDP door serves: a commit started it, and neither its commit nor its stop took it back,
//!   nor the stop of the process
//! - it has a certificate, so a handshake can finish
//! - the UDP doors take attempts: the latch of `untracked` (`quic::Places`) does not hold
//! - no DNS listener holds its UDP port, on any address of the node and in either family, because
//!   the browser tries the port at every address of the name that it asked for (decision 848)
//! - the peer of the request is not in `api_trust`, as the guard saw it, and nothing was published
//!   while the request ran
//!
//! An answer over HTTP/3 never carries it, and neither does an answer of `api_listen`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::HeaderValue;

/// How long a browser keeps the name, in seconds: a day, as the `Alt-Svc` of DoH. ADR-345 point 6
/// keeps the UDP port of a door from the DNS listeners for that reason.
pub const MAX_AGE: u32 = 86_400;

/// The UDP doors of the console that a TCP door can name, by the address of `console_listen` that
/// each shares with its TCP door, and the UDP ports that the DNS listeners hold. One value for the
/// life of the process, which [`crate::quic::Places`] holds.
#[derive(Debug, Clone, Default)]
pub struct Alternatives {
    table: Arc<Mutex<Table>>,
    /// The latch of the UDP doors that refuse every attempt (`quic::Places`), so no door is named
    /// while it holds (review AS-X-101).
    refusing: Arc<AtomicBool>,
}

#[derive(Debug, Default)]
struct Table {
    /// The number of the next name, so a copy withdraws only the name that it made.
    next: u64,
    doors: BTreeMap<SocketAddr, Entry>,
    /// The UDP ports of `listen`, `quic_listen` and `http3_listen` of the revision that runs, of
    /// any address.
    committed: BTreeSet<u16>,
    /// The same of the revision that a preflight binds and no commit served yet.
    candidate: BTreeSet<u16>,
    /// Set at the stop of the process, after which no door is named (review AS-A-102).
    closed: bool,
}

/// The name of one UDP door.
#[derive(Debug)]
struct Entry {
    number: u64,
    port: u16,
    /// Whether the door has a configuration, so a handshake can finish.
    certified: bool,
    value: HeaderValue,
}

/// `mutex`, locked, also where a thread panicked while it held it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Alternatives {
    /// An empty table that names no door while `refusing` holds.
    pub(crate) fn watching(refusing: Arc<AtomicBool>) -> Self {
        Self {
            table: Arc::default(),
            refusing,
        }
    }

    /// Name the UDP door of `address` on `port` until each copy of the name or one of them
    /// drops. A later name of the same address replaces it. After [`Alternatives::close`], the
    /// name names nothing.
    pub(crate) fn name(&self, address: SocketAddr, port: u16, certified: bool) -> Naming {
        let mut table = lock(&self.table);
        let number = table.next;
        table.next += 1;
        // A port and a constant always make a value of a header. Were it ever not one, the door
        // stays unnamed.
        match HeaderValue::from_str(&format!("h3=\":{port}\"; ma={MAX_AGE}")) {
            Ok(value) if !table.closed => {
                table.doors.insert(
                    address,
                    Entry {
                        number,
                        port,
                        certified,
                        value,
                    },
                );
            }
            _ => {
                table.doors.remove(&address);
            }
        }
        Naming {
            alternatives: self.clone(),
            address,
            number,
        }
    }

    /// The reader of the TCP door of `address`.
    #[must_use]
    pub fn of(&self, address: SocketAddr) -> Alternative {
        Alternative {
            alternatives: self.clone(),
            address,
        }
    }

    /// Hold `ports`, the UDP ports of the DNS listeners of a revision that a preflight is about to
    /// bind, beside those of the revision that runs. They go again when the value that this returns
    /// drops, unless [`Candidate::keep`] kept them for the commit (review AS-A-103).
    pub fn hold_candidate(&self, ports: impl IntoIterator<Item = u16>) -> Candidate {
        lock(&self.table).candidate = ports.into_iter().collect();
        Candidate {
            alternatives: self.clone(),
            kept: false,
        }
    }

    /// Make `ports` the UDP ports of the DNS listeners of the revision that runs, and drop the
    /// ports of the candidate, which the commit served.
    pub fn commit_dns_ports(&self, ports: impl IntoIterator<Item = u16>) {
        let mut table = lock(&self.table);
        table.committed = ports.into_iter().collect();
        table.candidate.clear();
    }

    /// The UDP ports of the DNS listeners that keep a door unnamed now, for a test.
    #[must_use]
    pub fn dns_ports(&self) -> BTreeSet<u16> {
        let table = lock(&self.table);
        table.committed.union(&table.candidate).copied().collect()
    }

    /// Whether [`Alternatives::close`] ran: the process stops, and no door starts.
    #[must_use]
    pub fn closed(&self) -> bool {
        lock(&self.table).closed
    }

    /// End every name for the stop of the process, and take none after it.
    pub fn close(&self) {
        let mut table = lock(&self.table);
        table.closed = true;
        table.doors.clear();
    }

    /// The value that the TCP door of `address` names now, before the rules of a request: its UDP
    /// door serves, has a certificate, the doors take attempts, and no DNS listener holds its port.
    #[must_use]
    pub fn named(&self, address: SocketAddr) -> Option<HeaderValue> {
        if self.refusing.load(Ordering::SeqCst) {
            return None;
        }
        let table = lock(&self.table);
        let entry = table.doors.get(&address)?;
        let held = table.committed.contains(&entry.port) || table.candidate.contains(&entry.port);
        (entry.certified && !held).then(|| entry.value.clone())
    }

    fn withdraw(&self, address: SocketAddr, number: u64) {
        let mut table = lock(&self.table);
        if table
            .doors
            .get(&address)
            .is_some_and(|entry| entry.number == number)
        {
            table.doors.remove(&address);
        }
    }

    fn certify(&self, address: SocketAddr, number: u64, certified: bool) {
        let mut table = lock(&self.table);
        if let Some(entry) = table.doors.get_mut(&address)
            && entry.number == number
        {
            entry.certified = certified;
        }
    }
}

/// One copy of the name of a UDP door. Each copy withdraws the name when it drops, so the first
/// copy to drop ends it, and it withdraws only the name that it made, never a later one of the same
/// address. `quic::Live` holds one, so the commit and the stop of the process end the name at once,
/// and `quic::Accepting` holds the other, so the end of the accept loop ends it too.
#[derive(Debug)]
pub(crate) struct Naming {
    alternatives: Alternatives,
    address: SocketAddr,
    number: u64,
}

impl Naming {
    /// Another copy of the same name.
    pub(crate) fn copy(&self) -> Self {
        Self {
            alternatives: self.alternatives.clone(),
            address: self.address,
            number: self.number,
        }
    }

    /// Say whether the door has a certificate now.
    pub(crate) fn certify(&self, certified: bool) {
        self.alternatives
            .certify(self.address, self.number, certified);
    }
}

impl Drop for Naming {
    fn drop(&mut self) {
        self.alternatives.withdraw(self.address, self.number);
    }
}

/// The UDP ports of the DNS listeners of a revision in its preflight, held until the value drops,
/// or kept for its commit.
#[derive(Debug)]
#[must_use]
pub struct Candidate {
    alternatives: Alternatives,
    kept: bool,
}

impl Candidate {
    /// Keep the ports until the commit, because the preflight bound everything.
    pub fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        if !self.kept {
            lock(&self.alternatives.table).candidate.clear();
        }
    }
}

/// What the TCP door of one address of `console_listen` reads for each answer.
#[derive(Debug, Clone)]
pub struct Alternative {
    alternatives: Alternatives,
    address: SocketAddr,
}

impl Alternative {
    /// The `Alt-Svc` of an answer to `peer`, whose request began under `began` and ends under
    /// `ended`. None where anything was published in between: the guard read the pointer between
    /// the two, so only one pointer for both says which trust it saw (review AS-P-001).
    pub(crate) fn header(
        &self,
        began: &Arc<config::Snapshot>,
        ended: &Arc<config::Snapshot>,
        peer: IpAddr,
    ) -> Option<HeaderValue> {
        if !Arc::ptr_eq(began, ended) || crate::guard::trusts(&ended.node, peer) {
            return None;
        }
        self.alternatives.named(self.address)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
