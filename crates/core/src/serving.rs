//! What the process serves that only a restart moves.
//!
//! The process knows what it serves, and `config` knows what a revision asks for. So the binary
//! writes this, and `settings::Node::waits_for_restart` compares a revision with it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use crate::{Device, ListenList};

/// What the process serves now, of the settings whose change can wait for a restart.
///
/// In `core` because the binary writes it and `api` reads it, beside the `config` that compares a
/// revision with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serving {
    /// The address of the metrics recorder, from its install to the end of the process.
    pub metrics: Option<SocketAddr>,
    /// The worker count of each UDP address that is served.
    pub udp_workers: BTreeMap<SocketAddr, usize>,
    /// The device that each served DNS listener was bound to, `None` for none, by its list and
    /// its address. Every listener of the six lists that is served is here, so a new address
    /// tells apart from one that is served with no device. A socket keeps its device until a
    /// restart.
    pub devices: BTreeMap<(ListenList, SocketAddr), Option<Device>>,
    /// The grace window that the clock gate holds, `ClockGate::window`, and not the window that the
    /// running revision asked for. A revision can shorten it and never lengthen it.
    pub clock_grace: Duration,
    /// The place of the query log that the start asked for, `None` until it asks: after the
    /// reconcile of the start. A commit keeps it as it is, and never takes it from the revision or
    /// from where the store runs.
    pub telemetry: Option<TelemetryServed>,
    /// The retention that the query log started with, `None` until the start asks for its place,
    /// as for [`Self::telemetry`]. The log keeps it until a restart.
    pub retention: Option<RetentionServed>,
}

/// The retention that the query log started with, which only a restart changes: the values of
/// `retention_days`, `retention_mib` and `stats_retention_days` of the revision of the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionServed {
    pub days: u32,
    pub mib: u32,
    pub stats_days: u32,
}

/// The place of the query log that a start asked for, which only a restart changes: the storage of
/// `telemetry_storage`, and in memory the room of `telemetry_memory_mib`. A start in memory whose
/// store turned off asked for memory all the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryServed {
    Disk,
    Memory { mib: u32 },
}
