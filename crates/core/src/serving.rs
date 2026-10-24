//! What the process serves that only a restart moves.
//!
//! The process knows what it serves, and `config` knows what a revision asks for. So the binary
//! writes this, and `config::Node::waits_for_restart` compares a revision with it
//! (`10-web-console/03-settings-forms.md`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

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
    /// The grace window that the clock gate holds, `ClockGate::window`, and not the window that the
    /// running revision asked for. A revision can shorten it and never lengthen it.
    pub clock_grace: Duration,
}
