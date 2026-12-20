//! What an operator sees of the local root: whether the walk reads the copy, and the serial of the
//! copy in force. The refresh task is the one writer of the slot of the walk, so it is the one
//! observer too. At each turn it reads the report of the slot with the trust anchors and the clock
//! gate that the walk reads, and at each change it sets the gauges and writes one log line.
//!
//! The first look starts from a local root with no copy, which logs nothing, so a start, or a
//! node with no local root, gives no warning before a load. The task wakes on each failure of a
//! copy that the slot counts, a withdraw of the copy in force or the first failure of a copy that
//! left force. A change that comes with no event, such as the deadline of the copy, the end of the
//! grace window of the clock gate or a change of the anchors, shows at the next turn, which comes
//! within the longest sleep of the task.

use std::net::SocketAddr;
use std::time::{Instant, SystemTime};

use dns_proto::Serial;
use resolver::local_root::{Unused, Validating};
use resolver::telemetry::{LOCAL_ROOT_IN_USE, LOCAL_ROOT_SERIAL};
use tokio::sync::watch;

use tadoru_core::serial_date::SERIAL_AGE_WARNING;

use super::RootFollow;

/// The target of the log events of this module: the path that it would have in the crate
/// `tadoru`, as the other tasks name theirs.
const TARGET: &str = "tadoru::secondary::root::follow::observed";

/// What the task last saw of the slot: why the walk does not read the copy, and the serial of the
/// copy in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::secondary) struct Look {
    unused: Option<Unused>,
    serial: Option<Serial>,
}

impl Look {
    /// A local root with no copy: the slot as it starts, and the look where the state of the
    /// revision holds no local root.
    const START: Self = Self {
        unused: Some(Unused::Unloaded),
        serial: None,
    };
}

impl RootFollow {
    /// The count of the failures of a copy that the slot counts, which wakes the task at each one.
    pub(in crate::secondary) fn withdraws(&self) -> watch::Receiver<u64> {
        self.slot.withdraws()
    }

    /// Look at the slot at `now`, by the wall clock of the task, and act on a change: the gauges,
    /// and one log line.
    pub(in crate::secondary) fn observe(&mut self, now: SystemTime) {
        let seen = match self.at {
            Some(_) => {
                let anchors = self.anchors.load();
                let clock = self.clock.clock(now, Instant::now());
                let validating = Validating {
                    anchors: &anchors,
                    wall: resolver::Wall::of(clock, now, false),
                };
                // A timed look, so the slot counts how long the copy is out of use. A reason of a
                // revision before that the slot holds under a usable revision counts too.
                // The token of the use is the generation of the state, which a revision that turns
                // the root off and on moves, so the time off counts nothing.
                let usable = self
                    .state
                    .as_ref()
                    .filter(|state| state.usage() == settings::local_root_state::RootUse::Usable)
                    .map(|state| state.generation().value());
                let report = self
                    .slot
                    .observe(now, Instant::now(), Some(validating), usable);
                Look {
                    unused: report.unused,
                    serial: report.serial.filter(|_| report.unused.is_none()),
                }
            }
            None => Look::START,
        };
        // Before the test of a change, because the age moves while the look stays the same.
        self.aged(seen, now);
        if self.look == Some(seen) {
            return;
        }
        let before = self.look.replace(seen).unwrap_or(Look::START);
        metrics::gauge!(LOCAL_ROOT_IN_USE).set(f64::from(u8::from(seen.unused.is_none())));
        let serial = seen.serial.map_or(0.0, |serial| f64::from(serial.value()));
        metrics::gauge!(LOCAL_ROOT_SERIAL).set(serial);
        if self.at.is_some() {
            self.said(before, seen);
        }
    }

    /// The line of an old serial of the copy in force, as `seen` gives it at `now`: where its date is
    /// more than [`SERIAL_AGE_WARNING`] days back, once for each new pair of the serial and its
    /// age. A copy is in force only under a clock that the gate trusts, so the wall clock that the
    /// age counts from is one that the gate trusts.
    fn aged(&mut self, seen: Look, now: SystemTime) {
        if self.at.is_none() {
            return;
        }
        let Some(serial) = seen.serial else {
            return;
        };
        let Some(days) = tadoru_core::serial_date::serial_age_days(serial.value(), now) else {
            return;
        };
        if days <= SERIAL_AGE_WARNING || self.aged == Some((serial, days)) {
            return;
        }
        self.aged = Some((serial, days));
        tracing::warn!(
            target: TARGET,
            serial = serial.value(),
            days,
            "the serial of the local root is old"
        );
    }

    /// The log line of a change from `before` to `seen`. A new serial in use is a change too.
    fn said(&self, before: Look, seen: Look) {
        match seen.unused {
            None => {
                let serial = seen.serial.map(Serial::value);
                let source = self.source_of(seen.serial).map(tracing::field::display);
                tracing::info!(target: TARGET, serial, source, "the local root is in use");
            }
            Some(_) if before.unused == seen.unused => {}
            Some(Unused::Off) => tracing::debug!(target: TARGET, "the local root is off"),
            Some(reason @ (Unused::Forwarding | Unused::NotValidating)) => tracing::info!(
                target: TARGET,
                reason = reason.label(),
                "the local root is idle"
            ),
            Some(
                reason @ (Unused::Unloaded
                | Unused::Expired
                | Unused::Withdrawn
                | Unused::NoAnchor
                | Unused::Clock),
            ) => tracing::warn!(
                target: TARGET,
                reason = reason.label(),
                "the local root is not in use, and the walk asks the root servers"
            ),
        }
    }

    /// The source of the copy of the book, where its serial is `serial`: the copy in force.
    fn source_of(&self, serial: Option<Serial>) -> Option<SocketAddr> {
        let held = self.state.as_ref()?.copy()?;
        (Some(held.serial()) == serial).then(|| held.stamp().from())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
